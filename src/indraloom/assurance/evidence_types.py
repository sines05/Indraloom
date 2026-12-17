"""Typed evidence taxonomy, method registry, monotone obligation union, and M1 requirement compiler."""

from __future__ import annotations

import ast
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Callable

from ..verification_plan import validate_runner_provenance

PROVENANCE_LEVELS = (
    "reported",
    "runner_observed",
    "independently_checked",
    "formal_with_mapping",
)


def classify_provenance_level(
    ev: dict,
    *,
    token: str | None = None,
    check_config: dict | None = None,
) -> str:
    """Classify evidence into one of the orthogonal PROVENANCE_LEVELS without linear ranking."""
    del token
    if not isinstance(ev, dict):
        return "reported"
    ev_kind = str(ev.get("kind", "unknown")).strip().lower()
    details = ev.get("details") if isinstance(ev.get("details"), dict) else {}
    src_mode = str(ev.get("source_mode") or details.get("source_mode") or "").strip().lower()

    # Imported reports and untrusted plugins stay "reported" and cannot self-elevate.
    if src_mode == "native_import" or ev_kind == "plugin":
        return "reported"

    if ev_kind == "fault" and not details.get("commit_observations"):
        return "reported"
    if ev_kind in ("tlc", "lean", "z3"):
        if ev_kind == "tlc":
            has_mapping = bool(
                details.get("coverage_scope") == "model_and_code"
                or details.get("closes_implementation_obligation") is True
                or (check_config or {}).get("replay")
            )
            return "formal_with_mapping" if has_mapping else "runner_observed"
        return "formal_with_mapping"

    if ev_kind == "alignment":
        return "independently_checked"

    if ev_kind == "differential":
        ref_h = details.get("reference_hashes")
        cand_h = details.get("candidate_hashes")
        if details.get("independent_oracle") is True or (
            isinstance(ref_h, dict) and isinstance(cand_h, dict) and ref_h != cand_h
        ):
            return "independently_checked"
        return "runner_observed"

    if details.get("independent_observer") is True:
        return "independently_checked"

    return "runner_observed"


EVIDENCE_TYPES = frozenset(
    {
        "execution",
        "example",
        "property",
        "metamorphic",
        "stateful",
        "fault",
        "trace",
        "mutation",
        "calibration",
        "smt",
        "bounded_exploration",
        "model_proof",
        "alignment",
        "refinement",
        "review",
        "approval",
        "build_provenance",
    }
)

OBLIGATION_ALIASES: dict[str, str] = {
    "OBL-FORMAL-LEAN": "OBL-LEAN-PROOF",
    "OBL-FORMAL-TLA": "OBL-TLC-MODEL",
}

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

OBLIGATION_FAMILIES: dict[str, dict[str, Any]] = {
    "OBL-EFFECT-SAFETY": {
        "default_method": "fault+stateful+calibration",
        "requires_negative_control": True,
        "requires_independent_review": False,
        "scope": "any",
        "evidence_contract": ("fault", "stateful", "calibration"),
        "guidance": "Verify external network/DB side effects with fault injection, stateful transitions, and positive/negative calibration controls.",
    },
    "OBL-ESCALATE-FULL-REVIEW": {
        "default_method": "full_verify+review",
        "requires_negative_control": False,
        "requires_independent_review": True,
        "scope": "full",
        "evidence_contract": ("execution", "review"),
        "guidance": "Escalate to full-scope verification and independent review when uncertainty, truncation, or unresolved calls exceed threshold.",
    },
    "OBL-IDEMPOTENCY-FAULT": {
        "default_method": "fault+idempotency+trace",
        "requires_negative_control": False,
        "requires_independent_review": False,
        "scope": "any",
        "evidence_contract": ("fault", "stateful", "trace"),
        "guidance": "Verify retry and cleanup seams preserve idempotency and prevent duplicate external writes under fault and trace observation.",
    },
    "OBL-LOGIC-CORE": {
        "default_method": "examples+property+mutation",
        "requires_negative_control": True,
        "requires_independent_review": False,
        "scope": "any",
        "evidence_contract": ("example", "property", "mutation"),
        "guidance": "Verify core logic with concrete behavioral examples, bounded property tests, and mutation testing with real defect killing.",
    },
    "OBL-POLICY-DOC": {
        "default_method": "calibration+schema",
        "requires_negative_control": True,
        "requires_independent_review": False,
        "scope": "any",
        "evidence_contract": ("calibration", "example"),
        "guidance": "Verify policy and specification edits using schema checks and positive/negative calibration controls.",
    },
    "OBL-RESOLVE-UNRESOLVED": {
        "default_method": "review",
        "requires_negative_control": False,
        "requires_independent_review": True,
        "scope": "any",
        "evidence_contract": ("review",),
        "guidance": "Inspect and bound unresolved dynamic/injected call sites and confirm safety or presence of external effects via review.",
    },
    "OBL-UI-JOURNEY": {
        "default_method": "browser+journey",
        "requires_negative_control": False,
        "requires_independent_review": False,
        "scope": "any",
        "evidence_contract": ("example", "stateful"),
        "guidance": "Verify UI layout, responsiveness, accessibility, and multi-role interactive journeys in a real headless browser.",
    },
    "OBL-VERIFIER-CHALLENGE": {
        "default_method": "calibration+mutation_matrix",
        "requires_negative_control": True,
        "requires_independent_review": False,
        "scope": "full",
        "evidence_contract": ("calibration", "mutation"),
        "guidance": "Challenge verifier and policy edits with positive/negative calibration and a multi-target mutation matrix.",
    },
}

EXTENDED_OBLIGATION_FAMILIES: dict[str, dict[str, Any]] = {
    "OBL-CROSS-ACTION-INTERACTION": {
        "default_method": "stateful+trace",
        "requires_negative_control": False,
        "requires_independent_review": False,
        "scope": "any",
        "evidence_contract": ("stateful", "trace"),
        "guidance": "Exercise multi-step cross-action interaction sequences across shared resources, checking guards and rejected side effects.",
    },
}

_TRIVIAL_PYTHON_IMPORTS = frozenset({"sys", "os", "math", "json"})


def _is_trivial_python_snippet(code: str) -> bool:
    if not isinstance(code, str) or not code.strip():
        return True
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return False
    if not tree.body:
        return True
    saw_meaningful = False
    for stmt in tree.body:
        if isinstance(stmt, ast.Pass):
            continue
        if isinstance(stmt, ast.Import):
            if any(alias.name.split(".")[0] not in _TRIVIAL_PYTHON_IMPORTS for alias in stmt.names):
                saw_meaningful = True
            continue
        if isinstance(stmt, ast.ImportFrom):
            if not stmt.module or stmt.module.split(".")[0] not in _TRIVIAL_PYTHON_IMPORTS:
                saw_meaningful = True
            continue
        if isinstance(stmt, ast.Expr):
            val = stmt.value
            if isinstance(val, ast.Constant):
                continue
            if (
                isinstance(val, ast.Call)
                and isinstance(val.func, ast.Name)
                and val.func.id == "print"
                and all(isinstance(arg, ast.Constant) for arg in val.args)
                and not val.keywords
            ):
                continue
            saw_meaningful = True
            continue
        saw_meaningful = True
    return not saw_meaningful


def is_toy_command_check(check_or_ev: dict | None) -> bool:
    """Return True when a command check is a print-number/no-op toy command rather than real verification."""
    if not isinstance(check_or_ev, dict):
        return False
    if check_or_ev.get("kind") != "command":
        return False
    det = check_or_ev.get("details")
    if isinstance(det, dict) and det.get("toy_command") is True:
        return True
    candidates: list[list] = []
    for src in (check_or_ev, det if isinstance(det, dict) else None):
        if src is None:
            continue
        for key in ("argv", "sanitized_command"):
            val = src.get(key)
            if isinstance(val, list) and val:
                candidates.append(val)
    for argv in candidates:
        head = Path(str(argv[0])).name.lower()
        if head in ("true", ":"):
            return True
        if head == "echo":
            return True
        if head in ("sh", "bash", "zsh") and "-c" in argv:
            idx = argv.index("-c")
            if idx + 1 < len(argv):
                script = str(argv[idx + 1]).strip()
                if script in ("true", ":", "") or (
                    script.startswith("echo")
                    and not any(op in script for op in ("|", "&&", "||", ";", ">", "<", "`", "$("))
                ):
                    return True
        if ("python" in head or head in ("py", "py3")) and "-c" in argv:
            idx = argv.index("-c")
            if idx + 1 < len(argv) and _is_trivial_python_snippet(str(argv[idx + 1])):
                return True
    return False


def _dedupe_source_refs(refs: list[dict] | None) -> list[dict]:
    out: list[dict] = []
    seen: set[tuple[str, int, int, str]] = set()
    for r in refs or []:
        if not isinstance(r, dict) or not isinstance(r.get("path"), str):
            continue
        sl = int(r.get("start_line") or 1)
        el = int(r.get("end_line") or sl)
        sym = str(r.get("symbol") or "<module>")
        key = (r["path"], sl, el, sym)
        if key in seen:
            continue
        seen.add(key)
        item = dict(r)
        if "ref" not in item:
            item["ref"] = f"{r['path']}:{sl}:{sym}"
        out.append(item)
    return out


METHOD_REGISTRY: dict[str, dict[str, Any]] = {
    "history": {
        "produces": "trace",
        "target_kinds": ("implementation",),
        "allowed_adapters": ("history",),
        "requires_negative_control": False,
        "max_claim": "recorded_history_consistency",
    },
    "custom": {
        "produces": "example",
        "target_kinds": ("artifact",),
        "allowed_adapters": ("custom",),
        "requires_negative_control": False,
        "max_claim": "checker_scoped_observables",
    },
    "lean": {
        "produces": "model_proof",
        "target_kinds": ("model",),
        "allowed_adapters": ("lean", "plugin"),
        "requires_negative_control": False,
        "max_claim": "model_only_proof",
    },
    "theorem_proving": {
        "produces": "model_proof",
        "target_kinds": ("model",),
        "allowed_adapters": ("lean", "plugin"),
        "requires_negative_control": False,
        "max_claim": "model_only_proof",
    },
    "tlc": {
        "produces": "bounded_exploration",
        "target_kinds": ("model",),
        "allowed_adapters": ("tlc", "plugin"),
        "requires_negative_control": False,
        "max_claim": "finite_state_space_model",
    },
    "model_replay": {
        "produces": "model_and_code",
        "target_kinds": ("implementation",),
        "allowed_adapters": ("tlc",),
        "requires_negative_control": False,
        "max_claim": "observed_trace_conformance",
    },
    "model_checking": {
        "produces": "bounded_exploration",
        "target_kinds": ("model",),
        "allowed_adapters": ("tlc", "plugin"),
        "requires_negative_control": False,
        "max_claim": "finite_state_space_model",
    },
    "z3": {
        "produces": "smt",
        "target_kinds": ("spec", "model"),
        "allowed_adapters": ("z3", "plugin"),
        "requires_negative_control": False,
        "max_claim": "smt_query_or_spec_quality",
    },
    "smt": {
        "produces": "smt",
        "target_kinds": ("spec", "model"),
        "allowed_adapters": ("z3", "plugin"),
        "requires_negative_control": False,
        "max_claim": "smt_query_or_spec_quality",
    },
    "alignment": {
        "produces": "alignment",
        "target_kinds": ("implementation", "model"),
        "allowed_adapters": ("alignment",),
        "requires_negative_control": False,
        "max_claim": "bounded_differential_execution",
    },
    "refinement": {
        "produces": "refinement",
        "target_kinds": ("implementation", "model"),
        "allowed_adapters": ("alignment", "plugin"),
        "requires_negative_control": False,
        "max_claim": "bounded_trace_refinement",
    },
    "property": {
        "produces": "property",
        "target_kinds": ("implementation", "spec"),
        "allowed_adapters": ("property", "hypothesis", "plugin"),
        "requires_negative_control": False,
        "max_claim": "bounded_property_domain",
    },
    "mutation": {
        "produces": "mutation",
        "target_kinds": ("implementation", "checker", "spec"),
        "allowed_adapters": ("semantic_mutation", "mutation", "python_mutation", "calibration", "plugin"),
        "requires_negative_control": True,
        "max_claim": "mutation_discrimination",
    },
    "mutation_matrix": {
        "produces": "mutation",
        "target_kinds": ("implementation", "checker", "spec", "model"),
        "allowed_adapters": ("semantic_mutation", "python_mutation", "mutation", "calibration", "plugin"),
        "requires_negative_control": True,
        "max_claim": "mutation_matrix_discrimination",
    },
    "calibration": {
        "produces": "calibration",
        "target_kinds": ("checker", "oracle"),
        "allowed_adapters": ("calibration", "plugin"),
        "requires_negative_control": True,
        "max_claim": "positive_negative_calibration",
    },
    "fault": {
        "produces": "fault",
        "target_kinds": ("implementation",),
        "allowed_adapters": ("fault", "plugin"),
        "requires_negative_control": False,
        "max_claim": "fault_injection_prefix",
    },
    "stateful": {
        "produces": "stateful",
        "target_kinds": ("implementation",),
        "allowed_adapters": ("stateful", "hypothesis", "plugin"),
        "requires_negative_control": False,
        "max_claim": "stateful_transition_prefix",
    },
    "trace": {
        "produces": "trace",
        "target_kinds": ("implementation",),
        "allowed_adapters": ("fault", "stateful", "plugin"),
        "requires_negative_control": False,
        "max_claim": "observed_execution_trace",
    },
    "schedule": {
        "produces": "fault",
        "target_kinds": ("implementation",),
        "allowed_adapters": ("fault", "stateful", "plugin"),
        "requires_negative_control": False,
        "max_claim": "controlled_schedule_prefix",
    },
    "metamorphic": {
        "produces": "metamorphic",
        "target_kinds": ("implementation",),
        "allowed_adapters": ("metamorphic", "plugin"),
        "requires_negative_control": False,
        "max_claim": "metamorphic_relation_domain",
    },
    "differential": {
        "produces": "alignment",
        "target_kinds": ("implementation",),
        "allowed_adapters": ("differential", "alignment", "plugin"),
        "requires_negative_control": False,
        "max_claim": "differential_cases",
    },
    "browser": {
        "produces": "example",
        "target_kinds": ("implementation", "artifact"),
        "allowed_adapters": ("browser", "journey", "plugin"),
        "requires_negative_control": False,
        "max_claim": "browser_dom_layout_audit",
    },
    "journey": {
        "produces": "stateful",
        "target_kinds": ("implementation",),
        "allowed_adapters": ("journey", "browser", "plugin"),
        "requires_negative_control": False,
        "max_claim": "browser_user_journey",
    },
    "visual": {
        "produces": "example",
        "target_kinds": ("artifact",),
        "allowed_adapters": ("visual", "browser", "plugin"),
        "requires_negative_control": False,
        "max_claim": "pixel_baseline_comparison",
    },
    "examples": {
        "produces": "example",
        "target_kinds": ("implementation",),
        "allowed_adapters": ("command", "junit", "plugin", "golden", "regression", "hypothesis", "property"),
        "requires_negative_control": False,
        "max_claim": "executed_examples",
    },
    "example": {
        "produces": "example",
        "target_kinds": ("implementation",),
        "allowed_adapters": ("command", "junit", "plugin", "golden", "regression"),
        "requires_negative_control": False,
        "max_claim": "executed_examples",
    },
    "unit": {
        "produces": "execution",
        "target_kinds": ("implementation",),
        "allowed_adapters": ("command", "junit", "plugin", "regression"),
        "requires_negative_control": False,
        "max_claim": "executed_unit_suite",
    },
    "command": {
        "produces": "execution",
        "target_kinds": ("implementation", "artifact"),
        "allowed_adapters": ("command", "junit", "plugin", "regression"),
        "requires_negative_control": False,
        "max_claim": "command_execution_exit_zero",
    },
    "verify": {
        "produces": "execution",
        "target_kinds": ("implementation", "artifact"),
        "allowed_adapters": tuple(
            k
            for k in (
                "command",
                "junit",
                "plugin",
                "property",
                "hypothesis",
                "stateful",
                "fault",
                "alignment",
                "golden",
                "regression",
                "calibration",
                "mutation",
                "python_mutation",
                "semantic_mutation",
                "history",
                "custom",
                "metamorphic",
                "differential",
                "visual",
                "browser",
                "journey",
                "lean",
                "tlc",
                "z3",
            )
        ),
        "requires_negative_control": False,
        "max_claim": "general_verification_check",
    },
    "plugin": {
        "produces": "execution",
        "target_kinds": ("implementation", "artifact"),
        "allowed_adapters": ("plugin",),
        "requires_negative_control": False,
        "max_claim": "plugin_check_execution",
    },
    "boundary": {
        "produces": "example",
        "target_kinds": ("implementation",),
        "allowed_adapters": ("property", "hypothesis", "calibration", "plugin"),
        "requires_negative_control": False,
        "max_claim": "boundary_case_examples",
    },
    "conservation": {
        "produces": "property",
        "target_kinds": ("implementation",),
        "allowed_adapters": ("property", "hypothesis", "alignment", "plugin"),
        "requires_negative_control": False,
        "max_claim": "conservation_examples_or_property",
    },
    "idempotency": {
        "produces": "stateful",
        "target_kinds": ("implementation",),
        "allowed_adapters": ("fault", "stateful", "alignment", "property", "plugin"),
        "requires_negative_control": False,
        "max_claim": "idempotency_prefix",
    },
    "sqlite": {
        "produces": "trace",
        "target_kinds": ("implementation",),
        "allowed_adapters": ("fault", "stateful", "plugin"),
        "requires_negative_control": False,
        "max_claim": "sqlite_persistence_check",
    },
    "observer": {
        "produces": "trace",
        "target_kinds": ("implementation", "checker"),
        "allowed_adapters": ("fault", "calibration", "plugin"),
        "requires_negative_control": False,
        "max_claim": "observer_seam_witness",
    },
    "schema": {
        "produces": "example",
        "target_kinds": ("spec", "policy", "artifact"),
        "allowed_adapters": ("json_parity", "command", "plugin", "calibration"),
        "requires_negative_control": False,
        "max_claim": "schema_validation",
    },
    "links_schema": {
        "produces": "example",
        "target_kinds": ("artifact",),
        "allowed_adapters": ("command", "plugin", "json_parity"),
        "requires_negative_control": False,
        "max_claim": "doc_links_and_schema",
    },
    "review": {
        "produces": "review",
        "target_kinds": ("spec", "implementation", "policy"),
        "allowed_adapters": ("plugin", "calibration"),
        "requires_negative_control": False,
        "max_claim": "human_or_structured_review",
    },
    "approval": {
        "produces": "approval",
        "target_kinds": ("spec", "policy"),
        "allowed_adapters": ("plugin",),
        "requires_negative_control": False,
        "max_claim": "independent_approval_record",
    },
    "full_verify": {
        "produces": "execution",
        "target_kinds": ("implementation", "policy"),
        "allowed_adapters": (
            "command",
            "junit",
            "plugin",
            "property",
            "hypothesis",
            "stateful",
            "fault",
            "alignment",
            "calibration",
            "python_mutation",
            "mutation",
            "regression",
        ),
        "requires_negative_control": False,
        "max_claim": "full_scope_verification",
    },
    "integration": {
        "produces": "execution",
        "target_kinds": ("implementation",),
        "allowed_adapters": ("command", "junit", "plugin", "regression"),
        "requires_negative_control": False,
        "max_claim": "executed_integration_suite",
    },
    "regression": {
        "produces": "example",
        "target_kinds": ("implementation",),
        "allowed_adapters": ("regression", "command", "junit", "plugin"),
        "requires_negative_control": False,
        "max_claim": "executed_regressions",
    },
    "negative": {
        "produces": "example",
        "target_kinds": ("implementation",),
        "allowed_adapters": ("command", "junit", "calibration", "plugin"),
        "requires_negative_control": False,
        "max_claim": "negative_input_rejection",
    },
    "concurrency": {
        "produces": "fault",
        "target_kinds": ("implementation",),
        "allowed_adapters": ("fault", "schedule", "stateful", "plugin"),
        "requires_negative_control": False,
        "max_claim": "bounded_concurrent_contention",
    },
    "bounded_stress": {
        "produces": "fault",
        "target_kinds": ("implementation",),
        "allowed_adapters": ("fault", "schedule", "stateful", "plugin"),
        "requires_negative_control": False,
        "max_claim": "bounded_stress_invariants",
    },
    "fault_injection": {
        "produces": "fault",
        "target_kinds": ("implementation",),
        "allowed_adapters": ("fault", "plugin"),
        "requires_negative_control": False,
        "max_claim": "fault_injection_prefix",
    },
    "retry": {
        "produces": "fault",
        "target_kinds": ("implementation",),
        "allowed_adapters": ("fault", "stateful", "plugin"),
        "requires_negative_control": False,
        "max_claim": "retry_idempotency_prefix",
    },
    "crash_recovery": {
        "produces": "fault",
        "target_kinds": ("implementation",),
        "allowed_adapters": ("fault", "stateful", "plugin"),
        "requires_negative_control": False,
        "max_claim": "crash_recovery_persistence",
    },
    "access_matrix": {
        "produces": "example",
        "target_kinds": ("implementation",),
        "allowed_adapters": ("stateful", "fault", "plugin", "command"),
        "requires_negative_control": False,
        "max_claim": "access_control_matrix",
    },
    "negative_control": {
        "produces": "calibration",
        "target_kinds": ("checker", "oracle"),
        "allowed_adapters": ("calibration", "mutation", "python_mutation", "plugin"),
        "requires_negative_control": True,
        "max_claim": "negative_control_discrimination",
    },
    "browser_e2e": {
        "produces": "stateful",
        "target_kinds": ("implementation",),
        "allowed_adapters": ("browser", "journey", "plugin"),
        "requires_negative_control": False,
        "max_claim": "browser_e2e_journey",
    },
    "accessibility": {
        "produces": "example",
        "target_kinds": ("implementation", "artifact"),
        "allowed_adapters": ("browser", "journey", "plugin"),
        "requires_negative_control": False,
        "max_claim": "browser_accessibility_audit",
    },
    "spec_review": {
        "produces": "review",
        "target_kinds": ("spec", "policy"),
        "allowed_adapters": ("review", "plugin"),
        "requires_negative_control": False,
        "max_claim": "independent_spec_review",
    },
    "code_review": {
        "produces": "review",
        "target_kinds": ("implementation",),
        "allowed_adapters": ("review", "plugin"),
        "requires_negative_control": False,
        "max_claim": "independent_code_review",
    },
    "adversarial_review": {
        "produces": "review",
        "target_kinds": ("spec", "implementation", "policy"),
        "allowed_adapters": ("review", "plugin"),
        "requires_negative_control": False,
        "max_claim": "independent_adversarial_review",
    },
}


def canonical_obligation_id(oid: str) -> str:
    return OBLIGATION_ALIASES.get(oid, oid)


def split_method_tokens(method: str) -> list[str]:
    return [t for t in re.split(r"[+,/|\s]+", str(method or "").strip().lower()) if t]


def merge_method_strings(*methods: str) -> str:
    """Monotonically combine method strings, preserving unique tokens in deterministic order."""
    ordered: list[str] = []
    for m in methods:
        for tok in split_method_tokens(m):
            if tok not in ordered:
                ordered.append(tok)
    return "+".join(ordered) if ordered else "verify"


def is_formal_method_token(token: str) -> bool:
    return token in ("lean", "theorem_proving", "tlc", "model_checking", "model_replay", "z3", "smt")


def formal_tool_for_token(token: str) -> str | None:
    if token in ("lean", "theorem_proving"):
        return "lean"
    if token in ("tlc", "model_checking", "model_replay"):
        return "tlc"
    if token in ("z3", "smt"):
        return "z3"
    return None


def validate_plugin_evidence_for_token(
    token: str,
    ev: dict,
    *,
    trust_policy: dict | None = None,
) -> tuple[bool, str | None]:
    """Validate structured plugin evidence strictly; reject untrusted self-declared certifications."""
    details = ev.get("details")
    if not isinstance(details, dict):
        return False, "wrong_type"

    trusted_producers = set((trust_policy or {}).get("trusted_formal_producers") or [])
    allow_unverified_local = bool((trust_policy or {}).get("allow_local_formal_plugins", False))

    if token in ("lean", "theorem_proving"):
        if details.get("evidence_type") != "lean_proof_receipt":
            return False, "wrong_type"
        if details.get("certified_execution") is not True:
            return False, "untrusted"
        src_sha = details.get("source_closure_sha256")
        tr_sha = details.get("transcript_closure_sha256")
        thms = details.get("theorems_verified")
        if (
            not isinstance(src_sha, str)
            or not isinstance(tr_sha, str)
            or not _HEX64_RE.fullmatch(src_sha)
            or set(src_sha) == {"0"}
            or src_sha != tr_sha
            or not isinstance(thms, dict)
            or not thms
        ):
            return False, "malformed_evidence"
        # Reject any falsified or unverified theorem entry (e.g. {"no_theorem": false})
        for thm_val in thms.values():
            if thm_val is False:
                return False, "refuted"
            if isinstance(thm_val, dict) and thm_val.get("verified") is False:
                return False, "refuted"
            if isinstance(thm_val, str) and thm_val.lower() in ("false", "fail", "error"):
                return False, "refuted"
        # V3: plugin cannot self-declare certified_execution=True or provenance_verified=True;
        # require an explicit trusted formal producer configured in trust_policy.
        issuer = details.get("issuer")
        if not allow_unverified_local:
            has_trusted_issuer = isinstance(issuer, str) and issuer in trusted_producers
            if not has_trusted_issuer:
                return False, "untrusted"
        return True, None

    if token in ("tlc", "model_checking"):
        if details.get("evidence_type") != "tlc_model_check":
            return False, "wrong_type"
        if details.get("certified_execution") is not True or details.get("mode") != "exhaustive_bfs":
            return False, "untrusted"
        issuer = details.get("issuer")
        if not allow_unverified_local and not (isinstance(issuer, str) and issuer in trusted_producers):
            return False, "untrusted"
        return True, None

    if token in ("z3", "smt"):
        if details.get("evidence_type") not in ("z3_smt", "spec_quality"):
            return False, "wrong_type"
        if details.get("certified_execution") is not True:
            return False, "untrusted"
        issuer = details.get("issuer")
        if not allow_unverified_local and not (isinstance(issuer, str) and issuer in trusted_producers):
            return False, "untrusted"
        return True, None

    if token in ("mutation", "mutation_matrix"):
        # V3/W01/W05: plugin pretending mutation/mutation_matrix must report mutants_tested/killed,
        # never fake via witnesses, and never pass when oracle_insufficient is true.
        if ev.get("oracle_insufficient") is True or details.get("oracle_insufficient") is True:
            return False, "oracle_insufficient"
        if type(details.get("critical_survivors")) is int and details["critical_survivors"] > 0:
            return False, "oracle_insufficient"
        killed = details.get("killed")
        tested = details.get("mutants_tested") or details.get("tested")
        fp = details.get("fingerprint")
        ev_type = details.get("evidence_type")
        if ev_type in ("mutation", "mutation_matrix") or (killed is not None and tested is not None):
            if type(killed) is int and killed >= 1 and (fp is None or (isinstance(fp, str) and fp.strip())):
                return True, None
            return False, "malformed_evidence"
        return False, "wrong_type"

    if token in ("calibration", "negative_control"):
        if ev.get("oracle_insufficient") is True or details.get("oracle_insufficient") is True:
            return False, "oracle_insufficient"
        if details.get("evidence_type") in ("calibration", "negative_control") or (
            details.get("positive") is not None and details.get("negative") is not None
        ):
            return True, None
        if token == "negative_control" and type(details.get("killed")) is int and details["killed"] >= 1:
            return True, None
        return False, "wrong_type"

    if token == "refinement":
        if details.get("evidence_type") == "refinement" or "prefix_checked" in details:
            return True, None
        return False, "wrong_type"

    if token == "property":
        ev_type = details.get("evidence_type")
        if ev_type is not None and ev_type not in ("property", "hypothesis"):
            return False, "wrong_type"
        has_prop_data = (
            (type(details.get("executed_cases")) is int and details["executed_cases"] > 0)
            or bool(details.get("cases"))
            or (
                details.get("seed") is not None
                and bool(details.get("witnesses") or details.get("properties"))
            )
        )
        if has_prop_data:
            return True, None
        return False, "wrong_type"

    if token == "differential":
        if details.get("evidence_type") in ("differential", "alignment"):
            return True, None
        has_paths = (
            (details.get("reference") is not None and details.get("candidate") is not None)
            or (details.get("reference_id") is not None and details.get("candidate_id") is not None)
            or (bool(details.get("reference_hashes")) and bool(details.get("candidate_hashes")))
        )
        if has_paths and (details.get("compared") is not None or details.get("cases")):
            return True, None
        return False, "wrong_type"

    if token == "metamorphic":
        if details.get("evidence_type") == "metamorphic" or details.get("relations") or details.get("cases"):
            return True, None
        return False, "wrong_type"

    if token in ("concurrency", "bounded_stress"):
        if (
            details.get("evidence_type") in ("concurrency", "bounded_stress", "schedule", "fault")
            or details.get("workers") is not None
            or details.get("connections") is not None
            or details.get("interleavings") is not None
            or details.get("intervals") is not None
            or details.get("history") is not None
            or details.get("race_detector") is True
        ):
            return True, None
        return False, "wrong_type"

    if token in ("browser", "browser_e2e", "journey"):
        ev_type = details.get("evidence_type")
        if token == "browser" and (ev_type == "browser" or details.get("views")):
            return True, None
        if (
            ev_type in ("browser_e2e", "journey")
            or details.get("interactions") is not None
            or details.get("actions") is not None
        ):
            return True, None
        return False, "wrong_type"

    if token == "accessibility":
        if (
            details.get("evidence_type") == "accessibility"
            or details.get("violations") is not None
            or details.get("a11y") is not None
            or details.get("axe_results") is not None
        ):
            return True, None
        return False, "wrong_type"

    if token == "visual":
        if (
            details.get("evidence_type") == "visual"
            or details.get("diff_ratio") is not None
            or details.get("baseline")
        ):
            return True, None
        return False, "wrong_type"

    if token in (
        "fault",
        "fault_injection",
        "retry",
        "crash_recovery",
        "stateful",
        "trace",
        "schedule",
        "observer",
    ):
        # Require at least witnesses, trace/seams, or structured evidence_type rather than arbitrary empty plugin
        if (
            details.get("witnesses")
            or details.get("seams")
            or details.get("trace")
            or details.get("branch_witnesses")
            or details.get("fault_site")
            or details.get("evidence_type")
            in (
                "fault",
                "fault_injection",
                "retry",
                "crash_recovery",
                "stateful",
                "trace",
                "observer",
                "schedule",
            )
        ):
            return True, None
        return False, "wrong_type"

    if token in ("review", "approval", "spec_review", "code_review", "adversarial_review"):
        rev_trusted = set(
            (trust_policy or {}).get("trusted_producers")
            or (trust_policy or {}).get("trusted_formal_producers")
            or (trust_policy or {}).get("allowed_approvers")
            or []
        )
        if rev_trusted:
            prod = details.get("producer") or details.get("issuer") or details.get("approver")
            if not isinstance(prod, str) or prod not in rev_trusted:
                return False, "untrusted"
        if token in ("spec_review", "code_review", "adversarial_review"):
            if not (
                details.get("evidence_type") in ("review", "spec_review", "code_review", "adversarial_review")
                or details.get("findings") is not None
                or details.get("reviewer") is not None
                or details.get("producer") is not None
                or details.get("witnesses")
            ):
                return False, "wrong_type"
        return True, None

    if token in (
        "examples",
        "example",
        "unit",
        "integration",
        "regression",
        "boundary",
        "negative",
        "command",
        "verify",
        "plugin",
        "conservation",
        "idempotency",
        "sqlite",
        "schema",
        "links_schema",
        "full_verify",
        "access_matrix",
    ):
        if details.get("toy_command") is True and token != "command":
            return False, "toy_command_rejected"
        return True, None

    return False, "wrong_type"


def _matches_method_token(
    token: str,
    ev: dict,
    *,
    trust_policy: dict | None = None,
    check_config: dict | None = None,
) -> tuple[bool, str | None]:
    """Evaluate whether a single Evidence check satisfies a method token under M1 rules."""
    if not isinstance(ev, dict):
        return False, "malformed_evidence"
    ev_kind = str(ev.get("kind", "unknown"))
    if token.startswith("custom:"):
        import os

        details = ev.get("details") or {}
        checker = (check_config or {}).get("declaration", {}).get("independent_checker")
        if (
            ev_kind != "custom"
            or not checker
            or details.get("checker") != checker
            or checker not in (trust_policy or {}).get("trusted_verifiers", [])
            or checker in (trust_policy or {}).get("revoked_ids", [])
            or details.get("verifier_digest") in (trust_policy or {}).get("revoked_digests", [])
            or not details.get("verifier_digest")
            or details["verifier_digest"]
            not in os.environ.get("INDRALOOM_TRUSTED_CHECKER_SHA256", "").split(",")
            or details.get("recognized") is not True
            or details.get("method") != token
            or (check_config or {}).get("method") != token
        ):
            return False, "unsupported_evidence"
        return True, None
    spec = METHOD_REGISTRY.get(token)
    if spec is None:
        return False, "unknown"
    if ev_kind not in spec["allowed_adapters"]:
        return False, "wrong_type"

    if token != "command" and ev_kind == "command":
        if is_toy_command_check(ev) or is_toy_command_check(check_config):
            return False, "toy_command_rejected"

    if token == "model_replay":
        details = ev.get("details")
        if not (
            isinstance(details, dict)
            and details.get("coverage_scope") == "model_and_code"
            and details.get("closes_implementation_obligation") is True
            and details.get("status") == "pass"
            and details.get("actions_covered")
            and type(details.get("steps_checked")) is int
            and details["steps_checked"] > 0
            and re.fullmatch(r"sha256:[0-9a-f]{64}", str(details.get("model_digest")))
            and (check_config is None or (check_config.get("replay") and check_config.get("replay_argv")))
        ):
            return False, "model_only"
        return True, None

    if ev_kind == "lean" and token in ("lean", "theorem_proving"):
        details = ev.get("details")
        if isinstance(details, dict):
            thms = details.get("theorems_verified")
            if thms is not None and (not isinstance(thms, dict) or not thms):
                return False, "malformed_evidence"
            if isinstance(thms, dict) and any(
                v is False or (isinstance(v, dict) and v.get("verified") is False) for v in thms.values()
            ):
                return False, "refuted"
        return True, None

    if token in ("mutation", "mutation_matrix", "calibration", "negative_control"):
        details = ev.get("details") if isinstance(ev.get("details"), dict) else {}
        if (
            ev.get("oracle_insufficient") is True
            or details.get("oracle_insufficient") is True
            or (type(details.get("critical_survivors")) is int and details["critical_survivors"] > 0)
        ):
            return False, "oracle_insufficient"

    if ev_kind == "plugin" and token != "plugin":
        return validate_plugin_evidence_for_token(token, ev, trust_policy=trust_policy)

    return True, None


def _candidate_rejections(
    token: str,
    ev: dict,
    context: dict,
    trust_policy: dict | None,
    check_config: dict | None,
) -> list[str]:
    ok, reason = _matches_method_token(token, ev, trust_policy=trust_policy, check_config=check_config)
    if not ok:
        return [reason or "wrong_type"]
    return validate_runner_provenance(
        token,
        ev,
        expected_subject=context.get("subject_digest"),
        expected_policy=context.get("policy_digest"),
        check_config=check_config,
        require_full_provenance=bool(context.get("require_strict_provenance")),
        trust_policy=trust_policy,
    )["reasons"]


def check_satisfies_method_token(
    token: str,
    ev: dict,
    *,
    trust_policy: dict | None = None,
    check_config: dict | None = None,
) -> tuple[bool, str | None]:
    reasons = _candidate_rejections(token, ev, {}, trust_policy, check_config)
    return (False, reasons[0]) if reasons else (True, None)


def compile_requirements(
    obligation: dict,
    registry: dict[str, dict[str, Any]] | None = None,
    policy: dict | None = None,
) -> dict:
    """Compile an obligation into a finite, typed all_of/any_of requirement AST."""
    reg = registry if registry is not None else METHOD_REGISTRY
    oid = str(obligation.get("id", "UNKNOWN"))
    req_spec = obligation.get("requirements_tree")

    def _compile_node(node: object, seen_nodes: set[int]) -> dict:
        nid = id(node)
        if nid in seen_nodes:
            raise ValueError(f"{oid}: cyclic requirement node")
        next_seen = seen_nodes | {nid}

        if isinstance(node, str):
            tok = node.strip().lower()
            key = "custom" if tok.startswith("custom:") else tok
            if key not in reg:
                return {"kind": "unknown_method", "method": tok, "obligation_id": oid}
            meta = reg[key]
            return {
                "kind": "leaf",
                "method": tok,
                "evidence_type": meta["produces"],
                "target_kinds": list(meta["target_kinds"]),
                "allowed_adapters": list(meta["allowed_adapters"]),
                "requires_negative_control": bool(meta["requires_negative_control"]),
                "max_claim": meta["max_claim"],
            }

        if not isinstance(node, dict):
            raise ValueError(f"{oid}: requirement node must be string or dict")
        if "all_of" in node:
            children = node["all_of"]
            if not isinstance(children, list) or not children:
                raise ValueError(f"{oid}: empty all_of branch is forbidden")
            return {"kind": "all_of", "children": [_compile_node(c, next_seen) for c in children]}
        if "any_of" in node:
            children = node["any_of"]
            if not isinstance(children, list) or not children:
                raise ValueError(f"{oid}: empty any_of branch is forbidden")
            if not bool(node.get("approved_alternative", False)) and len(children) > 1:
                raise ValueError(
                    f"{oid}: any_of alternatives must be pre-approved (approved_alternative=true)"
                )
            return {"kind": "any_of", "children": [_compile_node(c, next_seen) for c in children]}
        if "method" in node:
            return _compile_node(str(node["method"]), seen_nodes)
        raise ValueError(f"{oid}: unsupported requirement node keys {sorted(node)}")

    if req_spec is not None:
        tree = _compile_node(req_spec, set())
    else:
        tokens = split_method_tokens(str(obligation.get("method", "verify")))
        if not tokens:
            raise ValueError(f"{oid}: empty method")
        leaves = [_compile_node(tok, set()) for tok in tokens]
        tree = leaves[0] if len(leaves) == 1 else {"kind": "all_of", "children": leaves}

    return {
        "schema": "indraloom.assurance.requirement_tree/v1",
        "obligation_id": oid,
        "invariant_id": obligation.get("invariant_id"),
        "requirement_id": obligation.get("requirement_id"),
        "policy_mode": (policy or {}).get("mode", "enforce"),
        "tree": tree,
    }


def _evidence_digest_ref(ev: dict) -> str:
    payload = {
        "id": ev.get("id"),
        "kind": ev.get("kind"),
        "plan": ev.get("plan"),
        "status": ev.get("status"),
        "count": ev.get("count"),
    }
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, allow_nan=False, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def satisfies(
    requirement: dict,
    evidence: dict[str, dict] | list[dict],
    context: dict,
    *,
    trust_policy: dict | None = None,
    plan_digest: str | None = None,
    min_count: int = 1,
    required_checks: list[str] | None = None,
    profile: str | None = None,
    formal_tool_available_fn: Callable[[str], bool] | None = None,
    checks_config: dict[str, dict] | None = None,
) -> dict:
    """Evaluate typed satisfies(requirement, evidence, context) returning per-node reasons and refs."""
    if isinstance(evidence, list):
        ev_list = [e for e in evidence if isinstance(e, dict) and isinstance(e.get("id"), str)]
    elif isinstance(evidence, dict):
        ev_list = [e for e in evidence.values() if isinstance(e, dict) and isinstance(e.get("id"), str)]
    else:
        ev_list = []

    ev_by_id = {str(e["id"]): e for e in ev_list}
    if required_checks is not None:
        allowed_cids = set(required_checks)
        scoped_ev = [e for e in ev_list if e.get("id") in allowed_cids]
    else:
        scoped_ev = list(ev_list)

    tree = requirement["tree"] if "tree" in requirement else requirement
    target_plan = plan_digest if plan_digest is not None else context.get("plan_digest")
    eff_profile = profile if profile is not None else str(context.get("profile", "project"))
    considered_refs: list[dict] = []
    rejected_refs: list[dict] = []
    missing_reasons: list[str] = []
    check_diagnostics: list[str] = []
    unverified_tools: set[str] = set()
    passing_ev_ids: list[str] = []
    observed_witnesses: set[str] = set()
    provenance_levels: dict[str, str] = {}

    def _collect_req_neg(node: dict) -> bool:
        nk = node.get("kind")
        if nk == "leaf":
            return bool(node.get("requires_negative_control", False))
        return any(_collect_req_neg(ch) for ch in node.get("children", []))

    requires_negative_control = _collect_req_neg(tree)

    # Check per-ID status when required_checks are explicitly enumerated.
    if required_checks is not None:
        for cid in required_checks:
            ev = ev_by_id.get(cid)
            if ev is None:
                check_diagnostics.append(f"missing_check:{cid}")
                continue
            if target_plan is not None and ev.get("plan") != target_plan:
                check_diagnostics.append(f"stale_check:{cid}")
                continue
            ev_count = ev.get("count")
            count_ok = type(ev_count) is int and ev_count >= min_count
            if ev.get("status") == "fail":
                check_diagnostics.append(f"failed_check:{cid}")
            elif ev.get("status") != "pass" or not count_ok:
                ev_kind = str(ev.get("kind", "unknown"))
                if (
                    eff_profile == "portable"
                    and ev.get("status") == "inconclusive"
                    and ev_kind in ("lean", "tlc", "z3")
                    and formal_tool_available_fn is not None
                    and not formal_tool_available_fn(ev_kind)
                ):
                    unverified_tools.add(ev_kind)
                    check_diagnostics.append(f"portable_missing_formal_tool:{ev_kind}")
                else:
                    check_diagnostics.append(f"inconclusive_check:{cid}")

    # Any verified counterexample ("refuted") on the obligation always causes overall fail.
    refuted_ids = [
        str(e.get("id"))
        for e in scoped_ev
        if e.get("status") == "fail" and (target_plan is None or e.get("plan") == target_plan)
    ]

    def _eval_node(node: dict) -> tuple[str, list[str], dict]:
        nkind = node["kind"]
        if nkind == "unknown_method":
            reason = f"unknown_method_token:{node['method']}"
            missing_reasons.append(reason)
            return (
                "inconclusive",
                [reason],
                {"kind": nkind, "method": node["method"], "status": "inconclusive", "reasons": [reason]},
            )

        if nkind == "all_of":
            child_res = [_eval_node(ch) for ch in node["children"]]
            reasons = [r for _, rs, _ in child_res for r in rs]
            statuses = [s for s, _, _ in child_res]
            verdict = (
                "fail" if "fail" in statuses else ("inconclusive" if "inconclusive" in statuses else "pass")
            )
            return (
                verdict,
                reasons,
                {"kind": "all_of", "status": verdict, "children": [d for _, _, d in child_res]},
            )

        if nkind == "any_of":
            child_res = [_eval_node(ch) for ch in node["children"]]
            reasons = [r for _, rs, _ in child_res for r in rs]
            statuses = [s for s, _, _ in child_res]
            if refuted_ids:
                return (
                    "fail",
                    reasons,
                    {"kind": "any_of", "status": "fail", "children": [d for _, _, d in child_res]},
                )
            if "pass" in statuses:
                return (
                    "pass",
                    [],
                    {"kind": "any_of", "status": "pass", "children": [d for _, _, d in child_res]},
                )
            verdict = "fail" if "fail" in statuses else "inconclusive"
            return (
                verdict,
                reasons,
                {"kind": "any_of", "status": verdict, "children": [d for _, _, d in child_res]},
            )

        tok = node["method"]
        if not scoped_ev:
            formal_tool = formal_tool_for_token(tok)
            if (
                eff_profile == "portable"
                and formal_tool is not None
                and formal_tool_available_fn is not None
                and not formal_tool_available_fn(formal_tool)
            ):
                unverified_tools.add(formal_tool)
                r_port = f"portable_missing_formal_tool:{formal_tool}"
                return (
                    "pass",
                    [r_port],
                    {
                        "kind": "leaf",
                        "method": tok,
                        "status": "not_verified_missing_tool",
                        "reasons": [r_port],
                    },
                )
            missing_reasons.append("missing")
            return (
                "inconclusive",
                ["missing"],
                {"kind": "leaf", "method": tok, "status": "inconclusive", "reasons": ["missing"]},
            )

        seen_subject_ids: set[str] = set()
        leaf_reasons: list[str] = []
        mismatch_subreasons: list[str] = []
        passing_any = False
        passing_candidates: list[dict] = []
        for ev in scoped_ev:
            eid = str(ev["id"])
            chk_cfg = checks_config.get(eid) if isinstance(checks_config, dict) else None
            prov_level = classify_provenance_level(ev, token=tok, check_config=chk_cfg)
            ref = {
                "id": eid,
                "kind": ev.get("kind"),
                "digest": _evidence_digest_ref(ev),
                "provenance_level": prov_level,
            }
            considered_refs.append(ref)
            if ev.get("status") == "fail":
                det = ev.get("details") if isinstance(ev.get("details"), dict) else {}
                fail_rc = (
                    "oracle_insufficient"
                    if (ev.get("oracle_insufficient") is True or det.get("oracle_insufficient") is True)
                    else "refuted"
                )
                leaf_reasons.append(fail_rc)
                rejected_refs.append({**ref, "reason": fail_rc})
                return (
                    "fail",
                    [fail_rc],
                    {"kind": "leaf", "method": tok, "status": "fail", "reasons": [fail_rc]},
                )
            if target_plan is not None and ev.get("plan") != target_plan:
                leaf_reasons.append("stale")
                rejected_refs.append({**ref, "reason": "stale"})
                continue
            if ev.get("status") != "pass" or type(ev.get("count")) is not int or ev["count"] < min_count:
                leaf_reasons.append("insufficient_scope")
                rejected_refs.append({**ref, "reason": "insufficient_scope"})
                continue
            subj = context.get("subject")
            ev_subj = ev.get("subject")
            if subj is not None and ev_subj is not None and ev_subj != subj:
                leaf_reasons.append("conflict")
                rejected_refs.append({**ref, "reason": "conflict"})
                continue
            seen_subject_ids.add(str(ev_subj or subj or "default"))
            passing_candidates.append(ev)
            rejected = _candidate_rejections(tok, ev, context, trust_policy, chk_cfg)
            if rejected:
                leaf_reasons.extend(rejected)
                mismatch_subreasons.extend(r for r in rejected if r != "wrong_type")
                rejected_refs.append({**ref, "reason": rejected[0]})
                continue
            passing_any = True
            provenance_levels.setdefault(eid, prov_level)
            if eid not in passing_ev_ids:
                passing_ev_ids.append(eid)
                det = ev.get("details")
                if isinstance(det, dict) and isinstance(det.get("witnesses"), list):
                    observed_witnesses.update(w for w in det["witnesses"] if isinstance(w, str))

        if len(seen_subject_ids) > 1:
            return (
                "inconclusive",
                ["conflict"],
                {"kind": "leaf", "method": tok, "status": "inconclusive", "reasons": ["conflict"]},
            )
        if passing_any and not refuted_ids:
            return "pass", [], {"kind": "leaf", "method": tok, "status": "pass", "reasons": []}

        formal_tool = formal_tool_for_token(tok)
        if (
            eff_profile == "portable"
            and not any(r.startswith("method_evidence_mismatch:") for r in leaf_reasons)
            and formal_tool is not None
            and formal_tool_available_fn is not None
            and not formal_tool_available_fn(formal_tool)
        ):
            unverified_tools.add(formal_tool)
            r_port = f"portable_missing_formal_tool:{formal_tool}"
            return (
                "pass",
                [r_port],
                {"kind": "leaf", "method": tok, "status": "not_verified_missing_tool", "reasons": [r_port]},
            )

        if passing_candidates and any(
            r in ("wrong_type", "untrusted", "toy_command_rejected")
            or r.startswith("method_evidence_mismatch:")
            for r in leaf_reasons
        ):
            got_kinds = ",".join(str(ev.get("kind", "unknown")) for ev in passing_candidates)
            check_diagnostics.append(f"method_evidence_mismatch:{tok}:{got_kinds}")
            for sub in mismatch_subreasons:
                if sub not in check_diagnostics:
                    check_diagnostics.append(sub)
        final_reasons = sorted(set(leaf_reasons or ["missing"]))
        missing_reasons.extend(final_reasons)
        return (
            "inconclusive",
            final_reasons,
            {"kind": "leaf", "method": tok, "status": "inconclusive", "reasons": final_reasons},
        )

    verdict, reasons, tree_report = _eval_node(tree)
    if refuted_ids and verdict != "fail":
        verdict = "fail"
        reasons = sorted(set([*reasons, "refuted"]))
    # If required_checks had missing/stale/inconclusive non-portable checks and tree is not an already-satisfied any_of,
    # ensure verdict reflects the unmet check diagnostics.
    if required_checks is not None and tree.get("kind") != "any_of":
        blocking_diags = [
            d
            for d in check_diagnostics
            if d.startswith(("missing_check:", "stale_check:", "failed_check:", "inconclusive_check:"))
        ]
        if any(d.startswith("failed_check:") for d in blocking_diags) and verdict != "fail":
            verdict = "fail"
        elif blocking_diags and verdict == "pass":
            verdict = "inconclusive"

    return {
        "verdict": verdict,
        "reason_codes": sorted(set(reasons)),
        "check_diagnostics": check_diagnostics,
        "considered_refs": considered_refs,
        "rejected_refs": rejected_refs,
        "missing_reasons": sorted(set(missing_reasons)),
        "unverified_tools": sorted(unverified_tools),
        "passing_check_ids": passing_ev_ids,
        "observed_witnesses": sorted(observed_witnesses),
        "provenance_levels": provenance_levels,
        "provenance_summary": sorted(set(provenance_levels.values())),
        "requires_negative_control": requires_negative_control,
        "node_report": tree_report,
    }


def merge_obligations_monotone(
    manifest_obligations: list[dict],
    assessed_obligations: list[dict],
) -> tuple[list[dict], list[dict], list[str]]:
    """Merge manifest and assessed obligations monotonically without dropping methods via covers or ID collisions.

    Returns (compiled_obligations, merge_conflicts, unbound_required_obligations).
    """
    assessed_by_canon: dict[str, dict] = {}
    for ao in assessed_obligations:
        raw_oid = str(ao["id"])
        canon_oid = canonical_obligation_id(raw_oid)
        if canon_oid not in assessed_by_canon:
            assessed_by_canon[canon_oid] = {
                **ao,
                "id": canon_oid,
                "aliases": [raw_oid] if raw_oid != canon_oid else [],
                "source_refs": _dedupe_source_refs(ao.get("source_refs")),
            }
        else:
            existing = assessed_by_canon[canon_oid]
            existing["method"] = merge_method_strings(existing.get("method", ""), ao.get("method", ""))
            existing["required"] = bool(existing.get("required", True) or ao.get("required", True))
            existing["rules"] = list(dict.fromkeys([*existing.get("rules", []), *ao.get("rules", [])]))
            existing["reasons"] = list(dict.fromkeys([*existing.get("reasons", []), *ao.get("reasons", [])]))
            existing["source_refs"] = _dedupe_source_refs(
                [*existing.get("source_refs", []), *(ao.get("source_refs") or [])]
            )
            if raw_oid != canon_oid and raw_oid not in existing["aliases"]:
                existing["aliases"].append(raw_oid)

    compiled: list[dict] = []
    conflicts: list[dict] = []
    bound_assessed_canons: set[str] = set()
    seen_manifest_ids: set[str] = set()

    for mo in manifest_obligations:
        raw_oid = str(mo["id"])
        canon_oid = canonical_obligation_id(raw_oid)
        seen_manifest_ids.add(raw_oid)
        seen_manifest_ids.add(canon_oid)

        entry = {
            k: mo[k]
            for k in (
                "id",
                "invariant_id",
                "requirement_id",
                "method",
                "scope",
                "checks",
                "witnesses",
                "negative_controls",
                "covers",
                "min_count",
                "critical",
                "requirements_tree",
                "waiver",
                "source_refs",
            )
            if k in mo
        }
        entry["source"] = "manifest"
        entry["required"] = bool(mo.get("critical", True))
        merged_methods = [str(mo.get("method", "verify"))]
        merged_rules: list[str] = []
        merged_reasons: list[str] = []
        merged_covers: list[str] = []
        merged_refs: list[dict] = list(mo.get("source_refs") or [])

        # Collect assessed obligations referenced by either ID collision (canonical) or explicit `covers`
        targets: list[str] = []
        if canon_oid in assessed_by_canon:
            targets.append(canon_oid)
        for cov_id in mo.get("covers", []):
            cov_canon = canonical_obligation_id(str(cov_id))
            merged_covers.append(str(cov_id))
            if cov_canon in assessed_by_canon:
                targets.append(cov_canon)
            elif str(cov_id).startswith("OBL-"):
                # Canonical built-in assessed token even if dynamically inactive: never weaken declared alias
                if cov_canon == "OBL-LEAN-PROOF":
                    merged_methods.append("lean")
                elif cov_canon == "OBL-TLC-MODEL":
                    merged_methods.append("tlc")
                elif cov_canon == "OBL-Z3-SMT":
                    merged_methods.append("z3")
                elif cov_canon == "OBL-EFFECT-SAFETY":
                    merged_methods.append("fault+stateful+calibration")
                elif cov_canon == "OBL-LOGIC-CORE":
                    merged_methods.append("examples+property+mutation")
                elif cov_canon == "OBL-UI-JOURNEY":
                    merged_methods.append("browser+journey")
                elif cov_canon == "OBL-CONCURRENCY":
                    merged_methods.append("schedule+stateful+fault")
                elif cov_canon == "OBL-VERIFIER-CHALLENGE":
                    merged_methods.append("calibration+mutation_matrix")
                elif cov_canon == "OBL-IDEMPOTENCY-FAULT":
                    merged_methods.append("fault+idempotency+trace")

        for tgt in dict.fromkeys(targets):
            ao = assessed_by_canon[tgt]
            bound_assessed_canons.add(tgt)
            merged_methods.append(str(ao.get("method", "")))
            merged_rules.extend(ao.get("rules", []))
            merged_reasons.extend(ao.get("reasons", []))
            merged_refs.extend(ao.get("source_refs") or [])
            if ao.get("required", True):
                entry["required"] = True
                entry["critical"] = True
            if ao.get("scope") == "full" or tgt == "OBL-ESCALATE-FULL-REVIEW":
                entry["scope"] = "full"

        entry["method"] = merge_method_strings(*merged_methods)
        if merged_rules:
            entry["rules"] = list(dict.fromkeys(merged_rules))
        if merged_reasons:
            entry["reasons"] = list(dict.fromkeys(merged_reasons))
        if merged_refs:
            entry["source_refs"] = _dedupe_source_refs(merged_refs)
        if targets:
            entry["merged_assessed_obligations"] = list(dict.fromkeys(targets))
        if "waiver" in entry:
            conflicts.append(
                {
                    "id": raw_oid,
                    "reason": "waiver_does_not_convert_to_technical_pass",
                }
            )
        compiled.append(entry)

    for canon_oid, ao in assessed_by_canon.items():
        if canon_oid in bound_assessed_canons or canon_oid in seen_manifest_ids:
            continue
        rules = list(ao.get("rules", []))
        reasons = list(ao.get("reasons", []))
        compiled_entry = {
            "id": canon_oid,
            "domain": ao.get("domain", ""),
            "method": ao.get("method", ""),
            "rule_version": ao.get("rule_version", ""),
            "rules": rules,
            "reasons": reasons,
            "rule_id": rules[0] if rules else str(ao.get("rule_id", "")),
            "reason": "; ".join(reasons) if reasons else str(ao.get("reason", "")),
            "required": bool(ao.get("required", True)),
            "checks": [],
            "source": "assessed",
        }
        if ao.get("source_refs"):
            compiled_entry["source_refs"] = _dedupe_source_refs(ao.get("source_refs"))
        compiled.append(compiled_entry)

    unbound_required = sorted(o["id"] for o in compiled if o.get("required", True) and not o.get("checks"))
    return compiled, conflicts, unbound_required


EXECUTION_MODES = ("demo_readonly", "api_only", "ui_journey")

_UI_MODE_TOKENS = frozenset(
    {
        "ui",
        "browser",
        "frontend",
        "html",
        "dom",
        "page",
        "button",
        "click",
        "form",
        "screen",
        "dashboard",
        "console",
        "playwright",
        "journey",
        "viewport",
        "a11y",
    }
)
_READONLY_MODE_TOKENS = frozenset(
    {
        "demo_readonly",
        "readonly",
        "read-only",
        "read_only",
        "preview_only",
        "dry-run",
        "dry_run",
        "static_demo",
    }
)

_LIFECYCLE_CONCEPT_RULES: tuple[dict[str, Any], ...] = (
    {
        "concept": "auction_lifecycle",
        "triggers": frozenset({"bid", "auction", "outbid", "bidding", "anti_sniping", "reserve_price"}),
        "complementary": ("bid", "reject", "close", "winner", "settlement"),
        "synonyms": {
            "bid": {"bid", "place_bid", "submit_bid", "create_bid"},
            "reject": {"reject", "reject_bid", "outbid", "invalid_bid", "below_min_bid", "reject_invalid"},
            "close": {"close", "close_auction", "end_auction", "expire", "timeout"},
            "winner": {"winner", "select_winner", "award", "determine_winner", "leader"},
            "settlement": {"settlement", "settle", "capture", "release_hold", "payout", "finalize"},
        },
        "universal": ("success", "reject", "timeout", "cancel"),
        "observables": ("high_bid", "leader", "auction_status", "holds", "settlement_ledger"),
    },
    {
        "concept": "queue_reservation_lifecycle",
        "triggers": frozenset({"enqueue", "queue", "reserve", "reservation", "capacity", "fifo", "slot"}),
        "complementary": ("enqueue", "reject_full", "cancel", "expire", "replay"),
        "synonyms": {
            "enqueue": {"enqueue", "reserve", "acquire", "create", "push"},
            "reject_full": {"reject_full", "reject", "over_limit_reject", "full", "overflow", "conflict"},
            "cancel": {"cancel", "release", "revoke", "dequeue", "remove"},
            "expire": {"expire", "expire_due", "timeout", "ttl_expire", "evict"},
            "replay": {"replay", "retry", "idempotent", "idempotency"},
        },
        "universal": ("success", "reject", "timeout", "cancel", "retry"),
        "observables": ("active_count", "capacity", "item_status", "expiry_timestamp"),
    },
    {
        "concept": "order_escrow_lifecycle",
        "triggers": frozenset(
            {"order", "checkout", "escrow", "purchase", "payment", "payout", "deliver", "ship"}
        ),
        "complementary": ("create_order", "reject", "cancel_or_refund", "settle_or_release"),
        "synonyms": {
            "create_order": {"create_order", "checkout", "pay", "create", "order", "submit_order"},
            "reject": {"reject", "insufficient_funds", "invalid_order", "forbidden", "not_shipped"},
            "cancel_or_refund": {"cancel", "refund", "rollback", "dispute", "resolve_refund"},
            "settle_or_release": {
                "release",
                "settle",
                "settlement",
                "complete",
                "confirm_delivery",
                "payout",
                "fulfill",
            },
        },
        "universal": ("success", "reject", "cancel", "retry"),
        "observables": ("order_status", "payment_state", "ledger_balance", "fee_amount"),
    },
    {
        "concept": "dispute_lifecycle",
        "triggers": frozenset({"dispute", "chargeback", "arbitration", "refund_claim"}),
        "complementary": ("open_dispute", "reject", "resolve"),
        "synonyms": {
            "open_dispute": {"open_dispute", "dispute", "file_dispute"},
            "reject": {"reject", "deny_dispute", "missing_evidence"},
            "resolve": {"resolve", "resolve_refund", "close_dispute", "arbitrate"},
        },
        "universal": ("success", "reject"),
        "observables": ("dispute_status", "resolution", "evidence_attached"),
    },
    {
        "concept": "worker_recovery_lifecycle",
        "triggers": frozenset({"reconcile", "worker", "lease", "recovery", "crash", "restart"}),
        "complementary": ("claim", "complete", "reject", "timeout", "retry", "restart"),
        "synonyms": {
            "claim": {"claim", "start", "acquire_lease", "reconcile"},
            "complete": {"complete", "finish", "succeed", "commit"},
            "reject": {"reject", "fail", "refuse", "lease_conflict", "blocked"},
            "timeout": {"timeout", "poll_timeout", "lease_expired", "expire"},
            "retry": {"retry", "replay", "idempotent"},
            "restart": {"restart", "recover", "reclaim", "resume"},
        },
        "universal": ("success", "reject", "timeout", "retry", "restart"),
        "observables": ("job_status", "lease_version", "external_effects", "receipt"),
    },
    {
        "concept": "auth_session_lifecycle",
        "triggers": frozenset({"login", "auth", "session", "token", "permission"}),
        "complementary": ("authenticate", "reject", "expire", "revoke"),
        "synonyms": {
            "authenticate": {"authenticate", "login", "issue_token", "authorize"},
            "reject": {"reject", "deny", "unauthorized", "forbidden"},
            "expire": {"expire", "timeout", "ttl"},
            "revoke": {"revoke", "logout", "cancel", "invalidate"},
        },
        "universal": ("success", "reject", "timeout", "cancel"),
        "observables": ("actor_role", "auth_status", "session_state"),
    },
)

_ALL_KNOWN_ACTIONS = frozenset(
    {
        "success",
        "reject",
        "timeout",
        "cancel",
        "retry",
        "restart",
        "bid",
        "outbid",
        "close",
        "winner",
        "settlement",
        "settle",
        "enqueue",
        "expire",
        "replay",
        "reject_full",
        "create_order",
        "checkout",
        "ship",
        "deliver",
        "release",
        "refund",
        "open_dispute",
        "resolve",
        "reconcile",
        "claim",
        "reclaim",
        "complete",
        "authenticate",
        "revoke",
    }
)


def _tokenize_text(text: str) -> list[str]:
    return [t for t in re.split(r"[^a-z0-9_]+", text.lower()) if t]


def _infer_execution_mode(
    text: str,
    explicit_mode: str | None = None,
    *,
    decisions: list[dict] | None = None,
) -> str:
    if isinstance(explicit_mode, str) and explicit_mode in EXECUTION_MODES:
        return explicit_mode
    for dec in decisions or []:
        if isinstance(dec, dict):
            dm = dec.get("execution_mode")
            if isinstance(dm, str) and dm in EXECUTION_MODES:
                return dm
    toks = set(_tokenize_text(text))
    lower = text.lower()
    if any(m in lower for m in ("read-only", "read only", "demo_readonly", "dry-run", "dry run")) or (
        toks & _READONLY_MODE_TOKENS
    ):
        return "demo_readonly"
    if toks & _UI_MODE_TOKENS:
        return "ui_journey"
    return "api_only"


def _transition_matches(req_tr: str, declared: set[str], synonyms: dict[str, set[str]]) -> bool:
    if req_tr in declared:
        return True
    syns = synonyms.get(req_tr, set())
    return bool(declared & syns)


def compile_claim_decomposition(
    intent: str | dict | list,
    spec: dict | list | str | None = None,
    decisions: list[dict] | dict | None = None,
) -> dict[str, Any]:
    """Decompose intent, spec, and decisions into structured claims with lifecycle transitions and observables."""
    dec_list: list[dict] = (
        [decisions] if isinstance(decisions, dict) else [d for d in (decisions or []) if isinstance(d, dict)]
    )

    global_spec_transitions: list[str] = []
    global_spec_observables: list[str] = []
    explicit_mode: str | None = None
    spec_reqs: list[Any] = []

    if isinstance(spec, dict):
        if isinstance(spec.get("execution_mode"), str):
            explicit_mode = spec["execution_mode"]
        global_spec_transitions.extend(str(t) for t in (spec.get("transitions") or []) if isinstance(t, str))
        global_spec_transitions.extend(str(t) for t in (spec.get("actions") or []) if isinstance(t, str))
        global_spec_observables.extend(str(o) for o in (spec.get("observables") or []) if isinstance(o, str))
        if isinstance(spec.get("claims"), list):
            spec_reqs.extend(spec["claims"])
        if isinstance(spec.get("requirements"), list):
            spec_reqs.extend(spec["requirements"])
    elif isinstance(spec, list):
        spec_reqs.extend(spec)
    elif isinstance(spec, str) and spec.strip():
        spec_reqs.append({"id": "REQ-SPEC-1", "text": spec.strip()})

    raw_items: list[dict[str, Any]] = []
    intent_summary = ""
    if isinstance(intent, str):
        intent_summary = intent.strip()
        lines = [ln.strip(" -*\t") for ln in intent_summary.splitlines() if ln.strip()]
        if spec_reqs:
            for idx, r in enumerate(spec_reqs, 1):
                if isinstance(r, str):
                    raw_items.append({"id": r, "text": f"{intent_summary} ({r})".strip()})
                elif isinstance(r, dict):
                    raw_items.append(r)
        elif len(lines) > 1:
            for idx, ln in enumerate(lines, 1):
                raw_items.append({"id": f"REQ-{idx}", "text": ln})
        elif intent_summary:
            raw_items.append({"id": "REQ-1", "text": intent_summary})
    elif isinstance(intent, dict):
        intent_summary = str(
            intent.get("text") or intent.get("intent") or intent.get("summary") or ""
        ).strip()
        if isinstance(intent.get("execution_mode"), str) and explicit_mode is None:
            explicit_mode = intent["execution_mode"]
        global_spec_transitions.extend(
            str(t) for t in (intent.get("transitions") or []) if isinstance(t, str)
        )
        global_spec_transitions.extend(str(t) for t in (intent.get("actions") or []) if isinstance(t, str))
        global_spec_observables.extend(
            str(o) for o in (intent.get("observables") or []) if isinstance(o, str)
        )
        combined = list(intent.get("claims") or intent.get("requirements") or []) + spec_reqs
        if combined:
            for idx, r in enumerate(combined, 1):
                raw_items.append(r if isinstance(r, dict) else {"id": f"REQ-{idx}", "text": str(r)})
        elif intent_summary:
            raw_items.append({"id": str(intent.get("id") or "REQ-1"), "text": intent_summary})
    elif isinstance(intent, list):
        for idx, r in enumerate(intent, 1):
            raw_items.append(r if isinstance(r, dict) else {"id": f"REQ-{idx}", "text": str(r)})
        intent_summary = "; ".join(str(x.get("text") or x.get("id") or "") for x in raw_items)

    if not raw_items and spec_reqs:
        for idx, r in enumerate(spec_reqs, 1):
            raw_items.append(r if isinstance(r, dict) else {"id": str(r), "text": str(r)})

    claims: list[dict[str, Any]] = []
    all_intent_components: list[str] = []

    for idx, item in enumerate(raw_items, 1):
        req_id = str(item.get("requirement_id") or item.get("id") or f"REQ-{idx}")
        claim_id = str(item.get("claim_id") or (req_id if req_id.startswith("CLM-") else f"CLM-{req_id}"))
        text = str(
            item.get("text") or item.get("summary") or item.get("title") or intent_summary or req_id
        ).strip()
        combined_text = f"{text} {intent_summary}".strip()
        toks = _tokenize_text(combined_text)
        tok_set = set(toks)

        item_mode = _infer_execution_mode(
            combined_text,
            item.get("execution_mode") or explicit_mode,
            decisions=dec_list,
        )

        # Collect explicitly declared transitions from item, spec, and matching decisions
        declared: list[str] = []
        for src_t in (
            *(item.get("transitions") or []),
            *(item.get("declared_transitions") or []),
            *(item.get("actions") or []),
            *global_spec_transitions,
        ):
            ts = str(src_t).strip().lower()
            if ts and ts not in declared:
                declared.append(ts)
        for dec in dec_list:
            aff = dec.get("affected_requirements") or []
            if not aff or req_id in aff:
                for dt in dec.get("transitions") or []:
                    dts = str(dt).strip().lower()
                    if dts and dts not in declared:
                        declared.append(dts)
        # Also extract recognized lifecycle action tokens from text itself
        for t in toks:
            if t in _ALL_KNOWN_ACTIONS and t not in declared:
                declared.append(t)

        declared_set = set(declared)
        triggered_concepts: list[str] = []
        required_transitions: list[str] = list(declared)
        missing_complementary: list[str] = []
        observables: list[str] = [
            str(o)
            for o in (*(item.get("observables") or []), *global_spec_observables)
            if isinstance(o, str) and o.strip()
        ]

        for rule in _LIFECYCLE_CONCEPT_RULES:
            if (tok_set | declared_set) & rule["triggers"]:
                triggered_concepts.append(rule["concept"])
                for ut in rule["universal"]:
                    if ut not in required_transitions:
                        required_transitions.append(ut)
                for obs_name in rule["observables"]:
                    if obs_name not in observables:
                        observables.append(obs_name)
                for comp_tr in rule["complementary"]:
                    if comp_tr not in required_transitions:
                        required_transitions.append(comp_tr)
                    if not _transition_matches(comp_tr, declared_set, rule["synonyms"]):
                        if comp_tr not in missing_complementary:
                            missing_complementary.append(comp_tr)

        # Universal lifecycle transitions when applicable
        if "success" not in required_transitions:
            required_transitions.append("success")
        if item_mode != "demo_readonly" and "reject" not in required_transitions:
            required_transitions.append("reject")
        if tok_set & {"timeout", "ttl", "expire", "expiry", "deadline", "async", "poll"}:
            if "timeout" not in required_transitions:
                required_transitions.append("timeout")
        if tok_set & {"cancel", "revoke", "abort", "release", "hold", "reserve", "order"}:
            if "cancel" not in required_transitions:
                required_transitions.append("cancel")
        if tok_set & {"retry", "replay", "idempotent", "idempotency", "duplicate", "network"}:
            if "retry" not in required_transitions:
                required_transitions.append("retry")
        if tok_set & {"restart", "crash", "recover", "recovery", "persist", "sqlite", "durable", "reclaim"}:
            if "restart" not in required_transitions:
                required_transitions.append("restart")

        if item_mode == "ui_journey":
            for ui_obs in ("dom_state", "console_errors", "persisted_reload_state"):
                if ui_obs not in observables:
                    observables.append(ui_obs)
        elif item_mode == "demo_readonly":
            for ro_obs in ("rendered_snapshot", "no_state_mutation"):
                if ro_obs not in observables:
                    observables.append(ro_obs)
        else:
            for api_obs in ("return_value", "persisted_state", "error_code"):
                if api_obs not in observables:
                    observables.append(api_obs)

        invariants = [str(i) for i in (item.get("invariants") or []) if isinstance(i, str) and i.strip()]
        if not invariants and isinstance(item.get("invariant_id"), str):
            invariants = [item["invariant_id"]]

        acceptance = [
            str(a) for a in (item.get("acceptance_criteria") or []) if isinstance(a, str) and a.strip()
        ]
        if not acceptance:
            acceptance.append(
                f"Claim '{req_id}' executes under execution_mode={item_mode} with valid observables."
            )
            for tr in required_transitions:
                acceptance.append(f"Transition '{tr}' produces deterministic state and observable outcome.")
            for inv_id in invariants:
                acceptance.append(f"Invariant {inv_id} holds across all covered lifecycle transitions.")

        components = list(dict.fromkeys([*declared, *missing_complementary]))
        for c in components:
            if c not in all_intent_components:
                all_intent_components.append(c)

        claims.append(
            {
                "claim_id": claim_id,
                "requirement_id": req_id,
                "text": text,
                "execution_mode": item_mode,
                "triggered_concepts": triggered_concepts,
                "declared_transitions": declared,
                "required_lifecycle_transitions": required_transitions,
                "missing_complementary_transitions": missing_complementary,
                "observables": observables,
                "acceptance_criteria": acceptance,
                "invariants": invariants,
                "intent_components": components,
            }
        )

    eff_mode = (
        "ui_journey"
        if any(c["execution_mode"] == "ui_journey" for c in claims)
        else (
            claims[0]["execution_mode"]
            if claims
            else _infer_execution_mode(intent_summary, explicit_mode, decisions=dec_list)
        )
    )
    completeness = validate_claim_completeness(claims)
    return {
        "schema": "indraloom.claim_decomposition/v1",
        "intent": intent_summary,
        "execution_mode": eff_mode,
        "claims": claims,
        "intent_components": all_intent_components,
        "required_lifecycle_transitions": sorted(
            {tr for c in claims for tr in c["required_lifecycle_transitions"]}
        ),
        "incomplete_lifecycle_claims": completeness["incomplete_lifecycle_claims"],
        "unmapped_intent_components": completeness["unmapped_intent_components"],
        "completeness": completeness,
    }


def validate_claim_completeness(
    claims: list[dict] | dict,
    existing_transitions: list[str] | set[str] | None = None,
    existing_obligations: list[dict | str] | None = None,
) -> dict[str, Any]:
    """Independently challenge decomposed claims for missing complementary transitions and unmapped components."""
    claim_list = list(claims.get("claims", [])) if isinstance(claims, dict) else list(claims or [])
    ext_tr_set = (
        {str(t).strip().lower() for t in existing_transitions if isinstance(t, str) and t.strip()}
        if existing_transitions is not None
        else None
    )

    incomplete_claims: list[dict[str, Any]] = []
    unmapped_components: list[str] = []
    missing_transitions_all: list[str] = []
    missing_obligations: list[str] = []

    obs_list = list(existing_obligations or []) if existing_obligations is not None else None
    ob_reqs: set[str] = set()
    ob_invs: set[str] = set()
    ob_ids: set[str] = set()
    ob_methods: list[str] = []
    if obs_list is not None:
        for ob in obs_list:
            if isinstance(ob, str):
                ob_ids.add(ob)
            elif isinstance(ob, dict):
                if ob.get("id"):
                    ob_ids.add(str(ob["id"]))
                if ob.get("requirement_id"):
                    ob_reqs.add(str(ob["requirement_id"]))
                if ob.get("invariant_id"):
                    ob_invs.add(str(ob["invariant_id"]))
                for cov in ob.get("covers") or []:
                    ob_ids.add(str(cov))
                if ob.get("method"):
                    ob_methods.append(str(ob["method"]))

    for cl in claim_list:
        if not isinstance(cl, dict):
            continue
        cid = str(cl.get("claim_id") or cl.get("id") or "CLM-UNKNOWN")
        req_id = str(cl.get("requirement_id") or cid)
        declared = {
            str(t).strip().lower() for t in (cl.get("declared_transitions") or []) if isinstance(t, str)
        }
        avail = ext_tr_set if ext_tr_set is not None else declared

        missing_for_claim: list[str] = []
        if ext_tr_set is None and cl.get("missing_complementary_transitions"):
            missing_for_claim.extend(str(m) for m in cl["missing_complementary_transitions"])
        else:
            # Re-check complementary transitions against available transitions
            for cname in cl.get("triggered_concepts") or []:
                rule = next((r for r in _LIFECYCLE_CONCEPT_RULES if r["concept"] == cname), None)
                if rule is None:
                    continue
                for comp_tr in rule["complementary"]:
                    if not _transition_matches(comp_tr, avail, rule["synonyms"]):
                        if comp_tr not in missing_for_claim:
                            missing_for_claim.append(comp_tr)
            # Also check any explicitly declared transitions not in existing_transitions
            if ext_tr_set is not None:
                for dtr in sorted(declared):
                    if dtr not in ext_tr_set and dtr not in missing_for_claim:
                        missing_for_claim.append(dtr)

        if missing_for_claim:
            incomplete_claims.append(
                {
                    "claim_id": cid,
                    "requirement_id": req_id,
                    "missing_transitions": missing_for_claim,
                    "declared_transitions": sorted(declared),
                    "reason": f"Missing complementary lifecycle transitions: {', '.join(missing_for_claim)}",
                }
            )
            for mt in missing_for_claim:
                if mt not in missing_transitions_all:
                    missing_transitions_all.append(mt)
                if mt not in unmapped_components:
                    unmapped_components.append(mt)

        if obs_list is not None:
            cl_invs = {str(i) for i in (cl.get("invariants") or [])}
            mapped = (req_id in ob_reqs) or bool(cl_invs & ob_invs) or (cid in ob_ids) or (req_id in ob_ids)
            if not mapped:
                missing_obligations.append(cid)
                if req_id not in unmapped_components:
                    unmapped_components.append(req_id)
            if cl.get("execution_mode") == "ui_journey" and not any(
                "browser" in m or "journey" in m for m in ob_methods
            ):
                if "ui_journey" not in unmapped_components:
                    unmapped_components.append("ui_journey")

    complete = not incomplete_claims and not unmapped_components and not missing_obligations
    return {
        "schema": "indraloom.claim_completeness/v1",
        "complete": complete,
        "status": "pass" if complete else "inconclusive",
        "claims_checked": len(claim_list),
        "incomplete_lifecycle_claims": incomplete_claims,
        "unmapped_intent_components": unmapped_components,
        "missing_transitions": missing_transitions_all,
        "missing_obligations": missing_obligations,
    }


def trace_claim_graph(
    report: dict,
    claim_or_check_id: str | None = None,
    *,
    intent: dict | str | None = None,
    decisions: list[dict] | None = None,
    coverage_plan: dict | None = None,
    coverage_report: dict | None = None,
    binding_plan: dict | None = None,
    checks_config: dict | list | None = None,
    reviews: list[dict] | None = None,
    findings: list[dict] | None = None,
) -> dict:
    """Build bidirectional traceability view across intent, decision, requirement, invariant, transition/coverage_cell, code, test, control, evidence, and verdict."""
    plan_obj = report.get("plan", {}) if isinstance(report, dict) else {}
    ass_plan = plan_obj.get("assurance", {}) if isinstance(plan_obj, dict) else {}
    decision = report.get("decision", {}) if isinstance(report, dict) else {}
    ass_dec = decision.get("assurance", {}) if isinstance(decision, dict) else {}
    ev_list = [
        e
        for e in (report.get("evidence", []) if isinstance(report, dict) else [])
        if isinstance(e, dict) and "id" in e
    ]
    ev_by_id = {e["id"]: e for e in ev_list}

    eff_binding = binding_plan or ass_plan.get("binding_plan") or report.get("binding_plan") or {}
    eff_cov_plan = coverage_plan or report.get("coverage_plan") or {}
    eff_cov_rep = coverage_report or report.get("coverage_report") or report.get("coverage") or {}
    eff_decomp = (
        intent
        if isinstance(intent, dict) and intent.get("schema") == "indraloom.claim_decomposition/v1"
        else (
            report.get("claim_decomposition")
            or ({} if intent is None else compile_claim_decomposition(intent))
        )
    )
    eff_decisions = list(decisions if decisions is not None else (report.get("decisions") or []))

    all_obs = list(ass_plan.get("obligations", [])) + list(ass_plan.get("assessed_obligations", []))
    ob_rows_by_id = {r["id"]: r for r in ass_dec.get("obligations", []) if isinstance(r, dict) and "id" in r}
    binding_by_id = {
        str(e["obligation_id"]): e
        for e in (eff_binding.get("entries") or [])
        if isinstance(e, dict) and e.get("obligation_id")
    }

    # Normalize declared requirements and invariants (handling both string IDs and structured objects)
    declared_reqs: dict[str, dict[str, Any]] = {}
    for r in ass_plan.get("requirements") or []:
        if isinstance(r, str):
            declared_reqs[r] = {"id": r}
        elif isinstance(r, dict) and r.get("id"):
            declared_reqs[str(r["id"])] = dict(r)
    for cl in eff_decomp.get("claims") or []:
        if isinstance(cl, dict) and cl.get("requirement_id"):
            rid = str(cl["requirement_id"])
            declared_reqs.setdefault(rid, {"id": rid})
            if cl.get("required_lifecycle_transitions"):
                declared_reqs[rid].setdefault("transitions", list(cl["required_lifecycle_transitions"]))
            if cl.get("invariants"):
                declared_reqs[rid].setdefault("invariants", list(cl["invariants"]))

    declared_invs: set[str] = set()
    for inv in ass_plan.get("invariants") or []:
        if isinstance(inv, str):
            declared_invs.add(inv)
        elif isinstance(inv, dict) and inv.get("id"):
            declared_invs.add(str(inv["id"]))

    # Plan checks / configured tests
    plan_checks = {
        str(c["id"]): c for c in (plan_obj.get("checks") or []) if isinstance(c, dict) and c.get("id")
    }
    if isinstance(checks_config, dict):
        for cid, cobj in checks_config.items():
            if isinstance(cobj, dict):
                plan_checks.setdefault(str(cid), cobj)
    elif isinstance(checks_config, list):
        for cobj in checks_config:
            if isinstance(cobj, dict) and cobj.get("id"):
                plan_checks.setdefault(str(cobj["id"]), cobj)

    # Coverage cells & transitions
    cov_cells = list(eff_cov_rep.get("cells") or eff_cov_plan.get("cells") or [])
    cov_transitions = {str(c["transition"]) for c in cov_cells if isinstance(c, dict) and c.get("transition")}

    # Build bidirectional adjacency graph over (layer, id)
    adj: dict[tuple[str, str], set[tuple[str, str]]] = {}
    edges: list[dict[str, str]] = []
    seen_edges: set[tuple[str, str, str, str, str]] = set()

    def _link(l1: str, id1: str | None, edge: str, l2: str, id2: str | None) -> None:
        if not id1 or not id2:
            return
        a, b = (l1, str(id1)), (l2, str(id2))
        adj.setdefault(a, set()).add(b)
        adj.setdefault(b, set()).add(a)
        ekey = (l1, str(id1), edge, l2, str(id2))
        if ekey not in seen_edges:
            seen_edges.add(ekey)
            edges.append(
                {"from_layer": l1, "from_id": str(id1), "edge": edge, "to_layer": l2, "to_id": str(id2)}
            )

    # Wire intent -> claim -> requirement -> invariant -> transition
    task_str = str(plan_obj.get("task") or eff_decomp.get("intent") or "").strip()
    intent_id = (
        f"INTENT:{task_str[:64]}" if task_str else ("INTENT:default" if eff_decomp.get("claims") else None)
    )
    for cl in eff_decomp.get("claims") or []:
        if not isinstance(cl, dict):
            continue
        cid = str(cl.get("claim_id") or "")
        rid = str(cl.get("requirement_id") or "")
        if intent_id:
            _link("intent", intent_id, "decomposes_to", "requirement", rid or cid)
        for inv_id in cl.get("invariants") or []:
            _link("requirement", rid or cid, "derives", "invariant", str(inv_id))
        for tr in cl.get("required_lifecycle_transitions") or []:
            _link("requirement", rid or cid, "requires_transition", "transition", str(tr))

    for d in eff_decisions:
        if not isinstance(d, dict):
            continue
        did = str(d.get("decision_id") or d.get("question_id") or d.get("decision_key") or "")
        if not did:
            continue
        if intent_id:
            _link("intent", intent_id, "governs", "decision", did)
        for rid in d.get("affected_requirements") or []:
            _link("decision", did, "constrains", "requirement", str(rid))

    for rid, robj in declared_reqs.items():
        if intent_id:
            _link("intent", intent_id, "specifies", "requirement", rid)
        for inv_id in robj.get("invariants") or []:
            _link("requirement", rid, "derives", "invariant", str(inv_id))
        for tr in robj.get("transitions") or []:
            _link("requirement", rid, "requires_transition", "transition", str(tr))

    # Wire coverage cells
    for c in cov_cells:
        if not isinstance(c, dict) or not c.get("cell_id"):
            continue
        cell_id = str(c["cell_id"])
        _link("invariant", c.get("invariant_id"), "covers_cell", "coverage_cell", cell_id)
        _link("transition", c.get("transition"), "exercised_in", "coverage_cell", cell_id)
        _link("control", c.get("control"), "controls_cell", "coverage_cell", cell_id)
        if c.get("status"):
            _link("coverage_cell", cell_id, "produces_verdict", "verdict", f"cell:{cell_id}:{c['status']}")

    # Wire obligations <-> requirements, invariants, code, tests, controls, evidence, verdicts
    for o in all_obs:
        oid = str(o.get("id") or "")
        if not oid:
            continue
        req_id = o.get("requirement_id")
        inv_id = o.get("invariant_id")
        if req_id:
            _link("requirement", str(req_id), "obligates", "obligation", oid)
        if inv_id:
            _link("invariant", str(inv_id), "verified_by", "obligation", oid)
        if req_id and inv_id:
            _link("requirement", str(req_id), "derives", "invariant", str(inv_id))
        for cov in o.get("covers") or []:
            _link("obligation", oid, "covers", "obligation", str(cov))
        for mao in o.get("merged_assessed_obligations") or []:
            _link("obligation", oid, "merges", "obligation", str(mao))

        b_entry = binding_by_id.get(oid, {})
        refs = _dedupe_source_refs([*(o.get("source_refs") or []), *(b_entry.get("source_refs") or [])])
        for sr in refs:
            code_id = sr.get("ref") or sr.get("path")
            _link("obligation", oid, "targets_code", "code", code_id)
            if sr.get("path") and sr["path"] != code_id:
                _link("code", sr["path"], "contains_ref", "code", code_id)

        for chk_id in o.get("checks") or []:
            _link("obligation", oid, "checked_by", "test", str(chk_id))
            if str(chk_id) in ev_by_id:
                _link("test", str(chk_id), "emits_evidence", "evidence", str(chk_id))
                ev_st = ev_by_id[str(chk_id)].get("status")
                if ev_st:
                    _link("evidence", str(chk_id), "supports_verdict", "verdict", f"{oid}:{ev_st}")
        for cand_id in b_entry.get("candidate_checks") or []:
            _link("obligation", oid, "candidate_check", "test", str(cand_id))
        for neg_id in o.get("negative_controls") or []:
            _link("obligation", oid, "controlled_by", "control", str(neg_id))
            if str(neg_id) in ev_by_id:
                _link("control", str(neg_id), "emits_evidence", "evidence", str(neg_id))
        for pos_id in b_entry.get("positive_controls") or []:
            _link("obligation", oid, "positive_control", "control", str(pos_id))

        ob_row = ob_rows_by_id.get(oid)
        if ob_row and ob_row.get("status"):
            _link("obligation", oid, "evaluates_to", "verdict", f"{oid}:{ob_row['status']}")

    for pfile in [*(plan_obj.get("changed") or []), *(plan_obj.get("affected") or [])]:
        if isinstance(pfile, str) and pfile:
            adj.setdefault(("code", pfile), set())

    for eid, ev in ev_by_id.items():
        _link("test", eid, "emits_evidence", "evidence", eid)
        if decision.get("status"):
            _link("evidence", eid, "contributes_to", "verdict", f"decision:{decision['status']}")

    # Wire reviews and review findings into claim traceability graph
    eff_reviews = list(
        reviews
        if reviews is not None
        else ((report.get("reviews") if isinstance(report, dict) else None) or [])
    )
    eff_findings = list(
        findings
        if findings is not None
        else ((report.get("findings") if isinstance(report, dict) else None) or [])
    )
    rev_by_id: dict[str, dict] = {}
    find_by_id: dict[str, dict] = {}
    for rev in eff_reviews:
        if not isinstance(rev, dict):
            continue
        rid_rev = str(rev.get("review_id") or rev.get("id") or "")
        if not rid_rev:
            continue
        rev_by_id[rid_rev] = rev
        for oid in (rev.get("obligation_ids") or []) or (
            [rev["obligation_id"]] if rev.get("obligation_id") else []
        ):
            _link("obligation", str(oid), "reviewed_by", "review", rid_rev)
        for inv_id in (rev.get("invariant_ids") or []) or (
            [rev["invariant_id"]] if rev.get("invariant_id") else []
        ):
            _link("invariant", str(inv_id), "reviewed_by", "review", rid_rev)
        for req_id in (rev.get("requirement_ids") or []) or (
            [rev["requirement_id"]] if rev.get("requirement_id") else []
        ):
            _link("requirement", str(req_id), "reviewed_by", "review", rid_rev)
        for eid in rev_by_id[rid_rev].get("evidence_refs") or []:
            _link("evidence", str(eid), "examined_in", "review", rid_rev)
        for rf in rev.get("findings") or []:
            if isinstance(rf, dict) and rf.get("id"):
                eff_findings.append({**rf, "review_id": rf.get("review_id") or rid_rev})

    for rf in eff_findings:
        if not isinstance(rf, dict) or not rf.get("id"):
            continue
        fid = str(rf["id"])
        find_by_id[fid] = rf
        if rf.get("review_id"):
            _link("review", str(rf["review_id"]), "raised_finding", "finding", fid)
        for oid in (rf.get("obligation_ids") or []) or (
            [rf["obligation_id"]] if rf.get("obligation_id") else []
        ):
            _link("finding", fid, "affects_obligation", "obligation", str(oid))
        for inv_id in (rf.get("invariant_ids") or []) or (
            [rf["invariant_id"]] if rf.get("invariant_id") else []
        ):
            _link("finding", fid, "affects_invariant", "invariant", str(inv_id))
        for req_id in (rf.get("requirement_ids") or []) or (
            [rf["requirement_id"]] if rf.get("requirement_id") else []
        ):
            _link("finding", fid, "affects_requirement", "requirement", str(req_id))
        if rf.get("status"):
            _link("finding", fid, "finding_status", "verdict", f"finding:{fid}:{rf['status']}")

    # Bidirectional BFS traversal when query is specified
    query_str = str(claim_or_check_id).strip() if claim_or_check_id else ""
    if query_str:
        seeds: list[tuple[str, str]] = [
            node for node in adj if node[1] == query_str or query_str in node[1] and node[0] == "code"
        ]
        # Prefer exact match first; only match code prefix/substring if no exact match
        exact_seeds = [node for node in adj if node[1] == query_str]
        if exact_seeds:
            seeds = exact_seeds
        visited: set[tuple[str, str]] = set(seeds)
        queue = list(seeds)
        while queue:
            cur = queue.pop(0)
            for nxt in adj.get(cur, ()):
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append(nxt)
    else:
        visited = set(adj.keys())

    def _ids_for(layer: str) -> list[str]:
        return sorted({nid for lyr, nid in visited if lyr == layer})

    matched_ob_ids = set(_ids_for("obligation"))
    matched_obs = [o for o in all_obs if str(o.get("id") or "") in matched_ob_ids]
    matched_ev_ids = set(_ids_for("evidence")) | set(_ids_for("test")) | set(_ids_for("control"))
    linked_checks: dict[str, dict] = {eid: ev_by_id[eid] for eid in sorted(matched_ev_ids) if eid in ev_by_id}
    if query_str and query_str in ev_by_id:
        linked_checks[query_str] = ev_by_id[query_str]

    # Compute the 4 explicit diagnostic views: unmapped, orphaned, stale, scope_mismatch
    unmapped: list[dict[str, Any]] = []
    orphaned: list[dict[str, Any]] = []
    stale: list[dict[str, Any]] = []
    scope_mismatch: list[dict[str, Any]] = []

    ob_by_req: dict[str, list[dict]] = {}
    ob_by_inv: dict[str, list[dict]] = {}
    bound_checks: set[str] = set()
    bound_controls: set[str] = set()
    for o in all_obs:
        if o.get("requirement_id"):
            ob_by_req.setdefault(str(o["requirement_id"]), []).append(o)
        if o.get("invariant_id"):
            ob_by_inv.setdefault(str(o["invariant_id"]), []).append(o)
        bound_checks.update(str(c) for c in (o.get("checks") or []))
        bound_controls.update(str(c) for c in (o.get("negative_controls") or []))

    # Unmapped checks
    for rid, robj in sorted(declared_reqs.items()):
        req_invs = {str(i) for i in (robj.get("invariants") or [])}
        if rid not in ob_by_req and not any(inv_id in ob_by_inv for inv_id in req_invs):
            unmapped.append(
                {
                    "kind": "unmapped_requirement",
                    "id": rid,
                    "layer": "requirement",
                    "reason": f"Requirement {rid} has no mapped obligation",
                }
            )
        for tr in robj.get("transitions") or []:
            if cov_cells and str(tr) not in cov_transitions:
                unmapped.append(
                    {
                        "kind": "unmapped_transition",
                        "id": str(tr),
                        "layer": "transition",
                        "reason": f"Declared transition {tr} has no M2 coverage cell",
                    }
                )
    for inv_id in sorted(declared_invs):
        if inv_id not in ob_by_inv:
            unmapped.append(
                {
                    "kind": "unmapped_invariant",
                    "id": inv_id,
                    "layer": "invariant",
                    "reason": f"Invariant {inv_id} has no bound obligation",
                }
            )
    for comp in eff_decomp.get("unmapped_intent_components") or []:
        unmapped.append(
            {
                "kind": "unmapped_intent_component",
                "id": str(comp),
                "layer": "intent",
                "reason": f"Intent/lifecycle component {comp} is unmapped or incomplete",
            }
        )
    for o in all_obs:
        oid = str(o.get("id") or "")
        b_entry = binding_by_id.get(oid)
        if not o.get("checks"):
            unmapped.append(
                {
                    "kind": "unbound_obligation",
                    "id": oid,
                    "layer": "obligation",
                    "reason": (b_entry or {}).get("gap_reason") or f"Obligation {oid} has no bound checks",
                }
            )
        elif b_entry and b_entry.get("status") == "gap_missing_control":
            unmapped.append(
                {
                    "kind": "missing_control",
                    "id": oid,
                    "layer": "control",
                    "reason": b_entry.get("gap_reason") or f"Obligation {oid} is missing required control",
                }
            )

    # Orphaned checks
    for o in all_obs:
        oid = str(o.get("id") or "")
        inv_id = o.get("invariant_id")
        req_id = o.get("requirement_id")
        if declared_invs and inv_id and str(inv_id) not in declared_invs:
            orphaned.append(
                {
                    "kind": "orphaned_obligation_invariant",
                    "id": oid,
                    "target": str(inv_id),
                    "layer": "obligation",
                    "reason": f"Obligation {oid} references undeclared invariant {inv_id}",
                }
            )
        if declared_reqs and req_id and str(req_id) not in declared_reqs:
            orphaned.append(
                {
                    "kind": "orphaned_obligation_requirement",
                    "id": oid,
                    "target": str(req_id),
                    "layer": "obligation",
                    "reason": f"Obligation {oid} references undeclared requirement {req_id}",
                }
            )
    if all_obs:
        for cid in sorted(plan_checks):
            if cid not in bound_checks and cid not in bound_controls:
                orphaned.append(
                    {
                        "kind": "orphaned_test",
                        "id": cid,
                        "layer": "test",
                        "reason": f"Configured check {cid} is not linked to any obligation",
                    }
                )
    for eid in sorted(ev_by_id):
        if eid not in plan_checks and eid not in bound_checks and eid not in bound_controls:
            orphaned.append(
                {
                    "kind": "orphaned_evidence",
                    "id": eid,
                    "layer": "evidence",
                    "reason": f"Evidence {eid} does not map to any planned check or obligation",
                }
            )
    for ncid in sorted(bound_controls):
        if plan_checks and ncid not in plan_checks and ncid not in ev_by_id:
            orphaned.append(
                {
                    "kind": "orphaned_control",
                    "id": ncid,
                    "layer": "control",
                    "reason": f"Negative control {ncid} has no matching configured check or evidence",
                }
            )

    # Stale checks
    plan_digest = plan_obj.get("digest")
    for eid, ev in sorted(ev_by_id.items()):
        if plan_digest is not None and ev.get("plan") is not None and ev.get("plan") != plan_digest:
            stale.append(
                {
                    "kind": "stale_evidence",
                    "id": eid,
                    "layer": "evidence",
                    "reason": f"Evidence {eid} plan digest {ev.get('plan')} != current {plan_digest}",
                }
            )
    for oid, row in sorted(ob_rows_by_id.items()):
        for r in row.get("reasons") or []:
            if isinstance(r, str) and (
                r.startswith("stale_check:") or r.startswith("stale_negative_control:")
            ):
                stale.append(
                    {
                        "kind": "stale_obligation_evidence",
                        "id": oid,
                        "layer": "obligation",
                        "reason": r,
                    }
                )
    if eff_cov_plan and eff_cov_rep:
        if eff_cov_rep.get("plan_digest") != eff_cov_plan.get("plan_digest"):
            stale.append(
                {
                    "kind": "stale_coverage",
                    "id": str(eff_cov_rep.get("plan_digest") or "coverage"),
                    "layer": "coverage_cell",
                    "reason": "Coverage report plan_digest does not match current coverage plan",
                }
            )
    for ir in eff_cov_rep.get("inconclusive_reasons") or []:
        if isinstance(ir, str) and "stale" in ir:
            stale.append(
                {
                    "kind": "stale_coverage",
                    "id": str(eff_cov_rep.get("plan_digest") or "coverage"),
                    "layer": "coverage_cell",
                    "reason": ir,
                }
            )
    if report.get("fresh_tree") is False:
        stale.append(
            {
                "kind": "stale_tree",
                "id": str(report.get("run") or "workspace"),
                "layer": "code",
                "reason": "Workspace subject changed since plan was compiled",
            }
        )

    # Scope mismatch checks
    plan_scope = plan_obj.get("scope")
    for o in all_obs:
        oid = str(o.get("id") or "")
        ob_scope = o.get("scope")
        if plan_scope and plan_scope != "full" and (o.get("critical", True) or ob_scope == "full"):
            scope_mismatch.append(
                {
                    "kind": "partial_scope_critical_obligation",
                    "id": oid,
                    "layer": "obligation",
                    "reason": f"Obligation {oid} requires full scope but plan scope is {plan_scope!r}",
                }
            )
        b_entry = binding_by_id.get(oid)
        if b_entry and b_entry.get("status") == "gap_scope_mismatch":
            entry_reason = b_entry.get("gap_reason") or "gap_scope_mismatch"
            if not any(sm["id"] == oid and sm["reason"] == entry_reason for sm in scope_mismatch):
                scope_mismatch.append(
                    {
                        "kind": "binding_scope_mismatch",
                        "id": oid,
                        "layer": "obligation",
                        "reason": entry_reason,
                    }
                )
    for oid, row in sorted(ob_rows_by_id.items()):
        if "partial_scope_critical_obligation" in (row.get("reasons") or []):
            if not any(
                sm["id"] == oid and sm["kind"] == "partial_scope_critical_obligation" for sm in scope_mismatch
            ):
                scope_mismatch.append(
                    {
                        "kind": "partial_scope_critical_obligation",
                        "id": oid,
                        "layer": "obligation",
                        "reason": "partial_scope_critical_obligation",
                    }
                )

    return {
        "query": claim_or_check_id,
        "run": report.get("run"),
        "decision_status": decision.get("status"),
        "context_digest": plan_obj.get("context_digest"),
        "compiled_digest": ass_plan.get("compiled_digest"),
        "requirements": sorted(
            {str(o["requirement_id"]) for o in matched_obs if o.get("requirement_id")}
            | set(_ids_for("requirement"))
        ),
        "invariants": sorted(
            {str(o["invariant_id"]) for o in matched_obs if o.get("invariant_id")}
            | set(_ids_for("invariant"))
        ),
        "obligations": [
            {
                "id": o.get("id"),
                "source": o.get("source"),
                "method": o.get("method"),
                "checks": o.get("checks", []),
                "negative_controls": o.get("negative_controls", []),
                "merged_assessed_obligations": o.get("merged_assessed_obligations", []),
                "source_refs": o.get("source_refs", []),
                "evaluation": ob_rows_by_id.get(o.get("id")),
            }
            for o in matched_obs
        ],
        "evidence": list(linked_checks.values()),
        "reviews": [rev_by_id[rid] for rid in _ids_for("review") if rid in rev_by_id],
        "findings": [find_by_id[fid] for fid in _ids_for("finding") if fid in find_by_id],
        "layers": {
            "intents": _ids_for("intent"),
            "decisions": _ids_for("decision"),
            "requirements": _ids_for("requirement"),
            "invariants": _ids_for("invariant"),
            "transitions": _ids_for("transition"),
            "coverage_cells": _ids_for("coverage_cell"),
            "code": _ids_for("code"),
            "tests": _ids_for("test"),
            "controls": _ids_for("control"),
            "evidence": _ids_for("evidence"),
            "reviews": _ids_for("review"),
            "findings": _ids_for("finding"),
            "verdicts": _ids_for("verdict"),
        },
        "edges": [
            e
            for e in edges
            if (e["from_layer"], e["from_id"]) in visited and (e["to_layer"], e["to_id"]) in visited
        ],
        "unmapped": unmapped,
        "orphaned": orphaned,
        "stale": stale,
        "scope_mismatch": scope_mismatch,
    }
