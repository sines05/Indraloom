"""Pre-code Verification Plan schema/validator, multi-stack provenance checks, and mismatch guidance."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

VERIFICATION_PLAN_SCHEMA = "indraloom.verification_plan/v1"
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_VALID_RISKS = frozenset({"low", "medium", "high", "critical"})

# Full Section 5 method catalog (28 core methods + extensible custom methods)
METHOD_CATALOG: dict[str, dict[str, Any]] = {
    # Core testing
    "unit": {
        "category": "core",
        "evidence_type": "execution",
        "compatible_adapters": ("command", "junit", "plugin", "regression"),
        "strong_proof": False,
        "default_exit_criteria": "All unit tests pass with executed_cases > 0 and 0 runner errors.",
    },
    "integration": {
        "category": "core",
        "evidence_type": "execution",
        "compatible_adapters": ("command", "junit", "plugin", "regression"),
        "strong_proof": False,
        "default_exit_criteria": "Integration tests exercise real boundaries and pass with executed_cases > 0.",
    },
    "regression": {
        "category": "core",
        "evidence_type": "example",
        "compatible_adapters": ("regression", "command", "junit", "plugin"),
        "strong_proof": False,
        "default_exit_criteria": "Red-to-green regression cases pass for all recorded counterexamples.",
    },
    "boundary": {
        "category": "core",
        "evidence_type": "example",
        "compatible_adapters": ("command", "junit", "property", "hypothesis", "plugin"),
        "strong_proof": False,
        "default_exit_criteria": "Boundary values (min/max/zero/overflow/empty) pass with independent oracle.",
    },
    "negative": {
        "category": "core",
        "evidence_type": "example",
        "compatible_adapters": ("command", "junit", "calibration", "plugin"),
        "strong_proof": False,
        "default_exit_criteria": "Invalid inputs and disallowed transitions are rejected cleanly without state corruption.",
    },
    # Generative & relational
    "property": {
        "category": "generative",
        "evidence_type": "property",
        "compatible_adapters": ("property", "hypothesis", "plugin"),
        "strong_proof": True,
        "default_exit_criteria": "Property runner executes >0 generated cases with recorded seed and 0 falsifying counterexamples.",
    },
    "stateful": {
        "category": "generative",
        "evidence_type": "stateful",
        "compatible_adapters": ("stateful", "hypothesis", "plugin"),
        "strong_proof": True,
        "default_exit_criteria": "Stateful/model-based runner executes multi-step action sequences with invariant checks after every step.",
    },
    "metamorphic": {
        "category": "generative",
        "evidence_type": "metamorphic",
        "compatible_adapters": ("metamorphic", "plugin"),
        "strong_proof": True,
        "default_exit_criteria": "Metamorphic relations hold across all generated input transformations with >0 cases.",
    },
    "differential": {
        "category": "generative",
        "evidence_type": "alignment",
        "compatible_adapters": ("differential", "alignment", "plugin"),
        "strong_proof": True,
        "default_exit_criteria": "Implementation outputs match independent reference oracle across all differential cases.",
    },
    # Concurrency, resilience & security
    "concurrency": {
        "category": "resilience",
        "evidence_type": "fault",
        "compatible_adapters": ("fault", "stateful", "plugin"),
        "strong_proof": True,
        "default_exit_criteria": ">=2 concurrent workers/connections contend on shared state with invariants preserved.",
    },
    "bounded_stress": {
        "category": "resilience",
        "evidence_type": "fault",
        "compatible_adapters": ("fault", "stateful", "plugin"),
        "strong_proof": True,
        "default_exit_criteria": "Bounded concurrency/load stress passes within resource bounds with zero invariant violations.",
    },
    "fault_injection": {
        "category": "resilience",
        "evidence_type": "fault",
        "compatible_adapters": ("fault", "plugin"),
        "strong_proof": True,
        "default_exit_criteria": "Injected faults (timeout/disconnect/disk/partial write) preserve invariants and fail closed.",
    },
    "retry": {
        "category": "resilience",
        "evidence_type": "fault",
        "compatible_adapters": ("fault", "stateful", "plugin"),
        "strong_proof": True,
        "default_exit_criteria": "Duplicate/missing/mismatched idempotency keys and post-commit retries never double-apply effects.",
    },
    "crash_recovery": {
        "category": "resilience",
        "evidence_type": "fault",
        "compatible_adapters": ("fault", "stateful", "plugin"),
        "strong_proof": True,
        "default_exit_criteria": "Crash/kill and restart reconciliation restores consistent durable state without lost/duplicate commits.",
    },
    "access_matrix": {
        "category": "security",
        "evidence_type": "example",
        "compatible_adapters": ("stateful", "fault", "plugin", "command"),
        "strong_proof": False,
        "default_exit_criteria": "Role x ownership x state matrix verifies every denied transition leaves durable state unchanged.",
    },
    # Verifier strength & controls
    "mutation": {
        "category": "verifier_strength",
        "evidence_type": "mutation",
        "compatible_adapters": ("mutation", "python_mutation", "calibration", "plugin"),
        "strong_proof": True,
        "default_exit_criteria": "Green baseline + intentional mutants killed (>=1) + surviving mutants reported (infra crash != kill).",
    },
    "calibration": {
        "category": "verifier_strength",
        "evidence_type": "calibration",
        "compatible_adapters": ("calibration", "plugin"),
        "strong_proof": True,
        "default_exit_criteria": "Positive control passes and negative control fails for the expected defect class.",
    },
    "negative_control": {
        "category": "verifier_strength",
        "evidence_type": "calibration",
        "compatible_adapters": ("calibration", "mutation", "python_mutation", "plugin"),
        "strong_proof": True,
        "default_exit_criteria": "Intentional defect is caught by the verifier for the expected reason (not setup/infra crash).",
    },
    # UI & Browser
    "browser_e2e": {
        "category": "ui",
        "evidence_type": "stateful",
        "compatible_adapters": ("browser", "journey", "plugin"),
        "strong_proof": True,
        "default_exit_criteria": "Real headless browser executes UI interactions and asserts resulting state/DOM effects.",
    },
    "journey": {
        "category": "ui",
        "evidence_type": "stateful",
        "compatible_adapters": ("journey", "browser", "plugin"),
        "strong_proof": True,
        "default_exit_criteria": "Multi-step user journey executes real UI actions and effect assertions across roles/viewports.",
    },
    "visual": {
        "category": "ui",
        "evidence_type": "example",
        "compatible_adapters": ("visual", "browser", "plugin"),
        "strong_proof": True,
        "default_exit_criteria": "Rendered screenshot comparison passes pixel/layout diff thresholds.",
    },
    "accessibility": {
        "category": "ui",
        "evidence_type": "example",
        "compatible_adapters": ("browser", "journey", "plugin"),
        "strong_proof": True,
        "default_exit_criteria": "Headless browser accessibility audit reports zero critical/serious violations.",
    },
    # Formal methods
    "model_replay": {
        "category": "formal",
        "evidence_type": "model_and_code",
        "compatible_adapters": ("tlc",),
        "strong_proof": True,
        "default_exit_criteria": "Check every mapped action and match enabledness and state after every step.",
    },
    "tlc": {
        "category": "formal",
        "evidence_type": "bounded_exploration",
        "compatible_adapters": ("tlc", "plugin"),
        "strong_proof": True,
        "default_exit_criteria": "TLC explores non-empty reachable state space within declared bounds with 0 invariant violations.",
    },
    "z3": {
        "category": "formal",
        "evidence_type": "smt",
        "compatible_adapters": ("z3", "plugin"),
        "strong_proof": True,
        "default_exit_criteria": "Z3 solver returns exact UNSAT for negated safety property (and SAT for positive control).",
    },
    "lean": {
        "category": "formal",
        "evidence_type": "model_proof",
        "compatible_adapters": ("lean", "plugin"),
        "strong_proof": True,
        "default_exit_criteria": "Lean compiles proof with 0 sorry/admit/axiom shortcuts and rejects negative control proof.",
    },
    # Independent reviews
    "spec_review": {
        "category": "review",
        "evidence_type": "review",
        "compatible_adapters": ("review", "plugin"),
        "strong_proof": True,
        "default_exit_criteria": "Independent spec review completes with zero unresolved blocking gaps or ambiguities.",
    },
    "code_review": {
        "category": "review",
        "evidence_type": "review",
        "compatible_adapters": ("review", "plugin"),
        "strong_proof": True,
        "default_exit_criteria": "Independent read-only code review completes with all blocking findings fixed and re-verified.",
    },
    "adversarial_review": {
        "category": "review",
        "evidence_type": "review",
        "compatible_adapters": ("review", "plugin"),
        "strong_proof": True,
        "default_exit_criteria": "Adversarial reviewer attempts to break invariants/PASS conditions and all findings are resolved.",
    },
}

# Aliases mapping obligations/evidence_types method tokens to catalog keys
_METHOD_TOKEN_ALIASES: dict[str, str] = {
    "browser": "browser_e2e",
    "fault": "fault_injection",
    "mutation_matrix": "mutation",
    "review": "code_review",
    "model_checking": "tlc",
    "smt": "z3",
    "theorem_proving": "lean",
    "examples": "unit",
    "example": "unit",
}

_STRONG_METHODS = frozenset(
    {k for k, v in METHOD_CATALOG.items() if v["strong_proof"]}
    | {"browser", "fault", "mutation_matrix", "review", "model_checking", "smt", "theorem_proving"}
)

_INFRA_CRASH_TOKENS = frozenset(
    {
        "SyntaxError",
        "IndentationError",
        "TabError",
        "ImportError",
        "ModuleNotFoundError",
        "NameError",
        "SetupError",
        "SetupCrash",
        "setup_crash",
        "infra_error",
        "compile_error",
        "import_error",
    }
)

# Forbidden N/A excuses (English + Vietnamese)
_FORBIDDEN_NA_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "missing_tool_not_valid_na",
        re.compile(
            r"\b(missing\s+tool|tool\s+(is\s+)?(missing|not\s+installed|unavailable)|no\s+tool|not\s+installed|cannot\s+install|thi[eế]u\s+tool|kh[oô]ng\s+c[oó]\s+tool|ch[uư]a\s+c[aà]i)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "out_of_time_not_valid_na",
        re.compile(
            r"\b(out\s+of\s+time|no\s+time|time\s+(limit|constraint|budget)|too\s+slow|deadline|h[eế]t\s+th[oờ]i\s+gian|kh[oô]ng\s+[dđ][uủ]\s+th[oờ]i\s+gian)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "agent_unfamiliar_not_valid_na",
        re.compile(
            r"\b((agent\s+)?(doesn'?t|does\s+not|don'?t|do\s+not)\s+know\s+how|unfamiliar|don'?t\s+know\s+this\s+tool|too\s+hard|kh[oô]ng\s+bi[eế]t\s+d[uù]ng)\b",
            re.IGNORECASE,
        ),
    ),
)

_WEAK_ORACLE_RE = re.compile(
    r"^\s*(same\s+(function|code|implementation)|implementation\s+itself|self|none|n/?a|tbd|todo)\s*$",
    re.IGNORECASE,
)

# Multi-stack integration matrix with explicit verification levels
STACK_ADAPTER_MATRIX: dict[str, dict[str, Any]] = {
    "python": {
        "stack": "python",
        "verification_level": "end_to_end",
        "tools": {
            "unit": {
                "tool": "pytest",
                "adapter": "junit",
                "install": "indraloom setup --full --apply",
                "run": "pytest -q",
            },
            "property": {
                "tool": "hypothesis",
                "adapter": "property",
                "install": "indraloom setup --full --apply",
                "run": "pytest -q --hypothesis-show-statistics",
            },
            "stateful": {
                "tool": "hypothesis",
                "adapter": "stateful",
                "install": "indraloom setup --full --apply",
                "run": "pytest -q --hypothesis-show-statistics",
            },
            "mutation": {
                "tool": "python_mutation",
                "adapter": "python_mutation",
                "install": "indraloom setup --full --apply",
                "run": "indraloom verify",
            },
            "browser_e2e": {
                "tool": "playwright",
                "adapter": "browser",
                "install": "indraloom setup --full --apply",
                "run": "indraloom verify",
            },
            "journey": {
                "tool": "playwright",
                "adapter": "journey",
                "install": "indraloom setup --full --apply",
                "run": "indraloom verify",
            },
        },
    },
    "typescript": {
        "stack": "typescript",
        "verification_level": "end_to_end",
        "tools": {
            "unit": {"tool": "vitest", "adapter": "junit", "install": "npm ci", "run": "npx vitest run"},
            "property": {
                "tool": "fast-check",
                "adapter": "plugin",
                "install": "npm install -D vitest fast-check",
                "run": "npx vitest run",
            },
            "stateful": {
                "tool": "fast-check",
                "adapter": "plugin",
                "install": "npm install -D vitest fast-check",
                "run": "npx vitest run",
            },
            "mutation": {
                "tool": "stryker",
                "adapter": "plugin",
                "install": "npm install -D @stryker-mutator/core @stryker-mutator/vitest-runner",
                "run": "npx stryker run",
            },
            "browser_e2e": {
                "tool": "playwright",
                "adapter": "journey",
                "install": "npm install -D @playwright/test && npx playwright install chromium",
                "run": "npx playwright test",
            },
            "journey": {
                "tool": "playwright",
                "adapter": "journey",
                "install": "npm install -D @playwright/test && npx playwright install chromium",
                "run": "npx playwright test",
            },
        },
    },
    "java": {
        "stack": "java",
        "verification_level": "verified_integration",
        "tools": {
            "unit": {"tool": "junit5", "adapter": "junit", "install": "mvn test-compile", "run": "mvn test"},
            "property": {
                "tool": "jqwik",
                "adapter": "plugin",
                "install": "Add net.jqwik:jqwik test dependency",
                "run": "mvn test",
            },
            "stateful": {
                "tool": "jqwik",
                "adapter": "plugin",
                "install": "Add net.jqwik:jqwik test dependency",
                "run": "mvn test",
            },
            "mutation": {
                "tool": "pit",
                "adapter": "plugin",
                "install": "Configure org.pitest:pitest-maven",
                "run": "mvn org.pitest:pitest-maven:mutationCoverage",
            },
        },
    },
    "rust": {
        "stack": "rust",
        "verification_level": "verified_integration",
        "tools": {
            "unit": {
                "tool": "cargo-test",
                "adapter": "plugin",
                "install": "rustup component add cargo",
                "run": "cargo test",
            },
            "property": {
                "tool": "proptest",
                "adapter": "plugin",
                "install": "cargo add --dev proptest",
                "run": "cargo test",
            },
            "stateful": {
                "tool": "proptest",
                "adapter": "plugin",
                "install": "cargo add --dev proptest",
                "run": "cargo test",
            },
            "mutation": {
                "tool": "cargo-mutants",
                "adapter": "plugin",
                "install": "cargo install cargo-mutants",
                "run": "cargo mutants --json",
            },
        },
    },
    "go": {
        "stack": "go",
        "verification_level": "verified_integration",
        "tools": {
            "unit": {
                "tool": "go-test",
                "adapter": "plugin",
                "install": "go mod download",
                "run": "go test ./...",
            },
            "property": {
                "tool": "go-fuzz",
                "adapter": "plugin",
                "install": "go mod download",
                "run": "go test -fuzz=Fuzz -fuzztime=10s ./...",
            },
            "concurrency": {
                "tool": "go-test-race",
                "adapter": "plugin",
                "install": "go mod download",
                "run": "go test -race -count=5 ./...",
            },
        },
    },
}


def _canonical_method(token: str) -> str:
    low = token.strip().lower()
    return _METHOD_TOKEN_ALIASES.get(low, low)


def _digest_json(obj: Any) -> str:
    return hashlib.sha256(
        json.dumps(obj, sort_keys=True, allow_nan=False, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def is_known_or_custom_method(
    method_name: str, *, custom_methods: dict[str, dict[str, Any]] | None = None
) -> bool:
    """Return True if method_name is in METHOD_CATALOG, an alias, or a valid custom method."""
    if not isinstance(method_name, str) or not method_name.strip():
        return False
    canon = _canonical_method(method_name)
    if canon in METHOD_CATALOG:
        return True
    if custom_methods and (method_name in custom_methods or canon in custom_methods):
        return True
    if canon.startswith("custom:") and len(canon) > len("custom:"):
        return True
    return False


def get_stack_integration_schema(stack: str) -> dict[str, Any]:
    """Return the verified integration schema for a supported stack."""
    key = stack.strip().lower()
    aliases = {
        "py": "python",
        "ts": "typescript",
        "js": "typescript",
        "node": "typescript",
        "rs": "rust",
        "golang": "go",
    }
    key = aliases.get(key, key)
    if key not in STACK_ADAPTER_MATRIX:
        raise ValueError(f"Unsupported stack {stack!r}; supported: {sorted(STACK_ADAPTER_MATRIX)}")
    return dict(STACK_ADAPTER_MATRIX[key])


def validate_verification_plan(
    plan: dict[str, Any],
    *,
    mandatory_obligations: list[str] | set[str] | None = None,
    custom_methods: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Validate a pre-code Verification Plan against Section 5 requirements.

    Checks:
    - Schema version and pre-code structure
    - Requirement -> invariant_id -> risk -> required/supplemental methods -> independent oracle
      -> tool/fixture/data/seed/bounds -> positive & negative controls -> artifact kind -> exit criteria
    - N/A entries have verifiable rationale and never use forbidden excuses
      ("missing tool", "out of time", "agent doesn't know how")
    - Mandatory obligations are never dropped or marked N/A
    """
    errors: list[str] = []
    warnings: list[str] = []
    covered_methods: set[str] = set()
    covered_obligations: set[str] = set()
    na_methods: set[str] = set()

    if not isinstance(plan, dict):
        return {
            "valid": False,
            "errors": ["verification_plan must be a JSON object"],
            "warnings": [],
            "covered_methods": [],
            "covered_obligations": [],
            "na_methods": [],
            "plan_digest": None,
        }

    if plan.get("schema") != VERIFICATION_PLAN_SCHEMA:
        errors.append(f"schema must be {VERIFICATION_PLAN_SCHEMA!r} (got {plan.get('schema')!r})")

    stage = plan.get("stage")
    if stage is not None and str(stage).strip().lower() not in (
        "pre_code",
        "design",
        "plan",
        "scope_approved",
    ):
        errors.append(f"stage must be a pre-code stage (e.g. 'pre_code'), got {stage!r}")

    declared_custom: dict[str, dict[str, Any]] = {}
    if isinstance(custom_methods, dict):
        declared_custom.update(custom_methods)
    raw_custom = plan.get("custom_methods")
    if isinstance(raw_custom, dict):
        for cm_name, cm_meta in raw_custom.items():
            if not isinstance(cm_name, str) or not cm_name.strip() or not isinstance(cm_meta, dict):
                errors.append(f"custom_methods[{cm_name!r}] must map a nonblank name to an object")
                continue
            for req_field in ("oracle", "artifact_kind", "exit_criteria"):
                val = cm_meta.get(req_field)
                if not isinstance(val, str) or not val.strip():
                    errors.append(f"custom_methods[{cm_name!r}].{req_field} must be a nonblank string")
            declared_custom[cm_name.strip().lower()] = cm_meta

    entries = plan.get("entries")
    if not isinstance(entries, list) or not entries:
        errors.append("entries must be a non-empty list of requirement verification mappings")
        entries = []

    for idx, entry in enumerate(entries):
        prefix = f"entries[{idx}]"
        if not isinstance(entry, dict):
            errors.append(f"{prefix} must be an object")
            continue

        for req_str in ("requirement_id", "invariant_id", "artifact_kind", "exit_criteria"):
            val = entry.get(req_str)
            if not isinstance(val, str) or not val.strip():
                errors.append(f"{prefix}.{req_str} is required and must be a nonblank string")

        risk = entry.get("risk")
        if not isinstance(risk, str) or risk.strip().lower() not in _VALID_RISKS:
            errors.append(f"{prefix}.risk must be one of {sorted(_VALID_RISKS)} (got {risk!r})")

        oracle = entry.get("independent_oracle")
        if not isinstance(oracle, str) or not oracle.strip():
            errors.append(f"{prefix}.independent_oracle is required and must be a nonblank string")
        elif _WEAK_ORACLE_RE.match(oracle):
            errors.append(
                f"{prefix}.independent_oracle must be independent of the implementation (got {oracle!r})"
            )

        req_methods = entry.get("required_methods")
        if not isinstance(req_methods, list) or not req_methods:
            errors.append(f"{prefix}.required_methods must be a non-empty list of verification methods")
        else:
            for m in req_methods:
                if not isinstance(m, str) or not is_known_or_custom_method(m, custom_methods=declared_custom):
                    errors.append(f"{prefix}.required_methods contains unknown method {m!r}")
                else:
                    covered_methods.add(_canonical_method(m))

        supp_methods = entry.get("supplemental_methods", [])
        if not isinstance(supp_methods, list):
            errors.append(f"{prefix}.supplemental_methods must be a list when provided")
        else:
            for m in supp_methods:
                if not isinstance(m, str) or not is_known_or_custom_method(m, custom_methods=declared_custom):
                    errors.append(f"{prefix}.supplemental_methods contains unknown method {m!r}")
                else:
                    covered_methods.add(_canonical_method(m))

        tool_spec = entry.get("tool_spec")
        if not isinstance(tool_spec, dict):
            errors.append(f"{prefix}.tool_spec must be an object with tool, fixture, data, and seed/bounds")
        else:
            for tk in ("tool", "fixture", "data"):
                tv = tool_spec.get(tk)
                if not isinstance(tv, str) or not tv.strip():
                    errors.append(f"{prefix}.tool_spec.{tk} must be a nonblank string")
            if tool_spec.get("seed") is None and tool_spec.get("bounds") is None:
                errors.append(f"{prefix}.tool_spec must specify 'seed' and/or 'bounds'")

        for ctrl_key in ("positive_controls", "negative_controls"):
            ctrls = entry.get(ctrl_key)
            if (
                not isinstance(ctrls, list)
                or not ctrls
                or not all(isinstance(c, str) and c.strip() for c in ctrls)
            ):
                errors.append(
                    f"{prefix}.{ctrl_key} must be a non-empty list of nonblank control descriptions"
                )

        ob_ids = entry.get("obligation_ids", [])
        if isinstance(ob_ids, list):
            for oid in ob_ids:
                if isinstance(oid, str) and oid.strip():
                    covered_obligations.add(oid.strip())

    # Validate N/A entries
    mandatory_set = {str(x).strip() for x in (mandatory_obligations or []) if str(x).strip()}
    mandatory_methods_lower = {_canonical_method(x) for x in mandatory_set}
    na_list = plan.get("not_applicable", [])
    if not isinstance(na_list, list):
        errors.append("not_applicable must be a list when provided")
        na_list = []

    for idx, item in enumerate(na_list):
        prefix = f"not_applicable[{idx}]"
        if not isinstance(item, dict):
            errors.append(f"{prefix} must be an object with 'method' and 'rationale'")
            continue
        method = item.get("method")
        rationale = item.get("rationale")
        if not isinstance(method, str) or not method.strip():
            errors.append(f"{prefix}.method must be a nonblank string")
            continue
        canon_m = _canonical_method(method)
        na_methods.add(canon_m)

        if method.strip() in mandatory_set or canon_m in mandatory_methods_lower:
            errors.append(f"{prefix}: cannot mark mandatory obligation/method {method!r} as not_applicable")

        if not isinstance(rationale, str) or len(rationale.strip()) < 10:
            errors.append(f"{prefix}.rationale must be a verifiable explanation (>=10 chars)")
            continue
        for code, pat in _FORBIDDEN_NA_PATTERNS:
            if pat.search(rationale):
                errors.append(f"{prefix}.rationale rejected ({code}): {rationale!r}")

    # Ensure no mandatory obligations were silently dropped
    for mob in sorted(mandatory_set):
        canon_mob = _canonical_method(mob)
        if mob not in covered_obligations and canon_mob not in covered_methods:
            errors.append(f"mandatory_obligation_dropped:{mob}")

    return {
        "valid": not errors,
        "errors": errors,
        "warnings": warnings,
        "covered_methods": sorted(covered_methods),
        "covered_obligations": sorted(covered_obligations),
        "na_methods": sorted(na_methods),
        "plan_digest": _digest_json(plan) if not errors else None,
    }


def _has_infra_crash_signal(ev: dict[str, Any], det: dict[str, Any]) -> str | None:
    if (
        det.get("compile_error")
        or det.get("import_error")
        or det.get("infra_error")
        or det.get("setup_crash")
        or det.get("setup_error")
        or (isinstance(det.get("infra_errors"), int) and det["infra_errors"] > 0)
        or str(det.get("outcome") or "").lower()
        in ("infra_error", "compile_error", "import_error", "setup_crash")
    ):
        return str(det.get("error_type") or det.get("outcome") or "infra_error")
    for field in (
        ev.get("summary"),
        det.get("error_type"),
        det.get("exception"),
        det.get("stderr"),
        det.get("traceback"),
    ):
        if isinstance(field, str) and field:
            for tok in _INFRA_CRASH_TOKENS:
                if tok in field:
                    return tok
    return None


def validate_runner_provenance(
    method_token: str,
    evidence: dict[str, Any],
    *,
    expected_subject: str | None = None,
    expected_policy: str | None = None,
    check_config: dict[str, Any] | None = None,
    require_full_provenance: bool = False,
) -> dict[str, Any]:
    """Validate real runner provenance and reject weak/spoofed evidence for a method token.

    Enforces Section 5 rules:
    - Rejects command exit 0, filename heuristics (e.g. property.test.ts), JUnit XML labels,
      and build artifacts as proof for strong methods (property/stateful/mutation/concurrency/browser/review/formal).
    - Validates runner provenance fields when present or when require_full_provenance=True.
    - Rejects 0 tests, all-skipped runs, runner errors, stale/replayed digests.
    - Enforces mutation (green baseline + killed >= 1 + surviving reported + infra crash != kill),
      concurrency (>=2 workers/connections + real contention; rejects sync Promise.all wrapper),
      and browser journey (UI interactions + effect assertions; rejects GET-only/HTTP 200/static DOM).
    """
    reasons: list[str] = []
    if not isinstance(evidence, dict):
        return {
            "valid": False,
            "reason_code": "method_evidence_mismatch:malformed_evidence",
            "reasons": ["evidence must be an object"],
            "provenance_level": "invalid",
        }

    canon_method = _canonical_method(method_token)
    ev_kind = str(evidence.get("kind", "unknown")).strip().lower()
    det = evidence.get("details") if isinstance(evidence.get("details"), dict) else {}
    prov = det.get("provenance") if isinstance(det.get("provenance"), dict) else {}
    has_prov = "provenance" in det or require_full_provenance

    # 1. Weak adapter / spoofing rejection for strong methods
    if canon_method in _STRONG_METHODS or method_token.strip().lower() in _STRONG_METHODS:
        if ev_kind == "command":
            reasons.append(f"method_evidence_mismatch:command_exit_zero_insufficient_for_{canon_method}")
        elif ev_kind in ("build", "build_provenance"):
            reasons.append(f"method_evidence_mismatch:build_not_proof_for_{canon_method}")
        elif ev_kind == "junit":
            reasons.append(f"method_evidence_mismatch:junit_label_not_proof_for_{canon_method}")

        if det.get("filename_only_match") is True or prov.get("filename_only_match") is True:
            reasons.append(f"method_evidence_mismatch:filename_heuristic_rejected_for_{canon_method}")

        # Detect filename-only spoofing in argv/file when no real runner provenance exists
        raw_argv = evidence.get("argv") or det.get("argv") or (check_config or {}).get("argv")
        if ev_kind in ("command", "junit") and isinstance(raw_argv, list):
            joined = " ".join(str(a) for a in raw_argv)
            if re.search(
                r"(property|mutation|browser|journey|review)\.(test|spec)\.(ts|js|py)", joined, re.I
            ):
                reasons.append(f"method_evidence_mismatch:filename_heuristic_rejected_for_{canon_method}")

    # 2. Execution count / all-skipped / runner error checks
    if det.get("runner_error") or prov.get("runner_error"):
        reasons.append("method_evidence_mismatch:runner_error")

    executed_cases = prov.get("executed_cases", det.get("executed_cases"))
    # A nested claim must not hide a zero/error reported by the adapter itself.
    for source in (det, prov):
        if source.get("executed") == []:
            reasons.append("method_evidence_mismatch:zero_executed_cases")
        if source.get("all_skipped") is True:
            reasons.append("method_evidence_mismatch:all_tests_skipped")
        for field in ("executed_cases", "total_cases"):
            if field in source and (type(source[field]) is not int or source[field] <= 0):
                reasons.append("method_evidence_mismatch:zero_executed_cases")
        total = source.get("total_cases", prov.get("total_cases", det.get("total_cases")))
        skipped = source.get("skipped_cases", source.get("skipped"))
        if type(total) is int and type(skipped) is int and skipped >= total:
            reasons.append("method_evidence_mismatch:all_tests_skipped")

    ev_count = evidence.get("count")
    if "count" in evidence and (type(ev_count) is not int or ev_count <= 0):
        reasons.append("method_evidence_mismatch:zero_executed_cases")

    # 3. Full runner provenance validation (when provenance block is supplied or explicitly required)
    if has_prov:
        for req_field in ("tool", "tool_version", "subject_digest", "policy_digest", "checker", "scope"):
            val = prov.get(req_field)
            if not isinstance(val, str) or not val.strip():
                reasons.append(f"method_evidence_mismatch:missing_provenance_{req_field}")

        if expected_subject is not None:
            subj = prov.get("subject_digest")
            if isinstance(subj, str) and subj.strip() and subj.strip() != expected_subject:
                reasons.append("method_evidence_mismatch:stale_subject_digest")

        if expected_policy is not None:
            pol = prov.get("policy_digest")
            if isinstance(pol, str) and pol.strip() and pol.strip() != expected_policy:
                reasons.append("method_evidence_mismatch:stale_policy_digest")

        if not isinstance(executed_cases, int) or executed_cases <= 0:
            if "method_evidence_mismatch:zero_executed_cases" not in reasons:
                reasons.append("method_evidence_mismatch:missing_or_zero_executed_cases")

        art_digest = prov.get("artifact_digest")
        if not isinstance(art_digest, str) or not _HEX64_RE.match(art_digest.strip()):
            reasons.append("method_evidence_mismatch:invalid_or_missing_artifact_digest")

        if canon_method in ("property", "stateful"):
            if prov.get("seed") is None and det.get("seed") is None:
                reasons.append("method_evidence_mismatch:missing_property_seed")
            if (
                evidence.get("status") == "fail"
                and prov.get("counterexample") is None
                and det.get("counterexample") is None
            ):
                reasons.append("method_evidence_mismatch:missing_counterexample_on_failure")

        controls = prov.get("controls") if isinstance(prov.get("controls"), dict) else det.get("controls")
        if isinstance(controls, dict):
            if controls.get("positive") is False or controls.get("positive") == "fail":
                reasons.append("method_evidence_mismatch:positive_control_failed")
            if controls.get("negative") is False or controls.get("negative") == "fail":
                reasons.append("method_evidence_mismatch:negative_control_failed")

    # 4. Mutation-specific proof checks
    if canon_method == "mutation":
        crash = _has_infra_crash_signal(evidence, det)
        if crash is not None:
            reasons.append(f"method_evidence_mismatch:mutation_infra_crash_not_kill:{crash}")
        baseline_ok = prov.get("baseline_passed", det.get("baseline_passed"))
        if baseline_ok is False:
            reasons.append("method_evidence_mismatch:mutation_baseline_not_green")
        elif has_prov and baseline_ok is not True:
            reasons.append("method_evidence_mismatch:mutation_missing_green_baseline")

        killed = prov.get("killed", det.get("killed"))
        if killed is not None and (type(killed) is not int or killed < 1):
            reasons.append("method_evidence_mismatch:mutation_no_killed_mutants")
        elif has_prov and killed is None:
            reasons.append("method_evidence_mismatch:mutation_missing_killed_count")

        surviving = prov.get("surviving", prov.get("survived", det.get("surviving", det.get("survived"))))
        if has_prov and (surviving is None or type(surviving) is not int or surviving < 0):
            reasons.append("method_evidence_mismatch:mutation_missing_surviving_report")

    # 5. Concurrency-specific proof checks
    if canon_method in ("concurrency", "bounded_stress"):
        exec_mode = str(prov.get("execution_mode") or det.get("execution_mode") or "").strip().lower()
        if (
            det.get("sync_promise_all_wrapper") is True
            or prov.get("sync_promise_all_wrapper") is True
            or exec_mode in ("sync_promise_all", "synchronous", "single_thread_mock")
        ):
            reasons.append("method_evidence_mismatch:concurrency_sync_promise_all_rejected")

        workers = prov.get("workers", prov.get("connections", det.get("workers", det.get("connections"))))
        if workers is not None and (type(workers) is not int or workers < 2):
            reasons.append("method_evidence_mismatch:concurrency_requires_multiple_workers")
        elif has_prov and workers is None:
            reasons.append("method_evidence_mismatch:concurrency_missing_worker_count")

        real_contention = prov.get("real_contention", det.get("real_contention"))
        race_detector = prov.get("race_detector", det.get("race_detector"))
        interleavings = prov.get("interleavings", det.get("interleavings"))
        if real_contention is False:
            reasons.append("method_evidence_mismatch:concurrency_no_real_contention")
        elif has_prov and not (
            real_contention is True
            or race_detector is True
            or (isinstance(interleavings, int) and interleavings > 0)
        ):
            reasons.append("method_evidence_mismatch:concurrency_missing_contention_proof")

    # 6. Browser / journey-specific proof checks
    if canon_method in ("browser_e2e", "journey"):
        if (
            det.get("http_get_only") is True
            or prov.get("http_get_only") is True
            or det.get("get_only") is True
            or prov.get("get_only") is True
            or det.get("http_status_only") is True
            or prov.get("http_status_only") is True
            or det.get("static_dom_only") is True
            or prov.get("static_dom_only") is True
        ):
            reasons.append("method_evidence_mismatch:browser_get_or_static_dom_rejected")

        # A native browser layout audit can cover `browser`, never `journey` by itself.
        needs_actions = has_prov or method_token.strip().lower() != "browser" or ev_kind == "journey"
        interactions = prov.get("interactions", det.get("interactions"))
        actions = prov.get("actions", det.get("actions"))
        if interactions is not None and (type(interactions) is not int or interactions < 1):
            reasons.append("method_evidence_mismatch:browser_missing_ui_interactions")
        elif isinstance(actions, list) and not any(
            re.match(
                r"^(click|dblclick|fill|press|type|select|selectoption|check|uncheck|tap|drag|hover|scroll|submit)\b",
                str(action.get("action", "") if isinstance(action, dict) else action).strip(),
                re.I,
            )
            for action in actions
        ):
            reasons.append("method_evidence_mismatch:browser_missing_ui_interactions")
        elif needs_actions and interactions is None and not (isinstance(actions, list) and actions):
            reasons.append("method_evidence_mismatch:browser_missing_ui_interactions")

        effect_assertions = prov.get("effect_assertions", det.get("effect_assertions"))
        assertions = prov.get("assertions", det.get("assertions"))
        if effect_assertions is not None and (type(effect_assertions) is not int or effect_assertions < 1):
            reasons.append("method_evidence_mismatch:browser_missing_effect_assertions")
        elif isinstance(assertions, list) and not assertions:
            reasons.append("method_evidence_mismatch:browser_missing_effect_assertions")
        elif needs_actions and effect_assertions is None:
            # Only an executed effect count is evidence, not free-form assertion labels.
            reasons.append("method_evidence_mismatch:browser_missing_effect_assertions")

    deduped = list(dict.fromkeys(reasons))
    return {
        "valid": not deduped,
        "reason_code": deduped[0] if deduped else None,
        "reasons": deduped,
        "provenance_level": "verified_runner"
        if (not deduped and has_prov)
        else ("basic" if not deduped else "rejected"),
    }


def format_evidence_mismatch_guidance(
    obligation_id: str,
    method: str,
    reason: str,
    *,
    stack: str = "python",
    evidence_path: str | None = None,
) -> dict[str, Any]:
    """Build actionable per-obligation guidance when method_evidence_mismatch or missing evidence occurs."""
    canon = _canonical_method(method)
    meta = METHOD_CATALOG.get(canon)
    compatible = list(meta["compatible_adapters"]) if meta else ["plugin"]
    exit_criteria = (
        meta["default_exit_criteria"]
        if meta
        else f"Produce valid typed runner evidence satisfying method {method!r} with executed_cases > 0."
    )

    try:
        stack_info = get_stack_integration_schema(stack)
    except ValueError:
        stack_info = STACK_ADAPTER_MATRIX["python"]

    tool_entry = stack_info["tools"].get(canon)
    if tool_entry:
        install_cmd = tool_entry["install"]
        run_cmd = tool_entry["run"]
        adapter_kind = tool_entry["adapter"]
        tool_name = tool_entry["tool"]
    elif canon in ("tlc", "z3", "lean", "model_replay"):
        install_cmd = "indraloom setup --full --apply"
        run_cmd = f"indraloom verify  # runs {canon} adapter"
        adapter_kind = "tlc" if canon == "model_replay" else canon
        tool_name = adapter_kind
    elif canon in ("spec_review", "code_review", "adversarial_review"):
        install_cmd = "No external install required (built-in review workflow)"
        run_cmd = "indraloom review record --task-id <task> --stage <stage> --level agent_independent --reviewer <id> --findings <json>"
        adapter_kind = "review"
        tool_name = "agent_independent_review"
    else:
        install_cmd = "indraloom setup --full --apply"
        run_cmd = "indraloom verify"
        adapter_kind = compatible[0]
        tool_name = adapter_kind

    check_id = re.sub(r"[^a-z0-9_-]+", "-", f"{obligation_id.lower()}-{canon}").strip("-")
    # Snippets describe project-owned inputs, never a recursive invocation of verify.
    templates = {
        "python_mutation": 'source = "src/app.py"\ninclude = ["tests/test_app.py"]\n'
        'argv = ["python", "-m", "unittest", "tests/test_app.py"]\nfingerprint = "AssertionError"',
        "tlc": 'file = "specs/model.tla"\ncfg = "specs/model.cfg"',
        "z3": 'file = "specs/model.smt2"\nexpected = "unsat"',
        "lean": 'file = "specs/model.lean"\ntheorem = "Model.invariant"',
        "journey": 'path = "dist/index.html"\nsteps = [{action="click", selector="#submit"}, '
        '{action="expect_text", selector=".status", value="ok"}]',
        "browser": 'path = "dist/index.html"\nwidths = [375, 1280]',
        "visual": 'expected = "baseline.png"\ncandidate = "actual.png"',
        "property": 'driver = "checks/property.py"\nseed = 17\ndomains = {value = [-1, 0, 1]}',
        "stateful": 'driver = "checks/stateful.py"\nactions = ["add", "remove"]\ndepth = 3',
        "fault": 'driver = "checks/fault.py"\nfaults = ["timeout", "retry"]',
        "calibration": 'argv = ["python", "checks/oracle.py", "{target}"]\npositive = "good.json"\n'
        'negative = "bad.json"\nfingerprint = "DEFECT_FOUND"',
        "regression": 'corpus = "checks/regressions"',
        "junit": 'argv = ["python", "-m", "pytest", "--junitxml={junit}"]',
        "command": 'argv = ["python", "-m", "unittest"]',
    }
    if adapter_kind == "junit" and stack_info["stack"] == "typescript":
        templates["junit"] = 'argv = ["npx", "vitest", "run", "--reporter=junit", "--outputFile={junit}"]'
    if adapter_kind not in templates:
        # A raw test command does not implement the plugin stdin/stdout contract.
        adapter_kind = "plugin"
        launcher = (
            ["node", "verify.mjs"] if stack_info["stack"] == "typescript" else ["python", "checks/verify.py"]
        )
        templates["plugin"] = f"argv = {json.dumps(launcher)}\noptions = {{method = {json.dumps(canon)}}}"
    config_snippet = f'[[checks]]\nid = "{check_id}"\nkind = "{adapter_kind}"\n{templates[adapter_kind]}'
    if canon == "model_replay":
        config_snippet += '\nreplay = "specs/replay.json"\nreplay_argv = ["node", "cli.ts", "model-replay"]'

    resolved_ev_path = evidence_path or f".indraloom/runs/<run-id>/evidence/{check_id}.json"

    return {
        "obligation_id": obligation_id,
        "method": canon,
        "stack": stack_info["stack"],
        "tool": tool_name,
        "reason": reason,
        "compatible_adapters": compatible,
        "install_command": install_cmd,
        "run_command": run_cmd,
        "config_snippet": config_snippet,
        "evidence_path": resolved_ev_path,
        "exit_criteria": exit_criteria,
    }
