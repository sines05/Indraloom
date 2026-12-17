"""M4 Generalized Differential Randomized Testing (DRT): budget, generation, shrinking, replay, and repair."""

from __future__ import annotations

import copy
from datetime import datetime, timezone
from decimal import Decimal
from fractions import Fraction
import hashlib
import os
from pathlib import Path
import re
import secrets
from tempfile import TemporaryDirectory
import time
from typing import Any, Callable

from ..core import digest as core_digest
from .alignment import verify_reference_independence
from .coverage import COVERAGE_PLAN_SCHEMA, evaluate_coverage
from .loop import run_cegis_loop
from .records import dumps_strict, loads_strict
from .trace import redact_text

DRT_CAMPAIGN_SCHEMA = "indraloom.assurance.drt.campaign/v1"
DRT_CASE_SCHEMA = "indraloom.assurance.drt.case/v1"
DRT_RECEIPT_SCHEMA = "indraloom.assurance.drt.receipt/v1"
INPUT_CLASSES = ("valid", "malformed_structure", "semantic_contradiction")
FAILURE_ORIGINS = (
    "implementation_defect",
    "oracle_bug",
    "driver_bug",
    "abstraction_gap",
    "flaky",
)

PR_BUDGET: dict[str, Any] = {
    "name": "pr",
    "version": "1.0.0",
    "min_per_class": {
        "valid": 6,
        "malformed_structure": 3,
        "semantic_contradiction": 3,
    },
    "max_steps": 16,
    "deadline_seconds": 30.0,
    "max_discard_ratio": 0.45,
    "fixed_seeds": [7, 11],
    "fresh_seed_count": 2,
}

RELEASE_BUDGET: dict[str, Any] = {
    "name": "release",
    "version": "1.0.0",
    "min_per_class": {
        "valid": 15,
        "malformed_structure": 6,
        "semantic_contradiction": 6,
    },
    "max_steps": 24,
    "deadline_seconds": 120.0,
    "max_discard_ratio": 0.35,
    "fixed_seeds": [7, 11, 29],
    "fresh_seed_count": 3,
}


def validate_budget(budget: dict[str, Any] | None) -> dict[str, Any]:
    """Validate versioned PR/release/custom DRT campaign budget configuration."""
    if budget is None:
        return copy.deepcopy(PR_BUDGET)
    if not isinstance(budget, dict):
        raise ValueError("budget must be a mapping")
    out = copy.deepcopy(budget)
    name = str(out.get("name") or "custom").strip()
    version = str(out.get("version") or "1.0.0").strip()
    min_cls = out.get("min_per_class")
    if not isinstance(min_cls, dict):
        raise ValueError("budget.min_per_class must be a dictionary")
    cleaned_cls: dict[str, int] = {}
    for cls in INPUT_CLASSES:
        v = min_cls.get(cls, 0)
        if type(v) is not int or v < 0:
            raise ValueError(f"budget.min_per_class[{cls!r}] must be a non-negative integer")
        cleaned_cls[cls] = v
    max_steps = out.get("max_steps", 20)
    if type(max_steps) is not int or max_steps < 1:
        raise ValueError("budget.max_steps must be an integer >= 1")
    deadline = float(out.get("deadline_seconds", 30.0))
    if deadline <= 0:
        raise ValueError("budget.deadline_seconds must be > 0")
    max_discard = float(out.get("max_discard_ratio", 0.5))
    if not (0.0 <= max_discard <= 1.0):
        raise ValueError("budget.max_discard_ratio must be in [0.0, 1.0]")
    fixed_seeds = out.get("fixed_seeds", [7])
    if not isinstance(fixed_seeds, list) or not all(type(s) is int for s in fixed_seeds):
        raise ValueError("budget.fixed_seeds must be a list of integers")
    fresh_cnt = out.get("fresh_seed_count", 1)
    if type(fresh_cnt) is not int or fresh_cnt < 0:
        raise ValueError("budget.fresh_seed_count must be an integer >= 0")
    return {
        "name": name,
        "version": version,
        "min_per_class": cleaned_cls,
        "max_steps": max_steps,
        "deadline_seconds": deadline,
        "max_discard_ratio": max_discard,
        "fixed_seeds": list(fixed_seeds),
        "fresh_seed_count": fresh_cnt,
    }


def budget_digest(budget: dict[str, Any]) -> str:
    """Compute canonical SHA-256 digest of a normalized DRT budget policy."""
    return core_digest(validate_budget(budget))


_BEHAVIORAL_KEYWORDS = frozenset(
    {
        "pass",
        "fail",
        "inconclusive",
        "error",
        "rejected",
        "ok",
        "full",
        "selected",
        "enforce",
        "observe",
        "portable",
        "release",
        "project",
        "custom",
        "pr",
        "command",
        "plugin",
        "junit",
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
        "metamorphic",
        "differential",
        "visual",
        "browser",
        "journey",
        "lean",
        "tlc",
        "z3",
        "theorem_proving",
        "model_checking",
        "smt",
        "mutation_matrix",
        "full_verify",
        "examples",
        "example",
        "unit",
        "schema",
        "review",
        "approval",
        "verify",
        "trace",
        "schedule",
        "observer",
        "boundary",
        "conservation",
        "idempotency",
        "sqlite",
        "links_schema",
        "refinement",
        "lean_proof_receipt",
        "tlc_model_check",
        "z3_smt",
        "spec_quality",
        "exhaustive_bfs",
        "none",
        "reserve",
        "commit",
        "credit",
        "debit",
        "claim",
        "reconcile",
    }
)
_DIGEST_KEYS = frozenset(
    {
        "digest",
        "computed_digest",
        "plan",
        "plan_digest",
        "subject_digest",
        "target_digest",
        "proof_receipt_digest",
        "manifest_digest",
    }
)
_OPAQUE_ID_KEYS = frozenset(
    {
        "subject",
        "actual_subject",
        "policy",
        "case_id",
        "nonce",
        "session_nonce",
        "request_id",
        "run_id",
        "step_id",
        "operation_id",
        "trace_ref",
        "witness_key",
        "id",
        "inv_id",
        "invariant_id",
        "requirement_id",
        "author",
        "approver",
        "checks",
        "negative_controls",
        "witnesses",
        "invariants",
        "requirements",
        "unbound_required_obligations",
    }
)
_NONCE_LIKE_RE = re.compile(
    r"^(?:[0-9a-f]{32,64}|(?:[A-Za-z]+[-_])+\d+(?:[-_]\d+)*|"
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$",
    re.IGNORECASE,
)


def _is_plain_ascii_token(s: str) -> bool:
    return bool(s) and s.isascii() and s.strip() == s and not any(ord(c) < 32 for c in s)


def semantic_scenario_key(input_class: str, payload: Any) -> str:
    """Canonicalize non-behavioral ID/nonce noise while preserving all behavioral distinctions."""
    id_map: dict[str, str] = {}
    digest_map: dict[str, str] = {}

    def _map_id(val: str) -> str:
        if val not in id_map:
            id_map[val] = f"<id:{len(id_map)}>"
        return id_map[val]

    def _map_digest(val: str) -> str:
        if val not in digest_map:
            digest_map[val] = f"<digest:{len(digest_map)}>"
        return digest_map[val]

    def _canon(val: Any, *, key_ctx: str | None = None) -> Any:
        if val is None:
            return ["null"]
        if isinstance(val, bool):
            return ["bool", val]
        if isinstance(val, int):
            return ["int", val]
        if isinstance(val, Fraction):
            return ["fraction", val.numerator, val.denominator]
        if isinstance(val, Decimal):
            return ["decimal", str(val)]
        if isinstance(val, float):
            return ["float", repr(val)]
        if isinstance(val, str):
            low = val.lower()
            if not _is_plain_ascii_token(val):
                return ["str_raw", val]
            if low in _BEHAVIORAL_KEYWORDS or val.lstrip("-").isdigit():
                return ["str", val]
            if key_ctx in _DIGEST_KEYS:
                return ["dig_ref", _map_digest(val)]
            if key_ctx in _OPAQUE_ID_KEYS or _NONCE_LIKE_RE.fullmatch(val):
                return ["id_ref", _map_id(val)]
            if key_ctx == "summary":
                return ["summary_nonempty_ascii"]
            return ["str", val]
        if isinstance(val, list):
            return ["list", [_canon(item, key_ctx=key_ctx) for item in val]]
        if isinstance(val, tuple):
            return ["tuple", [_canon(item, key_ctx=key_ctx) for item in val]]
        if isinstance(val, dict):
            entries = []
            for k, v in sorted(val.items(), key=lambda kv: (type(kv[0]).__name__, str(kv[0]))):
                k_name = k if isinstance(k, str) else f"<{type(k).__name__}:{k!r}>"
                k_tag = ["k_str", k] if isinstance(k, str) else ["k_non_str", type(k).__name__, repr(k)]
                entries.append([k_tag, _canon(v, key_ctx=k_name)])
            return ["dict", entries]
        return ["other", type(val).__name__, repr(val)]

    return core_digest({"input_class": str(input_class), "semantic": _canon(payload)})


def _uncovered_cells(coverage_plan: dict[str, Any] | None) -> list[dict[str, Any]]:
    if not isinstance(coverage_plan, dict):
        return []
    if coverage_plan.get("schema") != COVERAGE_PLAN_SCHEMA:
        return []
    out: list[dict[str, Any]] = []
    for c in coverage_plan.get("cells", []):
        if not isinstance(c, dict):
            continue
        if "applicable" in c and isinstance(c.get("applicable"), bool):
            is_app = (
                c["applicable"]
                if "plan_status" not in c
                else (c.get("plan_status") == "applicable" and c["applicable"])
            )
        else:
            is_app = c.get("plan_status") == "applicable"
        if is_app:
            out.append(c)
    return out


def _sanitize_case_value(val: Any) -> Any:
    if isinstance(val, Fraction):
        return f"{val.numerator}/{val.denominator}" if val.denominator != 1 else val.numerator
    if isinstance(val, Decimal):
        return str(val)
    if isinstance(val, str):
        return redact_text(val)
    if isinstance(val, list):
        return [_sanitize_case_value(x) for x in val]
    if isinstance(val, dict):
        return {redact_text(str(k)): _sanitize_case_value(v) for k, v in val.items()}
    return val


def _stable_fingerprint(divergence_class: str, first_divergence: dict[str, Any] | None) -> str:
    payload = {
        "divergence_class": divergence_class,
        "step": (first_divergence or {}).get("step"),
        "path": (first_divergence or {}).get("path"),
        "obligation": (first_divergence or {}).get("obligation"),
    }
    return hashlib.sha256(core_digest(payload).encode("utf-8")).hexdigest()[:16]


def _default_comparator(
    case_spec: dict[str, Any],
    ref_out: dict[str, Any],
    cand_out: dict[str, Any],
    independent_witness: Callable[[dict[str, Any], dict[str, Any], dict[str, Any]], dict[str, Any]]
    | None = None,
) -> dict[str, Any]:
    """Compare independent reference and candidate executions without allowing double-crash/reject-valid."""
    input_class = case_spec.get("input_class", "valid")
    if ref_out.get("crashed") or cand_out.get("crashed"):
        return {
            "outcome": "infra_error",
            "divergence_class": "runner_crash",
            "first_divergence": {
                "side": "both"
                if (ref_out.get("crashed") and cand_out.get("crashed"))
                else ("reference" if ref_out.get("crashed") else "candidate"),
                "step": 0,
                "path": "process",
                "expected": "clean_execution",
                "actual": ref_out.get("error") or cand_out.get("error") or "crashed",
            },
        }
    if ref_out.get("status") == "inconclusive" or cand_out.get("status") == "inconclusive":
        # Note: for malformed/contradiction Verifier cases, BOTH sides returning 'inconclusive' or fail-closed
        # IS rejected_as_expected when status represents verifier decision rather than runner error.
        if ref_out.get("runner_unresolved") or cand_out.get("runner_unresolved"):
            return {
                "outcome": "unresolved",
                "divergence_class": "unresolved_runner",
                "first_divergence": None,
            }

    if independent_witness is not None:
        wres = independent_witness(case_spec, ref_out, cand_out)
        if wres and wres.get("violation"):
            return {
                "outcome": "diverged",
                "divergence_class": str(wres.get("divergence_class") or "independent_witness_violation"),
                "first_divergence": wres.get("first_divergence")
                or {
                    "side": "both",
                    "step": wres.get("step", 0),
                    "path": wres.get("path", "witness"),
                    "expected": wres.get("expected"),
                    "actual": wres.get("actual"),
                },
            }

    ref_verdict = ref_out.get("verdict") or ref_out.get("status")
    cand_verdict = cand_out.get("verdict") or cand_out.get("status")
    ref_obs = ref_out.get("observation") if "observation" in ref_out else ref_verdict
    cand_obs = cand_out.get("observation") if "observation" in cand_out else cand_verdict

    if input_class == "valid":
        both_rejected = bool(
            (ref_out.get("rejected") and cand_out.get("rejected"))
            or (
                ref_verdict in ("fail", "inconclusive", "error", "rejected")
                and cand_verdict == ref_verdict
                and ref_out.get("expect_accept", True)
            )
        )
        if ref_out.get("rejected") and cand_out.get("rejected"):
            return {
                "outcome": "diverged",
                "divergence_class": "both_rejected_valid_input",
                "first_divergence": {
                    "side": "both",
                    "step": 0,
                    "path": "contract.valid",
                    "expected": "accepted_valid",
                    "actual": "both_rejected",
                },
            }
        if both_rejected and case_spec.get("expect_pass"):
            return {
                "outcome": "diverged",
                "divergence_class": "both_rejected_valid_input",
                "first_divergence": {
                    "side": "both",
                    "step": 0,
                    "path": "verdict",
                    "expected": "pass",
                    "actual": ref_verdict,
                },
            }

    if ref_obs != cand_obs:
        return {
            "outcome": "diverged",
            "divergence_class": str(case_spec.get("divergence_hint") or "observation_mismatch"),
            "first_divergence": {
                "side": "candidate",
                "step": 0,
                "path": "observation",
                "expected": ref_obs,
                "actual": cand_obs,
            },
        }

    if input_class in ("malformed_structure", "semantic_contradiction"):
        if ref_out.get("rejected") or ref_verdict in ("inconclusive", "fail", "rejected"):
            return {
                "outcome": "rejected_as_expected",
                "divergence_class": None,
                "first_divergence": None,
            }
        return {
            "outcome": "diverged",
            "divergence_class": "invalid_input_unexpectedly_accepted",
            "first_divergence": {
                "side": "both",
                "step": 0,
                "path": "contract.invalid",
                "expected": "rejected",
                "actual": ref_obs,
            },
        }

    return {
        "outcome": "matched_valid",
        "divergence_class": None,
        "first_divergence": None,
    }


def _run_side(runner: Callable[[dict[str, Any]], dict[str, Any]], payload: Any) -> dict[str, Any]:
    try:
        res = runner(copy.deepcopy(payload))
        if not isinstance(res, dict):
            return {"crashed": True, "error": f"Non-dict side output: {type(res).__name__}"}
        return res
    except Exception as exc:
        return {"crashed": True, "error": f"{type(exc).__name__}: {exc}"}


def shrink_drt_case(
    case_spec: dict[str, Any],
    *,
    expected_divergence_class: str,
    targets: dict[str, Any],
    comparator: Callable[..., dict[str, Any]],
) -> dict[str, Any]:
    """Minimize counterexample payload via delta debugging while preserving class and causal divergence."""
    payload = copy.deepcopy(case_spec.get("input"))
    ind_witness = targets.get("independent_witness")

    def _still_diverges(candidate_payload: Any) -> bool:
        probe_spec = {**case_spec, "input": candidate_payload}
        r_out = _run_side(targets["reference"], candidate_payload)
        c_out = _run_side(targets["candidate"], candidate_payload)
        cmp_res = comparator(probe_spec, r_out, c_out, ind_witness)
        return cmp_res.get("outcome") == "diverged" and (
            not expected_divergence_class or cmp_res.get("divergence_class") == expected_divergence_class
        )

    def _shrink_value(val: Any, rebuild: Callable[[Any], Any]) -> Any:
        if isinstance(val, dict):
            cur = copy.deepcopy(val)
            # 1) Shrink list/sequence fields by ddmin / prefix removal while preserving fault triggers & order
            for k in sorted(cur):
                v = cur[k]
                if isinstance(v, list) and len(v) > 1:
                    cur[k] = _shrink_list(v, lambda sub: _shrink_check(cur, k, sub, rebuild))
                elif type(v) is int and abs(v) > 0:
                    cur[k] = _shrink_int(v, lambda n: _shrink_check(cur, k, n, rebuild))
                elif isinstance(v, dict):
                    cur[k] = _shrink_value(v, lambda sub_d: rebuild({**cur, k: sub_d}))
            return cur
        if isinstance(val, list) and len(val) > 1:
            return _shrink_list(val, lambda sub: _still_diverges(rebuild(sub)))
        if type(val) is int and abs(val) > 0:
            return _shrink_int(val, lambda n: _still_diverges(rebuild(n)))
        return val

    def _shrink_check(
        mapping: dict[str, Any], key: str, candidate_val: Any, rebuild: Callable[[Any], Any]
    ) -> bool:
        updated = {**mapping, key: candidate_val}
        return _still_diverges(rebuild(updated))

    def _shrink_list(items: list[Any], still_bad: Callable[[list[Any]], bool]) -> list[Any]:
        cur = list(items)
        n = 2
        while len(cur) > 1:
            chunk = max(1, len(cur) // n)
            reduced = False
            i = 0
            while i < len(cur) and len(cur) > 1:
                cand = cur[:i] + cur[i + chunk :]
                if cand and still_bad(cand):
                    cur = cand
                    n = 2
                    reduced = True
                    break
                i += chunk
            if not reduced:
                if n >= len(cur):
                    break
                n = min(len(cur), n * 2)
        return cur

    def _shrink_int(val: int, still_bad: Callable[[int], bool]) -> int:
        if val == 0:
            return 0
        lo, hi = (0, val) if val > 0 else (val, 0)
        best = val
        while (hi - lo) > 1:
            mid = (lo + hi) // 2
            probe = mid
            if still_bad(probe):
                best = probe
                if val > 0:
                    hi = mid
                else:
                    lo = mid
            else:
                if val > 0:
                    lo = mid + 1
                else:
                    hi = mid - 1
        return best

    shrunk = _shrink_value(payload, lambda p: p)
    return shrunk


def _generate_fresh_seeds(count: int, exclude: set[int]) -> list[int]:
    fresh: list[int] = []
    seen = set(exclude)
    while len(fresh) < count:
        cand = secrets.randbelow(2**30) + 1000
        if cand not in seen:
            seen.add(cand)
            fresh.append(cand)
    return fresh


def verify_drt_receipt(
    expected_policy: dict[str, Any],
    observed_receipt: dict[str, Any],
    *,
    expected_scope: str | None = None,
    expected_tool_identity: Any = None,
    require_fresh: bool | None = None,
) -> dict[str, Any]:
    """Verify an observed DRT campaign receipt against an independent reviewer-owned policy."""
    failures: list[str] = []
    try:
        exp = validate_budget(expected_policy)
    except ValueError as exc:
        return {"valid": False, "status": "fail", "reason": "invalid_expected_policy", "reasons": [str(exc)]}

    if not isinstance(observed_receipt, dict):
        return {
            "valid": False,
            "status": "fail",
            "reason": "malformed_drt_receipt",
            "reasons": ["observed_receipt must be a dict"],
        }

    if observed_receipt.get("budget_name") != exp["name"]:
        failures.append(f"budget_preset_mismatch:{observed_receipt.get('budget_name')}!={exp['name']}")
    if observed_receipt.get("budget_version") != exp["version"]:
        failures.append(f"budget_version_mismatch:{observed_receipt.get('budget_version')}!={exp['version']}")
    exp_digest = budget_digest(exp)
    if observed_receipt.get("budget_digest") != exp_digest:
        failures.append("budget_digest_mismatch")

    is_release = exp["name"] == "release"
    must_be_fresh = is_release if require_fresh is None else bool(require_fresh)
    replay_mode = bool(observed_receipt.get("replay_mode"))
    if must_be_fresh and replay_mode:
        failures.append("replay_mode_forbidden_for_release")
    if must_be_fresh and observed_receipt.get("fresh_seed_policy_satisfied") is not True:
        failures.append("fresh_seed_policy_not_satisfied")

    seeds_used = observed_receipt.get("seeds_used")
    fixed_seeds = observed_receipt.get("fixed_seeds")
    fresh_seeds = observed_receipt.get("fresh_seeds")
    if not isinstance(seeds_used, list) or not all(type(s) is int for s in seeds_used):
        failures.append("invalid_seeds_used")
        seeds_used_set: set[int] = set()
    else:
        seeds_used_set = set(seeds_used)

    if not isinstance(fixed_seeds, list) or not all(type(s) is int for s in fixed_seeds):
        failures.append("invalid_fixed_seeds")
        fixed_set: set[int] = set()
    else:
        fixed_set = set(fixed_seeds)
        if not set(exp["fixed_seeds"]).issubset(fixed_set):
            failures.append("missing_required_fixed_seeds")
        if not set(exp["fixed_seeds"]).issubset(seeds_used_set):
            failures.append("fixed_seeds_not_executed")

    if not isinstance(fresh_seeds, list) or not all(type(s) is int for s in fresh_seeds):
        failures.append("invalid_fresh_seeds")
    else:
        if len(set(fresh_seeds)) != len(fresh_seeds):
            failures.append("duplicate_fresh_seeds")
        if set(fresh_seeds) & set(exp["fixed_seeds"]):
            failures.append("fresh_seeds_overlap_fixed_seeds")
        if not set(fresh_seeds).issubset(seeds_used_set):
            failures.append("fresh_seeds_not_executed")
        if must_be_fresh and len(fresh_seeds) < exp["fresh_seed_count"]:
            failures.append(f"insufficient_fresh_seeds:{len(fresh_seeds)}<{exp['fresh_seed_count']}")

    unique_by_class = observed_receipt.get("unique_by_class")
    if not isinstance(unique_by_class, dict):
        failures.append("missing_unique_by_class")
    else:
        for cls, req_min in exp["min_per_class"].items():
            actual_n = unique_by_class.get(cls, 0)
            if type(actual_n) is not int or actual_n < req_min:
                failures.append(f"quota_shortfall:{cls}:{actual_n}<{req_min}")

    max_steps = observed_receipt.get("max_steps")
    if type(max_steps) is not int or max_steps < exp["max_steps"]:
        failures.append(f"max_steps_mismatch:{max_steps}<{exp['max_steps']}")

    deadline = observed_receipt.get("deadline_seconds")
    if not isinstance(deadline, (int, float)) or isinstance(deadline, bool) or deadline <= 0:
        failures.append("invalid_deadline_seconds")
    elif float(deadline) > float(exp["deadline_seconds"]):
        failures.append(f"deadline_exceeds_policy:{deadline}>{exp['deadline_seconds']}")

    obs_max_discard = observed_receipt.get("max_discard_ratio")
    if (
        not isinstance(obs_max_discard, (int, float))
        or isinstance(obs_max_discard, bool)
        or float(obs_max_discard) > float(exp["max_discard_ratio"])
    ):
        failures.append("max_discard_ratio_mismatch")

    actual_discard = observed_receipt.get("discard_ratio", 0.0)
    if (
        not isinstance(actual_discard, (int, float))
        or isinstance(actual_discard, bool)
        or float(actual_discard) > float(exp["max_discard_ratio"])
    ):
        failures.append("excess_discard_ratio")

    tool_id = observed_receipt.get("tool_identity")
    if not tool_id or (isinstance(tool_id, dict) and not any(bool(v) for v in tool_id.values())):
        failures.append("missing_tool_identity")
    elif expected_tool_identity is not None:
        if isinstance(expected_tool_identity, dict) and isinstance(tool_id, dict):
            for k, v in expected_tool_identity.items():
                if tool_id.get(k) != v:
                    failures.append(f"tool_identity_mismatch:{k}")
                    break
        elif tool_id != expected_tool_identity:
            failures.append("tool_identity_mismatch")

    obs_scope = observed_receipt.get("scope")
    if not isinstance(obs_scope, str) or not obs_scope.strip():
        failures.append("missing_scope")
    else:
        exp_scope = expected_scope or (
            expected_policy.get("scope") if isinstance(expected_policy, dict) else None
        )
        if exp_scope is not None and obs_scope != exp_scope:
            failures.append(f"scope_mismatch:{obs_scope}!={exp_scope}")
        elif is_release and obs_scope in ("pr", "portable"):
            failures.append(f"scope_mismatch:{obs_scope}")

    if observed_receipt.get("timed_out"):
        failures.append("budget_deadline_exceeded")
    if observed_receipt.get("diverged", 0) != 0:
        failures.append("drt_divergences_detected")
    if observed_receipt.get("infra_error", 0) != 0:
        failures.append("drt_infra_errors_detected")
    if observed_receipt.get("unresolved", 0) != 0:
        failures.append("drt_unresolved_comparisons")
    if (
        type(observed_receipt.get("matched_valid", 0)) is not int
        or observed_receipt.get("matched_valid", 0) <= 0
    ):
        failures.append("zero_matched_valid_comparisons")
    if observed_receipt.get("status") != "pass":
        failures.append(f"campaign_status_{observed_receipt.get('status')}")

    return {
        "valid": not failures,
        "status": "pass" if not failures else "fail",
        "reason": failures[0] if failures else "verified",
        "reasons": failures,
        "budget_name": exp["name"],
        "budget_digest": exp_digest,
    }


def run_campaign(
    targets: dict[str, Any],
    generator: Callable[..., list[dict[str, Any]] | Any],
    comparator: Callable[..., dict[str, Any]] | None = None,
    coverage_plan: dict[str, Any] | None = None,
    budget: dict[str, Any] | None = None,
    seeds: list[int] | None = None,
    replay_seeds: list[int] | None = None,
) -> dict[str, Any]:
    """Run budgeted M4 DRT campaign across 3 input classes, shrinking & M2 coverage integration."""
    if (
        not isinstance(targets, dict)
        or not callable(targets.get("reference"))
        or not callable(targets.get("candidate"))
    ):
        raise ValueError("targets must define callable 'reference' and 'candidate' sides")

    eff_budget = validate_budget(budget)
    cmp_fn = comparator or _default_comparator
    ind_witness = targets.get("independent_witness")
    cov_observer = targets.get("coverage_observer")

    if replay_seeds is not None and seeds is not None:
        raise ValueError("Cannot specify both seeds and replay_seeds")

    if replay_seeds is not None:
        if (
            not isinstance(replay_seeds, list)
            or not replay_seeds
            or not all(type(s) is int for s in replay_seeds)
        ):
            raise ValueError("replay_seeds must be a non-empty list of integers")
        eff_seeds = list(replay_seeds)
        fixed_used = [s for s in eff_budget["fixed_seeds"] if s in eff_seeds]
        fresh_seeds: list[int] = []
        replay_mode = True
        fresh_seed_policy_satisfied = False
    elif seeds is not None:
        if not isinstance(seeds, list) or not seeds or not all(type(s) is int for s in seeds):
            raise ValueError("seeds must be a non-empty list of integers")
        eff_seeds = list(seeds)
        fixed_used = [s for s in eff_budget["fixed_seeds"] if s in eff_seeds]
        fresh_seeds = []
        replay_mode = True
        fresh_seed_policy_satisfied = False
    else:
        fixed_used = list(eff_budget["fixed_seeds"])
        fresh_seeds = _generate_fresh_seeds(eff_budget["fresh_seed_count"], set(fixed_used))
        eff_seeds = [*fixed_used, *fresh_seeds]
        replay_mode = False
        fresh_seed_policy_satisfied = (
            eff_budget["fresh_seed_count"] > 0 and len(fresh_seeds) >= eff_budget["fresh_seed_count"]
        )

    uncovered = _uncovered_cells(coverage_plan)
    started = time.monotonic()
    deadline = eff_budget["deadline_seconds"]
    timed_out = False

    stats: dict[str, int] = {
        "generated": 0,
        "unique_compared": 0,
        "matched_valid": 0,
        "rejected_as_expected": 0,
        "diverged": 0,
        "unresolved": 0,
        "infra_error": 0,
        "discarded": 0,
    }
    by_class: dict[str, dict[str, int]] = {
        cls: {
            "generated": 0,
            "unique_compared": 0,
            "matched_valid": 0,
            "rejected_as_expected": 0,
            "diverged": 0,
            "unresolved": 0,
            "infra_error": 0,
            "discarded": 0,
        }
        for cls in INPUT_CLASSES
    }
    seen_payload_digests: set[str] = set()
    counterexamples: list[dict[str, Any]] = []
    coverage_observations: list[dict[str, Any]] = []

    raw_cases: list[dict[str, Any]] = []
    for seed in eff_seeds:
        if callable(generator):
            gen_out = generator(seed=seed, budget=eff_budget, uncovered_cells=uncovered)
        elif hasattr(generator, "generate"):
            gen_out = generator.generate(seed=seed, budget=eff_budget, uncovered_cells=uncovered)
        else:
            raise ValueError("generator must be callable or define .generate(...)")
        for item in gen_out:
            raw_cases.append({**item, "_seed": seed})

    for idx, spec in enumerate(raw_cases):
        if time.monotonic() - started > deadline:
            timed_out = True
            break
        cls = str(spec.get("input_class") or "valid")
        if cls not in INPUT_CLASSES:
            cls = "valid"
        stats["generated"] += 1
        by_class[cls]["generated"] += 1

        if spec.get("discarded"):
            stats["discarded"] += 1
            by_class[cls]["discarded"] += 1
            continue

        payload = spec.get("input")
        if spec.get("precondition") is not None and callable(spec["precondition"]):
            if not spec["precondition"](payload):
                stats["discarded"] += 1
                by_class[cls]["discarded"] += 1
                continue

        # Dedup by semantic scenario key so nonce/ID inflation cannot satisfy unique quotas
        p_digest = semantic_scenario_key(cls, payload)
        if p_digest in seen_payload_digests:
            continue
        seen_payload_digests.add(p_digest)

        ref_out = _run_side(targets["reference"], payload)
        cand_out = _run_side(targets["candidate"], payload)
        cmp_res = cmp_fn(spec, ref_out, cand_out, ind_witness)
        outcome = cmp_res.get("outcome", "unresolved")

        stats["unique_compared"] += 1
        by_class[cls]["unique_compared"] += 1

        if outcome in stats:
            stats[outcome] += 1
            by_class[cls][outcome] += 1
        else:
            stats["unresolved"] += 1
            by_class[cls]["unresolved"] += 1

        if callable(cov_observer):
            obs = cov_observer(spec, ref_out, cand_out, cmp_res)
            if isinstance(obs, list):
                coverage_observations.extend(obs)
            elif isinstance(obs, dict):
                coverage_observations.append(obs)

        if outcome == "diverged":
            div_cls = str(cmp_res.get("divergence_class") or "divergence")
            shrunk_payload = shrink_drt_case(
                spec,
                expected_divergence_class=div_cls,
                targets=targets,
                comparator=cmp_fn,
            )
            first_div = cmp_res.get("first_divergence")
            case_id = f"drt-{cls}-{idx:04d}-{p_digest[:8]}"
            ce_record = {
                "schema": DRT_CASE_SCHEMA,
                "case_id": case_id,
                "target": str(targets.get("name") or "target"),
                "input_class": cls,
                "seed": spec.get("_seed"),
                "step_id": spec.get("step_id", f"step-{idx:04d}"),
                "operation_id": spec.get("operation_id"),
                "attempt_id": spec.get("attempt_id", 1),
                "divergence_class": div_cls,
                "fingerprint": _stable_fingerprint(div_cls, first_div),
                "first_divergence": _sanitize_case_value(first_div),
                "original_input": _sanitize_case_value(payload),
                "minimized_input": _sanitize_case_value(shrunk_payload),
                "generator_version": str(spec.get("generator_version") or "1.0.0"),
                "replay_command": str(spec.get("replay_command") or f"indraloom drt replay --case {case_id}"),
                "target_digests": dict(targets.get("target_digests") or {}),
            }
            counterexamples.append(ce_record)

    elapsed = round(time.monotonic() - started, 4)
    discard_ratio = (stats["discarded"] / stats["generated"]) if stats["generated"] > 0 else 0.0
    quota_failures: list[str] = []
    for cls, required_min in eff_budget["min_per_class"].items():
        actual_cnt = by_class[cls]["unique_compared"]
        if actual_cnt < required_min:
            quota_failures.append(f"quota_shortfall:{cls}:{actual_cnt}<{required_min}")
    if stats["matched_valid"] == 0:
        quota_failures.append("zero_matched_valid_comparisons")
    if discard_ratio > eff_budget["max_discard_ratio"]:
        quota_failures.append(
            f"excess_discard_ratio:{discard_ratio:.3f}>{eff_budget['max_discard_ratio']:.3f}"
        )
    if timed_out:
        quota_failures.append("budget_deadline_exceeded")

    coverage_report: dict[str, Any] | None = None
    if coverage_plan is not None and coverage_observations:
        # M2 denominator stays frozen as declared in coverage_plan; DRT only supplies observations
        coverage_report = evaluate_coverage(coverage_plan, coverage_observations, [])

    if stats["diverged"] > 0:
        status = "fail"
    elif stats["infra_error"] > 0 or stats["unresolved"] > 0 or quota_failures:
        status = "inconclusive"
    elif (
        coverage_report is not None
        and coverage_report.get("gate_status", coverage_report.get("status")) != "pass"
    ):
        status = coverage_report.get("gate_status", coverage_report.get("status", "inconclusive"))
    else:
        status = "pass"

    executed_at_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    raw_tool_identity = targets.get("tool_identity")
    if raw_tool_identity is not None:
        tool_identity = copy.deepcopy(raw_tool_identity)
    else:
        tool_identity = {
            "target": str(targets.get("name") or "target"),
            "reference": getattr(targets.get("reference"), "__name__", "callable"),
            "candidate": getattr(targets.get("candidate"), "__name__", "callable"),
        }
    scope = str(
        targets.get("scope") or ("release" if eff_budget["name"] == "release" else eff_budget["name"])
    )
    unique_by_class = {cls: by_class[cls]["unique_compared"] for cls in INPUT_CLASSES}
    observed_receipt = {
        "schema": DRT_RECEIPT_SCHEMA,
        "target": str(targets.get("name") or "target"),
        "status": status,
        "budget_name": eff_budget["name"],
        "budget_version": eff_budget["version"],
        "budget_digest": budget_digest(eff_budget),
        "fixed_seeds": fixed_used,
        "fresh_seeds": fresh_seeds,
        "replay_mode": replay_mode,
        "fresh_seed_policy_satisfied": fresh_seed_policy_satisfied,
        "unique_by_class": unique_by_class,
        "max_steps": eff_budget["max_steps"],
        "deadline_seconds": eff_budget["deadline_seconds"],
        "max_discard_ratio": eff_budget["max_discard_ratio"],
        "discard_ratio": round(discard_ratio, 4),
        "matched_valid": stats["matched_valid"],
        "diverged": stats["diverged"],
        "unresolved": stats["unresolved"],
        "infra_error": stats["infra_error"],
        "timed_out": timed_out,
        "tool_identity": tool_identity,
        "scope": scope,
        "seeds_used": list(eff_seeds),
        "target_digests": dict(targets.get("target_digests") or {}),
        "executed_at_utc": executed_at_utc,
    }

    return {
        "schema": DRT_CAMPAIGN_SCHEMA,
        "target": str(targets.get("name") or "target"),
        "status": status,
        "general_equivalence_proved": False,
        "budget": eff_budget,
        "seeds_used": eff_seeds,
        "fixed_seeds": fixed_used,
        "fresh_seeds": fresh_seeds,
        "replay_mode": replay_mode,
        "fresh_seed_policy_satisfied": fresh_seed_policy_satisfied,
        "observed_receipt": observed_receipt,
        "stats": {**stats, "discard_ratio": round(discard_ratio, 4)},
        "by_class": by_class,
        "quota_failures": quota_failures,
        "counterexamples": counterexamples,
        "coverage_report": coverage_report,
        "target_digests": dict(targets.get("target_digests") or {}),
        "elapsed_seconds": elapsed,
        "executed_at_utc": executed_at_utc,
    }


def replay_case(
    case_ref: dict[str, Any] | Path,
    targets: dict[str, Any],
    *,
    mode: str = "reproduce",
    comparator: Callable[..., dict[str, Any]] | None = None,
    repeat: int = 2,
) -> dict[str, Any]:
    """Replay a recorded DRT case (original & minimized) separating defect reproduction from fix checks."""
    if mode not in ("reproduce", "verify_fix"):
        raise ValueError(f"Unsupported replay mode: {mode!r}")
    if type(repeat) is not int or repeat < 1:
        raise ValueError("repeat must be an integer >= 1")
    if isinstance(case_ref, Path):
        case_rec = loads_strict(case_ref.read_bytes())
    elif isinstance(case_ref, dict):
        case_rec = copy.deepcopy(case_ref)
    else:
        raise ValueError("case_ref must be a dict or Path")
    if case_rec.get("schema") != DRT_CASE_SCHEMA:
        raise ValueError(f"Expected {DRT_CASE_SCHEMA!r}, got {case_rec.get('schema')!r}")

    cmp_fn = comparator or _default_comparator
    ind_witness = targets.get("independent_witness")
    variants: list[tuple[str, Any]] = [("original", case_rec["original_input"])]
    if "minimized_input" in case_rec and case_rec["minimized_input"] != case_rec["original_input"]:
        variants.append(("minimized", case_rec["minimized_input"]))

    runs: list[dict[str, Any]] = []
    outcomes_by_variant: dict[str, list[str]] = {}
    for v_name, payload in variants:
        v_outcomes: list[str] = []
        for rep_idx in range(repeat):
            spec = {
                "input_class": case_rec.get("input_class", "valid"),
                "input": payload,
                "divergence_hint": case_rec.get("divergence_class"),
            }
            r_out = _run_side(targets["reference"], payload)
            c_out = _run_side(targets["candidate"], payload)
            cmp_res = cmp_fn(spec, r_out, c_out, ind_witness)
            outc = str(cmp_res.get("outcome", "unresolved"))
            v_outcomes.append(outc)
            runs.append(
                {
                    "variant": v_name,
                    "attempt": rep_idx + 1,
                    "outcome": outc,
                    "divergence_class": cmp_res.get("divergence_class"),
                    "first_divergence": cmp_res.get("first_divergence"),
                }
            )
        outcomes_by_variant[v_name] = v_outcomes

    all_outcomes = [o for vlist in outcomes_by_variant.values() for o in vlist]
    if "infra_error" in all_outcomes:
        return {
            "case_id": case_rec["case_id"],
            "mode": mode,
            "status": "inconclusive",
            "reason": "infra_error_during_replay",
            "origin": "driver_bug",
            "runs": runs,
        }

    flaky = any(len(set(vlist)) > 1 for vlist in outcomes_by_variant.values())
    if flaky:
        return {
            "case_id": case_rec["case_id"],
            "mode": mode,
            "status": "inconclusive",
            "reason": "flaky_replay",
            "origin": "flaky",
            "runs": runs,
        }

    if mode == "reproduce":
        if all(o == "diverged" for o in all_outcomes):
            origin = str(case_rec.get("expected_origin") or "implementation_defect")
            if origin not in FAILURE_ORIGINS:
                origin = "implementation_defect"
            return {
                "case_id": case_rec["case_id"],
                "mode": mode,
                "status": "reproduced",
                "divergence_class": case_rec.get("divergence_class"),
                "origin": origin,
                "runs": runs,
            }
        return {
            "case_id": case_rec["case_id"],
            "mode": mode,
            "status": "inconclusive",
            "reason": "counterexample_did_not_reproduce",
            "origin": "abstraction_gap",
            "runs": runs,
        }

    # mode == "verify_fix"
    if all(o in ("matched_valid", "rejected_as_expected") for o in all_outcomes):
        return {
            "case_id": case_rec["case_id"],
            "mode": mode,
            "status": "pass",
            "reason": "fix_verified_on_original_and_minimized",
            "runs": runs,
        }
    return {
        "case_id": case_rec["case_id"],
        "mode": mode,
        "status": "fail",
        "reason": "counterexample_still_diverges",
        "origin": "implementation_defect",
        "runs": runs,
    }


def crystallize_drt_case(
    corpus_dir: Path,
    case_record: dict[str, Any],
    *,
    name: str | None = None,
) -> dict[str, Any]:
    """Append-only crystallization of a DRT counterexample into corpus_dir without overwriting."""
    if not isinstance(case_record, dict) or case_record.get("schema") != DRT_CASE_SCHEMA:
        raise ValueError(f"Expected a {DRT_CASE_SCHEMA!r} record")
    target_dir = corpus_dir.resolve()
    if target_dir.is_symlink():
        raise ValueError("Refusing symlink corpus directory")
    target_dir.mkdir(parents=True, exist_ok=True)
    raw_name = re.sub(r"[^A-Za-z0-9._-]+", "-", (name or str(case_record["case_id"]))).strip(".-") or "case"

    rec = copy.deepcopy(case_record)
    rec["crystallized_at_utc"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    rec["digest"] = core_digest(rec)
    serialized = dumps_strict(rec) + "\n"

    idx = 0
    while True:
        fname = f"{raw_name}.json" if idx == 0 else f"{raw_name}-{idx}.json"
        dest = target_dir / fname
        try:
            fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        except FileExistsError:
            idx += 1
            continue
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(serialized)
            handle.flush()
        return {"case_id": rec["case_id"], "path": str(dest), "digest": rec["digest"]}


def replay_drt_corpus(
    corpus_dir: Path,
    targets: dict[str, Any],
    *,
    mode: str = "verify_fix",
    comparator: Callable[..., dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Replay every crystallized DRT corpus entry cleanly against target sides."""
    cdir = corpus_dir.resolve()
    if not cdir.is_dir():
        return {"status": "inconclusive", "reason": "missing_corpus_dir", "total": 0, "results": []}
    files = sorted(f for f in cdir.glob("*.json") if not f.is_symlink() and f.is_file())
    if not files:
        return {"status": "inconclusive", "reason": "empty_corpus_dir", "total": 0, "results": []}
    results = [replay_case(f, targets, mode=mode, comparator=comparator) for f in files]
    if any(r["status"] == "fail" for r in results):
        overall = "fail"
    elif any(r["status"] == "inconclusive" for r in results):
        overall = "inconclusive"
    else:
        overall = "pass"
    return {"status": overall, "total": len(results), "results": results}


def run_drt_repair_loop(
    root: Path,
    *,
    corpus_dir: Path,
    proposer: Callable[[int, list[dict], list[dict]], dict[str, Any]],
    targets_for_candidate: Callable[[Any], dict[str, Any]],
    generator: Callable[..., list[dict[str, Any]]],
    comparator: Callable[..., dict[str, Any]] | None = None,
    budget: dict[str, Any] | None = None,
    fresh_seeds_fn: Callable[[int], list[int]] | None = None,
    max_rounds: int = 4,
    max_seconds: float = 30.0,
) -> dict[str, Any]:
    """CEGIS repair loop integrating DRT corpus verification + fresh-seed campaign checks."""
    eff_budget = validate_budget(budget)
    round_seeds = fresh_seeds_fn or (lambda r: [100 + r * 31, 200 + r * 31])

    def _corpus_verify(cand: Any, existing_ces: list[dict]) -> dict[str, Any]:
        tgts = targets_for_candidate(cand)
        cdir = corpus_dir.resolve()
        files = sorted(cdir.glob("*.json")) if cdir.is_dir() else []
        for f in files:
            r = replay_case(f, tgts, mode="verify_fix", comparator=comparator)
            if r["status"] != "pass":
                loaded = loads_strict(f.read_bytes())
                return {"passed": False, "counterexample": loaded}
        for ce in existing_ces:
            if isinstance(ce, dict) and ce.get("schema") == DRT_CASE_SCHEMA:
                r = replay_case(ce, tgts, mode="verify_fix", comparator=comparator)
                if r["status"] != "pass":
                    return {"passed": False, "counterexample": ce}
        return {"passed": True, "counterexample": None}

    def _gen_verify(cand: Any) -> dict[str, Any]:
        tgts = targets_for_candidate(cand)
        rnd = _gen_verify.calls
        _gen_verify.calls += 1
        camp = run_campaign(
            tgts,
            generator,
            comparator=comparator,
            budget=eff_budget,
            seeds=round_seeds(rnd),
        )
        first_ce = camp["counterexamples"][0] if camp["counterexamples"] else None
        return {
            "passed": camp["status"] == "pass",
            "counterexample": first_ce,
            "campaign": camp,
        }

    _gen_verify.calls = 1

    def _crystallize(ce: dict[str, Any], rnd: int) -> dict[str, Any]:
        if isinstance(ce, dict) and ce.get("schema") == DRT_CASE_SCHEMA:
            return crystallize_drt_case(corpus_dir, ce, name=f"ce-r{rnd}-{ce['case_id']}")
        return {"status": "skipped_non_drt_ce"}

    return run_cegis_loop(
        root,
        proposer=proposer,
        corpus_verifier=_corpus_verify,
        generator_verifier=_gen_verify,
        crystallize_fn=_crystallize,
        max_rounds=max_rounds,
        max_seconds=max_seconds,
    )


VALID_ROUNDING_MODES = frozenset(
    {
        "ROUND_HALF_EVEN",
        "ROUND_HALF_UP",
        "ROUND_DOWN",
        "ROUND_UP",
        "ROUND_CEILING",
        "ROUND_FLOOR",
        "EXACT",
    }
)
DIFF_INPUT_CLASSES = ("valid", "boundary", "invalid", "malformed_structure", "semantic_contradiction")


def to_exact_rational(val: Any) -> Fraction:
    """Convert int, Fraction, Decimal, rational string ('a/b'), or float to exact Fraction."""
    if isinstance(val, bool):
        raise TypeError("Cannot convert bool to exact rational")
    if isinstance(val, Fraction):
        return val
    if isinstance(val, int):
        return Fraction(val, 1)
    if isinstance(val, Decimal):
        return Fraction(val)
    if isinstance(val, float):
        return Fraction(val)
    if isinstance(val, str):
        return Fraction(val.strip())
    if isinstance(val, dict) and "num" in val and "den" in val:
        return Fraction(int(val["num"]), int(val["den"]))
    raise TypeError(f"Unsupported rational value: {val!r}")


def quantize_rational(
    val: Any,
    *,
    quantum: int | Fraction | Decimal = 1,
    rounding: str = "ROUND_HALF_EVEN",
) -> int | Fraction:
    """Round an exact rational to multiples of `quantum` using the declared rounding mode."""
    if rounding not in VALID_ROUNDING_MODES:
        raise ValueError(f"Unsupported rounding mode: {rounding!r}")
    frac = to_exact_rational(val)
    if rounding == "EXACT":
        return frac
    q = to_exact_rational(quantum)
    if q <= 0:
        raise ValueError("quantum must be > 0")
    scaled = frac / q
    num, den = scaled.numerator, scaled.denominator
    quot, rem = divmod(abs(num), den)
    sign = -1 if num < 0 else 1
    if rem == 0:
        rounded_units = sign * quot
    else:
        twice_rem = rem * 2
        if rounding == "ROUND_DOWN":
            rounded_units = sign * quot
        elif rounding == "ROUND_UP":
            rounded_units = sign * (quot + 1)
        elif rounding == "ROUND_CEILING":
            rounded_units = (quot + 1) if sign > 0 else -quot
        elif rounding == "ROUND_FLOOR":
            rounded_units = quot if sign > 0 else -(quot + 1)
        elif rounding == "ROUND_HALF_UP":
            rounded_units = sign * (quot + (1 if twice_rem >= den else 0))
        else:  # ROUND_HALF_EVEN
            if twice_rem > den:
                rounded_units = sign * (quot + 1)
            elif twice_rem < den:
                rounded_units = sign * quot
            else:
                rounded_units = sign * (quot + (1 if quot % 2 == 1 else 0))
    res = Fraction(rounded_units, 1) * q
    return res.numerator if res.denominator == 1 else res


def _normalize_error_class(raw_err: Any, error_taxonomy: dict[str, str] | None) -> str | None:
    if raw_err is None:
        return None
    s = str(raw_err).strip()
    if not s:
        return None
    if not error_taxonomy:
        return s
    if s in error_taxonomy:
        return error_taxonomy[s]
    for pattern, mapped in error_taxonomy.items():
        if pattern in s:
            return mapped
    return s


def _compare_exact_values(
    expected: Any,
    actual: Any,
    *,
    exact_rational_mode: bool = True,
    path: str = "",
) -> tuple[bool, str | None, Any, Any]:
    if isinstance(expected, bool) or isinstance(actual, bool):
        if type(expected) is not type(actual) or expected != actual:
            return False, path or "<root>", expected, actual
        return True, None, None, None
    if (
        exact_rational_mode
        and isinstance(expected, (int, Fraction, Decimal))
        and isinstance(actual, (int, Fraction, Decimal, float))
    ):
        if isinstance(actual, float):
            if Fraction(actual) != Fraction(expected):
                return False, path or "<root>", expected, actual
            return True, None, None, None
        if Fraction(expected) != Fraction(actual):
            return False, path or "<root>", expected, actual
        return True, None, None, None
    if (
        exact_rational_mode
        and isinstance(expected, float)
        and isinstance(actual, (int, Fraction, Decimal, float))
    ):
        if Fraction(expected) != Fraction(actual):
            return False, path or "<root>", expected, actual
        return True, None, None, None
    if type(expected) is not type(actual):
        return False, path or "<root>", expected, actual
    if isinstance(expected, dict):
        if set(expected) != set(actual):
            missing = sorted(set(expected) - set(actual))
            extra = sorted(set(actual) - set(expected))
            key = missing[0] if missing else extra[0]
            sub = f"{path}.{key}" if path else str(key)
            return False, sub, expected.get(key, "<missing>"), actual.get(key, "<missing>")
        for k in sorted(expected):
            sub = f"{path}.{k}" if path else str(k)
            ok, dp, ev, av = _compare_exact_values(
                expected[k], actual[k], exact_rational_mode=exact_rational_mode, path=sub
            )
            if not ok:
                return False, dp, ev, av
        return True, None, None, None
    if isinstance(expected, list):
        if len(expected) != len(actual):
            return False, f"{path or 'root'}.__len__", len(expected), len(actual)
        for idx, (ei, ai) in enumerate(zip(expected, actual)):
            ok, dp, ev, av = _compare_exact_values(
                ei, ai, exact_rational_mode=exact_rational_mode, path=f"{path}[{idx}]"
            )
            if not ok:
                return False, dp, ev, av
        return True, None, None, None
    if expected != actual:
        return False, path or "<root>", expected, actual
    return True, None, None, None


def _execute_diff_side(
    target: Callable[[Any], Any] | list[str],
    payload: Any,
    *,
    root: Path,
    out_dir: Path,
    state_projection: Callable[[Any], Any] | list[str] | None,
    error_taxonomy: dict[str, str] | None,
    timeout: float,
) -> dict[str, Any]:
    from ..process import execute

    raw_res: Any = None
    raised_err_class: str | None = None
    raised_err_msg: str | None = None
    if callable(target):
        try:
            raw_res = target(copy.deepcopy(payload))
        except Exception as exc:
            raised_err_class = type(exc).__name__
            raised_err_msg = str(exc)
    elif isinstance(target, list):
        out_dir.mkdir(parents=True, exist_ok=True)
        proc = execute(
            target,
            root,
            out_dir,
            timeout=timeout,
            stdin=dumps_strict(payload),
        )
        if proc.get("timed_out") or proc.get("error") or proc.get("truncated"):
            return {"infra_error": True, "error": proc.get("error") or "runner_timeout_or_error"}
        stdout = (proc.get("stdout") or "").strip()
        if proc.get("code") != 0:
            return {"infra_error": True, "error": "runner_nonzero_exit"}
        else:
            try:
                raw_res = loads_strict(stdout)
            except (ValueError, UnicodeDecodeError) as exc:
                return {"infra_error": True, "error": f"invalid_json:{exc}"}
    else:
        raise ValueError("Differential target must be callable or command argv list")

    if raised_err_class is not None:
        return {
            "infra_error": False,
            "rejected": True,
            "error_class": _normalize_error_class(raised_err_class, error_taxonomy),
            "error": raised_err_msg,
            "return_value": None,
            "balances": None,
            "entitlements": None,
            "units": None,
            "state_projection": None,
        }

    if not isinstance(raw_res, dict):
        proj_val = state_projection(raw_res) if callable(state_projection) else None
        return {
            "infra_error": False,
            "rejected": False,
            "error_class": None,
            "error": None,
            "return_value": raw_res,
            "balances": None,
            "entitlements": None,
            "units": None,
            "state_projection": proj_val,
        }

    err_cls = raw_res.get("error_class")
    if err_cls is None and raw_res.get("error"):
        err_cls = str(raw_res["error"])
    norm_err = _normalize_error_class(err_cls, error_taxonomy)
    rejected = bool(
        raw_res.get("rejected")
        or norm_err is not None
        or raw_res.get("status") in ("fail", "rejected", "error")
    )
    ret_val = raw_res.get("return_value", raw_res.get("value", raw_res.get("result")))
    if ret_val is None and "observation" in raw_res:
        ret_val = raw_res.get("observation")

    # Preserve application fields outside the optional observation envelope.
    envelope = {
        "value",
        "return_value",
        "result",
        "observation",
        "rejected",
        "error",
        "error_class",
        "state",
        "state_projection",
        "balances",
        "entitlements",
        "units",
    }
    extra = {k: v for k, v in raw_res.items() if k not in envelope}
    raw_state = raw_res.get("state_projection", raw_res.get("state"))
    if callable(state_projection):
        proj_state = state_projection(raw_res)
    elif isinstance(state_projection, list):
        src = raw_state if isinstance(raw_state, dict) else raw_res
        proj_state = {k: src.get(k) for k in state_projection}
    else:
        proj_state = raw_state

    return {
        "infra_error": False,
        "rejected": rejected,
        "error_class": norm_err,
        "error": raw_res.get("error"),
        "return_value": ret_val,
        "application_fields": extra or None,
        "balances": raw_res.get("balances"),
        "entitlements": raw_res.get("entitlements"),
        "units": raw_res.get("units"),
        "state_projection": proj_state,
    }


def _compare_differential_sides(
    case_spec: dict[str, Any],
    ref_out: dict[str, Any],
    cand_out: dict[str, Any],
    *,
    exact_rational_mode: bool = True,
) -> dict[str, Any]:
    if ref_out.get("infra_error") or cand_out.get("infra_error"):
        return {
            "outcome": "infra_error",
            "divergence_class": "runner_infra_error",
            "first_divergence": {
                "side": "reference" if ref_out.get("infra_error") else "candidate",
                "step": 0,
                "path": "runner",
                "expected": "clean_execution",
                "actual": ref_out.get("error") or cand_out.get("error"),
            },
        }

    cls = str(case_spec.get("input_class") or "valid")
    if ref_out["rejected"] != cand_out["rejected"]:
        return {
            "outcome": "diverged",
            "divergence_class": "rejection_mismatch",
            "first_divergence": {
                "side": "candidate",
                "step": 0,
                "path": "rejected",
                "expected": ref_out["rejected"],
                "actual": cand_out["rejected"],
            },
        }
    if ref_out["error_class"] != cand_out["error_class"]:
        return {
            "outcome": "diverged",
            "divergence_class": "error_class_mismatch",
            "first_divergence": {
                "side": "candidate",
                "step": 0,
                "path": "error_class",
                "expected": ref_out["error_class"],
                "actual": cand_out["error_class"],
            },
        }
    if (
        cls == "valid"
        and ref_out["rejected"]
        and cand_out["rejected"]
        and case_spec.get("expect_accept", True)
    ):
        return {
            "outcome": "diverged",
            "divergence_class": "both_rejected_valid_input",
            "first_divergence": {
                "side": "both",
                "step": 0,
                "path": "contract.valid",
                "expected": "accepted_valid",
                "actual": "both_rejected",
            },
        }
    if cls in ("invalid", "malformed_structure", "semantic_contradiction") and not ref_out["rejected"]:
        return {
            "outcome": "diverged",
            "divergence_class": "invalid_input_unexpectedly_accepted",
            "first_divergence": {
                "side": "both",
                "step": 0,
                "path": "contract.invalid",
                "expected": "rejected",
                "actual": "accepted",
            },
        }

    for field in (
        "return_value",
        "balances",
        "entitlements",
        "units",
        "state_projection",
        "application_fields",
    ):
        ok, div_path, exp_v, act_v = _compare_exact_values(
            ref_out.get(field),
            cand_out.get(field),
            exact_rational_mode=exact_rational_mode,
            path=field,
        )
        if not ok:
            return {
                "outcome": "diverged",
                "divergence_class": f"{field}_mismatch",
                "first_divergence": {
                    "side": "candidate",
                    "step": 0,
                    "path": div_path,
                    "expected": _sanitize_case_value(exp_v),
                    "actual": _sanitize_case_value(act_v),
                },
            }

    if cls in ("invalid", "malformed_structure", "semantic_contradiction"):
        return {"outcome": "rejected_as_expected", "divergence_class": None, "first_divergence": None}
    return {"outcome": "matched_valid", "divergence_class": None, "first_divergence": None}


def run_differential_campaign(
    *,
    reference: Callable[[Any], Any] | list[str],
    candidate: Callable[[Any], Any] | list[str],
    cases: list[dict[str, Any]] | None = None,
    generator: Callable[..., list[dict[str, Any]]] | None = None,
    seeds: list[int] | None = None,
    exact_rational_mode: bool = True,
    rounding: str = "ROUND_HALF_EVEN",
    state_projection: Callable[[Any], Any] | list[str] | None = None,
    error_taxonomy: dict[str, str] | None = None,
    distinguishing_mutant: Callable[[Any], Any] | list[str] | None = None,
    require_distinguishing_mutant: bool = False,
    corpus_dir: Path | None = None,
    root: Path | None = None,
    out: Path | None = None,
    reference_source: str | Path | None = None,
    candidate_source: str | Path | None = None,
    reference_closure: dict[str, str] | list[str] | None = None,
    candidate_closure: dict[str, str] | list[str] | None = None,
    reference_digest: str | None = None,
    candidate_digest: str | None = None,
    conservation_only: bool = False,
    self_calling: bool = False,
    timeout: float = 30.0,
    name: str = "differential",
) -> dict[str, Any]:
    """Cedar-style generic differential campaign with exact rationals, independence checks, and shrinking."""
    if rounding not in VALID_ROUNDING_MODES:
        raise ValueError(f"Unsupported rounding mode: {rounding!r}")
    eff_root = (root or Path.cwd()).resolve()
    eff_seeds = list(seeds) if seeds is not None else [7, 11]

    collected_cases: list[dict[str, Any]] = []
    if cases:
        for c in cases:
            collected_cases.append(dict(c))
    if generator is not None:
        for seed in eff_seeds:
            try:
                gen_items = generator(seed=seed)
            except TypeError:
                gen_items = generator(seed=seed, budget=PR_BUDGET, uncovered_cells=[])
            for item in gen_items:
                collected_cases.append({**item, "_seed": seed})

    if not collected_cases:
        return {
            "schema": DRT_CAMPAIGN_SCHEMA,
            "target": name,
            "status": "inconclusive",
            "reason": "empty_differential_cases",
            "exact_rational_mode": exact_rational_mode,
            "rounding": rounding,
            "general_equivalence_proved": False,
            "absolute_independence_proved": False,
            "independence_claim": "observed_closure_only",
            "counterexamples": [],
        }

    # Verify reference/candidate independence & optional distinguishing mutant
    mutant_probe_cases = [
        c for c in collected_cases if str(c.get("input_class") or "valid") in ("valid", "boundary")
    ] or collected_cases
    with TemporaryDirectory(prefix="indraloom-diff-camp-") as tmp_dir:
        eff_out = (out or Path(tmp_dir)).resolve()
        eff_out.mkdir(parents=True, exist_ok=True)

        def _mut_equal(ref_p: Any, mut_p: Any) -> bool:
            r_norm = _execute_diff_side(
                lambda _x: ref_p,
                None,
                root=eff_root,
                out_dir=eff_out,
                state_projection=state_projection,
                error_taxonomy=error_taxonomy,
                timeout=timeout,
            )
            m_norm = _execute_diff_side(
                lambda _x: mut_p,
                None,
                root=eff_root,
                out_dir=eff_out,
                state_projection=state_projection,
                error_taxonomy=error_taxonomy,
                timeout=timeout,
            )
            res_cmp = _compare_differential_sides(
                {"input_class": "valid"}, r_norm, m_norm, exact_rational_mode=exact_rational_mode
            )
            return res_cmp["outcome"] != "diverged"

        indep = verify_reference_independence(
            reference=reference,
            candidate=candidate,
            reference_source=reference_source,
            candidate_source=candidate_source,
            reference_closure=reference_closure,
            candidate_closure=candidate_closure,
            reference_digest=reference_digest,
            candidate_digest=candidate_digest,
            root=eff_root,
            distinguishing_mutant=distinguishing_mutant,
            mutant_cases=mutant_probe_cases,
            comparator=_mut_equal if distinguishing_mutant is not None else None,
            require_mutant=require_distinguishing_mutant,
            conservation_only=conservation_only,
            self_calling=self_calling,
            timeout=timeout,
        )
        if not indep.get("independent"):
            return {
                "schema": DRT_CAMPAIGN_SCHEMA,
                "target": name,
                "status": "fail" if indep.get("status") == "fail" else "inconclusive",
                "reason": indep.get("reason", "independence_check_failed"),
                "same_implementation": bool(indep.get("same_implementation")),
                "independence": indep,
                "independence_claim": indep.get("independence_claim", "observed_closure_only"),
                "absolute_independence_proved": False,
                "general_equivalence_proved": False,
                "exact_rational_mode": exact_rational_mode,
                "rounding": rounding,
                "counterexamples": [],
            }

        by_class: dict[str, dict[str, int]] = {
            cls: {
                "generated": 0,
                "compared": 0,
                "matched_valid": 0,
                "rejected_as_expected": 0,
                "diverged": 0,
                "infra_error": 0,
            }
            for cls in DIFF_INPUT_CLASSES
        }
        stats = {
            "compared": 0,
            "matched_valid": 0,
            "rejected_as_expected": 0,
            "diverged": 0,
            "infra_error": 0,
        }
        seen_keys: set[str] = set()
        counterexamples: list[dict[str, Any]] = []
        crystallized: list[dict[str, Any]] = []

        def _shrink_payload(spec: dict[str, Any], div_cls: str) -> Any:
            def _cmp_for_shrink(
                probe_spec: dict[str, Any], r_raw: Any, c_raw: Any, _w: Any = None
            ) -> dict[str, Any]:
                r_norm = _execute_diff_side(
                    lambda _x: r_raw,
                    probe_spec.get("input"),
                    root=eff_root,
                    out_dir=eff_out,
                    state_projection=state_projection,
                    error_taxonomy=error_taxonomy,
                    timeout=timeout,
                )
                c_norm = _execute_diff_side(
                    lambda _x: c_raw,
                    probe_spec.get("input"),
                    root=eff_root,
                    out_dir=eff_out,
                    state_projection=state_projection,
                    error_taxonomy=error_taxonomy,
                    timeout=timeout,
                )
                return _compare_differential_sides(
                    probe_spec, r_norm, c_norm, exact_rational_mode=exact_rational_mode
                )

            if callable(reference) and callable(candidate):

                def _wrap(side_fn: Callable[[Any], Any]) -> Callable[[Any], dict[str, Any]]:
                    def _run(p: Any) -> dict[str, Any]:
                        try:
                            out_v = side_fn(p)
                            return out_v if isinstance(out_v, dict) else {"return_value": out_v}
                        except Exception as exc:
                            return {"rejected": True, "error_class": type(exc).__name__, "error": str(exc)}

                    return _run

                return shrink_drt_case(
                    spec,
                    expected_divergence_class=div_cls,
                    targets={"reference": _wrap(reference), "candidate": _wrap(candidate)},
                    comparator=_cmp_for_shrink,
                )
            return copy.deepcopy(spec.get("input"))

        for idx, spec in enumerate(collected_cases):
            cls = str(spec.get("input_class") or "valid")
            if cls not in DIFF_INPUT_CLASSES:
                cls = "valid"
            by_class[cls]["generated"] += 1
            payload = spec.get("input") if "input" in spec else spec
            scen_key = core_digest({"class": cls, "input": payload})
            if scen_key in seen_keys:
                continue
            seen_keys.add(scen_key)

            case_out = eff_out / f"case-{idx:04d}"
            case_out.mkdir(parents=True, exist_ok=True)
            ref_out = _execute_diff_side(
                reference,
                payload,
                root=eff_root,
                out_dir=case_out / "ref",
                state_projection=state_projection,
                error_taxonomy=error_taxonomy,
                timeout=timeout,
            )
            cand_out = _execute_diff_side(
                candidate,
                payload,
                root=eff_root,
                out_dir=case_out / "cand",
                state_projection=state_projection,
                error_taxonomy=error_taxonomy,
                timeout=timeout,
            )
            cmp_res = _compare_differential_sides(
                {**spec, "input_class": cls},
                ref_out,
                cand_out,
                exact_rational_mode=exact_rational_mode,
            )
            outcome = cmp_res["outcome"]
            stats["compared"] += 1
            by_class[cls]["compared"] += 1
            if outcome in stats:
                stats[outcome] += 1
                by_class[cls][outcome] += 1

            if outcome == "diverged":
                div_cls = str(cmp_res.get("divergence_class") or "divergence")
                shrunk = _shrink_payload({**spec, "input": payload, "input_class": cls}, div_cls)
                first_div = cmp_res.get("first_divergence")
                case_id = f"diff-{cls}-{idx:04d}-{scen_key[:8]}"
                ce_rec = {
                    "schema": DRT_CASE_SCHEMA,
                    "case_id": case_id,
                    "target": name,
                    "input_class": cls,
                    "seed": spec.get("_seed"),
                    "divergence_class": div_cls,
                    "fingerprint": _stable_fingerprint(div_cls, first_div),
                    "first_divergence": _sanitize_case_value(first_div),
                    "original_input": _sanitize_case_value(payload),
                    "minimized_input": _sanitize_case_value(shrunk),
                    "exact_rational_mode": exact_rational_mode,
                    "rounding": rounding,
                    "replay_command": f"indraloom drt replay --case {case_id}",
                }
                counterexamples.append(ce_rec)
                if corpus_dir is not None and len(crystallized) == 0:
                    crystallized.append(crystallize_drt_case(corpus_dir, ce_rec))

    if stats["diverged"] > 0:
        status = "fail"
        reason = counterexamples[0]["divergence_class"]
    elif stats["infra_error"] > 0 or stats["compared"] == 0:
        status = "inconclusive"
        reason = "differential_infra_error_or_empty"
    else:
        status = "pass"
        reason = "differential_campaign_passed"

    return {
        "schema": DRT_CAMPAIGN_SCHEMA,
        "target": name,
        "status": status,
        "reason": reason,
        "exact_rational_mode": exact_rational_mode,
        "rounding": rounding,
        "general_equivalence_proved": False,
        "absolute_independence_proved": False,
        "independence_claim": indep["independence_claim"],
        "independence": indep,
        "same_implementation": False,
        "mutant_distinguished": bool(indep.get("mutant_distinguished")),
        "seeds_used": eff_seeds,
        "stats": stats,
        "by_class": by_class,
        "counterexamples": counterexamples,
        "first_divergence": counterexamples[0] if counterexamples else None,
        "crystallized_cases": crystallized,
    }
