"""M2 Invariant Coverage Engine: deterministic coverage plans, trace/mutant evaluation, and diffing."""

from __future__ import annotations

import itertools
import random
from typing import Any, Callable

from ..core import digest as core_digest
from .trace import validate_trace

COVERAGE_PLAN_SCHEMA = "indraloom.assurance.coverage.plan/v1"
COVERAGE_REPORT_SCHEMA = "indraloom.assurance.coverage.report/v1"

CHALLENGE_BUCKETS = (
    "killed_correct_reason",
    "survived",
    "wrong_failure",
    "not_reached",
    "equivalent_reviewed",
    "infra_error",
    "timeout",
)

_UNAPPROVED_STATES = frozenset({"draft", "candidate", "rejected", "expired", "superseded", "archived"})
_INFRA_ERROR_TYPES = frozenset(
    {
        "SyntaxError",
        "ImportError",
        "ModuleNotFoundError",
        "IndentationError",
        "TabError",
        "NameError",
        "SetupError",
        "SetupCrash",
    }
)


def _nonblank(val: Any, field: str) -> str:
    if not isinstance(val, str) or not val.strip():
        raise ValueError(f"Expected nonblank string for {field}, got {val!r}")
    return val.strip()


def _normalize_invariant(raw: Any, idx: int) -> dict[str, Any]:
    if isinstance(raw, str):
        inv_id = _nonblank(raw, f"invariants[{idx}]")
        return {
            "id": inv_id,
            "revision": 1,
            "invariant_revision": f"{inv_id}@r1",
            "critical": True,
            "risk": "critical",
            "constraints": {},
            "feasibility_checked": True,
            "requires_assertion": False,
        }
    if not isinstance(raw, dict):
        raise ValueError(f"invariants[{idx}] must be string or object")
    inv_id = _nonblank(raw.get("id") or raw.get("invariant_id"), f"invariants[{idx}].id")
    if raw.get("approved") is False:
        raise ValueError(f"Unapproved invariant cannot enter coverage plan: {inv_id}")
    state = raw.get("state")
    if isinstance(state, str) and state.strip().lower() in _UNAPPROVED_STATES:
        raise ValueError(f"Unapproved invariant state {state!r} for {inv_id}")
    rev = raw.get("revision", 1)
    if isinstance(rev, bool) or not isinstance(rev, (int, str)) or (isinstance(rev, str) and not rev.strip()):
        raise ValueError(f"Invalid invariant revision for {inv_id}: {rev!r}")
    inv_rev = str(raw.get("invariant_revision") or f"{inv_id}@r{rev}")
    critical = bool(raw.get("critical", True))
    return {
        **raw,
        "id": inv_id,
        "revision": rev,
        "invariant_revision": inv_rev,
        "critical": critical,
        "risk": str(raw.get("risk") or ("critical" if critical else "low")),
        "constraints": dict(raw.get("constraints") or {}),
        "feasibility_checked": raw.get("feasibility_checked", True),
        "requires_assertion": bool(raw.get("requires_assertion", False)),
    }


def _normalize_item(raw: Any, kind_name: str, idx: int, *, default_kind: str = "normal") -> dict[str, Any]:
    if isinstance(raw, str):
        iid = _nonblank(raw, f"{kind_name}[{idx}]")
        return {
            "id": iid,
            "kind": default_kind,
            "seam": None,
            "critical": None,
            "constraints": {},
            "feasibility_checked": True,
        }
    if not isinstance(raw, dict):
        raise ValueError(f"{kind_name}[{idx}] must be string or object")
    iid = _nonblank(raw.get("id") or raw.get("name"), f"{kind_name}[{idx}].id")
    return {
        **raw,
        "id": iid,
        "kind": str(raw.get("kind", default_kind)),
        "seam": raw.get("seam"),
        "critical": raw.get("critical"),
        "constraints": dict(raw.get("constraints") or {}),
        "feasibility_checked": raw.get("feasibility_checked", True),
    }


def _normalize_faults(raw_faults: list[Any] | None) -> list[dict[str, Any]]:
    items = [_normalize_item(f, "faults", i, default_kind="fault") for i, f in enumerate(raw_faults or [])]
    if not any(f["id"] == "no_fault" for f in items):
        items.insert(
            0,
            {
                "id": "no_fault",
                "kind": "baseline",
                "seam": "baseline",
                "critical": None,
                "constraints": {},
                "feasibility_checked": True,
            },
        )
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for item in items:
        if item["id"] not in seen:
            seen.add(item["id"])
            out.append(item)
    return out


def _cell_id_for(
    invariant_revision: str,
    transition: str,
    fault: str,
    observer: str,
    control: str,
    constraints: dict[str, Any],
) -> str:
    payload = {
        "invariant_revision": invariant_revision,
        "transition": transition,
        "fault": fault,
        "observer": observer,
        "control": control,
        "constraints": constraints,
    }
    return f"cell-{core_digest({'domain': COVERAGE_PLAN_SCHEMA, 'cell': payload})[:16]}"


def _validate_not_applicable(meta: dict[str, Any], cell_desc: str) -> dict[str, str]:
    reason = meta.get("reason")
    scope = meta.get("scope")
    authority = meta.get("authority")
    if not (
        isinstance(reason, str)
        and reason.strip()
        and isinstance(scope, str)
        and scope.strip()
        and isinstance(authority, str)
        and authority.strip()
    ):
        raise ValueError(
            f"not_applicable cell {cell_desc} MUST include explicit nonblank (reason, scope, authority)"
        )
    return {"reason": reason.strip(), "scope": scope.strip(), "authority": authority.strip()}


def _resolve_applicability(
    inv: dict[str, Any],
    trans: dict[str, Any],
    fault: dict[str, Any],
    obs: dict[str, Any],
    ctrl: dict[str, Any],
    applicability: Any,
) -> tuple[str, dict[str, Any]]:
    cell_desc = f"({inv['invariant_revision']}, {trans['id']}, {fault['id']}, {obs['id']}, {ctrl['id']})"

    if (
        inv.get("feasibility_checked") is False
        or trans.get("feasibility_checked") is False
        or fault.get("feasibility_checked") is False
        or obs.get("feasibility_checked") is False
        or ctrl.get("feasibility_checked") is False
    ):
        return "unknown", {"reason": "unchecked_feasibility"}

    decision: Any = None
    if callable(applicability):
        decision = applicability(inv, trans, fault, obs, ctrl)
    elif isinstance(applicability, dict):
        key_tuple = (inv["id"], trans["id"], fault["id"], obs["id"], ctrl["id"])
        key_str = f"{inv['id']}|{trans['id']}|{fault['id']}|{obs['id']}|{ctrl['id']}"
        decision = applicability.get(key_tuple)
        if decision is None:
            decision = applicability.get(key_str)
        if decision is None:
            decision = applicability.get((inv["id"], trans["id"]))

    if decision is None:
        # Check declarative rules on components
        for comp in (inv, trans, fault, obs, ctrl):
            na_rules = comp.get("not_applicable")
            if isinstance(na_rules, list):
                for rule in na_rules:
                    if not isinstance(rule, dict):
                        raise ValueError(f"not_applicable rule for {cell_desc} must be an object")
                    matches = True
                    for rk, target_val in (
                        ("invariant", inv["id"]),
                        ("transition", trans["id"]),
                        ("fault", fault["id"]),
                        ("observer", obs["id"]),
                        ("control", ctrl["id"]),
                    ):
                        if rk in rule and rule[rk] != target_val:
                            matches = False
                            break
                    if matches:
                        return "not_applicable", _validate_not_applicable(rule, cell_desc)
            if comp.get("applicable") is False:
                return "not_applicable", _validate_not_applicable(comp, cell_desc)
        return "applicable", {}

    if decision is True or decision == "applicable":
        return "applicable", {}
    if decision == "unknown":
        return "unknown", {"reason": "unchecked_feasibility"}
    if decision is False or decision == "not_applicable":
        raise ValueError(f"not_applicable cell {cell_desc} MUST include explicit (reason, scope, authority)")
    if isinstance(decision, dict):
        status = str(
            decision.get("status", "applicable" if decision.get("applicable", True) else "not_applicable")
        )
        if status == "applicable":
            return "applicable", {}
        if status == "unknown":
            return "unknown", {"reason": str(decision.get("reason") or "unchecked_feasibility")}
        if status == "not_applicable":
            return "not_applicable", _validate_not_applicable(decision, cell_desc)
        raise ValueError(f"Unsupported applicability status {status!r} for {cell_desc}")
    raise ValueError(f"Unsupported applicability result {decision!r} for {cell_desc}")


def _pairwise_reduce(cells: list[dict[str, Any]], max_count: int | None) -> list[dict[str, Any]]:
    """Deterministically select a 2-way covering subset of non-critical cells."""
    dims = ("invariant_revision", "transition", "fault", "observer", "control")
    uncovered: set[tuple[int, str, int, str]] = set()
    cell_pairs: list[set[tuple[int, str, int, str]]] = []
    for c in cells:
        pairs: set[tuple[int, str, int, str]] = set()
        for i, j in itertools.combinations(range(len(dims)), 2):
            p = (i, str(c[dims[i]]), j, str(c[dims[j]]))
            pairs.add(p)
            uncovered.add(p)
        cell_pairs.append(pairs)

    selected_idx: list[int] = []
    remaining = set(range(len(cells)))
    while uncovered and remaining:
        if max_count is not None and len(selected_idx) >= max_count:
            break
        best_i = max(remaining, key=lambda idx: (len(cell_pairs[idx] & uncovered), -idx))
        gain = len(cell_pairs[best_i] & uncovered)
        if gain == 0:
            break
        selected_idx.append(best_i)
        remaining.remove(best_i)
        uncovered -= cell_pairs[best_i]

    if max_count is not None and len(selected_idx) < max_count:
        for idx in sorted(remaining):
            if len(selected_idx) >= max_count:
                break
            selected_idx.append(idx)

    selected_set = set(selected_idx)
    return [cells[i] for i in range(len(cells)) if i in selected_set]


def plan_coverage(
    invariants: list[Any],
    transitions: list[Any],
    faults: list[Any] | None,
    observer_specs: list[Any],
    controls: list[Any] | None = None,
    bounds: dict[str, Any] | None = None,
    *,
    applicability: Any = None,
    domain: str | None = None,
    seed: int | None = None,
) -> dict[str, Any]:
    """Generate a deterministic, frozen M2 coverage matrix plan across any project/domain."""
    if not invariants:
        raise ValueError("invariants must be non-empty")
    if not transitions:
        raise ValueError("transitions must be non-empty")
    if not observer_specs:
        raise ValueError("observer_specs must be non-empty")
    if controls is not None and len(controls) == 0:
        raise ValueError("controls must be non-empty when provided")

    norm_invs = [_normalize_invariant(inv, i) for i, inv in enumerate(invariants)]
    norm_trans = [
        _normalize_item(t, "transitions", i, default_kind="normal") for i, t in enumerate(transitions)
    ]
    norm_faults = _normalize_faults(faults)
    norm_obs = [
        _normalize_item(o, "observer_specs", i, default_kind="observer") for i, o in enumerate(observer_specs)
    ]
    norm_ctrls = [
        _normalize_item(c, "controls", i, default_kind="baseline")
        for i, c in enumerate(controls or ["baseline"])
    ]

    bounds_cfg = dict(bounds or {})
    eff_app = applicability if applicability is not None else bounds_cfg.get("applicability")
    eff_seed = seed if seed is not None else bounds_cfg.get("seed", 0)
    if isinstance(eff_seed, bool) or not isinstance(eff_seed, int):
        raise ValueError(f"seed must be an integer, got {eff_seed!r}")

    global_constraints = dict(bounds_cfg.get("constraints") or {})

    raw_cells: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for inv, trans, fault, obs, ctrl in itertools.product(
        norm_invs, norm_trans, norm_faults, norm_obs, norm_ctrls
    ):
        merged_constraints: dict[str, Any] = {}
        for src in (
            global_constraints,
            inv["constraints"],
            trans["constraints"],
            fault["constraints"],
            obs["constraints"],
            ctrl["constraints"],
        ):
            if src:
                merged_constraints.update(src)

        status, meta = _resolve_applicability(inv, trans, fault, obs, ctrl, eff_app)
        crit_vals = [c["critical"] for c in (inv, trans, fault, obs, ctrl) if c["critical"] is not None]
        is_critical = any(crit_vals) if crit_vals else True
        if inv.get("critical") is False and not any(c["critical"] is True for c in (trans, fault, obs, ctrl)):
            is_critical = False

        cid = _cell_id_for(
            inv["invariant_revision"],
            trans["id"],
            fault["id"],
            obs["id"],
            ctrl["id"],
            merged_constraints,
        )
        if cid in seen_ids:
            raise ValueError(f"Duplicate cell ID collision: {cid}")
        seen_ids.add(cid)

        cell: dict[str, Any] = {
            "cell_id": cid,
            "invariant_id": inv["id"],
            "invariant_revision": inv["invariant_revision"],
            "transition": trans["id"],
            "transition_kind": trans["kind"],
            "fault": fault["id"],
            "fault_seam": fault.get("seam") or trans.get("seam"),
            "observer": obs["id"],
            "observer_seam": obs.get("seam") or trans.get("seam"),
            "control": ctrl["id"],
            "control_kind": ctrl["kind"],
            "critical": is_critical,
            "requires_assertion": bool(inv.get("requires_assertion", False)),
            "constraints": merged_constraints,
            "plan_status": status,
        }
        if meta:
            cell["applicability_meta"] = meta
        raw_cells.append(cell)

    # Sort deterministically by cell_id
    raw_cells.sort(key=lambda c: c["cell_id"])

    # Handle sampling/pairwise reduction ONLY on low-risk non-critical applicable cells
    sampling_cfg = bounds_cfg.get("sampling") if isinstance(bounds_cfg.get("sampling"), dict) else None
    if sampling_cfg is None and any(
        k in bounds_cfg for k in ("pairwise", "max_non_critical", "sampling_mode")
    ):
        sampling_cfg = {
            "mode": "pairwise" if bounds_cfg.get("pairwise") else bounds_cfg.get("sampling_mode", "sample"),
            "max_non_critical": bounds_cfg.get("max_non_critical"),
            "seed": eff_seed,
            "reason": bounds_cfg.get("sampling_reason", "bounded_non_critical_reduction"),
        }

    if bounds_cfg.get("exclude_critical") is True or bounds_cfg.get("max_critical") is not None:
        crit_total = sum(1 for c in raw_cells if c["plan_status"] == "applicable" and c["critical"])
        max_crit = bounds_cfg.get("max_critical")
        if bounds_cfg.get("exclude_critical") is True or (max_crit is not None and max_crit < crit_total):
            raise ValueError("Cannot reduce or exclude critical cells via sampling/bounds")

    if sampling_cfg is not None:
        mode = str(sampling_cfg.get("mode") or "")
        if mode not in ("pairwise", "sample"):
            raise ValueError(f"Sampling requires explicit mode ('pairwise' or 'sample'), got {mode!r}")
        max_nc = sampling_cfg.get("max_non_critical")
        if mode == "sample" and (isinstance(max_nc, bool) or not isinstance(max_nc, int) or max_nc < 0):
            raise ValueError("Sample reduction requires explicit non-negative integer max_non_critical")
        if max_nc is not None and (isinstance(max_nc, bool) or not isinstance(max_nc, int) or max_nc < 0):
            raise ValueError(f"Invalid max_non_critical: {max_nc!r}")

        non_crit_app = [c for c in raw_cells if c["plan_status"] == "applicable" and not c["critical"]]
        if mode == "pairwise":
            kept = _pairwise_reduce(non_crit_app, max_nc)
        else:
            rng = random.Random(int(sampling_cfg.get("seed", eff_seed)))
            pool = list(non_crit_app)
            rng.shuffle(pool)
            kept = pool[:max_nc]
        kept_ids = {c["cell_id"] for c in kept}
        for c in raw_cells:
            if c["plan_status"] == "applicable" and not c["critical"] and c["cell_id"] not in kept_ids:
                c["plan_status"] = "excluded_by_bound"
                c["bound_meta"] = {
                    "mode": mode,
                    "seed": int(sampling_cfg.get("seed", eff_seed)),
                    "max_non_critical": max_nc,
                    "reason": str(sampling_cfg.get("reason") or "bounded_non_critical_reduction"),
                }

    applicable_cells = [c["cell_id"] for c in raw_cells if c["plan_status"] == "applicable"]
    critical_cells = [c["cell_id"] for c in raw_cells if c["plan_status"] == "applicable" and c["critical"]]
    not_applicable_cells = [c["cell_id"] for c in raw_cells if c["plan_status"] == "not_applicable"]
    unknown_cells = [c["cell_id"] for c in raw_cells if c["plan_status"] == "unknown"]
    excluded_cells = [c["cell_id"] for c in raw_cells if c["plan_status"] == "excluded_by_bound"]

    recorded_bounds = {k: v for k, v in bounds_cfg.items() if k != "applicability"}
    if sampling_cfg is not None:
        recorded_bounds["sampling"] = {
            "mode": sampling_cfg["mode"],
            "max_non_critical": sampling_cfg.get("max_non_critical"),
            "seed": int(sampling_cfg.get("seed", eff_seed)),
            "reason": str(sampling_cfg.get("reason") or "bounded_non_critical_reduction"),
        }

    plan_body: dict[str, Any] = {
        "schema": COVERAGE_PLAN_SCHEMA,
        "domain": domain,
        "seed": eff_seed,
        "bounds": recorded_bounds,
        "frozen": True,
        "total_cells": len(raw_cells),
        "applicable_denominator": len(applicable_cells),
        "applicable_cells": applicable_cells,
        "critical_cells": critical_cells,
        "not_applicable_cells": not_applicable_cells,
        "unknown_cells": unknown_cells,
        "excluded_by_bound_cells": excluded_cells,
        "cells": raw_cells,
    }
    plan_digest = core_digest({"domain": COVERAGE_PLAN_SCHEMA, "plan": plan_body})
    return {**plan_body, "plan_digest": plan_digest}


def _verify_plan_digest(plan: dict[str, Any]) -> bool:
    if not isinstance(plan, dict) or plan.get("schema") != COVERAGE_PLAN_SCHEMA:
        return False
    expected = plan.get("plan_digest")
    if not isinstance(expected, str) or not expected:
        return False
    body = {k: v for k, v in plan.items() if k != "plan_digest"}
    return core_digest({"domain": COVERAGE_PLAN_SCHEMA, "plan": body}) == expected


def _match_cells_for_observation(plan: dict[str, Any], obs: dict[str, Any]) -> list[dict[str, Any]]:
    cells = plan.get("cells", [])
    if obs.get("cell_id"):
        return [c for c in cells if c["cell_id"] == obs["cell_id"] and c["plan_status"] == "applicable"]

    trans = obs.get("transition")
    fault = obs.get("fault", "no_fault")
    observer = obs.get("observer")
    control = obs.get("control", "baseline")

    matched: list[dict[str, Any]] = []
    for c in cells:
        if c["plan_status"] != "applicable":
            continue
        if trans is not None and c["transition"] != trans:
            continue
        if c["fault"] != fault:
            continue
        if observer is not None and c["observer"] != observer:
            continue
        if c["control"] != control:
            continue
        matched.append(c)
    return matched


def _evaluate_challenge(ch: dict[str, Any]) -> dict[str, Any]:
    cid = str(ch.get("id") or ch.get("mutant_id") or "unknown-mutant")
    target_kind = str(ch.get("target_kind") or ch.get("layer") or ch.get("kind") or "implementation")
    must_kill = bool(ch.get("must_kill", True))
    exp_inv = ch.get("expected_invariant") or ch.get("invariant_id")
    exp_trans = ch.get("expected_transition") or ch.get("transition")
    exp_fp = ch.get("expected_fingerprint") or ch.get("fingerprint")

    err_type = str(ch.get("error_type") or "")
    obs_fp = ch.get("observed_fingerprint")
    raw_outcome = str(ch.get("outcome") or ch.get("status") or "")

    # Never allow not_applicable or equivalent_reviewed to mask a surviving or must_kill mutant
    is_equiv_claim = bool(ch.get("equivalent_reviewed")) or raw_outcome == "equivalent_reviewed"
    is_na_claim = bool(ch.get("not_applicable")) or raw_outcome == "not_applicable"
    explicit_survived = ch.get("survived") is True or ch.get("killed") is False or raw_outcome == "survived"

    if is_equiv_claim or is_na_claim:
        has_review = (
            isinstance(ch.get("reason"), str)
            and ch["reason"].strip()
            and isinstance(ch.get("authority") or ch.get("reviewer"), str)
            and str(ch.get("authority") or ch.get("reviewer")).strip()
        )
        if explicit_survived or must_kill or not has_review or is_na_claim:
            bucket = "survived"
            reason = "masked_survivor_rejected"
        else:
            bucket = "equivalent_reviewed"
            reason = str(ch.get("reason"))
        return {
            "id": cid,
            "target_kind": target_kind,
            "must_kill": must_kill,
            "bucket": bucket,
            "reason": reason,
            "expected_invariant": exp_inv,
            "expected_transition": exp_trans,
            "expected_fingerprint": exp_fp,
        }

    # Compile/import/setup/runner errors count as infra_error, NEVER killed
    infra_blob = " ".join(
        str(ch.get(k) or "")
        for k in ("observed_fingerprint", "stderr", "traceback", "error_message", "reason", "exception")
    )
    if (
        ch.get("compile_error")
        or ch.get("import_error")
        or ch.get("infra_error")
        or ch.get("setup_crash")
        or ch.get("setup_error")
        or raw_outcome in ("infra_error", "compile_error", "import_error", "setup_crash")
        or err_type in _INFRA_ERROR_TYPES
        or any(tok in infra_blob for tok in _INFRA_ERROR_TYPES)
    ):
        bucket = "infra_error"
        reason = err_type or str(ch.get("reason") or "compile_or_import_error")
    elif ch.get("timed_out") or raw_outcome == "timeout" or err_type == "TimeoutExpired":
        bucket = "timeout"
        reason = str(ch.get("reason") or "challenge_timeout")
    elif ch.get("reached") is False or raw_outcome == "not_reached":
        bucket = "not_reached"
        reason = str(ch.get("reason") or "mutant_not_reached")
    elif explicit_survived:
        bucket = "survived"
        reason = str(ch.get("reason") or "mutant_survived")
    elif raw_outcome == "wrong_failure":
        bucket = "wrong_failure"
        reason = str(ch.get("reason") or "wrong_failure_mode")
    elif ch.get("killed") is True or raw_outcome in ("killed", "killed_correct_reason"):
        obs_inv = ch.get("observed_invariant")
        obs_trans = ch.get("observed_transition")
        exp_defect = ch.get("expected_defect_class") or ch.get("defect_class")
        obs_defect = ch.get("observed_defect_class")
        mismatch_reasons: list[str] = []
        if exp_inv is not None and obs_inv != exp_inv and raw_outcome != "killed_correct_reason":
            mismatch_reasons.append(f"invariant:{obs_inv!r}!={exp_inv!r}")
        elif exp_inv is not None and obs_inv is not None and obs_inv != exp_inv:
            mismatch_reasons.append(f"invariant:{obs_inv!r}!={exp_inv!r}")
        if exp_trans is not None and obs_trans != exp_trans and raw_outcome != "killed_correct_reason":
            mismatch_reasons.append(f"transition:{obs_trans!r}!={exp_trans!r}")
        elif exp_trans is not None and obs_trans is not None and obs_trans != exp_trans:
            mismatch_reasons.append(f"transition:{obs_trans!r}!={exp_trans!r}")
        if exp_defect is not None:
            if obs_defect is None and raw_outcome != "killed_correct_reason":
                mismatch_reasons.append("missing_defect_class")
            elif obs_defect is not None and obs_defect != exp_defect:
                mismatch_reasons.append(f"defect_class:{obs_defect!r}!={exp_defect!r}")
        if exp_fp is not None:
            if obs_fp is None and raw_outcome != "killed_correct_reason":
                mismatch_reasons.append("missing_fingerprint")
            elif obs_fp is not None and str(exp_fp) not in str(obs_fp):
                mismatch_reasons.append(f"fingerprint:{obs_fp!r}!={exp_fp!r}")
        if mismatch_reasons:
            bucket = "wrong_failure"
            reason = ";".join(mismatch_reasons)
        else:
            bucket = "killed_correct_reason"
            reason = "killed_with_expected_reason"
    else:
        bucket = "not_reached"
        reason = "missing_challenge_outcome"

    return {
        "id": cid,
        "target_kind": target_kind,
        "must_kill": must_kill,
        "bucket": bucket,
        "reason": reason,
        "expected_invariant": exp_inv,
        "expected_transition": exp_trans,
        "expected_fingerprint": exp_fp,
    }


classify_mutant_challenge = _evaluate_challenge


def _rate(num: int, den: int) -> float | str:
    return (num / den) if den > 0 else "N/A"


def evaluate_coverage(
    plan: dict[str, Any],
    observations: list[dict[str, Any]] | None,
    challenges: list[dict[str, Any]] | None = None,
    *,
    invariant_evaluators: dict[str, Callable[[dict[str, Any], dict[str, Any]], Any]] | None = None,
    require_assertions: bool = False,
) -> dict[str, Any]:
    """Evaluate observations and mutant challenges against a frozen M2 coverage plan."""
    if not _verify_plan_digest(plan):
        return {
            "schema": COVERAGE_REPORT_SCHEMA,
            "plan_digest": plan.get("plan_digest") if isinstance(plan, dict) else None,
            "gate_status": "inconclusive",
            "fail_reasons": [],
            "inconclusive_reasons": ["invalid_or_tampered_plan_digest"],
            "cells": [],
            "challenges": [],
            "rates": {},
        }

    evaluators = dict(invariant_evaluators or {})
    obs_list = list(observations or [])
    ch_list = list(challenges or [])

    cell_state: dict[str, dict[str, Any]] = {}
    for c in plan["cells"]:
        cell_state[c["cell_id"]] = {
            **c,
            "status": c["plan_status"],
            "reasons": [],
            "witness_count": 0,
            "raw_attempt_count": 0,
            "deduped_retries": 0,
            "witnessed_keys": set(),
            "violated_keys": set(),
            "witnesses": set(),
        }

    stale_reasons: list[str] = []
    untrusted_trace_reasons: list[str] = []
    total_deduped_retries = 0

    for idx, obs in enumerate(obs_list):
        if not isinstance(obs, dict):
            untrusted_trace_reasons.append(f"malformed_observation:{idx}")
            continue

        if obs.get("plan_digest") is not None and obs["plan_digest"] != plan["plan_digest"]:
            stale_reasons.append(f"stale_observation_plan:{obs.get('case_id') or idx}")
            continue

        # Validate attached trace if present
        trace_obj = obs.get("trace")
        trace_valid = True
        trace_hooks_attached: bool | None = None
        if isinstance(trace_obj, dict):
            tv = validate_trace(trace_obj)
            trace_hooks_attached = trace_obj.get("hooks_attached")
            if tv["status"] != "pass":
                trace_valid = False
                untrusted_trace_reasons.extend(
                    f"trace:{obs.get('case_id') or idx}:{r}" for r in tv.get("inconclusive_reasons", [])
                )

        if obs.get("dropped_events", 0) and int(obs.get("dropped_events", 0)) > 0:
            trace_valid = False
            untrusted_trace_reasons.append(f"dropped_events:{obs.get('case_id') or idx}")
        if obs.get("truncated") is True:
            trace_valid = False
            untrusted_trace_reasons.append(f"truncated_trace:{obs.get('case_id') or idx}")

        matched_cells = _match_cells_for_observation(plan, obs)
        if not matched_cells and obs.get("cell_id"):
            stale_reasons.append(f"unknown_or_stale_cell_id:{obs['cell_id']}")
            continue

        case_id = str(obs.get("case_id") or f"obs-{idx}")
        seed_key = str(obs.get("seed") if obs.get("seed") is not None else "")

        for cell in matched_cells:
            cid = cell["cell_id"]
            st = cell_state[cid]
            inv_id = cell["invariant_id"]
            dedupe_key = (case_id, seed_key)
            st["raw_attempt_count"] += 1

            # Check constraint match
            if cell["constraints"] and obs.get("constraints") != cell["constraints"]:
                st["reasons"].append("stale_constraint_mismatch")
                stale_reasons.append(f"constraint_mismatch:{cid}")
                if st["status"] not in ("violated", "witnessed"):
                    st["status"] = "missing"
                continue

            # Evaluate witness preconditions
            transition_entered = bool(obs.get("transition_entered", True))
            precondition_reached = bool(obs.get("precondition_reached", True)) and not bool(
                obs.get("filtered_out", False)
            )
            if cell["fault"] == "no_fault":
                fault_ok = True
                fault_reason = None
            else:
                f_inj = bool(obs.get("fault_injected", True))
                exp_f_seam = cell.get("fault_seam")
                obs_f_seam = obs.get("fault_seam")
                if not f_inj:
                    fault_ok = False
                    fault_reason = "fault_not_injected"
                elif exp_f_seam and obs_f_seam is not None and obs_f_seam != exp_f_seam:
                    fault_ok = False
                    fault_reason = f"wrong_fault_seam:{obs_f_seam}!={exp_f_seam}"
                else:
                    fault_ok = True
                    fault_reason = None

            if "observer_active" in obs:
                obs_active = bool(obs["observer_active"])
            elif trace_hooks_attached is not None:
                obs_active = bool(trace_hooks_attached)
            else:
                obs_active = False
            exp_o_seam = cell.get("observer_seam")
            obs_o_seam = obs.get("observer_seam")
            if not obs_active:
                observer_ok = False
                observer_reason = "observer_missing_or_inactive"
            elif exp_o_seam and obs_o_seam is not None and obs_o_seam != exp_o_seam:
                observer_ok = False
                observer_reason = f"observer_wrong_seam:{obs_o_seam}!={exp_o_seam}"
            else:
                observer_ok = True
                observer_reason = None

            causal_ok = bool(obs.get("causal_evidence_intact", True)) and trace_valid

            # Evaluate invariant (automatic attachment via evaluators, or explicit assertions/violations)
            violated = inv_id in (obs.get("violated_invariants") or [])
            inv_evaluated = violated
            eval_reason: str | None = "invariant_violated" if violated else None

            if not violated and inv_id in evaluators:
                inv_evaluated = True
                ev_res = evaluators[inv_id](obs, cell)
                if ev_res is False:
                    violated = True
                    eval_reason = f"evaluator_failed:{inv_id}"
                elif isinstance(ev_res, dict) and ev_res.get("passed") is False:
                    violated = True
                    eval_reason = str(ev_res.get("reason") or f"evaluator_failed:{inv_id}")

            if not inv_evaluated:
                assertions = obs.get("assertions")
                checked_list = obs.get("checked_invariants")
                if isinstance(assertions, dict):
                    if inv_id in assertions and assertions[inv_id] is not None:
                        inv_evaluated = True
                        a_val = assertions[inv_id]
                        if a_val is False or (isinstance(a_val, dict) and a_val.get("passed") is False):
                            violated = True
                            eval_reason = f"assertion_failed:{inv_id}"
                elif isinstance(checked_list, list):
                    if inv_id in checked_list:
                        inv_evaluated = True
                elif obs.get("invariant_id") is not None:
                    if obs.get("invariant_id") == inv_id:
                        inv_evaluated = True
                elif not require_assertions and not cell.get("requires_assertion"):
                    inv_evaluated = True

            if violated:
                st["violated_keys"].add(dedupe_key)
                st["status"] = "violated"
                if eval_reason:
                    st["reasons"].append(eval_reason)
                continue

            if not transition_entered:
                st["reasons"].append("transition_not_entered")
                if st["status"] not in ("violated", "witnessed"):
                    st["status"] = "not_reached"
                continue
            if not precondition_reached:
                st["reasons"].append("precondition_not_reached")
                if st["status"] not in ("violated", "witnessed"):
                    st["status"] = "not_reached"
                continue
            if not fault_ok:
                st["reasons"].append(fault_reason or "fault_not_reached")
                if st["status"] not in ("violated", "witnessed"):
                    st["status"] = "not_reached"
                continue
            if not observer_ok:
                st["reasons"].append(observer_reason or "observer_missing")
                if st["status"] not in ("violated", "witnessed"):
                    st["status"] = "missing"
                continue
            if not causal_ok:
                st["reasons"].append("causal_evidence_broken")
                if st["status"] not in ("violated", "witnessed"):
                    st["status"] = "missing"
                continue
            if not inv_evaluated:
                st["reasons"].append("missing_assertion")
                if st["status"] not in ("violated", "witnessed"):
                    st["status"] = "missing"
                continue

            # All conditions hold! Deduplicate by (case_id, seed)
            if dedupe_key in st["witnessed_keys"]:
                st["deduped_retries"] += 1
                total_deduped_retries += 1
            else:
                st["witnessed_keys"].add(dedupe_key)
            st["witness_count"] = len(st["witnessed_keys"])
            st["witnesses"].update(str(w) for w in (obs.get("witnesses") or []))
            if st["status"] != "violated":
                st["status"] = "witnessed"

    # Evaluate challenges
    evaluated_challenges = [_evaluate_challenge(ch) for ch in ch_list]
    bucket_counts = {b: 0 for b in CHALLENGE_BUCKETS}
    by_target_kind: dict[str, dict[str, int]] = {}
    for ch in evaluated_challenges:
        b = ch["bucket"]
        bucket_counts[b] += 1
        tk = ch["target_kind"]
        tk_entry = by_target_kind.setdefault(tk, {bk: 0 for bk in CHALLENGE_BUCKETS})
        tk_entry[b] += 1

    # Finalize cell rows and compute rates
    final_cells: list[dict[str, Any]] = []
    inv_stats: dict[str, list[int]] = {}
    trans_stats: dict[str, list[int]] = {}
    fault_stats: dict[str, list[int]] = {}
    total_app = 0
    total_wit = 0
    missing_critical: list[str] = []
    violated_cells: list[str] = []

    for c in plan["cells"]:
        st = cell_state[c["cell_id"]]
        final_status = st["status"]
        if final_status == "applicable":
            # Never observed
            final_status = "missing"
            st["reasons"].append("not_observed")
        row = {
            "cell_id": st["cell_id"],
            "invariant_id": st["invariant_id"],
            "invariant_revision": st["invariant_revision"],
            "transition": st["transition"],
            "fault": st["fault"],
            "observer": st["observer"],
            "control": st["control"],
            "critical": st["critical"],
            "constraints": st["constraints"],
            "plan_status": st["plan_status"],
            "status": final_status,
            "witness_count": st["witness_count"],
            "raw_attempt_count": st["raw_attempt_count"],
            "deduped_retries": st["deduped_retries"],
            "witnesses": sorted(st["witnesses"]),
            "reasons": sorted(set(st["reasons"])),
        }
        final_cells.append(row)

        if st["plan_status"] == "applicable":
            total_app += 1
            is_wit = 1 if final_status == "witnessed" else 0
            total_wit += is_wit

            inv_b = inv_stats.setdefault(st["invariant_id"], [0, 0])
            inv_b[0] += 1
            inv_b[1] += is_wit

            tr_b = trans_stats.setdefault(st["transition"], [0, 0])
            tr_b[0] += 1
            tr_b[1] += is_wit

            fl_b = fault_stats.setdefault(st["fault"], [0, 0])
            fl_b[0] += 1
            fl_b[1] += is_wit

            if final_status == "violated":
                violated_cells.append(st["cell_id"])
            elif st["critical"] and final_status != "witnessed":
                missing_critical.append(st["cell_id"])

    rates = {
        "overall": {"applicable": total_app, "witnessed": total_wit, "rate": _rate(total_wit, total_app)},
        "by_invariant": {
            k: {"applicable": a, "witnessed": w, "rate": _rate(w, a)}
            for k, (a, w) in sorted(inv_stats.items())
        },
        "by_transition": {
            k: {"applicable": a, "witnessed": w, "rate": _rate(w, a)}
            for k, (a, w) in sorted(trans_stats.items())
        },
        "by_fault": {
            k: {"applicable": a, "witnessed": w, "rate": _rate(w, a)}
            for k, (a, w) in sorted(fault_stats.items())
        },
        "mutation": {
            "total_challenges": len(evaluated_challenges),
            "applicable": len(evaluated_challenges) - bucket_counts["equivalent_reviewed"],
            "killed_correct_reason": bucket_counts["killed_correct_reason"],
            "rate": _rate(
                bucket_counts["killed_correct_reason"],
                len(evaluated_challenges) - bucket_counts["equivalent_reviewed"],
            ),
            "buckets": bucket_counts,
            "by_target_kind": by_target_kind,
        },
    }

    fail_reasons: list[str] = []
    if violated_cells:
        fail_reasons.append(f"violated_cells:{','.join(violated_cells)}")
    must_kill_survivors = [
        ch["id"] for ch in evaluated_challenges if ch["bucket"] == "survived" and ch["must_kill"]
    ]
    if must_kill_survivors:
        fail_reasons.append(f"survived_must_kill:{','.join(must_kill_survivors)}")

    inconclusive_reasons: list[str] = []
    if plan.get("unknown_cells"):
        inconclusive_reasons.append(f"unchecked_feasibility:{','.join(plan['unknown_cells'])}")
    if missing_critical:
        inconclusive_reasons.append(f"missing_critical_cells:{','.join(missing_critical)}")
    non_must_kill_survivors = [
        ch["id"] for ch in evaluated_challenges if ch["bucket"] == "survived" and not ch["must_kill"]
    ]
    if non_must_kill_survivors:
        inconclusive_reasons.append(f"survived_non_critical:{','.join(non_must_kill_survivors)}")
    for bname in ("wrong_failure", "not_reached", "timeout", "infra_error"):
        bad = [ch["id"] for ch in evaluated_challenges if ch["bucket"] == bname]
        if bad:
            inconclusive_reasons.append(f"challenge_{bname}:{','.join(bad)}")
    inconclusive_reasons.extend(sorted(set(untrusted_trace_reasons)))
    inconclusive_reasons.extend(sorted(set(stale_reasons)))

    if fail_reasons:
        gate_status = "fail"
    elif inconclusive_reasons:
        gate_status = "inconclusive"
    else:
        gate_status = "pass"

    report_body = {
        "schema": COVERAGE_REPORT_SCHEMA,
        "plan_digest": plan["plan_digest"],
        "domain": plan.get("domain"),
        "seed": plan.get("seed"),
        "gate_status": gate_status,
        "fail_reasons": fail_reasons,
        "inconclusive_reasons": inconclusive_reasons,
        "deduped_retries": total_deduped_retries,
        "rates": rates,
        "cells": final_cells,
        "challenges": evaluated_challenges,
    }
    rep_digest = core_digest({"domain": COVERAGE_REPORT_SCHEMA, "report": report_body})
    return {**report_body, "report_digest": rep_digest}


def _extract_cells_map(obj: dict[str, Any]) -> tuple[dict[str, dict[str, Any]], int]:
    cells = {c["cell_id"]: c for c in obj.get("cells", []) if isinstance(c, dict) and "cell_id" in c}
    if "applicable_denominator" in obj:
        denom = int(obj["applicable_denominator"])
    elif "rates" in obj and isinstance(obj["rates"].get("overall"), dict):
        denom = int(obj["rates"]["overall"].get("applicable", 0))
    else:
        denom = sum(1 for c in cells.values() if c.get("plan_status", c.get("status")) == "applicable")
    return cells, denom


def diff_coverage(baseline: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    """Compare baseline and current coverage plans/reports and flag denominator shrinkage for re-review."""
    base_cells, base_denom = _extract_cells_map(baseline)
    curr_cells, curr_denom = _extract_cells_map(current)

    base_ids = set(base_cells)
    curr_ids = set(curr_cells)
    new_cells = sorted(curr_ids - base_ids)
    dropped_cells = sorted(base_ids - curr_ids)

    covered_statuses = {"witnessed", "killed_correct_reason"}
    regressed_cells: list[str] = []
    newly_covered_cells: list[str] = []
    for cid in sorted(base_ids & curr_ids):
        b_cov = base_cells[cid].get("status") in covered_statuses
        c_cov = curr_cells[cid].get("status") in covered_statuses
        if b_cov and not c_cov:
            regressed_cells.append(cid)
        elif not b_cov and c_cov:
            newly_covered_cells.append(cid)

    denom_delta = curr_denom - base_denom
    denom_shrunk = curr_denom < base_denom
    requires_rereview = bool(denom_shrunk or dropped_cells)

    next_steps: list[str] = []
    if denom_shrunk:
        next_steps.append(
            f"Re-review required: applicable denominator shrunk from {base_denom} to {curr_denom}."
        )
    if dropped_cells:
        next_steps.append(
            f"Audit dropped coverage cells ({len(dropped_cells)}): {', '.join(dropped_cells[:5])}."
        )
    if regressed_cells:
        next_steps.append(
            f"Restore regressed cells ({len(regressed_cells)}): {', '.join(regressed_cells[:5])}."
        )
    if new_cells:
        next_steps.append(f"Verify newly added cells ({len(new_cells)}): {', '.join(new_cells[:5])}.")

    return {
        "new_cells": new_cells,
        "dropped_cells": dropped_cells,
        "regressed_cells": regressed_cells,
        "newly_covered_cells": newly_covered_cells,
        "baseline_denominator": base_denom,
        "current_denominator": curr_denom,
        "denominator_delta": denom_delta,
        "denominator_changed": curr_denom != base_denom,
        "denominator_shrunk": denom_shrunk,
        "requires_rereview": requires_rereview,
        "next_steps": next_steps,
    }
