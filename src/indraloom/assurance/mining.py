"""Daikon-style invariant template mining with discovery/holdout split, crystallization, and historical import."""

from __future__ import annotations

from itertools import combinations
import json
from pathlib import Path
import re

from ..config import identifier
from ..eval_bench import load_dataset
from ..regressions import crystallize
from .records import loads_strict


def _is_num(v: object) -> bool:
    return type(v) in (int, float)


def _state_vars(sample: dict) -> dict[str, int | float]:
    src = sample.get("after") or sample.get("state") or {}
    return {k: v for k, v in src.items() if isinstance(k, str) and _is_num(v)}


def _eval_predicate(pred: dict, sample: dict) -> bool:
    tpl = pred["template"]
    vals = _state_vars(sample)
    raw_before = sample.get("before")
    raw_after = sample.get("after")
    before = {k: v for k, v in (raw_before or {}).items() if _is_num(v)}
    after = {k: v for k, v in (raw_after or {}).items() if _is_num(v)}

    if tpl == "constant":
        var = pred["var"]
        return var in vals and vals[var] == pred["value"]
    if tpl == "bounds":
        var = pred["var"]
        return var in vals and pred["min"] <= vals[var] <= pred["max"]
    if tpl == "pairwise":
        a, b, op = pred["left"], pred["right"], pred["op"]
        if a not in vals or b not in vals:
            return True
        if op == "<=":
            return vals[a] <= vals[b]
        if op == "<":
            return vals[a] < vals[b]
        return vals[a] == vals[b]
    if tpl == "linear_conservation":
        a, b, c = pred["left"], pred["right"], pred.get("rhs_var")
        if a not in vals or b not in vals:
            return True
        if c is not None:
            if c not in vals:
                return True
            if pred["op"] == "<=":
                return vals[a] + vals[b] <= vals[c]
            return vals[a] + vals[b] == vals[c]
        return vals[a] + vals[b] == pred["rhs_const"]
    if tpl == "order":
        var, d = pred["var"], pred["dir"]
        if var not in before or var not in after:
            return True
        return after[var] >= before[var] if d == "non_decreasing" else after[var] <= before[var]
    if tpl == "pre_post":
        if sample.get("accepted") is False and isinstance(raw_before, dict) and isinstance(raw_after, dict):
            return raw_before == raw_after
        return True
    if tpl == "no_op":
        delta = sample.get("delta") or {}
        var = pred["var"]
        if var in delta and _is_num(delta[var]):
            return delta[var] == 0
        if var in before and var in after:
            return after[var] == before[var]
        return True
    if tpl == "uniqueness":
        owners = sample.get("active_owners")
        if isinstance(owners, list):
            return len(set(owners)) <= 1
        return True
    return True


def _is_applicable(pred: dict, sample: dict) -> bool:
    tpl = pred["template"]
    vals = _state_vars(sample)
    raw_before = sample.get("before")
    raw_after = sample.get("after")
    before = {k: v for k, v in (raw_before or {}).items() if _is_num(v)}
    after = {k: v for k, v in (raw_after or {}).items() if _is_num(v)}
    if tpl in ("constant", "bounds"):
        return pred["var"] in vals
    if tpl == "pairwise":
        return pred["left"] in vals and pred["right"] in vals
    if tpl == "linear_conservation":
        c = pred.get("rhs_var")
        return pred["left"] in vals and pred["right"] in vals and (c is None or c in vals)
    if tpl == "order":
        return pred["var"] in before and pred["var"] in after
    if tpl == "pre_post":
        return (
            sample.get("accepted") is False and isinstance(raw_before, dict) and isinstance(raw_after, dict)
        )
    if tpl == "no_op":
        delta = sample.get("delta") or {}
        var = pred["var"]
        return (var in delta and _is_num(delta[var])) or (var in before and var in after)
    if tpl == "uniqueness":
        return isinstance(sample.get("active_owners"), list)
    return True


def mine_invariants(
    discovery_samples: list[dict],
    holdout_samples: list[dict] | None = None,
    *,
    min_samples: int = 3,
) -> dict:
    """Mine candidate invariants across 8 Daikon-style templates, validating on independent holdout."""
    if len(discovery_samples) < min_samples:
        return {
            "status": "inconclusive",
            "reason": f"Need at least {min_samples} discovery samples, got {len(discovery_samples)}",
            "candidates": [],
            "refuted": [],
        }

    num_keys = sorted({k for s in discovery_samples for k in _state_vars(s)})
    trace_ids = sorted({str(s["trace_id"]) for s in discovery_samples if s.get("trace_id")})
    raw_conjectures: list[dict] = []

    # 1. constant + bounds + order + no_op per numeric variable
    for var in num_keys:
        series = [_state_vars(s)[var] for s in discovery_samples if var in _state_vars(s)]
        if len(series) < min_samples:
            continue
        uniq = set(series)
        if len(uniq) == 1:
            cval = next(iter(uniq))
            raw_conjectures.append(
                {
                    "template": "constant",
                    "var": var,
                    "value": cval,
                    "predicate": f"{var} == {cval}",
                    "domain": {"min": cval, "max": cval},
                }
            )
        lo, hi = min(series), max(series)
        raw_conjectures.append(
            {
                "template": "bounds",
                "var": var,
                "min": lo,
                "max": hi,
                "predicate": f"{lo} <= {var} <= {hi}",
                "domain": {"min": lo, "max": hi},
            }
        )

        # order & no_op across transitions
        step_pairs = [
            (s.get("before", {})[var], s.get("after", {})[var])
            for s in discovery_samples
            if isinstance(s.get("before"), dict)
            and isinstance(s.get("after"), dict)
            and _is_num(s["before"].get(var))
            and _is_num(s["after"].get(var))
        ]
        if len(step_pairs) >= min_samples:
            if all(a == b for b, a in step_pairs):
                raw_conjectures.append(
                    {
                        "template": "no_op",
                        "var": var,
                        "predicate": f"delta({var}) == 0",
                        "domain": {"min": 0, "max": 0},
                    }
                )
            elif all(a >= b for b, a in step_pairs):
                raw_conjectures.append(
                    {
                        "template": "order",
                        "var": var,
                        "dir": "non_decreasing",
                        "predicate": f"after.{var} >= before.{var}",
                    }
                )
            elif all(a <= b for b, a in step_pairs):
                raw_conjectures.append(
                    {
                        "template": "order",
                        "var": var,
                        "dir": "non_increasing",
                        "predicate": f"after.{var} <= before.{var}",
                    }
                )

    # 2. pairwise (a <= b, a < b, a == b)
    for a, b in combinations(num_keys, 2):
        pairs = [
            (_state_vars(s)[a], _state_vars(s)[b])
            for s in discovery_samples
            if a in _state_vars(s) and b in _state_vars(s)
        ]
        if len(pairs) < min_samples:
            continue
        if all(x == y for x, y in pairs):
            raw_conjectures.append(
                {"template": "pairwise", "left": a, "right": b, "op": "==", "predicate": f"{a} == {b}"}
            )
        elif all(x < y for x, y in pairs):
            raw_conjectures.append(
                {"template": "pairwise", "left": a, "right": b, "op": "<", "predicate": f"{a} < {b}"}
            )
        elif all(x <= y for x, y in pairs):
            raw_conjectures.append(
                {"template": "pairwise", "left": a, "right": b, "op": "<=", "predicate": f"{a} <= {b}"}
            )

    # 3. linear conservation (a + b == c, a + b <= c, a + b == C)
    for a, b in combinations(num_keys, 2):
        sums = [
            (_state_vars(s)[a] + _state_vars(s)[b], s)
            for s in discovery_samples
            if a in _state_vars(s) and b in _state_vars(s)
        ]
        if len(sums) < min_samples:
            continue
        sum_vals = {sv for sv, _ in sums}
        if len(sum_vals) == 1:
            rhs = next(iter(sum_vals))
            raw_conjectures.append(
                {
                    "template": "linear_conservation",
                    "left": a,
                    "right": b,
                    "rhs_const": rhs,
                    "op": "==",
                    "predicate": f"{a} + {b} == {rhs}",
                }
            )
        for c in num_keys:
            if c in (a, b):
                continue
            triples = [(sv, _state_vars(s)[c]) for sv, s in sums if c in _state_vars(s)]
            if len(triples) < min_samples:
                continue
            if all(sv == cv for sv, cv in triples):
                raw_conjectures.append(
                    {
                        "template": "linear_conservation",
                        "left": a,
                        "right": b,
                        "rhs_var": c,
                        "op": "==",
                        "predicate": f"{a} + {b} == {c}",
                    }
                )
            elif all(sv <= cv for sv, cv in triples):
                raw_conjectures.append(
                    {
                        "template": "linear_conservation",
                        "left": a,
                        "right": b,
                        "rhs_var": c,
                        "op": "<=",
                        "predicate": f"{a} + {b} <= {c}",
                    }
                )

    # 4. pre_post (reject no-op)
    rej_samples = [
        s for s in discovery_samples if s.get("accepted") is False and s.get("before") and s.get("after")
    ]
    if rej_samples and all(s["before"] == s["after"] for s in rej_samples):
        raw_conjectures.append({"template": "pre_post", "predicate": "accepted == False -> after == before"})

    # 5. uniqueness (single active owner)
    owner_samples = [s for s in discovery_samples if isinstance(s.get("active_owners"), list)]
    if owner_samples and all(len(set(s["active_owners"])) <= 1 for s in owner_samples):
        raw_conjectures.append({"template": "uniqueness", "predicate": "len(active_owners) <= 1"})

    candidates: list[dict] = []
    refuted: list[dict] = []
    eval_set = holdout_samples if holdout_samples is not None else []
    for conj in raw_conjectures:
        counterexample = None
        checked_count = 0
        for hs in eval_set:
            if not _is_applicable(conj, hs):
                continue
            checked_count += 1
            if not _eval_predicate(conj, hs):
                counterexample = hs
                break
        entry = {
            **conj,
            "status": "refuted" if counterexample is not None else "candidate",
            "auto_promoted": False,
            "support_count": len(discovery_samples),
            "holdout_checked": checked_count,
            "trace_ids": trace_ids,
        }
        if counterexample is not None:
            entry["counterexample"] = counterexample
            refuted.append(entry)
        else:
            candidates.append(entry)

    return {
        "status": "pass",
        "discovery_count": len(discovery_samples),
        "holdout_count": len(eval_set),
        "candidates": candidates,
        "refuted": refuted,
    }


def crystallize_refutation(
    root: Path,
    refutation: dict,
    *,
    name: str,
    driver: str,
    kind: str = "property",
    overwrite: bool = False,
) -> dict:
    """Save a refuted mined conjecture's counterexample into .indraloom/regressions/ via regressions.crystallize."""
    ce = refutation.get("counterexample")
    if not isinstance(ce, dict):
        raise ValueError("Refutation entry lacks counterexample dictionary")
    cid = identifier(re.sub(r"[^a-zA-Z0-9._-]+", "-", name).strip(".-") or "mined-case")
    inputs = ce.get("inputs") or ce.get("after") or ce
    request = inputs if kind == "hypothesis" else {"kind": kind, "inputs": inputs}
    return crystallize(
        root,
        manual={
            "kind": kind,
            "driver": driver,
            "request": request,
            "source_check": f"mined-{refutation.get('template', 'invariant')}",
        },
        name=cid,
        note=f"Refuted mined conjecture: {refutation.get('predicate', '')}",
        overwrite=overwrite,
    )


def import_historical_bugs(dataset_path: Path, *, case_ids: list[str] | None = None) -> list[dict]:
    """Import historical bug specs by ID while strictly stripping hidden fix SHAs and test oracles."""
    ds, _ = load_dataset(dataset_path)
    wanted = set(case_ids) if case_ids is not None else None
    out: list[dict] = []
    for case in ds["cases"]:
        if wanted is not None and case["id"] not in wanted:
            continue
        out.append(
            {
                "id": case["id"],
                "category": case.get("category", "general"),
                "parent_sha": case["parent_sha"],
                "target_files": list(case["target_files"]),
                "pre_existing_tests": list(case.get("pre_existing_tests", [])),
                "problem_statement": case["problem_statement"],
                "hidden_oracle_redacted": True,
            }
        )
    # Double-check loads_strict compatibility on exported metadata
    loads_strict(json.dumps(out))
    return out
