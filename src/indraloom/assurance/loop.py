"""CEGIS-inspired bounded propose-verify-minimize-crystallize repair loop."""

from __future__ import annotations

import copy
from pathlib import Path
import time
from typing import Callable

from ..core import digest as core_digest


def minimize_counterexample(case: dict, property_holds: Callable[[dict], bool]) -> dict:
    """Delta/binary shrink integer and sequence fields while preserving failure."""
    if not isinstance(case, dict) or property_holds(case):
        return copy.deepcopy(case)
    cur = copy.deepcopy(case)

    for key in sorted(cur):
        val = cur[key]
        if type(val) is int and val != 0:
            # Binary search toward 0 while preserving failure
            lo, hi = (0, val) if val > 0 else (val, 0)
            best = val
            while (hi - lo) > 1 if val > 0 else (lo - hi) < -1:
                mid = (lo + hi) // 2
                probe = {**cur, key: mid}
                if not property_holds(probe):
                    best = mid
                    if val > 0:
                        hi = mid
                    else:
                        lo = mid
                else:
                    if val > 0:
                        lo = mid + 1
                    else:
                        hi = mid - 1
            for boundary in (0, best - 1 if val > 0 else best + 1):
                if (boundary >= 0 and boundary <= best and val > 0) or (
                    boundary <= 0 and boundary >= best and val < 0
                ):
                    probe = {**cur, key: boundary}
                    if not property_holds(probe):
                        best = boundary
                        break
            cur[key] = best
        elif isinstance(val, list) and len(val) > 1:
            # Greedy 1-minimal prefix/drop shrinking
            items = list(val)
            idx = 0
            while idx < len(items) and len(items) > 1:
                cand_list = items[:idx] + items[idx + 1 :]
                if not property_holds({**cur, key: cand_list}):
                    items = cand_list
                else:
                    idx += 1
            cur[key] = items
    return cur


def run_cegis_loop(
    root: Path,
    *,
    proposer: Callable[[int, list[dict], list[dict]], dict],
    corpus_verifier: Callable[[object, list[dict]], dict],
    generator_verifier: Callable[[object], dict],
    scope_digest_fn: Callable[[], str] | None = None,
    shrinker: Callable[[dict, object], dict] | None = None,
    crystallize_fn: Callable[[dict, int], dict] | None = None,
    max_rounds: int = 5,
    max_seconds: float = 60.0,
    max_cost: float | None = None,
) -> dict:
    """Run bounded counterexample-guided repair without claiming convergence or formal proof."""
    root = root.resolve()
    if max_rounds < 1 or max_seconds <= 0:
        raise ValueError("max_rounds >= 1 and max_seconds > 0 required")

    started = time.monotonic()
    initial_scope = scope_digest_fn() if scope_digest_fn is not None else None
    seen_candidates: set[str] = set()
    seen_counterexamples: set[str] = set()
    counterexamples: list[dict] = []
    attempts: list[dict] = []
    crystallized: list[dict] = []
    total_cost = 0.0

    for round_num in range(1, max_rounds + 1):
        if time.monotonic() - started > max_seconds:
            return {
                "status": "unresolved",
                "proved": False,
                "reason": "timeout",
                "rounds": round_num - 1,
                "attempts": attempts,
                "counterexamples": counterexamples,
                "crystallized": crystallized,
                "total_cost": total_cost,
            }
        if scope_digest_fn is not None and scope_digest_fn() != initial_scope:
            return {
                "status": "unresolved",
                "proved": False,
                "reason": "scope_changed",
                "rounds": round_num - 1,
                "attempts": attempts,
                "counterexamples": counterexamples,
                "crystallized": crystallized,
                "total_cost": total_cost,
            }

        proposal = proposer(round_num, counterexamples, attempts)
        cand = proposal.get("candidate")
        cand_dig = str(proposal.get("candidate_digest") or core_digest(cand))
        step_cost = float(proposal.get("cost", 0.0) or 0.0)
        total_cost += step_cost
        if max_cost is not None and total_cost > max_cost:
            return {
                "status": "unresolved",
                "proved": False,
                "reason": "cost_budget_exceeded",
                "rounds": round_num - 1,
                "attempts": attempts,
                "counterexamples": counterexamples,
                "crystallized": crystallized,
                "total_cost": total_cost,
            }
        if cand_dig in seen_candidates:
            return {
                "status": "unresolved",
                "proved": False,
                "reason": "stagnant_candidate",
                "rounds": round_num,
                "attempts": attempts,
                "counterexamples": counterexamples,
                "crystallized": crystallized,
                "total_cost": total_cost,
            }
        seen_candidates.add(cand_dig)

        corp_res = corpus_verifier(cand, counterexamples)
        corpus_ok = bool(corp_res.get("passed", False))
        ce = corp_res.get("counterexample") if not corpus_ok else None
        gen_ok = False
        if corpus_ok:
            gen_res = generator_verifier(cand)
            gen_ok = bool(gen_res.get("passed", False))
            if not gen_ok:
                ce = gen_res.get("counterexample")

        if corpus_ok and gen_ok:
            attempts.append(
                {
                    "round": round_num,
                    "candidate_digest": cand_dig,
                    "corpus_passed": True,
                    "generator_passed": True,
                    "counterexample": None,
                    "cost": step_cost,
                }
            )
            return {
                "status": "pass",
                "proved": False,
                "evidence_scope": "bounded_sampling_and_corpus",
                "note": "Passed crystallized corpus and bounded generator search; not a formal proof.",
                "rounds": round_num,
                "candidate": cand,
                "candidate_digest": cand_dig,
                "attempts": attempts,
                "counterexamples": counterexamples,
                "crystallized": crystallized,
                "total_cost": total_cost,
            }

        if ce is None:
            return {
                "status": "unresolved",
                "proved": False,
                "reason": "verifier_failed_without_counterexample",
                "rounds": round_num,
                "attempts": attempts,
                "counterexamples": counterexamples,
                "crystallized": crystallized,
                "total_cost": total_cost,
            }

        minimized = shrinker(ce, cand) if shrinker is not None else ce
        # Re-check reproducibility of minimized counterexample on candidate
        replay_res = corpus_verifier(cand, [minimized])
        if replay_res.get("passed", False):
            attempts.append(
                {
                    "round": round_num,
                    "candidate_digest": cand_dig,
                    "corpus_passed": corpus_ok,
                    "generator_passed": gen_ok,
                    "counterexample": minimized,
                    "cost": step_cost,
                }
            )
            return {
                "status": "unresolved",
                "proved": False,
                "reason": "non_reproducible_counterexample",
                "rounds": round_num,
                "attempts": attempts,
                "counterexamples": counterexamples,
                "crystallized": crystallized,
                "total_cost": total_cost,
            }

        ce_dig = core_digest(minimized)
        if ce_dig in seen_counterexamples:
            attempts.append(
                {
                    "round": round_num,
                    "candidate_digest": cand_dig,
                    "corpus_passed": corpus_ok,
                    "generator_passed": gen_ok,
                    "counterexample": minimized,
                    "cost": step_cost,
                }
            )
            return {
                "status": "unresolved",
                "proved": False,
                "reason": "duplicate_counterexample",
                "rounds": round_num,
                "attempts": attempts,
                "counterexamples": counterexamples,
                "crystallized": crystallized,
                "total_cost": total_cost,
            }

        seen_counterexamples.add(ce_dig)
        counterexamples.append(minimized)
        if crystallize_fn is not None:
            crystallized.append(crystallize_fn(minimized, round_num))
        attempts.append(
            {
                "round": round_num,
                "candidate_digest": cand_dig,
                "corpus_passed": corpus_ok,
                "generator_passed": gen_ok,
                "counterexample": minimized,
                "cost": step_cost,
            }
        )

    return {
        "status": "unresolved",
        "proved": False,
        "reason": "max_rounds_exhausted",
        "rounds": max_rounds,
        "attempts": attempts,
        "counterexamples": counterexamples,
        "crystallized": crystallized,
        "total_cost": total_cost,
    }
