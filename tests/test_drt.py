"""Tests for L02 DRT generation, delta-debugging shrinking, crystallization, and seed-independent replay."""

from __future__ import annotations

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

from indraloom.exploration import budget_drt_cases, run_drt
from indraloom.hypotheses import shrink_sequence_case
from indraloom.regressions import crystallize, regression

ROOT = Path(__file__).resolve().parents[1]
TAXONOMY = {
    "non-negative": "INVALID_AMOUNT",
    "Unsupported budget op": "UNSUPPORTED_OP",
    "unsupported op": "UNSUPPORTED_OP",
    "Idempotency conflict": "IDEMPOTENCY_CONFLICT",
    "idempotency conflict": "IDEMPOTENCY_CONFLICT",
}


def _budget_precondition(case: dict) -> bool:
    init = case.get("initial", {})
    limit = init.get("limit")
    used = init.get("used", 0)
    reserved = init.get("reserved", 0)
    if not all(type(v) is int and v >= 0 for v in (limit, used, reserved)):
        return False
    if used + reserved > limit:
        return False
    return bool(case.get("actions"))


class DrtTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name).resolve()
        shutil.copy2(ROOT / "examples/assurance/budget/budget.py", self.work / "budget.py")
        shutil.copytree(ROOT / "examples/assurance/budget/mutants", self.work / "mutants")
        shutil.copy2(
            ROOT / "examples/assurance/budget/reference_driver.py", self.work / "reference_driver.py"
        )
        shutil.copy2(
            ROOT / "examples/assurance/budget/candidate_driver.py", self.work / "candidate_driver.py"
        )
        self.clean_code = (self.work / "candidate_driver.py").read_text(encoding="utf-8")
        self.out = self.work / "out"
        self.out.mkdir()

    def _use_buggy_candidate(self) -> None:
        patched = self.clean_code.replace(
            "step_fn = budget_bad_guard.step_buggy if args.buggy else budget.step",
            "step_fn = budget_bad_guard.step_buggy",
        )
        (self.work / "candidate_driver.py").write_text(patched, encoding="utf-8")

    def _use_clean_candidate(self) -> None:
        (self.work / "candidate_driver.py").write_text(self.clean_code, encoding="utf-8")

    def test_drt_detects_shrinks_crystallizes_and_replays_across_buggy_then_fixed_snapshot(self):
        self._use_buggy_candidate()
        ref = [sys.executable, "reference_driver.py"]
        cand = [sys.executable, "candidate_driver.py"]

        # Multi-step case where steps a1 & a4 are irrelevant noise and failure happens at step 2+ (double reserve).
        noisy_cases = [
            {
                "case_id": "invalid-precondition-case",
                "seed": 9,
                "initial": {"limit": 10, "used": 8, "reserved": 5},
                "actions": [{"id": "bad", "op": "reserve", "amount": 1}],
            },
            {
                "case_id": "noisy-double-reserve",
                "seed": 9,
                "initial": {"limit": 100, "used": 10, "reserved": 0},
                "actions": [
                    {"id": "noise0", "op": "reserve", "amount": 5},
                    {"id": "noise1", "op": "release", "amount": 5},
                    {"id": "r1", "op": "reserve", "amount": 60},
                    {"id": "r2", "op": "reserve", "amount": 60},
                    {"id": "noise2", "op": "commit", "amount": 10},
                ],
            },
        ]

        drt_buggy = run_drt(
            self.work,
            self.out / "drt_buggy",
            reference=ref,
            candidate=cand,
            cases=noisy_cases,
            error_taxonomy=TAXONOMY,
            seed=9,
            precondition_fn=_budget_precondition,
            shrink=True,
        )
        self.assertEqual(drt_buggy["status"], "fail", drt_buggy)
        self.assertEqual(drt_buggy["accounting"]["generated"], 2)
        self.assertEqual(drt_buggy["accounting"]["rejected_precondition"], 1)
        self.assertEqual(drt_buggy["accounting"]["compared"], 1)
        self.assertTrue(drt_buggy["reproducible"])

        minimized = drt_buggy["minimized_case"]
        self.assertTrue(_budget_precondition(minimized))
        self.assertLess(len(minimized["actions"]), len(noisy_cases[1]["actions"]))
        self.assertEqual(len(minimized["actions"]), 2, minimized)

        # Crystallize minimized case without overwriting existing file silently.
        cryst = crystallize(
            self.work,
            name="budget-double-reserve",
            manual={
                "kind": "alignment",
                "driver": "candidate_driver.py",
                "source_check": "drt-budget",
                "request": {
                    "reference": ref,
                    "candidate": cand,
                    "case": minimized,
                    "original_case": drt_buggy["original_case"],
                    "error_taxonomy": TAXONOMY,
                },
            },
            overwrite=False,
        )
        self.assertEqual(cryst["kind"], "alignment")
        with self.assertRaises(ValueError):
            crystallize(
                self.work,
                name="budget-double-reserve",
                manual={
                    "kind": "alignment",
                    "driver": "candidate_driver.py",
                    "request": {"reference": ref, "candidate": cand, "case": minimized},
                },
                overwrite=False,
            )

        # Seed-independent replay against buggy snapshot -> FAIL.
        rep_buggy = regression({"corpus": ".indraloom/regressions"}, self.work, self.out / "rep_buggy")
        self.assertEqual(rep_buggy["status"], "fail", rep_buggy)

        # Fix snapshot -> BOTH crystallized replay AND fresh seeded DRT generation PASS!
        self._use_clean_candidate()
        rep_fixed = regression({"corpus": ".indraloom/regressions"}, self.work, self.out / "rep_fixed")
        self.assertEqual(rep_fixed["status"], "pass", rep_fixed)

        fresh_cases = budget_drt_cases(seed=1337, random_cases=20)
        drt_fixed = run_drt(
            self.work,
            self.out / "drt_fixed",
            reference=ref,
            candidate=cand,
            cases=fresh_cases,
            error_taxonomy=TAXONOMY,
            seed=1337,
            precondition_fn=_budget_precondition,
        )
        self.assertEqual(drt_fixed["status"], "pass", drt_fixed)
        self.assertEqual(drt_fixed["accounting"]["mismatched"], 0)
        self.assertEqual(drt_fixed["accounting"]["compared"], len(fresh_cases))

    def test_flaky_non_reproducible_counterexample_returns_inconclusive(self):
        calls = [0]

        def flaky_eval(case: dict) -> dict:
            calls[0] += 1
            if calls[0] == 1:
                return {
                    "status": "fail",
                    "reason": "step_mismatch",
                    "first_divergence": {"index": 0, "path": "observations[0].accepted"},
                }
            return {"status": "pass"}

        res = shrink_sequence_case(
            {
                "case_id": "flaky",
                "initial": {"limit": 10},
                "actions": [{"id": "a1", "op": "reserve", "amount": 5}],
            },
            flaky_eval,
        )
        self.assertEqual(res["status"], "inconclusive", res)
        self.assertFalse(res["reproducible"])
        self.assertEqual(res["reason"], "non_reproducible_counterexample")


if __name__ == "__main__":
    unittest.main()
