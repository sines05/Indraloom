"""Section 6 tests: targeted formal selection, model_only gating, and step-by-step model-to-code replay."""

from __future__ import annotations

from pathlib import Path
import shutil
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from indraloom.formal import select_formal_methods, verify_model_to_code_replay  # noqa: E402

FIXTURE_DIR = ROOT / "examples" / "acceptance" / "ts_sqlite_marketplace"


class TargetedFormalAndReplayTests(unittest.TestCase):
    def test_targeted_formal_selection_does_not_force_all_on_risk_high_alone(self) -> None:
        # High risk alone without state-machine / arithmetic / algorithmic flags must NOT force all 3
        r_high_only = select_formal_methods(risk="high")
        self.assertEqual(r_high_only["selected"], [])
        self.assertFalse(r_high_only["forced_all_by_risk_alone"])

        # Marketplace with state machine + money + arithmetic + proof target selects all 3 with reasons
        r_mkt = select_formal_methods(
            risk="high",
            has_state_machine=True,
            has_money_or_assets=True,
            has_multi_actor=True,
            has_concurrency=True,
            has_arithmetic_constraints=True,
            has_algorithmic_proof_need=True,
        )
        self.assertEqual(set(r_mkt["selected"]), {"tlc", "z3", "lean"})
        for m in ("tlc", "z3", "lean"):
            self.assertIn(m, r_mkt["reasons"])

        # Pure arithmetic service selects Z3 only (not TLC or Lean)
        r_arith = select_formal_methods(risk="medium", has_arithmetic_constraints=True)
        self.assertEqual(r_arith["selected"], ["z3"])
        self.assertIn("tlc", r_arith["not_applicable"])

    def test_model_only_does_not_close_implementation_obligation(self) -> None:
        res = verify_model_to_code_replay(
            model_digest="sha256:abc",
            traces=[[{"action": "Ship", "expected_state": {"shipping_state": "shipped"}}]],
            action_map=None,
            code_runner=None,
        )
        self.assertEqual(res["status"], "inconclusive")
        self.assertEqual(res["coverage_scope"], "model_only")
        self.assertFalse(res["closes_implementation_obligation"])

    def test_real_compiler_generates_formal_and_replay_obligations(self):
        from indraloom.assurance.compiler import compile_assurance_plan

        compiled = compile_assurance_plan(FIXTURE_DIR, changed=["service.ts"])
        methods = {o["method"] for o in compiled["obligations"] if o["required"]}
        self.assertTrue({"tlc", "lean", "z3", "model_replay"} <= methods)
        self.assertEqual(compiled["formal_selection"]["selected"], ["tlc", "z3", "lean"])

    def test_step_by_step_model_to_code_replay_passes_fixed_and_catches_buggy(self) -> None:
        from indraloom.assurance.evidence_types import check_satisfies_method_token
        from indraloom.formal import formal

        check = {
            "kind": "tlc",
            "file": "formal/MarketplaceLifecycle.tla",
            "cfg": "formal/MarketplaceLifecycle.cfg",
            "replay": "formal/MarketplaceReplay.json",
            "replay_argv": ["node", "cli.ts", "model-replay"],
        }
        with tempfile.TemporaryDirectory(prefix="indraloom-replay-") as td:
            fixture = Path(td) / "project"
            shutil.copytree(FIXTURE_DIR, fixture)
            fixed = formal(check, fixture, Path(td))
            self.assertEqual(fixed["status"], "pass", fixed)
            self.assertEqual(fixed["details"]["steps_checked"], 25)
            self.assertTrue(fixed["details"]["closes_implementation_obligation"])
            self.assertTrue(
                check_satisfies_method_token("model_replay", {"kind": "tlc", **fixed}, check_config=check)[0]
            )
            self.assertFalse(
                check_satisfies_method_token(
                    "model_replay", {"kind": "tlc", "details": {"coverage_scope": "model_only"}}
                )[0]
            )

            service = fixture / "service.ts"
            original = service.read_text()
            for guard, action, field in (
                (
                    'params.reason === "return" && ord.return_state !== "requested"',
                    "RefundReturn(60)",
                    "escrow_minor",
                ),
                (
                    'params.reason === "dispute" && ord.dispute_state !== "open"',
                    "RefundDispute(60)",
                    "dispute_state",
                ),
            ):
                with self.subTest(guard=guard):
                    service.write_text(original.replace(guard, "false"))
                    bad = formal(check, fixture, Path(td))
                    self.assertEqual(bad["status"], "fail", bad)
                    self.assertEqual(bad["details"]["action"], action)
                    self.assertIn(field, bad["details"]["mismatches"])
                    self.assertIn("enabled", bad["details"]["mismatches"])
                    self.assertEqual(bad["details"]["model_digest"], fixed["details"]["model_digest"])


if __name__ == "__main__":
    unittest.main()
