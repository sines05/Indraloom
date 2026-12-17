"""Tests for v2.4 W05 semantic mutation operators, outcome buckets, isolation, and oracle calibration."""

from __future__ import annotations

import hashlib
from pathlib import Path
import sys
import tempfile
import unittest

from indraloom.assurance.obligations import evaluate_obligations
from indraloom.mutants import (
    SEMANTIC_MUTANT_OPERATORS,
    generate_claim_mutants,
    run_submitted_mutant_campaign,
)


_RICH_SOURCE = """
from decimal import Decimal, ROUND_HALF_EVEN

def compute_transfer(ledger, state, *, actor, owner, amount, key, lock):
    if actor != owner:
        raise PermissionError("forbidden")
    if key in state["seen"]:
        return state["seen"][key]
    if amount <= 0:
        raise ValueError("non-positive amount")
    with lock:
        rounded = Decimal(str(amount)).quantize(Decimal("0.01"), rounding=ROUND_HALF_EVEN)
        try:
            state["balance"] -= rounded
            state["reserved"] += rounded
            ledger.record(key, rounded)
        except Exception:
            ledger.rollback(key)
            raise
    return rounded
"""


class W05SemanticMutationTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="indraloom-v24-w05-")
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()

    def test_all_nine_domain_neutral_operators_supported_and_generate_valid_syntax(self) -> None:
        self.assertEqual(len(SEMANTIC_MUTANT_OPERATORS), 9)
        mutants = generate_claim_mutants(_RICH_SOURCE, claim_id="CLAIM-LEDGER-1", max_mutants=40)
        ops_seen = {m["operator"] for m in mutants}
        for op in SEMANTIC_MUTANT_OPERATORS:
            self.assertIn(op, ops_seen, f"Operator {op!r} did not emit a mutant")
        for m in mutants:
            self.assertEqual(m["claim_id"], "CLAIM-LEDGER-1")
            compile(m["mutated_source"], "<test-mutant>", "exec")

    def test_isolated_production_mutation_vs_calibration_and_ev05_weak_oracle(self) -> None:
        repo = self.base / "mut-repo"
        repo.mkdir(parents=True, exist_ok=True)
        src_code = (
            "def withdraw(balance: int, amount: int) -> int:\n"
            "    if amount <= 0:\n"
            "        raise ValueError('bad amount')\n"
            "    if amount > balance:\n"
            "        raise ValueError('overdraft')\n"
            "    return balance - amount\n"
        )
        src_path = repo / "wallet.py"
        src_path.write_text(src_code, encoding="utf-8")
        orig_sha = hashlib.sha256(src_path.read_bytes()).hexdigest()

        # Strong oracle checks boundary/overdraft guards
        (repo / "test_strong.py").write_text(
            "import unittest\n"
            "from wallet import withdraw\n"
            "class StrongOracle(unittest.TestCase):\n"
            "    def test_valid(self):\n"
            "        self.assertEqual(withdraw(10, 4), 6)\n"
            "    def test_boundaries_and_guards(self):\n"
            "        try: self.assertEqual(withdraw(10, 10), 0)\n"
            "        except ValueError: self.fail('valid boundary rejected')\n"
            "        with self.assertRaises(ValueError):\n"
            "            withdraw(10, 0)\n"
            "        with self.assertRaises(ValueError):\n"
            "            withdraw(10, 11)\n",
            encoding="utf-8",
        )
        # Weak oracle (EV05): only runs happy-path check!
        (repo / "test_weak.py").write_text(
            "import unittest\n"
            "from wallet import withdraw\n"
            "class WeakOracle(unittest.TestCase):\n"
            "    def test_happy(self):\n"
            "        self.assertEqual(withdraw(10, 4), 6)\n",
            encoding="utf-8",
        )

        mutants = generate_claim_mutants(
            src_code, claim_id="CLAIM-OVERDRAFT", operators=["omit_guard", "swap_comparison_boundary"]
        )
        self.assertTrue(mutants)

        strong_res = run_submitted_mutant_campaign(
            repo,
            mode="production_mutation",
            source_rel="wallet.py",
            mutants=mutants,
            runner_cmd=[sys.executable, "-m", "unittest", "test_strong.py"],
        )
        self.assertEqual(strong_res["status"], "pass", strong_res)
        self.assertFalse(strong_res["oracle_insufficient"])
        self.assertGreater(strong_res["counts"]["killed"], 0)
        self.assertEqual(strong_res["counts"]["survived"], 0)
        # Verify repo root untouched
        self.assertEqual(hashlib.sha256(src_path.read_bytes()).hexdigest(), orig_sha)

        # EV05: Weak oracle lets critical guard-omission / boundary mutants survive -> oracle_insufficient
        weak_res = run_submitted_mutant_campaign(
            repo,
            mode="oracle_calibration",
            source_rel="wallet.py",
            mutants=mutants,
            runner_cmd=[sys.executable, "-m", "unittest", "test_weak.py"],
        )
        self.assertEqual(weak_res["status"], "fail", weak_res)
        self.assertTrue(weak_res["oracle_insufficient"])
        self.assertIn("oracle_insufficient", weak_res["reason_codes"])

        # Wired into evaluate_obligations -> MUST fail with oracle_insufficient!
        plan_digest = "sha256:" + ("c" * 64)
        ev_for_obl = {
            **weak_res,
            "id": "mut-check",
            "plan": plan_digest,
        }
        ob_res = evaluate_obligations(
            {
                "obligations": [
                    {
                        "id": "OBL-CALIB",
                        "invariant_id": "CLAIM-OVERDRAFT",
                        "method": "mutation",
                        "checks": ["mut-check"],
                    }
                ],
            },
            {"mut-check": ev_for_obl},
            plan_digest=plan_digest,
            scope="full",
        )
        self.assertNotEqual(ob_res["status"], "pass")
        self.assertIn("oracle_insufficient", ob_res["reason_codes"])

    def test_invalid_compile_timeout_unreached_never_killed_and_self_equivalent_forbidden(self) -> None:
        repo = self.base / "bucket-repo"
        repo.mkdir(parents=True, exist_ok=True)
        (repo / "calc.py").write_text("def f(x: int) -> int:\n    return x + 1\n", encoding="utf-8")
        (repo / "test_calc.py").write_text(
            "import unittest\nfrom calc import f\n"
            "class T(unittest.TestCase):\n"
            "    def test_ok(self):\n"
            "        self.assertEqual(f(1), 2)\n",
            encoding="utf-8",
        )

        # Compile/syntax error mutant -> bucketed as 'invalid', NOT 'killed'
        # Missing import / NameError runtime -> bucketed as 'invalid', NOT 'killed'
        # Author self-equivalent -> rejected with 'self_equivalent_forbidden' and bucketed as 'survived'
        mutants = [
            {
                "id": "m-syntax",
                "claim_id": "CLAIM-1",
                "operator": "custom",
                "expectation": "must_kill",
                "critical": True,
                "mutated_source": "def f(x):\n    return (((",
            },
            {
                "id": "m-import-err",
                "claim_id": "CLAIM-1",
                "operator": "custom",
                "expectation": "must_kill",
                "critical": True,
                "mutated_source": "import nonexistent_module_xyz_123\ndef f(x: int) -> int:\n    return x\n",
            },
            {
                "id": "m-self-eq",
                "claim_id": "CLAIM-1",
                "operator": "custom",
                "expectation": "equivalent",
                "critical": True,
                "justification": "looks equivalent to me",
                "mutated_source": "def f(x: int) -> int:\n    return x + 1\n",
            },
        ]
        res = run_submitted_mutant_campaign(
            repo,
            mode="production_mutation",
            source_rel="calc.py",
            mutants=mutants,
            runner_cmd=[sys.executable, "-m", "unittest", "test_calc.py"],
            author="agent-a",
            reviewer="agent-a",
        )
        self.assertEqual(res["counts"]["killed"], 0)
        self.assertEqual(res["counts"]["invalid"], 2)
        self.assertEqual(res["counts"]["survived"], 1)
        self.assertIn("self_equivalent_forbidden", res["reason_codes"])
        self.assertTrue(res["oracle_insufficient"])

        # Independent reviewer distinct from author IS accepted for genuine justified equivalent
        res_eq = run_submitted_mutant_campaign(
            repo,
            mode="production_mutation",
            source_rel="calc.py",
            mutants=[
                {
                    "id": "m-real-eq",
                    "claim_id": "CLAIM-1",
                    "operator": "custom",
                    "expectation": "equivalent",
                    "critical": False,
                    "justification": "Alpha-renaming local temporary preserves semantics.",
                    "mutated_source": "def f(x: int) -> int:\n    y = x\n    return y + 1\n",
                },
                {
                    "id": "m-good-kill",
                    "claim_id": "CLAIM-1",
                    "operator": "omit_guard",
                    "expectation": "must_kill",
                    "critical": True,
                    "mutated_source": "def f(x: int) -> int:\n    return x\n",
                },
            ],
            runner_cmd=[sys.executable, "-m", "unittest", "test_calc.py"],
            author="agent-a",
            reviewer="independent-reviewer-b",
        )
        self.assertEqual(res_eq["status"], "pass", res_eq)
        self.assertEqual(res_eq["counts"]["equivalent"], 1)
        self.assertEqual(res_eq["counts"]["killed"], 1)
        self.assertFalse(res_eq["oracle_insufficient"])


if __name__ == "__main__":
    unittest.main()
