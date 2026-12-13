"""Fake tool transcripts exercise classification, not the external provers."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from indraloom.formal import formal


ROOT = Path(__file__).resolve().parents[1] / "examples/formal"
TLC = dict(kind="tlc", file="Toggle.tla", cfg="Toggle.cfg")
LEAN = dict(kind="lean", file="Identity.lean", theorem="identityNat")
Z3 = dict(kind="z3", file="bounds.smt2", expected="unsat")
REPORT = """Running breadth-first search Model-Checking with fp 3
Model checking completed. No error has been found.
3 states generated, 2 distinct states found, 0 states left on queue.
Finished in 01s at (2025-01-01 12:00:00)
"""
PROOF = "theorem identityNat : ∀ n : Nat, n = n := fun n => rfl\n"
AUDIT = "'identityNat' does not depend on any axioms\n"


class FormalTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.out = Path(temp.name)
        self.execute = self.enterContext(patch("indraloom.formal.execute"))

    def check(self, config, stdout, status, **overrides):
        self.execute.return_value = (
            dict(stdout=stdout, stderr="", code=0, error=None, timed_out=False, truncated=False) | overrides
        )
        result = formal(config, ROOT, self.out)
        json.dumps(result)
        self.assertEqual(result["status"], status, result)
        return result

    def test_exhaustive_only(self):
        self.assertEqual(self.check(TLC, REPORT, "pass")["count"], 2)
        self.assertIn("-config", self.execute.call_args.args[0])
        for partial in (
            REPORT.replace("breadth-first search", "simulation"),
            REPORT.replace("2 distinct", "0 distinct"),
            REPORT.replace("0 states left", "1 state left"),
            REPORT.split("Finished")[0],
        ):
            self.check(TLC, partial, "inconclusive")
        self.check(TLC, "Error: Invariant TypeOK is violated.", "fail")

    def test_axioms(self):
        self.check(LEAN, PROOF + AUDIT, "pass")
        self.assertIn("#print axioms identityNat", self.execute.call_args.kwargs["stdin"])
        self.check(LEAN, AUDIT, "inconclusive")
        self.check(LEAN, PROOF, "inconclusive")
        for axiom, status in [("sorryAx", "fail"), ("custom", "fail"), ("propext", "pass")]:
            self.check(LEAN, PROOF + f"'identityNat' depends on axioms: [{axiom}]", status)

    def test_forbid_trivial_lean(self):
        trivial_proof = "theorem identityNat : True := trivial\n"
        self.check(LEAN | dict(forbid_trivial=True), trivial_proof + AUDIT, "fail")
        self.check(LEAN | dict(forbid_trivial=True), PROOF + AUDIT, "pass")

    def test_single_answer(self):
        self.check(Z3, "unsat\n", "pass")
        self.check(Z3, "sat", "fail")
        for text in ("unknown", "", "sat\nunsat", "(error)\nunsat"):
            self.check(Z3, text, "inconclusive")

    def test_incomplete_execution(self):
        for override in [
            dict(timed_out=True),
            dict(truncated=True),
            dict(error="missing"),
            dict(stderr="warning"),
        ]:
            self.check(Z3, "unsat", "inconclusive", **override)
        self.check(Z3, "unsat", "fail", code=1)

    def test_invalid_configuration_does_not_run(self):
        for config in [
            TLC | dict(cfg=None),
            LEAN | dict(theorem="x\n#eval 1"),
            Z3 | dict(expected="unknown"),
            Z3 | dict(file="../other.smt2"),
        ]:
            self.check(config, "", "inconclusive")
        self.execute.assert_not_called()
