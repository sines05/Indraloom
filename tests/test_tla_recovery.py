"""Tests for P03 TLA+ Recovery model, anchors, TLC coverage/counterexample evaluator, and replay bridge."""

from __future__ import annotations

import importlib.util
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from indraloom.formal import classify_spurious_trace, evaluate_tlc_report, formal
from indraloom.upstream import verify_model_anchors

ROOT = Path(__file__).resolve().parents[1]
RECOVERY_FIELDS = [
    "submit_attempts",
    "drop_next_ack",
    "poll_calls",
    "fail_next_poll_timeout",
    "db_path",
    "row_factory",
]

TLC_PASS_REPORT = """TLC2 Version 2.18 of Day Month 20??
Running breadth-first search Model-Checking with fp 12 and seed 7 with 2 workers.
Model checking completed. No error has been found.
1240 states generated, 312 distinct states found, 0 states left on queue.
Finished in 01s at (2026-12-13 12:00:00)
<Claim line 52, col 5 to line 59, col 60 of module Recovery>: 100:240
<SubmitInitial line 61, col 5 to line 69, col 60 of module Recovery>: 60:120
<AckSubmit line 71, col 5 to line 78, col 60 of module Recovery>: 30:60
<LoseResponse line 80, col 5 to line 88, col 60 of module Recovery>: 30:60
<ReconcilePollComplete line 98, col 5 to line 106, col 60 of module Recovery>: 40:80
<ReconcileTimeoutRelease line 108, col 5 to line 115, col 60 of module Recovery>: 20:40
"""

TLC_TIMEOUT_VIOLATION = """Error: Invariant ExclusiveBeliefOwnership is violated.
Error: The behavior up to this point is:
State 1: <Initial predicate>
/\\ owner = (J1 :> "NONE")
/\\ receipt = (J1 :> FALSE)
State 2: <Claim("W1", "J1") line 52, col 5 of module Recovery>
/\\ owner = (J1 :> "W1")
/\\ phase = (J1 :> "pending")
State 3: <ReconcileTimeoutRelease("W1", "J1") line 108, col 5 of module Recovery>
/\\ owner = (J1 :> "W1")
/\\ phase = (J1 :> "pending")
12 states generated, 8 distinct states found, 0 states left on queue.
"""


def _load_mod(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class TlaRecoveryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name).resolve()

    def test_real_recovery_anchors_and_cfg_mapping_consistency(self):
        res = verify_model_anchors(
            ROOT,
            anchors="examples/assurance/recovery/model/anchors.tsv",
            paths=["examples/assurance/recovery/recovery.py"],
            fields=RECOVERY_FIELDS,
            model_tla="examples/assurance/recovery/model/Recovery.tla",
        )
        self.assertEqual(res["status"], "pass", res)
        self.assertEqual(res["count"], 6)

        mapping = json.loads(
            (ROOT / "examples/assurance/recovery/model/mapping.json").read_text(encoding="utf-8")
        )
        self.assertIn("ReconcileTimeoutRelease", mapping["actions"])
        self.assertIn("SubmitInitial", mapping["actions"])

        # Negative control: missing operator in TLA+ model detected immediately.
        shutil.copytree(ROOT / "examples/assurance/recovery", self.work / "examples/assurance/recovery")
        tla = self.work / "examples/assurance/recovery/model/Recovery.tla"
        tla.write_text(
            tla.read_text(encoding="utf-8").replace("ReconcileTimeoutRelease(", "RemovedTimeout("),
            encoding="utf-8",
        )
        bad_res = verify_model_anchors(
            self.work,
            anchors="examples/assurance/recovery/model/anchors.tsv",
            paths=["examples/assurance/recovery/recovery.py"],
            fields=RECOVERY_FIELDS,
            model_tla="examples/assurance/recovery/model/Recovery.tla",
        )
        self.assertEqual(bad_res["status"], "fail", bad_res)
        self.assertIn("ReconcileTimeoutRelease", bad_res["details"]["missing_model_operators"])

    def test_evaluate_tlc_report_coverage_simulation_and_unreachable_guard(self):
        req = [
            "Claim",
            "SubmitInitial",
            "AckSubmit",
            "LoseResponse",
            "ReconcilePollComplete",
            "ReconcileTimeoutRelease",
        ]
        ok = evaluate_tlc_report(TLC_PASS_REPORT, required_actions=req)
        self.assertEqual(ok["status"], "pass", ok)
        self.assertEqual(ok["mode"], "exhaustive_bfs")
        self.assertEqual(ok["distinct"], 312)
        self.assertEqual(ok["action_coverage"]["ReconcileTimeoutRelease"], 40)

        # Unreachable timeout branch (0 states hit) -> MUST NOT pass.
        zero_timeout = TLC_PASS_REPORT.replace("20:40", "0:0")
        unreach = evaluate_tlc_report(zero_timeout, required_actions=req)
        self.assertEqual(unreach["status"], "inconclusive", unreach)
        self.assertEqual(unreach["reason"], "unreachable_action_or_missing_coverage")

        # Simulation mode -> inconclusive.
        sim = evaluate_tlc_report(
            TLC_PASS_REPORT.replace("breadth-first search", "simulation"), required_actions=req
        )
        self.assertEqual(sim["status"], "inconclusive", sim)
        self.assertEqual(sim["reason"], "non_exhaustive_tlc_mode")

        # Deadlock checking disabled -> inconclusive.
        no_dl = evaluate_tlc_report(TLC_PASS_REPORT + "\nDeadlock checking disabled.\n", required_actions=req)
        self.assertEqual(no_dl["status"], "inconclusive", no_dl)
        self.assertEqual(no_dl["reason"], "deadlock_checking_disabled")

        # Missing summary -> inconclusive.
        incomplete = evaluate_tlc_report(TLC_PASS_REPORT.split("Finished")[0], required_actions=req)
        self.assertEqual(incomplete["status"], "inconclusive", incomplete)

    def test_counterexample_extraction_replays_r1_r2_mutants_and_spurious_classification(self):
        fail_res = evaluate_tlc_report(TLC_TIMEOUT_VIOLATION)
        self.assertEqual(fail_res["status"], "fail", fail_res)
        self.assertEqual(fail_res["violated_invariant"], "ExclusiveBeliefOwnership")
        self.assertEqual(len(fail_res["counterexample_states"]), 3)

        with patch.dict(sys.modules):
            clean = _load_mod(ROOT / "examples/assurance/recovery/recovery.py", "recovery")
            no_rel = _load_mod(
                ROOT / "examples/assurance/recovery/mutants/recovery_no_release.py", "_tla_no_rel"
            )
            retry_post = _load_mod(
                ROOT / "examples/assurance/recovery/mutants/recovery_retry_post.py", "_tla_retry_post"
            )

            def replay_r1_trace(rec_fn) -> dict:
                db = self.work / f"db_{rec_fn.__name__}.sqlite"
                store = clean.RecoveryStore(db)
                remote = clean.FakeRemote()
                store.create_job("J1", status="pending", receipt="rcpt-J1")
                remote.remote_accepted["J1"] = {"receipt": "rcpt-J1", "payload": "p", "result": "done:J1"}
                remote.fail_next_poll_timeout = True
                rec_fn(store, remote, "J1", "W1")
                second = rec_fn(store, remote, "J1", "W2")
                return {"status": "pass"} if second == "completed" else {"status": "fail", "second": second}

            repro_mutant = classify_spurious_trace(
                fail_res["counterexample_states"], replay_r1_trace(no_rel.reconcile_no_release)
            )
            self.assertEqual(repro_mutant["status"], "reproduced")
            self.assertFalse(repro_mutant["spurious"])

            # Check R2 retry-post replay too.
            db2 = self.work / "db_r2.sqlite"
            store2 = clean.RecoveryStore(db2)
            remote2 = clean.FakeRemote()
            store2.create_job("J2", status="pending", receipt=None)
            retry_post.reconcile_retry_post(store2, remote2, "J2", "W1")
            r2_replay = {"status": "fail" if remote2.submit_attempts > 0 else "pass"}
            repro_r2 = classify_spurious_trace(fail_res["counterexample_states"], r2_replay)
            self.assertEqual(repro_r2["status"], "reproduced")

            # If trace fails to reproduce on clean recovery.py -> inconclusive, NOT silent pass!
            spurious = classify_spurious_trace(
                fail_res["counterexample_states"],
                replay_r1_trace(clean.reconcile),
                cause="abstraction_too_coarse",
                real_defect_preserved=True,
            )
            self.assertEqual(spurious["status"], "inconclusive")
            self.assertTrue(spurious["spurious"])
            self.assertTrue(spurious["refinement_allowed"])

    def test_missing_tlc_jar_fails_closed_as_inconclusive(self):
        out = self.work / "tlc_missing"
        res = formal(
            {"kind": "tlc", "file": "Recovery.tla", "cfg": "Recovery.cfg", "jar": "missing.jar"},
            ROOT / "examples/assurance/recovery/model",
            out,
        )
        self.assertEqual(res["status"], "inconclusive", res)


if __name__ == "__main__":
    unittest.main()
