"""Tests for T03 static-dynamic effect reconciliation, operation states, barrier races, and SIGKILL fault."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

from indraloom.assurance.analyze import PythonASTAnalyzer
from indraloom.assurance.effects import classify_external_operations, reconcile_effects
from indraloom.assurance.trace import TraceRecorder, TracedFakeTransport

REPO_ROOT = Path(__file__).resolve().parents[1]
REC_DIR = REPO_ROOT / "examples" / "assurance" / "recovery"


def _load_module(name: str, path: Path):
    if str(REC_DIR) not in sys.path:
        sys.path.insert(0, str(REC_DIR))
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class EffectsAndFaultHarnessTests(unittest.TestCase):
    def test_reconcile_get_only_lost_ack_ambiguous_retry_mutant_and_missing_coverage(self):
        rec_mod = _load_module("recovery_mod", REC_DIR / "recovery.py")
        mut_retry = _load_module("recovery_retry_mod", REC_DIR / "mutants" / "recovery_retry_post.py")
        static = PythonASTAnalyzer().analyze(REC_DIR, files=["recovery.py"])

        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "rec.db"
            store = rec_mod.RecoveryStore(db)
            store.create_job("j1", status="pending", receipt="rcpt-j1")
            remote = rec_mod.FakeRemote()
            remote.remote_accepted["j1"] = {"receipt": "rcpt-j1", "payload": "p", "result": "ok:j1"}

            # 1. Clean GET-only reconcile passes with seam coverage
            tr = TraceRecorder("case-get-only")
            tremote = TracedFakeTransport(remote, tr, seam="reconcile")
            tr.record("FunctionEnter", actor="worker-1", action_id="enter", attributes={"seam": "reconcile"})
            res = rec_mod.reconcile(store, tremote, "j1", "worker-1")
            self.assertEqual(res, "completed")
            verdict = reconcile_effects(
                static,
                tr.report(),
                required_seams=["reconcile"],
                forbid_effects_in_seams={"reconcile": ["POST"]},
            )
            self.assertEqual(verdict["status"], "pass")

            # 2. Lost ACK after initial submit -> operation state is 'ambiguous', NEVER 'rejected'
            store.create_job("j2", status="pending")
            remote.drop_next_ack = True
            tr_ack = TraceRecorder("case-lost-ack")
            tremote_ack = TracedFakeTransport(remote, tr_ack, seam="submit")
            with self.assertRaises(ConnectionError):
                rec_mod.submit_initial(store, tremote_ack, "j2", "worker-1", "payload-2")
            ops = {op["operation_id"]: op for op in classify_external_operations(tr_ack.report())}
            self.assertEqual(ops["j2"]["state"], "ambiguous")

            # 3. Mutant retry POST inside reconcile -> FAILS forbidden effect in seam + classified 'retry'/'ambiguous'
            tr_mut = TraceRecorder("case-retry-mut")
            tremote_mut = TracedFakeTransport(remote, tr_mut, seam="reconcile")
            tr_mut.record(
                "FunctionEnter", actor="worker-1", action_id="enter", attributes={"seam": "reconcile"}
            )
            mut_retry.reconcile_retry_post(store, tremote_mut, "j2", "worker-1")
            verdict_mut = reconcile_effects(
                static,
                tr_mut.report(),
                required_seams=["reconcile"],
                forbid_effects_in_seams={"reconcile": ["POST"]},
            )
            self.assertEqual(verdict_mut["status"], "fail")
            self.assertTrue(verdict_mut["violations"])

            # 4. Missing coverage negative control: 0 POSTs when 'reconcile' seam never entered -> INCONCLUSIVE!
            tr_missing = TraceRecorder("case-no-seam")
            tr_missing.record(
                "FunctionEnter", actor="worker-1", action_id="other", attributes={"seam": "startup"}
            )
            verdict_cov = reconcile_effects(
                static,
                tr_missing.report(),
                required_seams=["reconcile"],
                forbid_effects_in_seams={"reconcile": ["POST"]},
            )
            self.assertEqual(verdict_cov["status"], "inconclusive")

    def test_partial_results_barrier_owner_conflict_and_sigkill_after_claim(self):
        rec_mod = _load_module("recovery_mod2", REC_DIR / "recovery.py")
        harness = _load_module("recovery_harness", REC_DIR / "harness.py")

        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "concurrent.db"
            store = rec_mod.RecoveryStore(db)
            store.create_job("j-race", status="pending", receipt="rcpt-race")
            store.create_job("j-kill", status="pending", receipt="rcpt-kill")

            # Two-worker pipe barrier race -> at most one owner, loser stale writes rejected
            race = harness.run_two_worker_claim_race(db, "j-race")
            self.assertEqual(race["winner_count"], 1, race)
            self.assertEqual(race["loser_count"], 1, race)
            for w in race["workers"]:
                if not w["claimed"]:
                    self.assertFalse(w["stale_complete_succeeded"])
                    self.assertFalse(w["stale_release_succeeded"])

            # Subprocess killed with SIGKILL after claim -> lock stays intact, auto-reclaim blocked
            kill_res = harness.run_subprocess_kill_after_claim(db, "j-kill")
            self.assertTrue(kill_res["killed_by_sigkill"], kill_res)
            self.assertEqual(kill_res["job_after_kill"]["owner"], "worker-killed")
            self.assertEqual(kill_res["job_after_kill"]["status"], "pending")
            self.assertIsNone(kill_res["unsafe_reclaim_lease"])

            # Terminal completed state cannot be overwritten back to pending
            store.create_job("j-term", status="pending", receipt="rcpt-term")
            lease = store.claim("j-term", "worker-x")
            self.assertTrue(store.complete_job("j-term", "worker-x", lease, "final-val"))
            self.assertFalse(store.release_execution("j-term", "worker-x", lease))
            with sqlite3.connect(db) as conn:
                status, result = conn.execute(
                    "SELECT status, result FROM jobs WHERE id = 'j-term'"
                ).fetchone()
            self.assertEqual((status, result), ("completed", "final-val"))


if __name__ == "__main__":
    unittest.main()
