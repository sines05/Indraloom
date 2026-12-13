"""Tests for X01 controlled concurrency schedules, SQLite/SIGKILL campaigns, and refinement check."""

from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from indraloom.assurance.refinement import check_refinement
from indraloom.assurance.schedule import (
    VirtualNetwork,
    replay_schedule,
    run_commit_interruption_campaign,
    run_schedule_campaign,
)
from indraloom.assurance.trace import VirtualClock

ROOT = Path(__file__).resolve().parents[1]


def _load_harness_and_recovery():
    r_spec = importlib.util.spec_from_file_location(
        "recovery", ROOT / "examples/assurance/recovery/recovery.py"
    )
    h_spec = importlib.util.spec_from_file_location(
        "harness", ROOT / "examples/assurance/recovery/harness.py"
    )
    assert r_spec and r_spec.loader and h_spec and h_spec.loader
    r_mod = importlib.util.module_from_spec(r_spec)
    h_mod = importlib.util.module_from_spec(h_spec)
    sys.modules["recovery"] = r_mod
    r_spec.loader.exec_module(r_mod)
    sys.modules["harness"] = h_mod
    h_spec.loader.exec_module(h_mod)
    return r_mod, h_mod


class ScheduleCampaignTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name).resolve()

    def test_parallel_vs_interleaving_timeout_before_after_ack_replay_and_refinement(self):
        shared_owner = {"owner": None, "done": False}
        clock = VirtualClock()
        net = VirtualNetwork(clock=clock)

        def build_actors():
            nonlocal shared_owner, clock, net
            shared_owner = {"owner": None, "done": False}
            clock = VirtualClock()
            net = VirtualNetwork(clock=clock)

            def actor_a(_rng):
                _ = yield
                if shared_owner["owner"] is None:
                    shared_owner["owner"] = "A"
                fault = yield {
                    "action": {"op": "race_claim"},
                    "observation": {"claimed": shared_owner["owner"] is not None, "done": False},
                    "effects": [],
                }
                net.inject_fault(fault)
                try:
                    net.send_submit("J1", "A")
                except ConnectionError:
                    pass
                yield {
                    "action": {"op": "act_A"},
                    "observation": {"claimed": True, "done": False},
                    "effects": [],
                }

            def actor_b(_rng):
                _ = yield
                # Poll after timeout_after_ack: zero extra submits!
                rcpt = net.poll("J1", "B")
                if rcpt:
                    shared_owner["done"] = True
                return {
                    "action": {"op": "complete", "actor": "A"},
                    "observation": {"claimed": True, "done": shared_owner["done"]},
                    "effects": ["COMMIT"],
                }

            return {"worker_a": actor_a, "worker_b": actor_b}

        schedule = [
            {"actor": "worker_a", "fault": None},
            {"actor": "worker_a", "fault": "timeout_after_ack"},
            {"actor": "worker_b", "fault": None},
        ]
        res = run_schedule_campaign(
            mode="true_interleaving",
            actors=build_actors(),
            schedule=schedule,
            max_steps=10,
            seed=42,
        )
        self.assertEqual(res["status"], "pass", res)
        self.assertFalse(res["liveness_proved"])
        self.assertEqual(res["mode"], "true_interleaving")
        self.assertEqual(net.submit_attempts, 1)
        self.assertEqual(net.remote_accepted["J1"], "rcpt-J1")
        event_kinds = [ev["kind"] for ev in net.events]
        self.assertIn("timeout_after_ack", event_kinds)
        self.assertNotIn("timeout_before_ack", event_kinds)

        # Deterministic replay matches identically
        rep = replay_schedule(res, build_actors)
        self.assertEqual(rep["status"], "pass", rep)
        self.assertTrue(rep["matched"])

        # Compare short history against abstract model via check_refinement
        trace = {
            "initial_observation": {"claimed": False, "done": False},
            "steps": [
                {
                    "action": h["action"],
                    "observation": h["observation"],
                    "effects": h["effects"],
                }
                for h in res["history"]
            ],
        }
        ref = check_refinement(
            trace,
            initial_states=lambda obs: [{"owner": None, "done": False}],
            step_transitions=lambda st, act, ch=None: (
                [{"state": {"owner": "A", "done": False}, "effects": []}]
                if act["op"] == "race_claim"
                else [{"state": dict(st), "effects": []}]
                if act["op"] == "act_A"
                else [{"state": {"owner": "A", "done": True}, "effects": ["COMMIT"]}]
                if act["op"] == "complete"
                else []
            ),
            observe=lambda st: {"claimed": st["owner"] is not None, "done": st["done"]},
        )
        self.assertEqual(ref["status"], "pass", ref)
        self.assertFalse(ref["liveness_proved"])

        # Distinguish timeout_before_ack: submit attempt IS counted, zero remote acceptances!
        net_pre = VirtualNetwork(VirtualClock())
        net_pre.inject_fault("timeout_before_ack")
        with self.assertRaises(TimeoutError):
            net_pre.send_submit("J-pre", "A")
        self.assertEqual(net_pre.submit_attempts, 1)
        self.assertEqual(net_pre.remote_accepted, {})

        # Exceeding max_steps returns inconclusive without promising liveness.
        over = run_schedule_campaign(
            mode="parallel_independent",
            actors=build_actors(),
            schedule=schedule,
            max_steps=2,
            seed=1,
        )
        self.assertEqual(over["status"], "inconclusive", over)
        self.assertEqual(over["reason"], "schedule_bound_exceeded")
        self.assertFalse(over["liveness_proved"])

    def test_real_sqlite_race_sigkill_and_interrupted_commit_campaigns(self):
        with patch.dict(sys.modules):
            recovery_mod, harness_mod = _load_harness_and_recovery()

            # 1. Real two-process SQLite claim race with pipe barrier
            db_race = self.work / "race.db"
            store_r = recovery_mod.RecoveryStore(db_race)
            store_r.create_job("job-race")
            race_res = harness_mod.run_two_worker_claim_race(db_race, "job-race")
            self.assertEqual(race_res["winner_count"], 1, race_res)
            self.assertEqual(race_res["loser_count"], 1, race_res)

            # 2. Real subprocess SIGKILL after claim
            db_kill = self.work / "kill.db"
            store_k = recovery_mod.RecoveryStore(db_kill)
            store_k.create_job("job-kill")
            kill_res = harness_mod.run_subprocess_kill_after_claim(db_kill, "job-kill")
            self.assertTrue(kill_res["killed_by_sigkill"], kill_res)
            self.assertEqual(kill_res["job_after_kill"]["owner"], "worker-killed")
            self.assertIsNone(kill_res["unsafe_reclaim_lease"])

            # 3. Interrupted SQLite commit leaves zero phantom state
            commit_res = run_commit_interruption_campaign(self.work / "commit.db", "job-commit")
            self.assertEqual(commit_res["status"], "pass", commit_res)
            self.assertTrue(commit_res["interrupted"])


if __name__ == "__main__":
    unittest.main()
