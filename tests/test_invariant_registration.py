"""Task-scoped invariant registrations preserve existing proof requirements."""

import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from indraloom import checkpoints
from indraloom.checkpoints import load_discovered_invariants, register_discovered_invariant
from indraloom.tasks import _task_dir, load_task, record_task_checkpoint, start_task


FIRST = {"id": "INV-FIRST", "claim": "Committed state remains readable", "obligation_ids": ["OBL-READ"]}
SECOND = {"id": "INV-SECOND", "claim": "Fewer expensive retries are used"}


class InvariantRegistrationTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        tmp_path = Path(tmp.name)
        repo = tmp_path / "repo"
        repo.mkdir()
        env = patch.dict(os.environ, {"INDRALOOM_HOME": str(tmp_path / "state")})
        env.start()
        self.addCleanup(env.stop)
        subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
        (repo / "app.py").write_text("def calc(x): return x + 1\n")
        subprocess.run(["git", "add", "."], cwd=repo, check=True)
        subprocess.run(
            ["git", "-c", "user.email=test@example.com", "-c", "user.name=Tester", "commit", "-qm", "base"],
            cwd=repo,
            check=True,
        )
        self.task = (
            repo,
            start_task(repo, intent="Implement retry handling with new persistence constraints")["task_id"],
        )

    def test_registration_cannot_rewrite_or_drop_bindings(self) -> None:
        repo, tid = self.task
        first = register_discovered_invariant(repo, tid, FIRST)
        entry = first["verification_plan"]["entries"][0]
        with self.assertRaisesRegex(ValueError, "obligation_ids"):
            register_discovered_invariant(
                repo, tid, FIRST, plan_entry={**entry, "obligation_ids": ["OBL-NEW"]}
            )
        with self.assertRaisesRegex(ValueError, "required_methods"):
            register_discovered_invariant(
                repo, tid, FIRST, plan_entry={**entry, "required_methods": ["property"]}
            )
        with self.assertRaisesRegex(ValueError, "different claim"):
            register_discovered_invariant(repo, tid, {**FIRST, "claim": "A weaker claim"})
        with self.assertRaisesRegex(ValueError, "remove plan binding"):
            register_discovered_invariant(
                repo, tid, SECOND, verification_plan={**first["verification_plan"], "entries": []}
            )
        added = register_discovered_invariant(
            repo, tid, FIRST, plan_entry={**entry, "obligation_ids": ["OBL-READ", "OBL-NEW"]}
        )
        combined = register_discovered_invariant(repo, tid, SECOND)
        assert combined["verification_plan"]["entries"][0] == added["verification_plan"]["entries"][0]
        assert load_discovered_invariants(repo, tid)["plan_digest"] == combined["plan_digest"]

    def test_registered_state_cannot_be_removed_or_tampered(self):
        repo, tid = self.task
        path = _task_dir(repo, tid, create=False) / "discovered_invariants.json"
        assert load_discovered_invariants(repo, tid) is None
        register_discovered_invariant(repo, tid, FIRST)
        state = json.loads(path.read_text())
        state["verification_plan"]["entries"][0]["required_methods"] = ["property"]
        path.write_text(json.dumps(state))
        with self.assertRaisesRegex(ValueError, "stored verification plan digest"):
            load_discovered_invariants(repo, tid)
        state["verification_plan"]["entries"][0]["required_methods"] = ["property", "negative"]
        state["invariants"][0]["claim"] = "Different claim"
        path.write_text(json.dumps(state))
        with self.assertRaisesRegex(ValueError, "state digest"):
            load_discovered_invariants(repo, tid)
        path.unlink()
        with self.assertRaisesRegex(ValueError, "expected a regular"):
            register_discovered_invariant(repo, tid, SECOND)

    def test_registration_preserves_state_if_event_does_not_commit(self):
        repo, tid = self.task
        register_discovered_invariant(repo, tid, FIRST)
        existing = load_discovered_invariants(repo, tid)

        def fail_before_append(*args, **kwargs):
            raise OSError("write failure")

        with patch.object(checkpoints, "_append_event_unlocked", fail_before_append):
            with self.assertRaisesRegex(OSError, "write failure"):
                register_discovered_invariant(repo, tid, SECOND)
        assert load_discovered_invariants(repo, tid) == existing

    def test_affected_override_cannot_skip_verify(self) -> None:
        repo, tid = self.task
        verify = next(
            s for s in load_task(repo, tid)["route"]["stages"] if checkpoints._stage_role(s) == "verify"
        )
        record_task_checkpoint(
            repo, tid, stage=verify["id"], checkpoint_id="cp-old", artifact="old.json", sha256="old"
        )
        result = register_discovered_invariant(repo, tid, FIRST, affected_stages=[])
        assert verify["id"] in result["invalidated_stages"]
        assert load_task(repo, tid)["stage_states"][verify["id"]]["status"] == "stale"

    def test_duplicate_registration_keeps_current_verified_state(self) -> None:
        repo, tid = self.task
        register_discovered_invariant(repo, tid, FIRST)
        state = load_discovered_invariants(repo, tid)
        binding = {
            "plan_digest": state["plan_digest"],
            "state_digest": checkpoints._discovered_invariants_digest(state),
        }
        report = json.dumps({"run": "fresh", "plan": {"discovered_invariants": binding}}).encode()
        (repo / "report.json").write_bytes(report)
        checkpoints._mark_discovered_invariants_reverified(
            repo, tid, "report.json", hashlib.sha256(report).hexdigest()
        )
        before = load_task(repo, tid)
        duplicate = register_discovered_invariant(repo, tid, FIRST)
        self.assertFalse(duplicate["requires_reverification"])
        self.assertEqual(load_task(repo, tid)["revision"], before["revision"])
        self.assertEqual(load_discovered_invariants(repo, tid)["last_verified_run_id"], "fresh")
