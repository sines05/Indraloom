"""Tests for v2.4 W07 grouped staleness report, repair anti-loop, finish verdict_label, and 2.3.4+chat.1."""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from indraloom.checkpoints import (
    check_checkpoints_freshness,
    invalidate_task_checkpoints,
    submit_checkpoint,
)
from indraloom.cli import main as cli_main
from indraloom.completion import evaluate_completion, finish_task
from indraloom.core import run as run_verify
from indraloom.decisions import raise_question
from indraloom.handoff import task_handoff
from indraloom.repair import build_repair_work_items, complete_repair_attempt, start_repair_attempt
from indraloom.tasks import load_task, start_task


class W07FreshnessRepairCompletionTests(unittest.TestCase):
    def setUp(self) -> None:
        from unittest.mock import patch

        self.enterContext(patch.dict(os.environ))
        os.environ.pop("CI", None)
        os.environ.pop("INDRALOOM_APPROVAL_MODE", None)
        tmp = tempfile.TemporaryDirectory(prefix="indraloom-v24-w07-")
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.prev_home = os.environ.get("INDRALOOM_HOME")
        self.prev_user_home = os.environ.get("HOME")
        self.prev_app_mode = os.environ.get("INDRALOOM_APPROVAL_MODE")
        os.environ["INDRALOOM_HOME"] = str(self.base / "indraloom-home")
        os.environ["HOME"] = str(self.base / "user-home")
        os.environ.pop("INDRALOOM_APPROVAL_MODE", None)
        (self.base / "user-home").mkdir(parents=True, exist_ok=True)
        self.addCleanup(self._restore_env)

    def _restore_env(self) -> None:
        if self.prev_home is None:
            os.environ.pop("INDRALOOM_HOME", None)
        else:
            os.environ["INDRALOOM_HOME"] = self.prev_home
        if self.prev_user_home is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = self.prev_user_home
        if self.prev_app_mode is None:
            os.environ.pop("INDRALOOM_APPROVAL_MODE", None)
        else:
            os.environ["INDRALOOM_APPROVAL_MODE"] = self.prev_app_mode

    def _cli(self, repo: Path, *args: str) -> tuple[int, dict]:
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = cli_main(["--json", "--root", str(repo), *args])
            except SystemExit as exc:
                code = int(exc.code or 0)
        txt = out.getvalue().strip()
        return code, json.loads(txt) if txt else {"stderr": err.getvalue()}

    def _git_repo(self, name: str = "repo", *, broken: bool = False) -> Path:
        repo = self.base / name
        repo.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "init", str(repo)], check=True, capture_output=True)
        subprocess.run(
            ["git", "config", "user.email", "t@example.com"], cwd=repo, check=True, capture_output=True
        )
        subprocess.run(["git", "config", "user.name", "Tester"], cwd=repo, check=True, capture_output=True)
        (repo / "app.py").write_text(
            f"def f(x: int) -> int:\n    return {'-1' if broken else 'x + 1'}\n",
            encoding="utf-8",
        )
        (repo / "test_app.py").write_text(
            "import unittest\nfrom app import f\n"
            "class T(unittest.TestCase):\n"
            "    def test_f(self):\n"
            "        self.assertEqual(f(1), 2)\n",
            encoding="utf-8",
        )
        (repo / "assurance.json").write_text(
            json.dumps(
                {
                    "schema": "indraloom.assurance.manifest/v2",
                    "invariants": ["INV-1"],
                    "obligations": [
                        {
                            "id": "OBL-LOGIC-CORE",
                            "invariant_id": "INV-1",
                            "method": "command",
                            "checks": ["unit"],
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        (repo / "indraloom.toml").write_text(
            'version = 2\n\n[assurance]\nmode = "observe"\nmanifest = "assurance.json"\n\n'
            f'[[checks]]\nid = "unit"\nkind = "command"\nargv = [{json.dumps(sys.executable)}, "-m", "unittest", "test_app.py"]\n',
            encoding="utf-8",
        )
        subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)
        return repo

    def test_cp01_staleness_report_grouping_and_propagation(self) -> None:
        repo = self._git_repo("cp01-repo")
        started = start_task(repo, intent="implement idempotent ledger payment retry handler")
        tid = started["task_id"]

        (repo / "discover.md").write_text(
            "## Problem\nHandle ledger retry.\n\n## Sources\nInspected `app.py` and `assurance.json`.\n",
            encoding="utf-8",
        )
        submit_checkpoint(
            repo, tid, stage="lifecycle:discover", workflow_name="lifecycle", artifact="discover.md"
        )
        (repo / "assure_disc.md").write_text(
            "## Acceptance\nNo duplicate debit.\n\n## Constraints\nExact conservation.\n",
            encoding="utf-8",
        )
        submit_checkpoint(
            repo, tid, stage="assurance:discover", workflow_name="assurance", artifact="assure_disc.md"
        )

        # Invalidate root stage lifecycle:discover -> must cascade to downstream assurance:discover
        invalidate_task_checkpoints(
            repo,
            tid,
            stages=["lifecycle:discover"],
            reason="root_spec_updated",
        )
        fresh = check_checkpoints_freshness(repo, tid, persist_invalidation=False)
        sr = fresh["staleness_report"]
        root_stages = [rc["stage"] for rc in sr["root_causes"]]
        self.assertIn("lifecycle:discover", root_stages)
        self.assertNotIn("assurance:discover", root_stages)
        self.assertIn("assurance:discover", sr["affected_by_root"]["lifecycle:discover"])
        self.assertEqual(sr["minimal_recovery_order"], ["lifecycle:discover", "assurance:discover"])
        self.assertEqual(sr["parallel_ready_groups"], [["lifecycle:discover"], ["assurance:discover"]])

        # Propagated into completion evaluation, handoff, and repair work items
        comp = evaluate_completion(repo, tid)
        self.assertEqual(comp["staleness_report"], sr)

        handoff_pkt = task_handoff(repo, tid, level="guided", budget=100000)
        self.assertEqual(handoff_pkt.get("staleness_report"), sr)

        witems = build_repair_work_items(repo, tid)
        stale_wis = [wi for wi in witems if wi.get("reason_code") == "stale_checkpoint"]
        self.assertTrue(stale_wis)
        self.assertEqual(stale_wis[0]["staleness_report"], sr)

    def test_repair_anti_loop_triple_and_finish_task_verdict_label(self) -> None:
        repo = self._git_repo("w07-repair-repo", broken=True)
        started = start_task(repo, intent="fix clamping helper bug")
        tid = started["task_id"]

        rep_fail = run_verify(repo, task_id=tid)
        self.assertEqual(rep_fail["decision"]["status"], "fail")

        # Rejected finish_task returns clear FAILED label (never ambiguous with GRANTED)
        fin_fail = finish_task(repo, tid)
        self.assertEqual(fin_fail["verdict_label"], "FAILED")
        self.assertIsNone(fin_fail["receipt"])
        self.assertTrue(fin_fail["next_steps"])

        # Start first repair attempt -> allowed
        att1 = start_repair_attempt(repo, tid, check_id="unit")
        self.assertTrue(att1["allowed"], att1)
        complete_repair_attempt(repo, tid, attempt_id=att1["attempt_id"], outcome="failed")

        # Unchanged (fingerprint, input_digest, env_digest) -> identical_retry blocked
        att2 = start_repair_attempt(repo, tid, check_id="unit")
        self.assertFalse(att2["allowed"])
        self.assertEqual(att2["blocked_reason"], "no_progress_identical_retry")
        self.assertTrue(att2["identical_retry_no_change"])
        self.assertIn("input_digest", att2["recommendation"])

        # Change implementation file (input_digest shifts) -> re-attempt allowed
        (repo / "app.py").write_text("def f(x: int) -> int:\n    return x + 1\n", encoding="utf-8")
        att3 = start_repair_attempt(repo, tid, check_id="unit")
        self.assertTrue(att3["allowed"], att3)

        # Open blocking question -> finish_task reports verdict_label='BLOCKED'
        raise_question(
            repo,
            tid,
            stage="lifecycle:scope",
            decision_key="rounding_mode",
            problem="Select tie-breaking rule",
            evidence_refs=["app.py"],
            unknown="HALF_EVEN vs HALF_UP",
            options=[
                {"id": "half_even", "label": "HALF_EVEN", "tradeoff": "Unbiased"},
                {"id": "half_up", "label": "HALF_UP", "tradeoff": "Matches legacy"},
            ],
            recommendation="half_even",
            recommendation_reason="Standard statistical rounding",
            severity="blocking",
        )
        fin_blk = finish_task(repo, tid)
        self.assertEqual(fin_blk["verdict_label"], "BLOCKED")
        self.assertEqual(fin_blk["completion"], "pending_user")

    def test_a08_conversational_approval_boundaries_preserved(self) -> None:
        repo = self._git_repo("w07-chat-repo")
        started = start_task(repo, intent="update README format")
        tid = started["task_id"]

        # Scoped conversational delegation allowed in local patch_ready interactive mode
        first_stage = load_task(repo, tid)["route"]["stages"][0]["id"]
        rc_d, out_d = self._cli(
            repo,
            "task",
            "delegate",
            tid,
            "--statement",
            "Please go ahead and approve planning stage",
            "--scope",
            "stages",
            "--stages",
            first_stage,
            "--source",
            "user_reply",
        )
        self.assertEqual(rc_d, 0, out_d)
        self.assertEqual(out_d["source"], "user_reply")
        self.assertFalse(out_d["verified"])
        live_t = load_task(repo, tid)
        from indraloom.decisions import delegation_covering

        self.assertIsNotNone(
            delegation_covering(live_t, {"id": first_stage}, require_verified=True, allow_conversational=True)
        )
        self.assertIsNone(
            delegation_covering(
                live_t,
                {"id": "lifecycle:release", "step": "release"},
                require_verified=True,
                allow_conversational=True,
            )
        )

        # Blocked on release stages and under INDRALOOM_APPROVAL_MODE=cryptographic
        os.environ["INDRALOOM_APPROVAL_MODE"] = "cryptographic"
        self.assertIsNone(
            delegation_covering(
                load_task(repo, tid), {"id": first_stage}, require_verified=True, allow_conversational=True
            )
        )
        q_blk = raise_question(
            repo,
            tid,
            stage=first_stage,
            decision_key="k1",
            problem="Confirm choice",
            evidence_refs=["app.py"],
            unknown="A vs B",
            options=[
                {"id": "a", "label": "A", "tradeoff": "A"},
                {"id": "b", "label": "B", "tradeoff": "B"},
            ],
            recommendation="a",
            recommendation_reason="Default A",
            severity="blocking",
        )
        rc_a, out_a = self._cli(
            repo,
            "task",
            "answer",
            tid,
            "--question",
            q_blk["question_id"],
            "--answer",
            "Choose option A",
            "--source",
            "user_reply",
        )
        self.assertEqual(rc_a, 0, out_a)
        self.assertNotEqual(out_a["validity"], "valid")


if __name__ == "__main__":
    unittest.main()
