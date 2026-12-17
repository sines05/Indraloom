"""Recovery guidance for blocked decisions and projects without verification policy."""

import json
import os
from pathlib import Path
import shlex
import tempfile
import unittest
from unittest.mock import patch

from indraloom.cli import dispatch, parser
from indraloom.handoff import task_handoff
from indraloom.tasks import start_task

from tests import test_v231_delegation_spec_review as approvals
from tests.fixtures_v231 import make_blank_repo, make_v1_v2_green_repo


class RecoveryGuidanceTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.dict(os.environ, INDRALOOM_HOME=str(self.base / "state")))
        os.environ.pop("CI", None)
        os.environ.pop("INDRALOOM_APPROVAL_MODE", None)

    def cli(self, repo, *args):
        return dispatch(parser().parse_args(["--root", str(repo), *args]))

    def test_multipart_gate_names_only_outstanding_parts_and_how_to_reply(self):
        repo = make_v1_v2_green_repo(self.base, "parts")
        tid = start_task(repo, intent=approvals.HIGH_INTENT, actor="alice")["task_id"]
        qid = self.cli(
            repo,
            "task",
            "ask",
            tid,
            "--key",
            "fee",
            "--problem",
            "Set the fee policy",
            "--unknown",
            "Required fee settings",
            "--sub-decisions",
            "basis,cap",
        )["question_id"]
        args = ("task", "answer", tid, "--question", qid, "--source", "user_reply", "--role", "user")
        # This locally recorded proposal cannot settle any part on the user's behalf.
        proposal_args = (
            "task",
            "answer",
            tid,
            "--question",
            qid,
            "--source",
            "agent_relay",
            "--answer",
            '{"basis":"gross"}',
        )
        self.assertEqual(self.cli(repo, *proposal_args)["validity"], "needs_confirmation")
        packet = self.cli(repo, "task", "next", tid)
        self.assertEqual(packet["open_questions"][0]["remaining_unknowns"], ["basis", "cap"])
        first = self.cli(repo, *args, "--answer", '{"basis":"net"}')
        self.assertEqual(first["validity"], "partial")
        packet = self.cli(repo, "task", "next", tid)
        self.assertEqual(packet["authority"], "human_user")
        self.assertEqual(packet["verdict"], "blocked")
        self.assertEqual(packet["open_questions"][0]["remaining_unknowns"], ["cap"])
        instructions = " ".join(packet["gates"])
        answer_command = packet["open_questions"][0]["answer_command"]
        self.assertIn(
            f"indraloom task answer {tid} --question {qid} --source user_reply --role user",
            answer_command,
        )
        self.assertIn("JSON", answer_command)
        self.assertIn("delegation", instructions)
        self.assertNotIn("--approve", answer_command)
        with patch.dict(os.environ, CI="true"):
            strict = self.cli(repo, "task", "next", tid)["open_questions"][0]["answer_command"]
        self.assertIn("--signature", strict)
        self.assertNotIn("user_reply", strict)
        answer_args = shlex.split(answer_command)[1:-1]
        self.assertEqual(self.cli(repo, *answer_args, '{"cap":100}')["validity"], "valid")

    def test_prerequisite_bootstrap_precedes_verify_without_writing_checkout(self):
        self.enterContext(patch.dict(os.environ, INDRALOOM_STORAGE_MODE="external"))
        repo = make_blank_repo(self.base)
        tid = start_task(repo, intent="Add helper to app.py", actor="alice")["task_id"]
        approvals.DelegationSpecReviewTests()._advance_to(repo, tid, "feature:verify")
        packet = task_handoff(repo, tid)
        self.assertEqual(packet["next_stage"], "feature:verify")
        self.assertEqual(packet["next_command"], "indraloom init")
        encoded = json.dumps(packet, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.assertLessEqual(len(encoded), 3000)
        self.assertIn("indraloom.toml", " ".join(packet["gates"]))
        self.assertNotIn("--export-to-repo", packet["next_command"])
        self.assertFalse((repo / "indraloom.toml").exists())
        result = self.cli(repo, "init")
        self.assertEqual(result["storage"], "external")
        self.assertFalse((repo / "indraloom.toml").exists())
        initialized = task_handoff(repo, tid)
        self.assertNotEqual(initialized["next_command"], "indraloom init")
        self.assertNotIn("verification_config_missing", initialized["reason_codes"])

    def test_missing_policy_does_not_displace_user_approval(self):
        repo = make_blank_repo(self.base)
        tid = start_task(repo, intent=approvals.HIGH_INTENT, actor="alice")["task_id"]
        approvals.DelegationSpecReviewTests()._advance_to(repo, tid, "lifecycle:scope")
        packet = task_handoff(repo, tid)
        self.assertEqual(packet["authority"], "human_user")
        self.assertNotEqual(packet["next_command"], "indraloom init")
