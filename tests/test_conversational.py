"""Local conversational replies are not cryptographically verified authority."""

import json
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from indraloom.checkpoints import submit_checkpoint
from indraloom.cli import dispatch, parser
from indraloom.decisions import delegation_covering, get_question, raise_question, record_decision
from indraloom.handoff import task_handoff
from indraloom.tasks import load_task, start_task

_ROOT = str(Path(__file__).resolve().parents[1])
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)
from tests import test_v231_delegation_spec_review as approvals  # noqa: E402

SCOPE = "lifecycle:scope"


class ConversationalTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ))
        os.environ.pop("CI", None)
        os.environ.pop("INDRALOOM_APPROVAL_MODE", None)
        self.fixture = approvals.DelegationSpecReviewTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.repo = self.fixture._repo("conversation")
        self.tid = start_task(self.repo, intent=approvals.HIGH_INTENT, actor="alice")["task_id"]

    def cli(self, action, *args):
        return dispatch(parser().parse_args(["--root", str(self.repo), "task", action, self.tid, *args]))

    def answer(self, *args, authority="user"):
        question = raise_question(
            self.repo,
            self.tid,
            stage=SCOPE,
            decision_key="rounding",
            problem="How to round fees?",
            evidence_refs=["app.py"],
            unknown="Rounding mode",
            required_authority=authority,
            options=[{"id": "half_even", "label": "Half-even", "tradeoff": "Unbiased"}],
            recommendation="half_even",
            recommendation_reason="Accounting standard",
        )
        return self.cli("answer", "--question", question["question_id"], "--source", "user_reply", *args)

    def test_literal_user_answer(self):
        result = self.answer("--answer", "Use half-even rounding")
        self.assertEqual(result["validity"], "valid")
        self.assertEqual(result["trust_level"], "conversational")
        self.assertEqual(result["role"], "user")
        self.assertEqual(result["normalized_answer"], "Use half-even rounding")

    def test_structured_user_answer(self):
        question = self.structured_question(stage="assurance:review")
        reply = {
            "rounding": "half_even",
            "cap": 0,
            "allow_overrun": False,
            "ordering": ["round", "cap"],
        }
        result = self.relay(question, reply)
        self.assertEqual(result["validity"], "valid")
        self.assertEqual(result["trust_level"], "conversational")
        self.assertEqual(result["approval_basis"], "conversational")
        self.assertEqual(result["normalized_answer"], reply)

    def structured_question(self, *, stage=SCOPE):
        return self.cli(
            "ask",
            "--key",
            "settlement",
            "--problem",
            "Fees need deterministic handling",
            "--unknown",
            "What rules govern settlement?",
            "--stage",
            stage,
            "--sub-decisions",
            "rounding,cap,allow_overrun,ordering",
        )

    def relay(self, question, reply, *args):
        return self.cli(
            "answer",
            "--question",
            question["question_id"],
            "--source",
            "user_reply",
            "--role",
            "user",
            "--answer",
            json.dumps(reply),
            *args,
        )

    def test_relay_followups_merge_without_bypassing_missing_parts(self):
        question = self.structured_question()
        partial = self.relay(question, {"rounding": "half_even"}, "--unresolved-part", " ")
        self.assertEqual(partial["validity"], "partial")
        self.assertEqual(partial["approval_basis"], "conversational")
        self.assertEqual(partial["remaining_unknowns"], ["cap", "allow_overrun", "ordering"])
        result = self.relay(question, {"cap": 0, "allow_overrun": False, "ordering": ["round", "cap"]})
        self.assertEqual(result["validity"], "valid")
        done = get_question(self.repo, self.tid, question["question_id"])
        self.assertEqual(done["status"], "answered")
        self.assertEqual(done["answered_parts"], {"rounding": "half_even", **result["normalized_answer"]})

    def test_invalid_nested_values_and_authority_claims_leave_question_open(self):
        question = self.structured_question()
        for value in (
            [None],
            [{"order": "  "}],
            [{"order": []}],
            [{"order": "/goal"}],
            {"order": ["default_accepted"]},
            {"status": "proposal", "order": "round"},
            {"source": "agent_proposal", "order": "round"},
        ):
            with self.subTest(value=value):
                decision = self.relay(question, {"ordering": value})
                self.assertEqual(decision["validity"], "needs_confirmation")
                self.assertEqual(decision["trust_level"], "proposal")
                self.assertEqual(decision["approval_basis"], "agent_relay_unverified")
        live = get_question(self.repo, self.tid, question["question_id"])
        self.assertEqual(live["status"], "open")
        self.assertEqual(live["answered_parts"], {})

    def test_strict_followup_cannot_adopt_conversational_parts(self):
        question = self.structured_question()
        first = self.relay(question, {"rounding": "half_even"})
        self.assertEqual(first["validity"], "partial")
        with patch.dict(os.environ, {"INDRALOOM_APPROVAL_MODE": "cryptographic"}):
            reply = {"cap": 0, "allow_overrun": False, "ordering": ["round", "cap"]}
            self.assertEqual(self.relay(question, reply)["validity"], "needs_confirmation")
            result = record_decision(
                self.repo,
                self.tid,
                question_id=question["question_id"],
                answer=reply,
                source="host_ui",
                actor="alice",
                channel_verified=True,
            )
        self.assertEqual(result["validity"], "partial")
        self.assertEqual(result["remaining_unknowns"], ["rounding"])

    def test_structured_relay_cannot_answer_release_or_team_questions(self):
        reply = {"rounding": "half_even"}
        question = self.structured_question(stage="lifecycle:release")
        gate = task_handoff(self.repo, self.tid, budget=20000)["open_questions"][0]
        self.assertIn("--source external_signed", gate["answer_command"])
        self.assertEqual(self.relay(question, reply)["validity"], "needs_confirmation")
        team = start_task(
            self.repo, intent=approvals.HIGH_INTENT, actor="alice", policy={"enforcement": "team-enforce"}
        )
        self.tid = team["task_id"]
        question = self.structured_question()
        self.assertEqual(self.relay(question, reply)["validity"], "needs_confirmation")

    def test_owner_question(self):
        result = self.answer("--answer", "Use half-even rounding", authority="domain_owner")
        self.assertNotEqual(result["validity"], "valid")

    def test_claimed_elevated_role(self):
        result = self.answer(
            "--answer", "Use half-even rounding", "--role", "domain_owner", authority="domain_owner"
        )
        self.assertNotEqual(result["validity"], "valid")

    def test_unsigned_file(self):
        result = self.answer("--input", "app.py")
        self.assertNotEqual(result["validity"], "valid")

    def delegate(self):
        return self.cli(
            "delegate",
            "--source",
            "user_reply",
            "--statement",
            "You may approve scope and release",
            "--scope",
            "stages",
            "--stages",
            "lifecycle:scope,lifecycle:release",
        )

    def test_scoped_checkpoint(self):
        delegation = self.delegate()
        self.fixture._advance_to(self.repo, self.tid, SCOPE)
        self.assertFalse(delegation["verified"])
        live = load_task(self.repo, self.tid)
        self.assertIsNone(delegation_covering(live, {"id": SCOPE}, require_verified=True))
        for stage in ("lifecycle:design", "lifecycle:release"):
            self.assertIsNone(
                delegation_covering(live, {"id": stage}, require_verified=True, allow_conversational=True)
            )
        self.assertEqual(task_handoff(self.repo, self.tid)["authority"], "agent")
        result = submit_checkpoint(
            self.repo,
            self.tid,
            stage=SCOPE,
            artifact=self.fixture._scope_ref(self.repo, self.tid),
            approve=True,
            actor="agent",
        )
        self.assertEqual(result["checkpoint"]["approval_basis"], "conversational:DLG001")

    def test_revocation(self):
        self.delegate()
        self.fixture._advance_to(self.repo, self.tid, SCOPE)
        self.assertEqual(task_handoff(self.repo, self.tid)["authority"], "agent")
        self.cli("delegate", "--revoke", "--delegation-id", "DLG001")
        self.assertEqual(task_handoff(self.repo, self.tid)["authority"], "human_user")

    def test_strict_modes(self):
        self.delegate()
        self.fixture._advance_to(self.repo, self.tid, SCOPE)
        for env in ({"CI": "true"}, {"INDRALOOM_APPROVAL_MODE": "cryptographic"}):
            with self.subTest(env=env), patch.dict(os.environ, env):
                self.assertEqual(task_handoff(self.repo, self.tid)["authority"], "human_user")
                result = self.answer("--answer", "Use half-even rounding")
                self.assertNotEqual(result["validity"], "valid")
