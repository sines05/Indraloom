"""v2.3.1 tests: approval delegation, dynamic spec-discovery scope gate, and non-blocking review levels."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from indraloom.catalog import catalog
from indraloom.checkpoints import build_agent_review, submit_checkpoint, validate_stage_quality
from indraloom.completion import finish_task
from indraloom.core import run as core_run
from indraloom.decisions import record_delegation, revoke_delegation
from indraloom.handoff import task_handoff
from indraloom.repair import build_repair_work_items
from indraloom.storage import ExternalArtifactStore
from indraloom.tasks import load_task, start_task

_REPO_ROOT = str(Path(__file__).resolve().parents[1])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from tests.fixtures_v231 import (  # noqa: E402
    delegate_test_stages,
    make_stage_artifact,
    make_v1_v2_green_repo,
    spec_discovery_record,
)

HIGH_INTENT = "Add daily budget settlement fee cap"
FEATURE_INTENT = "Add helper to app.py"


class DelegationSpecReviewTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="indraloom-dsr-")
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        saved = {k: os.environ.get(k) for k in ("INDRALOOM_HOME", "INDRALOOM_REVIEW_SIGNING_KEY")}
        self.addCleanup(lambda: [self._restore(k, v) for k, v in saved.items()])
        os.environ["INDRALOOM_HOME"] = str(self.base / "home")
        os.environ.pop("INDRALOOM_REVIEW_SIGNING_KEY", None)

    @staticmethod
    def _restore(key: str, val: str | None) -> None:
        if val is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = val

    def _repo(self, name: str, review_mode: str | None = None) -> Path:
        repo = make_v1_v2_green_repo(self.base, name)
        if review_mode is not None:
            cfg = repo / "indraloom.toml"
            cfg.write_text(
                cfg.read_text(encoding="utf-8") + f'[review]\nmode = "{review_mode}"\n', encoding="utf-8"
            )
            subprocess.run(
                ["git", "commit", "-qam", "review mode"], cwd=repo, check=True, capture_output=True
            )
        return repo

    def _put(self, repo: Path, tid: str, name: str, obj: dict) -> str:
        return ExternalArtifactStore(repo).put(task_id=tid, kind="artifact", name=name, data=json.dumps(obj))[
            "ref"
        ]

    def _advance_to(self, repo: Path, tid: str, target: str) -> None:
        """Complete every required stage before `target` with scoped delegation."""
        store = ExternalArtifactStore(repo)
        for st in load_task(repo, tid)["route"]["stages"]:
            if st["id"] == target:
                return
            if not st.get("required", True):
                continue
            if st.get("approval"):
                delegate_test_stages(repo, tid, [st["id"]])
            task = load_task(repo, tid)
            if st.get("verified"):
                rep = core_run(repo, task_id=tid, task=task["intent"])
                submit_checkpoint(repo, tid, stage=st["id"], artifact=rep["report_ref"], actor="alice")
                continue
            ref, rev_id, sub_actor = make_stage_artifact(
                repo, task, st, store, actor="alice", reviewer="bob", tag=st["id"].replace(":", "_")
            )
            submit_checkpoint(
                repo,
                tid,
                stage=st["id"],
                artifact=ref,
                review_identity=rev_id,
                approve=bool(st.get("approval")),
                actor=sub_actor,
            )

    def _scope_ref(self, repo: Path, tid: str, **overrides: object) -> str:
        body = {
            "stage": "lifecycle:scope",
            "sources": ["app.py"],
            "scope": "Cap daily settlement fees",
            "acceptance_criteria": ["fee never exceeds the cap"],
            **spec_discovery_record(),
        }
        body.update(overrides)
        return self._put(repo, tid, "scope.json", {k: v for k, v in body.items() if v is not None})

    # 1. Approval delegation

    def test_no_delegation_blocks_agent_approval_and_handoff_asks_user(self) -> None:
        repo = self._repo("nodlg")
        tid = start_task(repo, intent=HIGH_INTENT, actor="alice")["task_id"]
        self._advance_to(repo, tid, "lifecycle:scope")
        hand = task_handoff(repo, tid, budget=20000)
        self.assertEqual(hand["next_stage"], "lifecycle:scope")
        self.assertEqual(hand["authority"], "human_user")
        self.assertTrue(any("ONE consolidated summary" in g for g in hand["gates"]))
        with self.assertRaisesRegex(ValueError, "stage_requires_user_approval_or_delegation"):
            submit_checkpoint(
                repo,
                tid,
                stage="lifecycle:scope",
                artifact=self._scope_ref(repo, tid),
                approve=True,
                actor="agent",
            )

    def test_delegation_allows_agent_approval_records_basis_and_revoke(self) -> None:
        repo = self._repo("dlg")
        tid = start_task(repo, intent=HIGH_INTENT, actor="alice")["task_id"]
        self._advance_to(repo, tid, "lifecycle:scope")
        # Bare unverified agent-relayed statement delegation must be rejected fail-closed
        unverified_dlg = record_delegation(
            repo, tid, statement="approve everything appropriate", actor="agent"
        )
        self.assertEqual(unverified_dlg["approval_basis"], "agent_relay_unverified")
        with self.assertRaisesRegex(ValueError, "delegation_unverified"):
            submit_checkpoint(
                repo,
                tid,
                stage="lifecycle:scope",
                artifact=self._scope_ref(repo, tid),
                approve=True,
                actor="agent",
            )
        revoke_delegation(repo, tid)

        # Verified delegation grants agent approval and records delegation basis
        dlg = record_delegation(
            repo,
            tid,
            statement="approve everything appropriate",
            actor="alice",
            source="interactive_user",
            channel_verified=True,
        )
        self.assertEqual(dlg["statement"], "approve everything appropriate")
        self.assertTrue(dlg["delegation_digest"])

        hand = task_handoff(repo, tid, budget=20000)
        self.assertEqual(hand["authority"], "agent")
        self.assertIn("--approve", hand["next_command"])
        self.assertEqual(hand["delegations"][-1]["delegation_id"], dlg["delegation_id"])

        res = submit_checkpoint(
            repo,
            tid,
            stage="lifecycle:scope",
            artifact=self._scope_ref(repo, tid),
            approve=True,
            actor="agent",
        )
        self.assertEqual(res["checkpoint"]["approval_basis"], f"delegation:{dlg['delegation_id']}")

        revoke_delegation(repo, tid)
        self.assertEqual(load_task(repo, tid)["delegations"][-1]["status"], "revoked")
        self.assertEqual(task_handoff(repo, tid, budget=20000)["delegations"], [])

    def test_explicit_user_approval_records_user_basis(self) -> None:
        from unittest.mock import patch

        from indraloom.cli import dispatch, parser
        from indraloom.decisions import sign_delegation_artifact

        repo = self._repo("userbasis")
        tid = start_task(repo, intent=HIGH_INTENT, actor="alice")["task_id"]
        self._advance_to(repo, tid, "lifecycle:scope")
        args = [
            "--root",
            str(repo),
            "workflow",
            "complete",
            "lifecycle",
            "--step",
            "scope",
            "--task-id",
            tid,
            "--artifact",
            self._scope_ref(repo, tid),
            "--approve",
            "--actor",
            "alice",
        ]
        with self.assertRaisesRegex(ValueError, "stage_requires_user_approval_or_delegation"):
            dispatch(parser().parse_args(args))
        record_delegation(
            repo,
            tid,
            statement="Approval for a different context",
            subject_digest="f" * 64,
            source="host_ui",
            channel_verified=True,
        )
        self.assertEqual(task_handoff(repo, tid, budget=20000)["authority"], "human_user")
        for label in ("user", "alice"):
            with self.assertRaisesRegex(ValueError, "stage_requires_user_approval_or_delegation"):
                dispatch(parser().parse_args([*args[:-1], label, "--trust-level", "signed_external"]))
        statement = "Approve only the scope stage"
        with patch.dict(os.environ, INDRALOOM_DELEGATION_SIGNING_KEY="fixture-test-only"):
            sig, nonce = sign_delegation_artifact(
                task_id=tid,
                statement=statement,
                scope="stages",
                stages=["lifecycle:scope"],
                subject_digest=load_task(repo, tid)["context_digest"],
            )
            grant = parser().parse_args(
                [
                    "--root",
                    str(repo),
                    "task",
                    "delegate",
                    tid,
                    "--statement",
                    statement,
                    "--scope",
                    "stages",
                    "--stages",
                    "lifecycle:scope",
                    "--nonce",
                    nonce,
                    "--signature",
                    json.dumps(sig),
                ]
            )
            dlg = dispatch(grant)
            res = dispatch(parser().parse_args(args))
            self.assertEqual(res["checkpoint"]["approval_basis"], f"delegation:{dlg['delegation_id']}")
            revoke_delegation(repo, tid)
            with self.assertRaisesRegex(ValueError, "delegation_replay_detected"):
                dispatch(grant)

    def test_release_steps_not_covered_unless_listed(self) -> None:
        from indraloom.decisions import delegation_covering

        repo = self._repo("rel")
        task = start_task(repo, intent="Add release of ledger fee cap", actor="alice")
        tid = task["task_id"]
        by_id = {st["id"]: st for st in task["route"]["stages"]}
        record_delegation(repo, tid, statement="approve everything appropriate")
        live = load_task(repo, tid)
        self.assertIsNotNone(delegation_covering(live, by_id["lifecycle:scope"]))
        self.assertIsNone(delegation_covering(live, by_id["release:operator_approval"]))
        self.assertIsNone(delegation_covering(live, by_id["lifecycle:release"]))
        record_delegation(
            repo,
            tid,
            statement="you may also approve the operator approval step",
            scope="stages",
            stages=["release:operator_approval"],
        )
        self.assertIsNotNone(delegation_covering(load_task(repo, tid), by_id["release:operator_approval"]))

    # 2. Spec discovery scope gate

    def test_high_risk_scope_requires_coverage_challenge_and_settled_questions(self) -> None:
        repo = self._repo("spec")
        task = start_task(repo, intent=HIGH_INTENT, actor="alice")
        tid = task["task_id"]
        task = delegate_test_stages(repo, tid)
        scope_spec = {st["id"]: st for st in task["route"]["stages"]}["lifecycle:scope"]

        def check(**overrides: object) -> tuple[str, list[str]]:
            ref = self._scope_ref(repo, tid, **overrides)
            return validate_stage_quality(repo, task, scope_spec, [ref], approve=True, actor="alice")

        self.assertEqual(check(), ("pass", []))
        self.assertIn("spec_coverage_missing", check(coverage=None)[1])
        self.assertIn(
            "spec_coverage_no_applicable_dimension",
            check(coverage=[{"dimension": "ui", "status": "not_applicable", "reason": "cli only"}])[1],
        )
        self.assertIn("spec_gap_challenge_missing", check(gap_challenge=None)[1])
        self.assertIn(
            "spec_open_question_unresolved",
            check(open_questions=[{"question": "Cap per user?", "status": "open"}])[1],
        )

        md = (
            "# Scope\nCap daily settlement fees per account.\n"
            "## Coverage\n- money & rounding: applies - rules R1-R3\n- accessibility: not_applicable - no UI\n"
            "## Gap challenge\nby: self\n- negative fees unspecified disposition: fixed\n"
            "## Open questions\n- Rounding mode? status: default_accepted\n"
        )
        md_ref = ExternalArtifactStore(repo).put(task_id=tid, kind="artifact", name="scope.md", data=md)[
            "ref"
        ]
        self.assertEqual(
            validate_stage_quality(repo, task, scope_spec, [md_ref], approve=True, actor="alice"),
            ("pass", []),
        )

    def test_low_risk_scope_is_advisory_only(self) -> None:
        from indraloom.checkpoints import _validate_stage_quality_with_review

        repo = self._repo("lowspec")
        task = start_task(repo, intent=HIGH_INTENT, actor="alice")
        task = {**delegate_test_stages(repo, task["task_id"]), "risk": "medium"}
        scope_spec = {st["id"]: st for st in task["route"]["stages"]}["lifecycle:scope"]
        ref = self._put(
            repo, task["task_id"], "s.json", {"sources": ["app.py"], "scope": "small helper change"}
        )
        verdict, reasons, _, _ = _validate_stage_quality_with_review(
            repo, task, scope_spec, [ref], approve=True, actor="alice"
        )
        self.assertEqual((verdict, reasons), ("pass", []))

    def test_spec_discovery_guide_is_packaged(self) -> None:
        guide = next(g for g in catalog(self.base) if g["id"] == "requirements.spec-discovery")
        self.assertIn("MENU", guide["steps"][0])

    # 3. Review levels

    def _feature_at_review(self, name: str, mode: str | None) -> tuple[Path, str]:
        repo = self._repo(name, mode)
        tid = start_task(repo, intent=FEATURE_INTENT, actor="alice")["task_id"]
        self._advance_to(repo, tid, "feature:review")
        return repo, tid

    def _review_art(self, repo: Path, tid: str, findings: list[dict]) -> str:
        return self._put(
            repo,
            tid,
            "review.json",
            {"stage": "feature:review", "stage_role": "code_review", "findings": findings},
        )

    def test_auto_mode_accepts_agent_independent_and_receipt_labels_level(self) -> None:
        repo, tid = self._feature_at_review("auto", None)
        findings = [{"finding": "missing docstring", "severity": "low", "disposition": "accepted"}]
        rec = build_agent_review(
            repo, tid, stage="feature:review", findings=findings, reviewer="review-subagent-1"
        )
        res = submit_checkpoint(
            repo,
            tid,
            stage="feature:review",
            artifact=self._review_art(repo, tid, findings),
            review_identity=rec,
            actor="agent",
        )
        self.assertEqual(res["checkpoint"]["review_level"], "agent_independent")
        fin = finish_task(repo, tid)
        self.assertEqual(fin["completion"], "granted", fin)
        self.assertEqual(fin["receipt"]["reviews"][0]["level"], "agent_independent")
        self.assertEqual(fin["receipt"]["reviews"][0]["reviewers"], ["review-subagent-1"])

    def test_local_auto_review_fallback(self) -> None:
        from unittest.mock import patch
        from indraloom.review import evaluate_review_gate

        repo = self._repo("local-auto")
        with patch.dict(os.environ, INDRALOOM_ENFORCEMENT="local-enforce"):
            tid = start_task(repo, intent=HIGH_INTENT, actor="alice")["task_id"]
        stage = "assurance:review"
        self._advance_to(repo, tid, stage)
        delegate_test_stages(repo, tid, [stage])
        findings = [
            {
                "finding": "Retry after commit must not double charge",
                "evidence": "Spec section 2: unique request key",
                "severity": "info",
                "disposition": "verified",
            }
        ]
        artifact = self._put(
            repo, tid, "self.json", {"stage": stage, "stage_role": "spec_review", "findings": findings}
        )
        review = build_agent_review(
            repo,
            tid,
            stage=stage,
            level="self_review",
            findings=findings,
            self_review_reason="Host runner unavailable",
        )

        def submit():
            return submit_checkpoint(
                repo, tid, stage=stage, approve=True, artifact=artifact, review_identity=review, actor="alice"
            )

        with patch.dict(os.environ, CI="true"):
            with self.assertRaisesRegex(ValueError, "self_review_cannot"):
                submit()
        with patch.dict(os.environ, CI="", INDRALOOM_APPROVAL_MODE="conversational"):
            with patch("indraloom.checkpoints.review_settings", return_value={"mode": "required"}):
                with self.assertRaisesRegex(ValueError, "self_review_cannot"):
                    submit()
            cp = submit()["checkpoint"]
            self.assertEqual(cp["review_level"], "self_review")
            gate = evaluate_review_gate(repo, tid)
            self.assertTrue(gate["self_review_used"])
            self.assertFalse(gate["reasons"], gate)
        with patch.dict(os.environ, CI="true"):
            self.assertTrue(evaluate_review_gate(repo, tid)["reasons"])

    def test_self_review_is_not_an_independent_checkpoint(self) -> None:
        repo = self._repo("independent")
        task = start_task(repo, intent=HIGH_INTENT, actor="alice")
        self.assertTrue(task["route"]["review_policy"]["independent_required"])
        tid = task["task_id"]
        stage = "assurance:review"
        self._advance_to(repo, tid, stage)
        delegate_test_stages(repo, tid, [stage])
        review = build_agent_review(
            repo, tid, stage=stage, level="self_review", findings=[], self_review_reason="No subagent"
        )
        artifact = self._put(
            repo, tid, "spec-review.json", {"stage": stage, "stage_role": "spec_review", "findings": []}
        )
        with self.assertRaisesRegex(ValueError, "self_review_cannot_satisfy_independent_review"):
            submit_checkpoint(
                repo, tid, stage=stage, approve=True, artifact=artifact, review_identity=review, actor="alice"
            )

        from indraloom.review import run_independent_review, plan_independent_review

        unsigned = build_agent_review(repo, tid, stage=stage, reviewer="other", findings=[])
        with self.assertRaisesRegex(ValueError, "missing_review_runner_evidence"):
            submit_checkpoint(
                repo,
                tid,
                stage=stage,
                approve=True,
                artifact=artifact,
                review_identity=unsigned,
                actor="alice",
            )
        roles = plan_independent_review(repo, tid, review_scope="spec_review")["roles"]
        record = run_independent_review(
            repo,
            tid,
            review_scope="spec_review",
            reviewer_id="other",
            reviewer_runners={r["domain"]: lambda role: [] for r in roles},
        )
        accepted = submit_checkpoint(
            repo, tid, stage=stage, approve=True, artifact=artifact, review_identity=unsigned, actor="alice"
        )
        self.assertEqual(
            accepted["checkpoint"]["review_identity"]["runner_record_digest"], record["record_digest"]
        )

    def test_agent_review_rejects_reviewer_equal_author(self) -> None:
        repo, tid = self._feature_at_review("selfrev", None)
        rec = build_agent_review(repo, tid, stage="feature:review", findings=[], reviewer="alice")
        with self.assertRaisesRegex(ValueError, "self_review_forbidden"):
            submit_checkpoint(
                repo,
                tid,
                stage="feature:review",
                artifact=self._review_art(repo, tid, []),
                review_identity=rec,
                actor="agent",
            )

    def test_open_blocking_finding_fails_and_yields_repair_work_item(self) -> None:
        repo, tid = self._feature_at_review("blocking", None)
        findings = [{"finding": "fee can go negative", "severity": "blocking", "disposition": "open"}]
        rec = build_agent_review(
            repo, tid, stage="feature:review", findings=findings, reviewer="review-subagent-1"
        )
        with self.assertRaisesRegex(ValueError, "open_blocking_review_finding"):
            submit_checkpoint(
                repo,
                tid,
                stage="feature:review",
                artifact=self._review_art(repo, tid, findings),
                review_identity=rec,
                actor="agent",
            )
        items = {w["work_item_id"]: w for w in build_repair_work_items(repo, tid)}
        item = items["wi-review-feature:review"]
        self.assertEqual(item["required_authority"], "agent")
        self.assertEqual(item["evidence"]["findings"][0]["finding"], "fee can go negative")

    def test_off_mode_waives_review_with_reason(self) -> None:
        repo, tid = self._feature_at_review("off", "off")
        res = submit_checkpoint(
            repo,
            tid,
            stage="feature:review",
            artifact=self._put(repo, tid, "r.json", {"note": "review waived by config"}),
            actor="agent",
        )
        self.assertEqual(res["checkpoint"]["review_level"], "waived")
        self.assertIn("off", res["checkpoint"]["review_identity"]["waiver_reason"])

    def test_human_mode_keeps_signed_review_requirement(self) -> None:
        repo, tid = self._feature_at_review("human", "human")
        rec = build_agent_review(repo, tid, stage="feature:review", findings=[], reviewer="review-subagent-1")
        with self.assertRaisesRegex(ValueError, "agent_review_not_accepted_in_human_mode"):
            submit_checkpoint(
                repo,
                tid,
                stage="feature:review",
                artifact=self._review_art(repo, tid, []),
                review_identity=rec,
                actor="agent",
            )
        store = ExternalArtifactStore(repo)
        st = {s["id"]: s for s in load_task(repo, tid)["route"]["stages"]}["feature:review"]
        ref, signed, actor = make_stage_artifact(
            repo, load_task(repo, tid), st, store, actor="alice", reviewer="bob"
        )
        res = submit_checkpoint(
            repo, tid, stage="feature:review", artifact=ref, review_identity=signed, actor=actor
        )
        self.assertEqual(res["checkpoint"]["review_level"], "human_signed")

    def test_review_mode_is_strictly_validated(self) -> None:
        from indraloom.config import load

        repo = self._repo("badmode", "sometimes")
        with self.assertRaisesRegex(ValueError, r"\[review\]\.mode"):
            load(repo)


if __name__ == "__main__":
    unittest.main()
