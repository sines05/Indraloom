"""H04 tests: rule provenance, sub-decisions, fail-closed authority, monotone reclassification, and event-first crash consistency."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

from indraloom.checkpoints import sign_review_approval, submit_checkpoint
from indraloom.contracts import RULE_PROVENANCE_SCHEMA, validate_contract
from indraloom.decisions import (
    get_question,
    get_rule_provenance,
    list_decisions,
    list_questions,
    raise_question,
    record_decision,
    record_rule_provenance,
)
from indraloom.governance import sign_record_payload
from indraloom.router import override_route, reclassify_task
from indraloom.storage import ExternalArtifactStore
from indraloom.tasks import (
    VALID_TASK_STATUSES,
    _task_dir,
    acquire_step_lease,
    append_task_event,
    bump_attempt_on_input_change,
    load_task,
    start_task,
)

_REPO_ROOT = str(Path(__file__).resolve().parents[1])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from tests.fixtures_v231 import (  # noqa: E402
    delegate_test_stages,
    make_v1_v2_green_repo,
    spec_discovery_record,
)


class H04DecisionsEventsTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="indraloom-h04-")
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.prev_home = os.environ.get("INDRALOOM_HOME")
        os.environ["INDRALOOM_HOME"] = str(self.base / "home")
        self.addCleanup(self._restore_home)

    def _restore_home(self) -> None:
        if self.prev_home is None:
            os.environ.pop("INDRALOOM_HOME", None)
        else:
            os.environ["INDRALOOM_HOME"] = self.prev_home

    def _submit_discover(self, repo: Path, tid: str) -> None:
        delegate_test_stages(repo, tid)
        store = ExternalArtifactStore(repo)
        disc_ref = store.put(
            task_id=tid,
            kind="artifact",
            name="disc.json",
            data=json.dumps({"sources": ["app.py"], "scope": "daily fee rule discovery"}),
        )["ref"]
        submit_checkpoint(repo, tid, stage="lifecycle:discover", artifact=disc_ref, actor="alice")
        ass_disc = store.put(
            task_id=tid,
            kind="artifact",
            name="ass-disc.json",
            data=json.dumps({"sources": ["app.py"], "scope": "assurance invariants"}),
        )["ref"]
        submit_checkpoint(repo, tid, stage="assurance:discover", artifact=ass_disc, actor="alice")
        ass_disc_sha = load_task(repo, tid)["stage_states"]["assurance:discover"]["sha256"]
        chal_ref = store.put(
            task_id=tid,
            kind="artifact",
            name="ass-chal.json",
            data=json.dumps(
                {
                    "predicates": ["fee >= 0"],
                    "assumptions": ["non-negative minor units"],
                    "author": "alice",
                    "reviewer": "bob",
                    "spec_digest": ass_disc_sha,
                    "findings": [],
                }
            ),
        )["ref"]
        submit_checkpoint(
            repo,
            tid,
            stage="assurance:challenge",
            artifact=chal_ref,
            review_identity={"author": "alice", "reviewer": "bob"},
            actor="bob",
        )
        chal_sha = load_task(repo, tid)["stage_states"]["assurance:challenge"]["sha256"]
        rev_ref = store.put(
            task_id=tid,
            kind="artifact",
            name="ass-rev.json",
            data=json.dumps(
                {
                    "author": "alice",
                    "spec_digest": chal_sha,
                    "findings": [],
                }
            ),
        )["ref"]
        os.environ["INDRALOOM_REVIEW_SIGNING_KEY"] = "test-h04-review-key"
        self.addCleanup(lambda: os.environ.pop("INDRALOOM_REVIEW_SIGNING_KEY", None))
        rev_sig = sign_review_approval(
            repo,
            tid,
            stage="assurance:review",
            artifact=rev_ref,
            reviewer="carol",
            authority="maintainer",
            decision="approve",
            target_digest=chal_sha,
        )
        submit_checkpoint(
            repo,
            tid,
            stage="assurance:review",
            artifact=rev_ref,
            review_identity=rev_sig,
            approve=True,
            actor="carol",
        )

    def test_rule_provenance_enforces_scope_gate_and_demo_flag(self) -> None:
        repo = make_v1_v2_green_repo(self.base, "prov-repo")
        task = start_task(repo, intent="Add daily budget settlement fee cap", actor="alice")
        tid = task["task_id"]
        self._submit_discover(repo, tid)
        store = ExternalArtifactStore(repo)
        scope_ref = store.put(
            task_id=tid,
            kind="artifact",
            name="scope.json",
            data=json.dumps(
                {
                    "sources": ["app.py"],
                    "scope": "daily fee cap",
                    "acceptance_criteria": ["fee >= 0"],
                    **spec_discovery_record(),
                }
            ),
        )["ref"]

        # High-impact rule in 'unknown' status without blocking decision cannot pass lifecycle:scope
        tbl = record_rule_provenance(
            repo,
            tid,
            [
                {
                    "rule": "daily reset timezone",
                    "source": "app.py",
                    "authority": "agent",
                    "status": "unknown",
                    "high_impact": True,
                }
            ],
            actor="agent",
            request_id="rp-1",
        )
        validate_contract(RULE_PROVENANCE_SCHEMA, tbl)
        self.assertIsNotNone(get_rule_provenance(repo, tid))

        with self.assertRaisesRegex(ValueError, "unresolved_high_impact_rule"):
            submit_checkpoint(
                repo, tid, stage="lifecycle:scope", artifact=scope_ref, approve=True, actor="alice"
            )

        # demo_assumption without explicit demo_mode=True is rejected
        record_rule_provenance(
            repo,
            tid,
            [
                {
                    "rule": "daily reset timezone",
                    "source": "demo-fixture",
                    "authority": "agent",
                    "status": "demo_assumption",
                    "high_impact": True,
                }
            ],
            demo_mode=False,
        )
        with self.assertRaisesRegex(ValueError, "unapproved_demo_assumption"):
            submit_checkpoint(
                repo, tid, stage="lifecycle:scope", artifact=scope_ref, approve=True, actor="alice"
            )

        # Explicit demo_mode=True allows demo_assumption
        record_rule_provenance(
            repo,
            tid,
            [
                {
                    "rule": "daily reset timezone",
                    "source": "demo-fixture",
                    "authority": "user",
                    "status": "demo_assumption",
                    "high_impact": True,
                }
            ],
            demo_mode=True,
        )
        res_demo = submit_checkpoint(
            repo, tid, stage="lifecycle:scope", artifact=scope_ref, approve=True, actor="alice"
        )
        self.assertEqual(res_demo["checkpoint"]["stage"], "lifecycle:scope")

    def test_sub_decisions_reject_plain_strings_blanks_unknowns_and_accumulate_partial_followups(
        self,
    ) -> None:
        repo = make_v1_v2_green_repo(self.base, "subdec-repo")
        task = start_task(repo, intent="Implement daily budget cap", actor="alice")
        tid = task["task_id"]

        q = raise_question(
            repo,
            tid,
            stage="lifecycle:scope",
            decision_key="budget_reset_and_holds",
            problem="Timezone and pending hold rules are unspecified.",
            evidence_refs=["app.py"],
            unknown="Need timezone and hold mode",
            options=[{"id": "utc_hold", "label": "UTC + count holds", "tradeoff": "Strict"}],
            recommendation="utc_hold",
            recommendation_reason="Prevents overdraft",
            severity="blocking",
            sub_decisions=[
                {"key": "timezone", "type": "string", "enum": ["UTC", "America/New_York"]},
                {"key": "pending_holds", "type": "string", "enum": ["count", "ignore"]},
            ],
        )
        qid = q["question_id"]

        # Plain non-dict string "UTC" MUST be rejected and MUST NOT close question!
        with self.assertRaises(ValueError):
            record_decision(
                repo,
                tid,
                question_id=qid,
                answer="UTC",
                source="interactive_user",
                actor="alice",
                channel_verified=True,
            )
        self.assertEqual(get_question(repo, tid, qid)["status"], "open")

        # Whitespace-only, unknown key, and invalid domain value MUST be rejected
        for bad_ans in (
            {},
            {"timezone": "   "},
            {"unknown_field": "UTC"},
            {"timezone": "Mars/Olympus"},
        ):
            with self.assertRaises(ValueError):
                record_decision(
                    repo,
                    tid,
                    question_id=qid,
                    answer=bad_ans,
                    source="interactive_user",
                    actor="alice",
                    channel_verified=True,
                )
            self.assertEqual(get_question(repo, tid, qid)["status"], "open")

        # Partial follow-up 1: answer timezone only -> partial, answered_parts persisted
        d1 = record_decision(
            repo,
            tid,
            question_id=qid,
            answer={"timezone": "UTC"},
            source="interactive_user",
            actor="alice",
            channel_verified=True,
        )
        self.assertEqual(d1["validity"], "partial")
        self.assertEqual(d1["remaining_unknowns"], ["pending_holds"])
        q_mid = get_question(repo, tid, qid)
        self.assertEqual(q_mid["status"], "open")
        self.assertEqual(q_mid["answered_parts"], {"timezone": "UTC"})

        # Partial follow-up 2: answer ONLY pending_holds -> merges answered_parts & closes question!
        d2 = record_decision(
            repo,
            tid,
            question_id=qid,
            answer={"pending_holds": "count"},
            source="interactive_user",
            actor="alice",
            channel_verified=True,
        )
        self.assertEqual(d2["validity"], "valid")
        q_done = get_question(repo, tid, qid)
        self.assertEqual(q_done["status"], "answered")
        self.assertEqual(q_done["answered_parts"], {"timezone": "UTC", "pending_holds": "count"})
        self.assertEqual(q_done["remaining_unknowns"], [])

    def test_authority_fail_closed_and_selective_invalidation(self) -> None:
        repo = make_v1_v2_green_repo(self.base, "auth-repo")
        task = start_task(
            repo, intent="Prepare production release of budget module", deliverable="release_ready"
        )
        tid = task["task_id"]

        q = raise_question(
            repo,
            tid,
            stage="lifecycle:scope",
            decision_key="release_cutoff",
            problem="Release owner confirmation needed.",
            evidence_refs=["app.py"],
            unknown="Approve cutoff rule?",
            options=[{"id": "yes", "label": "Yes", "tradeoff": "Ships"}],
            recommendation="yes",
            recommendation_reason="Ready",
            severity="blocking",
            required_authority="release_owner",
            blocked_nodes=["lifecycle:scope"],
        )
        qid = q["question_id"]

        # Raw host_ui or elevated role without channel_verified=True or valid signature -> proposal only!
        for raw_src, raw_role in (
            ("host_ui", "release_owner"),
            ("interactive_user", "release_owner"),
            ("cli", "release_owner"),
            ("cli_actor", "user"),
            ("repo_file", "release_owner"),
        ):
            bad = record_decision(
                repo,
                tid,
                question_id=qid,
                answer="yes",
                source=raw_src,
                actor="spoof",
                role=raw_role,
                trust_level="interactive_user",
            )
            self.assertEqual(bad["trust_level"], "proposal", (raw_src, raw_role, bad))
            self.assertNotEqual(bad["validity"], "valid")
            self.assertEqual(get_question(repo, tid, qid)["status"], "open")

        # channel_verified=False overrides even interactive_user
        unver = record_decision(
            repo,
            tid,
            question_id=qid,
            answer="yes",
            source="interactive_user",
            actor="alice",
            role="release_owner",
            channel_verified=False,
        )
        self.assertEqual(unver["trust_level"], "proposal")

        # Unverified override channel blocked on route override
        with self.assertRaises(ValueError):
            override_route(
                repo,
                task,
                skip_stages=["lifecycle:discover"],
                rationale="Trying to skip without verified channel",
                authority="maintainer",
                trust_level="interactive_user",
                channel_verified=False,
            )

        # Signed external via INDRALOOM_DECISION_SIGNING_KEY succeeds
        os.environ["INDRALOOM_DECISION_SIGNING_KEY"] = "test-signing-key-h04"
        try:
            q_dig = get_question(repo, tid, qid)["question_digest"]
            sig = sign_record_payload(
                {
                    "task_id": tid,
                    "question_ref": qid,
                    "question_digest": q_dig,
                    "normalized_answer": "yes",
                    "actor": "rel_owner",
                    "role": "release_owner",
                    "scope": "task",
                },
                "INDRALOOM_DECISION_SIGNING_KEY",
            )
            good = record_decision(
                repo,
                tid,
                question_id=qid,
                answer="yes",
                source="host_ui",
                actor="rel_owner",
                role="release_owner",
                trust_level="signed_external",
                signature=sig,
            )
            self.assertEqual(good["validity"], "valid")
            self.assertEqual(good["trust_level"], "signed_external")
        finally:
            os.environ.pop("INDRALOOM_DECISION_SIGNING_KEY", None)

        # Complete lifecycle:discover + lifecycle:scope, then decline/scope change triggers invalidation
        self._submit_discover(repo, tid)
        store = ExternalArtifactStore(repo)
        scope_ref = store.put(
            task_id=tid,
            kind="artifact",
            name="scope.json",
            data=json.dumps(
                {
                    "sources": ["app.py"],
                    "scope": "cutoff",
                    "acceptance_criteria": ["ok"],
                    **spec_discovery_record(),
                }
            ),
        )["ref"]
        submit_checkpoint(
            repo, tid, stage="lifecycle:scope", artifact=scope_ref, approve=True, actor="rel_owner"
        )
        q2 = raise_question(
            repo,
            tid,
            stage="lifecycle:scope",
            decision_key="extra_rule",
            problem="Optional scope tweak",
            evidence_refs=["app.py"],
            unknown="Keep or decline?",
            options=[{"id": "keep", "label": "Keep", "tradeoff": "More work"}],
            recommendation="keep",
            recommendation_reason="Complete",
            severity="blocking",
            required_authority="user",
            blocked_nodes=["lifecycle:plan"],
        )
        dec_decl = record_decision(
            repo,
            tid,
            question_id=q2["question_id"],
            answer="Decline extra rule",
            source="interactive_user",
            actor="alice",
            role="user",
            channel_verified=True,
            declined=True,
            decline_action="reduce_scope",
        )
        self.assertEqual(dec_decl["validity"], "declined")
        after = load_task(repo, tid)
        self.assertIn("lifecycle:scope", after["stale_checkpoints"])

    def test_monotone_reclassification_scope_discharge_and_attempt_bump(self) -> None:
        repo = make_v1_v2_green_repo(self.base, "mono-repo")
        t = start_task(
            repo,
            intent="Add SQL schema migration for billing ledger",
            changed_override=["migrations/001_init.sql"],
            actor="alice",
        )
        old_route = t["route"]
        self.assertIn("migration", old_route["workflows"])
        self.assertIn("assurance", old_route["workflows"])
        self.assertTrue(old_route["review_policy"]["independent_required"])

        # Shifting diff to README.md MUST NOT drop migration/assurance/lifecycle workflows, stages, or review_policy!
        reclass = reclassify_task(
            repo,
            t,
            intent="Update README documentation",
            changed_override=["README.md"],
        )
        for wf in old_route["workflows"]:
            self.assertIn(wf, reclass["workflows"])
        for req_st in old_route["required_stages"]:
            self.assertIn(req_st, reclass["required_stages"])
        for ev in old_route["required_evidence"]:
            self.assertIn(ev, reclass["required_evidence"])
        self.assertTrue(reclass["review_policy"]["independent_required"])

        # Attempt bump also preserves monotone workflows/stages/review_policy
        bumped = bump_attempt_on_input_change(
            repo,
            t["task_id"],
            new_intent="Fix typo in README.md",
            changed_override=["README.md"],
        )
        for wf in old_route["workflows"]:
            self.assertIn(wf, bumped["route"]["workflows"])
        for req_st in old_route["required_stages"]:
            self.assertIn(req_st, bumped["route"]["required_stages"])

        # Authorized scope_discharge decision with rationale + input_refs + verified revert_evidence discharges specific stage
        discharged = reclassify_task(
            repo,
            t,
            intent="Update README documentation",
            changed_override=["README.md"],
            checkpoint_event={
                "scope_discharge": {
                    "validity": "valid",
                    "trust_level": "signed_external",
                    "role": "maintainer",
                    "scope": "scope_discharge",
                    "normalized_answer": {
                        "kind": "scope_discharge",
                        "rationale": "Migration SQL file was reverted in commit abc123 and verified clean.",
                        "input_refs": ["README.md"],
                        "revert_evidence": {"verified": True, "reverted_commit": "abc123"},
                        "discharged_stages": ["migration:drill_rollback"],
                    },
                }
            },
        )
        self.assertNotIn("migration:drill_rollback", discharged["required_stages"])
        self.assertIn("migration:verify", discharged["required_stages"])

        # Cycle detection in reclassified stages raises ValueError
        cyclic_snap = json.loads(json.dumps(t))
        cyclic_snap["route"]["stages"][0]["needs"] = [cyclic_snap["route"]["stages"][-1]["id"]]
        with self.assertRaisesRegex(ValueError, "Cycle"):
            reclassify_task(repo, cyclic_snap)

    def test_event_first_crash_consistency_idempotency_corruption_and_lease_id(self) -> None:
        self.assertIn("repair_required", VALID_TASK_STATUSES)
        repo = make_v1_v2_green_repo(self.base, "crash-repo")
        t = start_task(repo, intent="Fix fee bug in app.py", request_id="start-1", actor="alice")
        tid = t["task_id"]
        tdir = _task_dir(repo, tid, create=False)

        # request_id conflict on different payload (create_task, append_task_event, raise_question)
        with self.assertRaisesRegex(ValueError, "request_id_conflict"):
            start_task(repo, intent="Completely different task intent", request_id="start-1", actor="alice")

        append_task_event(
            repo,
            tid,
            event_type="status_changed",
            payload={"status": "repair_required", "reason": "Test repair state"},
            request_id="req-repair",
        )
        self.assertEqual(load_task(repo, tid)["status"], "repair_required")

        with self.assertRaisesRegex(ValueError, "request_id_conflict"):
            append_task_event(
                repo,
                tid,
                event_type="status_changed",
                payload={"status": "active", "reason": "Conflict"},
                request_id="req-repair",
            )

        # Crash simulation: delete snapshot/questions/decisions projections after committed events, then retry!
        append_task_event(
            repo,
            tid,
            event_type="status_changed",
            payload={"status": "active", "reason": "Back to active"},
            request_id="req-active",
        )
        q = raise_question(
            repo,
            tid,
            stage="bugfix:fix",
            decision_key="fee_rule",
            problem="Confirm fee rounding",
            evidence_refs=["app.py"],
            unknown="Floor or half-even?",
            options=[{"id": "floor", "label": "Floor", "tradeoff": "Simple"}],
            recommendation="floor",
            recommendation_reason="Legacy",
            severity="blocking",
            request_id="q-req-1",
        )
        dec = record_decision(
            repo,
            tid,
            question_id=q["question_id"],
            answer="floor",
            source="interactive_user",
            actor="alice",
            channel_verified=True,
            request_id="d-req-1",
        )
        # Wipe all projection files to simulate crash right after events.jsonl fsync
        for proj_name in ("snapshot.json", "questions.json", "decisions.json"):
            (tdir / proj_name).unlink(missing_ok=True)

        # Read-only projections recover from events.jsonl directly
        self.assertEqual(load_task(repo, tid)["status"], "active")
        self.assertEqual(list_questions(repo, tid, include_closed=True)[0]["status"], "answered")
        self.assertEqual(list_decisions(repo, tid)[0]["decision_id"], dec["decision_id"])

        # Retry with same request_id + same payload rebuilds projections atomically
        dec_retry = record_decision(
            repo,
            tid,
            question_id=q["question_id"],
            answer="floor",
            source="interactive_user",
            actor="alice",
            channel_verified=True,
            request_id="d-req-1",
        )
        self.assertEqual(dec_retry["decision_id"], dec["decision_id"])
        self.assertTrue((tdir / "snapshot.json").is_file())
        self.assertTrue((tdir / "questions.json").is_file())
        self.assertTrue((tdir / "decisions.json").is_file())

        # Lease ID persistence aligns with checkpoints.submit_checkpoint
        leased = acquire_step_lease(repo, tid, stage="bugfix:reproduce", holder="subagent-1", ttl_seconds=60)
        lease_id = leased["leases"]["bugfix:reproduce"]["lease_id"]
        self.assertTrue(lease_id.startswith("lease-"))
        store = ExternalArtifactStore(repo)
        repro_ref = store.put(
            task_id=tid,
            kind="artifact",
            name="repro.json",
            data=json.dumps({"sources": ["app.py"], "scope": "fee repro"}),
        )["ref"]
        with self.assertRaisesRegex(ValueError, "Lease mismatch"):
            submit_checkpoint(
                repo,
                tid,
                stage="bugfix:reproduce",
                artifact=repro_ref,
                actor="subagent-1",
                lease_id="lease-wrong",
            )
        submit_checkpoint(
            repo,
            tid,
            stage="bugfix:reproduce",
            artifact=repro_ref,
            actor="subagent-1",
            lease_id=lease_id,
        )

        # Corrupted / truncated trailing line in events.jsonl fails explicitly with corrupted_event_log
        with (tdir / "events.jsonl").open("a", encoding="utf-8") as fh:
            fh.write('{"schema":"indraloom.task_event/v1","trunc')
        with self.assertRaisesRegex(ValueError, "corrupted_event_log"):
            load_task(repo, tid)


if __name__ == "__main__":
    unittest.main()
