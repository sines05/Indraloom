"""H03 tests: ReviewPolicy canon, role-structured stage quality, finish_task scope, receipt audit, and hooks."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from indraloom.checkpoints import (
    _compute_target_diff_sha256,
    _stage_role,
    sign_review_approval,
    submit_checkpoint,
    validate_stage_quality,
)
from indraloom.completion import audit_completion_receipt, finish_task
from indraloom.contracts import REVIEW_POLICY_SCHEMA, validate_contract
from indraloom.core import _inputs, digest as core_digest, run as core_run
from indraloom.decisions import raise_question
from indraloom.integrate import hook_run, hook_stop_antigravity
from indraloom.router import route_task
from indraloom.storage import ExternalArtifactStore, set_external_enforcement
from indraloom.tasks import cancel_task, start_task

_REPO_ROOT = str(Path(__file__).resolve().parents[1])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from tests.fixtures_v231 import make_blank_repo, make_v1_v2_green_repo, verification_plan  # noqa: E402


class H03BindingCompletionTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="indraloom-h03-")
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

    def _git_object_count(self, repo: Path) -> int:
        obj_dir = repo / ".git" / "objects"
        count = 0
        for p in obj_dir.rglob("*"):
            if p.is_file() and p.parent.name not in ("info", "pack"):
                count += 1
        return count

    def test_review_policy_canonical_across_router_checkpoints_completion(self) -> None:
        repo = make_v1_v2_green_repo(self.base, "rp-repo")
        route = route_task(repo, intent="Implement payment ledger transfer limits")
        rp = route["review_policy"]
        validate_contract(REVIEW_POLICY_SCHEMA, rp)
        self.assertTrue(rp["independent_required"])
        self.assertGreaterEqual(rp["min_reviewers"], 1)
        self.assertNotIn("independent", rp)

    def test_validate_stage_quality_rejects_unrelated_prose_and_bad_reviews(self) -> None:
        repo = make_v1_v2_green_repo(self.base, "qual-repo")
        task = start_task(
            repo,
            intent="Refactor ledger fee computation in app.py with independent review",
            actor="alice",
        )
        tid = task["task_id"]
        store = ExternalArtifactStore(repo)
        stages = {st["id"]: st for st in task["route"]["stages"]}

        # 1. Discovery/scope rejects 1-line unrelated prose (no phrase blacklists!)
        lunch_ref = store.put(
            task_id=tid,
            kind="artifact",
            name="lunch.md",
            data="The office lunch is scheduled at noon on Wednesday.\n",
        )["ref"]
        v_disc, r_disc = validate_stage_quality(repo, task, stages["lifecycle:discover"], [lunch_ref])
        self.assertEqual(v_disc, "fail")
        self.assertIn("discovery_scope_requires_declared_structure", r_disc)

        # Structured discovery JSON passes
        good_disc = store.put(
            task_id=tid,
            kind="artifact",
            name="disc.json",
            data=json.dumps(
                {
                    "sources": ["app.py", "test_app.py"],
                    "scope": "Compute fee in app.py with non-negative floor",
                    "acceptance_criteria": ["compute_fee(1000) == 50"],
                }
            ),
        )["ref"]
        v_disc_ok, _ = validate_stage_quality(repo, task, stages["lifecycle:discover"], [good_disc])
        self.assertEqual(v_disc_ok, "pass")

        # 2. Architecture/plan requires alternatives, assumptions, invariants/failure_modes, test/rollback_plan
        bad_plan = store.put(
            task_id=tid,
            kind="artifact",
            name="bad-plan.json",
            data=json.dumps({"alternatives": ["opt A"], "assumptions": ["non-negative"]}),
        )["ref"]
        v_plan_bad, r_plan_bad = validate_stage_quality(repo, task, stages["lifecycle:plan"], [bad_plan])
        self.assertEqual(v_plan_bad, "fail")
        self.assertIn("architecture_plan_missing_required_sections", r_plan_bad)

        good_plan = store.put(
            task_id=tid,
            kind="artifact",
            name="good-plan.json",
            data=json.dumps(
                {
                    "alternatives": ["integer division", "decimal fixed point"],
                    "assumptions": ["amount is integer minor units"],
                    "invariants": ["fee >= 0"],
                    "failure_modes": ["negative amount clamps to 0"],
                    "verification_plan": verification_plan(task),
                    "rollback_plan": ["revert app.py commit"],
                }
            ),
        )["ref"]
        v_plan_ok, _ = validate_stage_quality(repo, task, stages["lifecycle:plan"], [good_plan])
        self.assertEqual(v_plan_ok, "pass")

        # 3. Implementation rejects zero-diff unrelated text & unreviewed no-change
        v_impl_zero, r_impl_zero = validate_stage_quality(
            repo, task, stages["lifecycle:implement"], [lunch_ref]
        )
        self.assertEqual(v_impl_zero, "fail")
        self.assertIn("implementation_requires_code_diff_or_no_change_rationale", r_impl_zero)

        # No-change rationale without independent review -> rejected
        nc_only = store.put(
            task_id=tid,
            kind="artifact",
            name="nc-only.json",
            data=json.dumps(
                {"no_change_rationale": "Existing compute_fee already clamps negative amounts safely."}
            ),
        )["ref"]
        v_nc_bad, r_nc_bad = validate_stage_quality(repo, task, stages["lifecycle:implement"], [nc_only])
        self.assertEqual(v_nc_bad, "fail")
        self.assertIn("no_change_requires_independent_review", r_nc_bad)

        # No-change rationale WITH trusted signed independent review -> passes
        os.environ["INDRALOOM_REVIEW_SIGNING_KEY"] = "test-h03-review-key"
        self.addCleanup(lambda: os.environ.pop("INDRALOOM_REVIEW_SIGNING_KEY", None))
        signed_nc_rev = sign_review_approval(
            repo,
            tid,
            stage="lifecycle:implement",
            artifact=nc_only,
            reviewer="bob",
            authority="maintainer",
            decision="approve",
            review_scope="no_change_implementation",
        )
        v_nc_ok, _ = validate_stage_quality(
            repo,
            task,
            stages["lifecycle:implement"],
            [nc_only],
            review_identity=signed_nc_rev,
        )
        self.assertEqual(v_nc_ok, "pass")

        # 4. Review rejects generic placeholder reviewer, missing digest binding, mismatched digest, open blocker
        cur_diff = _compute_target_diff_sha256(repo, task)
        generic_rev = store.put(
            task_id=tid,
            kind="artifact",
            name="gen-rev.json",
            data=json.dumps(
                {
                    "author": "alice",
                    "reviewer": "independent-review",
                    "diff_sha256": cur_diff,
                    "findings": [],
                    "decision": "approve",
                }
            ),
        )["ref"]
        v_gen, r_gen = validate_stage_quality(repo, task, stages["lifecycle:review"], [generic_rev])
        self.assertEqual(v_gen, "fail")
        self.assertIn("generic_placeholder_reviewer_forbidden", r_gen)

        no_dig_rev = store.put(
            task_id=tid,
            kind="artifact",
            name="nodig-rev.json",
            data=json.dumps({"author": "alice", "findings": []}),
        )["ref"]
        v_nodig, r_nodig = validate_stage_quality(
            repo,
            task,
            stages["lifecycle:review"],
            [no_dig_rev],
            review_identity={
                "author": "alice",
                "reviewer": "bob",
                "authority": "maintainer",
                "decision": "approve",
                "signature": {
                    "alg": "hmac-sha256",
                    "key_env": "INDRALOOM_REVIEW_SIGNING_KEY",
                    "value": "0" * 64,
                },
            },
        )
        self.assertEqual(v_nodig, "fail")
        self.assertIn("missing_review_binding_fields", r_nodig)

        wrong_dig_rev = store.put(
            task_id=tid,
            kind="artifact",
            name="wrongdig-rev.json",
            data=json.dumps({"author": "alice", "findings": []}),
        )["ref"]
        bad_dig_approval = sign_review_approval(
            repo,
            tid,
            stage="lifecycle:review",
            artifact=wrong_dig_rev,
            reviewer="bob",
            authority="maintainer",
            decision="approve",
        )
        bad_dig_approval["target_digest"] = "f" * 64
        bad_dig_approval["diff_sha256"] = "f" * 64
        v_wdig, r_wdig = validate_stage_quality(
            repo,
            task,
            stages["lifecycle:review"],
            [wrong_dig_rev],
            review_identity=bad_dig_approval,
        )
        self.assertEqual(v_wdig, "stale")
        self.assertIn("review_diff_digest_mismatch", r_wdig)

        open_blocker_rev = store.put(
            task_id=tid,
            kind="artifact",
            name="openblock-rev.json",
            data=json.dumps(
                {
                    "author": "alice",
                    "reviewer": "bob",
                    "diff_sha256": cur_diff,
                    "findings": [{"id": "F1", "severity": "blocking", "disposition": "open"}],
                    "decision": "approve",
                }
            ),
        )["ref"]
        v_ob, r_ob = validate_stage_quality(repo, task, stages["lifecycle:review"], [open_blocker_rev])
        self.assertEqual(v_ob, "fail")
        self.assertIn("open_blocking_review_finding", r_ob)

        # Valid signed independent review passes
        good_rev = store.put(
            task_id=tid,
            kind="artifact",
            name="good-rev.json",
            data=json.dumps(
                {
                    "author": "alice",
                    "diff_sha256": cur_diff,
                    "findings": [{"id": "F1", "severity": "minor", "disposition": "resolved"}],
                }
            ),
        )["ref"]
        good_rev_sig = sign_review_approval(
            repo,
            tid,
            stage="lifecycle:review",
            artifact=good_rev,
            reviewer="bob",
            authority="maintainer",
            decision="approve",
            findings=[{"id": "F1", "severity": "minor", "disposition": "resolved"}],
        )
        v_rev_ok, _ = validate_stage_quality(
            repo,
            task,
            stages["lifecycle:review"],
            [good_rev],
            review_identity=good_rev_sig,
        )
        self.assertEqual(v_rev_ok, "pass")

        # 5. Verify rejects wrong task_id / intent mismatch; release:post_verify is NOT verify role
        rel_task = start_task(repo, intent="Release v2.3", deliverable="release_ready", actor="alice")
        rel_stages = {st["id"]: st for st in rel_task["route"]["stages"]}
        self.assertEqual(_stage_role(rel_stages["release:post_verify"]), "code_review")

        rep = core_run(repo, task_id=rel_task["task_id"], task=rel_task["intent"])
        with self.assertRaisesRegex(ValueError, "belongs to task"):
            validate_stage_quality(repo, task, stages["lifecycle:verify"], [rep["report_ref"]])

        raw_rep = json.loads(
            (Path(ExternalArtifactStore(repo).resolve(rep["report_ref"])[0])).read_text(encoding="utf-8")
        )
        wrong_tid_rep = dict(raw_rep)
        wrong_tid_rep["task_id"] = rel_task["task_id"]
        wrong_tid_ref = store.put(
            task_id=tid, kind="report", name="wrong-tid-rep.json", data=json.dumps(wrong_tid_rep)
        )["ref"]
        v_wrong_tid, r_wrong_tid = validate_stage_quality(
            repo, task, stages["lifecycle:verify"], [wrong_tid_ref]
        )
        self.assertEqual(v_wrong_tid, "fail")
        self.assertIn("cross_task_artifact_reuse_forbidden", r_wrong_tid)

        bad_intent_rep = dict(raw_rep)
        bad_intent_rep["task_id"] = tid
        bad_intent_rep["plan"] = {**raw_rep["plan"], "task": "Unrelated other intent"}
        bad_intent_ref = store.put(
            task_id=tid, kind="report", name="bad-intent-rep.json", data=json.dumps(bad_intent_rep)
        )["ref"]
        v_bad_int, r_bad_int = validate_stage_quality(
            repo, task, stages["lifecycle:verify"], [bad_intent_ref]
        )
        self.assertEqual(v_bad_int, "fail")
        self.assertIn("verify_report_intent_mismatch", r_bad_int)

    def test_finish_task_cache_never_grants_release_on_patch_ready_and_audit_rejects_tamper(self) -> None:
        repo = make_v1_v2_green_repo(self.base, "fin-repo")
        t = start_task(repo, intent="Fix fee bug in app.py", deliverable="patch_ready", actor="alice")
        tid = t["task_id"]
        store = ExternalArtifactStore(repo)

        # Complete bugfix stages properly
        repro_ref = store.put(
            task_id=tid,
            kind="artifact",
            name="repro.json",
            data=json.dumps({"sources": ["app.py", "test_app.py"], "scope": "compute_fee negative guard"}),
        )["ref"]
        submit_checkpoint(repo, tid, stage="bugfix:reproduce", artifact=repro_ref, actor="alice")

        (repo / "app.py").write_text(
            "def compute_fee(amount: int) -> int:\n    return 0 if amount <= 0 else amount // 20\n",
            encoding="utf-8",
        )
        fix_ref = store.put(
            task_id=tid,
            kind="artifact",
            name="fix.json",
            data=json.dumps({"modified_files": ["app.py"], "summary": "Explicit <= 0 guard"}),
        )["ref"]
        submit_checkpoint(repo, tid, stage="bugfix:fix", artifact=fix_ref, actor="alice")

        rep = core_run(repo, task_id=tid, task=t["intent"])
        submit_checkpoint(repo, tid, stage="bugfix:verify", artifact=rep["report_ref"], actor="alice")

        fin_patch = finish_task(repo, tid, issuer="issuer.alpha")
        self.assertEqual(fin_patch["status"], "pass")
        self.assertEqual(fin_patch["completion"], "granted")
        self.assertEqual(fin_patch["release_authorization"], "not_requested")

        # Critical H03 check: calling finish_task(..., release_requested=True) MUST NOT reuse patch_ready receipt!
        fin_rel = finish_task(repo, tid, release_requested=True, issuer="issuer.alpha")
        self.assertEqual(fin_rel["exit_code"], 2)
        self.assertNotEqual(fin_rel["completion"], "granted")
        self.assertIn(fin_rel["release_authorization"], ("denied", "inconclusive"))
        self.assertIsNone(fin_rel["receipt_ref"])

        # Audit with expected_task_id=None resolves safely inside store/project and rejects arbitrary path
        aud_ok = audit_completion_receipt(repo, fin_patch["receipt_ref"], expected_task_id=None)
        self.assertEqual(aud_ok["status"], "pass")

        outside_file = self.base / "outside_receipt.json"
        outside_file.write_text(json.dumps(fin_patch["receipt"]), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "escapes task storage"):
            audit_completion_receipt(repo, str(outside_file), expected_task_id=None)

        # Reject signer swap
        with self.assertRaisesRegex(ValueError, "signer swap"):
            audit_completion_receipt(repo, fin_patch["receipt_ref"], expected_issuer="issuer.evil")

        # Reject cross-task replay
        t2 = start_task(repo, intent="Fix typo in README", actor="alice")
        with self.assertRaises(ValueError):
            audit_completion_receipt(repo, fin_patch["receipt_ref"], expected_task_id=t2["task_id"])

        # Reject stale receipt after source change
        (repo / "app.py").write_text(
            "def compute_fee(amount: int) -> int:\n    return 0 if amount <= 0 else amount // 10\n",
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ValueError, "stale"):
            audit_completion_receipt(repo, fin_patch["receipt_ref"])

    def test_hooks_stop_enforce_no_task_precommit_readonly_prepush_and_antigravity(self) -> None:
        # 1. Stop hook in local-enforce with green tests but NO active task MUST block (exit 2)
        repo = make_v1_v2_green_repo(self.base, "hook-repo", v2=False)
        set_external_enforcement(repo, "local-enforce")
        rep = core_run(repo)
        self.assertEqual(rep["decision"]["status"], "pass")

        stop_notask = hook_run(repo, "stop")
        self.assertEqual(stop_notask["status"], "inconclusive")
        self.assertEqual(stop_notask["action"], "block")
        self.assertFalse(stop_notask["completion_allowed"])
        self.assertEqual(stop_notask["exit_code"], 2)
        self.assertEqual(stop_notask["next"], ['indraloom task start --intent "..."'])

        # Actor mismatch refuses auto-bind; multiple active tasks refuse auto-bind
        t_alice = start_task(repo, intent="Explain compute_fee", actor="alice")
        stop_other_actor = hook_run(repo, "stop", actor="bob")
        self.assertEqual(stop_other_actor["action"], "block")
        self.assertFalse(stop_other_actor["completion_allowed"])

        # Read-only task allows clean turn end with completion_allowed=False
        stop_ro = hook_run(repo, "stop", task_id=t_alice["task_id"])
        self.assertEqual(stop_ro["action"], "allow")
        self.assertFalse(stop_ro["completion_allowed"])
        self.assertTrue(stop_ro["can_end_turn"])

        # Cancelled task allows clean turn end with completion_allowed=False
        cancel_task(repo, t_alice["task_id"], reason="done reading")
        stop_canc = hook_run(repo, "stop", task_id=t_alice["task_id"])
        self.assertEqual(stop_canc["action"], "allow")
        self.assertFalse(stop_canc["completion_allowed"])
        self.assertTrue(stop_canc["can_end_turn"])

        # Blocked/awaiting_user task allows clean turn end
        t_work = start_task(repo, intent="Fix fee edge case in app.py", actor="alice")
        raise_question(
            repo,
            t_work["task_id"],
            stage="bugfix:fix",
            decision_key="fee_floor",
            problem="Negative amount handling unclear",
            evidence_refs=["app.py"],
            unknown="Clamp to zero or raise error?",
            options=[{"id": "clamp", "label": "Clamp", "tradeoff": "Safe"}],
            recommendation="clamp",
            recommendation_reason="Consistent",
            severity="blocking",
            blocked_nodes=["bugfix:fix"],
        )
        stop_wait = hook_run(repo, "stop", task_id=t_work["task_id"])
        self.assertEqual(stop_wait["action"], "allow")
        self.assertFalse(stop_wait["completion_allowed"])
        self.assertTrue(stop_wait["can_end_turn"])

        # 2. Pre-commit MUST leave ZERO new objects in .git/objects (never calls git write-tree)
        (repo / "app.py").write_text(
            "def compute_fee(amount: int) -> int:\n    return max(0, amount // 20)\n",
            encoding="utf-8",
        )
        subprocess.run(["git", "add", "app.py"], cwd=repo, check=True, capture_output=True)
        before_objs = self._git_object_count(repo)
        pc_res = hook_run(repo, "pre-commit")
        after_objs = self._git_object_count(repo)
        self.assertEqual(pc_res["status"], "pass", pc_res)
        self.assertEqual(before_objs, after_objs, "pre-commit must not create new objects in .git/objects")

        # 3. Pre-push supports target_refs / pushed tuples without forcing release gate on WIP branch
        head_oid = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True
        ).stdout.strip()
        pp_res = hook_run(
            repo,
            "pre-push",
            target_refs=[("refs/heads/wip/fee", head_oid, "refs/heads/wip/fee", "0" * 40)],
        )
        self.assertEqual(pp_res["status"], "pass", pp_res)
        self.assertEqual(pp_res["ref_policy"], "wip")

        # 4. Antigravity Stop hook max_continuations contract
        ag_cap = hook_stop_antigravity(repo, {"executionNum": 2}, max_continuations=2)
        self.assertEqual(
            ag_cap,
            {"decision": "allow", "completion_allowed": False, "max_continuations_reached": True},
        )

        # Blank repo sanity check
        blank = make_blank_repo(self.base, "blank-repo")
        set_external_enforcement(blank, "local-enforce")
        blank_stop = hook_run(blank, "stop")
        self.assertEqual(blank_stop["exit_code"], 2)
        self.assertEqual(blank_stop["action"], "block")
        _ = core_digest(dict(_inputs(blank)))


if __name__ == "__main__":
    unittest.main()
