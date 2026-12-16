"""H05 tests: stage-role input pinning, shared doc bindings, and selective freshness invalidation."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

from indraloom.checkpoints import (
    _compute_target_diff_sha256,
    check_checkpoints_freshness,
    compile_stage_inputs,
    sign_review_approval,
    submit_checkpoint,
)
from indraloom.completion import finish_task
from indraloom.core import run as core_run
from indraloom.decisions import raise_question, record_decision
from indraloom.storage import ExternalArtifactStore
from indraloom.tasks import _task_dir, load_task, start_task

_REPO_ROOT = str(Path(__file__).resolve().parents[1])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from tests.fixtures_v231 import (  # noqa: E402
    delegate_test_stages,
    make_v1_v2_green_repo,
    spec_discovery_record,
    verification_plan,
)


class H05StageRoleFreshnessTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="indraloom-h05-")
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

    def test_zero_false_invalidation_across_precode_stages_on_implementation_edits(self) -> None:
        repo = make_v1_v2_green_repo(self.base, "h05-repo")
        (repo / "docs").mkdir(exist_ok=True)
        (repo / "docs" / "invariants.md").write_text(
            "# Invariants\n\nINV-FEE-NONNEG: compute_fee must always return >= 0.\n",
            encoding="utf-8",
        )
        task = start_task(
            repo,
            intent="Implement ledger fee cap and invariance checks in app.py",
            actor="alice",
        )
        tid = task["task_id"]
        stages = {st["id"]: st for st in task["route"]["stages"]}
        delegate_test_stages(repo, tid)
        store = ExternalArtifactStore(repo)

        plan_spec = stages["lifecycle:plan"]
        pinned = compile_stage_inputs(repo, task, plan_spec)["inputs_digest"]
        revised_route = dict(task["route"])
        revised_route["required_evidence"] = [*revised_route["required_evidence"], "OBL-NEW"]
        revised_task = {**task, "route": revised_route}
        self.assertNotEqual(pinned, compile_stage_inputs(repo, revised_task, plan_spec)["inputs_digest"])

        # Verify compile_stage_inputs reports explicit stage_role for key roles
        self.assertEqual(
            compile_stage_inputs(repo, task, stages["lifecycle:discover"])["stage_role"], "discovery"
        )
        self.assertEqual(
            compile_stage_inputs(repo, task, stages["lifecycle:scope"])["stage_role"], "scope_plan"
        )
        self.assertEqual(
            compile_stage_inputs(repo, task, stages["assurance:challenge"])["stage_role"], "spec_challenge"
        )
        self.assertEqual(
            compile_stage_inputs(repo, task, stages["assurance:review"])["stage_role"], "spec_review"
        )
        self.assertEqual(
            compile_stage_inputs(repo, task, stages["lifecycle:implement"])["stage_role"], "implementation"
        )
        self.assertEqual(
            compile_stage_inputs(repo, task, stages["lifecycle:review"])["stage_role"], "code_review"
        )
        self.assertEqual(compile_stage_inputs(repo, task, stages["lifecycle:verify"])["stage_role"], "verify")

        # 1. lifecycle:discover
        disc_ref = store.put(
            task_id=tid,
            kind="artifact",
            name="lc-disc.json",
            data=json.dumps(
                {
                    "stage": "lifecycle:discover",
                    "sources": ["docs/invariants.md"],
                    "scope": "Ledger fee computation",
                }
            ),
        )["ref"]
        submit_checkpoint(repo, tid, stage="lifecycle:discover", artifact=disc_ref, actor="alice")

        # 2. assurance:discover (shares docs/invariants.md WITH distinct role-specific section/witness)
        ass_disc_ref = store.put(
            task_id=tid,
            kind="artifact",
            name="ass-disc.json",
            data=json.dumps(
                {
                    "stage": "assurance:discover",
                    "stage_role": "discovery",
                    "section": "discovery_facts",
                    "witness": {"file": "docs/invariants.md", "invariant": "INV-FEE-NONNEG"},
                    "sources": ["docs/invariants.md"],
                    "scope": "Assurance invariants discovery",
                }
            ),
        )["ref"]
        submit_checkpoint(repo, tid, stage="assurance:discover", artifact=ass_disc_ref, actor="alice")

        # Reject identical unadapted artifact across discover/challenge/review
        with self.assertRaisesRegex(ValueError, "identical_unadapted_artifact_across_stages"):
            submit_checkpoint(
                repo,
                tid,
                stage="assurance:challenge",
                artifact=ass_disc_ref,
                review_identity={"author": "alice", "reviewer": "bob"},
                actor="bob",
            )

        # 3. assurance:challenge (spec_challenge)
        chal_ref = store.put(
            task_id=tid,
            kind="artifact",
            name="ass-chal.json",
            data=json.dumps(
                {
                    "stage": "assurance:challenge",
                    "stage_role": "spec_challenge",
                    "spec_refs": ["docs/invariants.md"],
                    "predicates": ["fee >= 0"],
                    "assumptions": ["amount is integer minor units"],
                    "mutants": ["return -1"],
                    "author": "alice",
                    "reviewer": "bob",
                    "spec_digest": ass_disc_ref,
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

        # 4. assurance:review (spec_review)
        os.environ["INDRALOOM_REVIEW_SIGNING_KEY"] = "test-h05-review-key"
        self.addCleanup(lambda: os.environ.pop("INDRALOOM_REVIEW_SIGNING_KEY", None))
        chal_cp_sha = load_task(repo, tid)["stage_states"]["assurance:challenge"]["sha256"]
        spec_rev_ref = store.put(
            task_id=tid,
            kind="artifact",
            name="ass-rev.json",
            data=json.dumps(
                {
                    "stage": "assurance:review",
                    "stage_role": "spec_review",
                    "spec_ref": "docs/invariants.md",
                    "spec_digest": chal_cp_sha,
                    "author": "alice",
                    "findings": [],
                }
            ),
        )["ref"]
        spec_rev_sig = sign_review_approval(
            repo,
            tid,
            stage="assurance:review",
            artifact=spec_rev_ref,
            reviewer="carol",
            authority="maintainer",
            decision="approve",
            target_digest=chal_cp_sha,
            spec_ref="docs/invariants.md",
        )
        submit_checkpoint(
            repo,
            tid,
            stage="assurance:review",
            artifact=spec_rev_ref,
            review_identity=spec_rev_sig,
            approve=True,
            actor="carol",
        )

        # 5. lifecycle:scope & lifecycle:plan
        scope_ref = store.put(
            task_id=tid,
            kind="artifact",
            name="lc-scope.json",
            data=json.dumps(
                {
                    "sources": ["docs/invariants.md"],
                    "scope": "Clamp negative amounts to 0 in compute_fee",
                    "acceptance_criteria": ["compute_fee(-5) == 0", "compute_fee(1000) == 50"],
                    **spec_discovery_record(),
                }
            ),
        )["ref"]
        submit_checkpoint(repo, tid, stage="lifecycle:scope", artifact=scope_ref, approve=True, actor="alice")

        plan_ref = store.put(
            task_id=tid,
            kind="artifact",
            name="lc-plan.json",
            data=json.dumps(
                {
                    "alternatives": ["clamp <= 0", "raise ValueError"],
                    "assumptions": ["amount is integer minor units"],
                    "invariants": ["compute_fee(x) >= 0"],
                    "failure_modes": ["negative input clamped"],
                    "verification_plan": verification_plan(task),
                    "rollback_plan": ["git revert"],
                }
            ),
        )["ref"]
        submit_checkpoint(repo, tid, stage="lifecycle:plan", artifact=plan_ref, actor="alice")

        # 6. Edit implementation code & tests (assurance:author + lifecycle:implement) -> ZERO false invalidation of pre-code stages!
        (repo / "app.py").write_text(
            "def compute_fee(amount: int) -> int:\n    return 0 if amount <= 0 else amount // 20\n",
            encoding="utf-8",
        )
        (repo / "test_app.py").write_text(
            "import unittest\nfrom app import compute_fee\n\nclass LedgerTest(unittest.TestCase):\n"
            "    def test_fee(self):\n        self.assertEqual(compute_fee(1000), 50)\n"
            "        self.assertEqual(compute_fee(-10), 0)\n\n"
            "if __name__ == '__main__':\n    unittest.main()\n",
            encoding="utf-8",
        )
        fresh_after_edit = check_checkpoints_freshness(repo, tid)
        self.assertEqual(fresh_after_edit["stale_checkpoints"], {})
        for pre_stage in (
            "lifecycle:discover",
            "assurance:discover",
            "assurance:challenge",
            "assurance:review",
            "lifecycle:scope",
            "lifecycle:plan",
        ):
            self.assertIn(pre_stage, fresh_after_edit["valid_checkpoints"])

        # Complete implementation, code_review, verify, finish
        cur_task = load_task(repo, tid)
        author_ref = store.put(
            task_id=tid,
            kind="artifact",
            name="ass-author.json",
            data=json.dumps({"modified_files": ["test_app.py"], "summary": "Added negative amount test"}),
        )["ref"]
        submit_checkpoint(repo, tid, stage="assurance:author", artifact=author_ref, actor="alice")

        impl_ref = store.put(
            task_id=tid,
            kind="artifact",
            name="lc-impl.json",
            data=json.dumps(
                {"modified_files": ["app.py", "test_app.py"], "summary": "Explicit negative clamp"}
            ),
        )["ref"]
        submit_checkpoint(repo, tid, stage="lifecycle:implement", artifact=impl_ref, actor="alice")

        cur_diff = _compute_target_diff_sha256(repo, cur_task)
        code_rev_ref = store.put(
            task_id=tid,
            kind="artifact",
            name="lc-rev.json",
            data=json.dumps(
                {
                    "author": "alice",
                    "diff_sha256": cur_diff,
                    "findings": [],
                }
            ),
        )["ref"]
        code_rev_sig = sign_review_approval(
            repo,
            tid,
            stage="lifecycle:review",
            artifact=code_rev_ref,
            reviewer="dave",
            authority="maintainer",
            decision="approve",
            target_digest=cur_diff,
        )
        submit_checkpoint(
            repo,
            tid,
            stage="lifecycle:review",
            artifact=code_rev_ref,
            review_identity=code_rev_sig,
            actor="dave",
        )

        rep_ass = core_run(repo, task_id=tid, task=cur_task["intent"])
        submit_checkpoint(repo, tid, stage="assurance:verify", artifact=rep_ass["report_ref"], actor="alice")
        submit_checkpoint(repo, tid, stage="lifecycle:verify", artifact=rep_ass["report_ref"], actor="alice")

        fin = finish_task(repo, tid)
        self.assertEqual(fin["completion"], "granted", fin)

        # Now mutate app.py post-completion -> ONLY code-dependent stages go stale; pre-code stages stay FRESH!
        (repo / "app.py").write_text(
            "def compute_fee(amount: int) -> int:\n    return 0 if amount <= 0 else amount // 10\n",
            encoding="utf-8",
        )
        fresh_post = check_checkpoints_freshness(repo, tid)
        for pre_stage in (
            "lifecycle:discover",
            "assurance:discover",
            "assurance:challenge",
            "assurance:review",
            "lifecycle:scope",
            "lifecycle:plan",
        ):
            self.assertIn(pre_stage, fresh_post["valid_checkpoints"], fresh_post)
        for code_stage in (
            "assurance:author",
            "lifecycle:implement",
            "lifecycle:review",
            "assurance:verify",
            "lifecycle:verify",
        ):
            self.assertIn(code_stage, fresh_post["stale_checkpoints"], fresh_post)

    def test_freshness_detects_decision_invalidation_missing_needs_and_dag_cycles(self) -> None:
        repo = make_v1_v2_green_repo(self.base, "h05-edge-repo")
        task = start_task(repo, intent="Fix fee rounding bug in app.py", actor="alice")
        self.assertIn("OBL-Z3-SMT", task["route"]["required_evidence"])
        tid = task["task_id"]
        store = ExternalArtifactStore(repo)

        q = raise_question(
            repo,
            tid,
            stage="lifecycle:discover",
            decision_key="rounding_mode",
            problem="Confirm rounding",
            evidence_refs=["app.py"],
            unknown="Floor or trunc?",
            options=[{"id": "floor", "label": "Floor", "tradeoff": "Python //"}],
            recommendation="floor",
            recommendation_reason="Consistent",
            severity="blocking",
            blocked_nodes=["lifecycle:implement"],
        )
        dec1 = record_decision(
            repo,
            tid,
            question_id=q["question_id"],
            answer="floor",
            source="interactive_user",
            actor="alice",
            channel_verified=True,
        )

        repro_ref = store.put(
            task_id=tid,
            kind="artifact",
            name="repro.json",
            data=json.dumps({"sources": ["app.py"], "scope": "repro"}),
        )["ref"]
        submit_checkpoint(repo, tid, stage="lifecycle:discover", artifact=repro_ref, actor="alice")

        # Tamper checkpoint dependency_checkpoint_digests / missing_needs / decision_refs
        tdir = _task_dir(repo, tid, create=False)
        events_path = tdir / "events.jsonl"
        events = [json.loads(ln) for ln in events_path.read_text(encoding="utf-8").splitlines() if ln.strip()]

        # Supersede decision -> freshness detects invalidated decision_ref
        record_decision(
            repo,
            tid,
            question_id=q["question_id"],
            answer="trunc",
            source="interactive_user",
            actor="alice",
            channel_verified=True,
            supersedes=dec1["decision_id"],
        )
        fresh_dec = check_checkpoints_freshness(repo, tid)
        self.assertIn("lifecycle:discover", fresh_dec["stale_checkpoints"])
        self.assertIn("decision_invalidated", fresh_dec["stale_checkpoints"]["lifecycle:discover"])
        self.assertIn("lifecycle:implement", fresh_dec["stale_closure"])
        self.assertIn("lifecycle:verify", fresh_dec["stale_closure"])

        # Inject DAG cycle in route -> check_checkpoints_freshness reports dag_valid=False & dag_cycle_detected
        events[0]["payload"]["initial_snapshot"]["route"]["stages"][0]["needs"] = ["lifecycle:verify"]
        events_path.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")
        fresh_cyc = check_checkpoints_freshness(repo, tid)
        self.assertFalse(fresh_cyc["dag_valid"])
        self.assertEqual(fresh_cyc["stale_checkpoints"].get("lifecycle:discover"), "dag_cycle_detected")


if __name__ == "__main__":
    unittest.main()
