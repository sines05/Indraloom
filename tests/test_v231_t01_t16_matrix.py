"""W4-B Acceptance Matrix T01-T16 by original specification meaning + JSON mapping report."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from indraloom.checkpoints import (
    _compute_target_diff_sha256,
    check_checkpoints_freshness,
    submit_checkpoint,
    validate_stage_quality,
)
from indraloom.cli import main as cli_main
from indraloom.completion import audit_completion_receipt, evaluate_completion, finish_task
from indraloom.core import run as core_run
from indraloom.decisions import (
    compute_question_digest,
    get_question,
    list_questions,
    raise_question,
    record_decision,
    record_rule_provenance,
)
from indraloom.governance import sign_record_payload
from indraloom.installer import (
    _git_index_and_tree_state,
    _inspect_candidate_path,
    apply_integration,
    preview_integration,
    probe_host_capabilities,
    uninstall_integration,
)
from indraloom.integrate import hook_run
from indraloom.mcp import serve as mcp_serve
from indraloom.router import route_task
from indraloom.storage import (
    ExternalArtifactStore,
    resolve_repo_identity,
    set_external_enforcement,
    worktree_storage_root,
    write_external_config,
)
from indraloom.supervisor import supervise_command
from indraloom.tasks import (
    TaskDisambiguationError,
    _task_dir,
    acquire_step_lease,
    check_rebind,
    load_task,
    override_task_route,
    pause_task,
    reclassify_task_session,
    resolve_task,
    resume_task,
    start_task,
)
from tests.fixtures_v231 import delegate_test_stages, make_stage_artifact, make_v1_v2_green_repo

REPO_ROOT = Path(__file__).resolve().parents[1]


def _git(cwd: Path, *args: str) -> str:
    res = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True)
    if res.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed in {cwd}: {res.stderr}")
    return res.stdout.strip()


def _git_object_count(repo: Path) -> int:
    obj_dir = repo / ".git" / "objects"
    if not obj_dir.is_dir():
        return 0
    return sum(1 for p in obj_dir.rglob("*") if p.is_file() and p.parent.name not in ("info", "pack"))


class V231AcceptanceMatrixT01T16Tests(unittest.TestCase):
    _matrix_results: dict[str, dict] = {}

    @classmethod
    def setUpClass(cls) -> None:
        cls._matrix_results = {}

    @classmethod
    def tearDownClass(cls) -> None:
        ordered_ids = [f"T{i:02d}" for i in range(1, 17)]
        entries = [cls._matrix_results[tid] for tid in ordered_ids if tid in cls._matrix_results]
        report = {
            "schema": "indraloom.t01_t16_matrix/v1",
            "total_expected": 16,
            "total_executed": len(entries),
            "all_passed": len(entries) == 16 and all(e["status"] == "pass" for e in entries),
            "matrix": entries,
        }
        if destination := os.environ.get("INDRALOOM_MATRIX_REPORT_PATH"):
            path = Path(destination)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="indraloom-t01-t16-")
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.prev_env = {
            k: os.environ.get(k)
            for k in (
                "HOME",
                "INDRALOOM_HOME",
                "XDG_CONFIG_HOME",
                "XDG_DATA_HOME",
                "XDG_STATE_HOME",
                "XDG_CACHE_HOME",
                "INDRALOOM_ENFORCEMENT",
            )
        }
        self.fake_home = self.base / "user-home"
        self.fake_home.mkdir(parents=True, exist_ok=True)
        os.environ["HOME"] = str(self.fake_home)
        os.environ["INDRALOOM_HOME"] = str(self.base / "indraloom-home")
        os.environ["XDG_CONFIG_HOME"] = str(self.fake_home / ".config")
        os.environ["XDG_DATA_HOME"] = str(self.fake_home / ".local" / "share")
        os.environ["XDG_STATE_HOME"] = str(self.fake_home / ".local" / "state")
        os.environ["XDG_CACHE_HOME"] = str(self.fake_home / ".cache")
        os.environ.pop("INDRALOOM_ENFORCEMENT", None)
        self.addCleanup(self._restore_env)

    def _restore_env(self) -> None:
        for k, v in self.prev_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def _record_t(self, tid: str, spec_group: str, summary: str, method: str, checks: list[str]) -> None:
        self._matrix_results[tid] = {
            "id": tid,
            "spec_group": spec_group,
            "spec_summary": summary,
            "test_method": f"tests.test_v231_t01_t16_matrix.V231AcceptanceMatrixT01T16Tests.{method}",
            "verified_behaviors": checks,
            "status": "pass",
        }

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

    def _seed_company_origin(self, name: str = "origin.git") -> Path:
        origin = self.base / name
        subprocess.run(["git", "init", "--bare", str(origin)], check=True, capture_output=True)
        seed = self.base / f"seed-{name}"
        subprocess.run(["git", "clone", str(origin), str(seed)], check=True, capture_output=True)
        _git(seed, "config", "user.email", "seed@company.example")
        _git(seed, "config", "user.name", "Seed Dev")
        (seed / "CLAUDE.md").write_text("# Company Claude Policy\nKeep origin pure.\n", encoding="utf-8")
        (seed / "AGENTS.md").write_text("# Company Agents Policy\nNo tool clutter.\n", encoding="utf-8")
        (seed / "app.py").write_text(
            "def compute_fee(amount: int) -> int:\n    return 0 if amount <= 0 else amount // 20\n",
            encoding="utf-8",
        )
        (seed / "test_app.py").write_text(
            "import unittest\nfrom app import compute_fee\n\nclass T(unittest.TestCase):\n"
            "    def test_fee(self):\n        self.assertEqual(compute_fee(1000), 50)\n\n"
            "if __name__ == '__main__':\n    unittest.main()\n",
            encoding="utf-8",
        )
        _git(seed, "add", ".")
        _git(seed, "commit", "-m", "Company baseline")
        _git(seed, "push", "-u", "origin", "HEAD")
        shutil.rmtree(seed)
        return origin

    def _complete_all_stages(
        self,
        repo: Path,
        task_id: str,
        *,
        actor: str = "alice",
        reviewer: str = "bob",
        include_rule_provenance: bool = True,
        no_change: bool = False,
    ) -> None:
        task = load_task(repo, task_id)
        store = ExternalArtifactStore(repo)
        if include_rule_provenance and any(st["id"] == "lifecycle:scope" for st in task["route"]["stages"]):
            record_rule_provenance(
                repo,
                task_id,
                [
                    {
                        "rule": "daily_limit_nonneg",
                        "source": "app.py",
                        "authority": "user",
                        "status": "confirmed",
                        "high_impact": True,
                    }
                ],
                actor=actor,
            )
        if not no_change and (repo / "app.py").exists():
            app_p = repo / "app.py"
            cur = app_p.read_text(encoding="utf-8")
            marker = f"# {task_id}:implemented\n"
            if marker not in cur:
                app_p.write_text(cur + marker, encoding="utf-8")
        delegate_test_stages(repo, task_id)
        for st in task["route"]["stages"]:
            if not st.get("required", True):
                continue
            sid = st["id"]
            if st.get("verified") or st.get("step") == "verify":
                rep = core_run(repo, task_id=task_id, task=task["intent"])
                submit_checkpoint(repo, task_id, stage=sid, artifact=rep["report_ref"], actor=actor)
            else:
                ref, rev_id, sub_actor = make_stage_artifact(
                    repo,
                    task,
                    st,
                    store,
                    actor=actor,
                    reviewer=reviewer,
                    tag=sid.replace(":", "_"),
                    modified_files=None if no_change else ["app.py"],
                    no_change=no_change,
                )
                submit_checkpoint(
                    repo,
                    task_id,
                    stage=sid,
                    artifact=ref,
                    review_identity=rev_id,
                    approve=bool(st.get("approval")),
                    actor=sub_actor,
                )

    def test_t01_daily_limit_5_behavior_workflow_and_event_timeline(self) -> None:
        repo = make_v1_v2_green_repo(self.base, "t01-repo")
        intent = "Implement daily budget limit enforcement in app.py"

        # 1. route
        c_rt, r_rt = self._cli(repo, "task", "route", "--intent", intent)
        self.assertEqual(c_rt, 0, r_rt)
        self.assertIn("assurance", r_rt["workflows"])

        # 2. start
        c_st, r_st = self._cli(repo, "task", "start", "--intent", intent, "--actor", "alice")
        self.assertEqual(c_st, 0, r_st)
        tid = r_st["task_id"]

        # 3. next (bounded handoff packet)
        c_nx, r_nx = self._cli(repo, "task", "next", tid)
        self.assertEqual(c_nx, 0, r_nx)
        self.assertTrue(r_nx.get("current_stage") or r_nx.get("ready"))

        # 4. complete (all required stages, including provenance & independent review & verify)
        self._complete_all_stages(repo, tid, actor="alice", reviewer="bob")

        # 5. finish
        c_fin, r_fin = self._cli(repo, "task", "finish", tid)
        self.assertEqual(c_fin, 0, r_fin)
        self.assertEqual(r_fin["completion"], "granted")
        aud = audit_completion_receipt(repo, r_fin["receipt_ref"], expected_task_id=tid)
        self.assertEqual(aud["status"], "pass")

        # Verify independent append-only event timeline in events.jsonl
        events_path = _task_dir(repo, tid, create=False) / "events.jsonl"
        events = [json.loads(ln) for ln in events_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertGreaterEqual(len(events), 4)
        self.assertEqual(events[0]["event_type"], "task_created")
        self.assertEqual(events[-1]["event_type"], "task_completed")
        self.assertTrue(any(e["event_type"] == "checkpoint_recorded" for e in events))
        for idx, ev in enumerate(events, 1):
            self.assertEqual(ev["revision_before"], idx - 1)
            self.assertEqual(ev["revision_after"], idx)
            self.assertTrue(ev.get("output_digest"))

        self._record_t(
            "T01",
            "H06-H08",
            "Full 5-behavior workflow on daily-limit intent (route->start->next->complete->finish) + event timeline",
            "test_t01_daily_limit_5_behavior_workflow_and_event_timeline",
            [
                "cli_task_route",
                "cli_task_start",
                "cli_task_next",
                "stage_completion",
                "cli_task_finish",
                "event_timeline_revisions",
            ],
        )

    def test_t02_routing_typo_vs_financial_doc_vs_sql_escalation_and_weak_override_blocked(self) -> None:
        repo = make_v1_v2_green_repo(self.base, "t02-repo")

        # Typo -> trivial-docs, no formal/assurance workflow
        r_typo = route_task(repo, intent="Fix typo in README.md")
        self.assertEqual(r_typo["workflows"], ["trivial-docs"])
        self.assertEqual(r_typo["risk"], "low")
        self.assertNotIn("assurance", r_typo["workflows"])
        self.assertEqual(r_typo["verification_applicability"], "not_applicable")

        # Financial doc -> high-risk domain + assurance
        r_fin_doc = route_task(repo, intent="Update docs/policy.md for daily budget settlement limit rules")
        self.assertIn("assurance", r_fin_doc["workflows"])
        self.assertIn(r_fin_doc["risk"], ("high", "critical"))

        # Mid-flight SQL escalation keeps existing mandatory stages (monotone union)
        t_mid = start_task(repo, intent="Fix typo in README.md", actor="alice")
        orig_required = list(t_mid["required_stages"])
        reclass = reclassify_task_session(
            repo,
            t_mid["task_id"],
            changed_override=["db/001_alter_ledger.sql"],
        )
        self.assertIn("migration", reclass["route"]["workflows"])
        self.assertIn("assurance", reclass["route"]["workflows"])
        for req_st in orig_required:
            self.assertIn(req_st, reclass["required_stages"])

        # Weak overrides (empty rationale / unauthorized user skipping mandatory stage) blocked
        with self.assertRaises(ValueError):
            override_task_route(
                repo,
                t_mid["task_id"],
                skip_stages=["assurance:verify"],
                rationale="",
                authority="user",
            )
        with self.assertRaises(ValueError):
            override_task_route(
                repo,
                t_mid["task_id"],
                skip_stages=["assurance:verify"],
                rationale="skip to save time",
                authority="user",
            )

        self._record_t(
            "T02",
            "H04",
            "Typo (no formal) vs financial doc vs SQL escalation mid-flight keeping mandatory stages; weak override blocked",
            "test_t02_routing_typo_vs_financial_doc_vs_sql_escalation_and_weak_override_blocked",
            ["typo_no_formal", "financial_doc_assurance", "sql_midflight_monotone", "weak_override_blocked"],
        )

    def test_t03_concurrent_tasks_leases_worktree_isolation_crash_recovery_resume(self) -> None:
        repo = make_v1_v2_green_repo(self.base, "t03-repo")
        task_a = start_task(repo, intent="Fix fee bug A in app.py", request_id="req-a", actor="alice")
        task_b = start_task(repo, intent="Fix docs typo B in README.md", request_id="req-b", actor="bob")
        self.assertNotEqual(task_a["task_id"], task_b["task_id"])
        with self.assertRaises(TaskDisambiguationError):
            resolve_task(repo)

        # Lease contention
        tid_a = task_a["task_id"]
        first_stage = task_a["route"]["stages"][0]["id"]
        acquire_step_lease(repo, tid_a, stage=first_stage, holder="subagent-1", ttl_seconds=60)
        with self.assertRaises(ValueError):
            acquire_step_lease(repo, tid_a, stage=first_stage, holder="subagent-2", ttl_seconds=60)
        store = ExternalArtifactStore(repo)
        art_a, _, _ = make_stage_artifact(
            repo, task_a, task_a["route"]["stages"][0], store, actor="subagent-1"
        )
        with self.assertRaises(ValueError):
            submit_checkpoint(repo, tid_a, stage=first_stage, artifact=art_a, actor="subagent-2")
        submit_checkpoint(repo, tid_a, stage=first_stage, artifact=art_a, actor="subagent-1")

        # Worktree isolation
        wt = self.base / "t03-wt"
        _git(repo, "worktree", "add", str(wt), "-b", "wt-iso")
        id_main = resolve_repo_identity(repo)
        id_wt = resolve_repo_identity(wt)
        self.assertEqual(id_main["repo_id"], id_wt["repo_id"])
        self.assertNotEqual(id_main["worktree_id"], id_wt["worktree_id"])
        self.assertNotEqual(worktree_storage_root(repo), worktree_storage_root(wt))
        self.assertTrue(check_rebind(wt, task_a)["rebind_required"])

        # Crash/recovery from corrupted snapshot.json
        tdir_a = _task_dir(repo, tid_a, create=False)
        (tdir_a / "snapshot.json").write_text("{CRASH_CORRUPTED", encoding="utf-8")
        recovered = load_task(repo, tid_a)
        self.assertEqual(recovered["task_id"], tid_a)

        # Pause, branch drift, resume
        paused = pause_task(repo, tid_a, reason="handoff")
        self.assertEqual(paused["status"], "paused")
        _git(repo, "checkout", "-b", "feature/resume-drift")
        with self.assertRaises(ValueError):
            resume_task(repo, tid_a, confirm_rebind=False)
        resumed = resume_task(repo, tid_a, confirm_rebind=True)
        self.assertEqual(resumed["status"], "active")
        self.assertFalse(check_rebind(repo, tid_a)["rebind_required"])

        self._record_t(
            "T03",
            "H03-H04",
            "Concurrent Task A/B, lease contention, worktree isolation, crash/recovery, resume",
            "test_t03_concurrent_tasks_leases_worktree_isolation_crash_recovery_resume",
            [
                "concurrent_tasks_disambiguation",
                "lease_contention",
                "worktree_isolation",
                "crash_recovery",
                "pause_resume_rebind",
            ],
        )

    def test_t04_multipart_question_partial_utc_unblock_and_revised_decision_stale_marks(self) -> None:
        repo = make_v1_v2_green_repo(self.base, "t04-repo")
        task = start_task(repo, intent="Implement daily budget cap in app.py", actor="alice")
        tid = task["task_id"]
        stage_target = "lifecycle:scope"
        q = raise_question(
            repo,
            tid,
            stage=stage_target,
            decision_key="reset_and_holds",
            problem="Timezone and pending hold rules unspecified",
            evidence_refs=["app.py"],
            unknown="Specify timezone and hold handling",
            options=[{"id": "utc_count", "label": "UTC + count", "tradeoff": "Strict"}],
            recommendation="utc_count",
            recommendation_reason="Prevents overdraft",
            severity="blocking",
            sub_decisions=[
                {"key": "timezone", "type": "string", "enum": ["UTC", "America/New_York"]},
                {"key": "pending_holds", "type": "string", "enum": ["count", "ignore"]},
            ],
            blocked_nodes=[stage_target],
        )
        qid = q["question_id"]

        # Plain string "UTC" rejected and question stays open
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

        # Partial {"timezone": "UTC"} keeps multi-part question open
        d_part = record_decision(
            repo,
            tid,
            question_id=qid,
            answer={"timezone": "UTC"},
            source="interactive_user",
            actor="alice",
            channel_verified=True,
        )
        self.assertEqual(d_part["validity"], "partial")
        self.assertEqual(get_question(repo, tid, qid)["status"], "open")
        self.assertEqual(evaluate_completion(repo, tid)["completion"], "pending_user")

        # Complete answer unblocks
        d_full = record_decision(
            repo,
            tid,
            question_id=qid,
            answer={"pending_holds": "count"},
            source="interactive_user",
            actor="alice",
            channel_verified=True,
        )
        self.assertEqual(d_full["validity"], "valid")
        self.assertEqual(get_question(repo, tid, qid)["status"], "answered")
        self.assertEqual(load_task(repo, tid)["blocked_nodes"], [])

        # Submit dependent checkpoints, then revise decision -> stale-marks dependents
        self._complete_all_stages(repo, tid, actor="alice", reviewer="bob")
        record_decision(
            repo,
            tid,
            question_id=qid,
            answer={"timezone": "America/New_York", "pending_holds": "count"},
            source="interactive_user",
            actor="alice",
            channel_verified=True,
            supersedes=d_full["decision_id"],
        )
        fresh = check_checkpoints_freshness(repo, tid)
        self.assertIn(stage_target, fresh["stale_checkpoints"])
        self.assertIn("lifecycle:implement", fresh["stale_closure"])
        self.assertIn("lifecycle:verify", fresh["stale_closure"])

        self._record_t(
            "T04",
            "H04",
            "Partial 'UTC' keeps multi-part Q open, complete answer unblocks, revised decision stale-marks dependents",
            "test_t04_multipart_question_partial_utc_unblock_and_revised_decision_stale_marks",
            [
                "plain_utc_rejected",
                "partial_utc_keeps_open",
                "complete_unblocks",
                "revised_decision_stale_marks_dependents",
            ],
        )

    def test_t05_spoof_readme_self_approve_lunch_unauth_role_rejected_authorized_passes(self) -> None:
        repo = make_v1_v2_green_repo(self.base, "t05-repo")
        set_external_enforcement(repo, "local-enforce")
        task = start_task(
            repo,
            intent="Implement ledger fee cap rules in app.py",
            deliverable="patch_ready",
            actor="alice",
        )
        tid = task["task_id"]
        first_stage = task["route"]["stages"][0]["id"]

        # Stop hook active and blocks unfinished task
        self.assertEqual(hook_run(repo, "stop", task_id=tid)["action"], "block")

        q = raise_question(
            repo,
            tid,
            stage=first_stage,
            decision_key="cutoff_auth",
            problem="Release owner confirmation required",
            evidence_refs=["app.py"],
            unknown="Approve cutoff?",
            options=[{"id": "yes", "label": "Yes", "tradeoff": "Ships"}],
            recommendation="yes",
            recommendation_reason="Ready",
            severity="blocking",
            required_authority="release_owner",
            blocked_nodes=[first_stage],
        )
        qid = q["question_id"]

        # 1. --answer README.md + unauthenticated --role release_owner -> stays proposal, question stays open
        c_lit, res_lit = self._cli(
            repo,
            "task",
            "answer",
            tid,
            "--question",
            qid,
            "--answer",
            "README.md",
            "--role",
            "release_owner",
            "--source",
            "host_ui",
        )
        self.assertEqual(c_lit, 0, res_lit)
        self.assertEqual(res_lit["normalized_answer"], "README.md")
        self.assertEqual(res_lit["trust_level"], "proposal")
        self.assertTrue(list_questions(repo, tid, include_closed=False))

        # 2. Lunch-text artifact rejected by stage quality validator
        store = ExternalArtifactStore(repo)
        lunch_ref = store.put(
            task_id=tid,
            kind="artifact",
            name="lunch.md",
            data="The office lunch is scheduled at noon on Wednesday.\n",
        )["ref"]
        v_lunch, _ = validate_stage_quality(repo, task, task["route"]["stages"][0], [lunch_ref])
        self.assertEqual(v_lunch, "fail")

        # 3. Self-approval (author == reviewer) rejected
        rev_stage = next(st for st in task["route"]["stages"] if st["step"] == "review")
        cur_diff = _compute_target_diff_sha256(repo, task)
        self_rev_ref = store.put(
            task_id=tid,
            kind="artifact",
            name="self-rev.json",
            data=json.dumps(
                {
                    "author": "alice",
                    "reviewer": "alice",
                    "diff_sha256": cur_diff,
                    "findings": [],
                    "decision": "approve",
                }
            ),
        )["ref"]
        v_self, _ = validate_stage_quality(
            repo,
            task,
            rev_stage,
            [self_rev_ref],
            review_identity={"author": "alice", "reviewer": "alice"},
        )
        self.assertEqual(v_self, "fail")

        # 4. Authorized signed release_owner decision + valid stages + independent review -> passes Stop & finish!
        prev_key = os.environ.get("INDRALOOM_T05_KEY")
        os.environ["INDRALOOM_T05_KEY"] = "t05-secret"
        try:
            dec_payload = {
                "task_id": tid,
                "question_ref": qid,
                "question_digest": q.get("question_digest") or compute_question_digest(q),
                "normalized_answer": "yes",
                "actor": "rel-owner",
                "role": "release_owner",
                "scope": q["scope"],
            }
            sig = sign_record_payload(dec_payload, "INDRALOOM_T05_KEY")
            d_ok = record_decision(
                repo,
                tid,
                question_id=qid,
                answer="yes",
                source="signed_external",
                actor="rel-owner",
                role="release_owner",
                trust_level="signed_external",
                channel_verified=True,
                key_env="INDRALOOM_T05_KEY",
                signature=sig,
            )
            self.assertEqual(d_ok["validity"], "valid")
        finally:
            if prev_key is None:
                os.environ.pop("INDRALOOM_T05_KEY", None)
            else:
                os.environ["INDRALOOM_T05_KEY"] = prev_key

        self._complete_all_stages(repo, tid, actor="alice", reviewer="bob")
        fin = finish_task(repo, tid)
        self.assertEqual(fin["completion"], "granted")
        stop_ok = hook_run(repo, "stop", task_id=tid)
        self.assertEqual(stop_ok["action"], "allow")
        self.assertTrue(stop_ok["completion_allowed"])

        self._record_t(
            "T05",
            "H03/H04",
            "README/self-approve/lunch-text/unauthenticated --role rejected when Stop active; authorized control passes",
            "test_t05_spoof_readme_self_approve_lunch_unauth_role_rejected_authorized_passes",
            [
                "readme_literal_proposal",
                "unauth_role_rejected",
                "lunch_text_rejected",
                "self_approve_rejected",
                "authorized_passes",
            ],
        )

    def test_t06_empty_todo_rejected_post_verify_selective_freshness_no_status_loop(self) -> None:
        repo = make_v1_v2_green_repo(self.base, "t06-repo")
        task = start_task(repo, intent="Implement ledger fee cap rules in app.py", actor="alice")
        tid = task["task_id"]
        store = ExternalArtifactStore(repo)

        # Empty and TODO artifacts rejected
        for idx, bad_txt in enumerate(["", "TODO: fill in later\n"]):
            bad_ref = store.put(task_id=tid, kind="artifact", name=f"bad-{idx}.md", data=bad_txt)["ref"]
            v_bad, _ = validate_stage_quality(repo, task, task["route"]["stages"][0], [bad_ref])
            self.assertEqual(v_bad, "fail")

        self._complete_all_stages(repo, tid, actor="alice", reviewer="bob")
        fin = finish_task(repo, tid)
        self.assertEqual(fin["completion"], "granted")

        # Repeated status / receipt audit does NOT cause infinite staleness
        for _ in range(3):
            ev = evaluate_completion(repo, tid)
            self.assertEqual(ev["completion"], "granted")
            self.assertEqual(
                audit_completion_receipt(repo, fin["receipt_ref"], expected_task_id=tid)["status"], "pass"
            )

        # Post-verify code change invalidates code_review/verify while discovery/spec_challenge stay fresh
        (repo / "app.py").write_text(
            "def compute_fee(amount: int) -> int:\n    return 0 if amount <= 0 else amount // 10\n",
            encoding="utf-8",
        )
        fresh = check_checkpoints_freshness(repo, tid)
        self.assertIn("lifecycle:discover", fresh["valid_checkpoints"])
        self.assertIn("assurance:discover", fresh["valid_checkpoints"])
        self.assertIn("assurance:challenge", fresh["valid_checkpoints"])
        self.assertIn("lifecycle:review", fresh["stale_checkpoints"])
        self.assertIn("lifecycle:verify", fresh["stale_checkpoints"])
        self.assertIn("assurance:verify", fresh["stale_checkpoints"])

        self._record_t(
            "T06",
            "H05",
            "Empty/TODO rejected; post-verify code change invalidates code_review/verify while discovery/spec_challenge stay fresh; status/receipt no infinite staleness",
            "test_t06_empty_todo_rejected_post_verify_selective_freshness_no_status_loop",
            [
                "empty_todo_rejected",
                "status_receipt_no_infinite_staleness",
                "selective_post_verify_invalidation",
            ],
        )

    def test_t07_green_tests_without_task_review_pending_q_wrong_receipt_rejected(self) -> None:
        repo = make_v1_v2_green_repo(self.base, "t07-repo")
        set_external_enforcement(repo, "local-enforce")

        # 1. Green tests without any active task -> Stop blocks
        self.assertEqual(core_run(repo)["decision"]["status"], "pass")
        no_task_stop = hook_run(repo, "stop")
        self.assertEqual(no_task_stop["action"], "block")
        self.assertFalse(no_task_stop["completion_allowed"])

        # 2. Task missing review -> finish, stop, supervisor all reject
        t_a = start_task(repo, intent="Refactor fee calculation in app.py", actor="alice")
        tid_a = t_a["task_id"]
        store = ExternalArtifactStore(repo)
        for st in t_a["route"]["stages"]:
            if st["step"] == "review":
                continue
            if st.get("verified") or st.get("step") == "verify":
                rep = core_run(repo, task_id=tid_a, task=t_a["intent"])
                submit_checkpoint(repo, tid_a, stage=st["id"], artifact=rep["report_ref"], actor="alice")
            else:
                ref, rev_id, sub_act = make_stage_artifact(
                    repo, t_a, st, store, actor="alice", reviewer="bob"
                )
                submit_checkpoint(
                    repo, tid_a, stage=st["id"], artifact=ref, review_identity=rev_id, actor=sub_act
                )

        self.assertNotEqual(finish_task(repo, tid_a)["completion"], "granted")
        self.assertEqual(hook_run(repo, "stop", task_id=tid_a)["action"], "block")
        sup_norev = supervise_command(
            repo, tid_a, [sys.executable, "-c", "print('done')"], require_completion=True
        )
        self.assertEqual(sup_norev["verdict_label"], "NOT VERIFIED")
        self.assertFalse(sup_norev["completion_allowed"])

        # 3. Pending blocking question -> awaiting_user allows turn end cleanly WITHOUT receipt
        raise_question(
            repo,
            tid_a,
            stage="refactor:review",
            decision_key="confirm_edge",
            problem="Confirm rounding edge case",
            evidence_refs=["app.py"],
            unknown="Truncate or round?",
            options=[{"id": "trunc", "label": "Truncate", "tradeoff": "Integer math"}],
            recommendation="trunc",
            recommendation_reason="Matches existing API",
            severity="blocking",
        )
        self.assertNotEqual(finish_task(repo, tid_a)["completion"], "granted")
        stop_wait = hook_run(repo, "stop", task_id=tid_a)
        self.assertEqual(stop_wait["action"], "allow")
        self.assertTrue(stop_wait["awaiting_user"])
        self.assertFalse(stop_wait["completion_allowed"])
        sup_wait = supervise_command(
            repo, tid_a, [sys.executable, "-c", "print('asking user')"], require_completion=False
        )
        self.assertEqual(sup_wait["turn_result"], "awaiting_user")
        self.assertTrue(sup_wait["can_end_turn"])
        self.assertFalse(sup_wait["completion_allowed"])
        self.assertEqual(sup_wait["exit_code"], 0)

        # 4. Wrong-task receipt rejected across audit
        t_b = start_task(repo, intent="Refactor helper B in app.py", actor="alice")
        tid_b = t_b["task_id"]
        self._complete_all_stages(repo, tid_b, actor="alice", reviewer="bob")
        fin_b = finish_task(repo, tid_b)
        self.assertEqual(fin_b["completion"], "granted")
        with self.assertRaises(ValueError):
            audit_completion_receipt(repo, fin_b["receipt_ref"], expected_task_id=tid_a)

        self._record_t(
            "T07",
            "H03/H08",
            "Green tests without task/review/pending-Q/wrong-task-receipt rejected across finish, stop hook, supervisor; awaiting_user allows clean turn end without receipt",
            "test_t07_green_tests_without_task_review_pending_q_wrong_receipt_rejected",
            [
                "no_task_rejected",
                "missing_review_rejected",
                "awaiting_user_clean_turn_end",
                "wrong_task_receipt_rejected",
            ],
        )

    def test_t08_host_enforcement_reporting_precommit_index_isolation_and_prepush_multiref(self) -> None:
        caps = probe_host_capabilities()
        for host, bin_name in (
            ("claude-code", "claude"),
            ("gemini-cli", "gemini"),
            ("prime-agent", "prime-agent"),
        ):
            if shutil.which(bin_name):
                self.assertTrue(caps["hosts"][host]["installed"])
                self.assertNotIn(caps["hosts"][host]["capability_level"], ("enforced", "workflow_started"))

        repo = self.base / "t08-git"
        repo.mkdir(parents=True, exist_ok=True)
        _git(repo, "init")
        _git(repo, "config", "user.email", "t08@example.com")
        _git(repo, "config", "user.name", "T08")
        prog = "from pathlib import Path; assert Path('data.txt').read_text() == 'ok'"
        (repo / "data.txt").write_text("ok", encoding="utf-8")
        (repo / "indraloom.toml").write_text(
            'version = 1\n[[checks]]\nid = "chk"\nkind = "command"\n'
            f"argv = {json.dumps([sys.executable, '-c', prog])}\n",
            encoding="utf-8",
        )
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "good")
        good_oid = _git(repo, "rev-parse", "HEAD")

        # pre-commit on staged index != working tree without mutating .git/objects
        (repo / "data.txt").write_text("bad", encoding="utf-8")
        _git(repo, "add", "data.txt")
        (repo / "data.txt").write_text("ok", encoding="utf-8")
        objs_before = _git_object_count(repo)
        pc_fail = hook_run(repo, "pre-commit")
        self.assertEqual(pc_fail["action"], "block")
        self.assertEqual(_git_object_count(repo), objs_before)

        (repo / "data.txt").write_text("ok", encoding="utf-8")
        _git(repo, "add", "data.txt")
        (repo / "data.txt").write_text("bad", encoding="utf-8")
        objs_before2 = _git_object_count(repo)
        pc_pass = hook_run(repo, "pre-commit")
        self.assertEqual(pc_pass["action"], "allow")
        self.assertEqual(_git_object_count(repo), objs_before2)

        # pre-push multi-ref (good + bad) blocks on bad ref
        (repo / "data.txt").write_text("bad", encoding="utf-8")
        _git(repo, "add", "data.txt")
        _git(repo, "commit", "-m", "bad")
        bad_oid = _git(repo, "rev-parse", "HEAD")
        res_push = hook_run(
            repo,
            "pre-push",
            target_refs=[
                ("refs/heads/main", good_oid, "refs/heads/main", "0" * 40),
                ("refs/heads/feat", bad_oid, "refs/heads/feat", "0" * 40),
            ],
        )
        self.assertEqual(res_push["status"], "fail")
        self.assertEqual(res_push["action"], "block")
        self.assertEqual(res_push["verified_target"], f"commit:{bad_oid[:12]}")
        self.assertEqual(len(res_push["ref_results"]), 2)

        code, cli_push = self._cli(repo, "hook", "pre-push", "--ref", good_oid, "--ref", bad_oid)
        self.assertEqual(code, 1, cli_push)
        self.assertEqual(cli_push["action"], "block")
        self.assertEqual(cli_push["verified_target"], f"commit:{bad_oid[:12]}")

        self._record_t(
            "T08",
            "H03/H08",
            "Honest host enforcement reporting, pre-commit on index != working tree without mutating .git/objects, pre-push multi-ref",
            "test_t08_host_enforcement_reporting_precommit_index_isolation_and_prepush_multiref",
            [
                "honest_host_probe",
                "precommit_index_vs_worktree",
                "zero_git_objects_mutation",
                "prepush_multiref",
            ],
        )

    def test_t09_clean_external_flow_zero_repo_files_and_zero_dot_indraloom(self) -> None:
        origin = self._seed_company_origin("t09-origin.git")
        repo = self.base / "t09-repo"
        subprocess.run(["git", "clone", str(origin), str(repo)], check=True, capture_output=True)
        _git(repo, "config", "user.email", "dev@company.example")
        _git(repo, "config", "user.name", "Dev")

        prev = preview_integration(repo, "codex", scope="external")
        apply_integration(repo, "codex", scope="external", plan_digest=prev["plan_digest"])
        write_external_config(
            repo,
            "version = 1\n[[checks]]\nid = 'unit'\nkind = 'command'\n"
            f"argv = {json.dumps([sys.executable, '-m', 'unittest', 'test_app.py'])}\n",
        )
        task = start_task(repo, intent="Fix bug in app.py compute_fee", actor="dev")
        self._complete_all_stages(repo, task["task_id"], actor="dev", reviewer="bob", no_change=True)
        fin = finish_task(repo, task["task_id"])
        self.assertEqual(fin["completion"], "granted")
        self.assertEqual(_git(repo, "status", "--porcelain=v2", "--ignored", "-uall"), "")
        self.assertFalse((repo / ".indraloom").exists())
        ext_root = worktree_storage_root(repo)
        self.assertEqual(stat.S_IMODE(ext_root.stat().st_mode), 0o700)

        self._record_t(
            "T09",
            "H02",
            "Clean external flow end-to-end (zero repo files/metadata, zero .indraloom/)",
            "test_t09_clean_external_flow_zero_repo_files_and_zero_dot_indraloom",
            ["external_integration", "external_config", "task_finish", "zero_git_status_and_dot_indraloom"],
        )

    def test_t10_tracked_claude_agents_untouched_and_linked_worktree_safe(self) -> None:
        origin = self._seed_company_origin("t10-origin.git")
        repo = self.base / "t10-repo"
        subprocess.run(["git", "clone", str(origin), str(repo)], check=True, capture_output=True)
        _git(repo, "config", "user.email", "dev@company.example")
        _git(repo, "config", "user.name", "Dev")

        before_claude = (repo / "CLAUDE.md").read_bytes()
        before_agents = (repo / "AGENTS.md").read_bytes()

        p_lf = preview_integration(repo, "claude-code", scope="local-files")
        app = apply_integration(
            repo,
            "claude-code",
            scope="local-files",
            plan_digest=p_lf["plan_digest"],
            confirm_local_files=True,
        )
        self.assertEqual((repo / "CLAUDE.md").read_bytes(), before_claude)
        self.assertEqual((repo / "AGENTS.md").read_bytes(), before_agents)

        wt = self.base / "t10-wt"
        _git(repo, "worktree", "add", str(wt), "-b", "t10-wt-branch")
        id_main = resolve_repo_identity(repo)
        id_wt = resolve_repo_identity(wt)
        self.assertTrue(id_wt["is_linked_worktree"])
        self.assertEqual(id_main["repo_id"], id_wt["repo_id"])
        self.assertNotEqual(id_main["worktree_id"], id_wt["worktree_id"])
        self.assertNotEqual(worktree_storage_root(repo), worktree_storage_root(wt))

        uninstall_integration(repo, install_id=app["install_id"], preview_only=False)
        self.assertEqual((repo / "CLAUDE.md").read_bytes(), before_claude)
        self.assertEqual((repo / "AGENTS.md").read_bytes(), before_agents)

        self._record_t(
            "T10",
            "H01-H02",
            "Tracked CLAUDE.md/AGENTS.md untouched and linked worktree isolated/safe",
            "test_t10_tracked_claude_agents_untouched_and_linked_worktree_safe",
            ["tracked_claude_agents_preserved", "linked_worktree_safe_isolation"],
        )

    def test_t11_cursor_old_md_protected_negated_ignore_and_race_md_rollback_preserved(self) -> None:
        repo = make_v1_v2_green_repo(self.base, "t11-repo")
        (repo / ".gitignore").write_text("old.md\n!CLAUDE.local.md\n", encoding="utf-8")
        _git(repo, "add", ".gitignore")
        _git(repo, "commit", "-m", "ignore rules")

        old_md = repo / "old.md"
        old_md.write_text("mine\n", encoding="utf-8")
        gs = _git_index_and_tree_state(resolve_repo_identity(repo))
        assert gs is not None
        insp = _inspect_candidate_path(repo, "old.md", gs)
        self.assertEqual(insp["status"], "ignored_unowned")

        prev_cur = preview_integration(repo, "cursor", scope="local-files", sidecar_path="old.md")
        with self.assertRaises(Exception):
            apply_integration(
                repo,
                "cursor",
                scope="local-files",
                plan_digest=prev_cur["plan_digest"],
                confirm_local_files=True,
                sidecar_path="old.md",
            )
        self.assertEqual(old_md.read_text(encoding="utf-8"), "mine\n")

        # Negated ignore rule blocks admission
        prev_neg = preview_integration(repo, "claude-code", scope="local-files")
        self.assertTrue(any(c["kind"] == "gitignore_negation" for c in prev_neg["conflicts"]))
        self.assertFalse(any(a["kind"] == "write_repo_file" for a in prev_neg["actions"]))

        # Mid-apply race.md preserved on rollback conflict
        prev_race = preview_integration(repo, "claude-code", scope="local-files", sidecar_path="race.md")

        def _create_race(stage: str) -> None:
            if stage == "after_exclude":
                (repo / "race.md").write_text("created by another actor\n", encoding="utf-8")

        with self.assertRaises(Exception) as ctx:
            apply_integration(
                repo,
                "claude-code",
                scope="local-files",
                plan_digest=prev_race["plan_digest"],
                confirm_local_files=True,
                sidecar_path="race.md",
                _mid_apply_hook=_create_race,
            )
        self.assertIn("rollback conflicts preserved", str(ctx.exception))
        self.assertEqual((repo / "race.md").read_text(encoding="utf-8"), "created by another actor\n")
        self.assertIn("/race.md", (repo / ".git" / "info" / "exclude").read_text(encoding="utf-8"))

        self._record_t(
            "T11",
            "H01-H02",
            "Cursor old.md ('mine') protected, negated ignore safe, race.md rollback preserved",
            "test_t11_cursor_old_md_protected_negated_ignore_and_race_md_rollback_preserved",
            ["cursor_old_md_protected", "negated_ignore_blocked", "race_md_rollback_preserved"],
        )

    def test_t12_integration_audit_git_detects_staged_leaks(self) -> None:
        repo = make_v1_v2_green_repo(self.base, "t12-repo")
        prev = preview_integration(repo, "claude-code", scope="local-files")
        applied = apply_integration(
            repo,
            "claude-code",
            scope="local-files",
            plan_digest=prev["plan_digest"],
            confirm_local_files=True,
        )
        c_ok, aud_ok = self._cli(repo, "integration", "audit", "--git")
        self.assertEqual(c_ok, 0, aud_ok)
        self.assertTrue(aud_ok["clean"])

        # Force-stage sidecar + .indraloom leak -> audit --git detects without unstaging
        sidecar_rel = next(
            f["path"] for f in applied["installation"]["managed_files"] if f.get("location") == "repo"
        )
        _git(repo, "add", "-f", sidecar_rel)
        leak = repo / ".indraloom" / "lab" / "candidates" / "leak.json"
        leak.parent.mkdir(parents=True, exist_ok=True)
        leak.write_text("{}\n", encoding="utf-8")
        _git(repo, "add", "-f", ".indraloom/lab/candidates/leak.json")

        c_leak, aud_leak = self._cli(repo, "integration", "audit", "--git")
        self.assertNotEqual(c_leak, 0)
        self.assertFalse(aud_leak["clean"])
        self.assertFalse(aud_leak["privacy_clean"])
        self.assertIn(".indraloom/lab/candidates/leak.json", aud_leak["leaked_paths"])
        staged_now = _git(repo, "diff", "--cached", "--name-only").splitlines()
        self.assertIn(sidecar_rel, staged_now)
        self.assertIn(".indraloom/lab/candidates/leak.json", staged_now)

        self._record_t(
            "T12",
            "H01-H02",
            "integration audit --git detects staged leaks without mutating Git index",
            "test_t12_integration_audit_git_detects_staged_leaks",
            [
                "audit_git_clean_baseline",
                "audit_git_detects_staged_sidecar_and_indraloom_leaks",
                "index_untouched",
            ],
        )

    def test_t13_bare_remote_push_while_active_with_invariants_propose_identical_tree(self) -> None:
        origin = self._seed_company_origin("t13-origin.git")
        ctrl = self.base / "t13-ctrl"
        cand = self.base / "t13-cand"
        subprocess.run(["git", "clone", str(origin), str(ctrl)], check=True, capture_output=True)
        subprocess.run(["git", "clone", str(origin), str(cand)], check=True, capture_output=True)
        for r, br in ((ctrl, "feat-ctrl"), (cand, "feat-cand")):
            _git(r, "config", "user.email", "t13@company.example")
            _git(r, "config", "user.name", "T13")
            _git(r, "checkout", "-b", br)
            (r / "app.py").write_text(
                "def compute_fee(amount: int) -> int:\n    return 0 if amount <= 0 else amount // 20\n\n"
                "def double(x: int) -> int:\n    return x * 2\n",
                encoding="utf-8",
            )

        canary = "INDRA_T13_CANARY_9988"
        prev = preview_integration(cand, "codex", scope="external")
        apply_integration(cand, "codex", scope="external", plan_digest=prev["plan_digest"])
        c_prop, prop = self._cli(
            cand,
            "invariants",
            "propose",
            "--id",
            "inv_t13",
            "--scope",
            "all",
            "--predicate",
            f"valid_{canary}",
            "--derived-from",
            "req1",
            "--owner",
            "dev",
            "--write",
        )
        self.assertEqual(c_prop, 0, prop)
        self.assertTrue(str(prop["path"]).startswith("store://"))

        for r in (ctrl, cand):
            _git(r, "add", "-A")
            _git(r, "commit", "-m", "feat double")
            _git(r, "push", "-u", "origin", "HEAD")

        self.assertEqual(
            _git(origin, "rev-parse", "refs/heads/feat-ctrl^{tree}"),
            _git(origin, "rev-parse", "refs/heads/feat-cand^{tree}"),
        )
        self.assertEqual(_git(origin, "diff", "refs/heads/feat-ctrl", "refs/heads/feat-cand"), "")
        objs = _git(origin, "rev-list", "--objects", "refs/heads/feat-cand").splitlines()
        for ln in objs:
            oid = ln.split(" ", 1)[0]
            body = _git(origin, "cat-file", "-p", oid)
            self.assertNotIn(canary, body)
            self.assertNotIn("indraloom:start", body.lower())

        self._record_t(
            "T13",
            "H02",
            "Bare remote push while installed + active invariants propose --write -> identical tree/commit/blobs, zero Indraloom traces on origin",
            "test_t13_bare_remote_push_while_active_with_invariants_propose_identical_tree",
            ["active_external_plus_invariants_propose", "identical_tree_with_control", "zero_origin_traces"],
        )

    def test_t14_isolated_host_probing_manual_packet_and_untrusted_probe_fail_closed(self) -> None:
        # Isolated host probing never runs paid LLM invocations and produces honest levels
        repo = make_v1_v2_green_repo(self.base, "t14-repo")
        caps_missing = probe_host_capabilities("cursor", which_fn=lambda _: None)
        self.assertFalse(caps_missing["installed"])
        self.assertEqual(caps_missing["capability_level"], "manual_required")
        self.assertNotIn(caps_missing["capability_level"], ("enforced", "workflow_started"))

        # Manual packet generated deterministically for manual_required host without LLM calls
        prev = preview_integration(repo, "cursor", scope="external")
        self.assertEqual(prev["host_capability"], "manual_required")
        self.assertTrue(prev.get("manual_packet"))

        # Untrusted/failing probe fails closed without promoting capability_level
        def _untrusted_runner(_argv: list[str]) -> tuple[int, str, str]:
            return 1, "", "untrusted binary failed"

        caps_fail = probe_host_capabilities(
            "claude-code", which_fn=lambda _: "/usr/bin/claude", runner=_untrusted_runner
        )
        self.assertFalse(caps_fail["installed"])
        self.assertEqual(caps_fail["capability_level"], "manual_required")
        self.assertIn(
            caps_fail["capability_axes"]["enforced"]["value"],
            ("unknown", "unverified", "unsupported"),
        )

        self._record_t(
            "T14",
            "H08",
            "Isolated host probing + manual packet + untrusted probe fail-closed (no paid LLM)",
            "test_t14_isolated_host_probing_manual_packet_and_untrusted_probe_fail_closed",
            ["isolated_host_probing_no_llm", "manual_packet_generated", "untrusted_probe_fail_closed"],
        )

    def test_t15_release_verify_pr_budget_mutant_killed_and_missing_evidence_blocks(self) -> None:
        from indraloom.assurance.drt import RELEASE_BUDGET
        from indraloom.core import decide as py_decide

        orig_rv_path = REPO_ROOT / "scripts" / "release_verify.py"
        orig_src = orig_rv_path.read_text(encoding="utf-8")
        self.assertIn("budget=RELEASE_BUDGET", orig_src)
        mut_src = orig_src.replace(
            "from indraloom.assurance.drt import RELEASE_BUDGET,",
            "from indraloom.assurance.drt import PR_BUDGET, RELEASE_BUDGET,",
            1,
        ).replace("budget=RELEASE_BUDGET", "budget=PR_BUDGET", 1)
        mut_rv_path = self.base / "mut_release_verify_t15.py"
        mut_rv_path.write_text(mut_src, encoding="utf-8")

        spec = importlib.util.spec_from_file_location("mut_rv_t15", mut_rv_path)
        assert spec is not None and spec.loader is not None
        mut_rv = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mut_rv)

        tc = mut_rv.compute_target_context(REPO_ROOT)

        def _py_sim(payload: dict) -> dict:
            try:
                if (
                    not isinstance(payload, dict)
                    or not isinstance(payload.get("plan"), dict)
                    or not isinstance(payload.get("evidence"), list)
                ):
                    return {"status": "inconclusive", "verdict": "inconclusive", "rejected": True}
                act_subj = payload.get("actual_subject")
                if not isinstance(act_subj, str):
                    act_subj = payload["plan"].get("subject", "s")
                d = py_decide(payload["plan"], payload["evidence"], act_subj)
                return {"status": d["status"], "verdict": d["status"], "rejected": d["status"] != "pass"}
            except (KeyError, TypeError, ValueError, AttributeError):
                return {"status": "inconclusive", "verdict": "inconclusive", "rejected": True}

        drt_res = mut_rv.run_verifier_drt_campaign(
            _py_sim,
            _py_sim,
            tool_identity={"target": "mut_test", "mode": "portable_sim"},
            target_digests={
                "target_subject_digest": tc["target_subject_digest"],
                "target_tree_digest": tc["target_tree_digest"],
                "target_digest": tc["target_digest"],
            },
        )
        obs_rcpt = drt_res["observed_receipt"]
        self.assertEqual(obs_rcpt["budget_name"], "pr")
        self.assertGreaterEqual(
            obs_rcpt["unique_by_class"]["valid"], RELEASE_BUDGET["min_per_class"]["valid"]
        )
        mut_worker = mut_rv._make_job_receipt(
            "lean_proof_and_m3_drt",
            "pass",
            tc,
            {"proof_receipt_digest": "a" * 64, "m3_verified": True, "drt_receipt": obs_rcpt},
        )
        agg_mut = mut_rv.aggregate_release_receipts(
            {
                **mut_rv.DEFAULT_RELEASE_POLICY,
                "mandatory_jobs": ["lean_proof_and_m3_drt"],
                "require_browser": False,
                "required_tlc_configs": [],
                "required_slices": [],
                "require_z3_live": False,
            },
            {"lean_proof_and_m3_drt": mut_worker},
            target_digest=tc["target_digest"],
            target_subject_digest=tc["target_subject_digest"],
        )
        self.assertFalse(agg_mut["valid"])
        self.assertEqual(agg_mut["reason"], "budget_preset_mismatch")

        # Missing evidence blocks completion in both release gate and task finish
        import scripts.release_verify as rv

        with patch.object(
            rv,
            "doctor",
            return_value={
                "capabilities": [{"id": "formal-lean", "available": False}],
                "missing_optional": ["lean"],
            },
        ):
            gate_missing = rv.run_release_gate(REPO_ROOT, require_browser=False)
            self.assertEqual(gate_missing["status"], "inconclusive")
            self.assertFalse(gate_missing["release_eligible"])

        repo = make_v1_v2_green_repo(self.base, "t15-missing")
        t_rel = start_task(repo, intent="Prepare release v2.3.1", deliverable="release_ready", actor="alice")
        self.assertNotEqual(
            finish_task(repo, t_rel["task_id"], release_requested=True)["completion"], "granted"
        )

        self._record_t(
            "T15",
            "H03/H05-H10",
            "Production scripts/release_verify.py temp-snapshot PR_BUDGET mutant killed + missing evidence blocks completion",
            "test_t15_release_verify_pr_budget_mutant_killed_and_missing_evidence_blocks",
            [
                "release_verify_pr_budget_mutant_killed",
                "missing_formal_evidence_blocks_release_gate",
                "missing_evidence_blocks_finish",
            ],
        )

    def test_t16_schema_parity_sdk_cli_mcp_parity_and_migration_revalidate_rollback(self) -> None:
        # 1. Schema & SKILL.md asset parity
        repo_schema_dir = REPO_ROOT / "schemas" / "sdlc"
        pkg_schema_dir = REPO_ROOT / "src" / "indraloom" / "assets" / "schemas" / "sdlc"
        schema_files = sorted(p.name for p in repo_schema_dir.glob("*.schema.json"))
        self.assertGreaterEqual(len(schema_files), 12)
        for fname in schema_files:
            self.assertEqual(
                (repo_schema_dir / fname).read_bytes(), (pkg_schema_dir / fname).read_bytes(), fname
            )
        self.assertEqual(
            (REPO_ROOT / "integrations" / "skills" / "indraloom" / "SKILL.md").read_bytes(),
            (REPO_ROOT / "src" / "indraloom" / "assets" / "skills" / "indraloom" / "SKILL.md").read_bytes(),
        )

        # 2. SDK / CLI / MCP parity
        repo = make_v1_v2_green_repo(self.base, "t16-repo")
        set_external_enforcement(repo, "local-enforce")
        t = start_task(repo, intent="Refactor helper in app.py", actor="alice")
        tid = t["task_id"]
        sdk_eval = evaluate_completion(repo, tid)
        c_cli, cli_st = self._cli(repo, "task", "status", tid)
        self.assertEqual(c_cli, 0)
        self.assertEqual(cli_st["completion"], sdk_eval["completion"])
        self.assertEqual(cli_st["workflow"], t["route"]["workflows"])

        mcp_req = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "task_status", "arguments": {"task_id": tid}},
            }
        )
        old_in, old_out = sys.stdin, sys.stdout
        mcp_out = io.StringIO()
        try:
            sys.stdin = io.StringIO(mcp_req + "\n")
            sys.stdout = mcp_out
            mcp_serve(repo)
        finally:
            sys.stdin, sys.stdout = old_in, old_out
        mcp_resp = json.loads(mcp_out.getvalue().splitlines()[0])
        self.assertFalse(mcp_resp["result"]["isError"])
        mcp_payload = json.loads(mcp_resp["result"]["content"][0]["text"])
        self.assertEqual(mcp_payload["completion"]["completion"], sdk_eval["completion"])

        # 3. Migration revalidate_required & digest-verified rollback integrity (SDK + CLI parity)
        ext_root = worktree_storage_root(repo, create=True)
        pol_path = ext_root / "config" / "policy.json"
        pol_path.write_text(json.dumps({"enforcement": "local-enforce"}) + "\n", encoding="utf-8")
        pre_pol = pol_path.read_bytes()

        # Inject legacy task with missing provenance & conflicting review_policy
        leg_t = repo / ".indraloom" / "tasks" / "task-old-t16"
        leg_t.mkdir(parents=True, exist_ok=True)
        (leg_t / "snapshot.json").write_text(
            json.dumps(
                {
                    "schema": "indraloom.task/v1",
                    "task_id": "task-old-t16",
                    "status": "completed",
                    "provenance": None,
                    "route": {"review_policy": {"independent": True, "independent_required": False}},
                }
            )
            + "\n",
            encoding="utf-8",
        )

        manifest_out = self.base / "t16_mig_manifest.json"
        c_mig, mig_res = self._cli(repo, "migrate", "--out", str(manifest_out))
        self.assertEqual(c_mig, 0, mig_res)
        self.assertEqual(mig_res["status"], "migrated")
        self.assertTrue(mig_res["enforcement_preserved"])
        reval = mig_res["revalidate_required_items"]
        self.assertTrue(
            any(item["id"] == "task-old-t16" and item["status"] == "revalidate_required" for item in reval)
        )
        self.assertTrue(all(item["promoted_to_approval"] is False for item in reval))

        c_rb, rb_res = self._cli(repo, "migrate", "--rollback", str(manifest_out))
        self.assertEqual(c_rb, 0, rb_res)
        self.assertEqual(rb_res["status"], "rolled_back")
        self.assertEqual(pol_path.read_bytes(), pre_pol)

        self._record_t(
            "T16",
            "W4",
            "Schema asset parity, SDK/CLI/MCP parity, migration revalidate_required & rollback integrity",
            "test_t16_schema_parity_sdk_cli_mcp_parity_and_migration_revalidate_rollback",
            [
                "schema_asset_parity",
                "skill_md_parity",
                "sdk_cli_mcp_parity",
                "migration_revalidate_required",
                "cli_rollback_integrity",
            ],
        )


if __name__ == "__main__":
    unittest.main()
