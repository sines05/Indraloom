"""Independent acceptance suite for Indraloom v2.3 SDLC Runtime (T01-T08, T15)."""

from __future__ import annotations

import contextlib
import copy
import importlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from indraloom.assurance.coverage import diff_coverage
from indraloom.assurance.drt import PR_BUDGET, RELEASE_BUDGET, run_campaign
from indraloom.assurance.provenance import build_and_attest, verify_build
from indraloom.checkpoints import submit_checkpoint, validate_stage_quality
from indraloom.cli import main as cli_main
from indraloom.completion import audit_completion_receipt, evaluate_completion, finish_task
from indraloom.core import run as core_run
from indraloom.decisions import list_questions, raise_question, record_decision
from indraloom.handoff import task_handoff
from indraloom.integrate import hook_run, hook_stop_antigravity
from indraloom.mcp import serve as mcp_serve
from indraloom.router import reclassify_task, route_task
from indraloom.storage import ExternalArtifactStore
from indraloom.tasks import (
    acquire_step_lease,
    cancel_task,
    check_rebind,
    load_task,
    override_task_route,
    pause_task,
    reclassify_task_session,
    resume_task,
    start_task,
)


class V23AcceptanceSdlcTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="indraloom-t01-08-")
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.prev_home = os.environ.get("INDRALOOM_HOME")
        os.environ["INDRALOOM_HOME"] = str(self.base / "indraloom-home")
        self.addCleanup(self._restore_home)

    def _restore_home(self) -> None:
        if self.prev_home is None:
            os.environ.pop("INDRALOOM_HOME", None)
        else:
            os.environ["INDRALOOM_HOME"] = self.prev_home

    def _init_repo(self, name: str = "repo", *, v2: bool = False) -> Path:
        repo = self.base / name
        repo.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
        subprocess.run(
            ["git", "config", "user.email", "t@example.com"], cwd=repo, check=True, capture_output=True
        )
        subprocess.run(["git", "config", "user.name", "Tester"], cwd=repo, check=True, capture_output=True)
        (repo / "app.py").write_text("def calc(x: int) -> int:\n    return x * 2\n", encoding="utf-8")
        (repo / "test_app.py").write_text(
            "import unittest\nfrom app import calc\n\nclass T(unittest.TestCase):\n"
            "    def test_calc(self):\n        self.assertEqual(calc(3), 6)\n\n"
            "if __name__ == '__main__':\n    unittest.main()\n",
            encoding="utf-8",
        )
        if v2:
            ass_dir = repo / "assurance"
            ass_dir.mkdir(exist_ok=True)
            manifest = {
                "schema": "indraloom.assurance.manifest/v2",
                "requirements": ["REQ-CORE"],
                "invariants": ["INV-CORE"],
                "obligations": [
                    {
                        "id": "OBL-LOGIC-CORE",
                        "invariant_id": "INV-CORE",
                        "severity": "critical",
                        "checks": ["unit"],
                        "negative_controls": [],
                    }
                ],
            }
            (ass_dir / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
            (repo / "indraloom.toml").write_text(
                'version = 2\n[assurance]\nmanifest = "assurance/manifest.json"\nmode = "enforce"\n'
                '[[checks]]\nid = "unit"\nkind = "command"\n'
                f"argv = {json.dumps([sys.executable, '-m', 'unittest', 'test_app.py'])}\n",
                encoding="utf-8",
            )
        else:
            (repo / "indraloom.toml").write_text(
                'version = 1\n[[checks]]\nid = "unit"\nkind = "command"\n'
                f"argv = {json.dumps([sys.executable, '-m', 'unittest', 'test_app.py'])}\n",
                encoding="utf-8",
            )
        subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)
        return repo

    def _cli(self, repo: Path, *args: str) -> tuple[int, dict]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli_main(["--json", "--root", str(repo), *args])
        return code, json.loads(out.getvalue())

    def test_t01_workflow_routing_matrix_reclassification_and_override(self) -> None:
        repo = self._init_repo("t01")
        cases = [
            ("Fix typo in README documentation", "trivial-docs", "low"),
            ("Research OAuth PKCE alternatives and write notes", "research", "low"),
            ("Fix crash in parser bug on empty input", "bugfix", "medium"),
            ("Refactor parser helper logic cleanly without behavior change", "refactor", "medium"),
            ("Implement CSV export feature for quarterly reports", "feature", "medium"),
            ("Design landing page typography and mobile responsive UI tokens", "design-sprint", "medium"),
            ("Database schema migration adding audit columns with rollback", "migration", "high"),
            ("Mitigate production incident causing 503 timeouts in checkout", "incident", "high"),
            ("Prepare release readiness v2.3 signoff checklist", "release", "high"),
            (
                "Implement authentication token rotation and payment ledger atomic debit",
                "lifecycle",
                "critical",
            ),
            ("Update service behavior safely across modules", "lifecycle", "medium"),
            ("Explain architecture module boundaries read-only", "research", "read_only"),
        ]
        for intent, expected_wf, _min_risk in cases:
            r = route_task(repo, intent=intent)
            self.assertIn(expected_wf, r["workflows"], (intent, r))
            if "payment" in intent or "authentication" in intent:
                self.assertIn("assurance", r["workflows"])
                self.assertIn(r["risk"], ("high", "critical"))

        # Mid-flight escalation from trivial-docs to security/payment code change
        t = start_task(repo, intent="Update README comment", actor="dev")
        tid = t["task_id"]
        self.assertEqual(t["risk"], "low")
        reclassified = reclassify_task_session(
            repo,
            tid,
            changed_override=["src/auth/payment_token.py"],
        )
        self.assertIn(reclassified["risk"], ("high", "critical"))
        self.assertTrue(len(reclassified["route"]["workflows"]) >= 1)

        # Audited override requires non-empty rationale & known route stage (promotes optional lifecycle:release)
        with self.assertRaises(ValueError):
            override_task_route(repo, tid, skip_stages=["assurance:verify"], rationale="", authority="user")
        overridden = override_task_route(
            repo,
            tid,
            add_stages=["lifecycle:release"],
            rationale="Explicit maintainer release signoff added for payment path",
            actor="maintainer-jane",
            authority="maintainer",
        )
        self.assertIn("lifecycle:release", overridden["required_stages"])

    def test_t02_persistence_cas_idempotency_crash_recovery_rebind_and_leases(self) -> None:
        repo = self._init_repo("t02")
        t1 = start_task(repo, intent="Fix calculation bug in app.py", request_id="req-t1", actor="dev")
        t2 = start_task(repo, intent="Fix documentation in README", request_id="req-t2", actor="dev")
        self.assertNotEqual(t1["task_id"], t2["task_id"])
        # request_id idempotency
        t1_dup = start_task(repo, intent="Fix calculation bug in app.py", request_id="req-t1", actor="dev")
        self.assertEqual(t1["task_id"], t1_dup["task_id"])

        tid = t1["task_id"]
        # Simulate snapshot corruption (crash recovery rebuilds from events.jsonl)
        from indraloom.tasks import _task_dir

        tdir = _task_dir(repo, tid, create=False)
        (tdir / "snapshot.json").write_text("{CORRUPT_CRASH", encoding="utf-8")
        recovered = load_task(repo, tid)
        self.assertEqual(recovered["task_id"], tid)

        # CAS mismatch on stale expected_revision
        from tests.fixtures_v231 import make_stage_artifact

        store = ExternalArtifactStore(repo)
        repro, _, _ = make_stage_artifact(repo, t1, t1["route"]["stages"][0], store, actor="dev")
        with self.assertRaises(ValueError):
            submit_checkpoint(
                repo, tid, stage="reproduce", artifact=repro, expected_revision=999, actor="dev"
            )

        # Lease locking & anti-self-approval
        acquire_step_lease(repo, tid, stage="bugfix:reproduce", holder="subagent-1", ttl_seconds=60)
        with self.assertRaises(ValueError):
            acquire_step_lease(repo, tid, stage="bugfix:reproduce", holder="subagent-2", ttl_seconds=60)
        with self.assertRaises(ValueError):
            submit_checkpoint(repo, tid, stage="bugfix:reproduce", artifact=repro, actor="subagent-2")
        submit_checkpoint(repo, tid, stage="bugfix:reproduce", artifact=repro, actor="subagent-1")

        # Pause, resume, branch drift -> explicit rebind
        paused = pause_task(repo, tid, reason="shift change")
        self.assertEqual(paused["status"], "paused")
        resumed = resume_task(repo, tid)
        self.assertEqual(resumed["status"], "active")

        subprocess.run(["git", "checkout", "-b", "feature/drift"], cwd=repo, check=True, capture_output=True)
        drift = check_rebind(repo, tid)
        self.assertTrue(drift["rebind_required"])
        self.assertIn("branch", drift["drifted_fields"])
        with self.assertRaises(ValueError):
            submit_checkpoint(repo, tid, stage="bugfix:fix", artifact=repro, actor="dev")
        rebound = resume_task(repo, tid, confirm_rebind=True)
        self.assertFalse(check_rebind(repo, rebound["task_id"])["rebind_required"])

        cancelled = cancel_task(repo, t2["task_id"], reason="superseded by T1")
        self.assertEqual(cancelled["status"], "cancelled")

    def test_t03_human_decision_gate_partial_spoof_and_supersession(self) -> None:
        repo = self._init_repo("t03")
        clear_t = start_task(repo, intent="Fix typo in docstring of app.py", actor="dev")
        self.assertEqual(list_questions(repo, clear_t["task_id"], include_closed=True), [])

        t = start_task(repo, intent="Implement daily fee cap rules in app.py", actor="dev")
        tid = t["task_id"]
        q = raise_question(
            repo,
            tid,
            stage="fix" if "bugfix" in t["route"]["workflows"] else "lifecycle:implement",
            decision_key="fee_cap",
            problem="Spec ambiguous on timezone and fee rounding",
            evidence_refs=["app.py"],
            unknown="Need timezone and rounding rules",
            options=[
                {"id": "utc_round", "label": "UTC + half-up", "tradeoff": "Consistent billing"},
                {"id": "local_trunc", "label": "Local + floor", "tradeoff": "Lower customer fee"},
            ],
            recommendation="utc_round",
            recommendation_reason="Deterministic global ledger alignment",
            severity="critical",
            sub_decisions=["tz", "rounding"],
            required_authority="user",
            blocked_nodes=["bugfix:fix"],
        )
        qid = q["question_id"]
        self.assertEqual(evaluate_completion(repo, tid)["completion"], "pending_user")

        for bad_src, bad_act, strict in [
            ("agent_proposal", "dev", False),
            ("cli_actor", "cli_actor", True),
            ("repo_file", "README.md", False),
        ]:
            bad_d = record_decision(
                repo,
                tid,
                question_id=qid,
                answer={"tz": "UTC", "rounding": "half_up"},
                source=bad_src,
                actor=bad_act,
                require_trusted_authority=strict,
            )
            self.assertIn(bad_d["validity"], ("untrusted", "needs_confirmation"))
            self.assertEqual(evaluate_completion(repo, tid)["completion"], "pending_user")

        part = record_decision(
            repo, tid, question_id=qid, answer={"tz": "UTC"}, source="cli_interactive", actor="alice"
        )
        self.assertEqual(part["validity"], "partial")
        self.assertEqual(evaluate_completion(repo, tid)["completion"], "pending_user")

        valid = record_decision(
            repo,
            tid,
            question_id=qid,
            answer={"tz": "UTC", "rounding": "half_up"},
            source="cli_interactive",
            actor="alice",
        )
        self.assertEqual(valid["validity"], "valid")
        self.assertEqual(evaluate_completion(repo, tid)["completion"], "blocked")

    def test_t04_checkpoint_quality_digest_and_cross_task_guards(self) -> None:
        repo = self._init_repo("t04")
        t = start_task(repo, intent="Refactor app.py calculation cleanly", actor="alice")
        tid = t["task_id"]
        other = start_task(repo, intent="Other docs work", actor="alice")
        store = ExternalArtifactStore(repo)
        first = t["route"]["stages"][0]["id"]

        for idx, junk in enumerate(["", "# Only Header\n", "TODO: fill later", "ok", "{}"]):
            ref = store.put(task_id=tid, kind="artifact", name=f"j{idx}.md", data=junk)["ref"]
            with self.assertRaises(ValueError):
                submit_checkpoint(repo, tid, stage=first, artifact=ref, actor="alice")

        cross_ref = store.put(
            task_id=other["task_id"], kind="artifact", name="other.md", data="Valid text.\n"
        )["ref"]
        with self.assertRaises(ValueError):
            submit_checkpoint(repo, tid, stage=first, artifact=cross_ref, actor="alice")

    def test_t05_unified_completion_gate_hooks_and_release_separation(self) -> None:
        repo = self._init_repo("t05", v2=False)
        t = start_task(repo, intent="Fix bug in app.py calc", deliverable="release_ready", actor="alice")
        tid = t["task_id"]

        # Unfinished workflow blocks stop hook
        s_block = hook_run(repo, "stop", task_id=tid)
        self.assertEqual(s_block["action"], "block")
        self.assertFalse(s_block["completion_allowed"])

        # Raise blocking question -> stop hook allows turn end while keeping completion_allowed=False
        q = raise_question(
            repo,
            tid,
            stage=t["route"]["stages"][0]["id"],
            decision_key="release_scope",
            problem="Confirm release hotfix window",
            evidence_refs=["app.py"],
            unknown="Release window choice",
            options=[
                {"id": "now", "label": "Immediate", "tradeoff": "Faster customer fix"},
                {"id": "nightly", "label": "Nightly", "tradeoff": "Lower blast radius"},
            ],
            recommendation="nightly",
            recommendation_reason="Standard release safety batching",
            severity="blocking",
            required_authority="user",
            blocked_nodes=[t["route"]["stages"][0]["id"]],
        )
        s_wait = hook_run(repo, "stop", task_id=tid)
        self.assertEqual(s_wait["action"], "allow")
        self.assertTrue(s_wait["awaiting_user"])
        self.assertFalse(s_wait["completion_allowed"])
        self.assertEqual(
            hook_stop_antigravity(repo, {"executionNum": 0}, task_id=tid)["completion_allowed"], False
        )

        record_decision(
            repo, tid, question_id=q["question_id"], answer="nightly", source="cli_interactive", actor="alice"
        )
        store = ExternalArtifactStore(repo)
        from tests.fixtures_v231 import delegate_test_stages, make_stage_artifact

        delegate_test_stages(repo, tid)
        for st in t["route"]["stages"]:
            sid = st["id"]
            if (
                st.get("verified")
                or st.get("capability") == "verification.evidence"
                or st.get("step") == "verify"
            ):
                # Project profile pass cannot satisfy deliverable="release_ready"
                proj_rep = core_run(repo, profile="project", task_id=tid)
                submit_checkpoint(repo, tid, stage=sid, artifact=proj_rep["report_ref"], actor="alice")
            else:
                txt, rev_id, sub_actor = make_stage_artifact(
                    repo, t, st, store, actor="alice", reviewer="bob"
                )
                submit_checkpoint(
                    repo,
                    tid,
                    stage=sid,
                    artifact=txt,
                    review_identity=rev_id,
                    approve=bool(st.get("approval")),
                    actor=sub_actor,
                )

        # Project profile cannot grant release_ready finish
        deny_fin = finish_task(repo, tid, release_requested=True)
        self.assertNotEqual(deny_fin["completion"], "granted")

        # Portable/normal patch_ready task works and blocks cross-worktree receipt replay
        t_patch = start_task(repo, intent="Fix small bug in app.py", deliverable="patch_ready", actor="alice")
        tp_id = t_patch["task_id"]
        delegate_test_stages(repo, tp_id)
        for st in t_patch["route"]["stages"]:
            sid = st["id"]
            if st.get("verified") or st.get("step") == "verify":
                rep = core_run(repo, task_id=tp_id)
                submit_checkpoint(repo, tp_id, stage=sid, artifact=rep["report_ref"], actor="alice")
            else:
                txt, rev_id, sub_actor = make_stage_artifact(
                    repo, t_patch, st, store, actor="alice", reviewer="bob"
                )
                submit_checkpoint(
                    repo,
                    tp_id,
                    stage=sid,
                    artifact=txt,
                    review_identity=rev_id,
                    approve=bool(st.get("approval")),
                    actor=sub_actor,
                )
        fin = finish_task(repo, tp_id)
        self.assertEqual(fin["completion"], "granted")
        self.assertTrue(finish_task(repo, tp_id)["reused"])

        other_repo = self._init_repo("t05-other")
        with self.assertRaises(ValueError):
            audit_completion_receipt(other_repo, fin["receipt_ref"], expected_task_id=tp_id)

        (repo / "app.py").write_text("def calc(x: int) -> int:\n    return x * 3\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            audit_completion_receipt(repo, fin["receipt_ref"], expected_task_id=tp_id)

    def test_t06_bounded_task_handoff_pagination_preserves_gates(self) -> None:
        repo = self._init_repo("t06")
        t = start_task(repo, intent="Implement feature endpoint with tests and review", actor="dev")
        tid = t["task_id"]
        raise_question(
            repo,
            tid,
            stage=t["route"]["stages"][1]["id"],
            decision_key="api_format",
            problem="Select JSON response envelope version",
            evidence_refs=["app.py"],
            unknown="v1 or v2 JSON shape",
            options=[
                {"id": "v1", "label": "v1", "tradeoff": "Compat"},
                {"id": "v2", "label": "v2", "tradeoff": "Typed"},
            ],
            recommendation="v2",
            recommendation_reason="Typed errors",
            severity="blocking",
            blocked_nodes=[t["route"]["stages"][1]["id"]],
        )
        full_h = task_handoff(repo, tid, level="guided", budget=10000, page=1)
        full_sz = len(json.dumps(full_h, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
        p1 = task_handoff(repo, tid, level="guided", budget=full_sz - 120, page=1)
        self.assertTrue(p1["incomplete"])
        self.assertTrue(p1["open_questions"])
        self.assertTrue(p1["blocked"])
        self.assertEqual(p1["authority"], "human_user")
        self.assertTrue(p1["gates"])

    def test_t07_sdk_cli_mcp_parity_and_readonly_mcp_isolation(self) -> None:
        repo = self._init_repo("t07")
        t = start_task(repo, intent="Fix bug using secret-like token sk_test_1234567890ABCDEF", actor="dev")
        tid = t["task_id"]
        sdk_status = evaluate_completion(repo, tid)
        _, cli_status = self._cli(repo, "task", "status", tid)
        self.assertEqual(cli_status["completion"], sdk_status["completion"])
        self.assertNotIn("sk_test_1234567890ABCDEF", json.dumps(cli_status))

        other = self._init_repo("t07-other")
        reqs = "\n".join(
            [
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": "task_status", "arguments": {"task_id": tid}},
                    }
                ),
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {"name": "integration_status", "arguments": {}},
                    }
                ),
            ]
        )
        out = io.StringIO()
        old_in, old_out = sys.stdin, sys.stdout
        try:
            sys.stdin = io.StringIO(reqs)
            sys.stdout = out
            mcp_serve(other)
        finally:
            sys.stdin, sys.stdout = old_in, old_out
        rows = [json.loads(line) for line in out.getvalue().splitlines()]
        # Cross-repo task access via MCP must error, never leak!
        self.assertTrue(rows[0]["result"]["isError"])
        self.assertFalse(rows[1]["result"]["isError"])
        self.assertFalse((other / ".indraloom").exists())

    def test_t08_offline_scripted_conformance_demos(self) -> None:
        repo_root = str(Path(__file__).resolve().parents[1])
        if repo_root not in sys.path:
            sys.path.insert(0, repo_root)
        run_bugfix_demo = importlib.import_module("examples.demos.demo_v23_bugfix").run_demo
        run_budget_demo = importlib.import_module("examples.demos.demo_v23_daily_budget_decisions").run_demo
        run_company_demo = importlib.import_module("examples.demos.demo_v23_company_repo_external").run_demo
        self.assertEqual(run_bugfix_demo(self.base / "d1")["status"], "pass")
        self.assertEqual(run_budget_demo(self.base / "d2")["status"], "pass")
        self.assertEqual(run_company_demo(self.base / "d3")["status"], "pass")

    def test_t15_live_negative_control_mutation_suite(self) -> None:
        repo_root = str(Path(__file__).resolve().parents[1])
        if repo_root not in sys.path:
            sys.path.insert(0, repo_root)
        repo = self._init_repo("t15")
        # 1. Mutant: router escalation must elevate auth/payment paths
        r0 = route_task(repo, intent="Edit README")
        r_mut = reclassify_task(
            repo, {"route": r0, "intent": "Edit README"}, changed_override=["payments/charge.py"]
        )
        self.assertTrue(r_mut["escalated"])
        self.assertIn(r_mut["risk"], ("high", "critical"))

        # 2. Mutant: checkpoint validator catches placeholder text and fake verify reports
        t = start_task(repo, intent="Fix bug in app.py", actor="alice")
        tid = t["task_id"]
        store = ExternalArtifactStore(repo)
        todo_ref = store.put(task_id=tid, kind="artifact", name="todo.md", data="TODO: implement later")[
            "ref"
        ]
        verdict_todo, _ = validate_stage_quality(repo, t, t["route"]["stages"][0], [todo_ref])
        self.assertEqual(verdict_todo, "fail")

        # 3. Mutant: tampered completion receipt digest rejected
        from tests.fixtures_v231 import make_stage_artifact

        for st in t["route"]["stages"]:
            sid = st["id"]
            if st.get("verified") or st.get("step") == "verify":
                rep = core_run(repo, task_id=tid)
                submit_checkpoint(repo, tid, stage=sid, artifact=rep["report_ref"], actor="alice")
            else:
                ref, rev_id, sub_actor = make_stage_artifact(
                    repo, t, st, store, actor="alice", reviewer="bob"
                )
                submit_checkpoint(repo, tid, stage=sid, artifact=ref, review_identity=rev_id, actor=sub_actor)
        fin = finish_task(repo, tid)
        tampered = copy.deepcopy(fin["receipt"])
        tampered["subject_digest"] = "0" * 64
        tampered_ref = store.put(
            task_id=tid, kind="receipt", name="tampered.json", data=json.dumps(tampered)
        )["ref"]
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            audit_completion_receipt(repo, tampered_ref, expected_task_id=tid)

        # 4. Mutant: M2 coverage shrinkage triggers requires_rereview
        base_cov = {
            "cells": [
                {
                    "cell_id": "C1",
                    "invariant_id": "INV-1",
                    "status": "witnessed",
                    "plan_status": "applicable",
                },
                {
                    "cell_id": "C2",
                    "invariant_id": "INV-2",
                    "status": "witnessed",
                    "plan_status": "applicable",
                },
            ]
        }
        shrunk_cov = {"cells": [base_cov["cells"][0]]}
        cov_diff = diff_coverage(base_cov, shrunk_cov)
        self.assertTrue(cov_diff["requires_rereview"])

        # 5. Mutant: M3 provenance rejects modified product binary
        snap = self.base / "m3-snap"
        snap.mkdir(parents=True, exist_ok=True)
        (snap / "src.txt").write_text("source v1", encoding="utf-8")
        built = (
            build_and_attest(
                snap,
                {
                    "kind": "copy",
                    "command": [sys.executable, "-c", "open('out.bin','wb').write(b'ok')"],
                    "materials": ["src.txt"],
                    "products": ["out.bin"],
                },
                {"issuer": "t15", "key_env": "INDRALOOM_T15_KEY", "context_digest": "ctx"},
                output_dir=self.base / "m3-out",
            )
            if False
            else None
        )
        _ = built
        # Use M3 copy/shell build via python script and tamper product before verify_build
        prev_k = os.environ.get("INDRALOOM_T15_KEY")
        os.environ["INDRALOOM_T15_KEY"] = "t15-ephemeral-hmac-key"
        try:
            att = build_and_attest(
                snap,
                {
                    "kind": "command",
                    "command": [
                        sys.executable,
                        "-c",
                        "from pathlib import Path; Path('out.bin').write_bytes(b'good')",
                    ],
                    "materials": ["src.txt"],
                    "products": ["out.bin"],
                },
                {"issuer": "t15", "key_env": "INDRALOOM_T15_KEY", "context_digest": "ctx"},
                output_dir=self.base / "m3-out",
            )
            bad_prod = self.base / "m3-bad.bin"
            bad_prod.write_bytes(b"tampered")
            ver = verify_build(
                att["statement"],
                att["closure"],
                bad_prod,
                {"issuer": "t15", "key_env": "INDRALOOM_T15_KEY", "trusted_key_envs": ["INDRALOOM_T15_KEY"]},
            )
            self.assertNotEqual(ver["status"], "pass")
        finally:
            if prev_k is None:
                os.environ.pop("INDRALOOM_T15_KEY", None)
            else:
                os.environ["INDRALOOM_T15_KEY"] = prev_k

        # 6. Mutant: M4 DRT catches buggy candidate AND mutating scripts/release_verify.py
        #    budget=RELEASE_BUDGET -> budget=PR_BUDGET is caught even when unique counts >= 15/6/6!
        def _ref_fn(x: object) -> dict:
            return {
                "status": "pass" if isinstance(x, dict) and x.get("valid") else "fail",
                "rejected": not bool(isinstance(x, dict) and x.get("valid")),
            }

        def _buggy_fn(_x: object) -> dict:
            return {"status": "pass", "rejected": False}

        def _gen(seed: int, **_kw) -> list[dict]:
            return [
                {"input_class": "valid", "input": {"valid": True, "s": seed}},
                {"input_class": "malformed_structure", "input": {"valid": False, "s": seed}},
                {"input_class": "semantic_contradiction", "input": {"valid": False, "c": seed}},
            ]

        drt_mut = run_campaign(
            {"name": "mut", "reference": _ref_fn, "candidate": _buggy_fn}, _gen, budget=PR_BUDGET, seeds=[7]
        )
        self.assertEqual(drt_mut["status"], "fail")

        orig_rv_path = Path(repo_root) / "scripts" / "release_verify.py"
        mut_rv_path = self.base / "mut_release_verify.py"
        orig_src = orig_rv_path.read_text(encoding="utf-8")
        self.assertIn("budget=RELEASE_BUDGET", orig_src)
        mut_src = orig_src.replace(
            "from indraloom.assurance.drt import RELEASE_BUDGET,",
            "from indraloom.assurance.drt import PR_BUDGET, RELEASE_BUDGET,",
            1,
        ).replace("budget=RELEASE_BUDGET", "budget=PR_BUDGET", 1)
        self.assertNotEqual(mut_src, orig_src)
        mut_rv_path.write_text(mut_src, encoding="utf-8")

        spec = importlib.util.spec_from_file_location("mut_release_verify_t15", mut_rv_path)
        assert spec is not None and spec.loader is not None
        mut_rv = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mut_rv)

        repo_path = Path(repo_root)
        tc = mut_rv.compute_target_context(repo_path)
        if (
            shutil.which("lean")
            and shutil.which("lake")
            and os.environ.get("INDRALOOM_SKIP_RELEASE_SELF_TEST") != "1"
        ):
            mut_worker = mut_rv.worker_lean_proof_and_m3_drt(repo_path, tc)
            self.assertNotEqual(mut_worker["status"], "pass")
            self.assertTrue(
                str(mut_worker.get("reason", "")).startswith("budget_preset_mismatch"),
                mut_worker,
            )
            obs_rcpt = mut_worker["evidence"]["drt_receipt"]
        else:
            from indraloom.core import decide as py_decide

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
            mut_worker = mut_rv._make_job_receipt(
                "lean_proof_and_m3_drt",
                "pass",
                tc,
                {
                    "proof_receipt_digest": "a" * 64,
                    "m3_verified": True,
                    "drt_receipt": obs_rcpt,
                },
            )

        # Even though unique counts exceed 15/6/6, PR_BUDGET preset MUST be denied by aggregator!
        self.assertEqual(obs_rcpt["budget_name"], "pr")
        self.assertGreaterEqual(
            obs_rcpt["unique_by_class"]["valid"], RELEASE_BUDGET["min_per_class"]["valid"]
        )
        self.assertGreaterEqual(
            obs_rcpt["unique_by_class"]["malformed_structure"],
            RELEASE_BUDGET["min_per_class"]["malformed_structure"],
        )
        self.assertGreaterEqual(
            obs_rcpt["unique_by_class"]["semantic_contradiction"],
            RELEASE_BUDGET["min_per_class"]["semantic_contradiction"],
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
        self.assertFalse(agg_mut["valid"], agg_mut)
        self.assertEqual(agg_mut["reason"], "budget_preset_mismatch")
        self.assertTrue(any("budget_preset_mismatch" in r for r in agg_mut["reasons"]), agg_mut)

        # 7. Mutant: missing formal tool fails closed in release gate
        import scripts.release_verify as rv

        with patch.object(
            rv,
            "doctor",
            return_value={
                "capabilities": [{"id": "formal-lean", "available": False}],
                "missing_optional": ["lean"],
            },
        ):
            gate_missing = rv.run_release_gate(Path(__file__).resolve().parents[1], require_browser=False)
            self.assertEqual(gate_missing["status"], "inconclusive")
            self.assertFalse(gate_missing["release_eligible"])
            self.assertIn("missing_tool:formal-lean", gate_missing["reasons"])


if __name__ == "__main__":
    unittest.main()
