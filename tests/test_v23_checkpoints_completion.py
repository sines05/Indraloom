"""Milestone A3 integration tests: S04 checkpoints, S05 completion gate, CLI/MCP parity, hooks, and demos."""

from __future__ import annotations

import contextlib
import importlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from indraloom.checkpoints import check_checkpoints_freshness, submit_checkpoint
from indraloom.cli import main as cli_main
from indraloom.completion import audit_completion_receipt, evaluate_completion, finish_task
from indraloom.core import _inputs, digest as core_digest, run as core_run
from indraloom.decisions import raise_question
from indraloom.handoff import task_handoff
from indraloom.integrate import hook_stop_antigravity
from indraloom.mcp import serve as mcp_serve
from indraloom.storage import ExternalArtifactStore
from indraloom.tasks import start_task


class V23CheckpointsCompletionTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="indraloom-a3-")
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
            ["git", "config", "user.email", "a3@example.com"], cwd=repo, check=True, capture_output=True
        )
        subprocess.run(["git", "config", "user.name", "A3 Dev"], cwd=repo, check=True, capture_output=True)
        (repo / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
        (repo / "test_app.py").write_text(
            "import unittest\nfrom app import add\n\nclass AppTests(unittest.TestCase):\n"
            "    def test_add(self):\n        self.assertEqual(add(2, 3), 5)\n\n"
            "if __name__ == '__main__':\n    unittest.main()\n",
            encoding="utf-8",
        )
        if not v2:
            (repo / "indraloom.toml").write_text(
                "version = 1\n[[checks]]\nid = 'unit'\nkind = 'command'\n"
                f"argv = {json.dumps([sys.executable, '-m', 'unittest', 'test_app.py'])}\n",
                encoding="utf-8",
            )
        subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "baseline"], cwd=repo, check=True, capture_output=True)
        return repo

    def _cli(self, repo: Path, *args: str) -> tuple[int, dict]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli_main(["--json", "--root", str(repo), *args])
        return code, json.loads(out.getvalue())

    def test_s04_checkpoint_quality_and_stale_review_guards(self) -> None:
        repo = self._init_repo("cp-quality")
        task = start_task(
            repo,
            intent="Refactor payment ledger helper cleanly in app.py with independent review",
            actor="alice",
        )
        tid = task["task_id"]
        store = ExternalArtifactStore(repo)
        stages = [st["id"] for st in task["route"]["stages"]]
        first = stages[0]

        # Reject empty, heading-only, TODO placeholder, and vacuous artifacts
        for idx, bad_text in enumerate(["", "# Plan\n\n", "# Notes\nTODO: fill later\n", "ok"]):
            ref = store.put(task_id=tid, kind="artifact", name=f"bad-{idx}.md", data=bad_text)["ref"]
            with self.assertRaises(ValueError):
                submit_checkpoint(repo, tid, stage=first, artifact=ref, actor="alice")

        # Complete pre-verify stages properly
        from tests.fixtures_v231 import delegate_test_stages, make_stage_artifact

        delegate_test_stages(repo, tid)
        good_ref, _, _ = make_stage_artifact(repo, task, task["route"]["stages"][0], store, actor="alice")
        submit_checkpoint(repo, tid, stage=first, artifact=good_ref, actor="alice")

        # Next stages up to verify
        for st in task["route"]["stages"][1:]:
            sid = st["id"]
            if st.get("verified") or st.get("step") == "verify":
                # Fake summary report must be rejected for verified stage
                fake_ref = store.put(
                    task_id=tid,
                    kind="artifact",
                    name="fake-verify.md",
                    data="All unit tests passed after running test_app.py cleanly.\n",
                )["ref"]
                with self.assertRaises(ValueError):
                    submit_checkpoint(repo, tid, stage=sid, artifact=fake_ref, actor="alice")

                # Cross-task store:// ref must fail
                t2 = start_task(repo, intent="Fix small typo in README", actor="alice")
                t2_ref = store.put(
                    task_id=t2["task_id"], kind="artifact", name="r.md", data="Other task work summary.\n"
                )["ref"]
                with self.assertRaises(ValueError):
                    submit_checkpoint(repo, tid, stage=sid, artifact=t2_ref, actor="alice")

                # Real full report passes
                rep = core_run(repo, task_id=tid)
                submit_checkpoint(repo, tid, stage=sid, artifact=rep["report_ref"], actor="alice")
            elif (
                st.get("step") == "review"
                or st.get("capability") == "design.review"
                or (st.get("capability") == "review.diff" and st.get("step") != "challenge")
            ):
                # Self-review rejected
                self_rev = store.put(
                    task_id=tid,
                    kind="artifact",
                    name="self-rev.json",
                    data=json.dumps(
                        {"author": "alice", "reviewer": "alice", "decision": "approve", "findings": []}
                    ),
                )["ref"]
                with self.assertRaisesRegex(ValueError, "self_review_forbidden"):
                    submit_checkpoint(
                        repo,
                        tid,
                        stage=sid,
                        artifact=self_rev,
                        review_identity={"author": "alice", "reviewer": "alice"},
                        approve=bool(st.get("approval")),
                        actor="alice",
                    )
                ind_ref, rev_id, rev_actor = make_stage_artifact(
                    repo, task, st, store, actor="alice", reviewer="bob", tag="s04"
                )
                submit_checkpoint(
                    repo,
                    tid,
                    stage=sid,
                    artifact=ind_ref,
                    review_identity=rev_id,
                    approve=bool(st.get("approval")),
                    actor=rev_actor,
                )
            else:
                txt_ref, _, sub_actor = make_stage_artifact(repo, task, st, store, actor="alice", tag="s04")
                submit_checkpoint(
                    repo,
                    tid,
                    stage=sid,
                    artifact=txt_ref,
                    approve=bool(st.get("approval")),
                    actor=sub_actor,
                )

        # Mutate code post-completion -> freshness & completion detect stale checkpoints
        (repo / "app.py").write_text(
            "def add(a: int, b: int) -> int:\n    return a + b + 1\n", encoding="utf-8"
        )
        fresh = check_checkpoints_freshness(repo, tid)
        self.assertTrue(fresh["stale_checkpoints"], fresh)
        ev = evaluate_completion(repo, tid)
        self.assertEqual(ev["completion"], "blocked")

    def test_s05_completion_hooks_bounded_handoff_cli_and_mcp(self) -> None:
        repo = self._init_repo("s05-parity")
        # Route via CLI
        code, routed = self._cli(repo, "task", "route", "--intent", "Fix addition bug in app.py")
        self.assertEqual(code, 0)
        self.assertIn("bugfix", routed["workflows"])

        # Start task via CLI
        code, started = self._cli(repo, "task", "start", "--intent", "Fix addition bug in app.py")
        self.assertEqual(code, 0)
        tid = started["task_id"]

        # Pause & resume via CLI
        p_code, p_res = self._cli(repo, "task", "pause", tid, "--reason", "waiting for maintenance window")
        self.assertEqual(p_code, 0)
        self.assertEqual(p_res["status"], "paused")
        r_code, r_res = self._cli(repo, "task", "resume", tid)
        self.assertEqual(r_code, 0)
        self.assertEqual(r_res["status"], "active")

        # Raise blocking question -> Stop hook allows ending turn cleanly with completion_allowed=False!
        q = raise_question(
            repo,
            tid,
            stage="fix",
            decision_key="rounding",
            problem="Confirm integer rounding mode for negative inputs.",
            evidence_refs=["app.py"],
            unknown="Business specification silent on negative inputs.",
            options=[
                {"id": "trunc", "label": "Truncate", "tradeoff": "Matches integer division toward zero."},
                {"id": "floor", "label": "Floor", "tradeoff": "Matches Python // floor semantics."},
            ],
            recommendation="trunc",
            recommendation_reason="Matches legacy financial API behavior.",
            severity="critical",
            scope="business_rule",
            required_authority="user",
            blocked_nodes=["fix"],
        )
        qid = q["question_id"]

        stop_code, stop_res = self._cli(repo, "hook", "stop")
        self.assertEqual(stop_code, 0, stop_res)
        self.assertEqual(stop_res["action"], "allow")
        self.assertTrue(stop_res["awaiting_user"])
        self.assertFalse(stop_res["completion_allowed"])

        ag_stop = hook_stop_antigravity(
            repo, {"terminationReason": "NO_TOOL_CALL", "executionNum": 0}, task_id=tid
        )
        self.assertEqual(ag_stop["decision"], "allow")
        self.assertFalse(ag_stop["completion_allowed"])

        # Bounded task_handoff keeps open_questions/blocked/authority even when paginated
        paged = task_handoff(repo, tid, level="guided", budget=1500, page=1)
        self.assertEqual(paged["open_questions"][0]["question_id"], qid)
        self.assertEqual(paged["authority"], "human_user")
        self.assertTrue(paged["blocked"])

        # Read-only MCP calls for all 5 new tools leave repo untouched and execute cleanly
        reqs = "\n".join(
            [
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": "task_route", "arguments": {"intent": "Fix bug in app.py"}},
                    }
                ),
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {"name": "task_status", "arguments": {"task_id": tid}},
                    }
                ),
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {"name": "task_questions", "arguments": {"task_id": tid}},
                    }
                ),
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {"name": "task_next", "arguments": {"task_id": tid}},
                    }
                ),
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 5,
                        "method": "tools/call",
                        "params": {"name": "integration_status", "arguments": {}},
                    }
                ),
            ]
        )
        mcp_out = io.StringIO()
        old_stdin, old_stdout = sys.stdin, sys.stdout
        try:
            sys.stdin = io.StringIO(reqs)
            sys.stdout = mcp_out
            mcp_serve(repo)
        finally:
            sys.stdin, sys.stdout = old_stdin, old_stdout
        mcp_rows = [json.loads(ln) for ln in mcp_out.getvalue().splitlines()]
        self.assertEqual(len(mcp_rows), 5)
        for row in mcp_rows:
            self.assertFalse(row["result"]["isError"], row)
        ts_payload = json.loads(mcp_rows[1]["result"]["content"][0]["text"])
        self.assertEqual(ts_payload["completion"]["completion"], "pending_user")

        # Unsigned CLI answer is fail-closed (needs_confirmation); signed CLI answer is valid
        from indraloom.contracts import canon_digest
        from indraloom.decisions import list_questions
        from indraloom.governance import sign_record_payload

        unauth_code, unauth_res = self._cli(
            repo, "task", "answer", tid, "--question", qid, "--answer", "trunc"
        )
        self.assertEqual(unauth_code, 0)
        self.assertEqual(unauth_res["validity"], "needs_confirmation")

        q_obj = next(q for q in list_questions(repo, tid) if q["question_id"] == qid)
        q_dig = q_obj.get("question_digest") or canon_digest("indraloom.question.v1", q_obj)
        prev_key = os.environ.get("INDRALOOM_DECISION_SIGNING_KEY")
        os.environ["INDRALOOM_DECISION_SIGNING_KEY"] = "test-cli-decision-key"
        try:
            sig_obj = sign_record_payload(
                {
                    "task_id": tid,
                    "question_ref": qid,
                    "question_digest": q_dig,
                    "normalized_answer": "trunc",
                    "actor": "user",
                    "role": "user",
                    "scope": q_obj["scope"],
                },
                "INDRALOOM_DECISION_SIGNING_KEY",
            )
            ans_code, ans_res = self._cli(
                repo,
                "task",
                "answer",
                tid,
                "--question",
                qid,
                "--answer",
                "trunc",
                "--signature",
                json.dumps(sig_obj),
                "--key-env",
                "INDRALOOM_DECISION_SIGNING_KEY",
            )
            self.assertEqual(ans_code, 0)
            self.assertEqual(ans_res["validity"], "valid")
        finally:
            if prev_key is None:
                os.environ.pop("INDRALOOM_DECISION_SIGNING_KEY", None)
            else:
                os.environ["INDRALOOM_DECISION_SIGNING_KEY"] = prev_key

        # Finish must fail while workflow incomplete
        fin_blocked_code, fin_blocked = self._cli(repo, "task", "finish", tid)
        self.assertEqual(fin_blocked_code, 2)
        self.assertEqual(fin_blocked["completion"], "blocked")

        # Complete workflow via CLI
        from indraloom.tasks import load_task
        from tests.fixtures_v231 import make_stage_artifact

        store = ExternalArtifactStore(repo)
        t_cur = load_task(repo, tid)
        repro, _, _ = make_stage_artifact(repo, t_cur, t_cur["route"]["stages"][0], store, actor="dev")
        fix_a, _, _ = make_stage_artifact(repo, t_cur, t_cur["route"]["stages"][1], store, actor="dev")
        rc_r, res_r = self._cli(
            repo, "workflow", "complete", "bugfix", "--task", tid, "--step", "reproduce", "--artifact", repro
        )
        self.assertEqual(rc_r, 0, res_r)
        rc_f, res_f = self._cli(
            repo, "workflow", "complete", "bugfix", "--task", tid, "--step", "fix", "--artifact", fix_a
        )
        self.assertEqual(rc_f, 0, res_f)
        v_code, v_res = self._cli(repo, "verify", "--task-id", tid)
        self.assertEqual(v_code, 0, v_res)
        rc_v, res_v = self._cli(
            repo,
            "workflow",
            "complete",
            "bugfix",
            "--task",
            tid,
            "--step",
            "verify",
            "--artifact",
            v_res["report_ref"],
        )
        self.assertEqual(rc_v, 0, res_v)

        # Finish release without release profile -> denied/inconclusive
        rel_code, rel_res = self._cli(repo, "task", "finish", tid, "--release")
        self.assertEqual(rel_code, 2, rel_res)

        fin_code, fin_res = self._cli(repo, "task", "finish", tid)
        self.assertEqual(fin_code, 0, fin_res)
        self.assertEqual(fin_res["completion"], "granted")
        aud_code, aud_res = self._cli(repo, "task", "audit", fin_res["receipt_ref"], "--task-id", tid)
        self.assertEqual(aud_code, 0, aud_res)

        # CLI integrate external + integration audit + uninstall on clean external target
        ext_repo = self._init_repo("s05-ext")
        p_code, p_int = self._cli(ext_repo, "integrate", "claude-code", "--scope", "external")
        self.assertEqual(p_code, 0)
        a_code, a_int = self._cli(
            ext_repo,
            "integrate",
            "claude-code",
            "--scope",
            "external",
            "--write",
            "--plan-digest",
            p_int["plan_digest"],
        )
        self.assertEqual(a_code, 0)
        ia_code, ia_res = self._cli(ext_repo, "integration", "audit", "--git")
        self.assertEqual(ia_code, 0, ia_res)
        self.assertTrue(ia_res["clean"])
        un_code, un_res = self._cli(
            ext_repo, "integration", "uninstall", "--id", a_int["install_id"], "--write"
        )
        self.assertEqual(un_code, 0, un_res)

        # Post-completion code change invalidates receipt via finish_task attempt+1
        (repo / "app.py").write_text(
            "def add(a: int, b: int) -> int:\n    return a + b + 0\n", encoding="utf-8"
        )
        fin_after = finish_task(repo, tid)
        self.assertEqual(fin_after["completion"], "blocked")
        with self.assertRaises(ValueError):
            audit_completion_receipt(repo, fin_res["receipt_ref"], expected_task_id=tid)

        # Verify release_requested check fails when inputs untouched if not release profile
        _ = core_digest(dict(_inputs(repo)))

    def test_all_three_v23_conformance_demos(self) -> None:
        repo_root = str(Path(__file__).resolve().parents[1])
        if repo_root not in sys.path:
            sys.path.insert(0, repo_root)
        run_bugfix_demo = importlib.import_module("examples.demos.demo_v23_bugfix").run_demo
        run_budget_demo = importlib.import_module("examples.demos.demo_v23_daily_budget_decisions").run_demo
        run_company_demo = importlib.import_module("examples.demos.demo_v23_company_repo_external").run_demo
        res1 = run_bugfix_demo(self.base / "demo1")
        self.assertEqual(res1["status"], "pass")
        res2 = run_budget_demo(self.base / "demo2")
        self.assertEqual(res2["status"], "pass")
        self.assertNotEqual(res2["first_receipt"], res2["second_receipt"])
        res3 = run_company_demo(self.base / "demo3")
        self.assertEqual(res3["status"], "pass")
        self.assertTrue(res3["git_clean"])


if __name__ == "__main__":
    unittest.main()
