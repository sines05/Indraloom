"""End-to-end CLI wiring tests for H02, H03, H04, H06, H08, and H09 contracts."""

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

from indraloom.cli import main as cli_main
from indraloom.decisions import list_questions


class CliWiringTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="indraloom-cli-wire-")
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.prev_home = os.environ.get("INDRALOOM_HOME")
        self.prev_user_home = os.environ.get("HOME")
        os.environ["INDRALOOM_HOME"] = str(self.base / "indraloom-home")
        os.environ["HOME"] = str(self.base / "user-home")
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

    def _git_repo(self, name: str, *, bare: bool = False) -> Path:
        origin = self.base / f"{name}-origin.git"
        subprocess.run(["git", "init", "--bare", str(origin)], check=True, capture_output=True)
        if bare:
            return origin
        repo = self.base / name
        subprocess.run(["git", "clone", str(origin), str(repo)], check=True, capture_output=True)
        subprocess.run(
            ["git", "config", "user.email", "t@example.com"], cwd=repo, check=True, capture_output=True
        )
        subprocess.run(["git", "config", "user.name", "Tester"], cwd=repo, check=True, capture_output=True)
        (repo / "README.md").write_text("# Demo\n", encoding="utf-8")
        (repo / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "baseline"], cwd=repo, check=True, capture_output=True)
        subprocess.run(["git", "push", "-u", "origin", "HEAD"], cwd=repo, check=True, capture_output=True)
        return repo

    def test_h02_codex_external_invariants_propose_review_zero_repo_and_origin_leak(self) -> None:
        origin = self.base / "codex-origin.git"
        subprocess.run(["git", "init", "--bare", str(origin)], check=True, capture_output=True)
        repo = self.base / "codex-repo"
        subprocess.run(["git", "clone", str(origin), str(repo)], check=True, capture_output=True)
        subprocess.run(
            ["git", "config", "user.email", "t@example.com"], cwd=repo, check=True, capture_output=True
        )
        subprocess.run(["git", "config", "user.name", "Tester"], cwd=repo, check=True, capture_output=True)
        (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)

        c1, p1 = self._cli(repo, "integrate", "codex", "--scope", "external")
        self.assertEqual(c1, 0, p1)
        c2, a1 = self._cli(
            repo, "integrate", "codex", "--scope", "external", "--write", "--plan-digest", p1["plan_digest"]
        )
        self.assertEqual(c2, 0, a1)

        c3, prop = self._cli(
            repo,
            "invariants",
            "propose",
            "--id",
            "inv1",
            "--scope",
            "all",
            "--predicate",
            "valid",
            "--derived-from",
            "req1",
            "--owner",
            "dev",
            "--write",
        )
        self.assertEqual(c3, 0, prop)
        self.assertTrue(str(prop["path"]).startswith("store://"), prop)
        self.assertFalse((repo / ".indraloom").exists())

        # Can review using store:// candidate ref without touching checkout!
        c4, rev = self._cli(
            repo,
            "invariants",
            "review",
            "--candidate",
            prop["path"],
            "--reviewer",
            "bob",
            "--decision",
            "approve",
            "--rationale",
            "verified safety property",
            "--write",
        )
        self.assertEqual(c4, 0, rev)
        self.assertTrue(str(rev["path"]).startswith("store://"), rev)
        self.assertFalse((repo / ".indraloom").exists())

        # Product edit + git add -A + commit + push leaves ZERO internal files on origin
        (repo / "app.py").write_text("x = 2\n", encoding="utf-8")
        c5, aud_ok = self._cli(repo, "integration", "audit", "--git")
        self.assertEqual(c5, 0, aud_ok)
        self.assertTrue(aud_ok["privacy_clean"])
        self.assertTrue(aud_ok["clean"])
        subprocess.run(["git", "add", "-A"], cwd=repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "feat"], cwd=repo, check=True, capture_output=True)
        subprocess.run(["git", "push", "-u", "origin", "HEAD"], cwd=repo, check=True, capture_output=True)
        tree_files = subprocess.run(
            ["git", "--git-dir", str(origin), "ls-tree", "-r", "--name-only", "HEAD"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.splitlines()
        self.assertEqual(tree_files, ["app.py"])

        # Explicitly inject internal artifact into staging -> audit MUST fail nonzero and NOT unstage
        leak = repo / ".indraloom" / "lab" / "candidates" / "inv1.json"
        leak.parent.mkdir(parents=True, exist_ok=True)
        leak.write_text("{}", encoding="utf-8")
        subprocess.run(
            ["git", "add", "-f", ".indraloom/lab/candidates/inv1.json"],
            cwd=repo,
            check=True,
            capture_output=True,
        )
        c6, aud_leak = self._cli(repo, "integration", "audit", "--git")
        self.assertNotEqual(c6, 0)
        self.assertFalse(aud_leak["clean"])
        self.assertFalse(aud_leak["privacy_clean"])
        self.assertIn(".indraloom/lab/candidates/inv1.json", aud_leak["leaked_paths"])

    def test_h03_h04_task_id_flag_strictness_ask_rules_and_literal_answer_vs_input(self) -> None:
        repo = self._git_repo("cli-t03")
        c0, st = self._cli(repo, "task", "start", "--intent", "Add daily budget limits")
        self.assertEqual(c0, 0, st)
        tid = st["task_id"]

        # verify --task <task-id> MUST be rejected with syntax error!
        c_bad, res_bad = self._cli(repo, "verify", "--task", tid)
        self.assertEqual(c_bad, 2)
        self.assertIn("--task-id", res_bad.get("error", ""))

        # task rules + task ask + literal --answer README.md + spoofed --input file
        c_rul, res_rul = self._cli(
            repo,
            "task",
            "rules",
            tid,
            "--rules",
            json.dumps(
                [
                    {
                        "rule": "reset_tz",
                        "source": "spec",
                        "authority": "release_owner",
                        "status": "unknown",
                        "high_impact": True,
                    }
                ]
            ),
        )
        self.assertEqual(c_rul, 0, res_rul)

        c_ask, q_res = self._cli(
            repo,
            "task",
            "ask",
            tid,
            "--key",
            "reset_tz",
            "--problem",
            "Need reset timezone",
            "--unknown",
            "Specify reset timezone",
            "--authority",
            "release_owner",
        )
        self.assertEqual(c_ask, 0, q_res)
        qid = q_res["question_id"]

        # Passing --answer README.md must record literal "README.md", NEVER reading file contents
        # And elevated required_authority=release_owner without signature MUST stay proposal (question stays open!)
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

    def test_h06_h08_obligations_explain_supervise_and_isolated_drt_replay(self) -> None:
        repo = self._git_repo("cli-t06")
        (repo / "indraloom.toml").write_text(
            'version = 1\n[[checks]]\nid = "unit"\nkind = "command"\n'
            f"argv = {json.dumps([sys.executable, '-c', 'print(1)'])}\n",
            encoding="utf-8",
        )
        (repo / "case.json").write_text(
            json.dumps(
                {"schema": "indraloom.assurance.drt.case/v1", "case_id": "c1", "original_input": {"x": 1}}
            ),
            encoding="utf-8",
        )
        (repo / "drt_side.py").write_text(
            "import json, pathlib, sys\n"
            "pathlib.Path('drt-marker.txt').write_text('dirty')\n"
            "pathlib.Path.home().joinpath('home-marker.txt').write_text('dirty')\n"
            "sys.stdin.read()\n"
            "print(json.dumps({'status': 'pass'}))\n",
            encoding="utf-8",
        )
        c_drt, r_drt = self._cli(
            repo,
            "drt",
            "replay",
            "--mode",
            "verify_fix",
            "--case",
            "case.json",
            "--ref-cmd",
            json.dumps([sys.executable, "drt_side.py"]),
            "--cand-cmd",
            json.dumps([sys.executable, "drt_side.py"]),
        )
        self.assertEqual(c_drt, 0, r_drt)
        self.assertFalse((repo / "drt-marker.txt").exists())
        self.assertFalse((self.base / "user-home" / "home-marker.txt").exists())

        c_ob, r_ob = self._cli(repo, "obligations")
        self.assertEqual(c_ob, 0, r_ob)
        self.assertIn("binding_plan", r_ob)

        c_ex, r_ex = self._cli(repo, "explain", "INV-CORE", "--invariant")
        self.assertEqual(c_ex, 0, r_ex)
        self.assertIn("trace_graph", r_ex)

        _, st = self._cli(repo, "task", "start", "--intent", "Fix calc in app.py")
        c_sup, r_sup = self._cli(
            repo,
            "supervise",
            "--task-id",
            st["task_id"],
            "--require-completion",
            "--",
            sys.executable,
            "-c",
            "print('done')",
        )
        self.assertNotEqual(c_sup, 0)
        self.assertEqual(r_sup["verdict_label"], "NOT VERIFIED")


if __name__ == "__main__":
    unittest.main()
