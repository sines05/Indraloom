import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from indraloom.cli import main
from indraloom.core import plan, run
from indraloom.integrate import hook_run, integrate


class IntegrateAndHookTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def cli(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main(["--json", "--root", str(self.root), *args])
        return code, json.loads(out.getvalue())

    def test_hook_stop_blocks_when_unconfigured_or_failing_and_reuses_fresh_pass(self):
        code, res = self.cli("hook", "stop")
        self.assertEqual(code, 2)
        self.assertEqual(res["action"], "block")

        (self.root / "indraloom.toml").write_text(
            f'version = 1\n[[checks]]\nid = "ok"\nkind = "command"\nargv = {json.dumps([sys.executable, "-c", "print(1)"])}\n',
            encoding="utf-8",
        )
        run(self.root)
        code2, res2 = self.cli("hook", "stop")
        self.assertEqual(code2, 0, res2)
        self.assertEqual(res2["action"], "allow")
        self.assertTrue(res2["reused"])

        (self.root / "indraloom.toml").write_text(
            f'version = 1\n[[checks]]\nid = "ok"\nkind = "command"\nargv = {json.dumps([sys.executable, "-c", "raise SystemExit(1)"])}\n',
            encoding="utf-8",
        )
        code3, res3 = self.cli("hook", "stop")
        self.assertEqual(code3, 1)
        self.assertEqual(res3["action"], "block")
        self.assertFalse(res3["reused"])

    def test_integrate_dry_run_and_safe_merge(self):
        (self.root / "indraloom.toml").write_text(
            f'version = 1\n[[checks]]\nid = "ok"\nkind = "command"\nargv = {json.dumps([sys.executable, "-c", "print(1)"])}\n',
            encoding="utf-8",
        )
        pin = plan(self.root)["policy"]
        preview = integrate(self.root, "github-actions", write=False)
        self.assertFalse(preview["written"])
        self.assertIn(pin, preview["files"][0]["content"])
        self.assertFalse((self.root / ".github/workflows/indraloom.yml").exists())

        (self.root / ".mcp.json").write_text('{"mcpServers": {"other": {"command": "x"}}}', encoding="utf-8")
        integrate(self.root, "claude-code", write=True)
        mcp = json.loads((self.root / ".mcp.json").read_text(encoding="utf-8"))
        self.assertIn("other", mcp["mcpServers"])
        self.assertIn("indraloom", mcp["mcpServers"])
        settings = json.loads((self.root / ".claude/settings.json").read_text(encoding="utf-8"))
        self.assertEqual(len(settings["hooks"]["Stop"]), 1)
        # Idempotent second write should not duplicate Stop hook
        integrate(self.root, "claude-code", write=True)
        settings2 = json.loads((self.root / ".claude/settings.json").read_text(encoding="utf-8"))
        self.assertEqual(len(settings2["hooks"]["Stop"]), 1)

    def test_git_hooks_refuses_clobber_unmanaged_and_allows_managed(self):
        subprocess.run(["git", "init"], cwd=self.root, check=True, capture_output=True)
        integrate(self.root, "git-hooks", write=True)
        self.assertTrue((self.root / ".git/hooks/pre-commit").is_file())
        self.assertTrue((self.root / ".git/hooks/pre-push").is_file())
        # Re-writing managed hook succeeds
        integrate(self.root, "git-hooks", write=True)
        # Unmanaged hook must not be overwritten
        (self.root / ".git/hooks/pre-commit").write_text("#!/bin/sh\necho custom\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "unmanaged"):
            integrate(self.root, "git-hooks", write=True)

    def test_pre_push_hook_runs_full_policy(self):
        (self.root / "indraloom.toml").write_text(
            f'version = 1\n[[checks]]\nid = "ok"\nkind = "command"\nargv = {json.dumps([sys.executable, "-c", "print(1)"])}\n',
            encoding="utf-8",
        )
        res = hook_run(self.root, "pre-push")
        self.assertEqual(res["status"], "pass")
        self.assertEqual(res["scope"], "full")

    def test_pre_commit_verifies_git_index_not_working_tree(self):
        def git(*args):
            subprocess.run(["git", *args], cwd=self.root, check=True, capture_output=True)

        git("init")
        git("config", "user.email", "test@example.com")
        git("config", "user.name", "Test")
        prog = "from pathlib import Path; assert Path('data.txt').read_text() == 'ok'"
        (self.root / "data.txt").write_text("ok", encoding="utf-8")
        (self.root / "indraloom.toml").write_text(
            f'version = 1\n[[checks]]\nid = "chk"\nkind = "command"\n'
            f"argv = {json.dumps([sys.executable, '-c', prog])}\n",
            encoding="utf-8",
        )
        git("add", "data.txt", "indraloom.toml")
        git("commit", "-m", "init")

        # Stage bad, then restore working tree to ok -> pre-commit MUST FAIL on staged index
        (self.root / "data.txt").write_text("bad", encoding="utf-8")
        git("add", "data.txt")
        (self.root / "data.txt").write_text("ok", encoding="utf-8")
        res_bad_index = hook_run(self.root, "pre-commit")
        self.assertEqual(res_bad_index["status"], "fail", res_bad_index)
        self.assertEqual(res_bad_index["action"], "block")
        self.assertTrue(res_bad_index["verified_target"].startswith("index:"))

        # Stage ok, then dirty working tree to bad -> pre-commit MUST PASS on staged index
        (self.root / "data.txt").write_text("ok", encoding="utf-8")
        git("add", "data.txt")
        (self.root / "data.txt").write_text("bad", encoding="utf-8")
        res_good_index = hook_run(self.root, "pre-commit")
        self.assertEqual(res_good_index["status"], "pass", res_good_index)
        self.assertEqual(res_good_index["action"], "allow")

    def test_pre_push_verifies_committed_snapshot_not_working_tree(self):
        def git(*args):
            return subprocess.run(
                ["git", *args], cwd=self.root, check=True, capture_output=True, text=True
            ).stdout.strip()

        git("init")
        git("config", "user.email", "test@example.com")
        git("config", "user.name", "Test")
        prog = "from pathlib import Path; assert Path('data.txt').read_text() == 'ok'"
        (self.root / "data.txt").write_text("ok", encoding="utf-8")
        (self.root / "indraloom.toml").write_text(
            f'version = 1\n[[checks]]\nid = "chk"\nkind = "command"\n'
            f"argv = {json.dumps([sys.executable, '-c', prog])}\n",
            encoding="utf-8",
        )
        git("add", "data.txt", "indraloom.toml")
        git("commit", "-m", "good")
        good_oid = git("rev-parse", "HEAD")

        # Commit bad, then make working tree look ok -> pre-push MUST FAIL on committed snapshot
        (self.root / "data.txt").write_text("bad", encoding="utf-8")
        git("add", "data.txt")
        git("commit", "-m", "bad")
        (self.root / "data.txt").write_text("ok", encoding="utf-8")

        res_bad = hook_run(self.root, "pre-push")
        self.assertEqual(res_bad["status"], "fail", res_bad)
        self.assertEqual(res_bad["action"], "block")
        self.assertTrue(res_bad["verified_target"].startswith("commit:"))

        # Explicitly checking the earlier good commit passes
        res_good = hook_run(self.root, "pre-push", refs=[good_oid])
        self.assertEqual(res_good["status"], "pass", res_good)

    def test_pre_push_multi_ref_from_stdin_blocks_on_bad_ref(self):
        def git(*args):
            return subprocess.run(
                ["git", *args], cwd=self.root, check=True, capture_output=True, text=True
            ).stdout.strip()

        git("init")
        git("config", "user.email", "test@example.com")
        git("config", "user.name", "Test")
        prog = "from pathlib import Path; assert Path('data.txt').read_text() == 'ok'"
        (self.root / "data.txt").write_text("ok", encoding="utf-8")
        (self.root / "indraloom.toml").write_text(
            f'version = 1\n[[checks]]\nid = "chk"\nkind = "command"\n'
            f"argv = {json.dumps([sys.executable, '-c', prog])}\n",
            encoding="utf-8",
        )
        git("add", "data.txt", "indraloom.toml")
        git("commit", "-m", "good")
        good_oid = git("rev-parse", "HEAD")

        (self.root / "data.txt").write_text("bad", encoding="utf-8")
        git("add", "data.txt")
        git("commit", "-m", "bad")
        bad_oid = git("rev-parse", "HEAD")

        stdin_lines = (
            f"refs/heads/main {good_oid} refs/heads/main {'0' * 40}\n"
            f"refs/heads/feature {bad_oid} refs/heads/feature {'0' * 40}\n"
        )
        out = io.StringIO()
        old_stdin = sys.stdin
        try:
            sys.stdin = io.StringIO(stdin_lines)
            with contextlib.redirect_stdout(out):
                code = main(["--json", "--root", str(self.root), "hook", "pre-push", "--from-stdin"])
        finally:
            sys.stdin = old_stdin
        res = json.loads(out.getvalue())
        self.assertEqual(code, 1, res)
        self.assertEqual(res["action"], "block")
        self.assertEqual(res["verified_target"], f"commit:{bad_oid[:12]}")

    def test_antigravity_integrate_dry_run_merge_and_idempotency(self):
        preview = integrate(self.root, "antigravity", write=False)
        self.assertFalse(preview["written"])
        paths = {item["path"] for item in preview["files"]}
        self.assertEqual(
            paths,
            {".agents/skills/indraloom/SKILL.md", ".agents/rules/indraloom.md", ".agents/hooks.json"},
        )
        self.assertFalse((self.root / ".agents/hooks.json").exists())

        (self.root / ".agents").mkdir(parents=True, exist_ok=True)
        (self.root / ".agents/hooks.json").write_text(
            json.dumps({"other-hook": {"Stop": [{"type": "command", "command": "echo ok"}]}}),
            encoding="utf-8",
        )
        integrate(self.root, "antigravity", write=True)
        integrate(self.root, "antigravity", write=True)

        skill_text = (self.root / ".agents/skills/indraloom/SKILL.md").read_text(encoding="utf-8")
        self.assertIn("state machines", skill_text)
        rule_text = (self.root / ".agents/rules/indraloom.md").read_text(encoding="utf-8")
        self.assertIn("trigger: always_on", rule_text)
        hooks = json.loads((self.root / ".agents/hooks.json").read_text(encoding="utf-8"))
        self.assertIn("other-hook", hooks)
        self.assertIn("indraloom-verify-gate", hooks)
        stop_cmd = hooks["indraloom-verify-gate"]["Stop"][0]["command"]
        self.assertIn("--format antigravity", stop_cmd)

    def _run_antigravity_stop_cli(self, payload: dict | str) -> tuple[int, dict]:
        out = io.StringIO()
        raw = payload if isinstance(payload, str) else json.dumps(payload)
        old_stdin = sys.stdin
        try:
            sys.stdin = io.StringIO(raw)
            with contextlib.redirect_stdout(out):
                code = main(["--root", str(self.root), "hook", "stop", "--format", "antigravity"])
        finally:
            sys.stdin = old_stdin
        return code, json.loads(out.getvalue())

    def test_antigravity_stop_hook_contract(self):
        # Unconfigured project blocks stopping with exit 0 + decision="continue"
        code0, res0 = self._run_antigravity_stop_cli({"terminationReason": "NO_TOOL_CALL", "executionNum": 0})
        self.assertEqual(code0, 0)
        self.assertEqual(res0["decision"], "continue")
        self.assertTrue(res0["reason"])

        # Reached max continuations allows stop cleanly (never claiming completion)
        code_cap, res_cap = self._run_antigravity_stop_cli(
            {"terminationReason": "NO_TOOL_CALL", "executionNum": 2}
        )
        self.assertEqual(code_cap, 0)
        self.assertEqual(
            res_cap,
            {"decision": "allow", "completion_allowed": False, "max_continuations_reached": True},
        )

        # User cancellation allows stop immediately
        code_cancel, res_cancel = self._run_antigravity_stop_cli(
            {"terminationReason": "USER_CANCELED", "executionNum": 0}
        )
        self.assertEqual(code_cancel, 0)
        self.assertEqual(res_cancel, {"decision": "allow"})

        # Passing verification allows stop
        (self.root / "indraloom.toml").write_text(
            f'version = 1\n[[checks]]\nid = "ok"\nkind = "command"\nargv = {json.dumps([sys.executable, "-c", "print(1)"])}\n',
            encoding="utf-8",
        )
        run(self.root)
        code_pass, res_pass = self._run_antigravity_stop_cli(
            {"terminationReason": "NO_TOOL_CALL", "executionNum": 0}
        )
        self.assertEqual(code_pass, 0)
        self.assertEqual(res_pass, {"decision": "allow"})

    def test_antigravity_stop_hook_handles_empty_v2_manifest_fail_closed(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            init_code = main(["--json", "--root", str(self.root), "init"])
        self.assertEqual(init_code, 0, out.getvalue())

        ag = integrate(self.root, "antigravity", write=True)
        self.assertTrue(ag["written"])
        gh = integrate(self.root, "github-actions", write=False)
        self.assertRegex(gh["files"][0]["content"], r"--policy-pin [0-9a-f]{64}")

        code, res = self._run_antigravity_stop_cli({"terminationReason": "NO_TOOL_CALL", "executionNum": 0})
        self.assertEqual(code, 0)
        self.assertEqual(res["decision"], "continue")
        self.assertIn("No checks configured", res["reason"])
