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
