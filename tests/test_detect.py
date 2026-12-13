import contextlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from indraloom.cli import main
from indraloom.detect import detect_stack, suggest


class DetectTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def test_detect_stack_languages_and_layout(self):
        (self.root / "app.py").write_text("x = 1\n", encoding="utf-8")
        (self.root / "web/index.html").parent.mkdir()
        (self.root / "web/index.html").write_text("<h1>Hi</h1>", encoding="utf-8")
        (self.root / "web/tokens.json").write_text('{"min_font_px": 14}', encoding="utf-8")
        (self.root / "package.json").write_text(
            json.dumps({"devDependencies": {"playwright": "^1.49.0", "vitest": "^2.0.0"}}),
            encoding="utf-8",
        )
        (self.root / "pyproject.toml").write_text('[project]\nname="demo"\n', encoding="utf-8")

        stack = detect_stack(self.root)
        self.assertIn("python", stack["languages"])
        self.assertIn("html", stack["languages"])
        self.assertIn("node", stack["tools"])
        self.assertIn("playwright", stack["tools"])
        self.assertIn("vitest", stack["tools"])
        self.assertIn("pyproject", stack["tools"])
        self.assertTrue(stack["layout"]["has_design_tokens"])
        self.assertFalse(stack["layout"]["has_policy"])

    def test_suggest_from_git_diff(self):
        def git(*args):
            subprocess.run(["git", *args], cwd=self.root, check=True, capture_output=True)

        git("init")
        git("config", "user.email", "test@example.com")
        git("config", "user.name", "Test")
        (self.root / "index.html").write_text("<h1>Start</h1>", encoding="utf-8")
        git("add", "index.html")
        git("commit", "-m", "init")

        (self.root / "index.html").write_text("<h1>Updated</h1>", encoding="utf-8")
        report = suggest(self.root, "HEAD")
        self.assertEqual(report["changed"], ["index.html"])
        cap_ids = [c["id"] for c in report["suggested_capabilities"]]
        self.assertTrue(any(cid.startswith("design.") for cid in cap_ids))
        self.assertIn("design-sprint", report["suggested_workflows"])
        self.assertTrue(any("indraloom lab ui index.html" in a for a in report["next_actions"]))

    def test_cli_inspect_and_suggest_exit_zero(self):
        (self.root / "main.py").write_text("print(1)\n", encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["--root", str(self.root), "--json", "inspect"]), 0)
            self.assertEqual(main(["--root", str(self.root), "--json", "suggest"]), 0)
