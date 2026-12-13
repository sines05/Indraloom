import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

from indraloom.cli import main
from indraloom.lab import run_lab


class LabTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def cli(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main(["--json", "--root", str(self.root), *args])
        return code, json.loads(out.getvalue())

    def test_ad_hoc_command_without_indraloom_toml(self):
        res = run_lab(
            self.root,
            {"kind": "command", "argv": [sys.executable, "-c", "print('ok')"], "require": "^ok$"},
        )
        self.assertEqual(res["scope"], "lab")
        self.assertEqual(res["result"]["status"], "pass")
        self.assertFalse((self.root / "indraloom.toml").exists())
        self.assertTrue((self.root / res["directory"] / "lab.json").is_file())

    def test_cli_lab_mutate_and_diff(self):
        (self.root / "calc.py").write_text("def positive(n):\n    return n > 0\n", encoding="utf-8")
        (self.root / "test_calc.py").write_text(
            "from calc import positive\nassert positive(1)\nassert not positive(0)\n",
            encoding="utf-8",
        )
        code, report = self.cli(
            "lab",
            "mutate",
            "calc.py",
            "--fingerprint",
            "AssertionError",
            "--include",
            "test_calc.py",
            "--",
            sys.executable,
            "test_calc.py",
        )
        self.assertEqual(code, 0, report)
        self.assertEqual(report["result"]["status"], "pass")

        diff_code, diff_report = self.cli(
            "lab",
            "diff",
            "--ref",
            json.dumps([sys.executable, "-c", "import sys; print(sys.stdin.read().upper())"]),
            "--cand",
            json.dumps([sys.executable, "-c", "import sys; print(sys.stdin.read().upper())"]),
            "--cases",
            json.dumps([{"stdin": "hi"}]),
        )
        self.assertEqual(diff_code, 0, diff_report)

    def test_lab_rejects_dependencies_and_symlinks(self):
        with self.assertRaisesRegex(ValueError, "needs"):
            run_lab(self.root, {"kind": "command", "argv": ["true"], "needs": ["a"]})
        outside = self.root.parent / "outside_lab"
        outside.mkdir(exist_ok=True)
        (self.root / ".indraloom").mkdir()
        (self.root / ".indraloom/lab").symlink_to(outside)
        with self.assertRaisesRegex(ValueError, "symlink"):
            run_lab(self.root, {"kind": "command", "argv": [sys.executable, "-c", "print(1)"]})
