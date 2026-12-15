import shutil
import sys
import tempfile
import unittest
from pathlib import Path

from indraloom.calibration import calibration
from indraloom.core import run


class CalibrationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.out = self.root / "out"
        self.out.mkdir()
        (self.root / "checker.py").write_text(
            "import sys; from pathlib import Path\n"
            "t = Path(sys.argv[1]).read_text()\n"
            "if 'BUG' in t:\n    print('CAUGHT', file=sys.stderr)\n    sys.exit(1)\n",
            encoding="utf-8",
        )
        (self.root / "good.txt").write_text("ok", encoding="utf-8")
        (self.root / "bad.txt").write_text("BUG", encoding="utf-8")
        self.check = {
            "kind": "calibration",
            "argv": [sys.executable, "checker.py", "{target}"],
            "positive": "good.txt",
            "negative": "bad.txt",
            "fingerprint": "CAUGHT",
            "include": ["checker.py"],
        }

    def test_positive_and_negative_pass(self):
        res = calibration(self.check, self.root, self.out)
        self.assertEqual((res["status"], res["count"]), ("pass", 2), res)

    def test_vacuous_negative_fails(self):
        (self.root / "bad.txt").write_text("clean", encoding="utf-8")
        res = calibration(self.check, self.root, self.out)
        self.assertEqual(res["status"], "fail", res)
        self.assertIn("vacuous", res["summary"])

    def test_positive_failure_is_inconclusive(self):
        (self.root / "good.txt").write_text("BUG", encoding="utf-8")
        res = calibration(self.check, self.root, self.out)
        self.assertEqual(res["status"], "inconclusive")

    def test_path_safety_and_example(self):
        self.assertEqual(
            calibration({**self.check, "negative": "good.txt"}, self.root, self.out)["status"], "inconclusive"
        )
        self.assertEqual(
            calibration({**self.check, "positive": "../x.txt"}, self.root, self.out)["status"], "inconclusive"
        )
        demo_src = Path(__file__).resolve().parents[1] / "examples/calibration"
        demo = self.root / "calibration_demo"
        shutil.copytree(demo_src, demo)
        self.assertEqual(run(demo)["decision"]["status"], "pass")
