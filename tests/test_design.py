import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from indraloom.design import design


class DesignTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.out = self.root / "out"
        self.out.mkdir()
        self.check = dict(kind="visual", expected="a.ppm", candidate="b.ppm")
        (self.root / "a.ppm").write_text("P3\n2 1\n255\n10 35 0 255 255 255\n")
        (self.root / "b.ppm").write_bytes(b"P6\n2 1\n255\n\n#\x00\xff\xff\x00")

    def test_diff(self):
        result = design(self.check, self.root, self.out)
        self.assertEqual(result["status"], "fail")
        self.assertEqual(result["details"]["changed"], 1)
        self.assertEqual(
            (self.out / "diff.ppm").read_bytes(), b"P6\n2 1\n255\n" + bytes([0, 0, 0, 255, 0, 0])
        )
        self.check["threshold"] = 0.5
        self.assertEqual(design(self.check, self.root, self.out)["status"], "pass")

    def test_dimension_mismatch_and_corrupt_data(self):
        candidate = self.root / "b.ppm"
        candidate.write_text("P3 1 1 255 1 1 1")
        self.assertEqual(design(self.check, self.root, self.out)["status"], "fail")
        candidate.write_text("P3 1 1 255 1 1")
        self.assertEqual(design(self.check, self.root, self.out)["status"], "inconclusive")

    def test_example(self):
        root = Path(__file__).resolve().parents[1] / "examples/design"
        check = dict(kind="visual", expected="expected.ppm", candidate="candidate.ppm")
        self.assertEqual(design(check, root, self.out)["status"], "pass")

    @patch("indraloom.design.execute")
    def test_browser_reporting(self, execute):
        check = dict(kind="browser", path="index.html", widths=[320])
        (self.root / "index.html").touch()
        execute.return_value = dict(timed_out=True)
        self.assertEqual(design(check, self.root, self.out)["status"], "inconclusive")
        execute.return_value = dict(timed_out=False, code=0, error=None)
        for views in ([], [dict(width=375, issues=[])], [dict(width=320, issues="")]):
            (self.out / "views.json").write_text(json.dumps(views))
            self.assertEqual(design(check, self.root, self.out)["status"], "inconclusive")
        (self.out / "views.json").write_text(json.dumps([dict(width=320, issues=["Missing title"])]))
        self.assertEqual(design(check, self.root, self.out)["status"], "fail")
