import importlib.util
from pathlib import Path
import tempfile
import tomllib
import unittest

from indraloom.hypotheses import hypothesis


class HypothesisTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.check = dict(driver="driver.py", domains={"x": {"min": 0, "max": 1000}}, cases=100, seed=7)

    def run_driver(self, body):
        (self.root / "driver.py").write_text("def property(data):\n    " + body, encoding="utf-8")
        return hypothesis(self.check, self.root, self.root)

    def test_invalid(self):
        for domain in ([], {"min": 2, "max": 1}, {"min": False, "max": 2}):
            self.check["domains"]["x"] = domain
            self.assertEqual(self.run_driver("return True")["status"], "inconclusive")

    @unittest.skipUnless(importlib.util.find_spec("hypothesis"), "needs property extra")
    def test_example(self):
        root = Path(__file__).resolve().parents[1] / "examples/hypothesis"
        check = tomllib.loads((root / "indraloom.toml").read_text())["checks"][0]
        result = hypothesis(check, root, self.root)
        self.assertEqual(result["status"], "pass", result)
        self.assertGreater(result["count"], 0)

    @unittest.skipUnless(importlib.util.find_spec("hypothesis"), "needs property extra")
    def test_shrink(self):
        result = self.run_driver('print("noise"); return data.pop("x") < 17')
        self.assertEqual(result["status"], "fail", result)
        self.assertEqual(result["details"]["counterexample"], {"x": 17})

    def test_driver_errors(self):
        for body in ("raise AssertionError()", "return 0"):
            result = self.run_driver(body)
            self.assertEqual(result["status"], "inconclusive")
            self.assertNotIn("counterexample", result["details"])
