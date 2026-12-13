import json
import tempfile
import unittest
from pathlib import Path

from indraloom.exploration import explore


class ExplorationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.driver = self.root / "driver.py"
        self.driver.write_text("""import json, sys
case = json.load(sys.stdin)
witness = {"injected": case.get("fault"), "case": case}
print(json.dumps({"ok": case.get("actions") != ["close"], "witness": witness}))
""")

    def check(self, kind, **options):
        self.out = Path(tempfile.mkdtemp(dir=self.root))
        return explore(dict(kind=kind, driver=self.driver.name, **options), self.root, self.out)

    def test_property_repeatable(self):
        def sample():
            report = self.check("property", domains={"n": [1, 2, 3]}, seed=5, cases=3)
            self.assertEqual((report["status"], report["count"]), ("pass", 3))
            return [json.loads(f.read_text())["inputs"] for f in sorted(self.out.glob("*/request.json"))]

        first = sample()
        self.assertEqual(len(first), 3)
        self.assertEqual(first, sample())

    def test_stateful_stops_at_first_counterexample(self):
        report = self.check("stateful", actions=["open", "close"], depth=2)
        self.assertEqual((report["status"], report["count"]), ("fail", 3))
        self.assertEqual(report["details"]["planned"], 7)
        self.assertEqual(report["details"]["counterexample"]["actions"], ["close"])
        self.assertFalse((self.out / "case-0003").exists())

    def test_fault_requires_confirmation(self):
        self.assertEqual(self.check("fault", faults=["offline"])["status"], "pass")
        self.driver.write_text("""print('{"ok":true,"witness":{"injected":"other"}}')""")
        report = self.check("fault", faults=["offline"])
        self.assertEqual((report["status"], report["count"]), ("inconclusive", 0))

    def test_over_budget_rejected_before_launch(self):
        report = self.check("stateful", actions=["open", "close"], depth=8)
        self.assertEqual(report["status"], "inconclusive")
        self.assertFalse(list(self.out.iterdir()))
