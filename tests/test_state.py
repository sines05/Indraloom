import json
from pathlib import Path
import tempfile
import tomllib
import unittest

from indraloom.exploration import explore


class ExplorationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def run_check(self, **kwargs):
        out = Path(tempfile.mkdtemp(dir=self.root))
        result = explore(dict(driver="driver.py", **kwargs), self.root, out)
        requests = [json.loads(p.read_text()) for p in sorted(out.glob("*/request.json"))]
        return result, requests

    def test_examples(self):
        project = Path(__file__).resolve().parents[1] / "examples/exploration"
        config = tomllib.loads((project / "indraloom.toml").read_text(encoding="utf8"))
        for check, count in zip(config["checks"], [12, 15, 2], strict=True):
            out = self.root / check["id"]
            out.mkdir()
            result = explore(check, project, out)
            self.assertEqual(result["status"], "pass", result)
            self.assertEqual(result["count"], count)

    def test_shortest_counterexample(self):
        (self.root / "driver.py").write_text(
            'import json, sys\na = json.load(sys.stdin)["actions"]\n'
            'print(json.dumps(dict(ok=a != ["b", "a"], witness=dict(history=a))))'
        )
        result, requests = self.run_check(kind="stateful", actions=["a", "b"])
        self.assertEqual(result["status"], "fail")
        self.assertEqual(result["details"]["counterexample"], requests[-1])
        self.assertEqual(
            [r["actions"] for r in requests], [[], ["a"], ["b"], ["a", "a"], ["a", "b"], ["b", "a"]]
        )

    def test_seed(self):
        (self.root / "driver.py").write_text('print(\'{"ok":true,"witness":{"seen":1}}\')')
        check = dict(kind="property", cases=4, domains={"value": list(range(1000))})
        _, first = self.run_check(seed=3, **check)
        _, second = self.run_check(seed=3, **check)
        _, third = self.run_check(seed=4, **check)
        self.assertEqual(first, second)
        self.assertNotEqual([r["inputs"] for r in first], [r["inputs"] for r in third])

    def test_incomplete_evidence(self):
        for reply in [
            {"ok": True},
            {"ok": False, "witness": {"injected": "other"}},
            {"ok": 1, "witness": {"injected": "timeout"}},
        ]:
            (self.root / "driver.py").write_text(f"print({json.dumps(reply)!r})")
            result, _ = self.run_check(kind="fault", faults=["timeout"])
            self.assertEqual((result["status"], result["count"]), ("inconclusive", 0))

    def test_budget(self):
        (self.root / "driver.py").touch()
        result, requests = self.run_check(kind="stateful", actions=["a", "b"], depth=64)
        self.assertEqual(result["status"], "inconclusive")
        self.assertEqual(requests, [])
