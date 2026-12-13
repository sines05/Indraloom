import json
from pathlib import Path
import sys
import tempfile
import unittest

from indraloom.bench import benchmark


class BenchmarkTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.out = self.root / "results"

    def run_commands(self, commands):
        spec = {
            "variants": {k: [sys.executable, "-c", v] for k, v in commands.items()},
            "cases": {
                "negative": {"input": False, "accepted": False},
                "positive": {"input": True, "accepted": True, "output": 1},
            },
        }
        (self.root / "cases.json").write_text(json.dumps(spec))
        return benchmark(self.root, Path("cases.json"), self.out)

    def test_example(self):
        report = benchmark(
            Path(__file__).resolve().parents[1], Path("examples/bench/manifest.json"), self.out
        )
        self.assertEqual(report["status"], "pass")
        self.assertEqual(report, json.loads((self.out / "benchmark.json").read_text()))
        self.assertEqual(report["paired"]["direct"]["ties"], 4)

    def test_false_accept_and_wrong_output(self):
        report = self.run_commands(
            {
                "constant": "import json; print(json.dumps(dict(accepted=True, output=True)))",
                "correct": "import json; print(json.dumps(dict(accepted=json.loads(input()), output=1, "
                "tokens=2, cost_usd=0.5)))",
            }
        )
        self.assertEqual(report["status"], "fail")
        self.assertEqual(report["variants"]["constant"]["false_accepts"], 1)
        self.assertEqual(report["paired"]["correct"]["wins"], 2)
        good = report["variants"]["correct"]
        self.assertEqual(good["tokens"]["total"], 4)
        self.assertEqual(good["cost_usd"]["mean"], 0.5)
        self.assertGreater(good["latency_ms"]["mean"], 0)

    def test_errors(self):
        report = self.run_commands({"bad": "print('invalid')", "error": "raise SystemExit(1)"})
        self.assertEqual(report["status"], "inconclusive")
        self.assertEqual(report["paired"]["error"]["unscored"], 2)
        self.assertEqual(self.run_commands({})["status"], "inconclusive")

    def test_guidance_level_and_prompt_bytes_metadata(self):
        spec = {
            "variants": {
                "native": {
                    "argv": [
                        sys.executable,
                        "-c",
                        "import json; print(json.dumps(dict(accepted=json.loads(input()))))",
                    ],
                    "guidance_level": "native",
                    "prompt_bytes": 180,
                },
                "guided": {
                    "argv": [
                        sys.executable,
                        "-c",
                        "import json; print(json.dumps(dict(accepted=json.loads(input()))))",
                    ],
                    "guidance_level": "guided",
                    "prompt_bytes": 2400,
                },
            },
            "cases": {"ok": {"input": True, "accepted": True}},
        }
        (self.root / "meta.json").write_text(json.dumps(spec), encoding="utf-8")
        report = benchmark(self.root, Path("meta.json"), self.out)
        self.assertEqual(report["status"], "pass")
        self.assertEqual(report["variants"]["native"]["guidance_level"], "native")
        self.assertEqual(report["variants"]["guided"]["prompt_bytes"], 2400)
