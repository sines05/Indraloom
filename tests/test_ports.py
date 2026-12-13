"""Tests for X02 Python + Node.js cross-language ledger port and JS comment impact precision."""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

from indraloom.assurance.alignment import run_alignment
from indraloom.core import run
from indraloom.doctor import resolve_requirement
from indraloom.impact import impact

ROOT = Path(__file__).resolve().parents[1]


class CrossLanguagePortTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name).resolve()

    def test_python_vs_nodejs_shared_corpus_passes_and_catches_bigint_float_drift(self):
        corpus = json.loads((ROOT / "examples/assurance/ports/corpus.json").read_text(encoding="utf-8"))
        out = self.work / "out"
        py_argv = [sys.executable, str(ROOT / "examples/assurance/ports/py_driver.py")]
        js_argv = ["node", str(ROOT / "examples/assurance/ports/js_driver.mjs")]

        # 1. Clean cross-language alignment passes across BigInt, NFC Unicode, null-vs-missing, float rejection, TZ, order
        pos = run_alignment(
            ROOT,
            out / "pos",
            reference=py_argv,
            candidate=js_argv,
            cases=corpus,
            seed=11,
        )
        self.assertEqual(pos["status"], "pass", pos)
        self.assertEqual(pos["accounting"]["matched"], 1)

        # 2. Negative control: buggy JS driver losing precision via Number() instead of BigInt() fails!
        neg = run_alignment(
            ROOT,
            out / "neg",
            reference=py_argv,
            candidate=["node", str(ROOT / "examples/assurance/ports/js_driver.mjs"), "--buggy-float"],
            cases=corpus,
            seed=11,
        )
        self.assertEqual(neg["status"], "fail", neg)
        self.assertIn("initial", neg["first_failure"]["first_divergence"]["path"])

        # 3. Missing runtime tool -> inconclusive (never pass!)
        missing_tool = run_alignment(
            ROOT,
            out / "missing_tool",
            reference=py_argv,
            candidate=["nonexistent-node-runtime-xyz", str(ROOT / "examples/assurance/ports/js_driver.mjs")],
            cases=corpus,
            seed=11,
        )
        self.assertEqual(missing_tool["status"], "inconclusive", missing_tool)

    def test_standalone_consumer_project_runs_without_forking_core(self):
        consumer = self.work / "consumer_project"
        shutil.copytree(ROOT / "examples/assurance/ports", consumer)
        res = run(consumer)
        self.assertEqual(res["decision"]["status"], "pass", res)
        self.assertEqual(resolve_requirement("node"), "parity")
        self.assertEqual(resolve_requirement("js"), "parity")

    def test_js_impact_ignores_commented_imports_while_tracking_real_imports(self):
        proj = self.work / "js_proj"
        proj.mkdir()
        (proj / "target.ts").write_text("export const x = 1;\n", encoding="utf-8")
        (proj / "commented.ts").write_text(
            "// import { x } from './target';\n"
            "/* require('./target') */\n"
            "export const url = 'https://example.com';\n",
            encoding="utf-8",
        )
        (proj / "real.ts").write_text(
            "import { x } from './target';\nexport const y = x;\n", encoding="utf-8"
        )

        imp = impact(proj, ["target.ts"])
        self.assertIn("real.ts", imp["affected"])
        self.assertNotIn("commented.ts", imp["affected"])
        self.assertFalse(imp["uncertain"], imp)


if __name__ == "__main__":
    unittest.main()
