"""Tests for F03 Analyzer protocol, Python AST pilot facts, non-import safety, and external CLI provider."""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest

from indraloom.assurance.analyze import AnalysisLimits, Analyzer, PythonASTAnalyzer, run_external_analyzer


class AnalyzeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def test_protocol_and_no_module_import(self):
        analyzer = PythonASTAnalyzer()
        self.assertIsInstance(analyzer, Analyzer)
        canary = self.root / "danger.py"
        canary.write_text(
            "raise RuntimeError('MUST NOT IMPORT THIS MODULE')\ndef ping():\n    return 1\n",
            encoding="utf-8",
        )
        rep = analyzer.analyze(self.root, files=["danger.py"])
        self.assertEqual(rep["coverage"]["files_analyzed"], 1)
        self.assertFalse(rep["coverage"]["truncated"])

    def test_distinguishes_http_fake_db_alias_local_save_di_and_dynamic_import(self):
        sample = self.root / "worker.py"
        sample.write_text(
            "import importlib\n"
            "import sqlite3\n"
            "import requests as http_cli\n"
            "\n"
            "class FakeClient:\n"
            "    def post(self, url):\n"
            "        return {'ok': True}\n"
            "\n"
            "def save(data):\n"
            "    return len(data)\n"
            "\n"
            "def run_job(injected_client, dynamic_sql, mod_name):\n"
            "    fake = FakeClient()\n"
            "    fake.post('/noop')\n"
            "    save({'k': 1})\n"
            "    http_cli.post('https://api.example/submit')\n"
            "    db = sqlite3.connect(':memory:')\n"
            "    db.execute('SELECT * FROM jobs')\n"
            "    db.execute('INSERT INTO jobs VALUES (1)')\n"
            "    db.execute(dynamic_sql)\n"
            "    injected_client.post('/di')\n"
            "    for i in range(3):\n"
            "        try:\n"
            "            break\n"
            "        except RuntimeError:\n"
            "            continue\n"
            "    return importlib.import_module(mod_name)\n",
            encoding="utf-8",
        )
        rep = PythonASTAnalyzer().analyze(self.root, files=["worker.py"])
        facts = rep["facts"]

        def find(substr: str) -> dict:
            for f in facts:
                if substr in f["expression"]:
                    return f
            self.fail(f"Missing fact matching {substr!r}")

        # Local FakeClient.post must NOT look like network_write
        f_fake = find("fake.post")
        self.assertEqual(f_fake["resolution"], "explicit")
        self.assertEqual(f_fake["effect_hint"], "local_call")

        # Local save() must NOT be mislabeled db_write just from name
        f_save = find("save({'k': 1})")
        self.assertEqual(f_save["resolution"], "explicit")
        self.assertEqual(f_save["effect_hint"], "local_call")

        # Aliased requests.post -> network_write
        f_http = find("http_cli.post")
        self.assertEqual(f_http["resolution"], "resolved")
        self.assertEqual(f_http["effect_hint"], "network_write")
        self.assertEqual(f_http["resolved_targets"], ["requests.post"])
        self.assertIn("start_line", f_http["location"])

        # Aliased db.execute -> distinguishes SELECT vs INSERT vs dynamic
        f_sel = find("SELECT * FROM jobs")
        self.assertEqual(f_sel["effect_hint"], "db_read")
        f_ins = find("INSERT INTO jobs")
        self.assertEqual(f_ins["effect_hint"], "db_write")
        f_dyn_sql = find("db.execute(dynamic_sql)")
        self.assertEqual(f_dyn_sql["resolution"], "ambiguous")
        self.assertEqual(f_dyn_sql["effect_hint"], "unknown")

        # Dependency injection -> unresolved, never resolved HTTP
        f_di = find("injected_client.post")
        self.assertEqual(f_di["resolution"], "unresolved")
        self.assertEqual(f_di["effect_hint"], "unknown")
        self.assertTrue(any(u["expression"].startswith("injected_client.post") for u in rep["unresolved"]))

        # Dynamic import + retry loop + exception handler
        f_imp = find("import_module")
        self.assertEqual(f_imp["resolution"], "unresolved")
        self.assertEqual(f_imp["effect_hint"], "dynamic_import")
        self.assertTrue(any(f["kind"] == "retry_loop" and f.get("bounded") is True for f in facts))
        self.assertTrue(any(f["kind"] == "exception_handler" and f.get("swallows") is True for f in facts))

    def test_limits_and_opt_in_external_provider(self):
        (self.root / "big.py").write_text("\n".join(f"x_{i} = {i}" for i in range(40)), encoding="utf-8")
        rep = PythonASTAnalyzer().analyze(self.root, files=["big.py"], limits=AnalysisLimits(max_nodes=10))
        self.assertTrue(rep["coverage"]["truncated"])

        provider = self.root / "ext.py"
        provider.write_text(
            "import json, sys\n"
            "req = json.load(sys.stdin)\n"
            "print(json.dumps({'facts': [{'kind': 'custom', 'files': req['files']}], 'warnings': []}))\n",
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ValueError, "allow_external"):
            run_external_analyzer([sys.executable, str(provider)], self.root, ["big.py"])

        ext_res = run_external_analyzer(
            [sys.executable, str(provider)], self.root, ["big.py"], allow_external=True
        )
        self.assertEqual(ext_res["facts"][0]["files"], ["big.py"])

        bad_provider = self.root / "bad_ext.py"
        bad_provider.write_text("print('{\"facts\": NaN}')\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            run_external_analyzer([sys.executable, str(bad_provider)], self.root, allow_external=True)


if __name__ == "__main__":
    unittest.main()
