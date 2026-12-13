"""Frozen v1 compatibility contract tests (schema 1, exit codes, read-only metadata, packaging)."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from indraloom.cli import main
from indraloom.config import load
from indraloom.eval_bench import calibrate_dataset, run_eval
from indraloom.handoff import handoff
from indraloom.lab import run_lab
from indraloom.mcp import _reply
from indraloom.regressions import crystallize

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).resolve().parent / "fixtures"


def _load_fixture(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


class V1CompatibilityTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def cli(self, *args: str) -> tuple[int, dict]:
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(["--json", "--root", str(self.root), *args])
        return code, json.loads(out.getvalue())

    def test_v1_fixtures_are_sanitized(self):
        for path in sorted(FIXTURES.glob("*.json")):
            raw = path.read_text(encoding="utf-8")
            self.assertNotIn("/home/", raw, path.name)
            self.assertNotIn("/Users/", raw, path.name)
            self.assertNotIn("sk-", raw, path.name)
            self.assertNotIn("ghp_", raw, path.name)
            self.assertNotIn("Bearer ", raw, path.name)

    def test_v1_plan_run_lab_regression_handoff_mcp_schemas_and_exit_codes(self):
        (self.root / "driver.py").write_text(
            "import json, sys\n"
            "req = json.load(sys.stdin)\n"
            "x = req['inputs']['x']\n"
            "print(json.dumps({'ok': x < 5, 'witness': req}))\n",
            encoding="utf-8",
        )
        (self.root / "indraloom.toml").write_text(
            "version = 1\n"
            "[[checks]]\n"
            'id = "smoke"\n'
            'kind = "command"\n'
            f"argv = {json.dumps([sys.executable, '-c', 'print(1)'])}\n"
            "[[checks]]\n"
            'id = "second"\n'
            'kind = "command"\n'
            'needs = ["smoke"]\n'
            f"argv = {json.dumps([sys.executable, '-c', 'print(2)'])}\n"
            "[[contracts]]\n"
            'id = "core"\n'
            'expect = "Smoke passes"\n'
            'require = ["smoke", "second"]\n',
            encoding="utf-8",
        )

        # Exit code 0: verify pass
        code_plan, plan_rep = self.cli("plan")
        self.assertEqual(code_plan, 0)
        plan_gold = _load_fixture("plan.json")
        self.assertTrue(set(plan_gold.keys()).issubset(plan_rep.keys()))
        self.assertEqual(plan_rep["schema"], 1)
        self.assertEqual(plan_rep["scope"], "full")
        for ck in plan_rep["checks"]:
            self.assertTrue(set(plan_gold["checks"][0].keys()).issubset(ck.keys()))

        code_run, run_rep = self.cli("verify")
        self.assertEqual(code_run, 0)
        run_gold = _load_fixture("run.json")
        self.assertTrue(set(run_gold.keys()).issubset(run_rep.keys()))
        self.assertTrue(set(run_gold["decision"].keys()).issubset(run_rep["decision"].keys()))
        for ev in run_rep["evidence"]:
            self.assertTrue(set(run_gold["evidence"][0].keys()).issubset(ev.keys()))

        # Lab + Crystallize schema compatibility
        lab_rep = run_lab(
            self.root,
            {"kind": "property", "driver": "driver.py", "seed": 1, "cases": 10, "domains": {"x": [1, 10]}},
        )
        lab_gold = _load_fixture("lab.json")
        self.assertTrue(set(lab_gold.keys()).issubset(lab_rep.keys()))
        self.assertEqual(lab_rep["schema"], 1)
        self.assertEqual(lab_rep["result"]["status"], "fail")

        reg_rep = crystallize(self.root, lab_id=lab_rep["run"], name="bound")
        reg_gold = _load_fixture("regression.json")
        self.assertEqual(set(reg_rep.keys()), set(reg_gold.keys()))
        self.assertTrue((self.root / reg_rep["path"]).is_file())

        # Handoff v1 compatibility
        ho_rep = handoff(self.root, "lifecycle")
        ho_gold = _load_fixture("handoff.json")
        self.assertTrue(set(ho_gold.keys()).issubset(ho_rep.keys()))
        self.assertEqual(ho_rep["level"], "assisted")

        # MCP v1 compatibility
        mcp_gold = _load_fixture("mcp.json")
        init_res = _reply(
            self.root,
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
        )
        self.assertEqual(init_res["result"]["protocolVersion"], mcp_gold["protocolVersion"])
        tools_res = _reply(self.root, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        tools = tools_res["result"]["tools"]
        names = [t["name"] for t in tools]
        for expected_tool in mcp_gold["tools"]:
            self.assertIn(expected_tool, names)
            tool = next(t for t in tools if t["name"] == expected_tool)
            self.assertEqual(tool["annotations"]["readOnlyHint"], mcp_gold["readOnlyHint"])
            self.assertEqual(tool["annotations"]["openWorldHint"], mcp_gold["openWorldHint"])

        # Exit code 1: failing check
        (self.root / "indraloom.toml").write_text(
            "version = 1\n[[checks]]\n"
            f"id = 'fail_ck'\nkind = 'command'\nargv = {json.dumps([sys.executable, '-c', 'raise SystemExit(1)'])}\n",
            encoding="utf-8",
        )
        self.assertEqual(self.cli("verify")[0], 1)

        # Exit code 2: unconfigured policy and invalid CLI/config
        (self.root / "indraloom.toml").write_text("version = 1\n", encoding="utf-8")
        self.assertEqual(self.cli("verify")[0], 2)
        (self.root / "indraloom.toml").write_text("version = 999\n", encoding="utf-8")
        self.assertEqual(self.cli("plan")[0], 2)

    def test_v1_require_needs_and_requires_semantics_preserved(self):
        (self.root / "indraloom.toml").write_text(
            "version = 1\n"
            "[[checks]]\n"
            'id = "base"\nkind = "command"\nrequires = ["parity"]\n'
            f"argv = {json.dumps([sys.executable, '-c', 'print(1)'])}\n"
            "[[checks]]\n"
            'id = "after"\nkind = "command"\nneeds = ["base"]\n'
            f"argv = {json.dumps([sys.executable, '-c', 'print(2)'])}\n"
            "[[contracts]]\n"
            'id = "c"\nexpect = "ok"\nrequire = ["after"]\n',
            encoding="utf-8",
        )
        cfg = load(self.root)
        self.assertEqual(cfg["checks"]["base"]["requires"], ["parity"])
        self.assertEqual(cfg["checks"]["after"]["needs"], ["base"])
        self.assertEqual(cfg["contracts"]["c"]["require"], ["after"])

    def test_metadata_reads_never_execute_project_commands(self):
        sentinel = self.root / "executed_canary.txt"
        canary = f"from pathlib import Path; Path({str(sentinel)!r}).write_text('RAN')"
        (self.root / "indraloom.toml").write_text(
            "version = 1\n[[checks]]\n"
            f"id = 'canary'\nkind = 'command'\nargv = {json.dumps([sys.executable, '-c', canary])}\n",
            encoding="utf-8",
        )
        for cmd in (["inspect"], ["search", "verify"], ["show", "verification.evidence"], ["plan"]):
            code, _ = self.cli(*cmd)
            self.assertEqual(code, 0, cmd)
        for mcp_call in (
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "inspect", "arguments": {}},
            },
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "plan", "arguments": {}}},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "catalog", "arguments": {}},
            },
        ):
            res = _reply(self.root, mcp_call)
            self.assertFalse(res["result"]["isError"], res)
        self.assertFalse(sentinel.exists(), "Read-only metadata inspection executed a check command!")

    def test_eval_v1_schema_preserved(self):
        repo = self.root / "repo"
        repo.mkdir()
        subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
        subprocess.run(["git", "config", "user.email", "t@e.com"], cwd=repo, check=True, capture_output=True)
        subprocess.run(["git", "config", "user.name", "T"], cwd=repo, check=True, capture_output=True)
        (repo / "m.py").write_text("def f(): return 0\n", encoding="utf-8")
        subprocess.run(["git", "add", "-A"], cwd=repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "p"], cwd=repo, check=True, capture_output=True)
        p_sha = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True
        ).stdout.strip()
        (repo / "m.py").write_text("def f(): return 1\n", encoding="utf-8")
        (repo / "test_m.py").write_text(
            "import unittest, m\nclass T(unittest.TestCase):\n    def test_one(self): self.assertEqual(m.f(), 1)\n",
            encoding="utf-8",
        )
        subprocess.run(["git", "add", "-A"], cwd=repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "f"], cwd=repo, check=True, capture_output=True)
        f_sha = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True
        ).stdout.strip()

        ds = self.root / "ds.json"
        ds.write_text(
            json.dumps(
                {
                    "version": 1,
                    "name": "compat-eval",
                    "repo": str(repo),
                    "test_runner": [sys.executable, "-m", "unittest"],
                    "pythonpath": ".",
                    "cases": [
                        {
                            "id": "c1",
                            "parent_sha": p_sha,
                            "fix_sha": f_sha,
                            "target_files": ["m.py"],
                            "hidden_oracle_files": ["test_m.py"],
                            "hidden_oracle_tests": ["test_m.py"],
                            "problem_statement": "Return 1.",
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        cal = calibrate_dataset(ds, self.root / "cal")
        eval_gold = _load_fixture("eval.json")
        for key in (
            "schema",
            "dataset",
            "total_cases",
            "calibrated_count",
            "pre_existing_tested_count",
            "pre_existing_escaped_count",
            "indraloom_probed_count",
            "indraloom_probes_caught_and_passed",
            "status",
        ):
            self.assertIn(key, cal)
        self.assertEqual(cal["schema"], 1)

        arms = self.root / "arms.json"
        arm_script = self.root / "arm.py"
        arm_script.write_text(
            "import json; print(json.dumps({'claimed_complete': False, 'summary': 'no'}))\n"
        )
        arms.write_text(json.dumps({"noop": {"argv": [sys.executable, str(arm_script)]}}), encoding="utf-8")
        ev = run_eval(ds, arms, self.root / "ev")
        self.assertEqual(ev["schema"], 1)
        self.assertTrue(set(eval_gold["summary_keys"]).issubset(ev["summary"]["noop"].keys()))

    def test_licenses_notices_and_packs_present(self):
        for rel in (
            "LICENSE",
            "THIRD_PARTY.md",
            "src/indraloom/vendor/gstack/LICENSE",
            "src/indraloom/vendor/vstack/LICENSE",
            "src/indraloom/vendor/vstack/NOTICE",
            "src/indraloom/packs/assure.json",
            "src/indraloom/packs/build.json",
            "src/indraloom/packs/define.json",
            "src/indraloom/packs/design.json",
            "src/indraloom/packs/design_pack.json",
            "src/indraloom/packs/operate.json",
            "src/indraloom/packs/sdlc_plus.json",
        ):
            self.assertTrue((REPO_ROOT / rel).is_file(), f"Missing distribution asset: {rel}")
