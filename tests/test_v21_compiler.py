"""Wave C (v2.1) tests for unified Obligation Compiler and assurance runtime integration."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

from indraloom.assurance import COMPILED_PLAN_SCHEMA, compile_assurance_plan
from indraloom.cli import main as cli_main
from indraloom.core import plan, run as core_run
from indraloom.handoff import assurance_packet
from indraloom.mcp import _reply


class ObligationCompilerV21Tests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def _cli_json(self, *args: str) -> tuple[int, dict]:
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli_main(["--json", "--root", str(self.root), *args])
        payload = json.loads(out.getvalue()) if out.getvalue().strip() else {}
        return rc, payload

    def _setup_v2_project(self, *, with_approvals_dir: bool = False) -> Path:
        (self.root / "assurance").mkdir(parents=True, exist_ok=True)
        if with_approvals_dir:
            (self.root / "assurance" / "approvals").mkdir(parents=True, exist_ok=True)
        sentinel = self.root / "canary_should_not_run.txt"
        canary_cmd = f"from pathlib import Path; Path({str(sentinel)!r}).write_text('EXECUTED')"
        (self.root / "worker.py").write_text(
            "import requests\ndef step():\n    return requests.post('https://example.test/x')\n",
            encoding="utf-8",
        )
        manifest = {
            "schema": "indraloom.assurance.manifest/v2",
            "requirements": ["REQ-1"],
            "invariants": ["INV-1"],
            "obligations": [
                {
                    "id": "O-MAN-1",
                    "invariant_id": "INV-1",
                    "requirement_id": "REQ-1",
                    "method": "command",
                    "checks": ["ok_check"],
                    "witnesses": [],
                    "negative_controls": [],
                    "critical": True,
                }
            ],
        }
        (self.root / "assurance" / "manifest.json").write_text(
            json.dumps(manifest, indent=2), encoding="utf-8"
        )
        approvals_line = 'approvals_dir = "assurance/approvals"\n' if with_approvals_dir else ""
        (self.root / "indraloom.toml").write_text(
            "version = 2\n"
            "[assurance]\n"
            'manifest = "assurance/manifest.json"\n'
            'mode = "enforce"\n' + approvals_line + "[[checks]]\n"
            'id = "ok_check"\nkind = "command"\n'
            f"argv = {json.dumps([sys.executable, '-c', 'print(1)'])}\n"
            "[[checks]]\n"
            'id = "canary"\nkind = "command"\n'
            f"argv = {json.dumps([sys.executable, '-c', canary_cmd])}\n",
            encoding="utf-8",
        )
        return sentinel

    def test_unified_compiler_agreement_and_read_only_guarantee(self):
        sentinel = self._setup_v2_project()

        compiled = compile_assurance_plan(self.root)
        self.assertEqual(compiled["schema"], COMPILED_PLAN_SCHEMA)
        self.assertTrue(compiled["read_only"])
        self.assertEqual(compiled["source"], "manifest")
        self.assertEqual(compiled["manifest_obligation_ids"], ["O-MAN-1"])
        self.assertTrue(
            set(compiled["manifest_obligation_ids"]).issubset({o["id"] for o in compiled["obligations"]})
        )

        # Static analysis on changed worker.py merges network_write obligation alongside manifest
        comp_changed = compile_assurance_plan(self.root, changed=["worker.py"])
        self.assertEqual(comp_changed["manifest_obligation_ids"], ["O-MAN-1"])
        self.assertTrue(comp_changed["assessed_obligation_ids"], comp_changed)
        self.assertTrue(
            set(comp_changed["manifest_obligation_ids"]).issubset(
                {o["id"] for o in comp_changed["obligations"]}
            )
        )

        # core.plan, handoff.assurance_packet, mcp obligations, and cli assess --compile agree identically
        p = plan(self.root)
        self.assertEqual(p["assurance"]["compiled_schema"], COMPILED_PLAN_SCHEMA)
        self.assertEqual(p["assurance"]["compiled_digest"], compiled["digest"])

        pkt = assurance_packet(self.root, task="", budget=16000)
        self.assertFalse(pkt["incomplete"])
        self.assertEqual(pkt["compiled_schema"], COMPILED_PLAN_SCHEMA)
        self.assertEqual(pkt["compiled_digest"], compiled["digest"])

        mcp_resp = _reply(
            self.root,
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {"name": "obligations", "arguments": {}},
            },
        )
        self.assertFalse(mcp_resp["result"]["isError"], mcp_resp)
        mcp_data = json.loads(mcp_resp["result"]["content"][0]["text"])
        self.assertEqual(mcp_data["compiled_schema"], COMPILED_PLAN_SCHEMA)
        self.assertEqual(mcp_data["compiled_digest"], compiled["digest"])

        rc, cli_comp = self._cli_json("assess", "--compile")
        self.assertEqual(rc, 0)
        self.assertEqual(cli_comp["digest"], compiled["digest"])
        self.assertFalse(sentinel.exists(), "Read-only compilation executed project command!")

    def test_monotonicity_and_v1_compat(self):
        self._setup_v2_project()
        base_comp = compile_assurance_plan(self.root)
        grown = compile_assurance_plan(
            self.root,
            task="reconcile worker concurrency",
            agent_requests=[{"id": "O-AGENT-EXTRA", "domain": "security", "method": "property"}],
        )
        base_ids = {o["id"] for o in base_comp["obligations"]}
        grown_ids = {o["id"] for o in grown["obligations"]}
        self.assertTrue(base_ids.issubset(grown_ids))
        self.assertIn("O-AGENT-EXTRA", grown_ids)
        self.assertIn("O-MAN-1", grown["manifest_obligation_ids"])

        # v1 project must never receive an assurance block in core.plan()
        v1_root = self.root / "v1_proj"
        v1_root.mkdir()
        (v1_root / "indraloom.toml").write_text(
            "version = 1\n[[checks]]\nid = 'c1'\nkind = 'command'\nargv = ['python3', '-c', 'pass']\n",
            encoding="utf-8",
        )
        p_v1 = plan(v1_root)
        self.assertNotIn("assurance", p_v1)

    def test_approval_publish_roundtrip_and_self_approval_rejected(self):
        self._setup_v2_project(with_approvals_dir=True)
        # Missing approval -> enforced verify fails (unapproved INV-1)
        rep_unapproved = core_run(self.root)
        self.assertNotEqual(rep_unapproved["decision"]["status"], "pass")

        # Propose INV-1 candidate
        rc_p, prop = self._cli_json(
            "invariants",
            "propose",
            "--id",
            "INV-1",
            "--scope",
            "worker.py",
            "--predicate",
            "requests_bounded",
            "--derived-from",
            "REQ-1",
            "--owner",
            "alice",
            "--author",
            "alice",
            "--write",
        )
        self.assertEqual(rc_p, 0, prop)
        cand_path = prop["path"]

        # Negative control: self-approval rejected with exit code 2
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc_self = cli_main(
                [
                    "--root",
                    str(self.root),
                    "invariants",
                    "review",
                    "--candidate",
                    cand_path,
                    "--reviewer",
                    "alice",
                    "--decision",
                    "approve",
                    "--rationale",
                    "self approve",
                    "--write",
                    "--publish-approval",
                ]
            )
        self.assertEqual(rc_self, 2)

        # Positive control: independent reviewer approves and publishes approval to approvals_dir
        rc_rev, rev = self._cli_json(
            "invariants",
            "review",
            "--candidate",
            cand_path,
            "--reviewer",
            "bob",
            "--decision",
            "approve",
            "--rationale",
            "verified obligations",
            "--write",
            "--publish-approval",
        )
        self.assertEqual(rc_rev, 0, rev)
        self.assertTrue((self.root / rev["approval_path"]).is_file())

        # Bind genuine typed checks for all assessed obligations and verify gate passes once approved
        (self.root / "retry.py").write_text(
            "import json, sqlite3, sys\nreq=json.load(sys.stdin)\nwith sqlite3.connect(req['database']) as db:\n    if req['op']=='setup':\n        db.execute('CREATE TABLE effects(id TEXT PRIMARY KEY)')\n    else:\n        db.execute('INSERT OR IGNORE INTO effects VALUES (?)',(req['case_id'],))\nprint(json.dumps({'ok':True}))\n"
        )
        (self.root / "drv.py").write_text(
            "import json, sys\nreq = json.load(sys.stdin)\n"
            "w = dict(req)\n"
            "if 'actions' in req: w['steps']=[{'action':a,'state':i+1} for i,a in enumerate(req['actions'])]\n"
            "if 'fault' in req:\n    w['injected'] = req['fault']\n"
            "print(json.dumps({'ok': True, 'witness': w}))\n",
            encoding="utf-8",
        )
        (self.root / "cal.py").write_text(
            "import sys\ntxt = open(sys.argv[1]).read()\n"
            "if 'BAD' in txt:\n    print('DEFECT_FOUND')\n    raise SystemExit(1)\nprint('OK')\n",
            encoding="utf-8",
        )
        (self.root / "good.txt").write_text("GOOD\n", encoding="utf-8")
        (self.root / "bad.txt").write_text("BAD\n", encoding="utf-8")
        (self.root / "mod.py").write_text("def check(x):\n    return x + 1\n", encoding="utf-8")
        (self.root / "test_mod.py").write_text(
            "from mod import check\nassert check(1) == 2\n", encoding="utf-8"
        )
        (self.root / "indraloom.toml").write_text(
            "version = 2\n"
            "[assurance]\n"
            'manifest = "assurance/manifest.json"\n'
            'mode = "enforce"\n'
            'approvals_dir = "assurance/approvals"\n'
            "[[checks]]\n"
            'id = "ok_check"\nkind = "command"\n'
            f"argv = {json.dumps([sys.executable, '-c', 'print(1)'])}\n"
            "[[checks]]\n"
            'id = "prop_chk"\nkind = "property"\n'
            'driver = "drv.py"\nseed = 1\ncases = 2\ndomains = {x = [1, 2]}\n'
            "[[checks]]\n"
            'id = "st_chk"\nkind = "stateful"\n'
            'driver = "drv.py"\nactions = ["step"]\ndepth = 1\n'
            "[[checks]]\n"
            'id = "flt_chk"\nkind = "fault"\n'
            'driver = "retry.py"\nprotocol = "sqlite_retry"\nfaults = ["response_lost_after_commit"]\nobserve_sql = "SELECT count(*) FROM effects"\n'
            "[[checks]]\n"
            'id = "cal_chk"\nkind = "calibration"\n'
            f"argv = {json.dumps([sys.executable, 'cal.py', '{target}'])}\n"
            'positive = "good.txt"\nnegative = "bad.txt"\nfingerprint = "DEFECT_FOUND"\n'
            'include = ["cal.py"]\n'
            "[[checks]]\n"
            'id = "cal_neg"\nkind = "calibration"\n'
            f"argv = {json.dumps([sys.executable, 'cal.py', '{target}'])}\n"
            'positive = "good.txt"\nnegative = "bad.txt"\nfingerprint = "DEFECT_FOUND"\n'
            'include = ["cal.py"]\n'
            "[[checks]]\n"
            'id = "mut_chk"\nkind = "python_mutation"\n'
            'source = "mod.py"\ninclude = ["test_mod.py"]\n'
            'fingerprint = "AssertionError"\nlimit = 5\n'
            f"argv = {json.dumps([sys.executable, 'test_mod.py'])}\n",
            encoding="utf-8",
        )
        (self.root / "assurance" / "manifest.json").write_text(
            json.dumps(
                {
                    "schema": "indraloom.assurance.manifest/v2",
                    "requirements": ["REQ-1"],
                    "invariants": ["INV-1"],
                    "obligations": [
                        {
                            "id": "O-MAN-1",
                            "invariant_id": "INV-1",
                            "requirement_id": "REQ-1",
                            "method": "command",
                            "checks": ["ok_check", "prop_chk", "st_chk", "flt_chk", "cal_chk", "mut_chk"],
                            "negative_controls": ["cal_neg"],
                            "covers": [
                                "OBL-EFFECT-SAFETY",
                                "OBL-LOGIC-CORE",
                                "OBL-VERIFIER-CHALLENGE",
                                "OBL-RESOLVE-UNRESOLVED",
                                "OBL-ESCALATE-FULL-REVIEW",
                            ],
                            "witnesses": [],
                            "critical": True,
                        }
                    ],
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        comp = compile_assurance_plan(self.root)
        self.assertEqual(comp["approval_files_count"], 1, comp)
        self.assertEqual(comp["invalid_approval_files"], [], comp)

        # Verify gate passes now that valid external approval and typed checks are present
        rep_ok = core_run(self.root)
        self.assertEqual(rep_ok["decision"]["status"], "pass", rep_ok["decision"])


if __name__ == "__main__":
    unittest.main()
