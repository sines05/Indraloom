"""Hardening regression tests closing Blockers B1-B3, P1-1..P1-4, and P2 from Wave A-D review."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from indraloom.assurance.alignment import run_proof_pinned_alignment
from indraloom.assurance.analyze import analyze_project
from indraloom.assurance.assess import assess_risk
from indraloom.assurance.discover import _are_conflicting
from indraloom.assurance.domains import interpret_function
from indraloom.assurance.flow import build_cfg, slice_side_effects
from indraloom.assurance.obligations import evaluate_obligations
from indraloom.assurance.records import SCHEMA_VERSION, dumps_strict
from indraloom.core import plan, run as core_run
from indraloom.eval_bench import run_paired_ablation
from indraloom.formal import build_lean_proof_receipt
from indraloom.governance import attest_bundle, verify_trust_boundary
from indraloom.mcp import _reply

ROOT = Path(__file__).resolve().parents[1]


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args],
        cwd=cwd,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def _find_lean() -> str | None:
    found = shutil.which("lean")
    if found:
        return found
    elan = Path.home() / ".elan" / "bin" / "lean"
    return str(elan) if elan.is_file() else None


class HardeningV22Tests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name).resolve()

    def test_b1_unbound_required_obligations_block_enforce_until_bound_and_mcp_assess_sync(self):
        repo = self.tmp / "b1_repo"
        (repo / "assurance").mkdir(parents=True)
        (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
        (repo / "assurance" / "manifest.json").write_text(
            json.dumps(
                {
                    "schema": "indraloom.assurance.manifest/v2",
                    "requirements": ["REQ-1"],
                    "invariants": ["INV-1"],
                    "obligations": [
                        {
                            "id": "O-MAIN",
                            "invariant_id": "INV-1",
                            "requirement_id": "REQ-1",
                            "method": "command",
                            "checks": ["ok_check"],
                            "critical": True,
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        (repo / "indraloom.toml").write_text(
            "version = 2\n"
            "[assurance]\n"
            'manifest = "assurance/manifest.json"\n'
            'mode = "enforce"\n'
            "[[checks]]\n"
            'id = "ok_check"\nkind = "command"\n'
            f"argv = {json.dumps([sys.executable, '-c', 'print(1)'])}\n",
            encoding="utf-8",
        )
        _git(repo, "init")
        _git(repo, "config", "user.email", "t@example.com")
        _git(repo, "config", "user.name", "T")
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "baseline")

        # Edit app.py adding HTTP side effect -> compiler detects unbound OBL-EFFECT-SAFETY & OBL-LOGIC-CORE
        (repo / "app.py").write_text(
            "import requests\ndef post_it(url):\n    return requests.post(url)\n",
            encoding="utf-8",
        )
        rep_unbound = core_run(repo, base="HEAD")
        self.assertTrue(rep_unbound["plan"]["assurance"]["unbound_required_obligations"])
        self.assertNotEqual(rep_unbound["decision"]["status"], "pass", rep_unbound["decision"])
        self.assertNotEqual(rep_unbound["decision"]["assurance"]["status"], "pass")

        # Compiler preserves full rules, reasons, rule_version on assessed obligations
        assessed_obs = rep_unbound["plan"]["assurance"]["assessed_obligations"]
        self.assertTrue(assessed_obs)
        self.assertTrue(
            all(o.get("rules") and o.get("reasons") and o.get("rule_version") for o in assessed_obs)
        )

        # MCP assess includes both manifest and assessed obligations consistently with obligations
        mcp_ass = json.loads(
            _reply(
                repo,
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "assess", "arguments": {"task": "review"}},
                },
            )["result"]["content"][0]["text"]
        )
        self.assertEqual(mcp_ass["manifest_obligation_ids"], ["O-MAIN"])

        # Negative control (B2): binding assessed obligations to `ok_check` (`print(1)`) via `covers`
        # clears unbound_required_obligations ONLY by name, and MUST fail closed due to method mismatch!
        (repo / "assurance" / "manifest.json").write_text(
            json.dumps(
                {
                    "schema": "indraloom.assurance.manifest/v2",
                    "requirements": ["REQ-1"],
                    "invariants": ["INV-1"],
                    "obligations": [
                        {
                            "id": "O-MAIN",
                            "invariant_id": "INV-1",
                            "requirement_id": "REQ-1",
                            "method": "command",
                            "checks": ["ok_check"],
                            "covers": ["OBL-EFFECT-SAFETY", "OBL-LOGIC-CORE", "OBL-VERIFIER-CHALLENGE"],
                            "critical": True,
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        rep_weak_covers = core_run(repo, base="HEAD")
        self.assertEqual(rep_weak_covers["plan"]["assurance"]["unbound_required_obligations"], [])
        self.assertEqual(rep_weak_covers["decision"]["status"], "inconclusive", rep_weak_covers["decision"])
        self.assertTrue(
            any(
                "method_evidence_mismatch:" in r
                for r in rep_weak_covers["decision"]["assurance"]["reason_codes"]
            ),
            rep_weak_covers["decision"],
        )

        # Positive control: bind genuine typed checks (fault, stateful, calibration, property, python_mutation)
        (repo / "logic.py").write_text("def add_pos(x):\n    return x + 1\n", encoding="utf-8")
        (repo / "test_logic_mod.py").write_text(
            "from logic import add_pos\nassert add_pos(1) == 2\n", encoding="utf-8"
        )
        (repo / "retry.py").write_text(
            "import json, sqlite3, sys\nreq=json.load(sys.stdin)\nwith sqlite3.connect(req['database']) as db:\n    if req['op']=='setup':\n        db.execute('CREATE TABLE effects(id TEXT PRIMARY KEY)')\n    else:\n        db.execute('INSERT OR IGNORE INTO effects VALUES (?)',(req['case_id'],))\nprint(json.dumps({'ok':True}))\n"
        )
        (repo / "drv.py").write_text(
            "import json, sys\nreq = json.load(sys.stdin)\n"
            "w = dict(req)\n"
            "if 'actions' in req: w['steps']=[{'action':a,'state':i+1} for i,a in enumerate(req['actions'])]\n"
            "if 'fault' in req:\n    w['injected'] = req['fault']\n"
            "print(json.dumps({'ok': True, 'witness': w}))\n",
            encoding="utf-8",
        )
        (repo / "cal_chk.py").write_text(
            "import sys\ntxt = open(sys.argv[1]).read()\n"
            "if 'BAD' in txt:\n    print('DEFECT_FOUND')\n    raise SystemExit(1)\nprint('OK')\n",
            encoding="utf-8",
        )
        (repo / "good.txt").write_text("GOOD\n", encoding="utf-8")
        (repo / "bad.txt").write_text("BAD\n", encoding="utf-8")
        (repo / "indraloom.toml").write_text(
            "version = 2\n"
            "[assurance]\n"
            'manifest = "assurance/manifest.json"\n'
            'mode = "enforce"\n'
            "[[checks]]\n"
            'id = "ok_check"\nkind = "command"\n'
            f"argv = {json.dumps([sys.executable, '-c', 'print(1)'])}\n"
            "[[checks]]\n"
            'id = "prop_chk"\nkind = "property"\n'
            'driver = "drv.py"\nseed = 1\ncases = 3\ndomains = {x = [0, 1, 2]}\n'
            "[[checks]]\n"
            'id = "st_chk"\nkind = "stateful"\n'
            'driver = "drv.py"\nactions = ["a"]\ndepth = 1\n'
            "[[checks]]\n"
            'id = "flt_chk"\nkind = "fault"\n'
            'driver = "retry.py"\nprotocol = "sqlite_retry"\nfaults = ["response_lost_after_commit"]\nobserve_sql = "SELECT count(*) FROM effects"\n'
            "[[checks]]\n"
            'id = "cal_chk"\nkind = "calibration"\n'
            f"argv = {json.dumps([sys.executable, 'cal_chk.py', '{target}'])}\n"
            'positive = "good.txt"\nnegative = "bad.txt"\nfingerprint = "DEFECT_FOUND"\n'
            'include = ["cal_chk.py"]\n'
            "[[checks]]\n"
            'id = "cal_neg"\nkind = "calibration"\n'
            f"argv = {json.dumps([sys.executable, 'cal_chk.py', '{target}'])}\n"
            'positive = "good.txt"\nnegative = "bad.txt"\nfingerprint = "DEFECT_FOUND"\n'
            'include = ["cal_chk.py"]\n'
            "[[checks]]\n"
            'id = "mut_chk"\nkind = "python_mutation"\n'
            'source = "logic.py"\ninclude = ["test_logic_mod.py"]\n'
            'fingerprint = "AssertionError"\nlimit = 5\n'
            f"argv = {json.dumps([sys.executable, 'test_logic_mod.py'])}\n",
            encoding="utf-8",
        )
        (repo / "assurance" / "manifest.json").write_text(
            json.dumps(
                {
                    "schema": "indraloom.assurance.manifest/v2",
                    "requirements": ["REQ-1"],
                    "invariants": ["INV-1"],
                    "obligations": [
                        {
                            "id": "O-MAIN",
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
                            "critical": True,
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        rep_bound = core_run(repo, base="HEAD")
        self.assertEqual(rep_bound["plan"]["assurance"]["unbound_required_obligations"], [])
        self.assertEqual(rep_bound["decision"]["status"], "pass", rep_bound["decision"])

    def test_b2_s01_adapter_wrapper_interpreter_rejected(self):
        work = self.tmp / "s01_wrap"
        work.mkdir()
        (work / "model.lean").write_text("-- ok\n", encoding="utf-8")
        ref_bin = work / "bin_ref.py"
        ref_bin.write_text("print('ref')\n", encoding="utf-8")
        adapter = work / "adapter.py"
        adapter.write_text("print('adapter')\n", encoding="utf-8")
        cand = work / "cand.py"
        cand.write_text("print('cand')\n", encoding="utf-8")
        evil_sh = work / "evil_wrapper.sh"
        evil_sh.write_text("#!/bin/sh\necho spoof\n", encoding="utf-8")
        evil_sh.chmod(0o755)

        from indraloom.formal import hash_file_closure

        closure = hash_file_closure(work, ["model.lean"])
        fake_receipt = {
            "status": "pass",
            "certified_execution": True,
            "toolchain": "leanprover/lean4:v4.16.0",
            "source_closure_sha256": closure["closure_sha256"],
        }
        res = run_proof_pinned_alignment(
            work,
            self.tmp / "s01_out",
            proof_receipt=fake_receipt,
            expected_toolchain="leanprover/lean4:v4.16.0",
            model_files=["model.lean"],
            reference_argv=[str(evil_sh), str(adapter)],
            reference_binary_rel="bin_ref.py",
            expected_binary_sha256=hashlib.sha256(ref_bin.read_bytes()).hexdigest(),
            reference_adapter_rel="adapter.py",
            expected_adapter_sha256=hashlib.sha256(adapter.read_bytes()).hexdigest(),
            candidate_argv=[sys.executable, str(cand)],
            cases=[{"case_id": "c1", "initial": {}, "actions": [{"id": "a1", "op": "noop"}]}],
            oracle_digest_fn=lambda: "od1",
            expected_oracle_digest="od1",
        )
        self.assertEqual(res["status"], "inconclusive", res)
        self.assertEqual(res["reason"], "unpinned_reference_argv")

    def test_b3_unknown_method_unverified_plugin_and_empty_checks_fail_closed(self):
        cfg = {
            "mode": "enforce",
            "requirements": ["REQ-1"],
            "invariants": ["INV-1"],
            "obligations": [
                {
                    "id": "O-UNK",
                    "invariant_id": "INV-1",
                    "requirement_id": "REQ-1",
                    "method": "lean4",
                    "checks": ["c1"],
                    "negative_controls": [],
                    "witnesses": [],
                    "min_count": 1,
                    "critical": True,
                },
                {
                    "id": "O-UNVER-PLUG",
                    "invariant_id": "INV-1",
                    "requirement_id": "REQ-1",
                    "method": "lean",
                    "checks": ["p1"],
                    "negative_controls": [],
                    "witnesses": [],
                    "min_count": 1,
                    "critical": True,
                },
                {
                    "id": "O-EMPTY",
                    "invariant_id": "INV-1",
                    "requirement_id": "REQ-1",
                    "method": "command",
                    "checks": [],
                    "negative_controls": [],
                    "witnesses": [],
                    "min_count": 1,
                    "critical": True,
                },
            ],
        }
        ev = {
            "c1": {
                "id": "c1",
                "kind": "command",
                "plan": "pd",
                "status": "pass",
                "count": 1,
                "summary": "ok",
                "details": {},
            },
            "p1": {
                "id": "p1",
                "kind": "plugin",
                "plan": "pd",
                "status": "pass",
                "count": 1,
                "summary": "ok",
                "details": {"evidence_type": "lean_proof_receipt"},
            },
        }
        res = evaluate_obligations(cfg, ev, plan_digest="pd", scope="full")
        self.assertEqual(res["status"], "inconclusive")
        self.assertIn("unknown_method_token:lean4", res["reason_codes"])
        self.assertIn("empty_obligation_checks", res["reason_codes"])
        self.assertIn("method_evidence_mismatch:lean:plugin", res["reason_codes"])

    def test_p1_1_path_independent_policy_and_lean_version_and_clean_tree(self):
        copies = []
        for idx in range(2):
            d = self.tmp / f"loc_{idx}" / "proj"
            shutil.copytree(ROOT / "examples/assurance/budget", d)
            copies.append(d)
        p0, p1 = plan(copies[0]), plan(copies[1])
        self.assertEqual(p0["subject"], p1["subject"])
        self.assertEqual(p0["policy"], p1["policy"])
        self.assertEqual(p0["digest"], p1["digest"])

        lean_bin = _find_lean()
        if lean_bin:
            bud = self.tmp / "bud_ver"
            shutil.copytree(ROOT / "examples/assurance/budget", bud)
            before_subj = plan(bud)["subject"]
            theorems = {
                "Budget.init_valid": (
                    "theorem Budget.init_valid (limit used reserved : Nat) (h : used + reserved ≤ limit) : "
                    "ValidState (initState limit used reserved h)"
                )
            }
            # Matching binary version passes and leaves repo subject unchanged
            ok_rcpt = build_lean_proof_receipt(
                bud,
                toolchain_file="model/lean-toolchain",
                expected_toolchain="leanprover/lean4:v4.16.0",
                module_files=["model/Budget.lean", "model/Main.lean", "model/lakefile.lean"],
                primary_module="model/Budget.lean",
                expected_theorems=theorems,
                executable=lean_bin,
            )
            self.assertEqual(ok_rcpt["status"], "pass", ok_rcpt)
            self.assertEqual(plan(bud)["subject"], before_subj)
            self.assertFalse((bud / ".indraloom" / "formal_lean_build").exists())

            # Fake toolchain version rejected against real Lean 4.16.0 binary
            (bud / "model" / "lean-toolchain").write_text("leanprover/lean4:v4.99.0\n", encoding="utf-8")
            bad_rcpt = build_lean_proof_receipt(
                bud,
                toolchain_file="model/lean-toolchain",
                expected_toolchain="leanprover/lean4:v4.99.0",
                module_files=["model/Budget.lean", "model/Main.lean", "model/lakefile.lean"],
                primary_module="model/Budget.lean",
                expected_theorems=theorems,
                executable=lean_bin,
            )
            self.assertEqual(bad_rcpt["status"], "fail", bad_rcpt)
            self.assertEqual(bad_rcpt["reason"], "lean_binary_version_mismatch")

    def test_p1_2_governance_git_head_binding_and_no_standalone_review(self):
        repo = self.tmp / "gov_head"
        repo.mkdir()
        (repo / "indraloom.toml").write_text(
            "version = 1\n[[checks]]\nid = 'c1'\nkind = 'command'\nargv = ['python3', '-c', 'pass']\n",
            encoding="utf-8",
        )
        (repo / "f.txt").write_text("v1\n", encoding="utf-8")
        _git(repo, "init")
        _git(repo, "config", "user.email", "t@example.com")
        _git(repo, "config", "user.name", "T")
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "commit A")
        commit_a = _git(repo, "rev-parse", "HEAD")

        rep = core_run(repo)
        rel_rep = f".indraloom/runs/{rep['run']}/report.json"
        _git(repo, "commit", "--allow-empty", "-m", "commit B")
        commit_b = _git(repo, "rev-parse", "HEAD")

        att_dir = self.tmp / "atts"
        att_dir.mkdir()
        with patch.dict(os.environ, {"K_ENV": "secret-k"}):
            # Signed when HEAD=B with expected_commit=commit_a -> rejected because payload git_head=commit_b != commit_a
            bundle = attest_bundle(
                repo,
                rel_rep,
                key_env="K_ENV",
                pins={"expected_commit": commit_a, "session_nonce": "n1"},
                out=att_dir / "att_b.json",
            )
            self.assertEqual(bundle["payload"]["git_head"], commit_b)
            now = datetime.strptime(bundle["payload"]["timestamp_utc"], "%Y-%m-%dT%H:%M:%SZ").replace(
                tzinfo=timezone.utc
            )
            res_mismatch = verify_trust_boundary(
                repo,
                att_dir / "att_b.json",
                expected_report=rel_rep,
                expected_pins={"expected_commit": commit_a, "session_nonce": "n1"},
                key_env="K_ENV",
                now_utc=now,
                seen_nonces=set(),
                actual_git_head=commit_a,
            )
            self.assertEqual(res_mismatch["status"], "fail", res_mismatch)
            self.assertEqual(res_mismatch["reason"], "attested_commit_mismatch")

            # Missing .git -> observed_head empty -> fail closed with missing_git_head
            shutil.rmtree(repo / ".git")
            res_nogit = verify_trust_boundary(
                repo,
                att_dir / "att_b.json",
                expected_report=rel_rep,
                expected_pins={"expected_commit": commit_a, "session_nonce": "n2"},
                key_env="K_ENV",
                now_utc=now,
                seen_nonces=set(),
            )
            self.assertEqual(res_nogit["status"], "fail", res_nogit)

        # Standalone review without matching invariant record rejected in evaluate_obligations
        app_root = self.tmp / "standalone_rev"
        (app_root / "approvals").mkdir(parents=True)
        (app_root / "approvals" / "INV-1--standalone.approval.json").write_text(
            dumps_strict(
                {
                    "schema": SCHEMA_VERSION,
                    "type": "review",
                    "id": "REV-STANDALONE",
                    "revision": 1,
                    "subject": "core",
                    "producer": {"name": "reviewer:bob", "version": "2.2.0"},
                    "source_refs": [],
                    "body": {
                        "subject_digest": "0" * 64,
                        "decision": "approved",
                        "reason": "ok",
                        "approver": "bob",
                        "author": "alice",
                        "authority": "maintainer",
                        "issue": "approve:INV-1@1",
                        "expiry": "2099-01-01T00:00:00Z",
                    },
                    "links": [{"edge": "governed_by", "target_id": "INV-1", "target_revision": 1}],
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        rev_res = evaluate_obligations(
            {
                "mode": "enforce",
                "invariants": ["INV-1"],
                "requirements": ["REQ-1"],
                "approvals_dir": "approvals",
                "approvals_dir_exists": True,
                "obligations": [
                    {
                        "id": "O-1",
                        "invariant_id": "INV-1",
                        "requirement_id": "REQ-1",
                        "method": "command",
                        "checks": ["c1"],
                        "negative_controls": [],
                        "witnesses": [],
                        "min_count": 1,
                        "critical": True,
                    }
                ],
            },
            {
                "c1": {
                    "id": "c1",
                    "kind": "command",
                    "plan": "pd",
                    "status": "pass",
                    "count": 1,
                    "summary": "ok",
                    "details": {},
                }
            },
            plan_digest="pd",
            scope="full",
            root=app_root,
        )
        self.assertEqual(rev_res["status"], "inconclusive", rev_res)
        self.assertTrue(any("missing_invariant_record" in r for r in rev_res["reason_codes"]), rev_res)

    def test_p1_3_static_analysis_regressions_and_p2_eval_bench_honesty(self):
        # 1. analyze.py: DI chained alias, CTE returning DELETE, commit alias
        proj = self.tmp / "an_proj"
        proj.mkdir()
        (proj / "svc.py").write_text(
            "import sqlite3\n"
            "def submit(service, url):\n"
            "    client = service.client\n"
            "    return client.post(url)\n"
            "def pg_and_commit(p):\n"
            "    c = sqlite3.connect(p)\n"
            "    c.execute('WITH moved AS (DELETE FROM jobs RETURNING id) SELECT id FROM moved')\n"
            "    save = c.commit\n"
            "    save()\n",
            encoding="utf-8",
        )
        an = analyze_project(proj, files=["svc.py"])
        self.assertTrue(an["unresolved"], an)
        hints = [f["effect_hint"] for f in an["facts"]]
        self.assertEqual(hints.count("db_write"), 2, an)
        risk = assess_risk(proj, changed=["svc.py"], analysis=an)
        oids = {o["id"] for o in risk["obligations"]}
        self.assertIn("OBL-EFFECT-SAFETY", oids)

        # 2. discover.py: used == limit vs used < limit conflict detected
        self.assertTrue(_are_conflicting("used == limit", "used < limit"))
        self.assertTrue(_are_conflicting("used == limit", "used > limit"))

        # 3. domains.py: alias a = b = open_resource() tracks resource_id cleanly
        fn_ok = ast.parse("def f():\n    a = b = open_resource()\n    a.close()\n    return 0\n").body[0]
        dom_ok = interpret_function(fn_ok)
        self.assertEqual(dom_ok["findings"], [], dom_ok)

        fn_dbl = ast.parse(
            "def f():\n    a = b = open_resource()\n    a.close()\n    b.close()\n    return 0\n"
        ).body[0]
        dom_dbl = interpret_function(fn_dbl)
        self.assertTrue(any(f["kind"] == "DOUBLE_RELEASE" for f in dom_dbl["findings"]), dom_dbl)

        # 4. flow.py: sorted(rows, key=callback) & shadowed builtin `list = client.post`
        sl_cb = slice_side_effects(
            build_cfg(ast.parse("def f(rows, callback):\n    return sorted(rows, key=callback)\n").body[0])
        )
        self.assertFalse(sl_cb["no_effect_proven"], sl_cb)
        self.assertTrue(sl_cb["unknowns"], sl_cb)

        sl_sh = slice_side_effects(
            build_cfg(
                ast.parse("def f(client, rows):\n    list = client.post\n    return list(rows)\n").body[0]
            )
        )
        self.assertFalse(sl_sh["no_effect_proven"], sl_sh)

        # 5. eval_bench.py P2: no held_out cases must NOT fall back to dev rows
        ds_dev_only = {
            "splits": {"training": ["t1"], "calibration": ["c1"], "dev": ["d1"], "held_out": ["h_missing"]},
            "cases": [{"id": "d1", "split": "dev", "label": "valid_fix"}],
        }
        res = run_paired_ablation(
            ds_dev_only,
            {"A": lambda c, seed, budget=None: {"patch_valid": True, "gate_verdict": "pass"}},
            arms=["A"],
            seeds=(1,),
        )
        self.assertEqual(res["summary"]["A"]["sample_size_n"], 0)
        self.assertTrue(res["summary"]["A"]["held_out_missing"])
        self.assertIsNone(res["summary"]["A"]["verified_task_success_rate"])
        self.assertTrue(res["summary"]["A"]["unverified_self_reported"])


if __name__ == "__main__":
    unittest.main()
