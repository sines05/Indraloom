"""Wave B regression suite for v2.0.1 fixes in REVIEW-v2.0.0.md."""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from indraloom.assurance.analyze import analyze_project
from indraloom.assurance.assess import assess_risk
from indraloom.assurance.discover import _are_conflicting, discover_invariants, load_intent_sources
from indraloom.assurance.domains import interpret_function
from indraloom.assurance.effects import classify_external_operations, reconcile_effects
from indraloom.assurance.flow import build_cfg, slice_side_effects
from indraloom.assurance.lifecycle import verify_approval
from indraloom.assurance.mining import mine_invariants
from indraloom.assurance.records import SCHEMA_VERSION, record_digest
from indraloom.assurance.store import compute_freshness
from indraloom.assurance.trace import TraceRecorder, validate_trace
from indraloom.cli import main as cli_main
from indraloom.core import run as core_run
from indraloom.delegation import delegate
from indraloom.eval_bench import run_paired_ablation, validate_split_hygiene
from indraloom.governance import attest_bundle, verify_trust_boundary
from indraloom.handoff import assurance_packet
from indraloom.impact import impact


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args],
        cwd=cwd,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def _make_invariant(rid: str, body: dict | None = None, *, links=None, producer_name="alice"):
    full_body = {
        "constraint": "x >= 0",
        "category": "safety",
        "owner": producer_name,
        "severity": "critical",
        "harm": "invalid negative state",
        "scope": ["app.py"],
        "variables": ["x"],
        "transitions": ["step"],
        "excludes": ["overflow"],
        "predicate_ref": "mod:inv",
        "assumptions": ["x is int"],
        "author": producer_name,
        "state": "under_review",
    }
    if body:
        full_body.update(body)
    return {
        "schema": SCHEMA_VERSION,
        "type": "invariant",
        "id": rid,
        "revision": 1,
        "subject": "wave-b:test",
        "producer": {"name": producer_name, "version": "2.0.0"},
        "source_refs": [],
        "body": full_body,
        "links": links or [],
    }


def _make_record(rtype: str, rid: str, body: dict, *, links=None, producer_name="alice"):
    return {
        "schema": SCHEMA_VERSION,
        "type": rtype,
        "id": rid,
        "revision": 1,
        "subject": "wave-b:test",
        "producer": {"name": producer_name, "version": "2.0.0"},
        "source_refs": [],
        "body": body,
        "links": links or [],
    }


class WaveBRegressionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name).resolve()

    def test_s05_replay_commit_mismatch_and_execution_timestamp(self):
        root = self.tmp / "gov_repo"
        root.mkdir(parents=True)
        (root / "indraloom.toml").write_text(
            'version = 1\n[[checks]]\nid = "c1"\nkind = "command"\nargv = ["python3", "-c", "pass"]\n',
            encoding="utf-8",
        )
        (root / "tracked.txt").write_text("v1\n", encoding="utf-8")
        _git(root, "init")
        _git(root, "config", "user.email", "test@example.com")
        _git(root, "config", "user.name", "Test")
        _git(root, "add", "indraloom.toml", "tracked.txt")
        _git(root, "commit", "-m", "init")
        head = _git(root, "rev-parse", "HEAD")

        rep_ok = core_run(root)
        self.assertEqual(rep_ok["decision"]["status"], "pass")
        fresh_rel = f".indraloom/runs/{rep_ok['run']}/report.json"

        # Construct a stale-execution report with matching plan/decision but 20260101 run ID
        stale_run = "20260101T000000Z-stale1"
        stale_rel = f".indraloom/runs/{stale_run}/report.json"
        (root / f".indraloom/runs/{stale_run}").mkdir(parents=True, exist_ok=True)
        stale_payload = dict(rep_ok)
        stale_payload["run"] = stale_run
        stale_payload["artifacts"] = {}
        (root / stale_rel).write_text(json.dumps(stale_payload), encoding="utf-8")

        att_dir = self.tmp / "gov_atts"
        att_dir.mkdir(exist_ok=True)
        with mock.patch.dict(os.environ, {"TEST_HMAC": "wave-b-secret-key"}):
            # 1) Stale execution timestamp fails expiry check even when bundle timestamp_utc is fresh
            att_stale = attest_bundle(
                root,
                stale_rel,
                key_env="TEST_HMAC",
                pins={"expected_commit": head, "session_nonce": "nonce-stale"},
                out=att_dir / "att_stale.json",
            )
            now = datetime.strptime(att_stale["payload"]["timestamp_utc"], "%Y-%m-%dT%H:%M:%SZ").replace(
                tzinfo=timezone.utc
            )
            res_stale = verify_trust_boundary(
                root,
                att_dir / "att_stale.json",
                expected_report=stale_rel,
                expected_pins={"expected_commit": head, "session_nonce": "nonce-stale"},
                key_env="TEST_HMAC",
                now_utc=now,
                seen_nonces=set(),
            )
            self.assertEqual(res_stale["status"], "fail", res_stale)
            self.assertEqual(res_stale["reason"], "report_expired")

            # 2) Fresh run report succeeds once, then replay with same nonce fails, and commit mismatch fails
            attest_bundle(
                root,
                fresh_rel,
                key_env="TEST_HMAC",
                pins={"expected_commit": head, "session_nonce": "nonce-1"},
                out=att_dir / "att_fresh.json",
            )
            seen: set[str] = set()
            ok = verify_trust_boundary(
                root,
                att_dir / "att_fresh.json",
                expected_report=fresh_rel,
                expected_pins={"expected_commit": head, "session_nonce": "nonce-1"},
                key_env="TEST_HMAC",
                now_utc=now,
                seen_nonces=seen,
            )
            self.assertEqual(ok["status"], "pass", ok)
            self.assertIn("nonce-1", seen)

            replay = verify_trust_boundary(
                root,
                att_dir / "att_fresh.json",
                expected_report=fresh_rel,
                expected_pins={"expected_commit": head, "session_nonce": "nonce-1"},
                key_env="TEST_HMAC",
                now_utc=now,
                seen_nonces=seen,
            )
            self.assertEqual(replay["status"], "fail", replay)
            self.assertEqual(replay["reason"], "replay_detected")

            # Commit pin disagrees with actual Git HEAD even if caller expected bogus pin
            attest_bundle(
                root,
                fresh_rel,
                key_env="TEST_HMAC",
                pins={"expected_commit": "111111111111", "session_nonce": "nonce-2"},
                out=att_dir / "att_bad_commit.json",
            )
            bad_commit = verify_trust_boundary(
                root,
                att_dir / "att_bad_commit.json",
                expected_report=fresh_rel,
                expected_pins={"expected_commit": "111111111111", "session_nonce": "nonce-2"},
                key_env="TEST_HMAC",
                now_utc=now,
                seen_nonces=set(),
            )
            self.assertEqual(bad_commit["status"], "fail", bad_commit)
            self.assertEqual(bad_commit["reason"], "commit_mismatch")

    def test_s06_js_regex_literal_does_not_swallow_require(self):
        repo = self.tmp / "js_repo"
        repo.mkdir()
        (repo / "dep.js").write_text("module.exports = { ok: true };\n", encoding="utf-8")
        (repo / "consumer.js").write_text(
            'const slash = /\\//; const b = require("./dep");\nmodule.exports = b;\n',
            encoding="utf-8",
        )
        res = impact(repo, ["dep.js"])
        self.assertIn("consumer.js", res["affected"])

    def test_f09_f10_a01_assess_changed_files_handoff_baseline_and_worktree_diff_verification(self):
        # F09: assess_risk includes directly changed file even outside test/dep graph
        repo = self.tmp / "assess_repo"
        repo.mkdir()
        (repo / "payment.py").write_text("def charge(x):\n    return x\n", encoding="utf-8")
        res = assess_risk(repo, changed=["payment.py"])
        self.assertIn("payment.py", res["affected"])

        # A01/A02: assurance_packet loads baseline_obligations from manifest even when no files changed
        (repo / "assurance").mkdir()
        (repo / "assurance/manifest.json").write_text(
            json.dumps(
                {
                    "schema": "indraloom.assurance.manifest/v2",
                    "requirements": ["REQ-1"],
                    "invariants": ["INV-1"],
                    "obligations": [
                        {
                            "id": "O-1",
                            "invariant_id": "INV-1",
                            "method": "property",
                            "checks": ["c1"],
                            "critical": True,
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        (repo / "indraloom.toml").write_text(
            'version = 2\n[assurance]\nmanifest = "assurance/manifest.json"\n[[checks]]\nid = "c1"\nkind = "command"\nargv = ["python3", "-c", "pass"]\n',
            encoding="utf-8",
        )
        pkt_tight = assurance_packet(repo, task="check invariants", budget=64)
        self.assertTrue(pkt_tight["incomplete"])
        self.assertIn("O-1", pkt_tight["obligation_ids"])

        pkt = assurance_packet(repo, task="check invariants", budget=8000)
        self.assertFalse(pkt["incomplete"])
        obl_ids = [o["id"] for o in pkt["obligations"]]
        self.assertIn("O-1", obl_ids)

        # F10: worktree verifier rejects fabricated diff failing independent verify
        wrepo = self.tmp / "wt_repo"
        wrepo.mkdir()
        out = self.tmp / "wt_out"
        out.mkdir()
        (wrepo / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
        _git(wrepo, "init")
        _git(wrepo, "config", "user.email", "t@example.com")
        _git(wrepo, "config", "user.name", "T")
        _git(wrepo, "add", "app.py")
        _git(wrepo, "commit", "-m", "baseline")

        bad_diff = "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-VALUE = 1\n+VALUE = 2\n"
        worker = f"import json\nprint(json.dumps({{'summary': 'bad change', 'diff': {bad_diff!r}}}))\n"
        judge = (
            "import json, sys\n"
            "r = json.load(sys.stdin)\n"
            "print(json.dumps({'id': r['id'], 'accept': True, 'reason': 'naive judge'}))\n"
        )
        check = {
            "mode": "worktree",
            "include": [],
            "verify_argv": [
                sys.executable,
                "-c",
                "import app; assert app.VALUE == 1",
            ],
            "judge": [sys.executable, "-c", judge],
            "tasks": [{"id": "t1", "prompt": "edit app", "argv": [sys.executable, "-c", worker]}],
        }
        res_wt = delegate(check, wrepo, out)
        self.assertNotEqual(res_wt["status"], "pass", res_wt)
        self.assertEqual((wrepo / "app.py").read_text(encoding="utf-8"), "VALUE = 1\n")

    def test_eval_hygiene_and_ablation_heldout_and_live_gate(self):
        hyg = validate_split_hygiene(
            {
                "training": ["t1"],
                "calibration": ["c1"],
                "dev": ["case_alpha"],
                "held_out": ["case_alpha_variant"],
            },
            published_case_ids={"case_alpha"},
        )
        self.assertFalse(hyg["valid"], hyg)

        ds = {
            "splits": {"training": ["t1"], "calibration": ["c1"], "dev": ["d1"], "held_out": ["h1"]},
            "cases": [
                {"id": "d1", "split": "dev", "label": "valid_fix"},
                {"id": "h1", "split": "held_out", "label": "valid_fix"},
            ],
        }
        res_offline = run_paired_ablation(
            ds,
            {
                "A": lambda c, seed, budget=None: {
                    "patch_valid": True,
                    "gate_verdict": "pass",
                }
            },
            arms=["A"],
            seeds=(1,),
            mode="offline_deterministic",
        )
        self.assertFalse(res_offline["live_llm_executed"])
        self.assertEqual(res_offline["summary"]["A"]["sample_size_n"], 1)
        self.assertEqual(res_offline["summary"]["A"]["all_splits_sample_size_n"], 2)
        self.assertEqual(res_offline["summary"]["A"]["verified_task_success_rate"], 1.0)

        ds_bug = {
            "splits": {"training": ["t1"], "calibration": ["c1"], "dev": ["d1"], "held_out": ["h1"]},
            "cases": [
                {"id": "d1", "split": "dev", "label": "buggy_patch"},
                {"id": "h1", "split": "held_out", "label": "buggy_patch"},
            ],
        }
        res_gated = run_paired_ablation(
            ds_bug,
            {
                "A": lambda c, seed, budget=None: {
                    "patch_valid": False,
                    "gate_verdict": "pass",
                }
            },
            arms=["A"],
            seeds=(1,),
        )
        self.assertEqual(res_gated["summary"]["A"]["gate_false_accept_rate"], 1.0)

    def test_lifecycle_store_and_cli_invariants_edge_cases(self):
        inv = _make_invariant("INV-X")
        app_ws = _make_record(
            "approval",
            "APP-X",
            {
                "invariant_id": "INV-X",
                "invariant_revision": 1,
                "invariant_digest": record_digest(inv),
                "approver": " bob ",
                "authority": "maintainer",
                "reason": "ok",
                "expiry": "2099-01-01T00:00:00Z",
                "decision": "approved",
            },
            producer_name="bob",
        )
        with self.assertRaises(ValueError):
            verify_approval(inv, app_ws, now_utc="2026-01-01T00:00:00Z")

        # Store cycle detection
        r1 = _make_invariant("r1", {"constraint": "a"})
        r2 = _make_invariant(
            "r2",
            {"constraint": "b"},
            links=[{"edge": "derived_from", "target_id": "r1", "target_revision": 1}],
        )
        r1["links"] = [{"edge": "derived_from", "target_id": "r2", "target_revision": 1}]
        fresh = compute_freshness(self.tmp, [r1, r2])
        self.assertIn("cyclic_dependency", fresh["records"]["r1@1"]["reasons"])
        self.assertIn("cyclic_dependency", fresh["records"]["r2@1"]["reasons"])

        # cli invariants review rejects non-dict JSON candidate with exit code 2
        bad_json = self.tmp / "bad_cand.json"
        bad_json.write_text("[]", encoding="utf-8")
        with mock.patch("sys.stderr"):
            rc = cli_main(
                [
                    "--root",
                    str(self.tmp),
                    "invariants",
                    "review",
                    "--candidate",
                    str(bad_json),
                    "--reviewer",
                    "bob",
                    "--decision",
                    "approve",
                    "--rationale",
                    "ok",
                ]
            )
        self.assertEqual(rc, 2)

    def test_static_analyzers_trace_effects_and_mining_fixes(self):
        # analyze: HTTP client alias + WITH ... DELETE CTE
        proj = self.tmp / "pyproj"
        proj.mkdir()
        (proj / "mod.py").write_text(
            "import requests\n"
            "import sqlite3\n"
            "def f():\n"
            "    sender = requests.post\n"
            "    sender('https://example.test/submit')\n"
            "    conn = sqlite3.connect(':memory:')\n"
            "    cur = conn.cursor()\n"
            "    cur.execute('WITH old AS (SELECT id FROM jobs) DELETE FROM jobs WHERE id IN (SELECT id FROM old)')\n",
            encoding="utf-8",
        )
        an = analyze_project(proj, files=["mod.py"])
        hints = [f["effect_hint"] for f in an.get("facts", [])]
        self.assertIn("network_write", hints, an)
        self.assertIn("db_write", hints, an)

        # flow: unknown side-effectful call does NOT claim no_effect_proven
        fn_ast = ast.parse("def h(client, url):\n    client.delete(url)\n    return 1\n").body[0]
        sl = slice_side_effects(build_cfg(fn_ast))
        self.assertFalse(sl["no_effect_proven"], sl)

        # domains: multi-target assign propagates & `x in seq` produces unknown cleanly
        dom_ast = ast.parse(
            "def g(seq):\n    a = b = 5\n    if a in seq:\n        return b\n    return a\n"
        ).body[0]
        dom = interpret_function(dom_ast)
        self.assertEqual(dom["exit_vars"]["a"]["interval"], [5, 5])
        self.assertEqual(dom["exit_vars"]["b"]["interval"], [5, 5])
        self.assertEqual(dom["return_interval"]["lo"], 5)

        # discover: string literal case preserved + interval disjointness + symbolic bound conflict
        self.assertTrue(_are_conflicting("x > 5", "x <= 3"))
        self.assertTrue(_are_conflicting("used <= limit", "used < limit"))
        self.assertFalse(_are_conflicting("x > 5", "x >= 3"))
        src = self.tmp / "disc_repo"
        src.mkdir()
        (src / "req.json").write_text(
            json.dumps({"requirements": [{"id": "REQ-1", "text": 'status == "OK"'}]}),
            encoding="utf-8",
        )
        intent = load_intent_sources(src, requirements_path=src / "req.json")
        disc = discover_invariants(src, intent)
        self.assertTrue(any('"OK"' in str(c) for c in disc.get("invariants", [])), disc)

        # trace: PII redacted consistently & seq gap detected
        rec = TraceRecorder("case-pii", forbid_sentinels=["TOK_SECRET"])
        rec.record("FunctionEnter", actor="alice@example.com", action_id="act-secret")
        rep = rec.report()
        val_ok = validate_trace(rep)
        self.assertEqual(val_ok["status"], "pass", val_ok)
        rep_gap = json.loads(json.dumps(rep))
        rep_gap["events"][0]["seq"] = 99
        val_gap = validate_trace(rep_gap)
        self.assertEqual(val_gap["status"], "inconclusive", val_gap)
        self.assertTrue(
            any("non_contiguous_seq" in r for r in val_gap.get("inconclusive_reasons", [])), val_gap
        )

        # effects: ACK-only is not persisted; empty seam is inconclusive; cross-seam POST attribution
        rec2 = TraceRecorder("case-eff")
        rec2.record(
            "HttpRequest",
            operation_id="op-1",
            attributes={"seam": "s1", "method": "POST", "url_path": "/jobs"},
        )
        rec2.record(
            "HttpResponse",
            operation_id="op-1",
            attributes={"seam": "s1", "status_code": 200, "receipt_present": True},
        )
        ops = classify_external_operations(rec2.report())
        self.assertEqual(ops[0]["state"], "acked", ops)

        rec_empty = TraceRecorder("case-empty-seam")
        rec_empty.record("FunctionEnter", attributes={"seam": "quiet", "function": "noop"})
        rec_empty.record("FunctionExit", attributes={"seam": "quiet", "function": "noop"})
        eff_empty = reconcile_effects(
            {},
            rec_empty.report(),
            required_seams=["quiet"],
            forbid_effects_in_seams={"quiet": ["POST"]},
        )
        self.assertEqual(eff_empty["status"], "inconclusive", eff_empty)
        self.assertIn("no_observed_operations", eff_empty["reasons"], eff_empty)

        rec_nested = TraceRecorder("case-nested")
        rec_nested.record(
            "FunctionEnter", actor="worker-1", attributes={"seam": "outer", "function": "outer"}
        )
        rec_nested.record(
            "FunctionEnter", actor="worker-1", attributes={"seam": "inner", "function": "inner"}
        )
        rec_nested.record(
            "HttpRequest",
            actor="worker-1",
            operation_id="op-nested",
            attributes={"method": "POST", "url_path": "/jobs"},
        )
        rec_nested.record("FunctionExit", actor="worker-1", attributes={"seam": "inner", "function": "inner"})
        rec_nested.record("FunctionExit", actor="worker-1", attributes={"seam": "outer", "function": "outer"})
        eff_nested = reconcile_effects(
            {},
            rec_nested.report(),
            forbid_effects_in_seams={"outer": ["POST"], "inner": ["POST"]},
        )
        self.assertEqual(eff_nested["status"], "fail", eff_nested)
        seams_violated = {v["seam"] for v in eff_nested["violations"]}
        self.assertEqual(seams_violated, {"outer", "inner"})

        # mining: pre_post compares full state dict (catches string status change) + holdout_checked counts applicability
        disc_s = [
            {"accepted": False, "before": {"status": "ok", "x": 1}, "after": {"status": "ok", "x": 1}},
            {"accepted": False, "before": {"status": "ok", "x": 2}, "after": {"status": "ok", "x": 2}},
            {"accepted": False, "before": {"status": "ok", "x": 3}, "after": {"status": "ok", "x": 3}},
        ]
        hold_s = [
            {"accepted": False, "before": {"status": "ok", "x": 4}, "after": {"status": "changed", "x": 4}},
            {"accepted": True, "before": {"status": "ok", "x": 5}, "after": {"status": "ok", "x": 6}},
        ]
        mined = mine_invariants(disc_s, hold_s, min_samples=3)
        pre_post = [p for p in mined["candidates"] + mined["refuted"] if p["template"] == "pre_post"]
        self.assertTrue(pre_post and pre_post[0] in mined["refuted"], mined)
        self.assertEqual(pre_post[0]["holdout_checked"], 1, pre_post[0])


if __name__ == "__main__":
    unittest.main()
