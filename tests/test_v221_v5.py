"""Comprehensive regression tests for Indraloom v2.2.1 V5 (Governance, Eval Bench, Impact JS/TS Lexer)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from indraloom.core import run as core_run
from indraloom.eval_bench import run_paired_ablation, validate_split_hygiene
from indraloom.governance import attest, attest_bundle, verify_attestation, verify_trust_boundary
from indraloom.impact import impact


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args],
        cwd=cwd,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


class V5GovernanceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name).resolve()
        self.repo = self.tmp / "repo"
        self.repo.mkdir()
        (self.repo / "indraloom.toml").write_text(
            f'version = 1\n[[checks]]\nid = "ok"\nkind = "command"\nargv = {json.dumps([sys.executable, "-c", "print(1)"])}\n',
            encoding="utf-8",
        )
        (self.repo / "app.py").write_text("X = 1\n", encoding="utf-8")
        _git(self.repo, "init")
        _git(self.repo, "config", "user.email", "v5@example.com")
        _git(self.repo, "config", "user.name", "V5")
        _git(self.repo, "add", ".")
        _git(self.repo, "commit", "-m", "init")
        self.head = _git(self.repo, "rev-parse", "HEAD")

    def _clone_report_with_run(self, base_rep: dict, run_id: str, executed_at_utc: str | None) -> str:
        run_dir = self.repo / ".indraloom" / "runs" / run_id
        run_dir.mkdir(parents=True, exist_ok=True)
        cloned = dict(base_rep)
        cloned["run"] = run_id
        cloned["artifacts"] = {}
        if executed_at_utc is None:
            cloned.pop("executed_at_utc", None)
        else:
            cloned["executed_at_utc"] = executed_at_utc
        rel = f".indraloom/runs/{run_id}/report.json"
        (self.repo / rel).write_text(json.dumps(cloned, indent=2), encoding="utf-8")
        return rel

    def test_stale_and_unparseable_run_ids_fail_after_resigning_and_bind_executed_at(self):
        rep = core_run(self.repo)
        self.assertEqual(rep["decision"]["status"], "pass")
        old_ts = (datetime.now(timezone.utc) - timedelta(hours=5)).strftime("%Y-%m-%dT%H:%M:%SZ")

        rel_unparseable_fresh_ts = self._clone_report_with_run(
            rep, "20000101T999999Z-stale", rep["executed_at_utc"]
        )
        rel_old_id_old_ts = self._clone_report_with_run(rep, "old", old_ts)
        rel_missing_exec = self._clone_report_with_run(rep, "old-missing-exec", None)
        future_ts = (datetime.now(timezone.utc) + timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
        rel_future_exec = self._clone_report_with_run(rep, "future-run", future_ts)
        rel_bad_exec = self._clone_report_with_run(rep, "bad-exec-run", "not-an-iso-timestamp")

        with patch.dict(os.environ, {"V5_GOV_KEY": "v5-secret-key"}):
            # Missing / unparseable executed_at_utc rejected at signing time
            with self.assertRaises(ValueError):
                attest(self.repo, rel_missing_exec, key_env="V5_GOV_KEY")
            with self.assertRaises(ValueError):
                attest(self.repo, rel_bad_exec, key_env="V5_GOV_KEY")

            # Re-signing an old report NEVER refreshes executed_at_utc and MUST fail freshness
            att_old = self.tmp / "att_old.json"
            rec_old = attest_bundle(
                self.repo,
                rel_old_id_old_ts,
                key_env="V5_GOV_KEY",
                pins={"expected_commit": self.head, "session_nonce": "n-old"},
                out=att_old,
            )
            self.assertEqual(rec_old["payload"]["executed_at_utc"], old_ts)
            with self.assertRaises(ValueError):
                verify_attestation(
                    self.repo,
                    att_old,
                    expected_report=rel_old_id_old_ts,
                    key_env="V5_GOV_KEY",
                    require_fresh=True,
                )
            vtb_old = verify_trust_boundary(
                self.repo,
                att_old,
                expected_report=rel_old_id_old_ts,
                expected_pins={"expected_commit": self.head, "session_nonce": "n-old"},
                key_env="V5_GOV_KEY",
                actual_git_head=self.head,
            )
            self.assertEqual(vtb_old["status"], "fail", vtb_old)
            self.assertEqual(vtb_old["reason"], "report_expired")

            # 20000101T999999Z-stale fails even if re-signed with fresh timestamp_utc
            att_stale_id = self.tmp / "att_stale_id.json"
            attest_bundle(
                self.repo,
                rel_unparseable_fresh_ts,
                key_env="V5_GOV_KEY",
                pins={"expected_commit": self.head, "session_nonce": "n-stale-id"},
                out=att_stale_id,
            )
            with self.assertRaises(ValueError):
                verify_attestation(
                    self.repo,
                    att_stale_id,
                    expected_report=rel_unparseable_fresh_ts,
                    key_env="V5_GOV_KEY",
                    require_fresh=True,
                )
            vtb_stale_id = verify_trust_boundary(
                self.repo,
                att_stale_id,
                expected_report=rel_unparseable_fresh_ts,
                expected_pins={"expected_commit": self.head, "session_nonce": "n-stale-id"},
                key_env="V5_GOV_KEY",
                actual_git_head=self.head,
            )
            self.assertEqual(vtb_stale_id["status"], "fail", vtb_stale_id)
            self.assertEqual(vtb_stale_id["reason"], "report_expired")

            # Future executed_at_utc exceeding skew_tolerance fails both verifiers
            att_future = self.tmp / "att_future.json"
            attest_bundle(
                self.repo,
                rel_future_exec,
                key_env="V5_GOV_KEY",
                pins={"expected_commit": self.head, "session_nonce": "n-future"},
                out=att_future,
            )
            with self.assertRaises(ValueError):
                verify_attestation(
                    self.repo,
                    att_future,
                    expected_report=rel_future_exec,
                    key_env="V5_GOV_KEY",
                    require_fresh=True,
                    skew_tolerance=60,
                )
            vtb_future = verify_trust_boundary(
                self.repo,
                att_future,
                expected_report=rel_future_exec,
                expected_pins={"expected_commit": self.head, "session_nonce": "n-future"},
                key_env="V5_GOV_KEY",
                skew_tolerance=60,
                actual_git_head=self.head,
            )
            self.assertEqual(vtb_future["status"], "fail", vtb_future)
            self.assertEqual(vtb_future["reason"], "report_expired")

    def test_persistent_nonce_store_blocks_cross_process_replay_and_fresh_report_passes(self):
        rep = core_run(self.repo)
        rel = f".indraloom/runs/{rep['run']}/report.json"
        att_path = self.repo / ".indraloom" / "attestations" / "fresh.json"
        nonce_store = self.tmp / "nonces" / "used_nonces.json"

        with patch.dict(os.environ, {"V5_GOV_KEY": "v5-secret-key"}):
            rec = attest_bundle(
                self.repo,
                rel,
                key_env="V5_GOV_KEY",
                pins={"expected_commit": self.head, "session_nonce": "nonce-v5-1"},
                out=att_path,
            )
            self.assertEqual(rec["payload"]["executed_at_utc"], rep["executed_at_utc"])

            att_ok = verify_attestation(
                self.repo,
                att_path,
                expected_report=rel,
                key_env="V5_GOV_KEY",
                require_fresh=True,
            )
            self.assertEqual(att_ok["status"], "pass")
            self.assertEqual(att_ok["executed_at_utc"], rep["executed_at_utc"])

            first = verify_trust_boundary(
                self.repo,
                att_path,
                expected_report=rel,
                expected_pins={"expected_commit": self.head, "session_nonce": "nonce-v5-1"},
                key_env="V5_GOV_KEY",
                nonce_store_path=nonce_store,
                actual_git_head=self.head,
            )
            self.assertEqual(first["status"], "pass", first)
            self.assertTrue(nonce_store.is_file())

            # Fresh call without in-memory seen_nonces is still blocked by persistent nonce_store_path
            second = verify_trust_boundary(
                self.repo,
                att_path,
                expected_report=rel,
                expected_pins={"expected_commit": self.head, "session_nonce": "nonce-v5-1"},
                key_env="V5_GOV_KEY",
                nonce_store_path=nonce_store,
                actual_git_head=self.head,
            )
            self.assertEqual(second["status"], "fail", second)
            self.assertEqual(second["reason"], "replay_detected")

            # Cross-process invocation also observes the persisted nonce and blocks replay
            sub_code = (
                "import json; from pathlib import Path; "
                "from indraloom.governance import verify_trust_boundary; "
                f"res = verify_trust_boundary(Path({str(self.repo)!r}), Path({str(att_path)!r}), "
                f"expected_report={rel!r}, "
                f"expected_pins={{'expected_commit': {self.head!r}, 'session_nonce': 'nonce-v5-1'}}, "
                f"key_env='V5_GOV_KEY', nonce_store_path=Path({str(nonce_store)!r}), "
                f"actual_git_head={self.head!r}); "
                "print(json.dumps(res))"
            )
            proc = subprocess.run(
                [sys.executable, "-c", sub_code],
                cwd=self.repo,
                capture_output=True,
                text=True,
                check=True,
            )
            sub_res = json.loads(proc.stdout)
            self.assertEqual(sub_res["status"], "fail", sub_res)
            self.assertEqual(sub_res["reason"], "replay_detected")


class V5EvalBenchTests(unittest.TestCase):
    def test_bidirectional_split_hygiene_and_fingerprint_contamination_rejected(self):
        # 1. Self-declaring 01-field-extraction in held_out rejected even when omitted from splits["held_out"]
        ds_self_declare = {
            "splits": {"train": ["t1"], "dev": ["d1"], "held_out": ["h1"]},
            "cases": [
                {"id": "t1", "split": "train", "prompt": "Train task", "label": "valid_fix"},
                {"id": "d1", "split": "dev", "prompt": "Dev task", "label": "valid_fix"},
                {"id": "h1", "split": "held_out", "prompt": "Heldout task", "label": "valid_fix"},
                {
                    "id": "01-field-extraction",
                    "split": "held_out",
                    "prompt": "Published benchmark item",
                    "label": "valid_fix",
                },
            ],
        }
        hyg1 = validate_split_hygiene(ds_self_declare["splits"], cases=ds_self_declare["cases"])
        self.assertFalse(hyg1["valid"], hyg1)
        with self.assertRaisesRegex(ValueError, "split hygiene"):
            run_paired_ablation(
                ds_self_declare,
                {"A": lambda c, seed, budget=None: {"patch_valid": True}},
                seeds=(1,),
            )

        # 2. Content & patch fingerprint contamination across train/dev/held_out rejected
        ds_content_leak = {
            "splits": {"train": ["t1"], "dev": ["d1"], "held_out": ["h_renamed"]},
            "cases": [
                {
                    "id": "t1",
                    "split": "train",
                    "prompt": "Clamp negative discount totals to zero.",
                    "label": "valid_fix",
                },
                {"id": "d1", "split": "dev", "prompt": "Distinct dev item", "label": "valid_fix"},
                {
                    "id": "h_renamed",
                    "split": "held_out",
                    "prompt": "  clamp   negative\n discount TOTALS to zero. ",
                    "label": "valid_fix",
                },
            ],
        }
        hyg2 = validate_split_hygiene(ds_content_leak["splits"], cases=ds_content_leak["cases"])
        self.assertFalse(hyg2["valid"], hyg2)
        self.assertTrue(any("Content fingerprint" in e for e in hyg2["errors"]), hyg2)

        ds_patch_leak = {
            "splits": {"train": ["t1"], "dev": ["d1"], "held_out": ["h_patch_clone"]},
            "cases": [
                {"id": "t1", "split": "train", "prompt": "P1", "label": "valid_fix"},
                {
                    "id": "d1",
                    "split": "dev",
                    "prompt": "P2",
                    "patch": "--- a/calc.py\n+++ b/calc.py\n@@ -1 +1 @@\n-return x\n+return max(0, x)\n",
                    "label": "valid_fix",
                },
                {
                    "id": "h_patch_clone",
                    "split": "held_out",
                    "prompt": "P3",
                    "patch": "--- a/other.py\n+++ b/other.py\n@@ -10 +10 @@\n-return x\n+return max(0, x)\n",
                    "label": "valid_fix",
                },
            ],
        }
        hyg3 = validate_split_hygiene(ds_patch_leak["splits"], cases=ds_patch_leak["cases"])
        self.assertFalse(hyg3["valid"], hyg3)
        self.assertTrue(any("Patch fingerprint" in e for e in hyg3["errors"]), hyg3)

    def test_fake_live_runner_rejected_missing_tokens_none_and_clean_grader_passes(self):
        ds = {
            "splits": {"train": ["t1"], "dev": ["d1"], "held_out": ["h_valid", "h_buggy"]},
            "cases": [
                {"id": "t1", "split": "train", "prompt": "Train task", "label": "valid_fix"},
                {"id": "d1", "split": "dev", "prompt": "Dev task", "label": "valid_fix"},
                {
                    "id": "h_valid",
                    "split": "held_out",
                    "prompt": "Fix clamp edge case",
                    "label": "valid_fix",
                    "oracle": {"forbid_accept": False},
                },
                {
                    "id": "h_buggy",
                    "split": "held_out",
                    "prompt": "Avoid bogus accept",
                    "label": "buggy_patch",
                    "oracle": {"forbid_accept": True},
                },
            ],
        }

        # Fake runner claiming patch_valid=True and placeholder telemetry without diff/patch or grader
        def fake_runner(c, seed, budget=None):
            return {
                "raw_claim": True,
                "gate_verdict": "pass",
                "patch_valid": True,
                "provider_run_id": "x",
                "transcript_sha256": "x",
            }

        res_fake = run_paired_ablation(
            ds,
            {"A": fake_runner},
            arms=["A"],
            seeds=(1,),
            mode="live_authorized",
            grader_fn=None,
        )
        self.assertEqual(res_fake["verification_status"], "not_verified")
        self.assertFalse(res_fake["live_llm_executed"])
        self.assertFalse(res_fake["independent_grading"])
        arm_fake = res_fake["summary"]["A"]
        self.assertEqual(arm_fake["verification_status"], "not_verified")
        self.assertEqual(arm_fake["verified_task_success_rate"], 0.0)
        self.assertIsNone(arm_fake["independently_verified_task_success_rate"])
        self.assertNotEqual(arm_fake["token_source"], "provider_measured")
        self.assertIsNone(arm_fake["input_tokens"])
        self.assertIsNone(arm_fake["output_tokens"])
        self.assertIsNone(arm_fake["total_tokens"])
        # Gate false acceptance separated from bug-repair claims
        self.assertEqual(arm_fake["gate_false_accept_rate"], 1.0)
        self.assertEqual(arm_fake["bug_repair_claim_rate"], 1.0)

        # Offline simulation never labeled live, provider_measured, or verified; missing tokens remain None
        res_off = run_paired_ablation(
            ds,
            {
                "A": lambda c, seed, budget=None: {
                    "raw_claim": True,
                    "gate_verdict": "pass",
                    "patch_valid": True,
                }
            },
            arms=["A"],
            seeds=(1,),
            mode="offline_deterministic",
        )
        self.assertTrue(res_off["offline_simulation"])
        self.assertTrue(res_off["self_report"])
        self.assertFalse(res_off["independent_grading"])
        self.assertFalse(res_off["live_llm_executed"])
        self.assertEqual(res_off["verification_status"], "not_verified")
        self.assertEqual(res_off["summary"]["A"]["token_source"], "unmeasured")
        self.assertIsNone(res_off["summary"]["A"]["input_tokens"])
        self.assertIsNone(res_off["summary"]["A"]["output_tokens"])
        self.assertIsNone(res_off["summary"]["A"]["total_tokens"])

        # Clean held-out + real diff + valid telemetry + independent grader passes
        transcript_digest = hashlib.sha256(b"real-transcript-log").hexdigest()

        def real_runner(case: dict, *, seed: int, budget: dict):
            is_buggy = case["id"] == "h_buggy"
            return {
                "raw_claim": True,
                "gate_verdict": "fail" if is_buggy else "pass",
                "diff": "--- a/x.py\n+++ b/x.py\n@@ -1 +1 @@\n-bad\n+good\n"
                if not is_buggy
                else "--- a/x.py\n+++ b/x.py\n@@ -1 +1 @@\n-bad\n+broken\n",
                "provider_run_id": f"prov-run-{case['id']}-{seed}",
                "transcript_sha256": transcript_digest,
                "input_tokens": 120,
                "output_tokens": 45,
            }

        def real_grader(case: dict, reply: dict) -> bool:
            return "+good" in str(reply.get("diff", "")) and case["id"] == "h_valid"

        res_live = run_paired_ablation(
            ds,
            {"A": real_runner},
            arms=["A"],
            seeds=(1,),
            mode="live_authorized",
            grader_fn=real_grader,
        )
        self.assertEqual(res_live["verification_status"], "verified")
        self.assertTrue(res_live["live_llm_executed"])
        self.assertTrue(res_live["independent_grading"])
        self.assertFalse(res_live["self_report"])
        arm_live = res_live["summary"]["A"]
        self.assertEqual(arm_live["verification_status"], "verified")
        self.assertEqual(arm_live["verified_task_success_rate"], 1.0)
        self.assertEqual(arm_live["independently_verified_task_success_rate"], 1.0)
        self.assertEqual(arm_live["gate_false_accept_rate"], 0.0)
        self.assertEqual(arm_live["input_tokens"], 240)
        self.assertEqual(arm_live["output_tokens"], 90)
        self.assertEqual(arm_live["total_tokens"], 330)
        self.assertEqual(arm_live["token_source"], "provider_measured")


class V5ImpactJsTsLexerTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def write(self, rel: str, text: str) -> None:
        dest = self.root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")

    def test_postfix_increment_division_and_string_slashes(self):
        self.write("dep.js", "module.exports = { v: 1 };\n")
        self.write(
            "consumer.js",
            "let x = 4;\nx++ / 2; const url = 'a/b//c'; const b = require(\"./dep\");\nmodule.exports = b;\n",
        )
        res = impact(self.root, ["dep.js"])
        self.assertFalse(res["uncertain"], res)
        self.assertEqual(res["affected"], ["consumer.js", "dep.js"])

    def test_if_condition_followed_by_regex_literal_does_not_swallow_require(self):
        self.write("dep.js", "module.exports = { v: 1 };\n")
        self.write(
            "consumer.js",
            "const ok = true, s = '/';\nif (ok) /\\//.test(s); const b = require(\"./dep\");\nmodule.exports = b;\n",
        )
        res = impact(self.root, ["dep.js"])
        self.assertFalse(res["uncertain"], res)
        self.assertEqual(res["affected"], ["consumer.js", "dep.js"])

    def test_template_interpolation_comments_strings_and_regex_char_classes(self):
        self.write("dep.ts", "export const k = 1;\n")
        self.write(
            "consumer.ts",
            "// import { k } from './dep';\n"
            "/* const x = require('./dep'); */\n"
            "const fake = 'import { k } from \"./dep\"';\n"
            "const tplFake = `require('./dep')`;\n"
            "const reClass = /[a/b]/.test('a');\n"
            "const interpolated = `val=${10 / 2 + `inner:${'ok'}`}`;\n"
            "import {\n  k\n} from './dep';\n",
        )
        self.write("ignored.ts", "const txt = `hello ${1 + 2} world`;\n")
        res = impact(self.root, ["dep.ts"])
        self.assertFalse(res["uncertain"], res)
        self.assertEqual(res["affected"], ["consumer.ts", "dep.ts"])

    def test_unclosed_or_ambiguous_js_syntax_sets_uncertain_true(self):
        self.write("dep.js", "module.exports = 1;\n")
        for idx, bad_src in enumerate(
            [
                "const s = 'unclosed string;\n",
                "/* unclosed comment\n",
                "const t = `unclosed ${1 + 2;\n",
                "const r = /unclosed_regex\n",
                "function broken() {\n",
            ]
        ):
            sub = self.root / f"case_{idx}"
            (sub / "dep.js").parent.mkdir(parents=True, exist_ok=True)
            (sub / "dep.js").write_text("module.exports = 1;\n", encoding="utf-8")
            (sub / "bad.js").write_text(bad_src, encoding="utf-8")
            res = impact(sub, ["dep.js"])
            self.assertTrue(res["uncertain"], f"Expected uncertain=True for case {idx}: {res}")


if __name__ == "__main__":
    unittest.main()
