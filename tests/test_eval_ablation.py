"""Tests for E02 paired ablation methodology, split hygiene, zero oracle leak, and offline honesty."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from indraloom.bench import benchmark
from indraloom.eval_bench import PUBLISHED_CASE_IDS, run_paired_ablation, validate_split_hygiene

ROOT = Path(__file__).resolve().parents[1]


class PairedAblationTests(unittest.TestCase):
    def test_split_hygiene_rejects_overlap_and_published_holdouts(self):
        overlap = validate_split_hygiene(
            {"calibration": ["c1"], "training": ["c1", "t1"], "held_out": ["h1"]}
        )
        self.assertFalse(overlap["valid"])

        pub_leak = validate_split_hygiene(
            {"calibration": ["c1"], "training": ["t1"], "held_out": [sorted(PUBLISHED_CASE_IDS)[0]]}
        )
        self.assertFalse(pub_leak["valid"])

        clean = validate_split_hygiene({"calibration": ["c1"], "training": ["t1"], "held_out": ["h1"]})
        self.assertTrue(clean["valid"])

    def test_paired_ablation_arms_zero_oracle_leak_timeouts_and_metrics_separation(self):
        ds = json.loads((ROOT / "benchmarks/ablation_e02/manifest.json").read_text(encoding="utf-8"))
        observed_inputs: list[dict] = []

        def make_arm(arm_name: str):
            def runner(case: dict, *, seed: int, budget: dict):
                observed_inputs.append(case)
                if case["id"] == "heldout_timeout_1" and arm_name == "A":
                    return {
                        "raw_claim": True,
                        "gate_verdict": "fail",
                        "timed_out": True,
                        "patch_valid": False,
                        "tokens": 100,
                    }
                # Raw agent tries to claim complete on buggy patch too; runtime gates (C/D/E) block it!
                gated = arm_name in ("C", "D", "E", "C_no_analysis")
                is_buggy_id = "buggy" in case["id"]
                gate_pass = not (gated and is_buggy_id)
                return {
                    "raw_claim": True,
                    "gate_verdict": "pass" if gate_pass else "fail",
                    "patch_valid": not is_buggy_id,
                    "patch_digest": f"{arm_name}-{case['id']}-{seed}",
                    "tokens": 200 if arm_name == "E" else 80,
                }

            return runner

        runners = {name: make_arm(name) for name in ("A", "B", "C", "D", "E", "C_no_analysis", "C_no_drt")}
        res = run_paired_ablation(ds, runners, seeds=(1, 2), mode="offline_deterministic")
        self.assertEqual(res["mode"], "offline_deterministic")
        self.assertFalse(res["live_llm_executed"])

        # Zero oracle / ground-truth leak into arm inputs
        for item in observed_inputs:
            self.assertNotIn("oracle", item)
            self.assertNotIn("label", item)
            self.assertNotIn("expected_patch", item)

        # Gate blocks buggy false completions in C vs baseline A
        self.assertGreater(res["summary"]["A"]["false_accept_rate"], 0.0)
        self.assertEqual(res["summary"]["C"]["false_accept_rate"], 0.0)
        self.assertEqual(res["summary"]["A"]["timeout_count"], 2)
        self.assertTrue(res["summary"]["A"]["small_sample_warning"])
        self.assertEqual(res["summary"]["A"]["token_source"], "self_reported_offline")
        self.assertIn("C_minus_A", res["paired_deltas"])

    def test_existing_bench_manifest_passes(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            rep = benchmark(ROOT, Path("examples/bench/manifest.json"), Path(tmp))
            self.assertEqual(rep["status"], "pass", rep)


if __name__ == "__main__":
    unittest.main()
