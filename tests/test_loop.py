"""Tests for A03 CEGIS-inspired bounded repair loop (x<17 -> x<=17 -> general fix, unresolved guards)."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from indraloom.assurance.loop import minimize_counterexample, run_cegis_loop
from indraloom.assurance.mining import crystallize_refutation


class CegisLoopTests(unittest.TestCase):
    def test_boundary_17_repair_reveals_18_on_fresh_generation_then_converges_without_claiming_proof(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "driver.py").write_text(
                "import json, sys\nx = json.load(sys.stdin)['inputs']['x']\nprint(json.dumps({'ok': x <= 100}))\n",
                encoding="utf-8",
            )
            thresholds = {
                1: 16,
                2: 17,
                3: 100,
            }  # round 1: x<17; round 2: x<=17 (narrow patch); round 3: x<=100

            def proposer(rnd, ces, attempts):
                lim = thresholds[rnd]
                return {"candidate": {"max_ok": lim}, "candidate_digest": f"lim-{lim}", "cost": 1.0}

            def corpus_ver(cand, corpus):
                lim = cand["max_ok"]
                for item in corpus:
                    if not (item["x"] <= lim):
                        return {"passed": False, "counterexample": item}
                return {"passed": True}

            def gen_ver(cand):
                lim = cand["max_ok"]
                for x in range(0, 101):
                    if not (x <= lim):
                        # Return unshrunk upper failure to exercise shrinker
                        return {"passed": False, "counterexample": {"x": 100}}
                return {"passed": True}

            def shrink(ce, cand):
                lim = cand["max_ok"]
                return minimize_counterexample(ce, lambda d: d["x"] <= lim)

            def cryst(ce, rnd):
                return crystallize_refutation(
                    root,
                    {"template": "bounds", "predicate": f"round-{rnd}", "counterexample": {"inputs": ce}},
                    name=f"ce-round-{rnd}",
                    driver="driver.py",
                )

            res = run_cegis_loop(
                root,
                proposer=proposer,
                corpus_verifier=corpus_ver,
                generator_verifier=gen_ver,
                shrinker=shrink,
                crystallize_fn=cryst,
                max_rounds=5,
            )
            self.assertEqual(res["status"], "pass")
            self.assertFalse(res["proved"])
            self.assertEqual(res["evidence_scope"], "bounded_sampling_and_corpus")
            self.assertEqual(res["rounds"], 3)
            # Round 1 shrunk to 17; Round 2 corpus(17) passed, generator discovered & shrunk to 18!
            self.assertEqual([ce["x"] for ce in res["counterexamples"]], [17, 18])
            self.assertEqual(len(res["crystallized"]), 2)
            self.assertTrue((root / res["crystallized"][0]["path"]).is_file())
            self.assertTrue((root / res["crystallized"][1]["path"]).is_file())

    def test_stops_unresolved_on_stagnant_duplicate_timeout_max_rounds_and_scope_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()

            def fail_on_corpus(cand, c):
                return {"passed": not c, "counterexample": c[0] if c else None}

            # 1. Stagnant candidate
            res_stag = run_cegis_loop(
                root,
                proposer=lambda r, c, a: {"candidate": {"k": 1}, "candidate_digest": "same"},
                corpus_verifier=fail_on_corpus,
                generator_verifier=lambda cand: {"passed": False, "counterexample": {"x": 5}},
                max_rounds=4,
            )
            self.assertEqual(res_stag["status"], "unresolved")
            self.assertEqual(res_stag["reason"], "stagnant_candidate")

            # 2. Duplicate counterexample
            res_dup = run_cegis_loop(
                root,
                proposer=lambda r, c, a: {"candidate": {"k": r}, "candidate_digest": f"d-{r}"},
                corpus_verifier=fail_on_corpus,
                generator_verifier=lambda cand: {"passed": False, "counterexample": {"x": 42}},
                max_rounds=4,
            )
            self.assertEqual(res_dup["status"], "unresolved")
            self.assertEqual(res_dup["reason"], "duplicate_counterexample")

            # 3. Scope change mid-loop
            calls = [0]

            def changing_scope():
                calls[0] += 1
                return "s1" if calls[0] <= 1 else "s2"

            res_scope = run_cegis_loop(
                root,
                proposer=lambda r, c, a: {"candidate": r},
                corpus_verifier=fail_on_corpus,
                generator_verifier=lambda cand: {"passed": True},
                scope_digest_fn=changing_scope,
            )
            self.assertEqual(res_scope["status"], "unresolved")
            self.assertEqual(res_scope["reason"], "scope_changed")

            # 4. Max rounds exhausted
            res_max = run_cegis_loop(
                root,
                proposer=lambda r, c, a: {"candidate": r, "candidate_digest": f"c{r}"},
                corpus_verifier=lambda cand, c: {
                    "passed": all(item.get("x", 0) < cand for item in c),
                    "counterexample": c[0] if c else None,
                },
                generator_verifier=lambda cand: {"passed": False, "counterexample": {"x": cand}},
                max_rounds=2,
            )
            self.assertEqual(res_max["status"], "unresolved")
            self.assertEqual(res_max["reason"], "max_rounds_exhausted")

            # 5. Non-reproducible (flaky) counterexample
            res_flaky = run_cegis_loop(
                root,
                proposer=lambda r, c, a: {"candidate": r, "candidate_digest": f"f{r}"},
                corpus_verifier=lambda cand, c: {"passed": True},
                generator_verifier=lambda cand: {"passed": False, "counterexample": {"x": 9}},
                max_rounds=3,
            )
            self.assertEqual(res_flaky["status"], "unresolved")
            self.assertEqual(res_flaky["reason"], "non_reproducible_counterexample")


if __name__ == "__main__":
    unittest.main()
