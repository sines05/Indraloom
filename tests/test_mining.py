"""Tests for T02 Daikon-style invariant mining, holdout refutation, crystallization replay, and oracle redaction."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from indraloom.assurance.mining import crystallize_refutation, import_historical_bugs, mine_invariants
from indraloom.regressions import regression

REPO_ROOT = Path(__file__).resolve().parents[1]


class MiningTests(unittest.TestCase):
    def test_mine_8_templates_holdout_refutes_limit_100_keeps_conservation_candidate(self):
        discovery = [
            {
                "trace_id": "t1",
                "before": {"limit": 100, "used": 10, "reserved": 20},
                "after": {"limit": 100, "used": 10, "reserved": 40},
                "accepted": True,
                "active_owners": ["w1"],
            },
            {
                "trace_id": "t2",
                "before": {"limit": 100, "used": 10, "reserved": 40},
                "after": {"limit": 100, "used": 10, "reserved": 40},
                "accepted": False,
                "active_owners": ["w1"],
            },
            {
                "trace_id": "t3",
                "before": {"limit": 100, "used": 10, "reserved": 40},
                "after": {"limit": 100, "used": 30, "reserved": 20},
                "accepted": True,
                "active_owners": ["w2"],
            },
        ]
        holdout = [
            {
                "trace_id": "h1",
                "before": {"limit": 200, "used": 50, "reserved": 30},
                "after": {"limit": 200, "used": 50, "reserved": 90},
                "accepted": True,
                "active_owners": ["w1"],
            }
        ]
        res = mine_invariants(discovery, holdout)
        self.assertEqual(res["status"], "pass")

        # Holdout limit=200 MUST refute `limit == 100` while retaining `used + reserved <= limit` as candidate
        refuted_preds = {r["predicate"]: r for r in res["refuted"]}
        cand_preds = {c["predicate"]: c for c in res["candidates"]}
        self.assertIn("limit == 100", refuted_preds)
        self.assertEqual(refuted_preds["limit == 100"]["counterexample"]["after"]["limit"], 200)
        self.assertIn("reserved + used <= limit", cand_preds)
        # Never auto-promoted
        self.assertEqual(cand_preds["reserved + used <= limit"]["status"], "candidate")
        self.assertFalse(cand_preds["reserved + used <= limit"]["auto_promoted"])
        self.assertIn("accepted == False -> after == before", cand_preds)
        self.assertIn("len(active_owners) <= 1", cand_preds)

    def test_refute_crystallize_replay_loop_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "driver.py").write_text(
                "import json, sys\n"
                "req = json.load(sys.stdin)\n"
                "lim = req['inputs']['limit']\n"
                "print(json.dumps({'ok': lim == 100, 'witness': {'limit': lim}}))\n",
                encoding="utf-8",
            )
            ref = {
                "template": "constant",
                "predicate": "limit == 100",
                "counterexample": {"inputs": {"limit": 200}},
            }
            saved = crystallize_refutation(root, ref, name="limit-200", driver="driver.py")
            self.assertTrue((root / saved["path"]).is_file())
            with self.assertRaisesRegex(ValueError, "already exists"):
                crystallize_refutation(root, ref, name="limit-200", driver="driver.py")

            # Replay fails while driver falsely asserts limit == 100
            rep_fail = regression({"corpus": ".indraloom/regressions"}, root, root / "out1")
            self.assertEqual(rep_fail["status"], "fail")

            # Fix driver -> replay passes cleanly!
            (root / "driver.py").write_text(
                "import json, sys\n"
                "req = json.load(sys.stdin)\n"
                "lim = req['inputs']['limit']\n"
                "print(json.dumps({'ok': lim >= 100, 'witness': {'limit': lim}}))\n",
                encoding="utf-8",
            )
            rep_ok = regression({"corpus": ".indraloom/regressions"}, root, root / "out2")
            self.assertEqual(rep_ok["status"], "pass")
            self.assertEqual(rep_ok["count"], 1)

    def test_historical_import_strips_hidden_oracles(self):
        import subprocess

        with tempfile.TemporaryDirectory() as tmp:
            troot = Path(tmp).resolve()
            repo = troot / "hist_repo"
            repo.mkdir()
            subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
            subprocess.run(
                ["git", "config", "user.email", "h@e.com"], cwd=repo, check=True, capture_output=True
            )
            subprocess.run(["git", "config", "user.name", "H"], cwd=repo, check=True, capture_output=True)
            (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
            subprocess.run(["git", "add", "-A"], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "p"], cwd=repo, check=True, capture_output=True)
            p_sha = subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True
            ).stdout.strip()
            ds_path = troot / "dataset.json"
            ds_path.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "name": "hist-test",
                        "repo": str(repo),
                        "test_runner": ["python", "-m", "unittest"],
                        "cases": [
                            {
                                "id": "case-01",
                                "parent_sha": p_sha,
                                "fix_sha": "SECRET_FIX_SHA",
                                "target_files": ["app.py"],
                                "pre_existing_tests": [],
                                "hidden_oracle_files": ["tests/secret_oracle.py"],
                                "hidden_oracle_tests": ["tests/secret_oracle.py"],
                                "problem_statement": "Fix x.",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            rows = import_historical_bugs(ds_path, case_ids=["case-01"])
            self.assertEqual(len(rows), 1)
            raw = json.dumps(rows)
            self.assertNotIn("SECRET_FIX_SHA", raw)
            self.assertNotIn("secret_oracle", raw)
            self.assertNotIn("fix_sha", raw)
            self.assertNotIn("hidden_oracle_files", raw)
            self.assertNotIn("hidden_oracle_tests", raw)
            self.assertTrue(rows[0]["hidden_oracle_redacted"])


if __name__ == "__main__":
    unittest.main()
