"""Tests for I01 intent sources, candidate invariant discovery, conflicts, and oracle-missing review flags."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from indraloom.assurance.discover import discover_invariants, load_intent_sources
from indraloom.assurance.records import validate_graph

REPO_ROOT = Path(__file__).resolve().parents[1]


class DiscoverTests(unittest.TestCase):
    def test_discovers_budget_and_recovery_candidates_with_traceability(self):
        budget_dir = REPO_ROOT / "examples" / "assurance" / "budget"
        b_intent = load_intent_sources(budget_dir, requirements_path=budget_dir / "requirements.json")
        b_res = discover_invariants(budget_dir, b_intent, files=["budget.py"])
        inv_ids = {inv["id"] for inv in b_res["invariants"]}
        self.assertTrue({"INV-BUD-1", "INV-BUD-2", "INV-BUD-3", "INV-BUD-4"}.issubset(inv_ids))
        validate_graph(b_res["requirements"] + b_res["hypotheses"] + b_res["invariants"], require_closed=True)

        rec_dir = REPO_ROOT / "examples" / "assurance" / "recovery"
        r_intent = load_intent_sources(rec_dir, requirements_path=rec_dir / "requirements.json")
        r_res = discover_invariants(rec_dir, r_intent, files=["recovery.py"])
        r_ids = {inv["id"] for inv in r_res["invariants"]}
        self.assertTrue({"INV-R1", "INV-R2", "INV-R3"}.issubset(r_ids))

    def test_preserves_contradictions_deduplicates_and_flags_code_only_missing_oracle(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "app.py").write_text(
                "import requests\n"
                "def unbacked_sync():\n"
                "    return requests.post('https://example.invalid/hook')\n",
                encoding="utf-8",
            )
            req_file = root / "reqs.json"
            req_file.write_text(
                json.dumps(
                    {
                        "requirements": [
                            {
                                "id": "REQ-A",
                                "invariant_id": "INV-A",
                                "scope": "quota",
                                "text": "x <= 10",
                                "constraint": "used <= limit",
                                "acceptance_examples": [{"ok": True}],
                            },
                            {
                                "id": "REQ-A-DUP",
                                "invariant_id": "INV-A-DUP",
                                "scope": "quota",
                                "text": "x <= 10 duplicate",
                                "constraint": "used   <=   limit",
                                "acceptance_examples": [{"ok": True}],
                            },
                            {
                                "id": "REQ-CONFLICT",
                                "invariant_id": "INV-B",
                                "scope": "quota",
                                "text": "strict < limit",
                                "constraint": "used < limit",
                                "acceptance_examples": [{"ok": True}],
                            },
                        ]
                    }
                ),
                encoding="utf-8",
            )
            subprocess.run(["git", "init"], cwd=root, check=True, capture_output=True)
            subprocess.run(
                ["git", "config", "user.email", "t@e.com"], cwd=root, check=True, capture_output=True
            )
            subprocess.run(["git", "config", "user.name", "T"], cwd=root, check=True, capture_output=True)
            subprocess.run(["git", "add", "-A"], cwd=root, check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "init"], cwd=root, check=True, capture_output=True)

            intent = load_intent_sources(root, requirements_path=req_file, git_commits=["HEAD"])
            self.assertEqual(len(intent["git_diffs"]), 1)
            res = discover_invariants(root, intent, files=["app.py"])

            # Duplicate (quota, "used <= limit") deduplicated -> 2 quota invariants + code-only invariant
            quota_invs = [i for i in res["invariants"] if i["body"]["scope"] == "quota"]
            self.assertEqual(len(quota_invs), 2)
            # Conflict preserved with contradicts link and review required
            self.assertEqual(len(res["conflicts"]), 1)
            self.assertIn("INV-A", res["review_required_ids"])
            self.assertIn("INV-B", res["review_required_ids"])
            self.assertTrue(
                any(
                    lnk["edge"] == "contradicts" and lnk["target_id"] == "INV-A"
                    for lnk in quota_invs[1]["links"]
                )
            )
            # Code-only static discovery flagged oracle_missing=True and needs_review=True
            code_invs = [i for i in res["invariants"] if i["id"].startswith("INV-CODE-")]
            self.assertTrue(code_invs)
            self.assertTrue(all(i["body"]["oracle_missing"] and i["body"]["needs_review"] for i in code_invs))


if __name__ == "__main__":
    unittest.main()
