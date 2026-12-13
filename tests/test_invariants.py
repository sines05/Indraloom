"""Tests for I02 invariant lifecycle, externalized approvals, and semantic surface diff."""

from __future__ import annotations

import copy
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from indraloom.assurance.lifecycle import (
    approve_invariant,
    diff_semantic_surface,
    expire_invariant,
    reject_candidate,
    review_candidate,
    submit_candidate,
    verify_approval,
)
from indraloom.assurance.records import SCHEMA_VERSION


def _candidate() -> dict:
    return {
        "schema": SCHEMA_VERSION,
        "type": "invariant",
        "id": "INV-BUD-1",
        "revision": 1,
        "subject": "budget",
        "producer": {"name": "author-agent", "version": "2.0.0"},
        "source_refs": [
            {
                "path": "examples/assurance/budget/requirements.json",
                "blob_sha256": None,
                "symbol": "REQ-BUD-1",
                "start_line": 1,
                "end_line": 1,
            }
        ],
        "body": {
            "category": "safety",
            "severity": "critical",
            "variables": ["used", "reserved", "limit"],
            "transitions": ["reserve", "commit", "release"],
            "predicate_ref": "used + reserved <= limit",
            "assumptions": ["inputs are natural numbers"],
            "scope": "budget",
            "excludes": [],
            "harm": "Overcommit budget",
            "owner": "budget-team",
            "state": "proposed",
            "temporal_scope": "all_runs",
            "proof_ref": "Budget/Proofs.lean#step_valid",
            "proof_sha256": "a" * 64,
        },
        "links": [],
    }


class LifecycleTests(unittest.TestCase):
    def test_lifecycle_transitions_external_signed_approval_and_expiry(self):
        with tempfile.TemporaryDirectory() as tmp:
            app_dir = Path(tmp).resolve() / "external_approvals"
            cand = submit_candidate(_candidate())
            rev = review_candidate(cand, reviewer="reviewer-alice", note="Checked against spec")
            self.assertEqual(rev["body"]["state"], "reviewed")

            # Rejection and re-submission
            rej = reject_candidate(
                copy.deepcopy(rev), reviewer="reviewer-alice", reason="Missing boundary case"
            )
            self.assertEqual(rej["body"]["state"], "rejected")
            resub = submit_candidate(rej)
            self.assertEqual(resub["body"]["state"], "proposed")

            # Self-approval blocked
            with self.assertRaisesRegex(ValueError, "Self-approval"):
                approve_invariant(
                    rev,
                    approver="author-agent",
                    authority="maintainer",
                    reason="self",
                    expiry="2030-01-01T00:00:00Z",
                )

            with patch.dict(os.environ, {"INDRALOOM_APPROVAL_KEY": "secret-approval-key"}):
                approved, approval_rec = approve_invariant(
                    rev,
                    approver="reviewer-alice",
                    authority="security-maintainer",
                    reason="Matches REQ-BUD-1",
                    expiry="2030-01-01T00:00:00Z",
                    approvals_dir=app_dir,
                    key_env="INDRALOOM_APPROVAL_KEY",
                )
                self.assertEqual(approved["body"]["state"], "approved")
                self.assertTrue((app_dir / "INV-BUD-1--r3.approval.json").is_file())
                res = verify_approval(
                    approved,
                    approval_rec,
                    now_utc="2027-01-01T00:00:00Z",
                    key_env="INDRALOOM_APPROVAL_KEY",
                )
                self.assertEqual(res["status"], "valid")

                # Expired approval blocked
                with self.assertRaisesRegex(ValueError, "expired"):
                    verify_approval(
                        approved,
                        approval_rec,
                        now_utc="2031-01-01T00:00:00Z",
                        key_env="INDRALOOM_APPROVAL_KEY",
                    )

            expired = expire_invariant(approved, reason="Superseded by v3 policy")
            self.assertEqual(expired["body"]["state"], "retired")
            self.assertEqual(expired["body"]["assurance_state"], "stale")

    def test_semantic_surface_diff_detects_weakening_tautology_and_proof_only_edits(self):
        base = review_candidate(_candidate(), reviewer="alice")

        # 1. Assumption equal to conclusion predicate -> tautological + requires re-approval
        taut = copy.deepcopy(base)
        taut["body"]["assumptions"].append("used + reserved <= limit")
        diff_taut = diff_semantic_surface(base, taut)
        self.assertTrue(diff_taut["tautological_assumption"])
        self.assertTrue(diff_taut["requires_reapproval"])
        with self.assertRaisesRegex(ValueError, "tautologically"):
            approve_invariant(
                taut,
                approver="alice",
                authority="maintainer",
                reason="bad",
                expiry="2030-01-01T00:00:00Z",
            )

        # 2. Predicate change <= -> < requires re-approval
        changed_pred = copy.deepcopy(base)
        changed_pred["body"]["predicate_ref"] = "used + reserved < limit"
        diff_pred = diff_semantic_surface(base, changed_pred)
        self.assertTrue(diff_pred["requires_reapproval"])
        self.assertIn("predicate_ref", diff_pred["changed_surfaces"])

        # 3. Narrowing temporal scope requires re-approval
        narrow_temp = copy.deepcopy(base)
        narrow_temp["body"]["temporal_scope"] = "startup_only"
        diff_temp = diff_semantic_surface(base, narrow_temp)
        self.assertTrue(diff_temp["requires_reapproval"])
        self.assertIn("temporal_scope", diff_temp["changed_surfaces"])

        # 4. Proof-only change invalidates proof evidence WITHOUT requiring requirement re-approval
        proof_only = copy.deepcopy(base)
        proof_only["body"]["proof_sha256"] = "b" * 64
        diff_proof = diff_semantic_surface(base, proof_only)
        self.assertFalse(diff_proof["requires_reapproval"])
        self.assertTrue(diff_proof["proof_only_change"])
        self.assertTrue(diff_proof["invalidates_proof_evidence"])


if __name__ == "__main__":
    unittest.main()
