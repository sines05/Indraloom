"""Tests for Indraloom 2.0 assurance records, strict JSON parsing, canonical digests, and DAG validation."""

from __future__ import annotations

import copy
import unittest

from indraloom.assurance.records import (
    SCHEMA_VERSION,
    dumps_strict,
    loads_strict,
    normalize_rel_path,
    record_digest,
    validate_graph,
    validate_record,
)


def _req(rid: str = "REQ-R2", rev: int = 1) -> dict:
    return {
        "schema": SCHEMA_VERSION,
        "type": "requirement",
        "id": rid,
        "revision": rev,
        "subject": "recovery:reconcile",
        "producer": {"name": "maintainer", "version": "1.0"},
        "source_refs": [
            {
                "path": "docs/spec.md",
                "blob_sha256": "a" * 64,
                "symbol": "reconcile",
                "start_line": 10,
                "end_line": 20,
            }
        ],
        "body": {
            "text": "Reconcile never submits new work",
            "origin": "docs/spec.md",
            "owner": "recovery-team",
            "acceptance_examples": [{"actions": ["recover", "sync"], "expected": "no submit"}],
            "constraint": "submit_count == 0",
            "authority": "product-owner",
        },
        "links": [],
    }


def _inv(rid: str = "INV-R2", target_id: str = "REQ-R2", target_digest: str | None = None) -> dict:
    return {
        "schema": SCHEMA_VERSION,
        "type": "invariant",
        "id": rid,
        "revision": 1,
        "subject": "recovery:reconcile",
        "producer": {"name": "indraloom-discover", "version": "2.0.0"},
        "source_refs": [],
        "body": {
            "category": "safety",
            "severity": "critical",
            "variables": ["submit_count"],
            "transitions": ["recover", "sync"],
            "predicate_ref": "invariants/r2.py#pred",
            "assumptions": ["all post calls traced"],
            "scope": "reconcile",
            "excludes": [],
            "harm": "Duplicate billing",
            "owner": "recovery-team",
            "approver": "alice",
            "state": "approved",
        },
        "links": [
            {
                "edge": "derived_from",
                "target_id": target_id,
                "target_revision": 1,
                "target_digest": target_digest,
            }
        ],
    }


class RecordsTests(unittest.TestCase):
    def test_key_permutation_preserves_digest_but_action_order_changes_it(self):
        r1 = _req()
        # Permute keys and ignore non-semantic metadata
        r2 = {
            "links": [],
            "body": dict(reversed(list(r1["body"].items()))),
            "source_refs": list(r1["source_refs"]),
            "producer": {"version": "1.0", "name": "maintainer"},
            "subject": "recovery:reconcile",
            "revision": 1,
            "id": "REQ-R2",
            "type": "requirement",
            "schema": SCHEMA_VERSION,
            "recorded_at": "2026-12-13T00:00:00Z",
        }
        self.assertEqual(record_digest(r1), record_digest(r2))

        # Reordering ordered action list inside body MUST change digest
        r3 = copy.deepcopy(r1)
        r3["body"]["acceptance_examples"][0]["actions"] = ["sync", "recover"]
        self.assertNotEqual(record_digest(r1), record_digest(r3))

    def test_rejects_nan_duplicate_keys_and_bad_paths(self):
        with self.assertRaisesRegex(ValueError, "non-finite"):
            loads_strict('{"x": NaN}')
        with self.assertRaisesRegex(ValueError, "Duplicate JSON key"):
            loads_strict('{"x": 1, "x": 2}')
        with self.assertRaisesRegex(ValueError, "Non-finite float"):
            dumps_strict({"x": float("inf")})
        for bad in ("/etc/passwd", "../escape.py", "a/../../b", "dir\\file.py", ""):
            with self.assertRaises(ValueError):
                normalize_rel_path(bad)
        self.assertEqual(normalize_rel_path("src/./indraloom/core.py"), "src/indraloom/core.py")

    def test_rejects_boolean_revision_wrong_types_self_approval_and_sourceless_approval(self):
        bad_rev = _req()
        bad_rev["revision"] = True
        with self.assertRaisesRegex(ValueError, "integer"):
            validate_record(bad_rev)

        self_app = _inv()
        self_app["body"]["approver"] = self_app["producer"]["name"]
        with self.assertRaisesRegex(ValueError, "Self-approval"):
            validate_record(self_app)

        sourceless = _inv()
        sourceless["links"] = []
        sourceless["source_refs"] = []
        with self.assertRaisesRegex(ValueError, "provenance"):
            validate_record(sourceless)

        bad_type = _req()
        bad_type["type"] = "bogus"
        with self.assertRaises(ValueError):
            validate_record(bad_type)

    def test_graph_validates_dag_case_fold_and_rejects_cycles_and_dangling_refs(self):
        req = _req()
        req_dig = record_digest(req)
        inv = _inv(target_digest=req_dig)
        summary = validate_graph([req, inv])
        self.assertEqual(summary["count"], 2)

        # Case-folding collision
        req_fold = _req("req-r2")
        with self.assertRaisesRegex(ValueError, "Case-folding"):
            validate_graph([req, req_fold])

        # Dangling ref
        inv_missing = _inv(target_id="REQ-MISSING")
        with self.assertRaisesRegex(ValueError, "Dangling"):
            validate_graph([req, inv_missing])

        # Pinned digest mismatch
        inv_bad_dig = _inv(target_digest="0" * 64)
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            validate_graph([req, inv_bad_dig])

        # Cycle in DAG edges
        cyc_a = _inv("INV-A", "INV-B")
        cyc_b = _inv("INV-B", "INV-A")
        with self.assertRaisesRegex(ValueError, "Cycle detected"):
            validate_graph([cyc_a, cyc_b])


if __name__ == "__main__":
    unittest.main()
