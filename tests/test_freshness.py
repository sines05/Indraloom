"""Tests for atomic assurance store, boundary safety, and reverse-edge freshness invalidation."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import tempfile
import unittest

from indraloom.assurance.records import SCHEMA_VERSION, record_digest
from indraloom.assurance.store import AssuranceStore, compute_freshness, safe_load_record
from indraloom.core import plan


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class FreshnessAndStoreTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        (self.root / "indraloom.toml").write_text("version = 1\n", encoding="utf-8")

    def _make_record(
        self, rtype: str, rid: str, body: dict, *, source_refs=None, links=None, version="2.0.0"
    ):
        return {
            "schema": SCHEMA_VERSION,
            "type": rtype,
            "id": rid,
            "revision": 1,
            "subject": "budget:demo",
            "producer": {"name": "indraloom-test", "version": version},
            "source_refs": source_refs or [],
            "body": body,
            "links": links or [],
        }

    def test_run_store_does_not_alter_subject_digest_and_rejects_corrupt_or_symlink(self):
        store = AssuranceStore(self.root)
        before_subject = plan(self.root)["subject"]
        req = self._make_record(
            "requirement",
            "REQ-1",
            {
                "text": "Nonnegative",
                "origin": "spec.md",
                "owner": "team",
                "acceptance_examples": [],
                "constraint": "x >= 0",
                "authority": "owner",
            },
        )
        dest = store.publish_run_record("run-001", req)
        self.assertTrue(dest.is_file())
        after_subject = plan(self.root)["subject"]
        self.assertEqual(before_subject, after_subject)

        # Truncated JSON fails closed
        bad_trunc = dest.parent / "REQ-BAD--r1.json"
        bad_trunc.write_text('{"schema": "indraloom.assurance/v2",', encoding="utf-8")
        with self.assertRaises(ValueError):
            safe_load_record(self.root, bad_trunc)
        bad_trunc.unlink()

        # Symlink outside root fails closed
        outside = self.root.parent / f"outside_{os.getpid()}.json"
        outside.write_text(dest.read_text(encoding="utf-8"), encoding="utf-8")
        self.addCleanup(lambda: outside.unlink(missing_ok=True))
        link = dest.parent / "REQ-LINK--r1.json"
        link.symlink_to(outside)
        with self.assertRaisesRegex(ValueError, "symlink"):
            safe_load_record(self.root, link)
        link.unlink()

        # Unprovenanced / forged digest fails closed
        raw = dest.read_text(encoding="utf-8").replace(record_digest(req), "f" * 64)
        forged = dest.parent / "REQ-FORGED--r1.json"
        forged.write_text(raw, encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "digest"):
            safe_load_record(self.root, forged)

    def test_freshness_invalidates_only_downstream_on_oracle_cfg_trace_or_producer_change(self):
        oracle_file = self.root / "tests" / "oracle.py"
        oracle_file.parent.mkdir(parents=True)
        oracle_file.write_text("assert True\n", encoding="utf-8")
        trace_file = self.root / "traces" / "run1.jsonl"
        trace_file.parent.mkdir(parents=True)
        trace_file.write_text('{"event": "init"}\n', encoding="utf-8")

        req = self._make_record(
            "requirement",
            "REQ-1",
            {
                "text": "Budget reserve never exceeds limit",
                "origin": "spec.md",
                "owner": "team",
                "acceptance_examples": [],
                "constraint": "used + reserved <= limit",
                "authority": "owner",
            },
        )
        inv = self._make_record(
            "invariant",
            "INV-1",
            {
                "category": "safety",
                "severity": "critical",
                "variables": ["used", "reserved", "limit"],
                "transitions": ["reserve"],
                "predicate_ref": "tests/oracle.py",
                "assumptions": ["single writer"],
                "scope": "reserve",
                "excludes": [],
                "harm": "overdraft",
                "owner": "team",
                "assumptions_digest": "assump-v1",
            },
            source_refs=[
                {
                    "path": "tests/oracle.py",
                    "blob_sha256": _sha(oracle_file),
                    "symbol": "check",
                    "start_line": 1,
                    "end_line": 1,
                }
            ],
            links=[
                {
                    "edge": "derived_from",
                    "target_id": "REQ-1",
                    "target_revision": 1,
                    "target_digest": record_digest(req),
                }
            ],
        )
        ev = self._make_record(
            "evidence",
            "EV-1",
            {
                "obligation_id": "O-1",
                "attempt": 1,
                "target": "implementation",
                "tool": "pytest",
                "version": "8.0",
                "method": "fault",
                "scope": "full",
                "expected_ids": ["c1"],
                "executed_ids": ["c1"],
                "coverage": 1.0,
                "valid_count": 1,
                "discarded": 0,
                "assumptions": [],
                "result": "pass",
                "replay": "r1",
                "log_digests": [],
                "trace_path": "traces/run1.jsonl",
                "trace_sha256": _sha(trace_file),
                "cfg_path": "indraloom.toml",
                "cfg_sha256": _sha(self.root / "indraloom.toml"),
            },
            links=[
                {
                    "edge": "checks",
                    "target_id": "INV-1",
                    "target_revision": 1,
                    "target_digest": record_digest(inv),
                }
            ],
        )
        unrelated = self._make_record(
            "requirement",
            "REQ-OTHER",
            {
                "text": "Unrelated branch",
                "origin": "other.md",
                "owner": "team",
                "acceptance_examples": [],
                "constraint": "True",
                "authority": "owner",
            },
        )
        records = [req, inv, ev, unrelated]
        res_ok = compute_freshness(
            self.root,
            records,
            expected_producers={"indraloom-test": "2.0.0"},
            expected_configs={"INV-1": {"assumptions_digest": "assump-v1"}},
        )
        self.assertEqual(res_ok["stale_count"], 0)
        self.assertEqual(res_ok["fresh_count"], 4)

        # Mutate oracle file -> INV-1 and downstream EV-1 stale; REQ-1 and REQ-OTHER stay fresh!
        oracle_file.write_text("assert False\n", encoding="utf-8")
        res_oracle = compute_freshness(self.root, records)
        self.assertEqual(res_oracle["records"]["INV-1@1"]["status"], "stale")
        self.assertEqual(res_oracle["records"]["EV-1@1"]["status"], "stale")
        self.assertEqual(res_oracle["records"]["REQ-1@1"]["status"], "fresh")
        self.assertEqual(res_oracle["records"]["REQ-OTHER@1"]["status"], "fresh")

        # Restore oracle, delete trace -> only EV-1 stale
        oracle_file.write_text("assert True\n", encoding="utf-8")
        trace_file.unlink()
        res_trace = compute_freshness(self.root, records)
        self.assertEqual(res_trace["records"]["EV-1@1"]["status"], "stale")
        self.assertEqual(res_trace["records"]["INV-1@1"]["status"], "fresh")

        # Restore trace, change producer version / assumptions -> downstream stale
        trace_file.write_text('{"event": "init"}\n', encoding="utf-8")
        res_cfg = compute_freshness(
            self.root,
            records,
            expected_configs={"INV-1": {"assumptions_digest": "assump-v2"}},
        )
        self.assertEqual(res_cfg["records"]["INV-1@1"]["status"], "stale")
        self.assertEqual(res_cfg["records"]["EV-1@1"]["status"], "stale")
        self.assertEqual(res_cfg["records"]["REQ-OTHER@1"]["status"], "fresh")


if __name__ == "__main__":
    unittest.main()
