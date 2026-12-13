"""Tests for I03 monotone risk assessment and read-only CLI assess/invariants commands."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from indraloom.assurance.assess import assess_risk
from indraloom.assurance.records import SCHEMA_VERSION
from indraloom.assurance.store import AssuranceStore
from indraloom.cli import main


class AssessTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def test_plain_readme_does_not_pull_lean_while_markdown_policy_escalates(self):
        (self.root / "README.md").write_text("# Indraloom\nRegular docs update.\n", encoding="utf-8")
        plain = assess_risk(self.root, changed=["README.md"])
        methods_plain = {o["method"] for o in plain["obligations"]}
        self.assertEqual(methods_plain, {"links_schema"})
        self.assertNotIn("lean", methods_plain)

        (self.root / "spec.md").write_text(
            "## Policy\nRequired invariant REQ-R2 under indraloom.assurance/v2\n", encoding="utf-8"
        )
        pol = assess_risk(self.root, changed=["spec.md"])
        self.assertTrue(any(o["id"] == "OBL-POLICY-DOC" for o in pol["obligations"]))

    def test_fake_post_unresolved_escalation_and_monotone_union(self):
        (self.root / "client.py").write_text(
            "def sync(fake, cb1, cb2, cb3):\n    fake.post('/noop')\n    cb1()\n    cb2()\n    cb3()\n",
            encoding="utf-8",
        )
        res = assess_risk(
            self.root,
            changed=["client.py"],
            baseline_obligations=[{"id": "OBL-BASE", "method": "unit", "required": True}],
            agent_requests=[{"id": "OBL-BASE", "required": False}, {"id": "OBL-EXTRA", "method": "property"}],
        )
        ids = {o["id"]: o for o in res["obligations"]}
        # fake.post triggers resolution review, NEVER confirmed network_write
        self.assertIn("OBL-RESOLVE-UNRESOLVED", ids)
        self.assertNotIn("OBL-EFFECT-SAFETY", ids)
        # Heavy unresolved (>=3) escalates to full scope and review
        self.assertEqual(res["scope"], "full")
        self.assertIn("OBL-ESCALATE-FULL-REVIEW", ids)
        # Monotone union preserves baseline required=True even if agent tried required=False
        self.assertTrue(ids["OBL-BASE"]["required"])
        self.assertIn("OBL-EXTRA", ids)

    def test_cli_assess_and_invariants_read_only(self):
        (self.root / "reqs.json").write_text(
            json.dumps(
                [{"id": "REQ-1", "text": "x >= 0", "constraint": "x >= 0", "acceptance_examples": [1]}]
            ),
            encoding="utf-8",
        )
        store = AssuranceStore(self.root)
        inv = {
            "schema": SCHEMA_VERSION,
            "type": "invariant",
            "id": "INV-1",
            "revision": 1,
            "subject": "demo",
            "producer": {"name": "reviewer", "version": "2.0.0"},
            "source_refs": [
                {"path": "reqs.json", "blob_sha256": None, "symbol": "REQ-1", "start_line": 1, "end_line": 1}
            ],
            "body": {
                "category": "safety",
                "severity": "high",
                "variables": ["x"],
                "transitions": ["step"],
                "predicate_ref": "x >= 0",
                "assumptions": [],
                "scope": "demo",
                "excludes": [],
                "harm": "neg",
                "owner": "team",
                "state": "approved",
            },
            "links": [],
        }
        store.publish_approved("invariants", inv)

        before_files = sorted(p.relative_to(self.root).as_posix() for p in self.root.rglob("*"))
        for args in (
            ["assess", "--task", "worker recovery"],
            ["invariants", "discover", "--requirements", "reqs.json"],
            ["invariants", "list"],
            ["invariants", "show", "INV-1"],
        ):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = main(["--json", "--root", str(self.root), *args])
            self.assertEqual(code, 0, args)
            json.loads(out.getvalue())
        after_files = sorted(p.relative_to(self.root).as_posix() for p in self.root.rglob("*"))
        self.assertEqual(before_files, after_files)


if __name__ == "__main__":
    unittest.main()
