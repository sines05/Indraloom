"""Task discovery, handoff, registration and runtime enforcement across CLI and MCP."""

from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from indraloom.cli import main
from indraloom.mcp import _call
from indraloom.tasks import load_task, start_task
from tests.fixtures_v231 import make_v1_v2_green_repo, verification_plan


class DevelopmentInvariants(unittest.TestCase):
    def setUp(self):
        base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.dict(os.environ, INDRALOOM_HOME=str(base / "state")))
        self.root = make_v1_v2_green_repo(base)
        self.task = start_task(self.root, intent="Fix rounding in app.py")
        self.tid = self.task["task_id"]

    def cli(self, *args, success=True):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["--json", "--root", str(self.root), *args])
        result = json.loads(out.getvalue())
        self.assertEqual(code == 0, success, str(result)[:500])
        return result

    def test_development_scan_is_read_only_and_reacts_to_later_edits(self):
        scan = ("invariants", "scan", "--task-id", self.tid)
        self.assertEqual(self.cli(*scan)["candidates"], [])
        source = self.root / "app.py"
        original = source.read_text()
        source.write_text(original + "\ndef limit(x):\n    assert x >= 0\n    return x\n")
        candidates = self.cli(*scan)["candidates"]
        self.assertTrue(candidates)
        guidance = self.cli("task", "next", self.tid, "--budget", "20000")
        self.assertEqual(guidance["invariant_discovery"]["first_candidate"], candidates[0])
        source.write_text(original)
        self.assertEqual(self.cli(*scan)["candidates"], [])
        self.assertEqual(load_task(self.root, self.tid)["revision"], self.task["revision"])
        source.write_text(original + "\ndef limit(x):\n    assert x >= 0\n    return x\n")
        passed = self.cli("verify", "--task-id", self.tid)
        self.assertEqual(passed["invariant_discovery"]["first_candidate"], candidates[0])

    def test_unrelated_green_suite_cannot_prove_a_new_claim(self):
        task_args = ("--task-id", self.tid)
        self.cli("verify", *task_args)
        entry = verification_plan(self.task)["entries"][0]
        entry.update(invariant_id="I-FLOOR", obligation_ids=["O-FLOOR"], required_methods=["property"])
        payload = {
            "invariant": {"id": "I-FLOOR", "claim": "Rounding never increases the input"},
            "plan_entry": entry,
        }
        with patch("sys.stdin", io.StringIO(json.dumps(payload))):
            registered = self.cli("invariants", "register", *task_args, "--file", "-")
        current = load_task(self.root, self.tid)
        self.assertEqual(current["discovered_plan_digest"], registered["plan_digest"])
        self.assertIn("O-FLOOR", self.cli("task", "next", self.tid, "--budget", "20000")["obligation_ids"])
        plan = self.cli("plan", *task_args)["discovered_invariants"]
        self.assertEqual(plan["state_digest"], current["discovered_state_digest"])
        self.assertEqual(self.cli("obligations", *task_args)["discovered_invariants"], plan)
        mcp_result = _call(self.root, "obligations", {"task_id": self.tid})
        self.assertEqual(mcp_result["discovered_invariants"], plan)
        self.assertFalse(mcp_result["evaluation_summary"]["has_report"])
        report = self.cli("verify", *task_args, success=False)
        self.assertEqual(report["evidence"][0]["status"], "pass")
        self.assertNotEqual(report["decision"]["status"], "pass")
        self.assertTrue(report["plan"]["discovered_invariants"]["issues"])

    def test_invalid_registration_is_not_recorded(self):
        args = ("invariants", "register", "--task-id", self.tid, "--file")
        for raw in ('{"invariant":{}, "plan_entry":{}}', '{"invariant":{}, "invariant":{}}'):
            with patch("sys.stdin", io.StringIO(raw)):
                self.cli(*args, "-", success=False)
        self.cli(*args, "../outside.json", success=False)
        self.assertEqual(load_task(self.root, self.tid)["revision"], self.task["revision"])
