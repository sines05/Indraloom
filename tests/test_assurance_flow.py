"""Tests for A02 assurance workflow, interrupted resume, and delegation verifier enforcement."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from indraloom.core import run
from indraloom.delegation import delegate
from indraloom.handoff import assurance_packet
from indraloom.integrate import hook_run
from indraloom.workflow import workflow


class AssuranceFlowTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def test_recovery_prompt_packet_and_interrupted_assurance_workflow_resume(self):
        pkt = assurance_packet(
            self.root,
            task="Refactor Simulation Recovery, preserve behavior, allow multiple workers",
            budget=8000,
        )
        self.assertFalse(pkt["incomplete"])
        self.assertIn("OBL-CONCURRENCY", pkt["obligation_ids"])

        (self.root / "indraloom.toml").write_text(
            f'version = 1\n[[checks]]\nid = "ok"\nkind = "command"\nargv = {json.dumps([sys.executable, "-c", "print(1)"])}\n',
            encoding="utf-8",
        )
        (self.root / "reqs.md").write_text("REQ-R1/R2", encoding="utf-8")
        (self.root / "challenge.md").write_text("Challenges", encoding="utf-8")
        (self.root / "review.md").write_text("Reviewed", encoding="utf-8")
        (self.root / "impl.py").write_text("x = 1\n", encoding="utf-8")

        st = workflow(self.root, "start", "assurance")
        self.assertEqual(st["ready"], ["discover"])
        workflow(self.root, "complete", "assurance", "discover", "reqs.md")
        resumed = workflow(self.root, "status", "assurance")
        self.assertEqual(resumed["ready"], ["challenge"])

        workflow(self.root, "complete", "assurance", "challenge", "challenge.md")
        # Cannot complete approval step without --approve
        with self.assertRaises(ValueError):
            workflow(self.root, "complete", "assurance", "review", "review.md", approve=False)
        workflow(self.root, "complete", "assurance", "review", "review.md", approve=True)
        workflow(self.root, "complete", "assurance", "author", "impl.py")

        # Cannot complete verify step without fresh passing report.json
        with self.assertRaises(ValueError):
            workflow(self.root, "complete", "assurance", "verify", "impl.py")
        rep = run(self.root)
        fin = workflow(
            self.root, "complete", "assurance", "verify", f".indraloom/runs/{rep['run']}/report.json"
        )
        self.assertEqual(fin["status"], "complete")

    def test_delegation_blocks_lenient_judge_when_verifier_fails_and_tests_patched_diff(self):
        out = self.root / "out"
        out.mkdir()
        (self.root / "app.py").write_text("def ok():\n    return True\n", encoding="utf-8")

        bad_diff = (
            "--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,2 @@\n def ok():\n-    return True\n+    return False\n"
        )
        bad_worker = f"import json\nprint(json.dumps({{'summary': 'break ok', 'diff': {bad_diff!r}}}))\n"
        lenient_judge = (
            "import json, sys\nr = json.load(sys.stdin)\n"
            "print(json.dumps({'id': r['id'], 'accept': True, 'reason': 'LGTM anyway'}))\n"
        )
        # Baseline app.py returns True, ONLY the proposed diff returns False!
        # Verifier MUST test the patched snapshot and block even though judge returned accept=True!
        check_bad = {
            "mode": "snapshot",
            "include": ["app.py"],
            "verify_argv": [sys.executable, "-c", "import app; assert app.ok() is True"],
            "judge": [sys.executable, "-c", lenient_judge],
            "tasks": [{"id": "t1", "prompt": "edit", "argv": [sys.executable, "-c", bad_worker]}],
        }
        res_bad = delegate(check_bad, self.root, out)
        self.assertEqual(res_bad["status"], "fail", res_bad)
        row_bad = res_bad["details"]["tasks"][0]
        self.assertFalse(row_bad["accepted"])
        self.assertTrue(row_bad["blocked_by_verifier"])
        self.assertFalse(row_bad["verification"]["passed"])

        # Conversely, when baseline returns False and worker proposes a fixing diff returning True -> PASSES!
        (self.root / "app.py").write_text("def ok():\n    return False\n", encoding="utf-8")
        fix_diff = (
            "--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,2 @@\n def ok():\n-    return False\n+    return True\n"
        )
        fix_worker = f"import json\nprint(json.dumps({{'summary': 'fix ok', 'diff': {fix_diff!r}}}))\n"
        check_fix = {
            **check_bad,
            "tasks": [{"id": "t1", "prompt": "fix", "argv": [sys.executable, "-c", fix_worker]}],
        }
        res_fix = delegate(check_fix, self.root, out)
        self.assertEqual(res_fix["status"], "pass", res_fix)
        self.assertTrue(res_fix["details"]["tasks"][0]["accepted"])
        # Original file in snapshot root stays untouched (no auto-merge)
        self.assertIn("return False", (self.root / "app.py").read_text(encoding="utf-8"))

    def test_worktree_edits_never_auto_merge_and_hooks_read_v2_decision(self):
        repo = self.root / "repo"
        repo.mkdir()
        subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
        subprocess.run(["git", "config", "user.email", "t@e.com"], cwd=repo, check=True, capture_output=True)
        subprocess.run(["git", "config", "user.name", "T"], cwd=repo, check=True, capture_output=True)
        (repo / "assurance").mkdir()
        (repo / "indraloom.toml").write_text(
            "version = 2\n[assurance]\nmanifest = 'assurance/manifest.json'\nmode = 'enforce'\n"
            f"[[checks]]\nid = 'ok'\nkind = 'command'\nargv = {json.dumps([sys.executable, '-c', 'print(1)'])}\n",
            encoding="utf-8",
        )
        (repo / "assurance" / "manifest.json").write_text(
            json.dumps(
                {
                    "schema": "indraloom.assurance.manifest/v2",
                    "requirements": ["REQ-1"],
                    "invariants": ["INV-1"],
                    "obligations": [
                        {"id": "OBL-1", "invariant_id": "INV-1", "checks": ["ok"], "witnesses": ["w-missing"]}
                    ],
                }
            ),
            encoding="utf-8",
        )
        subprocess.run(["git", "add", "-A"], cwd=repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)
        hk = hook_run(repo, "stop")
        self.assertEqual(hk["action"], "block")
        self.assertEqual(hk["status"], "inconclusive")
        self.assertEqual(hk["unmet_obligations"], ["OBL-1"])


if __name__ == "__main__":
    unittest.main()
