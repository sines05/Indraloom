"""Tests for A01 thin bootstrap, bounded assurance_packet, and read-only MCP assess/obligations."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

from indraloom.handoff import assurance_packet
from indraloom.mcp import _reply


class A01BootstrapTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def test_assurance_packet_loads_selective_guides_and_never_cuts_obligations_on_tight_budget(self):
        (self.root / "worker.py").write_text(
            "def reconcile(client):\n    client.post('/noop')\n",
            encoding="utf-8",
        )
        p_native = assurance_packet(
            self.root, task="Refactor Simulation Recovery", level="native", budget=8000
        )
        p_assisted = assurance_packet(
            self.root, task="Refactor Simulation Recovery", level="assisted", budget=8000
        )
        p_guided = assurance_packet(
            self.root, task="Refactor Simulation Recovery", level="guided", budget=16000
        )
        self.assertFalse(p_native["incomplete"])
        # Selective guides only (far fewer than all 36!)
        self.assertLessEqual(len(p_native["guides_loaded"]), 4)
        # Same obligation IDs preserved across all guidance levels
        self.assertEqual(p_native["obligation_ids"], p_assisted["obligation_ids"])
        self.assertEqual(p_assisted["obligation_ids"], p_guided["obligation_ids"])

        # Tight budget returns incomplete=True with all obligation IDs preserved (NEVER cuts gates!)
        p_tight = assurance_packet(self.root, task="Refactor Simulation Recovery", budget=100)
        self.assertTrue(p_tight["incomplete"])
        self.assertGreater(p_tight["required_budget"], 100)
        self.assertEqual(p_tight["obligation_ids"], p_native["obligation_ids"])
        self.assertTrue(p_tight["paged_pointers"])

    def test_mcp_assess_and_obligations_are_read_only_and_execute_no_commands(self):
        sentinel = self.root / "canary_exec.txt"
        canary_code = f"from pathlib import Path; Path({str(sentinel)!r}).write_text('RAN')"
        (self.root / "indraloom.toml").write_text(
            "version = 2\n"
            "[assurance]\n"
            'manifest = "assurance/manifest.json"\n'
            'mode = "enforce"\n'
            "[[checks]]\n"
            'id = "canary"\nkind = "command"\n'
            f"argv = {json.dumps([sys.executable, '-c', canary_code])}\n",
            encoding="utf-8",
        )
        (self.root / "assurance").mkdir()
        (self.root / "assurance" / "manifest.json").write_text(
            json.dumps(
                {
                    "schema": "indraloom.assurance.manifest/v2",
                    "requirements": ["REQ-R2"],
                    "invariants": ["INV-R2"],
                    "obligations": [
                        {
                            "id": "O-R2-1",
                            "invariant_id": "INV-R2",
                            "checks": ["canary"],
                            "witnesses": ["reconcile-entered"],
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )

        res_ass = _reply(
            self.root,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "assess", "arguments": {"task": "reconcile worker"}},
            },
        )
        self.assertFalse(res_ass["result"]["isError"], res_ass)
        ass_data = json.loads(res_ass["result"]["content"][0]["text"])
        self.assertTrue(ass_data["read_only"])

        res_ob = _reply(
            self.root,
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "obligations", "arguments": {}},
            },
        )
        self.assertFalse(res_ob["result"]["isError"], res_ob)
        ob_data = json.loads(res_ob["result"]["content"][0]["text"])
        self.assertEqual(ob_data["source"], "manifest")
        self.assertEqual(ob_data["manifest_obligation_ids"], ["O-R2-1"])
        self.assertIn("O-R2-1", [o["id"] for o in ob_data["obligations"]])
        self.assertFalse(sentinel.exists(), "Read-only MCP tool executed project command!")


if __name__ == "__main__":
    unittest.main()
