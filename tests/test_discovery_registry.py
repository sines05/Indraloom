"""Executable smoke tests for additive worktree discovery and freshness."""

import json
import os
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from indraloom.assurance.compiler import compile_assurance_plan
from indraloom.capabilities import list_capabilities, register, run_capability
from indraloom.config import load
from indraloom.storage import write_external_config


class RegistryTests(unittest.TestCase):
    def setUp(self):
        base = Path(self.enterContext(TemporaryDirectory()))
        path = str(Path(sys.executable).parent) + os.pathsep + os.environ["PATH"]
        self.enterContext(patch.dict(os.environ, INDRALOOM_HOME=str(base / "home"), PATH=path))
        self.repo = base / "project"
        self.repo.mkdir()
        self.src = self.repo / "policy.txt"
        self.src.write_text("rule A")
        self.cfg = write_external_config(
            self.repo,
            'version=2\n[assurance]\nmode="enforce"\nmanifest="assurance/manifest.json"\n',
            {"schema": "indraloom.assurance.manifest/v2", "invariants": ["I-existing"], "obligations": []},
        )
        self.rule = {"id": "O-A", "invariant_id": "I-A", "claim": "A applies", "check": "validate-a"}
        (self.repo / "cap.json").write_text(
            json.dumps(
                {
                    "schema": "indraloom.capability/v1",
                    "id": "rules",
                    "argv": [Path(sys.executable).name, "discover.py"],
                    "inputs": ["policy.txt"],
                }
            )
        )
        self.publish([self.rule])
        run_capability(self.repo, "rules")

    def publish(self, proposals):
        response = json.dumps({"schema": "indraloom.discovery/v1", "proposals": proposals})
        (self.repo / "discover.py").write_text(f"print({response!r})")
        register(self.repo, "cap.json")

    def test_external_policy_and_input_freshness(self):
        plan = compile_assurance_plan(self.repo)
        self.assertEqual(plan["discovery"]["O-A"]["claim"], self.rule["claim"])
        self.assertIn("O-A", plan["manifest_obligation_ids"])
        self.src.write_text("rule B")
        self.assertIn("stale_discovery", load(self.repo)["assurance"]["discovery"]["O-A"]["issue"])
        run_capability(self.repo, "rules")
        refreshed = load(self.repo)["assurance"]["discovery"]["O-A"]
        self.assertNotEqual(refreshed["input_digest"], plan["discovery"]["O-A"]["input_digest"])
        self.assertIn("unbound_discovery", refreshed["issue"])

    def test_omission_and_conflicting_batch_never_replace_obligations(self):
        self.publish([])
        self.assertEqual(run_capability(self.repo, "rules")["proposals"], [self.rule])
        new = dict(self.rule, id="O-B", invariant_id="I-B")
        for conflict in (
            dict(self.rule, claim="Different"),
            dict(self.rule, id="O-C", invariant_id="I-existing"),
        ):
            self.publish([new, conflict])
            with self.assertRaises(ValueError):
                run_capability(self.repo, "rules")
            self.assertEqual(list_capabilities(self.repo)["capabilities"][0]["proposals"], [self.rule])
        self.cfg["config"].write_text("version=1\n")
        with self.assertRaisesRegex(ValueError, "enforce"):
            load(self.repo)
