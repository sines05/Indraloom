"""Registered claims require current manifest-bound verification evidence."""

import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from indraloom import core
from indraloom.assurance.compiler import compile_assurance_plan
from indraloom.checkpoints import register_discovered_invariant
from indraloom.tasks import start_task
from tests.fixtures_v231 import make_v1_v2_green_repo, verification_plan


class InvariantProofTests(unittest.TestCase):
    def setUp(self):
        base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.dict(os.environ, INDRALOOM_HOME=str(base / "state")))
        self.root = make_v1_v2_green_repo(base, v2=True)
        config = self.root / "indraloom.toml"
        config.write_text(
            config.read_text().replace('mode = "enforce"', 'mode = "observe"')
            + """
[[checks]]
id = "bounds"
kind = "property"
driver = "check_bounds.py"
cases = 5
seed = 2
domains = {value = [0, 1, 19, 20, 1000]}
"""
        )
        (self.root / "check_bounds.py").write_text("""import json
import sys
from app import compute_fee

value = json.load(sys.stdin)["inputs"]["value"]
result = compute_fee(value)
print(json.dumps({"ok": 0 <= result <= value, "witness": {"value": value, "result": result}}))
""")
        self.manifest = self.root / "assurance" / "manifest.json"
        self.write_manifest()
        self.task = start_task(self.root, intent="Fix rounding in app.py")
        self.tid = self.task["task_id"]

    def write_manifest(self, **overrides):
        obligation = {
            "id": "O-FEE-BOUNDS",
            "invariant_id": "INV-FEE-BOUNDS",
            "method": "property",
            "checks": ["bounds"],
            **overrides,
        }
        self.manifest.write_text(
            json.dumps(
                {
                    "schema": "indraloom.assurance.manifest/v2",
                    "invariants": ["INV-FEE-BOUNDS", "INV-UNRELATED"],
                    "obligations": [obligation],
                }
            )
        )

    def register(self, methods=("property",)):
        entry = verification_plan(self.task)["entries"][0]
        entry.update(
            invariant_id="INV-FEE-BOUNDS", obligation_ids=["O-FEE-BOUNDS"], required_methods=list(methods)
        )
        register_discovered_invariant(
            self.root,
            self.tid,
            {"id": "INV-FEE-BOUNDS", "claim": "Fee is between zero and the input amount"},
            plan_entry=entry,
        )

    def test_high_risk_claim_cannot_rely_on_examples_alone(self):
        self.write_manifest(method="unit", checks=["unit"])
        self.register(("unit",))
        report = core.run(self.root, task_id=self.tid)
        self.assertNotEqual(report["decision"]["status"], "pass")
        self.assertTrue(any("high-risk claim" in issue for issue in report["decision"]["issues"]))

    def test_native_bound_property_passes_and_older_reports_are_rejected(self):
        old = core.run(self.root, task_id=self.tid, task=self.task["intent"])
        self.assertEqual(old["decision"]["status"], "pass")
        self.register()
        with self.assertRaisesRegex(ValueError, "fresh full verification report"):
            core.require_pass(self.root, old["report_ref"])
        compiled = compile_assurance_plan(self.root, task_id=self.tid)
        report = core.run(self.root, task_id=self.tid, compiled_plan=compiled, use_cache=True)
        self.assertEqual(report["plan"]["discovered_invariants"], compiled["discovered_invariants"])
        self.assertFalse(any(ev.get("details", {}).get("cache_hit") for ev in report["evidence"]))
        self.assertEqual(report["decision"]["discovered_invariants"]["status"], "pass")
        core.require_pass(self.root, report["report_ref"], task_id=self.tid)

        self.register(("property", "negative"))
        with self.assertRaisesRegex(ValueError, "fresh full verification report"):
            core.require_pass(self.root, report["report_ref"], task_id=self.tid)
        self.assertIn(
            "method negative",
            " ".join(core.plan(self.root, task_id=self.tid)["discovered_invariants"]["issues"]),
        )

    def test_property_detects_a_regression_missed_by_existing_example_then_recovers(self):
        self.register()
        source = self.root / "app.py"
        correct = source.read_text()
        source.write_text("def compute_fee(amount):\n    return 1 if amount == 0 else amount // 20\n")
        report = core.run(self.root, task_id=self.tid)
        self.assertEqual(
            {ev["id"]: ev["status"] for ev in report["evidence"]}, {"unit": "pass", "bounds": "fail"}
        )
        self.assertEqual(report["decision"]["discovered_invariants"]["status"], "fail")
        source.write_text(correct)
        repaired = core.run(self.root, task_id=self.tid)
        core.require_pass(self.root, repaired["report_ref"], task_id=self.tid)

    def test_matching_id_requires_an_invariant_match_and_no_alternative_downgrade(self):
        self.register()
        self.write_manifest(invariant_id="INV-UNRELATED")
        report = core.run(self.root, task_id=self.tid)
        self.assertEqual(report["decision"]["status"], "inconclusive")
        self.assertIn("missing matching manifest obligation", " ".join(report["decision"]["issues"]))

        self.write_manifest(
            checks=["bounds", "unit"],
            requirements_tree={
                "any_of": ["property", "unit"],
                "approved_alternative": True,
            },
        )
        report = core.run(self.root, task_id=self.tid)
        self.assertEqual(report["decision"]["status"], "inconclusive")
        self.assertIn("method property", " ".join(report["decision"]["issues"]))

    def test_manifest_method_label_does_not_make_untyped_execution_property_evidence(self):
        self.register()
        self.write_manifest(checks=["unit"])
        report = core.run(self.root, task_id=self.tid)
        self.assertEqual(report["decision"]["status"], "inconclusive")
        self.assertIn("method_evidence_mismatch:property:command", " ".join(report["decision"]["issues"]))

    def test_discovery_during_execution_invalidates_green_result(self):
        execute = core._execute

        def run_check(check, *args, **kwargs):
            if check["id"] == "unit":
                self.register()
            return execute(check, *args, **kwargs)

        with patch.object(core, "_execute", side_effect=run_check):
            report = core.run(self.root, task_id=self.tid)
        self.assertEqual(report["decision"]["status"], "inconclusive")
        self.assertFalse(report["decision"]["release_eligible"])
        self.assertIn("Registered invariants changed since planning", " ".join(report["decision"]["issues"]))
