"""Provenance belongs to a typed candidate, not to a whole obligation."""

from pathlib import Path
import tempfile
import unittest

from indraloom.assurance.evidence_types import check_satisfies_method_token, compile_requirements, satisfies
from indraloom.assurance.obligations import evaluate_obligations
from indraloom.journey import _report


def _ev(cid, kind, **details):
    return {"id": cid, "kind": kind, "status": "pass", "count": 1, "plan": "plan", "details": details}


class RunnerEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.ob = {"id": "UI", "invariant_id": "I", "checks": ["ui"], "method": "journey"}
        self.cfg = {"obligations": [self.ob]}

    def evaluate(self, *evidence):
        return evaluate_obligations(self.cfg, {ev["id"]: ev for ev in evidence}, plan_digest="plan")

    def test_rejected_for_flat_and_nested_requirements(self):
        for tree in (None, {"all_of": [{"any_of": ["journey"]}]}):
            if tree:
                self.ob["requirements_tree"] = tree
            for details in (
                {"get_only": True},
                {"actions": ["GET /checkout"], "assertions": ["200"]},
                {"http_get_only": True},
                {"provenance": {"executed_cases": 0}},
                {"provenance": {}},
                {"provenance": "invalid"},
                {"runner_error": "crashed"},
                {"all_skipped": True},
                {"total_cases": 0},
                {"executed_cases": False},
                {"executed_cases": "0"},
            ):
                with self.subTest(tree=tree, details=details):
                    ev = _ev("ui", "journey", interactions=1, effect_assertions=1, **details)
                    result = self.evaluate(ev)
                    self.assertEqual(result["status"], "inconclusive")
                    self.assertTrue(result["obligations"][0]["mismatch_guidance"])
                    self.assertFalse(check_satisfies_method_token("journey", ev)[0])

    def test_status_text_is_not_an_effect_assertion(self):
        for strict in (False, True):
            self.cfg["require_strict_provenance"] = strict
            if strict:
                self.ob["requirements_tree"] = {"all_of": ["journey"]}
            for entry in ("200", "HTTP 200", None):
                with self.subTest(strict=strict, assertion=entry):
                    ev = _ev("ui", "journey", actions=["click"], assertions=[entry])
                    if strict:
                        ev["details"]["provenance"] = {
                            "tool": "browser",
                            "tool_version": "1",
                            "subject_digest": "sub",
                            "policy_digest": "pol",
                            "checker": "check",
                            "scope": "all",
                            "executed_cases": 1,
                            "artifact_digest": "a" * 64,
                        }
                    self.assertEqual(self.evaluate(ev)["status"], "inconclusive")

    def test_static_layout_cannot_substitute_for_journey(self):
        ev = _ev("ui", "browser", views=[{"width": 360}])
        self.assertEqual(self.evaluate(ev)["status"], "inconclusive")
        self.ob["method"] = "browser"
        self.assertEqual(self.evaluate(ev)["status"], "pass")

    def test_required_leaf_cannot_borrow_validity_or_witness(self):
        self.ob.update(checks=["ui", "other"], method="journey+property")
        bad = _ev("ui", "journey", get_only=True, witnesses=["payment"])
        prop = _ev("other", "property", executed_cases=4)
        self.assertEqual(self.evaluate(bad, prop)["status"], "inconclusive")
        self.ob["requirements_tree"] = {"any_of": ["journey", "property"], "approved_alternative": True}
        self.assertEqual(self.evaluate(bad, prop)["status"], "pass")
        self.ob["witnesses"] = ["payment"]
        self.assertEqual(self.evaluate(bad, prop)["status"], "inconclusive")

    def test_native_journey_requires_assertion_after_action(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            shot = "journey-360.png"
            (out / shot).write_bytes(b"\x89PNG\r\n\x1a\n")
            view = {"width": 360, "step": 2, "screenshot": shot}
            click = {"action": "click", "selector": "#save"}
            expect = {"action": "expect_visible", "selector": "#saved"}
            with self.assertRaises(ValueError):
                _report([view], [360], [expect, expect], out)
            with self.assertRaises(ValueError):
                _report([view], [360], [click, {"action": "expect_no_overflow"}], out)
            result = _report([view], [360], [click, expect], out)
            self.assertEqual(self.evaluate(_ev("ui", "journey", **result["details"]))["status"], "pass")

    def test_no_cases_in_negative_control(self):
        self.ob["negative_controls"] = ["control"]
        ui = _ev("ui", "journey", interactions=1, effect_assertions=1)
        control = _ev("control", "calibration", executed_cases=0)
        self.assertEqual(self.evaluate(ui, control)["status"], "inconclusive")

    def test_strict_tree_and_direct_satisfies(self):
        self.ob["requirements_tree"] = {"all_of": ["journey"]}
        self.cfg.update(require_strict_provenance=True, subject_digest="s", policy_digest="p")
        ev = _ev("ui", "journey", interactions=1, effect_assertions=1)
        tree = compile_requirements(self.ob)
        self.assertEqual(satisfies(tree, [ev], self.cfg)["verdict"], "inconclusive")
        self.assertEqual(self.evaluate(ev)["status"], "inconclusive")
        ev["details"]["provenance"] = {
            "tool": "playwright",
            "tool_version": "1",
            "subject_digest": "s",
            "policy_digest": "p",
            "scope": "full",
            "checker": "ui",
            "executed_cases": 1,
            "artifact_digest": "a" * 64,
        }
        self.assertEqual(self.evaluate(ev)["status"], "pass")
        ev["details"]["executed_cases"] = 0
        self.assertEqual(self.evaluate(ev)["status"], "inconclusive")
        del ev["details"]["executed_cases"]
        self.cfg["policy_digest"] = "new"
        self.assertEqual(self.evaluate(ev)["status"], "inconclusive")
