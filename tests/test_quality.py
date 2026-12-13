"""Tests for Q02 specification quality checks, AST guardrails, and Z3 integration."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from indraloom.calibration import calibrate_spec_quality
from indraloom.formal import evaluate_spec_quality, resolve_z3_executable, validate_spec_ast


def _smt_stub_execute(argv, cwd, out, timeout=30.0, stdin=None, **kwargs):
    """Deterministic fallback stub replicating Z3 stdout ONLY when no z3 binary is installed."""
    script = stdin or ""
    if "(assert (< x 0))" in script and "(assert (>= x 0))" in script:
        out_txt = "unsat\n"
    elif "(assert (not (>= x 0)))" in script and "(assert (>= x 10))" in script:
        out_txt = "unsat\n"
    elif (
        "(assert (not (<= (+ used reserved) limit)))" in script
        and "(assert (<= used limit))" in script
        and "(assert (<= (+ used reserved) limit))" not in script
    ):
        out_txt = "sat\n"
    elif (
        "(assert (not (<= (+ used reserved) limit)))" in script
        and "(assert (<= (+ used reserved) limit))" in script
    ):
        out_txt = "unsat\n"
    else:
        out_txt = "sat\n"
    return {
        "stdout": out_txt,
        "stderr": "",
        "code": 0,
        "error": None,
        "timed_out": False,
        "truncated": False,
    }


def _budget_valid_spec() -> dict:
    inv = {
        "op": "<=",
        "args": [{"op": "+", "args": [{"var": "used"}, {"var": "reserved"}]}, {"var": "limit"}],
    }
    return {
        "name": "budget_conservation",
        "fragment": "QF_LIA",
        "variables": {"used": "Nat", "reserved": "Nat", "limit": "Nat"},
        "preconditions": [{"op": ">", "args": [{"var": "limit"}, {"const": 0}]}],
        "assumptions": [{"op": ">=", "args": [{"var": "limit"}, {"const": 1}]}],
        "invariant": inv,
        "reference_requirement": inv,
        "reference_domain": {"used": "Nat", "reserved": "Nat", "limit": "Nat"},
        "witness": {"used": 1, "reserved": 2, "limit": 5},
    }


class SpecQualityTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.out = self.root / "out"
        self.out.mkdir()
        self.has_real_z3 = resolve_z3_executable() is not None
        if not self.has_real_z3:
            self.enterContext(patch("indraloom.formal.resolve_z3_executable", return_value="z3-stub"))
            self.enterContext(patch("indraloom.formal.execute", side_effect=_smt_stub_execute))

    def test_forbids_free_form_strings_and_trivial_true(self):
        with self.assertRaises(ValueError):
            validate_spec_ast("used + reserved <= limit", {"used": "Nat", "reserved": "Nat", "limit": "Nat"})

        bad_str = _budget_valid_spec() | {"invariant": "used <= limit"}
        res_str = evaluate_spec_quality(bad_str, self.root, self.out / "str")
        self.assertEqual(res_str["status"], "fail", res_str)
        self.assertEqual(res_str["finding"], "invalid_spec_ast")

        bad_true = _budget_valid_spec() | {"invariant": {"const": True}}
        res_true = evaluate_spec_quality(bad_true, self.root, self.out / "true")
        self.assertEqual(res_true["status"], "fail", res_true)
        self.assertEqual(res_true["finding"], "trivial_true_constant")

    def test_rejects_vacuous_nat_precondition_and_duplicate_or_entailed_conclusion(self):
        vacuous = {
            "name": "vacuous_nat",
            "variables": {"x": "Nat"},
            "preconditions": [{"op": "<", "args": [{"var": "x"}, {"const": 0}]}],
            "assumptions": [],
            "invariant": {"op": "=", "args": [{"var": "x"}, {"const": 1}]},
        }
        res_vac = evaluate_spec_quality(vacuous, self.root, self.out / "vac")
        self.assertEqual(res_vac["status"], "fail", res_vac)
        self.assertEqual(res_vac["finding"], "vacuous_precondition")

        dup_clause = {"op": ">=", "args": [{"var": "x"}, {"const": 1}]}
        dup_spec = {
            "name": "dup_assumption",
            "variables": {"x": "Nat"},
            "preconditions": [],
            "assumptions": [dup_clause],
            "invariant": dup_clause,
        }
        res_dup = evaluate_spec_quality(dup_spec, self.root, self.out / "dup")
        self.assertEqual(res_dup["status"], "fail", res_dup)
        self.assertEqual(res_dup["finding"], "conclusion_duplicates_assumption")

        entailed_spec = {
            "name": "entailed_conclusion",
            "variables": {"x": "Nat"},
            "preconditions": [],
            "assumptions": [{"op": ">=", "args": [{"var": "x"}, {"const": 10}]}],
            "invariant": {"op": ">=", "args": [{"var": "x"}, {"const": 0}]},
        }
        res_ent = evaluate_spec_quality(entailed_spec, self.root, self.out / "ent")
        self.assertEqual(res_ent["status"], "fail", res_ent)
        self.assertEqual(res_ent["finding"], "conclusion_entailed_by_assumptions")

    def test_budget_reserved_dropped_caught_while_valid_passes_with_scope_limits(self):
        weak_budget = _budget_valid_spec()
        weak_budget["invariant"] = {"op": "<=", "args": [{"var": "used"}, {"var": "limit"}]}
        weak_budget.pop("witness")

        res_weak = evaluate_spec_quality(weak_budget, self.root, self.out / "weak")
        self.assertEqual(res_weak["status"], "fail", res_weak)
        self.assertEqual(res_weak["finding"], "invariant_weaker_than_requirement")

        mismatch = _budget_valid_spec()
        mismatch["reference_domain"] = {"used": "Int", "reserved": "Int", "limit": "Int"}
        res_mis = evaluate_spec_quality(mismatch, self.root, self.out / "mismatch")
        self.assertEqual(res_mis["status"], "fail", res_mis)
        self.assertEqual(res_mis["finding"], "domain_mismatch")

        res_ok = evaluate_spec_quality(_budget_valid_spec(), self.root, self.out / "ok")
        self.assertEqual(res_ok["status"], "pass", res_ok)
        self.assertFalse(res_ok["proved"])
        self.assertEqual(res_ok["fragment"], "QF_LIA")
        self.assertTrue(res_ok["precondition_sat"])
        self.assertIn("reachability", res_ok["reachability_warning"].lower())
        self.assertIn("qf_lia", res_ok["scope_limitation"].lower())

    def test_timeout_unknown_and_missing_solver_are_always_inconclusive(self):
        spec = _budget_valid_spec()
        with patch("indraloom.formal.resolve_z3_executable", return_value=None):
            no_bin = evaluate_spec_quality(spec, self.root, self.out / "nobin")
        self.assertEqual(no_bin["status"], "inconclusive", no_bin)
        self.assertEqual(no_bin["finding"], "solver_unavailable")
        self.assertFalse(no_bin["proved"])

        for override in [
            {
                "stdout": "unknown\n",
                "stderr": "",
                "code": 0,
                "error": None,
                "timed_out": False,
                "truncated": False,
            },
            {
                "stdout": "",
                "stderr": "",
                "code": None,
                "error": "timeout",
                "timed_out": True,
                "truncated": False,
            },
        ]:
            with (
                patch("indraloom.formal.resolve_z3_executable", return_value="fake-z3"),
                patch("indraloom.formal.execute", return_value=override),
            ):
                res = evaluate_spec_quality(spec, self.root, self.out / "inc")
                self.assertEqual(res["status"], "inconclusive", res)
                self.assertFalse(res["proved"])

    def test_calibrate_spec_quality_threat_model_coverage_and_noop_baseline(self):
        valid = _budget_valid_spec()
        noop = _budget_valid_spec() | {"invariant": {"const": True}}
        threat_model = {
            "in_scope": ["reserve", "commit", "release"],
            "out_of_scope": ["clock drift"],
            "assumptions": [
                {
                    "id": "A1",
                    "statement": "Amounts are non-negative integers",
                    "owner": "budget-module",
                    "check_method": "runtime _require_nat guard",
                }
            ],
        }
        coverage = {
            "fragment": "QF_LIA",
            "required_clauses": ["conservation", "non_negative"],
            "covered_clauses": ["conservation", "non_negative"],
        }

        res = calibrate_spec_quality(
            valid,
            noop,
            self.root,
            self.out / "cal_ok",
            threat_model=threat_model,
            coverage_manifest=coverage,
        )
        self.assertEqual(res["status"], "pass", res)
        self.assertTrue(res["noop_rejected"])
        self.assertEqual(res["fragment"], "QF_LIA")

        bad_cov = calibrate_spec_quality(
            valid,
            noop,
            self.root,
            self.out / "cal_cov",
            threat_model=threat_model,
            coverage_manifest={**coverage, "covered_clauses": ["non_negative"]},
        )
        self.assertEqual(bad_cov["status"], "fail", bad_cov)
        self.assertEqual(bad_cov["reason"], "incomplete_coverage_manifest")

        # Negative control: if the noop baseline isn't actually defective, calibration rejects it.
        bad_noop = calibrate_spec_quality(
            valid,
            valid,
            self.root,
            self.out / "cal_noop",
            threat_model=threat_model,
            coverage_manifest=coverage,
        )
        self.assertEqual(bad_noop["status"], "fail", bad_noop)
        self.assertEqual(bad_noop["reason"], "noop_baseline_not_rejected")


if __name__ == "__main__":
    if os.environ.get("INDRALOOM_PRINT_Z3"):
        print("resolved_z3:", resolve_z3_executable())
    unittest.main()
