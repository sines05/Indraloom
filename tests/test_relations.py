"""Tests for Q01 metamorphic testing relations, normalization, and behavior adapter."""

from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from indraloom.assurance.relations import (
    MetamorphicRelation,
    make_recovery_sut,
    recovery_idempotence_relation,
    run_metamorphic,
    run_metamorphic_plugin,
    run_metamorphic_suite,
    sort_metamorphic_relations,
)
from indraloom.behavior import behavior

ROOT = Path(__file__).resolve().parents[1]


def _load_module(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class MetamorphicRelationTests(unittest.TestCase):
    def test_sort_positive_and_degenerate_empty_negative_control(self):
        inputs = [[3, 1, 2], [9, 4, 7, 1], [5, 2]]
        suite = sort_metamorphic_relations()

        pos = run_metamorphic_suite(sorted, inputs, suite, require_non_constant=True)
        self.assertEqual(pos["status"], "pass", pos)

        # Degenerate constant sort `lambda xs: []` satisfies permutation invariance + idempotence!
        perm_only = run_metamorphic(lambda xs: [], inputs, suite[0])
        self.assertEqual(perm_only["status"], "pass", perm_only)
        idem_only = run_metamorphic(lambda xs: [], inputs, suite[1])
        self.assertEqual(idem_only["status"], "pass", idem_only)
        # With require_non_constant OR the full suite (append_membership_preservation), it MUST fail.
        perm_guarded = run_metamorphic(lambda xs: [], inputs, suite[0], require_non_constant=True)
        self.assertEqual(perm_guarded["status"], "fail", perm_guarded)
        self.assertEqual(perm_guarded["reason"], "degenerate_constant_output")

        neg = run_metamorphic_suite(lambda xs: [], inputs, suite, require_non_constant=True)
        self.assertEqual(neg["status"], "fail", neg)
        failed_names = {r["relation"] for r in neg["details"]["relations"] if r["status"] == "fail"}
        self.assertIn("append_membership_preservation", failed_names)

    def test_recovery_twice_preserves_durable_observation_and_catches_retry_post(self):
        with patch.dict(sys.modules):
            clean_mod = _load_module(ROOT / "examples/assurance/recovery/recovery.py", "recovery")
            mutant_mod = _load_module(
                ROOT / "examples/assurance/recovery/mutants/recovery_retry_post.py",
                "_test_rec_mutant_retry_post",
            )
            mutant_mod.reconcile = mutant_mod.reconcile_retry_post
            mr = recovery_idempotence_relation()
            cases = [
                {"job_id": "job-1", "initial_status": "pending", "receipt": "rcpt-job-1", "rounds": 1},
                {"job_id": "job-2", "initial_status": "completed", "receipt": "rcpt-job-2", "rounds": 1},
                {"job_id": "job-3", "initial_status": "pending", "receipt": None, "rounds": 1},
            ]

            pos = run_metamorphic(make_recovery_sut(clean_mod), cases, mr)
            self.assertEqual(pos["status"], "pass", pos)

            neg = run_metamorphic(make_recovery_sut(mutant_mod), cases, mr)
            self.assertEqual(neg["status"], "fail", neg)
            self.assertEqual(neg["reason"], "relation_violated")

    def test_inconclusive_on_zero_precondition_identity_transform_and_unapproved(self):
        inputs = [[1, 1], [2, 2]]
        suite = sort_metamorphic_relations()
        # permutation_invariance requires >= 2 distinct items -> zero satisfy precondition
        no_pre = run_metamorphic(sorted, inputs, suite[0])
        self.assertEqual(no_pre["status"], "inconclusive", no_pre)
        self.assertEqual(no_pre["reason"], "no_precondition_satisfied")

        # Transform that returns input unchanged -> all_transforms_identity -> inconclusive
        identity_mr = MetamorphicRelation(
            name="id_noop",
            transform=lambda x: list(x),
            relation=lambda x, xp, ny, nyp: ny == nyp,
        )
        all_id = run_metamorphic(sorted, [[3, 1, 2], [2, 1]], identity_mr)
        self.assertEqual(all_id["status"], "inconclusive", all_id)
        self.assertEqual(all_id["reason"], "all_transforms_identity")

        # Unapproved transform -> inconclusive
        unapproved = MetamorphicRelation(
            name="unapproved_shift",
            transform=lambda x: x + [1],
            relation=lambda x, xp, ny, nyp: True,
            approved=False,
        )
        res_unapp = run_metamorphic(sorted, [[3, 1, 2]], unapproved)
        self.assertEqual(res_unapp["status"], "inconclusive", res_unapp)
        self.assertEqual(res_unapp["reason"], "unapproved_transform")

    def test_behavior_metamorphic_adapter_and_plugin_entrypoint(self):
        plugin_res = run_metamorphic_plugin(ROOT, {"suite": "sort"})
        self.assertEqual(plugin_res["status"], "pass", plugin_res)

        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp).resolve()
            out = work / "out"
            out.mkdir()
            (work / "sorter.py").write_text(
                "import json, sys\nxs = json.loads(sys.stdin.read())\nprint(json.dumps(sorted(xs)))\n",
                encoding="utf-8",
            )
            (work / "bad_sorter.py").write_text(
                "import sys\nsys.stdin.read()\nprint('[]')\n",
                encoding="utf-8",
            )
            cases = [
                {
                    "source_stdin": "[3, 1, 2]",
                    "followup_stdin": "[2, 3, 1]",
                    "relation": "same_json",
                },
                {
                    "source_stdin": "[3, 1, 2]",
                    "followup_stdin": "[3, 1, 2, 4]",
                    "relation": "append_len_plus_one",
                },
            ]
            pos = behavior(
                {"kind": "metamorphic", "argv": [sys.executable, "sorter.py"], "cases": cases},
                work,
                out / "pos",
            )
            self.assertEqual(pos["status"], "pass", pos)

            neg = behavior(
                {"kind": "metamorphic", "argv": [sys.executable, "bad_sorter.py"], "cases": cases},
                work,
                out / "neg",
            )
            self.assertEqual(neg["status"], "fail", neg)

            inc_id = behavior(
                {
                    "kind": "metamorphic",
                    "argv": [sys.executable, "sorter.py"],
                    "cases": [
                        {"source_stdin": "[3, 1, 2]", "followup_stdin": "[3, 1, 2]", "relation": "same_json"}
                    ],
                },
                work,
                out / "inc_id",
            )
            self.assertEqual(inc_id["status"], "inconclusive", inc_id)

            inc_pre = behavior(
                {
                    "kind": "metamorphic",
                    "argv": [sys.executable, "sorter.py"],
                    "cases": [
                        {
                            "source_stdin": "[3, 1, 2]",
                            "followup_stdin": "[2, 3, 1]",
                            "relation": "same_json",
                            "precondition_met": False,
                        }
                    ],
                },
                work,
                out / "inc_pre",
            )
            self.assertEqual(inc_pre["status"], "inconclusive", inc_pre)


if __name__ == "__main__":
    unittest.main()
