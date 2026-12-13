"""Tests for F05 bounded abstract interpretation (intervals, signs, nullability, typestate, soundness)."""

from __future__ import annotations

import ast
import unittest

from indraloom.assurance.domains import Interval, interpret_function


def _fn(src: str) -> ast.FunctionDef:
    tree = ast.parse(src)
    return tree.body[0]  # type: ignore[return-value]


class DomainTests(unittest.TestCase):
    def test_clamp_0_100_soundness_and_buggy_negative_control(self):
        good = _fn(
            "def clamp(x):\n"
            "    if x < 0:\n"
            "        return 0\n"
            "    if x > 100:\n"
            "        return 100\n"
            "    return x\n"
        )
        res = interpret_function(good)
        iv = Interval(
            res["return_interval"]["lo"], res["return_interval"]["hi"], res["return_interval"]["is_bottom"]
        )
        self.assertEqual((iv.lo, iv.hi), (0, 100))
        self.assertEqual(res["return_interval"]["sign"], "nonneg")
        # Exhaustive concrete-vs-abstract soundness check over small integer domain [-20, 120]
        for x in range(-20, 121):
            concrete = 0 if x < 0 else (100 if x > 100 else x)
            self.assertTrue(
                iv.contains(concrete), f"Abstract interval {iv} missed concrete output {concrete} for x={x}"
            )

        # Buggy clamp forgets upper bound -> hi must remain unbounded (None), NOT 100
        buggy = _fn("def clamp_buggy(x):\n    if x < 0:\n        return 0\n    return x\n")
        res_bug = interpret_function(buggy)
        self.assertEqual(res_bug["return_interval"]["lo"], 0)
        self.assertIsNone(res_bug["return_interval"]["hi"])

    def test_resource_leak_on_branch_clean_release_and_double_close(self):
        leaky = _fn(
            "def process_leak(flag):\n"
            "    r = open_resource('x')\n"
            "    if flag:\n"
            "        return -1\n"
            "    r.close()\n"
            "    return 0\n"
        )
        res_leak = interpret_function(leaky)
        self.assertTrue(
            any(f["kind"] == "LEAK_POSSIBLE" and f["variable"] == "r" for f in res_leak["findings"])
        )

        clean = _fn(
            "def process_clean(flag):\n"
            "    r = open_resource('x')\n"
            "    if flag:\n"
            "        r.close()\n"
            "        return -1\n"
            "    r.close()\n"
            "    return 0\n"
        )
        res_clean = interpret_function(clean)
        self.assertFalse(any(f["kind"] == "LEAK_POSSIBLE" for f in res_clean["findings"]))
        self.assertFalse(any(f["kind"] == "DOUBLE_RELEASE" for f in res_clean["findings"]))

        double_rel = _fn(
            "def process_double():\n    r = open_resource('x')\n    r.close()\n    r.close()\n    return 0\n"
        )
        res_dbl = interpret_function(double_rel)
        self.assertTrue(
            any(f["kind"] == "DOUBLE_RELEASE" and f["variable"] == "r" for f in res_dbl["findings"])
        )

    def test_unsupported_float_call_and_reflection_degrade_soundly_to_top(self):
        weird = _fn(
            "def weird(obj, x):\n"
            "    a = 3.14\n"
            "    b = external_helper(x)\n"
            "    c = getattr(obj, 'v')\n"
            "    if x == 1:\n"
            "        return a\n"
            "    if x == 2:\n"
            "        return b\n"
            "    return c\n"
        )
        res = interpret_function(weird)
        self.assertIsNone(res["return_interval"]["lo"])
        self.assertIsNone(res["return_interval"]["hi"])
        kinds = {u["kind"] for u in res["unknowns"]}
        self.assertIn("float_top", kinds)
        self.assertIn("call_top", kinds)
        self.assertIn("reflection_top", kinds)


if __name__ == "__main__":
    unittest.main()
