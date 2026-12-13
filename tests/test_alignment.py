"""Tests for L01 two-process prefix alignment protocol, projection, and negative controls."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

from indraloom.assurance.alignment import run_alignment, run_alignment_case
from indraloom.behavior import behavior

ROOT = Path(__file__).resolve().parents[1]
REF_DRIVER = [sys.executable, str(ROOT / "examples/assurance/budget/reference_driver.py")]
CAND_DRIVER = [sys.executable, str(ROOT / "examples/assurance/budget/candidate_driver.py")]
BUGGY_DRIVER = [sys.executable, str(ROOT / "examples/assurance/budget/candidate_driver.py"), "--buggy"]
BUDGET_ERROR_TAXONOMY = {
    "non-negative": "INVALID_AMOUNT",
    "Unsupported budget op": "UNSUPPORTED_OP",
    "unsupported op": "UNSUPPORTED_OP",
    "Idempotency conflict": "IDEMPOTENCY_CONFLICT",
    "idempotency conflict": "IDEMPOTENCY_CONFLICT",
}


class AlignmentTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name).resolve()
        self.out = self.work / "out"
        self.out.mkdir()

    def _write_script(self, name: str, body: str) -> list[str]:
        p = self.work / name
        p.write_text(body, encoding="utf-8")
        return [sys.executable, str(p)]

    def test_budget_positive_and_buggy_double_reserve_detected_at_step_index(self):
        cases = [
            {
                "case_id": "reserve-commit-release-replay",
                "seed": 7,
                "initial": {"limit": 100, "used": 10, "reserved": 0},
                "actions": [
                    {"id": "a1", "op": "reserve", "amount": 50},
                    {"id": "a2", "op": "commit", "amount": 20},
                    {"id": "a1", "op": "reserve", "amount": 50},  # Wait: duplicate action id rejected
                ],
            }
        ]
        # Note: request case IDs must be unique; test retry via distinct step or case, and rejected error via invalid op
        cases = [
            {
                "case_id": "budget-lifecycle",
                "seed": 7,
                "initial": {"limit": 100, "used": 10, "reserved": 0},
                "actions": [
                    {"id": "a1", "op": "reserve", "amount": 60},
                    {"id": "a2", "op": "commit", "amount": 25},
                    {"id": "a3", "op": "release", "amount": 15},
                    {
                        "id": "a4",
                        "op": "reserve",
                        "amount": 60,
                    },  # rejected: used=35, reserved=20 -> remaining 45 < 60
                    {"id": "a5", "op": "noop", "amount": 1},
                ],
            },
            {
                "case_id": "double-reserve",
                "seed": 7,
                "initial": {"limit": 100, "used": 20, "reserved": 0},
                "actions": [
                    {"id": "r1", "op": "reserve", "amount": 50},
                    {"id": "r2", "op": "reserve", "amount": 50},
                ],
            },
        ]

        pos = run_alignment(
            ROOT,
            self.out / "pos",
            reference=REF_DRIVER,
            candidate=CAND_DRIVER,
            cases=cases,
            projection={"state_fields": ["limit", "used", "reserved"]},
            error_taxonomy=BUDGET_ERROR_TAXONOMY,
            seed=7,
        )
        self.assertEqual(pos["status"], "pass", pos)
        self.assertEqual(pos["accounting"]["matched"], 2)
        self.assertEqual(pos["accounting"]["compared"], 2)

        # Adapter integration via behavior.py kind="alignment"
        via_adapter = behavior(
            {
                "kind": "alignment",
                "reference": REF_DRIVER,
                "candidate": CAND_DRIVER,
                "cases": cases,
                "error_taxonomy": BUDGET_ERROR_TAXONOMY,
                "seed": 7,
            },
            ROOT,
            self.out / "adapter",
        )
        self.assertEqual(via_adapter["status"], "pass", via_adapter)

        neg = run_alignment(
            ROOT,
            self.out / "neg",
            reference=REF_DRIVER,
            candidate=BUGGY_DRIVER,
            cases=[cases[1]],
            projection={"state_fields": ["limit", "used", "reserved"]},
            error_taxonomy=BUDGET_ERROR_TAXONOMY,
            seed=7,
        )
        self.assertEqual(neg["status"], "fail", neg)
        div = neg["first_failure"]["first_divergence"]
        self.assertEqual(div["index"], 1)
        self.assertEqual(div["action_id"], "r2")
        self.assertIn("accepted", div["path"])

    def test_negative_controls_crash_empty_dup_key_type_initial_projection_midstate_and_post(self):
        base_case = {
            "case_id": "c1",
            "seed": 1,
            "initial": {"x": 0},
            "actions": [{"id": "s1", "op": "inc"}, {"id": "s2", "op": "inc"}],
        }

        def make_emitter(resp_expr: str) -> list[str]:
            return self._write_script(
                f"emit_{abs(hash(resp_expr))}.py",
                f"import json, sys\nreq = json.loads(sys.stdin.read())\n{resp_expr}\n",
            )

        ref_ok = make_emitter(
            "print(json.dumps({'schema': 1, 'case_id': req['case_id'], 'initial': {'x': 0}, "
            "'observations': ["
            "{'id': 's1', 'accepted': True, 'error': None, 'state': {'x': 1}, 'effects': ['POST']},"
            "{'id': 's2', 'accepted': True, 'error': None, 'state': {'x': 2}, 'effects': []}"
            "]}))"
        )

        # 1. Both crash -> inconclusive (never pass)
        crasher = self._write_script("crash.py", "import sys; sys.exit(2)\n")
        both_crash = run_alignment_case(crasher, crasher, base_case, self.work, self.out / "crash")
        self.assertEqual(both_crash["status"], "inconclusive", both_crash)

        # 2. Empty candidate stdout -> fail (or inconclusive if both), never pass
        empty_s = self._write_script("empty.py", "import sys; sys.stdin.read()\n")
        empty_res = run_alignment_case(ref_ok, empty_s, base_case, self.work, self.out / "empty")
        self.assertEqual(empty_res["status"], "fail", empty_res)
        self.assertEqual(empty_res["reason"], "candidate_protocol_error")

        # 3. Duplicate JSON key rejected by strict parser -> never pass
        dup_json = self._write_script(
            "dup.py",
            "import sys; sys.stdin.read(); "
            'print(\'{"schema":1,"schema":1,"case_id":"c1","initial":{"x":0},"observations":[]}\')\n',
        )
        dup_res = run_alignment_case(ref_ok, dup_json, base_case, self.work, self.out / "dup")
        self.assertEqual(dup_res["status"], "fail", dup_res)
        self.assertIn("duplicate", dup_res["summary"].lower())

        # 4. Step / action ID mismatch
        wrong_id = make_emitter(
            "print(json.dumps({'schema': 1, 'case_id': req['case_id'], 'initial': {'x': 0}, "
            "'observations': [{'id': 'wrong', 'accepted': True, 'error': None, 'state': {'x': 1}, 'effects': ['POST']}]}))"
        )
        id_res = run_alignment_case(ref_ok, wrong_id, base_case, self.work, self.out / "id")
        self.assertEqual(id_res["status"], "fail", id_res)
        self.assertEqual(id_res["first_divergence"]["index"], 0)

        # 5. Type mismatch: `accepted: 1` vs `True` (or `state.x: "1"` vs `1`)
        type_bad = make_emitter(
            "print(json.dumps({'schema': 1, 'case_id': req['case_id'], 'initial': {'x': 0}, "
            "'observations': ["
            "{'id': 's1', 'accepted': 1, 'error': None, 'state': {'x': 1}, 'effects': ['POST']},"
            "{'id': 's2', 'accepted': True, 'error': None, 'state': {'x': 2}, 'effects': []}"
            "]}))"
        )
        type_res = run_alignment_case(ref_ok, type_bad, base_case, self.work, self.out / "type")
        self.assertEqual(type_res["status"], "fail", type_res)
        self.assertEqual(type_res["first_divergence"]["index"], 0)

        # 6. Initial state wrong -> fail at index -1
        init_bad = make_emitter(
            "print(json.dumps({'schema': 1, 'case_id': req['case_id'], 'initial': {'x': 99}, "
            "'observations': ["
            "{'id': 's1', 'accepted': True, 'error': None, 'state': {'x': 1}, 'effects': ['POST']},"
            "{'id': 's2', 'accepted': True, 'error': None, 'state': {'x': 2}, 'effects': []}"
            "]}))"
        )
        init_res = run_alignment_case(ref_ok, init_bad, base_case, self.work, self.out / "init")
        self.assertEqual(init_res["status"], "fail", init_res)
        self.assertEqual(init_res["first_divergence"]["index"], -1)

        # 7. Projection missing required field -> inconclusive (never pass)
        proj_res = run_alignment_case(
            ref_ok,
            ref_ok,
            base_case,
            self.work,
            self.out / "proj",
            projection={"state_fields": ["x", "owner"]},
        )
        self.assertEqual(proj_res["status"], "inconclusive", proj_res)
        self.assertEqual(proj_res["reason"], "projection_missing_field")

        # 8. Same final state {'x': 2}, wrong intermediate state at step 0 {'x': 99} -> fail at index 0!
        mid_bad = make_emitter(
            "print(json.dumps({'schema': 1, 'case_id': req['case_id'], 'initial': {'x': 0}, "
            "'observations': ["
            "{'id': 's1', 'accepted': True, 'error': None, 'state': {'x': 99}, 'effects': ['POST']},"
            "{'id': 's2', 'accepted': True, 'error': None, 'state': {'x': 2}, 'effects': []}"
            "]}))"
        )
        mid_res = run_alignment_case(ref_ok, mid_bad, base_case, self.work, self.out / "mid")
        self.assertEqual(mid_res["status"], "fail", mid_res)
        self.assertEqual(mid_res["first_divergence"]["index"], 0)
        self.assertEqual(mid_res["first_divergence"]["path"], "observations[0].state.x")

        # 9. Duplicate POST effect (2 POSTs vs 1 POST) fails at exact step in BOTH ordered and multiset modes
        dup_post = make_emitter(
            "print(json.dumps({'schema': 1, 'case_id': req['case_id'], 'initial': {'x': 0}, "
            "'observations': ["
            "{'id': 's1', 'accepted': True, 'error': None, 'state': {'x': 1}, 'effects': ['POST', 'POST']},"
            "{'id': 's2', 'accepted': True, 'error': None, 'state': {'x': 2}, 'effects': []}"
            "]}))"
        )
        for mode in ("ordered", "multiset"):
            eff_res = run_alignment_case(
                ref_ok, dup_post, base_case, self.work, self.out / f"post_{mode}", effect_mode=mode
            )
            self.assertEqual(eff_res["status"], "fail", eff_res)
            self.assertEqual(eff_res["first_divergence"]["index"], 0)
            self.assertIn("effects", eff_res["first_divergence"]["path"])


if __name__ == "__main__":
    unittest.main()
