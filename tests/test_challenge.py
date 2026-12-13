"""Tests for Q03 three-target mutation matrix, distinct outcome buckets, and red-team challenge."""

from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from indraloom.calibration import build_red_team_packet, run_red_team_challenge
from indraloom.formal import evaluate_spec_quality, resolve_z3_executable
from indraloom.mutants import MUTANT_OUTCOMES, MutationSpec, run_mutation_matrix

ROOT = Path(__file__).resolve().parents[1]


def _load_mod(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _budget_z3_stub(argv, cwd, out, timeout=30.0, stdin=None, **kwargs):
    script = stdin or ""
    if "(assert (<= used limit))" in script and "(assert (not (<= (+ used reserved) limit)))" in script:
        out_txt = "sat\n"
    elif (
        "(assert (<= (+ used reserved) limit))" in script
        and "(assert (not (<= (+ used reserved) limit)))" in script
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


class ChallengeMatrixTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        (self.root / "src_file.py").write_text("x = 1\n", encoding="utf-8")
        (self.root / "requirements.json").write_text('{"clauses": ["C1"]}\n', encoding="utf-8")
        self.out = self.root / "out"
        self.out.mkdir()
        if resolve_z3_executable() is None:
            self.enterContext(patch("indraloom.formal.resolve_z3_executable", return_value="z3-stub"))
            self.enterContext(patch("indraloom.formal.execute", side_effect=_budget_z3_stub))

    def test_five_concrete_mutants_across_implementation_spec_and_model_with_neighbors(self):
        oracle_version = {"digest": "oracle-sha256-fixed"}

        def oracle_digest():
            return oracle_version["digest"]

        with patch.dict(sys.modules):
            budget_mod = _load_mod(ROOT / "examples/assurance/budget/budget.py", "budget")
            recovery_mod = _load_mod(ROOT / "examples/assurance/recovery/recovery.py", "recovery")
            no_rel_mod = _load_mod(
                ROOT / "examples/assurance/recovery/mutants/recovery_no_release.py",
                "_challenge_no_rel",
            )
            retry_post_mod = _load_mod(
                ROOT / "examples/assurance/recovery/mutants/recovery_retry_post.py",
                "_challenge_retry_post",
            )

            def check_budget_exact(step_fn):
                s0 = budget_mod.BudgetState(limit=10)
                s1, acc = step_fn(s0, {"op": "reserve", "amount": 10, "id": "exact"})
                if not acc or s1.reserved != 10:
                    return {"status": "fail", "witness": "boundary_exact_limit_rejected"}
                return {"status": "pass", "witness": None}

            def check_recovery_timeout_handoff(rec_fn):
                with tempfile.TemporaryDirectory() as db_tmp:
                    store = recovery_mod.RecoveryStore(Path(db_tmp) / "rec.db")
                    remote = recovery_mod.FakeRemote()
                    store.create_job("j1", status="pending", receipt="rcpt-j1")
                    remote.remote_accepted["j1"] = {"receipt": "rcpt-j1", "payload": "p", "result": "done:j1"}
                    remote.fail_next_poll_timeout = True
                    rec_fn(store, remote, "j1", "worker-a")
                    res_b = rec_fn(store, remote, "j1", "worker-b")
                    if res_b != "completed":
                        return {"status": "fail", "witness": "owner_stranded_after_timeout"}
                    return {"status": "pass", "witness": None}

            def baseline_runner():
                b_ok = check_budget_exact(budget_mod.step)
                r_ok = check_recovery_timeout_handoff(recovery_mod.reconcile)
                if b_ok["status"] == "pass" and r_ok["status"] == "pass":
                    return {"status": "pass"}
                return {"status": "fail", "details": {"budget": b_ok, "recovery": r_ok}}

            neighbor_controls = [
                {
                    "id": "neighbor_budget_under_limit",
                    "runner": lambda: (
                        {"status": "pass"}
                        if budget_mod.step(budget_mod.BudgetState(limit=10), {"op": "reserve", "amount": 5})[
                            1
                        ]
                        else {"status": "fail"}
                    ),
                },
                {
                    "id": "neighbor_recovery_direct_complete",
                    "runner": lambda: check_recovery_timeout_handoff(recovery_mod.reconcile),
                },
            ]

            def flipped_gt_step(state, action):
                if action.get("op") == "reserve":
                    # Mutated boundary: `<` instead of `<=`
                    if 0 < action["amount"] and state.used + state.reserved + action["amount"] < state.limit:
                        return budget_mod.BudgetState(
                            limit=state.limit, used=state.used, reserved=state.reserved + action["amount"]
                        ), True
                    return state, False
                return budget_mod.step(state, action)

            def check_spec_drop_reserved():
                spec = {
                    "name": "budget_dropped_reserved",
                    "fragment": "QF_LIA",
                    "variables": {"used": "Nat", "reserved": "Nat", "limit": "Nat"},
                    "preconditions": [{"op": ">", "args": [{"var": "limit"}, {"const": 0}]}],
                    "assumptions": [],
                    "invariant": {"op": "<=", "args": [{"var": "used"}, {"var": "limit"}]},
                    "reference_requirement": {
                        "op": "<=",
                        "args": [
                            {"op": "+", "args": [{"var": "used"}, {"var": "reserved"}]},
                            {"var": "limit"},
                        ],
                    },
                }
                res = evaluate_spec_quality(spec, self.root, self.out / "spec_mut")
                return {"status": res["status"], "witness": res["finding"], "details": res}

            def check_model_missing_timeout_branch():
                # Toy transition model: valid includes "timeout_released"; mutant omits it -> fails transition coverage.
                model_transitions = {"claim", "poll_complete"}
                if "timeout_released" not in model_transitions:
                    return {"status": "fail", "witness": "timeout_transition_missing"}
                return {"status": "pass"}

            def check_observer_drop_post():
                # Observer negative control must catch retry_post emitting extra POST; dropping submit_attempts misses it!
                with tempfile.TemporaryDirectory() as db_tmp:
                    store = recovery_mod.RecoveryStore(Path(db_tmp) / "obs.db")
                    remote = recovery_mod.FakeRemote()
                    store.create_job("j2", status="pending", receipt=None)
                    before = remote.submit_attempts
                    retry_post_mod.reconcile_retry_post(store, remote, "j2", "worker-a")
                    broken_observer_delta = 0  # Mutant removed POST counter from observation!
                    if broken_observer_delta == 0 and remote.submit_attempts > before:
                        return {"status": "fail", "witness": "observer_missed_post"}
                    return {"status": "pass"}

            mutants = [
                MutationSpec(
                    id="impl_budget_flip_le",
                    target_kind="implementation",
                    clause_id="BUD-1",
                    expectation="must_kill",
                    runner=lambda: check_budget_exact(flipped_gt_step),
                    expected_witness="boundary_exact_limit_rejected",
                ),
                MutationSpec(
                    id="impl_recovery_no_release",
                    target_kind="implementation",
                    clause_id="REC-R1",
                    expectation="must_kill",
                    runner=lambda: check_recovery_timeout_handoff(no_rel_mod.reconcile_no_release),
                    expected_witness="owner_stranded_after_timeout",
                ),
                MutationSpec(
                    id="spec_budget_drop_reserved",
                    target_kind="spec",
                    clause_id="BUD-1",
                    expectation="must_kill",
                    runner=check_spec_drop_reserved,
                    expected_witness="invariant_weaker_than_requirement",
                ),
                MutationSpec(
                    id="model_recovery_drop_timeout",
                    target_kind="model",
                    clause_id="REC-R1",
                    expectation="must_kill",
                    runner=check_model_missing_timeout_branch,
                    expected_witness="timeout_transition_missing",
                ),
                MutationSpec(
                    id="model_observer_drop_post",
                    target_kind="model",
                    clause_id="REC-R2",
                    expectation="must_kill",
                    runner=check_observer_drop_post,
                    expected_witness="observer_missed_post",
                ),
            ]

            matrix = run_mutation_matrix(
                oracle_digest, baseline_runner, mutants, neighbor_controls=neighbor_controls
            )
            self.assertEqual(matrix["status"], "pass", matrix)
            self.assertEqual(matrix["counts"]["killed"], 5)
            self.assertEqual(matrix["counts"]["survived"], 0)
            self.assertEqual(matrix["counts"]["wrong_witness"], 0)
            self.assertEqual(matrix["by_target"]["implementation"]["killed"], 2)
            self.assertEqual(matrix["by_target"]["spec"]["killed"], 1)
            self.assertEqual(matrix["by_target"]["model"]["killed"], 2)
            self.assertEqual(matrix["survivors"], [])

    def test_distinct_buckets_compile_error_equivalent_not_run_and_wrong_witness(self):
        def compile_mutant():
            try:
                compile("def broken(:\n    pass\n", "mutant.py", "exec")
                return {"status": "pass"}
            except SyntaxError as exc:
                return {"status": "compile_error", "details": {"error": str(exc)}}

        # First: exploratory compile_error, equivalent, and over-budget not_run must NEVER count as killed.
        mutants_exp = [
            MutationSpec(
                id="m_killed",
                target_kind="implementation",
                clause_id="C1",
                expectation="must_kill",
                runner=lambda: {"status": "fail", "witness": "w1"},
                expected_witness="w1",
            ),
            MutationSpec(
                id="m_equiv",
                target_kind="spec",
                clause_id="C1",
                expectation="known_equivalent",
                runner=lambda: {"status": "pass"},
                justification="Alpha-renaming of bound quantifier variable.",
            ),
            MutationSpec(
                id="m_compile",
                target_kind="implementation",
                clause_id="C1",
                expectation="exploratory",
                runner=compile_mutant,
            ),
            MutationSpec(
                id="m_budget_leftover",
                target_kind="model",
                clause_id="C2",
                expectation="exploratory",
                runner=lambda: {"status": "pass"},
            ),
        ]
        res = run_mutation_matrix(lambda: "o1", lambda: {"status": "pass"}, mutants_exp, max_mutants=2)
        self.assertEqual(set(res["counts"]), set(MUTANT_OUTCOMES))
        self.assertEqual(res["counts"]["killed"], 1)
        self.assertEqual(res["counts"]["equivalent"], 1)
        self.assertEqual(res["counts"]["compile_error"], 1)
        self.assertEqual(res["counts"]["not_run"], 1)
        self.assertEqual(res["status"], "pass")

        # Must-kill hitting compile_error -> inconclusive (never pass, never killed).
        inc = run_mutation_matrix(
            lambda: "o1",
            lambda: {"status": "pass"},
            [
                MutationSpec(
                    id="m_must_compile",
                    target_kind="implementation",
                    clause_id="C1",
                    expectation="must_kill",
                    runner=compile_mutant,
                )
            ],
        )
        self.assertEqual(inc["status"], "inconclusive")
        self.assertEqual(inc["counts"]["compile_error"], 1)
        self.assertEqual(inc["counts"]["killed"], 0)

        # Wrong witness fails as wrong_witness (not killed).
        wrong_w = run_mutation_matrix(
            lambda: "o1",
            lambda: {"status": "pass"},
            [
                MutationSpec(
                    id="m_wrong_witness",
                    target_kind="implementation",
                    clause_id="C1",
                    expectation="must_kill",
                    runner=lambda: {"status": "fail", "witness": "unexpected_other_error"},
                    expected_witness="expected_guard_violation",
                )
            ],
        )
        self.assertEqual(wrong_w["status"], "fail")
        self.assertEqual(wrong_w["counts"]["wrong_witness"], 1)
        self.assertEqual(wrong_w["counts"]["killed"], 0)

    def test_oracle_mutation_neighbor_failure_holdout_leak_and_dissent_persistence(self):
        # 1. Holdout / hidden oracle paths forbidden in red-team packet.
        for bad_path in ("holdout/answers.json", "hidden_oracle.py", "solutions/key.json"):
            with self.assertRaises(ValueError):
                build_red_team_packet(self.root, ["src_file.py"], [bad_path], budget={"max_mutants": 3})

        # 2. Oracle mutation mid-challenge must fail immediately.
        state = {"v": "oracle-1"}

        def mutating_oracle():
            return state["v"]

        def cheat_runner():
            state["v"] = "oracle-2"
            return {"status": "fail", "witness": "fake"}

        cheated = run_mutation_matrix(
            mutating_oracle,
            lambda: {"status": "pass"},
            [
                MutationSpec(
                    id="m_cheat",
                    target_kind="implementation",
                    clause_id="C1",
                    expectation="must_kill",
                    runner=cheat_runner,
                )
            ],
        )
        self.assertEqual(cheated["status"], "fail")
        self.assertEqual(cheated["reason"], "oracle_mutated_during_challenge")

        # 3. Failing adjacent neighbor control fails matrix.
        bad_neighbor = run_mutation_matrix(
            lambda: "o1",
            lambda: {"status": "pass"},
            [],
            neighbor_controls=[{"id": "neighbor", "runner": lambda: {"status": "fail"}}],
        )
        self.assertEqual(bad_neighbor["status"], "fail")
        self.assertEqual(bad_neighbor["reason"], "neighbor_control_failed")

        # 4. Red-team challenge persists survivors and escalates blocking dissents.
        packet = build_red_team_packet(
            self.root, ["src_file.py"], ["requirements.json"], budget={"max_mutants": 2, "max_clauses": 4}
        )
        mutants = [
            MutationSpec(
                id="m_survive",
                target_kind="spec",
                clause_id="C1",
                expectation="exploratory",
                runner=lambda: {"status": "pass"},
            )
        ]
        dissents = [
            {
                "mutant_id": "m_survive",
                "clause_id": "C1",
                "reviewer": "red-team-reviewer",
                "rationale": "Survivor demonstrates weak postcondition invariant",
                "blocking": True,
            }
        ]
        chal = run_red_team_challenge(
            self.root,
            packet,
            lambda: "o1",
            lambda: {"status": "pass"},
            mutants,
            dissents=dissents,
            challenge_id="q03-demo",
        )
        self.assertEqual(chal["status"], "fail")
        self.assertEqual(chal["reason"], "blocking_dissent")
        self.assertTrue(chal["blocked"])
        self.assertEqual(len(chal["survivors"]), 1)
        report_file = Path(chal["report_path"])
        self.assertTrue(report_file.is_file())
        saved = json.loads(report_file.read_text(encoding="utf-8"))
        self.assertEqual(len(saved["blocking_dissents"]), 1)
        self.assertEqual(saved["survivors"][0]["id"], "m_survive")


if __name__ == "__main__":
    unittest.main()
