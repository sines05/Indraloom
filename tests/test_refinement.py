"""Tests for L03 existential finite-trace refinement, stuttering, inconclusive gates, and ITF import."""

from __future__ import annotations

import unittest

from indraloom.assurance.refinement import (
    check_refinement,
    import_itf_trace,
    validate_versioned_mapping,
)


def _race_init(obs: dict) -> list[dict]:
    return [{"owner": None, "done": False}]


def _race_observe(state: dict) -> dict:
    return {"claimed": state["owner"] is not None, "done": state["done"]}


def _race_step(state: dict, action: dict, choice=None) -> list[dict]:
    op = action["op"]
    if op == "race_claim" and state["owner"] is None:
        return [
            {"state": {"owner": "A", "done": False}, "effects": []},
            {"state": {"owner": "B", "done": False}, "effects": []},
        ]
    if op == "both_claim" and state["owner"] is None:
        return []  # Model forbids two winners claiming simultaneously.
    if op == "act_A" and state["owner"] == "A":
        return [{"state": dict(state), "effects": []}]
    if op == "act_B" and state["owner"] == "B":
        return [{"state": dict(state), "effects": []}]
    if op == "complete" and action.get("actor") == state["owner"] and not state["done"]:
        return [{"state": {"owner": state["owner"], "done": True}, "effects": ["COMMIT"]}]
    return []


class RefinementTests(unittest.TestCase):
    def test_existential_prefix_race_valid_both_winners_forbids_double_win_and_spliced_halves(self):
        # 1. A wins and completes -> PASS
        trace_a = {
            "initial_observation": {"claimed": False, "done": False},
            "steps": [
                {
                    "action": {"op": "race_claim"},
                    "observation": {"claimed": True, "done": False},
                    "effects": [],
                },
                {"action": {"op": "act_A"}, "observation": {"claimed": True, "done": False}, "effects": []},
                {
                    "action": {"op": "complete", "actor": "A"},
                    "observation": {"claimed": True, "done": True},
                    "effects": ["COMMIT"],
                },
            ],
        }
        res_a = check_refinement(
            trace_a, initial_states=_race_init, step_transitions=_race_step, observe=_race_observe
        )
        self.assertEqual(res_a["status"], "pass", res_a)
        self.assertFalse(res_a["liveness_proved"])
        self.assertEqual(res_a["refinement_scope"], "finite_trace_prefix_only")

        # 2. B wins and completes -> PASS
        trace_b = {
            "initial_observation": {"claimed": False, "done": False},
            "steps": [
                {
                    "action": {"op": "race_claim"},
                    "observation": {"claimed": True, "done": False},
                    "effects": [],
                },
                {
                    "action": {"op": "complete", "actor": "B"},
                    "observation": {"claimed": True, "done": True},
                    "effects": ["COMMIT"],
                },
            ],
        }
        res_b = check_refinement(
            trace_b, initial_states=_race_init, step_transitions=_race_step, observe=_race_observe
        )
        self.assertEqual(res_b["status"], "pass", res_b)

        # 3. Both win trace -> FAIL at claim step
        trace_both = {
            "initial_observation": {"claimed": False, "done": False},
            "steps": [
                {
                    "action": {"op": "both_claim"},
                    "observation": {"claimed": True, "done": False},
                    "effects": [],
                }
            ],
        }
        res_both = check_refinement(
            trace_both, initial_states=_race_init, step_transitions=_race_step, observe=_race_observe
        )
        self.assertEqual(res_both["status"], "fail", res_both)
        self.assertEqual(res_both["first_divergence"]["index"], 0)

        # 4. Spliced halves: step 1 requires winner A, step 2 tries to complete as winner B -> MUST FAIL at step 2
        trace_spliced = {
            "initial_observation": {"claimed": False, "done": False},
            "steps": [
                {
                    "action": {"op": "race_claim"},
                    "observation": {"claimed": True, "done": False},
                    "effects": [],
                },
                {"action": {"op": "act_A"}, "observation": {"claimed": True, "done": False}, "effects": []},
                {
                    "action": {"op": "complete", "actor": "B"},
                    "observation": {"claimed": True, "done": True},
                    "effects": ["COMMIT"],
                },
            ],
        }
        res_spliced = check_refinement(
            trace_spliced, initial_states=_race_init, step_transitions=_race_step, observe=_race_observe
        )
        self.assertEqual(res_spliced["status"], "fail", res_spliced)
        self.assertEqual(res_spliced["first_divergence"]["index"], 2)

    def test_stuttering_allows_noop_but_forbids_hiding_side_effects(self):
        no_effect_stutter = {
            "initial_observation": {"claimed": False, "done": False},
            "steps": [
                {
                    "action": {"op": "noop_poll"},
                    "observation": {"claimed": False, "done": False},
                    "effects": [],
                }
            ],
        }
        res_ok = check_refinement(
            no_effect_stutter,
            initial_states=_race_init,
            step_transitions=_race_step,
            observe=_race_observe,
            allow_stutter=True,
        )
        self.assertEqual(res_ok["status"], "pass", res_ok)

        hidden_post_stutter = {
            "initial_observation": {"claimed": False, "done": False},
            "steps": [
                {
                    "action": {"op": "noop_poll"},
                    "observation": {"claimed": False, "done": False},
                    "effects": ["POST"],
                }
            ],
        }
        res_hidden = check_refinement(
            hidden_post_stutter,
            initial_states=_race_init,
            step_transitions=_race_step,
            observe=_race_observe,
            allow_stutter=True,
        )
        self.assertEqual(res_hidden["status"], "fail", res_hidden)

    def test_inconclusive_on_missing_mapping_budget_linearization_and_liveness_claim(self):
        trace = {
            "initial_observation": {"claimed": False, "done": False},
            "steps": [
                {
                    "action": {"op": "race_claim"},
                    "observation": {"claimed": True, "done": False},
                    "effects": [],
                }
            ],
        }
        missing_map = check_refinement(
            trace,
            initial_states=_race_init,
            step_transitions=_race_step,
            observe=_race_observe,
            action_mapping={"act_A": "act_A"},
        )
        self.assertEqual(missing_map["status"], "inconclusive")
        self.assertEqual(missing_map["reason"], "missing_action_mapping")

        budget_exhausted = check_refinement(
            trace,
            initial_states=_race_init,
            step_transitions=_race_step,
            observe=_race_observe,
            max_frontier_states=1,
        )
        self.assertEqual(budget_exhausted["status"], "inconclusive")
        self.assertEqual(budget_exhausted["reason"], "state_budget_exhausted")

        unknown_lin = check_refinement(
            {
                "initial_observation": {"claimed": False, "done": False},
                "steps": [
                    {
                        "action": {"op": "race_claim"},
                        "observation": {"claimed": True, "done": False},
                        "concurrent": True,
                    }
                ],
            },
            initial_states=_race_init,
            step_transitions=_race_step,
            observe=_race_observe,
            require_linearization=True,
        )
        self.assertEqual(unknown_lin["status"], "inconclusive")
        self.assertEqual(unknown_lin["reason"], "unknown_linearization")

        liveness = check_refinement(
            trace,
            initial_states=_race_init,
            step_transitions=_race_step,
            observe=_race_observe,
            claim_liveness=True,
        )
        self.assertEqual(liveness["status"], "inconclusive")
        self.assertEqual(liveness["reason"], "cannot_infer_liveness_from_finite_trace")
        self.assertFalse(liveness["liveness_proved"])

    def test_itf_opt_in_import_and_versioned_mapping(self):
        mapping = validate_versioned_mapping(
            {
                "schema_version": 1,
                "model_version": "recovery-race-v1",
                "model_digest": "sha256:abc123",
                "state_projection": ["claimed", "done"],
                "actions": {
                    "ClaimRace": {"op": "race_claim"},
                    "CompleteA": {"op": "complete", "actor": "A"},
                },
            }
        )
        itf_doc = {
            "#meta": {"format": "ITF", "source": "recovery.qnt"},
            "vars": ["claimed", "done"],
            "states": [
                {"claimed": False, "done": False},
                {"#meta": {"action": "ClaimRace"}, "claimed": True, "done": False},
                {"#meta": {"action": "CompleteA"}, "claimed": True, "done": True, "effects": ["COMMIT"]},
            ],
        }

        with self.assertRaises(ValueError):
            import_itf_trace(itf_doc, mapping=mapping, opt_in=False)

        imported = import_itf_trace(itf_doc, mapping=mapping, opt_in=True)
        self.assertEqual(imported["status"], "ok", imported)
        ref_res = check_refinement(
            imported["trace"],
            initial_states=_race_init,
            step_transitions=_race_step,
            observe=_race_observe,
        )
        self.assertEqual(ref_res["status"], "pass", ref_res)

        empty_itf = import_itf_trace(
            {"#meta": {"format": "ITF"}, "vars": ["claimed", "done"], "states": []},
            mapping=mapping,
            opt_in=True,
        )
        self.assertEqual(empty_itf["status"], "inconclusive")

        unmapped_action_itf = {
            "#meta": {"format": "ITF"},
            "vars": ["claimed", "done"],
            "states": [
                {"claimed": False, "done": False},
                {"#meta": {"action": "UnknownStep"}, "claimed": True, "done": False},
            ],
        }
        missing_act = import_itf_trace(unmapped_action_itf, mapping=mapping, opt_in=True)
        self.assertEqual(missing_act["status"], "inconclusive")


if __name__ == "__main__":
    unittest.main()
