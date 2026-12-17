"""Finite-trace existential refinement under nondeterminism, stuttering limits, and opt-in ITF import."""

from __future__ import annotations

from collections.abc import Callable
import json
from pathlib import Path
from typing import Any

from .records import loads_strict


def _state_key(state: dict) -> str:
    return json.dumps(state, sort_keys=True, allow_nan=False, separators=(",", ":"))


def validate_versioned_mapping(mapping: dict) -> dict:
    """Validate versioned state/action projection mapping between ITF/model and trace assertions."""
    if not isinstance(mapping, dict):
        raise ValueError("mapping must be a dictionary")
    ver = mapping.get("schema_version")
    if type(ver) is not int or ver < 1:
        raise ValueError("mapping.schema_version must be an integer >= 1")
    for key in ("model_version", "model_digest"):
        val = mapping.get(key)
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"mapping.{key} must be a nonblank string")
    actions = mapping.get("actions")
    if not isinstance(actions, dict) or not actions:
        raise ValueError("mapping.actions must be a nonempty dictionary")
    proj = mapping.get("state_projection")
    if not isinstance(proj, list) or not proj or not all(isinstance(x, str) and x.strip() for x in proj):
        raise ValueError("mapping.state_projection must be a nonempty list of strings")
    if "policy_digest" in mapping and mapping["policy_digest"] is not None:
        if not isinstance(mapping["policy_digest"], str) or not mapping["policy_digest"].strip():
            raise ValueError("mapping.policy_digest must be a nonblank string when provided")
    if "assumptions" in mapping and mapping["assumptions"] is not None:
        if not isinstance(mapping["assumptions"], list) or not all(
            isinstance(x, str) and x.strip() for x in mapping["assumptions"]
        ):
            raise ValueError("mapping.assumptions must be a list of nonblank strings when provided")
    return mapping


def import_itf_trace(itf_source: dict | Path, *, mapping: dict, opt_in: bool = False) -> dict:
    """Opt-in importer for Quint/Apalache Informal Trace Format (ITF) JSON using versioned mappings."""
    if not opt_in:
        raise ValueError("ITF trace import is opt-in and requires opt_in=True")
    validate_versioned_mapping(mapping)

    if isinstance(itf_source, Path):
        data = loads_strict(itf_source.read_bytes())
    elif isinstance(itf_source, dict):
        data = itf_source
    else:
        raise ValueError("itf_source must be a Path or dict")

    meta = data.get("#meta")
    itf_vars = data.get("vars")
    states = data.get("states")
    if not isinstance(meta, dict) or not isinstance(itf_vars, list) or not isinstance(states, list):
        return {
            "status": "inconclusive",
            "reason": "invalid_itf_structure",
            "trace": None,
        }
    if meta.get("format") not in (None, "ITF"):
        return {
            "status": "inconclusive",
            "reason": f"unexpected_itf_format:{meta.get('format')!r}",
            "trace": None,
        }
    if not states:
        return {
            "status": "inconclusive",
            "reason": "empty_itf_states",
            "trace": None,
        }

    proj_fields = mapping["state_projection"]
    action_map = mapping["actions"]
    if any(field not in itf_vars for field in proj_fields):
        missing = [f for f in proj_fields if f not in itf_vars]
        return {
            "status": "inconclusive",
            "reason": f"missing_variable_mapping:{','.join(missing)}",
            "trace": None,
        }

    def project_state(st: dict) -> dict | None:
        if any(f not in st for f in proj_fields):
            return None
        return {f: st[f] for f in proj_fields}

    init_obs = project_state(states[0])
    if init_obs is None:
        return {"status": "inconclusive", "reason": "missing_initial_projected_fields", "trace": None}

    steps: list[dict] = []
    for idx, st in enumerate(states[1:], 1):
        st_meta = st.get("#meta") if isinstance(st.get("#meta"), dict) else {}
        raw_action = st.get("action") or st_meta.get("action")
        if not isinstance(raw_action, str) or raw_action not in action_map:
            return {
                "status": "inconclusive",
                "reason": f"missing_action_mapping_at_step:{idx}",
                "trace": None,
            }
        obs = project_state(st)
        if obs is None:
            return {
                "status": "inconclusive",
                "reason": f"missing_projected_fields_at_step:{idx}",
                "trace": None,
            }
        mapped_act = action_map[raw_action]
        act_obj = dict(mapped_act) if isinstance(mapped_act, dict) else {"op": mapped_act}
        steps.append(
            {
                "action": act_obj,
                "observation": obs,
                "effects": list(st.get("effects", [])),
                "choice": st.get("choice"),
            }
        )

    return {
        "status": "ok",
        "trace": {
            "initial_observation": init_obs,
            "steps": steps,
            "mapping_version": mapping["model_version"],
            "model_digest": mapping["model_digest"],
        },
    }


def itf_to_replay_traces(
    itf_sources: list[dict | Path],
    *,
    mapping: dict,
    opt_in: bool = False,
) -> dict:
    """Convert one or more Quint/Apalache ITF traces into verify_model_to_code_replay trace format."""
    if not opt_in:
        raise ValueError("ITF trace import is opt-in and requires opt_in=True")
    validate_versioned_mapping(mapping)
    traces: list[list[dict]] = []
    action_map: dict[str, str] = {}
    for raw_name, raw_act in mapping["actions"].items():
        if isinstance(raw_act, dict):
            action_map[raw_name] = str(raw_act.get("api") or raw_act.get("op") or raw_name)
        else:
            action_map[raw_name] = str(raw_act)

    for src in itf_sources:
        imported = import_itf_trace(src, mapping=mapping, opt_in=True)
        if imported.get("status") != "ok" or not isinstance(imported.get("trace"), dict):
            return {
                "status": "inconclusive",
                "reason": imported.get("reason", "invalid_itf_trace"),
                "traces": [],
                "action_map": action_map,
            }
        tr_obj = imported["trace"]
        init_obs = dict(tr_obj["initial_observation"])
        if isinstance(src, Path):
            raw_doc = loads_strict(src.read_bytes())
        else:
            raw_doc = src
        raw_states = raw_doc.get("states", [])
        steps: list[dict] = []
        for idx, st in enumerate(tr_obj["steps"]):
            raw_st = raw_states[idx + 1] if idx + 1 < len(raw_states) else {}
            st_meta = raw_st.get("#meta") if isinstance(raw_st.get("#meta"), dict) else {}
            raw_action = raw_st.get("action") or st_meta.get("action")
            enabled_val = raw_st.get("enabled")
            if type(enabled_val) is not bool:
                enabled_val = True
            exp_state = {**st["observation"], "enabled": enabled_val}
            step_entry: dict[str, Any] = {
                "action": str(raw_action),
                "args": {k: v for k, v in st["action"].items() if k != "op"},
                "expected_state": exp_state,
                "trace_kind": str(st_meta.get("trace_kind") or "successful_walk"),
            }
            if idx == 0:
                step_entry["initial_state"] = init_obs
            steps.append(step_entry)
        traces.append(steps)

    return {
        "status": "ok",
        "traces": traces,
        "action_map": action_map,
        "model_digest": mapping["model_digest"],
        "model_version": mapping["model_version"],
        "assumptions": list(mapping.get("assumptions") or []),
    }


def check_refinement(
    trace: dict,
    *,
    initial_states: Callable[[dict], list[dict]],
    step_transitions: Callable[[dict, dict, Any], list[Any]],
    observe: Callable[[dict], dict],
    action_mapping: dict[str, str] | None = None,
    allow_stutter: bool = False,
    max_frontier_states: int = 256,
    require_linearization: bool = False,
    claim_liveness: bool = False,
) -> dict:
    """Verify existential trace refinement across a whole run (never splicing across steps)."""
    if claim_liveness:
        return {
            "status": "inconclusive",
            "reason": "cannot_infer_liveness_from_finite_trace",
            "liveness_proved": False,
            "summary": "Finite traces cannot prove general liveness properties.",
            "first_divergence": None,
        }
    if type(max_frontier_states) is not int or max_frontier_states < 1:
        raise ValueError("max_frontier_states must be a positive integer")

    init_obs = trace.get("initial_observation")
    steps = trace.get("steps", [])
    if not isinstance(init_obs, dict) or not isinstance(steps, list):
        return {
            "status": "inconclusive",
            "reason": "invalid_trace_format",
            "liveness_proved": False,
            "first_divergence": None,
        }

    raw_init = initial_states(init_obs)
    frontier: list[dict] = []
    seen_init: set[str] = set()
    for s in raw_init:
        if observe(s) == init_obs:
            k = _state_key(s)
            if k not in seen_init:
                seen_init.add(k)
                frontier.append(s)

    if len(frontier) > max_frontier_states:
        return {
            "status": "inconclusive",
            "reason": "state_budget_exhausted",
            "liveness_proved": False,
            "summary": f"Initial frontier ({len(frontier)}) exceeds max_frontier_states={max_frontier_states}",
            "first_divergence": None,
        }
    if not frontier:
        return {
            "status": "fail",
            "reason": "initial_refinement_violation",
            "liveness_proved": False,
            "summary": "No abstract initial state matches initial observation",
            "first_divergence": {"index": -1, "action": None, "surviving_before": 0},
        }

    for idx, step in enumerate(steps):
        action = step.get("action")
        obs = step.get("observation")
        expected_effects = step.get("effects", [])
        choice = step.get("choice")

        if require_linearization and step.get("concurrent") and not step.get("linearization"):
            return {
                "status": "inconclusive",
                "reason": "unknown_linearization",
                "liveness_proved": False,
                "summary": f"Step {idx} is concurrent without declared linearization order",
                "first_divergence": None,
            }

        mapped_action = action
        if action_mapping is not None:
            op = action.get("op") if isinstance(action, dict) else None
            if op not in action_mapping:
                return {
                    "status": "inconclusive",
                    "reason": "missing_action_mapping",
                    "liveness_proved": False,
                    "summary": f"Missing action mapping for {op!r} at step {idx}",
                    "first_divergence": None,
                }
            mapped_action = {**action, "op": action_mapping[op]}

        next_frontier: list[dict] = []
        seen_next: set[str] = set()
        raw_expanded = 0

        for state in frontier:
            candidates = list(step_transitions(state, mapped_action, choice))
            # Stuttering may explain a no-effect observation, never hide emitted side effects.
            if allow_stutter and not expected_effects:
                candidates.append({"state": state, "effects": []})

            raw_expanded += len(candidates)
            if raw_expanded > max_frontier_states:
                return {
                    "status": "inconclusive",
                    "reason": "state_budget_exhausted",
                    "liveness_proved": False,
                    "summary": (
                        f"Expanded candidate frontier ({raw_expanded}) exceeded "
                        f"max_frontier_states={max_frontier_states} at step {idx}"
                    ),
                    "first_divergence": None,
                }

            for item in candidates:
                if isinstance(item, dict) and "state" in item and "effects" in item:
                    cand_state = item["state"]
                    cand_effects = item["effects"]
                else:
                    cand_state = item
                    cand_effects = []
                if cand_effects != expected_effects:
                    continue
                if observe(cand_state) == obs:
                    k = _state_key(cand_state)
                    if k not in seen_next:
                        seen_next.add(k)
                        next_frontier.append(cand_state)

        if not next_frontier:
            return {
                "status": "fail",
                "reason": "refinement_violation",
                "liveness_proved": False,
                "summary": f"No surviving execution path matches step {idx}",
                "first_divergence": {
                    "index": idx,
                    "action": action,
                    "expected_observation": obs,
                    "expected_effects": expected_effects,
                    "surviving_before": len(frontier),
                },
            }
        frontier = next_frontier

    return {
        "status": "pass",
        "reason": "prefix_refinement_witnessed",
        "liveness_proved": False,
        "refinement_scope": "finite_trace_prefix_only",
        "scope_warning": (
            "Finite-trace existential refinement confirms prefix consistency only; "
            "does not prove general refinement or liveness."
        ),
        "surviving_paths": len(frontier),
        "steps_checked": len(steps),
    }
