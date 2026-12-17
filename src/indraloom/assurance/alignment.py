"""Two-process step/prefix alignment protocol with strict JSON, projection, and effect comparison."""

from __future__ import annotations

import ast
from collections import Counter
from collections.abc import Callable
from fractions import Fraction
import functools
import hashlib
import inspect
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import textwrap
from typing import Any

from ..process import execute
from .records import loads_strict


class ProjectionError(ValueError):
    """Raised when a required projection field is missing from an observation."""


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, allow_nan=False, separators=(",", ":"))


def _strict_equal(expected: Any, actual: Any, path: str = "") -> tuple[bool, str | None, Any, Any]:
    """Compare JSON structures distinguishing bool vs int, missing keys vs null, and exact paths."""
    if type(expected) is not type(actual):
        return False, path or "<root>", expected, actual
    if isinstance(expected, dict):
        if set(expected) != set(actual):
            missing = sorted(set(expected) - set(actual))
            extra = sorted(set(actual) - set(expected))
            key = missing[0] if missing else extra[0]
            sub = f"{path}.{key}" if path else key
            return False, sub, expected.get(key, "<missing>"), actual.get(key, "<missing>")
        for key in sorted(expected):
            sub = f"{path}.{key}" if path else str(key)
            ok, div_path, exp_v, act_v = _strict_equal(expected[key], actual[key], sub)
            if not ok:
                return False, div_path, exp_v, act_v
        return True, None, None, None
    if isinstance(expected, list):
        if len(expected) != len(actual):
            return False, f"{path or 'root'}.__len__", len(expected), len(actual)
        for idx, (e_item, a_item) in enumerate(zip(expected, actual)):
            sub = f"{path}[{idx}]"
            ok, div_path, exp_v, act_v = _strict_equal(e_item, a_item, sub)
            if not ok:
                return False, div_path, exp_v, act_v
        return True, None, None, None
    if expected != actual:
        return False, path or "<root>", expected, actual
    return True, None, None, None


def _normalize_error(err: Any, error_taxonomy: dict[str, str] | None) -> Any:
    if err is None:
        return None
    if not isinstance(err, str):
        return err
    if not error_taxonomy:
        return err
    if err in error_taxonomy:
        return error_taxonomy[err]
    for pattern, normalized in error_taxonomy.items():
        if pattern in err:
            return normalized
    return err


def _strip_volatile(value: Any) -> Any:
    volatile = {"timestamp", "ts", "recorded_at", "duration_ms"}
    if isinstance(value, dict):
        return {k: _strip_volatile(v) for k, v in value.items() if k not in volatile}
    if isinstance(value, list):
        return [_strip_volatile(v) for v in value]
    return value


def project_observation(
    obs: Any,
    *,
    required_state_fields: list[str] | None = None,
    required_obs_fields: list[str] | None = None,
    normalizer: str | Callable[[dict], dict] | None = "identity",
    error_taxonomy: dict[str, str] | None = None,
) -> dict:
    """Validate and project one step observation, distinguishing missing fields from explicit null."""
    if not isinstance(obs, dict):
        raise ValueError("Observation entry must be an object")
    for field in ("accepted", "error", "state", "effects"):
        if field not in obs:
            raise ProjectionError(f"Missing required observation field: {field!r}")
    if type(obs["accepted"]) is not bool:
        raise ValueError(f"Observation 'accepted' must be bool, got {type(obs['accepted']).__name__}")
    state = obs["state"]
    if not isinstance(state, dict):
        raise ValueError("Observation 'state' must be an object")

    for req in required_obs_fields or []:
        if req not in obs:
            raise ProjectionError(f"Missing required observation field: {req!r}")
    for req in required_state_fields or []:
        if req not in state:
            raise ProjectionError(f"Missing required state field: {req!r}")

    if required_state_fields is not None:
        proj_state = {k: state[k] for k in required_state_fields}
    else:
        proj_state = dict(state)

    effects = obs["effects"]
    if not isinstance(effects, list):
        raise ValueError("Observation 'effects' must be a list")

    projected = {
        "id": obs.get("id"),
        "accepted": obs["accepted"],
        "error": _normalize_error(obs["error"], error_taxonomy),
        "state": proj_state,
        "effects": list(effects),
    }
    for req in required_obs_fields or []:
        if req not in projected:
            projected[req] = obs[req]
    if callable(normalizer):
        projected = normalizer(projected)
    elif normalizer == "strip_volatile_ts":
        projected["state"] = _strip_volatile(projected["state"])
        projected["effects"] = _strip_volatile(projected["effects"])
    elif normalizer not in (None, "identity"):
        raise ValueError(f"Unsupported normalizer: {normalizer!r}")
    return projected


def project_initial_state(
    state: Any,
    *,
    required_state_fields: list[str] | None = None,
    normalizer: str | Callable[[dict], dict] | None = "identity",
) -> dict:
    """Validate and project initial state snapshot."""
    if not isinstance(state, dict):
        raise ValueError("Initial state must be an object")
    for req in required_state_fields or []:
        if req not in state:
            raise ProjectionError(f"Missing required initial state field: {req!r}")
    proj = {k: state[k] for k in required_state_fields} if required_state_fields is not None else dict(state)
    if normalizer == "strip_volatile_ts":
        proj = _strip_volatile(proj)
    return proj


def compare_effects(
    expected_effects: list, actual_effects: list, mode: str = "ordered"
) -> tuple[bool, str | None, Any, Any]:
    """Compare emitted side effects preserving multiplicity (ordered sequence or multiset)."""
    if mode == "ordered":
        return _strict_equal(expected_effects, actual_effects, "effects")
    if mode == "multiset":
        c_exp = Counter(_canonical_json(e) for e in expected_effects)
        c_act = Counter(_canonical_json(e) for e in actual_effects)
        if c_exp != c_act:
            return False, "effects.multiset", dict(c_exp), dict(c_act)
        return True, None, None, None
    raise ValueError(f"Unsupported effect_mode: {mode!r}")


def _validate_request_case(case: dict, default_seed: int = 0) -> dict:
    if not isinstance(case, dict):
        raise ValueError("Alignment case must be an object")
    case_id = case.get("case_id")
    if not isinstance(case_id, str) or not case_id.strip():
        raise ValueError("Alignment case requires nonblank string case_id")
    initial = case.get("initial")
    if not isinstance(initial, dict):
        raise ValueError("Alignment case requires dict initial state")
    actions = case.get("actions")
    if not isinstance(actions, list):
        raise ValueError("Alignment case requires actions list")
    seen_ids: set[str] = set()
    clean_actions = []
    for idx, act in enumerate(actions):
        if not isinstance(act, dict):
            raise ValueError(f"actions[{idx}] must be an object")
        aid = act.get("id")
        if not isinstance(aid, str) or not aid.strip():
            raise ValueError(f"actions[{idx}].id must be a nonblank string")
        if aid in seen_ids:
            raise ValueError(f"Duplicate action id: {aid!r}")
        seen_ids.add(aid)
        if "operation_id" in act and act["operation_id"] is not None:
            op_id = act["operation_id"]
            if not isinstance(op_id, str) or not op_id.strip():
                raise ValueError(f"actions[{idx}].operation_id must be a nonblank string")
        clean_actions.append(dict(act))
    seed = case.get("seed", default_seed)
    if type(seed) is not int:
        raise ValueError("Alignment case seed must be integer")
    return {
        "schema": 1,
        "case_id": case_id,
        "seed": seed,
        "initial": dict(initial),
        "actions": clean_actions,
        "schedule": list(case.get("schedule", [])),
        "faults": list(case.get("faults", [])),
    }


def _parse_side_response(proc: dict, expected_case_id: str) -> tuple[dict | None, str | None]:
    if proc.get("timed_out"):
        return None, "timeout"
    if proc.get("truncated"):
        return None, "output_truncated"
    if proc.get("error") or proc.get("code") != 0:
        return None, f"process_failed(code={proc.get('code')}, err={proc.get('error')})"
    stdout = proc.get("stdout", "")
    if not isinstance(stdout, str) or not stdout.strip():
        return None, "empty_stdout"
    try:
        parsed = loads_strict(stdout)
    except (ValueError, UnicodeDecodeError) as exc:
        return None, f"invalid_json({exc})"
    if not isinstance(parsed, dict):
        return None, "non_object_response"
    if parsed.get("schema") != 1:
        return None, f"unsupported_schema({parsed.get('schema')!r})"
    if parsed.get("case_id") != expected_case_id:
        return None, f"case_id_mismatch({parsed.get('case_id')!r})"
    if not isinstance(parsed.get("initial"), dict):
        return None, "missing_initial_dict"
    if not isinstance(parsed.get("observations"), list):
        return None, "missing_observations_list"
    return parsed, None


def run_alignment_case(
    reference_argv: list[str],
    candidate_argv: list[str],
    case: dict,
    root: Path,
    out: Path,
    *,
    projection: dict | None = None,
    normalizer: str | Callable[[dict], dict] | None = "identity",
    error_taxonomy: dict[str, str] | None = None,
    effect_mode: str = "ordered",
    seed: int = 0,
    timeout: float = 30.0,
    allow_init_only: bool = False,
    reference_env: dict[str, str] | None = None,
) -> dict:
    """Execute one request across independent reference and candidate processes and compare prefixes."""
    try:
        req = _validate_request_case(case, default_seed=seed)
    except ValueError as exc:
        return {
            "status": "inconclusive",
            "reason": "invalid_request_case",
            "summary": str(exc),
            "first_divergence": None,
        }
    if not allow_init_only and not req["actions"]:
        return {
            "status": "inconclusive",
            "reason": "empty_actions_not_allowed",
            "summary": "Alignment case must contain at least one action unless allow_init_only=True",
            "first_divergence": None,
        }

    stdin_payload = _canonical_json(req) + "\n"
    ref_dir = out / "ref"
    cand_dir = out / "cand"
    ref_dir.mkdir(parents=True, exist_ok=True)
    cand_dir.mkdir(parents=True, exist_ok=True)

    ref_proc = execute(reference_argv, root, ref_dir, timeout=timeout, env=reference_env, stdin=stdin_payload)
    cand_proc = execute(candidate_argv, root, cand_dir, timeout=timeout, stdin=stdin_payload)

    ref_data, ref_err = _parse_side_response(ref_proc, req["case_id"])
    cand_data, cand_err = _parse_side_response(cand_proc, req["case_id"])

    if ref_err and cand_err:
        return {
            "status": "inconclusive",
            "reason": "both_sides_failed",
            "summary": f"Reference ({ref_err}) and candidate ({cand_err}) both failed",
            "first_divergence": None,
            "details": {"reference_error": ref_err, "candidate_error": cand_err},
        }
    if ref_err:
        return {
            "status": "inconclusive",
            "reason": "reference_protocol_error",
            "summary": f"Reference process protocol error: {ref_err}",
            "first_divergence": None,
            "details": {"reference_error": ref_err},
        }
    if cand_err:
        if cand_proc.get("timed_out") or cand_proc.get("error") or cand_proc.get("code") is None:
            return {
                "status": "inconclusive",
                "reason": "candidate_tool_unavailable_or_timeout",
                "summary": f"Candidate runtime unavailable or timed out: {cand_err}",
                "first_divergence": None,
                "details": {"candidate_error": cand_err},
            }
        return {
            "status": "fail",
            "reason": "candidate_protocol_error",
            "summary": f"Candidate process protocol error: {cand_err}",
            "first_divergence": {
                "index": -1,
                "action_id": "__protocol__",
                "path": "stdout",
                "expected": "valid_schema_v1",
                "actual": cand_err,
            },
            "details": {"candidate_error": cand_err},
        }

    proj = dict(projection or {})
    req_state_fields = proj.get("state_fields")
    req_obs_fields = proj.get("obs_fields")

    try:
        ref_init = project_initial_state(
            ref_data["initial"], required_state_fields=req_state_fields, normalizer=normalizer
        )
        cand_init = project_initial_state(
            cand_data["initial"], required_state_fields=req_state_fields, normalizer=normalizer
        )
    except ProjectionError as exc:
        return {
            "status": "inconclusive",
            "reason": "projection_missing_field",
            "summary": str(exc),
            "first_divergence": None,
        }
    except ValueError as exc:
        return {
            "status": "fail",
            "reason": "invalid_initial_observation",
            "summary": str(exc),
            "first_divergence": {
                "index": -1,
                "action_id": "__initial__",
                "path": "initial",
                "expected": "dict",
                "actual": str(exc),
            },
        }

    init_ok, div_path, exp_v, act_v = _strict_equal(ref_init, cand_init, "initial")
    if not init_ok:
        return {
            "status": "fail",
            "reason": "initial_state_mismatch",
            "summary": f"Initial state mismatch at {div_path}",
            "first_divergence": {
                "index": -1,
                "action_id": "__initial__",
                "path": div_path,
                "expected": exp_v,
                "actual": act_v,
            },
        }

    ref_obs = ref_data["observations"]
    cand_obs = cand_data["observations"]
    actions = req["actions"]
    prefix_steps: list[dict] = []

    for idx, act in enumerate(actions):
        aid = act["id"]
        if idx >= len(ref_obs):
            return {
                "status": "inconclusive",
                "reason": "reference_truncated_observations",
                "summary": f"Reference omitted observation for step {idx} ({aid})",
                "first_divergence": None,
            }
        if idx >= len(cand_obs):
            return {
                "status": "fail",
                "reason": "step_count_mismatch",
                "summary": f"Candidate stopped before step {idx} ({aid})",
                "first_divergence": {
                    "index": idx,
                    "action_id": aid,
                    "path": f"observations[{idx}]",
                    "expected": aid,
                    "actual": "<missing>",
                },
            }

        r_raw = ref_obs[idx]
        c_raw = cand_obs[idx]
        if not isinstance(r_raw, dict) or r_raw.get("id") != aid:
            return {
                "status": "inconclusive",
                "reason": "reference_action_id_mismatch",
                "summary": f"Reference action id mismatch at step {idx}",
                "first_divergence": None,
            }
        if not isinstance(c_raw, dict) or c_raw.get("id") != aid:
            actual_id = c_raw.get("id") if isinstance(c_raw, dict) else type(c_raw).__name__
            return {
                "status": "fail",
                "reason": "action_id_mismatch",
                "summary": f"Candidate action id mismatch at step {idx}: expected {aid!r}, got {actual_id!r}",
                "first_divergence": {
                    "index": idx,
                    "action_id": aid,
                    "path": f"observations[{idx}].id",
                    "expected": aid,
                    "actual": actual_id,
                },
            }

        try:
            r_proj = project_observation(
                r_raw,
                required_state_fields=req_state_fields,
                required_obs_fields=req_obs_fields,
                normalizer=normalizer,
                error_taxonomy=error_taxonomy,
            )
            c_proj = project_observation(
                c_raw,
                required_state_fields=req_state_fields,
                required_obs_fields=req_obs_fields,
                normalizer=normalizer,
                error_taxonomy=error_taxonomy,
            )
        except ProjectionError as exc:
            return {
                "status": "inconclusive",
                "reason": "projection_missing_field",
                "summary": str(exc),
                "first_divergence": None,
            }
        except ValueError as exc:
            return {
                "status": "fail",
                "reason": "invalid_step_observation",
                "summary": str(exc),
                "first_divergence": {
                    "index": idx,
                    "action_id": aid,
                    "path": f"observations[{idx}]",
                    "expected": "valid_observation",
                    "actual": str(exc),
                },
            }

        compare_fields = ["accepted", "error", "state"]
        for req_f in req_obs_fields or []:
            if req_f not in compare_fields and req_f not in ("id", "effects"):
                compare_fields.append(req_f)
        for field in compare_fields:
            ok_f, path_f, exp_f, act_f = _strict_equal(
                r_proj[field], c_proj[field], f"observations[{idx}].{field}"
            )
            if not ok_f:
                return {
                    "status": "fail",
                    "reason": "step_mismatch",
                    "summary": f"Step {idx} ({aid}) mismatch at {path_f}",
                    "first_divergence": {
                        "index": idx,
                        "action_id": aid,
                        "path": path_f,
                        "expected": exp_f,
                        "actual": act_f,
                    },
                }

        ok_eff, path_eff, exp_eff, act_eff = compare_effects(
            r_proj["effects"], c_proj["effects"], mode=effect_mode
        )
        if not ok_eff:
            return {
                "status": "fail",
                "reason": "effect_mismatch",
                "summary": f"Step {idx} ({aid}) effect mismatch at {path_eff}",
                "first_divergence": {
                    "index": idx,
                    "action_id": aid,
                    "path": f"observations[{idx}].{path_eff}",
                    "expected": exp_eff,
                    "actual": act_eff,
                },
            }
        prefix_steps.append(
            {
                "index": idx,
                "action_id": aid,
                "projected": c_proj,
                "raw_sanitized": {"ref": r_raw, "cand": c_raw},
            }
        )

    if len(ref_obs) != len(actions):
        return {
            "status": "inconclusive",
            "reason": "reference_extra_observations",
            "summary": f"Reference returned {len(ref_obs)} observations for {len(actions)} actions",
            "first_divergence": None,
        }
    if len(cand_obs) != len(actions):
        return {
            "status": "fail",
            "reason": "step_count_mismatch",
            "summary": f"Candidate returned {len(cand_obs)} observations for {len(actions)} actions",
            "first_divergence": {
                "index": len(actions),
                "action_id": "__trailing__",
                "path": f"observations[{len(actions)}]",
                "expected": "<end>",
                "actual": cand_obs[len(actions)],
            },
        }

    return {
        "status": "pass",
        "reason": "prefix_aligned",
        "summary": f"Aligned {len(actions)} steps identically",
        "first_divergence": None,
        "steps_compared": len(actions),
        "details": {"steps": prefix_steps},
    }


def _hash_argv_scripts(root: Path, argv: list[str]) -> dict[str, str]:
    hashes: dict[str, str] = {}
    for arg in argv:
        p = Path(arg)
        cand = p if p.is_absolute() else (root / p)
        if cand.is_file():
            hashes[arg] = hashlib.sha256(cand.read_bytes()).hexdigest()
    return hashes


def run_alignment(
    root: Path,
    out: Path,
    *,
    reference: list[str],
    candidate: list[str],
    cases: list[dict],
    projection: dict | None = None,
    normalizer: str | Callable[[dict], dict] | None = "identity",
    error_taxonomy: dict[str, str] | None = None,
    effect_mode: str = "ordered",
    seed: int = 0,
    precondition_fn: Callable[[dict], bool] | None = None,
    timeout: float = 30.0,
    allow_init_only: bool = False,
    reference_env: dict[str, str] | None = None,
) -> dict:
    """Run two-process alignment over a list of cases with strict protocol accounting."""
    root = root.resolve()
    out.mkdir(parents=True, exist_ok=True)
    generated = len(cases)
    rejected_precondition = 0
    skipped = 0
    matched = 0
    mismatched = 0
    inconclusive = 0
    rows: list[dict] = []
    first_failure: dict | None = None

    for idx, case in enumerate(cases):
        if precondition_fn is not None and not precondition_fn(case):
            rejected_precondition += 1
            rows.append({"index": idx, "case_id": case.get("case_id"), "status": "rejected_precondition"})
            continue
        case_out = out / f"case-{idx:04d}"
        res = run_alignment_case(
            reference,
            candidate,
            case,
            root,
            case_out,
            projection=projection,
            normalizer=normalizer,
            error_taxonomy=error_taxonomy,
            effect_mode=effect_mode,
            seed=seed,
            timeout=timeout,
            allow_init_only=allow_init_only,
            reference_env=reference_env,
        )
        rows.append({"index": idx, "case_id": case.get("case_id"), **res})
        if res["status"] == "pass":
            matched += 1
        elif res["status"] == "fail":
            mismatched += 1
            if first_failure is None:
                first_failure = {**res, "case_index": idx, "case_id": case.get("case_id"), "case": case}
        else:
            inconclusive += 1

    started = generated - rejected_precondition - skipped
    compared = matched + mismatched
    status = "fail" if mismatched else "inconclusive" if (compared == 0 or inconclusive > 0) else "pass"

    return {
        "status": status,
        "summary": (
            f"generated={generated}, started={started}, compared={compared}, "
            f"matched={matched}, mismatched={mismatched}, inconclusive={inconclusive}"
        ),
        "count": compared,
        "accounting": {
            "generated": generated,
            "rejected_precondition": rejected_precondition,
            "skipped": skipped,
            "started": started,
            "matched": matched,
            "mismatched": mismatched,
            "inconclusive": inconclusive,
            "compared": compared,
        },
        "first_failure": first_failure,
        "details": {
            "seed": seed,
            "normalizer": normalizer
            if isinstance(normalizer, str)
            else getattr(normalizer, "__name__", "custom"),
            "effect_mode": effect_mode,
            "error_taxonomy": error_taxonomy or {},
            "projection": projection or {},
            "reference_hashes": _hash_argv_scripts(root, reference),
            "candidate_hashes": _hash_argv_scripts(root, candidate),
            "cases": rows,
        },
    }


def alignment_check(check: dict, root: Path, out: Path) -> dict:
    """Adapter invoked by behavior.py for kind = 'alignment'."""
    for key in ("reference", "candidate"):
        argv = check.get(key)
        if not isinstance(argv, list) or not argv or not all(isinstance(x, str) and x.strip() for x in argv):
            return {
                "status": "inconclusive",
                "summary": f"{key}: expected command array",
                "count": 0,
                "details": {},
            }
    cases = check.get("cases")
    if not isinstance(cases, list) or not cases:
        return {
            "status": "inconclusive",
            "summary": "cases: expected nonempty list",
            "count": 0,
            "details": {},
        }
    return run_alignment(
        root,
        out,
        reference=check["reference"],
        candidate=check["candidate"],
        cases=cases,
        projection=check.get("projection"),
        normalizer=check.get("normalizer", "identity"),
        error_taxonomy=check.get("error_taxonomy"),
        effect_mode=check.get("effect_mode", "ordered"),
        seed=int(check.get("seed", 0)),
        timeout=float(check.get("timeout", 30.0)),
    )


def run_proof_pinned_alignment(
    root: Path,
    out: Path,
    *,
    proof_receipt: dict | None,
    expected_toolchain: str,
    model_files: list[str],
    reference_argv: list[str],
    reference_binary_rel: str,
    expected_binary_sha256: str,
    candidate_argv: list[str],
    cases: list[dict],
    oracle_digest_fn: Callable[[], str],
    expected_oracle_digest: str,
    projection: dict | None = None,
    normalizer: str | Callable[[dict], dict] | None = "identity",
    error_taxonomy: dict[str, str] | None = None,
    effect_mode: str = "ordered",
    seed: int = 0,
    timeout: float = 30.0,
    reference_adapter_rel: str | None = None,
    expected_adapter_sha256: str | None = None,
    require_certified_receipt: bool = False,
    build_statement: dict | None = None,
    trust_root: dict | None = None,
    require_provenance: bool = False,
    expected_projection_digest: str | None = None,
    expected_taxonomy_digest: str | None = None,
    expected_generator_digest: str | None = None,
    expected_context_digest: str | None = None,
) -> dict:
    """Enforce Lean proof receipt, toolchain, closure, M3 build provenance, binary/adapter binding, and oracle pins."""
    from ..formal import hash_file_closure
    from .provenance import canonical_digest, digest_proof_receipt, verify_build

    root = root.resolve()

    def blocked(status: str, reason: str, summary: str, details: dict | None = None) -> dict:
        return {
            "status": status,
            "reason": reason,
            "summary": summary,
            "model_proof_scope": "lean_model_only",
            "implementation_proved": False,
            "alignment_evidence_scope": "bounded_differential_execution",
            "count": 0,
            "cases_compared": 0,
            "details": details or {},
        }

    if not isinstance(proof_receipt, dict) or proof_receipt.get("status") != "pass":
        return blocked(
            "inconclusive",
            "missing_or_invalid_proof_receipt",
            "Mandatory proof-pinned alignment requires a passing Lean proof receipt",
        )
    if require_certified_receipt and not proof_receipt.get("certified_execution", False):
        return blocked(
            "inconclusive",
            "uncertified_proof_receipt",
            "Mandatory live alignment requires a proof receipt from certified Lean execution",
        )
    if proof_receipt.get("toolchain") != expected_toolchain.strip():
        return blocked(
            "inconclusive",
            "lean_toolchain_mismatch",
            f"Toolchain mismatch: expected {expected_toolchain!r}, got {proof_receipt.get('toolchain')!r}",
        )

    try:
        current_closure = hash_file_closure(root, model_files)
    except (OSError, ValueError) as exc:
        return blocked("inconclusive", "invalid_model_closure", str(exc))

    if current_closure["closure_sha256"] != proof_receipt.get("source_closure_sha256"):
        return blocked(
            "inconclusive",
            "stale_model_or_binary",
            "Model file closure changed since proof receipt was issued",
        )

    bin_path = (root / reference_binary_rel).resolve()
    if not bin_path.is_relative_to(root) or bin_path.is_symlink() or not bin_path.is_file():
        return blocked(
            "inconclusive",
            "missing_reference_binary",
            f"Missing or unsafe reference executable: {reference_binary_rel!r}",
        )
    actual_binary_sha = hashlib.sha256(bin_path.read_bytes()).hexdigest()
    if actual_binary_sha != expected_binary_sha256:
        return blocked(
            "inconclusive",
            "reference_binary_hash_mismatch",
            "Reference executable hash does not match pinned build artifact",
        )

    def _resolve_argv_target(arg: str) -> Path:
        p = Path(arg)
        return (p if p.is_absolute() else (root / p)).resolve()

    def _is_trusted_python_interpreter(arg: str) -> bool:
        if not isinstance(arg, str) or not arg.strip():
            return False
        cand = Path(arg) if ("/" in arg or os.sep in arg) else None
        resolved_str = str(cand) if cand is not None else shutil.which(arg)
        if not resolved_str:
            return False
        try:
            return os.path.samefile(Path(resolved_str).resolve(), Path(sys.executable).resolve())
        except OSError:
            return False

    ref_env: dict[str, str] | None = None
    if reference_adapter_rel is not None:
        adapter_path = (root / reference_adapter_rel).resolve()
        if not adapter_path.is_relative_to(root) or adapter_path.is_symlink() or not adapter_path.is_file():
            return blocked(
                "inconclusive",
                "missing_reference_adapter",
                f"Missing or unsafe reference adapter: {reference_adapter_rel!r}",
            )
        actual_adapter_sha = hashlib.sha256(adapter_path.read_bytes()).hexdigest()
        if not expected_adapter_sha256 or actual_adapter_sha != expected_adapter_sha256:
            return blocked(
                "inconclusive",
                "reference_adapter_hash_mismatch",
                "Reference adapter hash does not match pinned digest",
            )
        argv_ok = (
            isinstance(reference_argv, list)
            and len(reference_argv) == 2
            and _is_trusted_python_interpreter(reference_argv[0])
            and _resolve_argv_target(reference_argv[1]) == adapter_path
        )
        if not argv_ok:
            return blocked(
                "inconclusive",
                "unpinned_reference_argv",
                "Executed reference_argv must use the trusted interpreter and pinned reference_adapter_rel",
            )
        ref_env = {
            "INDRALOOM_BUDGET_REF_BIN": str(bin_path),
            "INDRALOOM_PINNED_REF_BIN": str(bin_path),
        }
    else:
        direct_exec = (
            isinstance(reference_argv, list)
            and len(reference_argv) == 1
            and _resolve_argv_target(reference_argv[0]) == bin_path
        )
        python_script_exec = (
            isinstance(reference_argv, list)
            and len(reference_argv) == 2
            and _is_trusted_python_interpreter(reference_argv[0])
            and _resolve_argv_target(reference_argv[1]) == bin_path
        )
        if not (direct_exec or python_script_exec):
            return blocked(
                "inconclusive",
                "unpinned_reference_argv",
                "Executed reference_argv must execute the pinned reference_binary_rel directly or use a pinned reference_adapter_rel",
            )

    actual_oracle = oracle_digest_fn()
    if actual_oracle != expected_oracle_digest:
        return blocked(
            "fail",
            "oracle_digest_mismatch",
            "Oracle or projection policy digest changed from pinned approval",
        )

    provenance_verified = False
    provenance_digest: str | None = None
    provenance_trust_model: str | None = None
    exec_ref_argv = reference_argv
    exec_ref_env = ref_env

    if build_statement is not None or require_provenance:
        if build_statement is None:
            return blocked(
                "inconclusive",
                "missing_build_provenance",
                "Build provenance statement is required before executing reference artifact",
            )
        if trust_root is None:
            return blocked(
                "inconclusive",
                "missing_trust_root",
                "trust_root is required to verify build provenance",
            )
        exp_files = dict(current_closure["files"])
        stmt_files = (
            build_statement.get("materials", {}).get("files", {})
            if isinstance(build_statement, dict) and isinstance(build_statement.get("materials"), dict)
            else {}
        )
        if reference_adapter_rel is not None:
            adapter_rel_posix = Path(reference_adapter_rel).as_posix()
            if adapter_rel_posix in stmt_files:
                exp_files[adapter_rel_posix] = actual_adapter_sha

        exp_expectations: dict[str, Any] = {
            "files": exp_files,
            "proof_receipt_digest": digest_proof_receipt(proof_receipt),
        }
        if isinstance(build_statement, dict) and build_statement.get("oracle_digest") is not None:
            exp_expectations["oracle_digest"] = actual_oracle
        if expected_projection_digest is not None:
            exp_expectations["projection_digest"] = expected_projection_digest
        elif (
            isinstance(build_statement, dict)
            and build_statement.get("projection_digest") is not None
            and projection is not None
        ):
            exp_expectations["projection_digest"] = canonical_digest(projection)
        if expected_taxonomy_digest is not None:
            exp_expectations["taxonomy_digest"] = expected_taxonomy_digest
        elif (
            isinstance(build_statement, dict)
            and build_statement.get("taxonomy_digest") is not None
            and error_taxonomy is not None
        ):
            exp_expectations["taxonomy_digest"] = canonical_digest(error_taxonomy)
        if expected_generator_digest is not None:
            exp_expectations["generator_digest"] = expected_generator_digest
        if expected_context_digest is not None:
            exp_expectations["context_digest"] = expected_context_digest
        if reference_adapter_rel is not None and isinstance(build_statement, dict):
            if build_statement.get("adapter_digest") is not None:
                exp_expectations["adapter_digest"] = actual_adapter_sha

        with tempfile.TemporaryDirectory(prefix="indraloom-align-stage-") as stage_tmp:
            v_res = verify_build(
                build_statement,
                exp_expectations,
                bin_path,
                trust_root,
                staging_dir=Path(stage_tmp),
            )
            if not v_res.get("valid"):
                return blocked(
                    v_res.get("status", "fail"),
                    "build_provenance_mismatch",
                    f"Build provenance verification failed ({v_res.get('reason')}): {v_res.get('summary')}",
                    details={
                        "provenance_reason": v_res.get("reason"),
                        "provenance_summary": v_res.get("summary"),
                    },
                )
            inv = v_res["invocation"]
            staged_bin_path = inv["staged_product_path"]
            if reference_adapter_rel is not None:
                staged_adapter = Path(inv["staging_dir"]) / Path(adapter_path.name)
                shutil.copy2(adapter_path, staged_adapter)
                os.chmod(staged_adapter, 0o555)
                if hashlib.sha256(staged_adapter.read_bytes()).hexdigest() != actual_adapter_sha:
                    return blocked(
                        "fail",
                        "build_provenance_mismatch",
                        "Staged reference adapter integrity check failed",
                        details={"provenance_reason": "adapter_staging_integrity_error"},
                    )
                interp = (
                    Path(reference_argv[0])
                    if ("/" in reference_argv[0] or os.sep in reference_argv[0])
                    else Path(shutil.which(reference_argv[0]) or sys.executable)
                )
                exec_ref_argv = [str(interp.resolve()), str(staged_adapter)]
                exec_ref_env = {
                    "INDRALOOM_BUDGET_REF_BIN": staged_bin_path,
                    "INDRALOOM_PINNED_REF_BIN": staged_bin_path,
                }
            else:
                exec_ref_argv = inv["argv"]
                exec_ref_env = inv.get("env") or None

            res = run_alignment(
                root,
                out,
                reference=exec_ref_argv,
                candidate=candidate_argv,
                cases=cases,
                projection=projection,
                normalizer=normalizer,
                error_taxonomy=error_taxonomy,
                effect_mode=effect_mode,
                seed=seed,
                timeout=timeout,
                reference_env=exec_ref_env,
            )
            provenance_verified = True
            provenance_digest = v_res.get("statement_digest")
            provenance_trust_model = v_res.get("trust_model")
    else:
        res = run_alignment(
            root,
            out,
            reference=exec_ref_argv,
            candidate=candidate_argv,
            cases=cases,
            projection=projection,
            normalizer=normalizer,
            error_taxonomy=error_taxonomy,
            effect_mode=effect_mode,
            seed=seed,
            timeout=timeout,
            reference_env=exec_ref_env,
        )
    return {
        **res,
        "cases_compared": res["accounting"]["compared"],
        "model_proof_scope": "lean_model_only",
        "implementation_proved": False,
        "alignment_evidence_scope": "bounded_differential_execution",
        "pinned_toolchain": expected_toolchain.strip(),
        "pinned_closure_sha256": current_closure["closure_sha256"],
        "pinned_binary_sha256": actual_binary_sha,
        "pinned_oracle_digest": actual_oracle,
        "build_provenance_verified": provenance_verified,
        "provenance_statement_digest": provenance_digest,
        "provenance_trust_model": provenance_trust_model,
    }


def _unwrap_callable(fn: Any) -> Any:
    seen: set[int] = set()
    cur = fn
    while id(cur) not in seen:
        seen.add(id(cur))
        if isinstance(cur, functools.partial):
            cur = cur.func
        elif hasattr(cur, "__wrapped__"):
            cur = cur.__wrapped__
        else:
            break
    return cur


def _normalized_func_ast(fn: Callable[..., Any]) -> str | None:
    try:
        src = textwrap.dedent(inspect.getsource(fn))
        tree = ast.parse(src)
    except (OSError, TypeError, SyntaxError, IndentationError):
        return None
    if not tree.body:
        return None
    node = tree.body[0]
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        node.name = "_fn"
        # Strip docstring if first statement is a constant string
        if (
            node.body
            and isinstance(node.body[0], ast.Expr)
            and isinstance(node.body[0].value, ast.Constant)
            and isinstance(node.body[0].value.value, str)
        ):
            node.body = node.body[1:]
    return ast.dump(tree, annotate_fields=True)


def _extract_direct_delegate(fn: Callable[..., Any]) -> Callable[..., Any] | None:
    """Return target callable when fn is a trivial one-call wrapper (e.g. `return helper(...)`)."""
    try:
        src = textwrap.dedent(inspect.getsource(fn))
        tree = ast.parse(src)
    except (OSError, TypeError, SyntaxError, IndentationError):
        return None
    if not tree.body or not isinstance(tree.body[0], (ast.FunctionDef, ast.AsyncFunctionDef)):
        return None
    body = [
        stmt
        for stmt in tree.body[0].body
        if not (
            isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Constant)
            and isinstance(stmt.value.value, str)
        )
    ]
    if len(body) != 1:
        return None
    stmt = body[0]
    expr = (
        stmt.value if isinstance(stmt, ast.Return) else (stmt.value if isinstance(stmt, ast.Expr) else None)
    )
    if not isinstance(expr, ast.Call) or not isinstance(expr.func, ast.Name):
        return None
    target_name = expr.func.id
    try:
        cv = inspect.getclosurevars(fn)
    except TypeError:
        return None
    for scope in (cv.nonlocals, cv.globals):
        if target_name in scope and callable(scope[target_name]):
            return _unwrap_callable(scope[target_name])
    return None


def _closure_callables(fn: Callable[..., Any]) -> list[Any]:
    try:
        cv = inspect.getclosurevars(fn)
    except TypeError:
        return []
    out: list[Any] = []
    for scope in (cv.nonlocals, cv.globals):
        for val in scope.values():
            if callable(val):
                out.append(_unwrap_callable(val))
    return out


def _normalize_argv_paths(root: Path, argv: list[str]) -> list[str]:
    norm: list[str] = []
    for arg in argv:
        p = Path(arg)
        cand = p if p.is_absolute() else (root / p)
        if cand.exists():
            norm.append(str(cand.resolve()))
        else:
            norm.append(arg)
    return norm


def _exact_values_equal(a: Any, b: Any) -> bool:
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a == b
    if isinstance(a, (int, Fraction)) and isinstance(b, (int, Fraction)):
        return Fraction(a) == Fraction(b)
    if isinstance(a, float) or isinstance(b, float):
        return type(a) is type(b) and a == b
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return set(a) == set(b) and all(_exact_values_equal(a[k], b[k]) for k in a)
    if isinstance(a, (list, tuple)):
        return len(a) == len(b) and all(_exact_values_equal(x, y) for x, y in zip(a, b))
    return a == b


def _invoke_target(
    target: Callable[..., Any] | list[str],
    case_input: Any,
    *,
    root: Path,
    out: Path,
    timeout: float = 15.0,
) -> dict[str, Any]:
    if callable(target):
        try:
            res = target(case_input)
            if isinstance(res, dict):
                return {"raised": False, "payload": res}
            return {"raised": False, "payload": {"return_value": res}}
        except Exception as exc:
            return {
                "raised": True,
                "payload": {"rejected": True, "error_class": type(exc).__name__, "error": str(exc)},
            }
    if isinstance(target, list):
        out.mkdir(parents=True, exist_ok=True)
        proc = execute(
            target,
            root,
            out,
            timeout=timeout,
            stdin=json.dumps(case_input, sort_keys=True, default=str),
        )
        if proc.get("timed_out") or proc.get("error") or proc.get("truncated"):
            return {"infra_error": True, "error": proc.get("error") or "runner_error"}
        stdout = (proc.get("stdout") or "").strip()
        if proc.get("code") != 0:
            return {"infra_error": True, "error": "runner_nonzero_exit"}
        try:
            parsed = loads_strict(stdout)
            if isinstance(parsed, dict):
                return {"raised": False, "payload": parsed}
            return {"raised": False, "payload": {"return_value": parsed}}
        except (ValueError, UnicodeDecodeError) as exc:
            return {"infra_error": True, "error": f"invalid_json:{exc}"}
    raise ValueError("Target must be callable or command argv list")


def verify_reference_independence(
    *,
    reference: Any = None,
    candidate: Any = None,
    reference_source: str | Path | None = None,
    candidate_source: str | Path | None = None,
    reference_argv: list[str] | None = None,
    candidate_argv: list[str] | None = None,
    reference_closure: dict[str, str] | list[str] | None = None,
    candidate_closure: dict[str, str] | list[str] | None = None,
    reference_digest: str | None = None,
    candidate_digest: str | None = None,
    root: Path | None = None,
    distinguishing_mutant: Callable[..., Any] | list[str] | None = None,
    mutant_cases: list[Any] | None = None,
    comparator: Callable[[Any, Any], bool] | None = None,
    require_mutant: bool = False,
    conservation_only: bool = False,
    self_calling: bool = False,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Check observable reference/candidate independence and optional distinguishing-mutant detection.

    Never claims absolute mathematical proof of semantic independence; reports bounded
    evidence via `independence_claim` ("observed_closure_and_mutant" or "observed_closure_only").
    """
    eff_root = (root or Path.cwd()).resolve()
    reasons: list[str] = []

    def _reject(reason_detail: str) -> dict[str, Any]:
        return {
            "status": "fail",
            "independent": False,
            "same_implementation": True,
            "reason": "same_implementation_rejected",
            "detail": reason_detail,
            "reasons": [*reasons, reason_detail],
            "mutant_distinguished": False,
            "independence_claim": "observed_closure_only",
            "absolute_independence_proved": False,
        }

    if conservation_only:
        return _reject("conservation_only_not_differential")
    if self_calling:
        return _reject("self_calling_reference")

    ref_argv = (
        reference_argv if reference_argv is not None else (reference if isinstance(reference, list) else None)
    )
    cand_argv = (
        candidate_argv if candidate_argv is not None else (candidate if isinstance(candidate, list) else None)
    )

    if callable(reference) and callable(candidate):
        ref_u = _unwrap_callable(reference)
        cand_u = _unwrap_callable(candidate)
        if reference is candidate or ref_u is cand_u:
            return _reject("identical_callable_object")
        ref_code = getattr(ref_u, "__code__", None)
        cand_code = getattr(cand_u, "__code__", None)
        if ref_code is not None and ref_code is cand_code:
            return _reject("identical_code_object")
        if ref_u in _closure_callables(cand_u) or cand_u in _closure_callables(ref_u):
            return _reject("cross_calling_reference_candidate")
        ref_del = _extract_direct_delegate(ref_u)
        cand_del = _extract_direct_delegate(cand_u)
        if ref_del is not None and (ref_del is cand_u or ref_del is cand_del):
            return _reject("shared_delegated_helper")
        if cand_del is not None and cand_del is ref_u:
            return _reject("shared_delegated_helper")
        ref_ast = _normalized_func_ast(ref_u)
        cand_ast = _normalized_func_ast(cand_u)
        if ref_ast is not None and cand_ast is not None and ref_ast == cand_ast:
            ref_cl = getattr(ref_u, "__closure__", None)
            cand_cl = getattr(cand_u, "__closure__", None)
            ref_defs = getattr(ref_u, "__defaults__", None)
            cand_defs = getattr(cand_u, "__defaults__", None)
            if ref_cl is None and cand_cl is None and ref_defs == cand_defs:
                return _reject("identical_callable_ast")

    if ref_argv is not None and cand_argv is not None:
        if _normalize_argv_paths(eff_root, ref_argv) == _normalize_argv_paths(eff_root, cand_argv):
            return _reject("identical_command_argv")
        ref_h = _hash_argv_scripts(eff_root, ref_argv)
        cand_h = _hash_argv_scripts(eff_root, cand_argv)
        if ref_h and cand_h and set(ref_h.values()) == set(cand_h.values()):
            return _reject("identical_command_script_digest")

    if reference_source is not None and candidate_source is not None:
        if isinstance(reference_source, Path) or (
            isinstance(reference_source, str) and (eff_root / reference_source).is_file()
        ):
            rp = (
                reference_source.resolve()
                if isinstance(reference_source, Path)
                else (eff_root / reference_source).resolve()
            )
            cp = (
                candidate_source.resolve()
                if isinstance(candidate_source, Path)
                else (eff_root / str(candidate_source)).resolve()
            )
            if rp == cp:
                return _reject("identical_source_path")
            if (
                rp.is_file()
                and cp.is_file()
                and hashlib.sha256(rp.read_bytes()).hexdigest() == hashlib.sha256(cp.read_bytes()).hexdigest()
            ):
                return _reject("identical_source_file_digest")
        elif isinstance(reference_source, str) and isinstance(candidate_source, str):
            if reference_source.strip() and reference_source.strip() == candidate_source.strip():
                return _reject("identical_source_text")

    if reference_closure is not None and candidate_closure is not None:
        from ..formal import hash_file_closure

        r_clos = (
            hash_file_closure(eff_root, reference_closure)["closure_sha256"]
            if isinstance(reference_closure, list)
            else reference_closure
        )
        c_clos = (
            hash_file_closure(eff_root, candidate_closure)["closure_sha256"]
            if isinstance(candidate_closure, list)
            else candidate_closure
        )
        if r_clos and c_clos and r_clos == c_clos:
            return _reject("identical_file_closure")

    if reference_digest and candidate_digest and reference_digest == candidate_digest:
        return _reject("identical_implementation_digest")

    mutant_distinguished = False
    mutant_witness: dict[str, Any] | None = None
    if distinguishing_mutant is not None:
        cases_to_run = list(mutant_cases or [])
        if not cases_to_run or reference is None:
            return {
                "status": "inconclusive",
                "independent": False,
                "same_implementation": False,
                "reason": "missing_mutant_cases_or_reference",
                "mutant_distinguished": False,
                "independence_claim": "observed_closure_only",
                "absolute_independence_proved": False,
            }
        with tempfile.TemporaryDirectory(prefix="indraloom-indep-mut-") as tmp_dir:
            tmp_out = Path(tmp_dir)
            for idx, m_case in enumerate(cases_to_run):
                case_in = (
                    m_case.get("input", m_case) if isinstance(m_case, dict) and "input" in m_case else m_case
                )
                r_res = _invoke_target(
                    reference, case_in, root=eff_root, out=tmp_out / f"r-{idx}", timeout=timeout
                )
                m_res = _invoke_target(
                    distinguishing_mutant, case_in, root=eff_root, out=tmp_out / f"m-{idx}", timeout=timeout
                )
                if r_res.get("infra_error") or m_res.get("infra_error"):
                    continue
                r_pay = r_res["payload"]
                m_pay = m_res["payload"]
                if comparator is not None:
                    diverged = not bool(comparator(r_pay, m_pay))
                else:
                    diverged = not _exact_values_equal(r_pay, m_pay)
                if diverged:
                    mutant_distinguished = True
                    mutant_witness = {
                        "case_index": idx,
                        "input": case_in,
                        "reference": r_pay,
                        "mutant": m_pay,
                    }
                    break
        if not mutant_distinguished:
            return {
                "status": "fail",
                "independent": False,
                "same_implementation": False,
                "reason": "distinguishing_mutant_survived",
                "mutant_distinguished": False,
                "independence_claim": "observed_closure_only",
                "absolute_independence_proved": False,
            }
        return {
            "status": "pass",
            "independent": True,
            "same_implementation": False,
            "reason": "independence_verified_by_closure_and_mutant",
            "mutant_distinguished": True,
            "mutant_witness": mutant_witness,
            "independence_claim": "observed_closure_and_mutant",
            "absolute_independence_proved": False,
        }

    if require_mutant:
        return {
            "status": "inconclusive",
            "independent": False,
            "same_implementation": False,
            "reason": "missing_distinguishing_mutant",
            "mutant_distinguished": False,
            "independence_claim": "observed_closure_only",
            "absolute_independence_proved": False,
        }

    return {
        "status": "pass",
        "independent": True,
        "same_implementation": False,
        "reason": "observed_closure_independent",
        "mutant_distinguished": False,
        "independence_claim": "observed_closure_only",
        "absolute_independence_proved": False,
    }
