"""Shared strict SDLC contracts, canonical ReviewPolicy, and versioned schema validation."""

from __future__ import annotations

import hashlib
import importlib.resources as il_resources
import json
from pathlib import Path
import re
from typing import Any

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

REVIEW_POLICY_SCHEMA = "indraloom.review_policy/v1"
TASK_BINDING_SCHEMA = "indraloom.task_binding/v1"
STAGE_RECEIPT_SCHEMA = "indraloom.checkpoint/v1"
EXECUTION_RECEIPT_SCHEMA = "indraloom.execution_receipt/v1"
WORK_ITEM_SCHEMA = "indraloom.work_item/v1"
COMPLETION_RECEIPT_SCHEMA = "indraloom.completion_receipt/v1"
RULE_PROVENANCE_SCHEMA = "indraloom.rule_provenance/v1"
BINDING_PLAN_SCHEMA = "indraloom.binding_plan/v1"
INTERACTION_MODEL_SCHEMA = "indraloom.interaction_model/v1"
EXCLUSION_RECORD_SCHEMA = "indraloom.exclusion_record/v1"

_SCHEMA_FILES: dict[str, str] = {
    "indraloom.task/v1": "task.schema.json",
    "indraloom.route/v1": "route.schema.json",
    "indraloom.question/v1": "question.schema.json",
    "indraloom.decision/v1": "decision.schema.json",
    STAGE_RECEIPT_SCHEMA: "checkpoint.schema.json",
    COMPLETION_RECEIPT_SCHEMA: "completion_receipt.schema.json",
    "indraloom.installation/v1": "installation.schema.json",
    REVIEW_POLICY_SCHEMA: "review_policy.schema.json",
    EXECUTION_RECEIPT_SCHEMA: "execution_receipt.schema.json",
    WORK_ITEM_SCHEMA: "work_item.schema.json",
    RULE_PROVENANCE_SCHEMA: "rule_provenance.schema.json",
    BINDING_PLAN_SCHEMA: "binding_plan.schema.json",
}

_ALLOWED_REVIEW_KEYS = frozenset(
    {
        "schema",
        "required",
        "independent",  # single legacy alias supported only via normalize_review_policy
        "independent_required",
        "min_reviewers",
        "human_approval_required",
        "require_diff_binding",
        "require_findings_disposition",
        "require_no_change_rationale",
        "reasons",
    }
)


def canon_digest(domain: str, obj: object) -> str:
    """Compute a domain-separated canonical SHA-256 hex digest."""
    if not isinstance(domain, str) or not domain.strip():
        raise ValueError("Digest domain must be a non-empty string")
    raw = json.dumps(
        {"domain": domain, "data": obj},
        sort_keys=True,
        allow_nan=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def load_packaged_schema(schema_name: str) -> dict[str, Any]:
    """Load a versioned JSON schema from packaged assets, falling back to repo schemas dir."""
    fname = _SCHEMA_FILES.get(schema_name)
    if not fname:
        raise ValueError(f"Unknown contract schema version: {schema_name!r}")
    pkg_traversable = il_resources.files("indraloom.assets.schemas.sdlc").joinpath(fname)
    if pkg_traversable.is_file():
        return json.loads(pkg_traversable.read_text(encoding="utf-8"))
    fallback = Path(__file__).resolve().parents[2] / "schemas" / "sdlc" / fname
    if fallback.is_file():
        return json.loads(fallback.read_text(encoding="utf-8"))
    raise FileNotFoundError(f"Schema asset missing for {schema_name!r}: {fname}")


def normalize_review_policy(raw: dict[str, Any] | None) -> dict[str, Any]:
    """Single canonical ReviewPolicy constructor & legacy 'independent' alias mapper.

    Rejects conflicting aliases ('independent' != 'independent_required'), unknown keys,
    wrong types, or unknown schema versions fail-closed.
    """
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError("ReviewPolicy must be a mapping")
    unknown = set(raw.keys()) - _ALLOWED_REVIEW_KEYS
    if unknown:
        raise ValueError(f"Unknown ReviewPolicy keys: {sorted(unknown)}")
    schema_val = raw.get("schema", REVIEW_POLICY_SCHEMA)
    if schema_val != REVIEW_POLICY_SCHEMA:
        raise ValueError(f"Unsupported ReviewPolicy schema: {schema_val!r}")

    has_new = "independent_required" in raw
    has_old = "independent" in raw
    if has_new and not isinstance(raw["independent_required"], bool):
        raise ValueError("ReviewPolicy.independent_required must be bool")
    if has_old and not isinstance(raw["independent"], bool):
        raise ValueError("ReviewPolicy.independent must be bool")
    if has_new and has_old and raw["independent_required"] != raw["independent"]:
        raise ValueError("Conflicting ReviewPolicy aliases: independent vs independent_required")

    indep = bool(raw["independent_required"]) if has_new else (bool(raw["independent"]) if has_old else False)
    req = raw.get("required", indep)
    if not isinstance(req, bool):
        raise ValueError("ReviewPolicy.required must be bool")
    if indep and not req:
        req = True

    min_rev_raw = raw.get("min_reviewers", 1 if indep else 0)
    if type(min_rev_raw) is not int or min_rev_raw < 0:
        raise ValueError("ReviewPolicy.min_reviewers must be non-negative int")
    if indep and min_rev_raw < 1:
        min_rev_raw = 1

    for bfield in (
        "human_approval_required",
        "require_diff_binding",
        "require_findings_disposition",
        "require_no_change_rationale",
    ):
        if bfield in raw and not isinstance(raw[bfield], bool):
            raise ValueError(f"ReviewPolicy.{bfield} must be bool")

    reasons = raw.get("reasons", [])
    if not isinstance(reasons, list) or not all(isinstance(r, str) for r in reasons):
        raise ValueError("ReviewPolicy.reasons must be a list of strings")

    return {
        "schema": REVIEW_POLICY_SCHEMA,
        "required": req,
        "independent_required": indep,
        "min_reviewers": min_rev_raw,
        "human_approval_required": bool(raw.get("human_approval_required", False)),
        "require_diff_binding": bool(raw.get("require_diff_binding", indep or req)),
        "require_findings_disposition": bool(raw.get("require_findings_disposition", indep or req)),
        "require_no_change_rationale": bool(raw.get("require_no_change_rationale", req)),
        "reasons": list(dict.fromkeys(reasons)),
    }


def _check_json_type(val: Any, spec: dict[str, Any], path: str) -> None:
    if "const" in spec and val != spec["const"]:
        raise ValueError(f"{path}: expected const {spec['const']!r}, got {val!r}")
    if "enum" in spec and val not in spec["enum"]:
        raise ValueError(f"{path}: expected one of {spec['enum']!r}, got {val!r}")
    expected = spec.get("type")
    if expected is None:
        return
    allowed = expected if isinstance(expected, list) else [expected]
    ok = False
    for t in allowed:
        if t == "null" and val is None:
            ok = True
        elif t == "boolean" and isinstance(val, bool):
            ok = True
        elif t == "integer" and type(val) is int:
            ok = True
        elif t == "number" and (type(val) in (int, float)):
            ok = True
        elif t == "string" and isinstance(val, str):
            ok = True
        elif t == "array" and isinstance(val, list):
            ok = True
        elif t == "object" and isinstance(val, dict):
            ok = True
    if not ok:
        raise ValueError(f"{path}: expected type {expected!r}, got {type(val).__name__}")
    if isinstance(val, str):
        if "minLength" in spec and len(val) < int(spec["minLength"]):
            raise ValueError(f"{path}: string shorter than minLength {spec['minLength']}")
        if "pattern" in spec and not re.fullmatch(str(spec["pattern"]), val):
            raise ValueError(f"{path}: string {val!r} failed pattern {spec['pattern']!r}")
    if type(val) is int and "minimum" in spec and val < int(spec["minimum"]):
        raise ValueError(f"{path}: integer {val} < minimum {spec['minimum']}")
    if isinstance(val, list) and isinstance(spec.get("items"), dict):
        for idx, item in enumerate(val):
            _check_json_type(item, spec["items"], f"{path}[{idx}]")
    if isinstance(val, dict):
        props = spec.get("properties", {})
        if spec.get("additionalProperties") is False:
            extra = set(val.keys()) - set(props.keys())
            if extra:
                raise ValueError(f"{path}: unexpected properties {sorted(extra)}")
        for req_k in spec.get("required", []):
            if req_k not in val:
                raise ValueError(f"{path}: missing required field {req_k!r}")
        for k, subspec in props.items():
            if k in val and isinstance(subspec, dict):
                _check_json_type(val[k], subspec, f"{path}.{k}")


def validate_contract(schema_name: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Strictly validate a contract object against its packaged versioned schema."""
    if not isinstance(payload, dict):
        raise ValueError(f"{schema_name}: payload must be a dict")
    if payload.get("schema") != schema_name:
        raise ValueError(f"Contract schema mismatch: expected {schema_name!r}, got {payload.get('schema')!r}")
    schema = load_packaged_schema(schema_name)
    _check_json_type(payload, schema, schema_name)
    return payload


def build_task_binding(task: dict[str, Any], *, requested_scope: str) -> dict[str, Any]:
    """Build canonical TaskBinding payload + binding digest."""
    body = {
        "schema": TASK_BINDING_SCHEMA,
        "repo_id": str(task["repo_id"]),
        "worktree_id": str(task["worktree_id"]),
        "task_id": str(task["task_id"]),
        "attempt": int(task["attempt"]),
        "intent_revision": int(task.get("intent_revision", 1)),
        "intent_digest": str(task["intent_digest"]),
        "base": task.get("base"),
        "target": str(task.get("target", "HEAD")),
        "policy_digest": str(task["policy_digest"]),
        "workflow_digest": str(task["workflow_digest"]),
        "context_digest": str(task["context_digest"]),
        "obligation_digest": task.get("obligation_digest"),
        "requested_scope": str(requested_scope),
    }
    return {**body, "binding_digest": canon_digest(TASK_BINDING_SCHEMA, body)}


def validate_task_binding(binding: dict[str, Any]) -> None:
    if not isinstance(binding, dict) or binding.get("schema") != TASK_BINDING_SCHEMA:
        raise ValueError("Invalid task binding schema")
    body = {k: v for k, v in binding.items() if k != "binding_digest"}
    if canon_digest(TASK_BINDING_SCHEMA, body) != binding.get("binding_digest"):
        raise ValueError("Task binding digest mismatch")


def build_execution_receipt(
    *,
    execution_id: str,
    task_id: str | None,
    check_id: str,
    kind: str,
    plan_digest: str,
    effective_interpreter: str | None,
    runtime_versions: dict[str, Any],
    lockfile_digest: str | None,
    checker: str,
    observed_scope: str,
    observed_budget: dict[str, Any] | None,
    sanitized_command: list[str],
    result: str,
    witness: dict[str, Any] | str | None,
    executed_at: str,
    log_digests: dict[str, Any],
) -> dict[str, Any]:
    body = {
        "schema": EXECUTION_RECEIPT_SCHEMA,
        "execution_id": execution_id,
        "task_id": task_id,
        "check_id": check_id,
        "kind": kind,
        "plan_digest": plan_digest,
        "effective_interpreter": effective_interpreter,
        "runtime_versions": runtime_versions,
        "lockfile_digest": lockfile_digest,
        "checker": checker,
        "observed_scope": observed_scope,
        "observed_budget": observed_budget,
        "sanitized_command": list(sanitized_command),
        "result": result,
        "witness": witness,
        "executed_at": executed_at,
        "log_digests": log_digests,
    }
    rec = {**body, "receipt_digest": canon_digest(EXECUTION_RECEIPT_SCHEMA, body)}
    return validate_contract(EXECUTION_RECEIPT_SCHEMA, rec)


def validate_execution_receipt(receipt: dict[str, Any]) -> dict[str, Any]:
    validate_contract(EXECUTION_RECEIPT_SCHEMA, receipt)
    body = {k: v for k, v in receipt.items() if k != "receipt_digest"}
    if canon_digest(EXECUTION_RECEIPT_SCHEMA, body) != receipt["receipt_digest"]:
        raise ValueError("execution_receipt digest mismatch")
    return receipt


def build_work_item(
    *,
    work_item_id: str,
    task_id: str,
    attempt: int,
    reason_code: str,
    failure_fingerprint: str | None,
    source: str,
    blocker: str,
    stage: str | None,
    required_authority: str,
    next_action: str,
    command: str | None,
    exit_criteria: list[str],
    budget: dict[str, Any],
    unlocks_count: int = 0,
    priority: int = 0,
    failure_classification: str | None = None,
    evidence: dict[str, Any] | None = None,
    required_permissions: list[str] | None = None,
    targeted_command: str | None = None,
    check_id: str | None = None,
    active_lease: dict[str, Any] | None = None,
) -> dict[str, Any]:
    item: dict[str, Any] = {
        "schema": WORK_ITEM_SCHEMA,
        "work_item_id": work_item_id,
        "task_id": task_id,
        "attempt": int(attempt),
        "reason_code": reason_code,
        "failure_fingerprint": failure_fingerprint,
        "source": source,
        "blocker": blocker,
        "stage": stage,
        "required_authority": required_authority,
        "next_action": next_action,
        "command": command,
        "exit_criteria": list(exit_criteria),
        "budget": dict(budget),
        "unlocks_count": int(unlocks_count),
        "priority": int(priority),
    }
    if failure_classification is not None:
        item["failure_classification"] = failure_classification
    if evidence is not None:
        item["evidence"] = dict(evidence)
    if required_permissions is not None:
        item["required_permissions"] = list(required_permissions)
    if targeted_command is not None:
        item["targeted_command"] = targeted_command
    if check_id is not None:
        item["check_id"] = check_id
    if active_lease is not None:
        item["active_lease"] = dict(active_lease)
    return validate_contract(WORK_ITEM_SCHEMA, item)


def build_rule_provenance_table(
    *, task_id: str, recorded_at: str, rules: list[dict[str, Any]]
) -> dict[str, Any]:
    seen_rules: set[str] = set()
    cleaned: list[dict[str, Any]] = []
    for entry in rules:
        if not isinstance(entry, dict):
            raise ValueError("Rule provenance entry must be a dict")
        rname = str(entry.get("rule", "")).strip()
        if not rname or rname in seen_rules:
            raise ValueError(f"Duplicate or empty rule name: {rname!r}")
        seen_rules.add(rname)
        cleaned.append(
            {
                "rule": rname,
                "source": str(entry.get("source", "")),
                "authority": str(entry.get("authority", "")),
                "status": str(entry.get("status", "")),
                "high_impact": bool(entry.get("high_impact", False)),
                "question_ref": entry.get("question_ref"),
                "decision_ref": entry.get("decision_ref"),
            }
        )
    body = {
        "schema": RULE_PROVENANCE_SCHEMA,
        "task_id": task_id,
        "recorded_at": recorded_at,
        "rules": cleaned,
    }
    rec = {**body, "table_digest": canon_digest(RULE_PROVENANCE_SCHEMA, body)}
    return validate_contract(RULE_PROVENANCE_SCHEMA, rec)


_VALID_EXCLUSION_REASON_KINDS = frozenset(
    {
        "unreachable_precondition",
        "distinct_key",
        "disjoint_keys",
        "disjoint_authorities",
        "formal_proof_non_interference",
        "mutually_exclusive_guard",
        "rule_authorized_non_conflict",
    }
)

_FORBIDDEN_EXCLUSION_FRAGMENTS = (
    "too slow",
    "too_slow",
    "missing tool",
    "missing_tool",
    "no tool",
    "weak model",
    "weak_model",
    "out of time",
    "out_of_time",
    "budget",
    "skip",
    "ignored",
    "chưa cài",
    "quá lâu",
    "model yếu",
)

_INTERACTION_MODEL_SCHEMA_SPEC: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["schema", "actions", "interactions", "sequences", "rules", "model_digest"],
    "properties": {
        "schema": {"const": INTERACTION_MODEL_SCHEMA},
        "actions": {"type": "array"},
        "interactions": {"type": "array"},
        "sequences": {"type": "array"},
        "rules": {"type": "array"},
        "model_digest": {"type": "string", "pattern": r"^[0-9a-f]{64}$"},
    },
}

_EXCLUSION_RECORD_SCHEMA_SPEC: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": [
        "schema",
        "interaction_id",
        "reason_kind",
        "assumptions",
        "evidence_ref",
        "decided_by",
        "reopen_conditions",
        "model_digest",
        "status",
        "exclusion_digest",
    ],
    "properties": {
        "schema": {"const": EXCLUSION_RECORD_SCHEMA},
        "interaction_id": {"type": "string", "minLength": 1},
        "reason_kind": {"type": "string", "enum": sorted(_VALID_EXCLUSION_REASON_KINDS)},
        "assumptions": {"type": "array", "items": {"type": "string", "minLength": 1}},
        "evidence_ref": {"type": "string", "minLength": 1},
        "decided_by": {"type": "string", "minLength": 1},
        "reopen_conditions": {"type": "array", "items": {"type": "string", "minLength": 1}},
        "model_digest": {"type": "string", "minLength": 1},
        "rationale": {"type": ["string", "null"]},
        "status": {"type": "string", "enum": ["active", "reopened"]},
        "reopen_reasons": {"type": "array", "items": {"type": "string", "minLength": 1}},
        "exclusion_digest": {"type": "string", "pattern": r"^[0-9a-f]{64}$"},
    },
}


def build_interaction_model(
    *,
    actions: list[dict[str, Any]],
    interactions: list[dict[str, Any]],
    sequences: list[dict[str, Any]] | None = None,
    rules: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build and validate a canonical interaction_model contract with digest."""
    if not isinstance(actions, list) or not isinstance(interactions, list):
        raise ValueError("interaction_model requires list actions and list interactions")
    body = {
        "schema": INTERACTION_MODEL_SCHEMA,
        "actions": list(actions),
        "interactions": list(interactions),
        "sequences": list(sequences or []),
        "rules": list(rules or []),
    }
    rec = {**body, "model_digest": canon_digest(INTERACTION_MODEL_SCHEMA, body)}
    return validate_interaction_model(rec)


def validate_interaction_model(payload: dict[str, Any]) -> dict[str, Any]:
    """Validate an interaction_model contract payload and its canonical digest."""
    if not isinstance(payload, dict):
        raise ValueError("interaction_model payload must be a dict")
    _check_json_type(payload, _INTERACTION_MODEL_SCHEMA_SPEC, INTERACTION_MODEL_SCHEMA)
    body = {k: v for k, v in payload.items() if k != "model_digest"}
    if canon_digest(INTERACTION_MODEL_SCHEMA, body) != payload["model_digest"]:
        raise ValueError("interaction_model digest mismatch")
    return payload


def _assert_grounded_exclusion_fields(
    *,
    interaction_id: str,
    reason_kind: str,
    assumptions: list[str],
    evidence_ref: str,
    decided_by: str,
    reopen_conditions: list[str],
    model_digest: str,
    rationale: str | None = None,
) -> None:
    if not isinstance(interaction_id, str) or not interaction_id.strip():
        raise ValueError("exclusion_record requires nonblank interaction_id")
    if not isinstance(reason_kind, str) or not reason_kind.strip():
        raise ValueError("exclusion_record requires nonblank reason_kind")
    low_kind = reason_kind.strip().lower()
    low_rat = (rationale or "").strip().lower()
    for bad in _FORBIDDEN_EXCLUSION_FRAGMENTS:
        if bad in low_kind or bad in low_rat:
            raise ValueError(f"Ungrounded exclusion reason rejected: {reason_kind!r}")
    if low_kind not in _VALID_EXCLUSION_REASON_KINDS:
        raise ValueError(
            f"Unsupported exclusion reason_kind {reason_kind!r}; expected one of {sorted(_VALID_EXCLUSION_REASON_KINDS)}"
        )
    if (
        not isinstance(assumptions, list)
        or not assumptions
        or not all(isinstance(a, str) and a.strip() for a in assumptions)
    ):
        raise ValueError("exclusion_record requires non-empty list of nonblank assumptions")
    if not isinstance(evidence_ref, str) or not evidence_ref.strip():
        raise ValueError("exclusion_record requires nonblank evidence_ref")
    if not isinstance(decided_by, str) or not decided_by.strip():
        raise ValueError("exclusion_record requires nonblank decided_by")
    if (
        not isinstance(reopen_conditions, list)
        or not reopen_conditions
        or not all(isinstance(c, str) and c.strip() for c in reopen_conditions)
    ):
        raise ValueError("exclusion_record requires non-empty list of nonblank reopen_conditions")
    if not isinstance(model_digest, str) or not model_digest.strip():
        raise ValueError("exclusion_record requires nonblank model_digest")


def build_exclusion_record(
    *,
    interaction_id: str,
    reason_kind: str,
    assumptions: list[str],
    evidence_ref: str,
    decided_by: str,
    reopen_conditions: list[str],
    model_digest: str,
    rationale: str | None = None,
    status: str = "active",
) -> dict[str, Any]:
    """Build and validate a grounded interaction exclusion_record contract."""
    _assert_grounded_exclusion_fields(
        interaction_id=interaction_id,
        reason_kind=reason_kind,
        assumptions=assumptions,
        evidence_ref=evidence_ref,
        decided_by=decided_by,
        reopen_conditions=reopen_conditions,
        model_digest=model_digest,
        rationale=rationale,
    )
    body: dict[str, Any] = {
        "schema": EXCLUSION_RECORD_SCHEMA,
        "interaction_id": interaction_id.strip(),
        "reason_kind": reason_kind.strip(),
        "assumptions": [a.strip() for a in assumptions],
        "evidence_ref": evidence_ref.strip(),
        "decided_by": decided_by.strip(),
        "reopen_conditions": [c.strip() for c in reopen_conditions],
        "model_digest": model_digest.strip(),
        "status": status,
    }
    if rationale is not None:
        body["rationale"] = rationale.strip()
    rec = {**body, "exclusion_digest": canon_digest(EXCLUSION_RECORD_SCHEMA, body)}
    return validate_exclusion_record(rec)


def validate_exclusion_record(payload: dict[str, Any]) -> dict[str, Any]:
    """Validate an exclusion_record contract payload and its canonical digest."""
    if not isinstance(payload, dict):
        raise ValueError("exclusion_record payload must be a dict")
    _check_json_type(payload, _EXCLUSION_RECORD_SCHEMA_SPEC, EXCLUSION_RECORD_SCHEMA)
    _assert_grounded_exclusion_fields(
        interaction_id=payload["interaction_id"],
        reason_kind=payload["reason_kind"],
        assumptions=payload["assumptions"],
        evidence_ref=payload["evidence_ref"],
        decided_by=payload["decided_by"],
        reopen_conditions=payload["reopen_conditions"],
        model_digest=payload["model_digest"],
        rationale=payload.get("rationale"),
    )
    body = {k: v for k, v in payload.items() if k not in ("exclusion_digest", "reopen_reasons")}
    if canon_digest(EXCLUSION_RECORD_SCHEMA, body) != payload["exclusion_digest"]:
        raise ValueError("exclusion_record digest mismatch")
    return payload
