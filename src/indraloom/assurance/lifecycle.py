"""Invariant content lifecycle, externalized approval records, and semantic surface diff."""

from __future__ import annotations

import copy
from datetime import datetime, timezone
from pathlib import Path
import re

from ..governance import sign_record_payload, verify_record_signature
from .records import SCHEMA_VERSION, dumps_strict, loads_strict, record_digest, validate_record

CONTENT_STATES = ("proposed", "reviewed", "approved", "superseded", "retired", "rejected")
ASSURANCE_STATES = (
    "unassessed",
    "formalized",
    "challenged",
    "checked",
    "aligned",
    "active",
    "stale",
    "refuted",
    "blocked",
)

_ALLOWED_TRANSITIONS = {
    "proposed": {"reviewed", "rejected"},
    "reviewed": {"approved", "rejected", "proposed"},
    "approved": {"superseded", "retired"},
    "superseded": {"retired"},
    "retired": set(),
    "rejected": {"proposed"},
}

_SEMANTIC_FIELDS = (
    "predicate_ref",
    "assumptions",
    "scope",
    "excludes",
    "variables",
    "transitions",
    "domain",
    "bound",
    "observer_capabilities",
    "temporal_scope",
    "api_surface",
    "category",
    "severity",
)
_PROOF_ONLY_FIELDS = ("proof_ref", "proof_sha256", "solver_version")


def _norm_expr(text: object) -> str:
    return re.sub(r"\s+", " ", str(text or "").strip().lower())


def _is_tautological_assumption(inv: dict) -> bool:
    pred = _norm_expr(inv["body"].get("predicate_ref", ""))
    if not pred:
        return False
    for assump in inv["body"].get("assumptions", []):
        if _norm_expr(assump) == pred:
            return True
    return False


def _transition(inv: dict, target_state: str, *, bump_revision: bool = True) -> dict:
    cur = validate_record(inv)
    if cur["type"] != "invariant":
        raise ValueError("Lifecycle transition requires an invariant record")
    cur_state = cur["body"].get("state", "proposed")
    if cur_state not in CONTENT_STATES:
        raise ValueError(f"Unknown current lifecycle state: {cur_state!r}")
    if target_state not in _ALLOWED_TRANSITIONS[cur_state]:
        raise ValueError(f"Forbidden invariant state transition: {cur_state} -> {target_state}")
    nxt = copy.deepcopy(cur)
    nxt.pop("digest", None)
    nxt["body"]["state"] = target_state
    if bump_revision:
        nxt["revision"] = cur["revision"] + 1
        nxt["links"] = [
            *nxt["links"],
            {
                "edge": "supersedes",
                "target_id": cur["id"],
                "target_revision": cur["revision"],
                "target_digest": record_digest(cur),
            },
        ]
    return nxt


def submit_candidate(inv: dict) -> dict:
    """Re-submit a rejected or fresh candidate invariant into proposed state."""
    norm = validate_record(inv)
    if norm["body"].get("state", "proposed") == "rejected":
        return _transition(norm, "proposed")
    out = copy.deepcopy(norm)
    out["body"].setdefault("state", "proposed")
    out["body"].setdefault("assurance_state", "unassessed")
    return out


def review_candidate(inv: dict, *, reviewer: str, note: str = "") -> dict:
    if not isinstance(reviewer, str) or not reviewer.strip():
        raise ValueError("Expected nonblank reviewer")
    nxt = _transition(inv, "reviewed")
    nxt["body"]["reviewer"] = reviewer
    if note:
        nxt["body"]["review_note"] = note
    return nxt


def reject_candidate(inv: dict, *, reviewer: str, reason: str) -> dict:
    if not isinstance(reviewer, str) or not reviewer.strip():
        raise ValueError("Expected nonblank reviewer")
    if not isinstance(reason, str) or not reason.strip():
        raise ValueError("Rejection requires a nonblank reason")
    nxt = _transition(inv, "rejected")
    nxt["body"]["reviewer"] = reviewer
    nxt["body"]["rejection_reason"] = reason
    return nxt


def set_assurance_state(inv: dict, assurance_state: str, *, reason: str = "") -> dict:
    if assurance_state not in ASSURANCE_STATES:
        raise ValueError(f"Unsupported assurance state: {assurance_state!r}")
    nxt = copy.deepcopy(validate_record(inv))
    nxt.pop("digest", None)
    nxt["body"]["assurance_state"] = assurance_state
    if reason:
        nxt["body"]["assurance_reason"] = reason
    return nxt


def approve_invariant(
    inv: dict,
    *,
    approver: str,
    authority: str,
    reason: str,
    expiry: str,
    approvals_dir: Path | None = None,
    key_env: str | None = None,
) -> tuple[dict, dict]:
    """Approve a reviewed invariant and emit an external review approval record."""
    if not isinstance(approver, str) or not approver.strip():
        raise ValueError("Approval requires nonblank approver")
    if not isinstance(authority, str) or not authority.strip():
        raise ValueError("Approval requires nonblank authority")
    if not isinstance(reason, str) or not reason.strip():
        raise ValueError("Approval requires nonblank reason")
    datetime.fromisoformat(expiry.replace("Z", "+00:00"))

    norm = validate_record(inv)
    app_norm = approver.strip()
    if app_norm != approver:
        raise ValueError(f"Approver identity must not have leading/trailing whitespace: {approver!r}")
    if (
        str(norm["producer"]["name"]).strip() == app_norm
        or str(norm["body"].get("author", "")).strip() == app_norm
    ):
        raise ValueError(f"Self-approval is forbidden ({approver!r})")
    if _is_tautological_assumption(norm):
        raise ValueError(
            "Refusing approval: invariant assumption tautologically assumes conclusion predicate"
        )

    approved = _transition(norm, "approved")
    approved["body"]["approver"] = approver
    inv_digest = record_digest(approved)
    approved["digest"] = inv_digest

    approval_body = {
        "subject_digest": inv_digest,
        "decision": "approved",
        "reason": reason,
        "approver": approver,
        "authority": authority,
        "issue": f"approve:{approved['id']}@{approved['revision']}",
        "expiry": expiry,
        "semantic_digest": record_digest(
            {
                **approved,
                "body": {
                    k: approved["body"].get(k)
                    for k in (
                        "category",
                        "severity",
                        "variables",
                        "transitions",
                        "predicate_ref",
                        "assumptions",
                        "scope",
                        "excludes",
                        "harm",
                        "owner",
                    )
                },
            }
        ),
    }
    approval = {
        "schema": SCHEMA_VERSION,
        "type": "review",
        "id": f"REV-{approved['id']}-r{approved['revision']}",
        "revision": 1,
        "subject": approved["subject"],
        "producer": {"name": f"reviewer:{approver}", "version": "2.0.0"},
        "source_refs": list(approved["source_refs"]),
        "body": approval_body,
        "links": [
            {
                "edge": "governed_by",
                "target_id": approved["id"],
                "target_revision": approved["revision"],
                "target_digest": inv_digest,
            }
        ],
    }
    if key_env is not None:
        approval["signature"] = sign_record_payload(approval_body, key_env)
    approval["digest"] = record_digest(approval)

    if approvals_dir is not None:
        approvals_dir.mkdir(parents=True, exist_ok=True)
        out_path = approvals_dir / f"{approved['id']}--r{approved['revision']}.approval.json"
        if out_path.is_symlink():
            raise ValueError(f"Refusing symlink approval output: {out_path}")
        out_path.write_text(dumps_strict(approval, indent=2), encoding="utf-8")

    return approved, approval


def supersede_invariant(old_approved: dict, new_approved_candidate: dict, *, reason: str) -> dict:
    if not reason.strip():
        raise ValueError("Superseding requires a reason")
    _transition(old_approved, "superseded")
    nxt = copy.deepcopy(validate_record(new_approved_candidate))
    nxt.pop("digest", None)
    nxt["body"]["supersede_reason"] = reason
    nxt["links"] = [
        *nxt["links"],
        {
            "edge": "supersedes",
            "target_id": old_approved["id"],
            "target_revision": old_approved["revision"],
            "target_digest": record_digest(old_approved),
        },
    ]
    return nxt


def expire_invariant(inv: dict, *, reason: str) -> dict:
    if not reason.strip():
        raise ValueError("Expiry requires a reason")
    nxt = _transition(inv, "retired")
    nxt["body"]["retired_reason"] = reason
    return set_assurance_state(nxt, "stale", reason=reason)


def verify_approval(
    invariant: dict,
    approval: dict,
    *,
    now_utc: str | None = None,
    key_env: str | None = None,
) -> dict:
    """Verify an external approval matches the invariant digest, has not expired, and is not self-approved."""
    inv_norm = validate_record(invariant)
    app_norm = validate_record(approval)
    if app_norm["type"] != "review":
        raise ValueError("Approval record must have type='review'")
    body = app_norm["body"]
    if body.get("decision") != "approved":
        raise ValueError("Approval decision is not 'approved'")
    approver = body.get("approver", "")
    if not isinstance(approver, str) or not approver.strip() or approver.strip() != approver:
        raise ValueError(f"Invalid approver identity: {approver!r}")
    approver_clean = approver.strip()
    if (
        str(inv_norm["producer"]["name"]).strip() == approver_clean
        or str(inv_norm["body"].get("author", "")).strip() == approver_clean
    ):
        raise ValueError(f"Self-approval detected: {approver!r}")

    expected_dig = record_digest(inv_norm)
    if body.get("subject_digest") != expected_dig:
        raise ValueError("Approval subject_digest does not match invariant digest")

    expiry_raw = body.get("expiry")
    if not isinstance(expiry_raw, str) or not expiry_raw.strip():
        raise ValueError("Approval missing expiry timestamp")
    exp_dt = datetime.fromisoformat(expiry_raw.replace("Z", "+00:00"))
    now_dt = (
        datetime.fromisoformat(now_utc.replace("Z", "+00:00"))
        if now_utc is not None
        else datetime.now(timezone.utc)
    )
    if now_dt >= exp_dt:
        raise ValueError("Approval expired")

    if key_env is not None or "signature" in app_norm:
        verify_record_signature(body, app_norm.get("signature"), key_env=key_env)

    return {"status": "valid", "invariant_id": inv_norm["id"], "digest": expected_dig, "approver": approver}


def load_external_approval(path: Path) -> dict:
    resolved = path.resolve(strict=True)
    if path.is_symlink() or not resolved.is_file():
        raise ValueError(f"Invalid external approval path: {path}")
    return validate_record(loads_strict(resolved.read_bytes()))


def diff_semantic_surface(old_inv: dict, new_inv: dict) -> dict:
    """Detect whether changes alter invariant semantics (re-approval required) vs proof-only changes."""
    old_b = validate_record(old_inv)["body"]
    new_b = validate_record(new_inv)["body"]
    changed_surfaces: list[str] = []
    for field in _SEMANTIC_FIELDS:
        if old_b.get(field) != new_b.get(field):
            changed_surfaces.append(field)

    proof_changed = any(old_b.get(field) != new_b.get(field) for field in _PROOF_ONLY_FIELDS)
    tautology = _is_tautological_assumption(new_inv)
    requires_reapproval = bool(changed_surfaces) or tautology
    return {
        "changed_surfaces": changed_surfaces,
        "tautological_assumption": tautology,
        "requires_reapproval": requires_reapproval,
        "proof_only_change": proof_changed and not requires_reapproval,
        "invalidates_proof_evidence": proof_changed or requires_reapproval,
    }
