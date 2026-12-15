"""Invariant content lifecycle, externalized approval records, and semantic surface diff."""

from __future__ import annotations

import copy
from contextlib import contextmanager
from datetime import datetime, timezone
import os
from pathlib import Path
import re

from ..governance import sign_record_payload, verify_record_signature
from .records import SCHEMA_VERSION, dumps_strict, loads_strict, record_digest, validate_record


def _find_repo_root_for_dir(directory: Path) -> Path | None:
    cur = directory.resolve()
    for cand in (cur, *cur.parents):
        if (cand / ".git").exists() or (cand / "indraloom.toml").is_file():
            return cand
    return None


@contextmanager
def _lifecycle_dir_lock(directory: Path, *, root: Path | None = None):
    from ..storage import _canon_digest, external_roots, is_external_runtime, resolve_write_target

    directory.mkdir(parents=True, exist_ok=True)
    eff_root = root.resolve() if root is not None else _find_repo_root_for_dir(directory)
    if eff_root is not None and is_external_runtime(eff_root):
        lock_path = resolve_write_target(
            eff_root,
            category="state",
            rel_path=f"locks/lifecycle-{_canon_digest('indraloom.lifecycle_lock', str(directory.resolve()))[:16]}.lock",
            write_class="internal",
        )
        lock_path.parent.mkdir(parents=True, exist_ok=True)
    elif os.environ.get("INDRALOOM_STORAGE_MODE", "").strip().lower() in ("external", "local-files"):
        ext_state = external_roots()["state"]
        dir_res = directory.resolve()
        if ext_state.exists() and dir_res.is_relative_to(ext_state.resolve()):
            lock_path = directory / ".lifecycle.lock"
        else:
            lock_path = (
                ext_state
                / "locks"
                / f"lifecycle-{_canon_digest('indraloom.lifecycle_lock', str(dir_res))[:16]}.lock"
            )
            lock_path.parent.mkdir(parents=True, exist_ok=True)
    else:
        lock_path = directory / ".lifecycle.lock"
    if lock_path.is_symlink():
        raise ValueError(f"Refusing symlink lock file: {lock_path}")
    with lock_path.open("a+b") as lock_file:
        try:
            import fcntl

            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
        except ImportError:
            pass
        try:
            yield
        finally:
            try:
                import fcntl

                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
            except ImportError:
                pass


def _write_exclusive(path: Path, text: str) -> None:
    if path.is_symlink():
        raise ValueError(f"Refusing symlink output: {path}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(path, flags, 0o644)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def max_existing_revision(directory: Path, inv_id: str) -> int:
    """Return the highest stored revision integer for `inv_id` inside `directory`."""
    if not directory.is_dir():
        return 0
    best = 0
    prefix = f"{inv_id}--r"
    for entry in directory.iterdir():
        if entry.is_symlink() or not entry.is_file() or entry.suffix != ".json":
            continue
        if entry.name.startswith(prefix):
            tail = entry.name[len(prefix) :].split(".", 1)[0]
            if tail.isdigit():
                best = max(best, int(tail))
        try:
            rec = loads_strict(entry.read_bytes())
        except Exception:
            continue
        if isinstance(rec, dict):
            if rec.get("type") == "invariant" and rec.get("id") == inv_id:
                rev = rec.get("revision")
                if type(rev) is int and rev > best:
                    best = rev
            elif rec.get("type") == "review" and isinstance(rec.get("links"), list):
                for lnk in rec["links"]:
                    if isinstance(lnk, dict) and lnk.get("target_id") == inv_id:
                        trev = lnk.get("target_revision")
                        if type(trev) is int and trev > best:
                            best = trev
    return best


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
    allocate_revision: bool = True,
    publish_invariant: bool = False,
    root: Path | None = None,
) -> tuple[dict, dict]:
    """Approve a reviewed invariant and atomically emit an append-only external review approval record."""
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

    def _build_pair(allocated_rev: int | None = None) -> tuple[dict, dict]:
        approved = _transition(norm, "approved")
        if allocated_rev is not None and allocated_rev > approved["revision"]:
            approved["revision"] = allocated_rev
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
        return approved, approval

    if approvals_dir is None:
        return _build_pair()

    with _lifecycle_dir_lock(approvals_dir, root=root):
        existing_max = max_existing_revision(approvals_dir, norm["id"])
        target_rev = (
            max(norm["revision"] + 1, existing_max + 1) if allocate_revision else norm["revision"] + 1
        )
        approved, approval = _build_pair(target_rev)
        app_path = approvals_dir / f"{approved['id']}--r{approved['revision']}.approval.json"
        inv_path = approvals_dir / f"{approved['id']}--r{approved['revision']}.invariant.json"
        if app_path.exists() or (publish_invariant and inv_path.exists()):
            raise ValueError(
                f"Revision already exists for {approved['id']}@r{approved['revision']}; overwrite forbidden"
            )
        if publish_invariant:
            _write_exclusive(inv_path, dumps_strict(approved, indent=2))
            try:
                _write_exclusive(app_path, dumps_strict(approval, indent=2))
            except BaseException:
                inv_path.unlink(missing_ok=True)
                raise
        else:
            _write_exclusive(app_path, dumps_strict(approval, indent=2))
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
    trust_policy: dict | None = None,
) -> dict:
    """Verify external approval digest, revision binding, authority/signature trust policy, and expiry."""
    inv_norm = validate_record(invariant)
    app_norm = validate_record(approval)
    if app_norm["type"] != "review":
        raise ValueError("Approval record must have type='review'")
    inv_state = inv_norm.get("body", {}).get("state")
    if inv_state in ("superseded", "retired", "rejected"):
        raise ValueError(f"Invariant revision is not active (state={inv_state!r})")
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

    # Verify strict link to exact (id, revision, target_digest)
    gov_links = [
        lnk
        for lnk in app_norm.get("links", [])
        if lnk.get("edge") == "governed_by" and lnk.get("target_id") == inv_norm["id"]
    ]
    if not gov_links:
        raise ValueError("Approval missing governed_by link to invariant")
    matching_rev_link = next(
        (lnk for lnk in gov_links if lnk.get("target_revision") == inv_norm["revision"]), None
    )
    if matching_rev_link is None:
        raise ValueError(f"Approval target_revision mismatch for {inv_norm['id']}@r{inv_norm['revision']}")
    if (
        matching_rev_link.get("target_digest") is not None
        and matching_rev_link.get("target_digest") != expected_dig
    ):
        raise ValueError("Approval target_digest mismatch")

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

    tp = trust_policy or {}
    revoked_ids = set(tp.get("revoked_ids") or [])
    revoked_digests = set(tp.get("revoked_digests") or [])
    if inv_norm["id"] in revoked_ids or app_norm["id"] in revoked_ids:
        raise ValueError(f"Approval or invariant revoked by policy: {inv_norm['id']}")
    if (
        expected_dig in revoked_digests
        or record_digest(app_norm) in revoked_digests
        or body.get("subject_digest") in revoked_digests
    ):
        raise ValueError("Approval digest revoked by trust policy")

    allowed_auths = tp.get("allowed_authorities") or []
    if allowed_auths and body.get("authority") not in allowed_auths:
        raise ValueError(f"Untrusted approval authority: {body.get('authority')!r}")
    allowed_apps = tp.get("allowed_approvers") or []
    if allowed_apps and approver_clean not in allowed_apps:
        raise ValueError(f"Unauthorized approver identity: {approver_clean!r}")

    require_sig = bool(tp.get("require_signature", False))
    sig = app_norm.get("signature")
    if require_sig and not isinstance(sig, dict):
        raise ValueError("Trusted approval requires cryptographic signature under trust_policy")

    trusted_key_envs = tp.get("trusted_key_envs") or []
    effective_key_env = key_env
    if isinstance(sig, dict):
        sig_env = sig.get("key_env")
        if trusted_key_envs and sig_env not in trusted_key_envs:
            raise ValueError(f"Untrusted signing key_env: {sig_env!r}")
        if effective_key_env is None and isinstance(sig_env, str) and sig_env.strip():
            effective_key_env = sig_env
        verify_record_signature(body, sig, key_env=effective_key_env)
        trust_level = "trusted_signed"
    elif effective_key_env is not None:
        verify_record_signature(body, sig, key_env=effective_key_env)
        trust_level = "trusted_signed"
    else:
        trust_level = "local_unauthenticated"

    return {
        "status": "valid",
        "invariant_id": inv_norm["id"],
        "revision": inv_norm["revision"],
        "digest": expected_dig,
        "approver": approver,
        "authority": body.get("authority"),
        "trust_level": trust_level,
    }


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
