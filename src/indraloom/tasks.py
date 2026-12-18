"""S01 Task Session & Append-Only Event Log (indraloom.task/v1)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
from typing import Any

from .assurance.trace import redact_text
from .config import load as load_config
from .core import _inputs, digest as core_digest
from .router import override_route, reclassify_task, route_task
from .storage import (
    _canon_digest,
    active_enforcement_mode,
    atomic_write_json,
    external_config_file,
    external_roots,
    is_external_runtime,
    locked_dir,
    resolve_repo_identity,
    runtime_subdir,
)
from .workflow import workflow as run_workflow

TASK_SCHEMA = "indraloom.task/v1"
TASK_EVENT_SCHEMA = "indraloom.task_event/v1"

ACTIVE_TASK_STATUSES = frozenset(
    {"planned", "active", "awaiting_user", "blocked", "repair_required", "ready_to_finish", "paused"}
)
VALID_TASK_STATUSES = frozenset(
    {
        "planned",
        "active",
        "awaiting_user",
        "blocked",
        "repair_required",
        "ready_to_finish",
        "completed",
        "cancelled",
        "paused",
    }
)
_TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_RAW_CHAT_KEYS = frozenset(
    {"raw_chat", "chat_log", "chat_history", "full_transcript", "messages", "conversation_log"}
)
_EXTRA_SECRET_PATTERNS = (
    re.compile(r"(?i)Authorization\s*:\s*(?:Bearer|Basic|Token)\s+\S+"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
)


class RevisionConflictError(ValueError):
    """Raised when append_task_event expected_revision does not match current task revision."""


class TaskDisambiguationError(ValueError):
    """Raised when multiple active tasks exist and no explicit task_id was provided."""


def _validate_task_id(task_id: str) -> str:
    if not isinstance(task_id, str) or not _TASK_ID_RE.fullmatch(task_id) or ".." in task_id:
        raise ValueError(f"Invalid task_id: {task_id!r}")
    return task_id


def _now_utc(now_utc: datetime | None = None) -> datetime:
    if now_utc is None:
        return datetime.now(timezone.utc)
    if now_utc.tzinfo is None:
        return now_utc.replace(tzinfo=timezone.utc)
    return now_utc.astimezone(timezone.utc)


def _fmt_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_utc(raw: str) -> datetime:
    dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _git_branch(root: Path) -> str | None:
    if not (root / ".git").exists():
        return None
    try:
        proc = subprocess.run(
            ["git", "--no-optional-locks", "symbolic-ref", "--short", "HEAD"],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=10,
        )
        if proc.returncode == 0:
            out = proc.stdout.strip()
            return out or None
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def redact_task_payload(payload: Any, *, sentinels: list[str] | None = None) -> Any:
    """Redact secrets, PII (emails/tokens), and strip raw chat logs from persisted task payloads."""
    if isinstance(payload, str):
        out = redact_text(payload, sentinels=sentinels)
        for pat in _EXTRA_SECRET_PATTERNS:
            out = pat.sub("[REDACTED]", out)
        return out
    if isinstance(payload, (bool, int, float, type(None))):
        return payload
    if isinstance(payload, list):
        return [redact_task_payload(item, sentinels=sentinels) for item in payload]
    if isinstance(payload, dict):
        cleaned: dict[str, Any] = {}
        for k, v in payload.items():
            key_str = redact_task_payload(str(k), sentinels=sentinels)
            if str(k).lower() in _RAW_CHAT_KEYS:
                cleaned[key_str] = "[OMITTED_RAW_CHAT]"
            else:
                cleaned[key_str] = redact_task_payload(v, sentinels=sentinels)
        return cleaned
    return redact_task_payload(str(payload), sentinels=sentinels)


def _tasks_root(root: Path, *, create: bool = False) -> Path:
    state_dir = runtime_subdir(Path(root).resolve(), "state", create=create)
    base = state_dir / "tasks"
    if create:
        base.mkdir(parents=True, exist_ok=True)
    return base


def _task_dir(root: Path, task_id: str, *, create: bool = False) -> Path:
    _validate_task_id(task_id)
    base = _tasks_root(root, create=create)
    tdir = base / task_id
    if create:
        tdir.mkdir(parents=True, exist_ok=True)
    return tdir


def _safe_stage_filename(stage: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "__", stage)


def _read_events_unlocked(task_dir: Path) -> list[dict[str, Any]]:
    events_path = task_dir / "events.jsonl"
    if events_path.is_symlink():
        raise ValueError(f"Refusing symlink task event log: {events_path}")
    if not events_path.is_file():
        return []
    try:
        raw = events_path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"corrupted_event_log: invalid UTF-8 in {events_path}: {exc}") from exc
    events: list[dict[str, Any]] = []
    lines = raw.splitlines()
    for idx, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            ev = json.loads(line)
        except ValueError as exc:
            raise ValueError(
                f"corrupted_event_log: malformed JSON at line {idx} in {events_path}: {exc}"
            ) from exc
        if (
            not isinstance(ev, dict)
            or ev.get("schema") != TASK_EVENT_SCHEMA
            or not isinstance(ev.get("event_type"), str)
            or "revision_after" not in ev
        ):
            raise ValueError(f"corrupted_event_log: malformed task event at line {idx} in {events_path}")
        events.append(ev)
    return events


def _append_event_line_unlocked(task_dir: Path, event: dict[str, Any]) -> None:
    events_path = task_dir / "events.jsonl"
    if events_path.is_symlink():
        raise ValueError(f"Refusing symlink task event log: {events_path}")
    line_bytes = (json.dumps(event, sort_keys=True, allow_nan=False, separators=(",", ":")) + "\n").encode(
        "utf-8"
    )
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
    fd = os.open(events_path, flags, 0o600)
    try:
        view = memoryview(line_bytes)
        written = 0
        while written < len(line_bytes):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("Short write appending to events.jsonl")
            written += n
        os.fsync(fd)
    finally:
        os.close(fd)


def _apply_event(state: dict[str, Any] | None, ev: dict[str, Any]) -> dict[str, Any]:
    etype = ev["event_type"]
    payload = ev.get("payload") or {}
    rev = int(ev["revision_after"])

    if etype == "task_created":
        snap = dict(payload["initial_snapshot"])
        snap["revision"] = rev
        snap["updated_at"] = ev["timestamp"]
        return snap

    if state is None:
        raise ValueError(f"Cannot apply {etype!r} without initial task_created event")

    snap = json.loads(json.dumps(state, allow_nan=False))
    snap["revision"] = rev
    snap["updated_at"] = ev["timestamp"]

    if etype in ("status_changed", "task_paused", "task_resumed", "task_cancelled"):
        new_status = payload["status"]
        if new_status not in VALID_TASK_STATUSES:
            raise ValueError(f"Invalid task status: {new_status!r}")
        snap["status"] = new_status
        if "reason" in payload and payload["reason"]:
            snap["status_reason"] = payload["reason"]
    elif etype in ("route_reclassified", "route_overridden"):
        new_route = payload["route"]
        snap["route"] = new_route
        snap["risk"] = new_route["risk"]
        snap["required_stages"] = list(new_route["required_stages"])
        snap["workflow_digest"] = _canon_digest("indraloom.workflow.v1", new_route["stages"])
        if new_route.get("context_digest"):
            snap["context_digest"] = new_route["context_digest"]
        if "obligation_digest" in new_route:
            snap["obligation_digest"] = new_route["obligation_digest"]
        stage_states = dict(snap.get("stage_states", {}))
        for st in new_route["stages"]:
            stage_states.setdefault(st["id"], {"status": "pending"})
        snap["stage_states"] = stage_states
    elif etype == "lease_acquired":
        lease = dict(payload["lease"])
        leases = dict(snap.get("leases", {}))
        leases[lease["stage"]] = lease
        snap["leases"] = leases
    elif etype == "lease_released":
        stage = payload["stage"]
        leases = dict(snap.get("leases", {}))
        if stage in leases:
            leases[stage] = {
                **leases[stage],
                "status": payload.get("outcome", "released"),
                "released_at": ev["timestamp"],
            }
        snap["leases"] = leases
    elif etype == "task_rebound":
        snap["repo_id"] = payload["repo_id"]
        snap["worktree_id"] = payload["worktree_id"]
        snap["branch"] = payload.get("branch")
        snap["head"] = payload.get("head")
        snap["target"] = payload.get("target") or snap["target"]
        stale = list(
            dict.fromkeys(
                list(snap.get("stale_checkpoints", [])) + list(payload.get("invalidated_stages", []))
            )
        )
        snap["stale_checkpoints"] = stale
        stage_states = dict(snap.get("stage_states", {}))
        for sid in payload.get("invalidated_stages", []):
            if sid in stage_states:
                stage_states[sid] = {**stage_states[sid], "status": "stale"}
        snap["stage_states"] = stage_states
        snap["rebind_required"] = False
    elif etype == "attempt_bumped":
        snap["attempt"] = int(payload["attempt"])
        snap["workflow_instance_id"] = payload["workflow_instance_id"]
        snap["intent"] = payload["intent"]
        snap["explicit_requirements"] = payload.get("explicit_requirements", [])
        snap["intent_revision"] = int(payload["intent_revision"])
        snap["intent_digest"] = payload["intent_digest"]
        if "base" in payload:
            snap["base"] = payload["base"]
        if "route" in payload and isinstance(payload["route"], dict):
            new_route = payload["route"]
            snap["route"] = new_route
            snap["risk"] = new_route["risk"]
            snap["required_stages"] = list(new_route["required_stages"])
            snap["workflow_digest"] = _canon_digest("indraloom.workflow.v1", new_route["stages"])
            snap["context_digest"] = new_route["context_digest"]
            snap["obligation_digest"] = new_route.get("obligation_digest")
        inv_rec = list(snap.get("invalidated_receipts", []))
        if payload.get("invalidated_receipt"):
            inv_rec.append(payload["invalidated_receipt"])
        if snap.get("completion_receipt_id") and snap["completion_receipt_id"] not in inv_rec:
            inv_rec.append(snap["completion_receipt_id"])
        snap["invalidated_receipts"] = inv_rec
        snap["completion_receipt_id"] = None
        snap["completion_receipt_ref"] = None
        snap["completion_receipt_digest"] = None
        snap["completed_subject_digest"] = None
        stale = list(
            dict.fromkeys(
                list(snap.get("stale_checkpoints", [])) + list(payload.get("invalidated_stages", []))
            )
        )
        snap["stale_checkpoints"] = stale
        stage_states = {st["id"]: {"status": "pending"} for st in snap["route"]["stages"]}
        snap["stage_states"] = stage_states
        snap["blocked_nodes"] = []
        snap["status"] = "active"
    elif etype == "question_raised":
        q_id = payload["question_id"]
        q_refs = list(snap.get("question_refs", []))
        if q_id not in q_refs:
            q_refs.append(q_id)
        snap["question_refs"] = q_refs
        blocked = list(snap.get("blocked_nodes", []))
        for bnode in payload.get("blocked_nodes", []):
            entry = {"stage": bnode, "reason": "decision_required", "ref": q_id}
            if entry not in blocked:
                blocked.append(entry)
        snap["blocked_nodes"] = blocked
        if payload.get("new_status") in VALID_TASK_STATUSES:
            snap["status"] = payload["new_status"]
    elif etype == "decision_recorded":
        d_id = payload["decision_id"]
        d_refs = list(snap.get("decision_refs", []))
        if d_id not in d_refs:
            d_refs.append(d_id)
        snap["decision_refs"] = d_refs
        q_id = payload.get("question_id")
        if payload.get("unblock_question") and q_id:
            snap["blocked_nodes"] = [b for b in snap.get("blocked_nodes", []) if b.get("ref") != q_id]
        inv_stages = list(payload.get("invalidated_stages", []))
        if inv_stages:
            stale = list(dict.fromkeys(list(snap.get("stale_checkpoints", [])) + inv_stages))
            snap["stale_checkpoints"] = stale
            stage_states = dict(snap.get("stage_states", {}))
            for sid in inv_stages:
                if sid in stage_states:
                    stage_states[sid] = {**stage_states[sid], "status": "stale"}
            snap["stage_states"] = stage_states
        if payload.get("invalidated_receipts"):
            inv_rec = list(snap.get("invalidated_receipts", []))
            inv_rec.extend(payload["invalidated_receipts"])
            if snap.get("completion_receipt_id"):
                inv_rec.append(snap["completion_receipt_id"])
                snap["completion_receipt_id"] = None
                snap["completion_receipt_ref"] = None
                snap["completion_receipt_digest"] = None
                snap["completed_subject_digest"] = None
            snap["invalidated_receipts"] = inv_rec
        if payload.get("new_status") in VALID_TASK_STATUSES:
            snap["status"] = payload["new_status"]
        elif payload.get("invalidated_receipts") and snap.get("status") == "completed":
            snap["status"] = "active"
    elif etype == "checkpoint_recorded":
        cp_id = payload["checkpoint_id"]
        stage = payload["stage"]
        cp_refs = list(snap.get("checkpoint_refs", []))
        if cp_id not in cp_refs:
            cp_refs.append(cp_id)
        snap["checkpoint_refs"] = cp_refs
        stage_states = dict(snap.get("stage_states", {}))
        stage_states[stage] = {
            "status": "completed",
            "checkpoint_id": cp_id,
            "artifact": payload.get("artifact"),
            "sha256": payload.get("sha256"),
        }
        snap["stage_states"] = stage_states
        snap["stale_checkpoints"] = [s for s in snap.get("stale_checkpoints", []) if s != stage]
        if stage in (snap.get("review_blockers") or {}):
            snap["review_blockers"] = {k: v for k, v in snap["review_blockers"].items() if k != stage}
    elif etype == "delegation_recorded":
        snap["delegations"] = [*snap.get("delegations", []), dict(payload["delegation"])]
    elif etype == "delegation_revoked":
        revoked = set(payload.get("delegation_ids") or [])
        snap["delegations"] = [
            {**d, "status": "revoked", "revoked_at": ev["timestamp"]}
            if d.get("delegation_id") in revoked
            else d
            for d in snap.get("delegations", [])
        ]
    elif etype == "review_findings_blocked":
        blockers = dict(snap.get("review_blockers") or {})
        blockers[payload["stage"]] = {
            "findings": list(payload.get("findings") or []),
            "reviewers": list(payload.get("reviewers") or []),
            "recorded_at": ev["timestamp"],
        }
        snap["review_blockers"] = blockers
    elif etype in ("invariant_discovered", "checkpoints_invalidated"):
        discovered = etype == "invariant_discovered"
        if discovered:
            snap["discovered_plan_digest"] = payload["plan_digest"]
            if payload.get("state_digest"):
                snap["discovered_state_digest"] = payload["state_digest"]
        inv_stages = list(payload.get("invalidated_stages" if discovered else "stages", []))
        stale = list(dict.fromkeys(list(snap.get("stale_checkpoints", [])) + inv_stages))
        snap["stale_checkpoints"] = stale
        stage_states = dict(snap.get("stage_states", {}))
        for sid in inv_stages:
            if sid in stage_states:
                stage_states[sid] = {**stage_states[sid], "status": "stale"}
        snap["stage_states"] = stage_states
        if discovered or payload.get("invalidated_receipts"):
            inv_rec = list(snap.get("invalidated_receipts", []))
            inv_rec.extend(payload.get("invalidated_receipts", []))
            if snap.get("completion_receipt_id"):
                inv_rec.append(snap["completion_receipt_id"])
                snap["completion_receipt_id"] = None
                snap["completion_receipt_ref"] = None
                snap["completion_receipt_digest"] = None
                snap["completed_subject_digest"] = None
            snap["invalidated_receipts"] = inv_rec
            if snap.get("status") == "completed":
                snap["status"] = "active"
    elif etype == "rule_provenance_recorded":
        table = payload.get("table")
        if isinstance(table, dict):
            snap["rule_provenance_digest"] = table.get("table_digest")
        snap["rule_provenance_demo_mode"] = bool(payload.get("demo_mode", False))
    elif etype == "verification_recorded":
        ver_rec = dict(payload.get("verification") or payload)
        runs = list(snap.get("verification_runs", []))
        runs.append(ver_rec)
        snap["verification_runs"] = runs
        snap["last_verification"] = ver_rec
        cur_status = snap.get("status")
        ver_status = ver_rec.get("status")
        all_checks_passed = bool(ver_rec.get("all_checks_passed", False))
        has_blocking = bool(snap.get("blocked_nodes"))
        budget_state = dict(snap.get("repair_budget_state") or {})
        is_repair_escalated = cur_status == "blocked" and bool(budget_state.get("escalated"))
        if (
            cur_status not in ("awaiting_user", "cancelled", "paused", "completed")
            and not has_blocking
            and not is_repair_escalated
        ):
            if ver_status == "fail":
                snap["status"] = "repair_required"
            elif ver_status == "pass" or (ver_status == "inconclusive" and all_checks_passed):
                if cur_status == "repair_required":
                    snap["status"] = "active"
    elif etype == "repair_attempt_recorded":
        att_rec = dict(payload.get("repair_attempt") or payload)
        attempt_id = str(att_rec.get("attempt_id") or f"rep-{ev.get('seq') or ev.get('revision_after')}")
        att_rec["attempt_id"] = attempt_id
        phase = str(att_rec.get("phase") or att_rec.get("status") or "attempted")
        work_item_id = att_rec.get("work_item_id")
        counts_toward_budget = bool(att_rec.get("counts_toward_budget", True))

        hist = list(snap.get("repair_history", []))
        hist.append(att_rec)
        snap["repair_history"] = hist

        budget_state = dict(snap.get("repair_budget_state") or {})
        consumed_ids = list(budget_state.get("consumed_attempt_ids") or [])
        should_count = counts_toward_budget and attempt_id not in consumed_ids
        if should_count:
            consumed_ids.append(attempt_id)
        budget_state["consumed_attempt_ids"] = consumed_ids
        if should_count:
            budget_state["total_attempts"] = int(budget_state.get("total_attempts", 0)) + 1

        ev_ts = str(att_rec.get("recorded_at") or ev.get("timestamp") or "")
        prev_max_ts = budget_state.get("max_observed_event_ts")
        if ev_ts:
            if not prev_max_ts or _parse_utc(ev_ts) > _parse_utc(str(prev_max_ts)):
                budget_state["max_observed_event_ts"] = ev_ts
            else:
                budget_state["max_observed_event_ts"] = prev_max_ts
            if not budget_state.get("first_repair_started_at") and (
                should_count or phase in ("started", "attempted")
            ):
                budget_state["first_repair_started_at"] = ev_ts

        try:
            cost_val = max(0.0, float(att_rec.get("cost") or 0.0))
        except (TypeError, ValueError):
            cost_val = 0.0
        try:
            dur_val = max(0.0, float(att_rec.get("duration_seconds") or 0.0))
        except (TypeError, ValueError):
            dur_val = 0.0
        budget_state["total_cost"] = round(float(budget_state.get("total_cost", 0.0)) + cost_val, 6)
        budget_state["total_duration_seconds"] = round(
            float(budget_state.get("total_duration_seconds", 0.0)) + dur_val, 6
        )

        if att_rec.get("pre_input_digest"):
            budget_state["last_input_digest"] = att_rec.get("pre_input_digest")
        if att_rec.get("pre_env_digest"):
            budget_state["last_env_digest"] = att_rec.get("pre_env_digest")
        if att_rec.get("post_input_digest"):
            budget_state["last_post_input_digest"] = att_rec.get("post_input_digest")
        if att_rec.get("post_env_digest"):
            budget_state["last_post_env_digest"] = att_rec.get("post_env_digest")
        budget_state["last_attempt_id"] = attempt_id

        leases = dict(snap.get("repair_leases") or {})
        if phase == "started":
            lease_entry = {
                "attempt_id": attempt_id,
                "work_item_id": work_item_id,
                "actor": str(att_rec.get("actor") or ev.get("actor") or "agent"),
                "failure_fingerprint": att_rec.get("failure_fingerprint"),
                "retry_key": att_rec.get("retry_key"),
                "error_kind": att_rec.get("error_kind"),
                "check_id": att_rec.get("check_id"),
                "stage": att_rec.get("stage"),
                "started_at": ev_ts or ev.get("timestamp"),
                "expires_at": att_rec.get("lease_expires_at"),
                "pre_input_digest": att_rec.get("pre_input_digest"),
                "pre_env_digest": att_rec.get("pre_env_digest"),
            }
            if isinstance(work_item_id, str) and work_item_id:
                leases[work_item_id] = lease_entry
            budget_state["active_attempt"] = lease_entry
        elif phase in ("completed", "resolved", "failed", "abandoned", "escalated") or att_rec.get(
            "release_lease"
        ):
            if isinstance(work_item_id, str) and work_item_id:
                cur_lease = leases.get(work_item_id)
                if (
                    cur_lease is None
                    or cur_lease.get("attempt_id") == attempt_id
                    or att_rec.get("release_lease")
                ):
                    leases.pop(work_item_id, None)
            active_att = budget_state.get("active_attempt")
            if isinstance(active_att, dict) and (
                active_att.get("attempt_id") == attempt_id or att_rec.get("release_lease")
            ):
                budget_state["active_attempt"] = None
            if att_rec.get("release_lease") and not work_item_id:
                leases = {
                    k: v
                    for k, v in leases.items()
                    if isinstance(v, dict) and v.get("attempt_id") != attempt_id
                }
        snap["repair_leases"] = leases

        if att_rec.get("escalated"):
            budget_state["escalated"] = True
            budget_state["escalated_reason"] = att_rec.get("blocked_reason") or "repair_budget_exhausted"

        attempts_map = dict(snap.get("repair_attempts", {}))
        fp = att_rec.get("failure_fingerprint")
        if isinstance(fp, str) and fp:
            prev = dict(attempts_map.get(fp) or {})
            prev_cost = float(prev.get("total_cost", 0.0) or 0.0)
            prev_dur = float(prev.get("total_duration_seconds", 0.0) or 0.0)
            update_rkey = should_count or phase in ("started", "attempted", "blocked")
            attempts_map[fp] = {
                "failure_fingerprint": fp,
                "count": int(prev.get("count", 0)) + (1 if should_count else 0),
                "last_attempt_id": attempt_id,
                "last_retry_key": att_rec.get("retry_key") if update_rkey else prev.get("last_retry_key"),
                "last_error_kind": att_rec.get("error_kind"),
                "last_status": att_rec.get("status"),
                "last_attempt_at": ev_ts or ev["timestamp"],
                "first_attempt_at": prev.get("first_attempt_at") or ev_ts or ev["timestamp"],
                "total_cost": round(prev_cost + cost_val, 6),
                "total_duration_seconds": round(prev_dur + dur_val, 6),
                "pre_input_digest": att_rec.get("pre_input_digest") or prev.get("pre_input_digest"),
                "pre_env_digest": att_rec.get("pre_env_digest") or prev.get("pre_env_digest"),
                "post_input_digest": att_rec.get("post_input_digest") or prev.get("post_input_digest"),
                "post_env_digest": att_rec.get("post_env_digest") or prev.get("post_env_digest"),
                "blocked_reason": att_rec.get("blocked_reason"),
                "escalated": bool(prev.get("escalated", False) or att_rec.get("escalated", False)),
            }
        snap["repair_attempts"] = attempts_map
        snap["repair_budget_state"] = budget_state
        new_status = payload.get("new_status")
        is_already_escalated = snap.get("status") == "blocked" and bool(budget_state.get("escalated"))
        if (
            new_status in VALID_TASK_STATUSES
            and snap.get("status") not in ("awaiting_user", "cancelled", "paused", "completed")
            and not snap.get("blocked_nodes")
            and (not is_already_escalated or new_status == "blocked")
        ):
            snap["status"] = new_status
    elif etype == "task_completed":
        snap["status"] = "completed"
        snap["completion_receipt_id"] = payload.get("receipt_id")
        snap["completion_receipt_ref"] = payload.get("receipt_ref")
        snap["completion_receipt_digest"] = payload.get("receipt_digest")
        snap["completed_subject_digest"] = payload.get("subject_digest")
        if payload.get("issuer"):
            snap["completion_issuer"] = payload.get("issuer")
    return snap


def _project_from_events(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Deterministically reconstruct snapshot, questions, decisions, rule provenance, and checkpoints from events."""
    if not events:
        raise ValueError("Task has no committed events")
    state: dict[str, Any] | None = None
    expected_rev = 1
    questions_by_id: dict[str, dict[str, Any]] = {}
    decisions_by_id: dict[str, dict[str, Any]] = {}
    rule_provenance: dict[str, Any] | None = None
    rule_provenance_demo_mode = False
    checkpoints_by_stage: dict[str, dict[str, Any]] = {}
    saw_question_event = False
    saw_decision_event = False

    for ev in events:
        if int(ev.get("revision_after", 0)) != expected_rev:
            raise ValueError(
                f"corrupted_event_log: expected revision {expected_rev}, got {ev.get('revision_after')}"
            )
        state = _apply_event(state, ev)
        expected_rev += 1
        etype = ev["event_type"]
        payload = ev.get("payload") or {}
        if etype == "question_raised":
            saw_question_event = True
            q_obj = payload.get("question")
            if isinstance(q_obj, dict) and q_obj.get("question_id"):
                questions_by_id[str(q_obj["question_id"])] = json.loads(json.dumps(q_obj, allow_nan=False))
        elif etype == "decision_recorded":
            saw_decision_event = True
            for sup_id in payload.get("superseded_decision_ids") or []:
                if sup_id in decisions_by_id:
                    decisions_by_id[sup_id]["validity"] = "superseded"
            dec_obj = payload.get("decision")
            if isinstance(dec_obj, dict) and dec_obj.get("decision_id"):
                decisions_by_id[str(dec_obj["decision_id"])] = json.loads(
                    json.dumps(dec_obj, allow_nan=False)
                )
            qid = payload.get("question_id")
            q_state = payload.get("question_state")
            if isinstance(qid, str) and qid in questions_by_id and isinstance(q_state, dict):
                q_cur = dict(questions_by_id[qid])
                if "status" in q_state:
                    q_cur["status"] = q_state["status"]
                if "remaining_unknowns" in q_state:
                    q_cur["remaining_unknowns"] = list(q_state["remaining_unknowns"])
                if "answered_parts" in q_state:
                    q_cur["answered_parts"] = dict(q_state["answered_parts"])
                questions_by_id[qid] = q_cur
        elif etype == "rule_provenance_recorded":
            tbl = payload.get("table")
            if isinstance(tbl, dict):
                rule_provenance = json.loads(json.dumps(tbl, allow_nan=False))
                rule_provenance_demo_mode = bool(payload.get("demo_mode", False))
        elif etype == "checkpoint_recorded":
            cp_rec = payload.get("checkpoint")
            st_id = payload.get("stage")
            if isinstance(cp_rec, dict) and isinstance(st_id, str) and st_id:
                checkpoints_by_stage[st_id] = json.loads(json.dumps(cp_rec, allow_nan=False))

    assert state is not None
    return {
        "snapshot": state,
        "questions": list(questions_by_id.values()),
        "decisions": list(decisions_by_id.values()),
        "rule_provenance": rule_provenance,
        "rule_provenance_demo_mode": rule_provenance_demo_mode,
        "checkpoints": checkpoints_by_stage,
        "saw_question_event": saw_question_event,
        "saw_decision_event": saw_decision_event,
    }


def _rebuild_projections_unlocked(task_dir: Path) -> dict[str, Any]:
    """Rebuild snapshot/questions/decisions/rule_provenance/checkpoint files atomically from events.jsonl."""
    events = _read_events_unlocked(task_dir)
    if not events:
        raise ValueError(f"Task has no event log in {task_dir}")
    proj = _project_from_events(events)
    atomic_write_json(task_dir / "snapshot.json", proj["snapshot"])
    if proj["saw_question_event"]:
        atomic_write_json(task_dir / "questions.json", proj["questions"])
    if proj["saw_decision_event"]:
        atomic_write_json(task_dir / "decisions.json", proj["decisions"])
    if proj["rule_provenance"] is not None:
        atomic_write_json(task_dir / "rule_provenance.json", proj["rule_provenance"])
    if proj["checkpoints"]:
        cp_dir = task_dir / "checkpoints"
        cp_dir.mkdir(parents=True, exist_ok=True)
        for sid, cp_rec in proj["checkpoints"].items():
            atomic_write_json(cp_dir / f"{_safe_stage_filename(sid)}.json", cp_rec)
    return proj


def _replay_events_unlocked(task_dir: Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    events = _read_events_unlocked(task_dir)
    if not events:
        raise ValueError(f"Task has no event log in {task_dir}")
    proj = _project_from_events(events)
    return proj["snapshot"], events


def _append_event_unlocked(
    task_dir: Path,
    *,
    task_id: str,
    event_type: str,
    actor: str,
    authority: str = "user",
    payload: dict[str, Any] | None = None,
    reason: str = "",
    expected_revision: int | None = None,
    request_id: str | None = None,
    request_payload_digest: str | None = None,
    now_utc: datetime | None = None,
) -> tuple[dict[str, Any], dict[str, Any], bool]:
    """Append event inside an already-locked task_dir and rebuild projections atomically."""
    events = _read_events_unlocked(task_dir)
    current_state: dict[str, Any] | None = None
    if events:
        current_state, _ = _replay_events_unlocked(task_dir)

    red_payload = redact_task_payload(payload or {})
    eff_in_digest = request_payload_digest or _canon_digest(
        "indraloom.task_event.in.v1", {"event_type": event_type, "payload": red_payload}
    )

    if request_id is not None:
        for ev in events:
            if ev.get("request_id") == request_id:
                if ev.get("event_type") != event_type or ev.get("input_digest") != eff_in_digest:
                    raise ValueError(
                        f"request_id_conflict: request_id {request_id!r} already committed with different payload"
                    )
                if expected_revision is not None and int(ev["revision_before"]) != expected_revision:
                    raise RevisionConflictError(
                        f"Revision conflict on request_id {request_id!r}: expected {expected_revision}, "
                        f"recorded {ev['revision_before']}"
                    )
                proj = _rebuild_projections_unlocked(task_dir)
                return proj["snapshot"], ev, True

    cur_rev = current_state["revision"] if current_state is not None else 0
    if expected_revision is not None and cur_rev != expected_revision:
        raise RevisionConflictError(
            f"Revision conflict for task {task_id!r}: expected {expected_revision}, current {cur_rev}"
        )

    red_reason = redact_task_payload(reason or "")
    red_actor = redact_task_payload(str(actor))
    next_rev = cur_rev + 1
    ts = _fmt_utc(_now_utc(now_utc))
    event_core = {
        "schema": TASK_EVENT_SCHEMA,
        "event_id": f"tev-{next_rev:06d}",
        "task_id": task_id,
        "event_type": event_type,
        "timestamp": ts,
        "actor": red_actor,
        "authority": authority,
        "request_id": request_id,
        "revision_before": cur_rev,
        "revision_after": next_rev,
        "input_digest": eff_in_digest,
        "reason": red_reason,
        "payload": red_payload,
    }
    next_state = _apply_event(current_state, event_core)
    event_full = {
        **event_core,
        "output_digest": _canon_digest("indraloom.task_event.out.v1", next_state),
    }
    _append_event_line_unlocked(task_dir, event_full)
    proj = _rebuild_projections_unlocked(task_dir)
    return proj["snapshot"], event_full, False


def _policy_digest(root: Path, policy: dict[str, Any] | None) -> str:
    if isinstance(policy, dict) and "version" in policy:
        return core_digest(policy)
    if (root / "indraloom.toml").is_file() or external_config_file(root).is_file():
        try:
            return core_digest(load_config(root))
        except ValueError:
            pass
    return _canon_digest("indraloom.policy.default.v1", {"mode": active_enforcement_mode(root)})


def _sync_workflows_started(root: Path, task_id: str, workflow_names: list[str]) -> None:
    for wf_name in workflow_names:
        run_workflow(root, "start", wf_name, task_id=task_id)


def intent_requirements(intent: str) -> list[dict[str, str]]:
    """Pin separate requested deliverables before the agent can summarize them away."""
    from .assurance.discover import decompose_intent_rules

    # Split additive requests without splitting conjunctions in a guard or a formula.
    text = re.sub(
        r"(?i)\s+(?:and|và)\s+(?=(?:also\s+)?(?:implement|add|support|create|provide|build|thêm|triển khai|hỗ trợ)\b)",
        "\n",
        intent,
    )
    clauses = [r for r in decompose_intent_rules(text)["rules"] if r["classification"] == "explicit"]
    result = []
    for r in clauses:
        behavior = r["accepted_behavior"] or r["origin_span"]["text"]
        if len(clauses) == 1 and not re.search(r"(?i)\b(?:must|shall|phải)\b|\w+\(\)", behavior):
            continue  # single simple change is already covered by the task-level check
        result.append({"id": "REQ-" + r["rule_digest"][:12], "text": behavior})
    return result


def create_task(
    root: Path,
    *,
    intent: str,
    task_id: str | None = None,
    source: str = "cli",
    actor: str = "user",
    base: str | None = None,
    deliverable: str | None = None,
    agent_hints: dict[str, Any] | None = None,
    policy: dict[str, Any] | None = None,
    changed_override: list[str] | None = None,
    status: str = "active",
    request_id: str | None = None,
    sentinels: list[str] | None = None,
) -> dict[str, Any]:
    """Create a task session atomically with its append-only event log and task-scoped workflow state."""
    if status not in ("planned", "active"):
        raise ValueError(f"Initial task status must be 'planned' or 'active', got {status!r}")
    if not isinstance(intent, str) or not intent.strip():
        raise ValueError("intent must be a nonblank string")

    root_res = Path(root).resolve()
    red_intent = redact_task_payload(intent.strip(), sentinels=sentinels)
    ident = resolve_repo_identity(root_res)
    branch = _git_branch(root_res)

    create_req_digest = _canon_digest(
        "indraloom.create_task.in.v1",
        {
            "intent": red_intent,
            "base": base,
            "deliverable": deliverable,
            "status": status,
            "changed_override": sorted(changed_override) if changed_override is not None else None,
        },
    )

    if task_id is None:
        if request_id is not None:
            troot = _tasks_root(root_res)
            if troot.is_dir():
                for cand_dir in sorted(troot.iterdir()):
                    ev_file = cand_dir / "events.jsonl"
                    if cand_dir.is_dir() and not cand_dir.is_symlink() and ev_file.is_file():
                        with locked_dir(cand_dir):
                            evs = _read_events_unlocked(cand_dir)
                            if evs and evs[0].get("request_id") == request_id:
                                existing_snap, _ = _replay_events_unlocked(cand_dir)
                                recorded_dig = evs[0].get("payload", {}).get("request_payload_digest")
                                if recorded_dig is not None:
                                    if recorded_dig != create_req_digest:
                                        raise ValueError(
                                            f"request_id_conflict: request_id {request_id!r} already committed with different payload"
                                        )
                                elif (
                                    existing_snap.get("intent_digest")
                                    != hashlib.sha256(red_intent.encode("utf-8")).hexdigest()
                                ):
                                    raise ValueError(
                                        f"request_id_conflict: request_id {request_id!r} already committed with different intent"
                                    )
                                proj = _rebuild_projections_unlocked(cand_dir)
                                return proj["snapshot"]
        seed = {
            "repo_id": ident["repo_id"],
            "worktree_id": ident["worktree_id"],
            "intent": red_intent,
            "ts": datetime.now(timezone.utc).isoformat(),
        }
        task_id = "task-" + _canon_digest("indraloom.task_id.v1", seed)[:12]
    else:
        _validate_task_id(task_id)

    route = route_task(
        root_res,
        intent=red_intent,
        base=base,
        deliverable=deliverable,
        agent_hints=agent_hints,
        policy=policy,
        changed_override=changed_override,
        task_id=task_id,
    )

    if route["risk"] == "read_only" and route["deliverable"] == "answer_only":
        mode = "read_only"
    else:
        mode = active_enforcement_mode(root_res)
        if isinstance(policy, dict) and policy.get("enforcement") in (
            "advisory",
            "local-enforce",
            "team-enforce",
        ):
            enf_rank = {"advisory": 0, "local-enforce": 1, "team-enforce": 2}
            if enf_rank[policy["enforcement"]] > enf_rank[mode]:
                mode = policy["enforcement"]

    raw_inputs = dict(_inputs(root_res))
    baseline_inputs = {k: v for k, v in raw_inputs.items() if not k.startswith(".indraloom/")}
    inputs_digest = core_digest(raw_inputs)
    target_ref = ident["head"] or f"snapshot:{inputs_digest[:16]}"
    pol_digest = _policy_digest(root_res, policy)
    ctx_digest = route["context_digest"]
    if not re.fullmatch(r"[0-9a-f]{64}", str(ctx_digest)):
        ctx_digest = _canon_digest("indraloom.ctx.v1", {"ctx": ctx_digest})
    wf_digest = _canon_digest("indraloom.workflow.v1", route["stages"])
    intent_digest = hashlib.sha256(red_intent.encode("utf-8")).hexdigest()

    initial_snapshot: dict[str, Any] = {
        "schema": TASK_SCHEMA,
        "task_id": task_id,
        "repo_id": ident["repo_id"],
        "worktree_id": ident["worktree_id"],
        "branch": branch,
        "head": ident["head"],
        "baseline_head": ident["head"],
        "baseline_inputs": baseline_inputs,
        "baseline_inputs_digest": core_digest(baseline_inputs),
        "intent": red_intent,
        "explicit_requirements": intent_requirements(red_intent),
        "intent_revision": 1,
        "intent_digest": intent_digest,
        "source": redact_task_payload(str(source), sentinels=sentinels),
        "actor": redact_task_payload(str(actor), sentinels=sentinels),
        "base": base,
        "target": target_ref,
        "mode": mode,
        "risk": route["risk"],
        "route": route,
        "workflow_instance_id": f"wf-{task_id}-a1",
        "workflow_digest": wf_digest,
        "required_stages": list(route["required_stages"]),
        "context_digest": ctx_digest,
        "policy_digest": pol_digest,
        "obligation_digest": route.get("obligation_digest"),
        "decision_refs": [],
        "checkpoint_refs": [],
        "question_refs": [],
        "blocked_nodes": [],
        "leases": {},
        "stage_states": {st["id"]: {"status": "pending"} for st in route["stages"]},
        "stale_checkpoints": [],
        "invalidated_receipts": [],
        "verification_runs": [],
        "last_verification": None,
        "repair_attempts": {},
        "repair_history": [],
        "repair_leases": {},
        "repair_budget_state": {
            "total_attempts": 0,
            "consumed_attempt_ids": [],
            "first_repair_started_at": None,
            "max_observed_event_ts": None,
            "total_cost": 0.0,
            "total_duration_seconds": 0.0,
            "active_attempt": None,
            "escalated": False,
            "escalated_reason": None,
        },
        "rebind_required": False,
        "attempt": 1,
        "revision": 1,
        "status": status,
        "created_at": _fmt_utc(_now_utc()),
        "updated_at": _fmt_utc(_now_utc()),
    }

    tdir = _task_dir(root_res, task_id, create=True)
    with locked_dir(tdir):
        existing_events = _read_events_unlocked(tdir)
        if existing_events:
            if request_id is not None and existing_events[0].get("request_id") == request_id:
                snap, _ = _replay_events_unlocked(tdir)
                recorded_dig = existing_events[0].get("payload", {}).get("request_payload_digest")
                if recorded_dig is not None:
                    if recorded_dig != create_req_digest:
                        raise ValueError(
                            f"request_id_conflict: request_id {request_id!r} already committed with different payload"
                        )
                elif snap.get("intent_digest") != intent_digest:
                    raise ValueError(
                        f"request_id_conflict: request_id {request_id!r} already committed with different intent"
                    )
                proj = _rebuild_projections_unlocked(tdir)
                return proj["snapshot"]
            raise ValueError(f"Task already exists: {task_id!r}")
        snap, _, _ = _append_event_unlocked(
            tdir,
            task_id=task_id,
            event_type="task_created",
            actor=actor,
            authority="user",
            payload={"initial_snapshot": initial_snapshot, "request_payload_digest": create_req_digest},
            reason="Task session initialized",
            expected_revision=0,
            request_id=request_id,
            request_payload_digest=create_req_digest,
        )

    _sync_workflows_started(root_res, task_id, route["workflows"])
    return snap


def start_task(
    root: Path,
    *,
    intent: str | None = None,
    task_id: str | None = None,
    source: str = "cli",
    actor: str = "user",
    base: str | None = None,
    deliverable: str | None = None,
    agent_hints: dict[str, Any] | None = None,
    policy: dict[str, Any] | None = None,
    changed_override: list[str] | None = None,
    request_id: str | None = None,
    sentinels: list[str] | None = None,
) -> dict[str, Any]:
    """Start a new task session (active) or transition an existing planned task to active."""
    root_res = Path(root).resolve()
    if task_id is not None:
        tdir = _task_dir(root_res, task_id, create=False)
        if (tdir / "events.jsonl").is_file():
            with locked_dir(tdir):
                cur, _ = _replay_events_unlocked(tdir)
                if cur["status"] == "active":
                    return cur
                if cur["status"] != "planned":
                    raise ValueError(f"Cannot start task {task_id!r} in status {cur['status']!r}")
                snap, _, _ = _append_event_unlocked(
                    tdir,
                    task_id=task_id,
                    event_type="status_changed",
                    actor=actor,
                    payload={"status": "active", "reason": "Task started"},
                    reason="Task started",
                    request_id=request_id,
                )
            _sync_workflows_started(root_res, task_id, snap["route"]["workflows"])
            return snap
    if intent is None:
        raise ValueError("intent is required when creating and starting a new task")
    return create_task(
        root_res,
        intent=intent,
        task_id=task_id,
        source=source,
        actor=actor,
        base=base,
        deliverable=deliverable,
        agent_hints=agent_hints,
        policy=policy,
        changed_override=changed_override,
        status="active",
        request_id=request_id,
        sentinels=sentinels,
    )


def load_task(root: Path, task_id: str) -> dict[str, Any]:
    """Read-only load of a task session, recovering authoritatively from events.jsonl if snapshot is missing or behind."""
    root_res = Path(root).resolve()
    tdir = _task_dir(root_res, task_id, create=False)
    events_path = tdir / "events.jsonl"
    if not events_path.is_file():
        raise ValueError(f"Unknown task: {task_id!r}")
    snap, _ = _replay_events_unlocked(tdir)
    return snap


def list_tasks(
    root: Path,
    *,
    active_only: bool = False,
    disallow_ambiguous_active: bool = False,
) -> list[dict[str, Any]]:
    """List task sessions without mutating disk. Optionally raise if multiple active tasks exist."""
    root_res = Path(root).resolve()
    troot = _tasks_root(root_res, create=False)
    if not troot.is_dir():
        return []
    rows: list[dict[str, Any]] = []
    for entry in sorted(troot.iterdir(), key=lambda p: p.name):
        if entry.is_symlink() or not entry.is_dir():
            continue
        if not (entry / "events.jsonl").is_file():
            continue
        snap = load_task(root_res, entry.name)
        if active_only and snap["status"] not in ACTIVE_TASK_STATUSES:
            continue
        rows.append(snap)
    if disallow_ambiguous_active:
        active = [r for r in rows if r["status"] in ACTIVE_TASK_STATUSES]
        if len(active) > 1:
            ids = ", ".join(r["task_id"] for r in active)
            raise TaskDisambiguationError(
                f"Multiple active tasks found ({ids}); specify task_id explicitly instead of guessing"
            )
    return rows


def resolve_task(root: Path, task_id: str | None = None) -> dict[str, Any]:
    """Resolve explicit task_id or single active task; never auto-pick last task when ambiguous."""
    root_res = Path(root).resolve()
    if task_id is not None:
        return load_task(root_res, task_id)
    active = list_tasks(root_res, active_only=True, disallow_ambiguous_active=True)
    if not active:
        raise ValueError("No active task found; start a task first")
    return active[0]


def append_task_event(
    root: Path,
    task_id: str,
    *,
    event_type: str,
    actor: str = "user",
    authority: str = "user",
    payload: dict[str, Any] | None = None,
    reason: str = "",
    expected_revision: int | None = None,
    request_id: str | None = None,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Append a task event with CAS (expected_revision) and idempotency (request_id)."""
    root_res = Path(root).resolve()
    tdir = _task_dir(root_res, task_id, create=False)
    if not (tdir / "events.jsonl").is_file():
        raise ValueError(f"Unknown task: {task_id!r}")
    with locked_dir(tdir):
        snap, _, _ = _append_event_unlocked(
            tdir,
            task_id=task_id,
            event_type=event_type,
            actor=actor,
            authority=authority,
            payload=payload,
            reason=reason,
            expected_revision=expected_revision,
            request_id=request_id,
            now_utc=now_utc,
        )
    return snap


def reclassify_task_session(
    root: Path,
    task_id: str,
    *,
    intent: str | None = None,
    base: str | None = None,
    changed_override: list[str] | None = None,
    checkpoint_event: dict[str, Any] | None = None,
    actor: str = "runtime",
    expected_revision: int | None = None,
    request_id: str | None = None,
) -> dict[str, Any]:
    """Reclassify an active task mid-flight and sync any newly added task-scoped workflows."""
    root_res = Path(root).resolve()
    tdir = _task_dir(root_res, task_id, create=False)
    with locked_dir(tdir):
        cur, _ = _replay_events_unlocked(tdir)
        old_wfs = set(cur["route"].get("workflows", []))
        new_route = reclassify_task(
            root_res,
            cur,
            intent=intent,
            base=base,
            changed_override=changed_override,
            checkpoint_event=checkpoint_event,
        )
        snap, _, _ = _append_event_unlocked(
            tdir,
            task_id=task_id,
            event_type="route_reclassified",
            actor=actor,
            authority="runtime",
            payload={"route": new_route},
            reason="; ".join(new_route.get("reasons", [])[-2:]) or "Mid-flight reclassification",
            expected_revision=expected_revision if expected_revision is not None else cur["revision"],
            request_id=request_id,
        )
    added_wfs = [wf for wf in new_route["workflows"] if wf not in old_wfs]
    if added_wfs:
        _sync_workflows_started(root_res, task_id, added_wfs)
    return snap


def override_task_route(
    root: Path,
    task_id: str,
    *,
    add_stages: list[str] | None = None,
    skip_stages: list[str] | None = None,
    rationale: str = "",
    authority: str = "maintainer",
    trust_level: str = "interactive_user",
    channel_verified: bool | None = None,
    signature: dict[str, Any] | None = None,
    key_env: str | None = None,
    actor: str = "maintainer",
    expected_revision: int | None = None,
    request_id: str | None = None,
) -> dict[str, Any]:
    """Apply an authorized route override onto a task session."""
    root_res = Path(root).resolve()
    tdir = _task_dir(root_res, task_id, create=False)
    with locked_dir(tdir):
        cur, _ = _replay_events_unlocked(tdir)
        new_route = override_route(
            root_res,
            cur,
            add_stages=add_stages,
            skip_stages=skip_stages,
            rationale=rationale,
            authority=authority,
            trust_level=trust_level,
            channel_verified=channel_verified,
            signature=signature,
            key_env=key_env,
        )
        snap, _, _ = _append_event_unlocked(
            tdir,
            task_id=task_id,
            event_type="route_overridden",
            actor=actor,
            authority=authority,
            payload={"route": new_route},
            reason=rationale,
            expected_revision=expected_revision if expected_revision is not None else cur["revision"],
            request_id=request_id,
        )
    return snap


def acquire_step_lease(
    root: Path,
    task_id: str,
    *,
    stage: str,
    holder: str,
    ttl_seconds: int = 300,
    lease_id: str | None = None,
    now_utc: datetime | None = None,
    expected_revision: int | None = None,
    request_id: str | None = None,
) -> dict[str, Any]:
    """Acquire a time-bounded lease for a stage. A subagent lease NEVER grants approval authority."""
    if type(ttl_seconds) is not int or ttl_seconds <= 0:
        raise ValueError("ttl_seconds must be a positive integer")
    if not isinstance(holder, str) or not holder.strip():
        raise ValueError("holder must be a nonblank string")
    root_res = Path(root).resolve()
    tdir = _task_dir(root_res, task_id, create=False)
    now = _now_utc(now_utc)
    req_dig = _canon_digest(
        "indraloom.lease_acq.in.v1",
        {"stage": stage, "holder": holder.strip(), "ttl_seconds": ttl_seconds, "lease_id": lease_id},
    )
    with locked_dir(tdir):
        cur, events = _replay_events_unlocked(tdir)
        if request_id is not None:
            for ev in events:
                if ev.get("request_id") == request_id:
                    if ev.get("event_type") != "lease_acquired" or ev.get("input_digest") != req_dig:
                        raise ValueError(
                            f"request_id_conflict: request_id {request_id!r} already committed with different payload"
                        )
                    proj = _rebuild_projections_unlocked(tdir)
                    return proj["snapshot"]
        if cur["status"] not in ("active", "ready_to_finish", "planned"):
            raise ValueError(f"Cannot acquire lease while task {task_id!r} is in status {cur['status']!r}")
        stage_ids = {s["id"] for s in cur["route"].get("stages", [])}
        if stage not in stage_ids:
            raise ValueError(f"Unknown stage {stage!r} for task {task_id!r}")
        if any(b.get("stage") == stage for b in cur.get("blocked_nodes", [])):
            raise ValueError(f"Stage {stage!r} is blocked awaiting human decision")

        existing = cur.get("leases", {}).get(stage)
        if existing and existing.get("status") == "active":
            exp = _parse_utc(existing["expires_at"])
            if exp > now and existing.get("holder") != holder:
                raise ValueError(
                    f"Stage {stage!r} is already leased by {existing['holder']!r} until {existing['expires_at']}"
                )

        eff_lease_id = (
            lease_id.strip()
            if isinstance(lease_id, str) and lease_id.strip()
            else f"lease-{_canon_digest('indraloom.lease.v1', {'task_id': task_id, 'stage': stage, 'holder': holder.strip(), 'rev': cur['revision'], 'at': _fmt_utc(now)})[:12]}"
        )
        lease = {
            "lease_id": eff_lease_id,
            "stage": stage,
            "holder": holder.strip(),
            "status": "active",
            "acquired_at": _fmt_utc(now),
            "expires_at": _fmt_utc(now + timedelta(seconds=ttl_seconds)),
            "ttl_seconds": ttl_seconds,
            "approval_authority": False,
            "can_approve": False,
        }
        snap, _, _ = _append_event_unlocked(
            tdir,
            task_id=task_id,
            event_type="lease_acquired",
            actor=holder,
            authority="subagent",
            payload={"lease": lease},
            reason=f"Acquired {ttl_seconds}s lease for stage {stage}",
            expected_revision=expected_revision,
            request_id=request_id,
            request_payload_digest=req_dig,
            now_utc=now,
        )
    return snap


def release_step_lease(
    root: Path,
    task_id: str,
    *,
    stage: str,
    holder: str,
    outcome: str = "released",
    lease_id: str | None = None,
    now_utc: datetime | None = None,
    expected_revision: int | None = None,
    request_id: str | None = None,
) -> dict[str, Any]:
    """Release an active stage lease held by holder (or expired)."""
    root_res = Path(root).resolve()
    tdir = _task_dir(root_res, task_id, create=False)
    now = _now_utc(now_utc)
    req_dig = _canon_digest(
        "indraloom.lease_rel.in.v1",
        {"stage": stage, "holder": holder, "outcome": outcome, "lease_id": lease_id},
    )
    with locked_dir(tdir):
        cur, events = _replay_events_unlocked(tdir)
        if request_id is not None:
            for ev in events:
                if ev.get("request_id") == request_id:
                    if ev.get("event_type") != "lease_released" or ev.get("input_digest") != req_dig:
                        raise ValueError(
                            f"request_id_conflict: request_id {request_id!r} already committed with different payload"
                        )
                    proj = _rebuild_projections_unlocked(tdir)
                    return proj["snapshot"]
        existing = cur.get("leases", {}).get(stage)
        if not existing or existing.get("status") != "active":
            raise ValueError(f"No active lease on stage {stage!r}")
        if lease_id is not None and existing.get("lease_id") and lease_id != existing.get("lease_id"):
            raise ValueError(f"Lease mismatch for {stage!r}")
        exp = _parse_utc(existing["expires_at"])
        if existing.get("holder") != holder and exp > now:
            raise ValueError(
                f"Cannot release lease held by {existing.get('holder')!r} as {holder!r} before expiry"
            )
        snap, _, _ = _append_event_unlocked(
            tdir,
            task_id=task_id,
            event_type="lease_released",
            actor=holder,
            authority="subagent",
            payload={"stage": stage, "outcome": outcome},
            reason=f"Lease {outcome} for stage {stage}",
            expected_revision=expected_revision,
            request_id=request_id,
            request_payload_digest=req_dig,
            now_utc=now,
        )
    return snap


def _find_sibling_worktree_task(root: Path, task_id: str) -> tuple[dict[str, Any], Path] | None:
    """Locate a task in another worktree of the same repo_id when checking worktree drift."""
    _validate_task_id(task_id)
    if not is_external_runtime(root):
        return None
    ident = resolve_repo_identity(root)
    wt_root = external_roots()["state"] / "worktrees"
    if not wt_root.is_dir():
        return None
    for wt_dir in sorted(wt_root.iterdir(), key=lambda p: p.name):
        if wt_dir.is_symlink() or not wt_dir.is_dir():
            continue
        tdir = wt_dir / "state" / "tasks" / task_id
        if (tdir / "events.jsonl").is_file():
            snap, _ = _replay_events_unlocked(tdir)
            if snap.get("repo_id") == ident["repo_id"]:
                return snap, tdir
    return None


def check_rebind(root: Path, task: str | dict[str, Any]) -> dict[str, Any]:
    """Detect repo_id, worktree_id, branch, or HEAD drift relative to task binding."""
    root_res = Path(root).resolve()
    if isinstance(task, dict):
        snap = task
    else:
        try:
            snap = load_task(root_res, task)
        except ValueError:
            found = _find_sibling_worktree_task(root_res, task)
            if found is None:
                raise
            snap, _ = found
    ident = resolve_repo_identity(root_res)
    cur_branch = _git_branch(root_res)
    cur_head = ident["head"]

    drifted: list[str] = []
    if snap.get("repo_id") != ident["repo_id"]:
        drifted.append("repo_id")
    if snap.get("worktree_id") != ident["worktree_id"]:
        drifted.append("worktree_id")
    if snap.get("branch") != cur_branch:
        drifted.append("branch")
    if snap.get("head") != cur_head:
        drifted.append("head")

    return {
        "rebind_required": bool(drifted),
        "drifted_fields": drifted,
        "expected": {
            "repo_id": snap.get("repo_id"),
            "worktree_id": snap.get("worktree_id"),
            "branch": snap.get("branch"),
            "head": snap.get("head"),
        },
        "current": {
            "repo_id": ident["repo_id"],
            "worktree_id": ident["worktree_id"],
            "branch": cur_branch,
            "head": cur_head,
        },
    }


def rebind_task(
    root: Path,
    task_id: str,
    *,
    confirm: bool = False,
    actor: str = "user",
    reason: str = "",
    request_id: str | None = None,
) -> dict[str, Any]:
    """Explicitly rebind a task to a new branch/HEAD/repo/worktree and invalidate stale checkpoints."""
    if not confirm:
        raise ValueError("Explicit confirm=True is required to rebind task after branch/HEAD/worktree drift")
    root_res = Path(root).resolve()
    ident = resolve_repo_identity(root_res)
    cur_branch = _git_branch(root_res)
    tdir = _task_dir(root_res, task_id, create=False)
    if not (tdir / "events.jsonl").is_file():
        found = _find_sibling_worktree_task(root_res, task_id)
        if found is None:
            raise ValueError(f"Unknown task: {task_id!r}")
        _, src_tdir = found
        tdir = _task_dir(root_res, task_id, create=True)
        with locked_dir(tdir):
            if not (tdir / "events.jsonl").is_file():
                for fname in ("events.jsonl", "questions.json", "decisions.json"):
                    src_file = src_tdir / fname
                    if src_file.is_file() and not src_file.is_symlink():
                        (tdir / fname).write_bytes(src_file.read_bytes())

    with locked_dir(tdir):
        cur, _ = _replay_events_unlocked(tdir)
        completed_stages = [
            sid for sid, st in cur.get("stage_states", {}).items() if st.get("status") == "completed"
        ]
        target_ref = ident["head"] or cur["target"]
        snap, _, _ = _append_event_unlocked(
            tdir,
            task_id=task_id,
            event_type="task_rebound",
            actor=actor,
            authority="user",
            payload={
                "repo_id": ident["repo_id"],
                "worktree_id": ident["worktree_id"],
                "branch": cur_branch,
                "head": ident["head"],
                "target": target_ref,
                "invalidated_stages": completed_stages,
            },
            reason=reason or "Explicitly confirmed task rebind after environment drift",
            request_id=request_id,
        )
    return snap


def pause_task(
    root: Path,
    task_id: str,
    *,
    actor: str = "user",
    reason: str = "",
    request_id: str | None = None,
) -> dict[str, Any]:
    """Pause an active/planned/blocked task without discarding state."""
    root_res = Path(root).resolve()
    tdir = _task_dir(root_res, task_id, create=False)
    with locked_dir(tdir):
        cur, _ = _replay_events_unlocked(tdir)
        if cur["status"] in ("completed", "cancelled"):
            raise ValueError(f"Cannot pause task {task_id!r} in terminal status {cur['status']!r}")
        snap, _, _ = _append_event_unlocked(
            tdir,
            task_id=task_id,
            event_type="task_paused",
            actor=actor,
            authority="user",
            payload={"status": "paused", "reason": reason or "Paused by user"},
            reason=reason or "Paused by user",
            request_id=request_id,
        )
    return snap


def resume_task(
    root: Path,
    task_id: str,
    *,
    actor: str = "user",
    confirm_rebind: bool = False,
    request_id: str | None = None,
) -> dict[str, Any]:
    """Resume a paused or waiting task; enforces explicit rebind if environment drifted."""
    root_res = Path(root).resolve()
    drift = check_rebind(root_res, task_id)
    if drift["rebind_required"] and not confirm_rebind:
        raise ValueError(
            f"Task {task_id!r} drifted ({', '.join(drift['drifted_fields'])}); "
            "pass confirm_rebind=True or call rebind_task(..., confirm=True) to revalidate"
        )
    if drift["rebind_required"] and confirm_rebind:
        rebind_task(root_res, task_id, confirm=True, actor=actor, reason="Rebound on resume")

    tdir = _task_dir(root_res, task_id, create=False)
    with locked_dir(tdir):
        cur, _ = _replay_events_unlocked(tdir)
        if cur["status"] in ("completed", "cancelled"):
            raise ValueError(f"Cannot resume terminal task {task_id!r} in status {cur['status']!r}")
        next_status = "awaiting_user" if cur.get("blocked_nodes") else "active"
        snap, _, _ = _append_event_unlocked(
            tdir,
            task_id=task_id,
            event_type="task_resumed",
            actor=actor,
            authority="user",
            payload={"status": next_status, "reason": "Task resumed"},
            reason="Task resumed",
            request_id=request_id,
        )
    return snap


def cancel_task(
    root: Path,
    task_id: str,
    *,
    actor: str = "user",
    reason: str = "",
    request_id: str | None = None,
) -> dict[str, Any]:
    """Cancel a task session. Cancelled is distinct from completed."""
    root_res = Path(root).resolve()
    tdir = _task_dir(root_res, task_id, create=False)
    with locked_dir(tdir):
        cur, _ = _replay_events_unlocked(tdir)
        if cur["status"] == "completed":
            raise ValueError(f"Cannot cancel already completed task {task_id!r}")
        snap, _, _ = _append_event_unlocked(
            tdir,
            task_id=task_id,
            event_type="task_cancelled",
            actor=actor,
            authority="user",
            payload={"status": "cancelled", "reason": reason or "Cancelled by user"},
            reason=reason or "Cancelled by user",
            request_id=request_id,
        )
    return snap


def _bump_attempt_unlocked(
    tdir: Path,
    root_res: Path,
    task_id: str,
    *,
    new_intent: str | None = None,
    new_base: str | None = None,
    changed_override: list[str] | None = None,
    prior_receipt_ref: str | None = None,
    actor: str = "user",
    reason: str = "",
    request_id: str | None = None,
    sentinels: list[str] | None = None,
) -> tuple[dict[str, Any], list[str], list[str]]:
    cur, _ = _replay_events_unlocked(tdir)
    eff_intent = (
        redact_task_payload(new_intent.strip(), sentinels=sentinels)
        if isinstance(new_intent, str) and new_intent.strip()
        else cur["intent"]
    )
    eff_base = new_base if new_base is not None else cur.get("base")
    new_attempt = int(cur["attempt"]) + 1
    new_intent_rev = int(cur["intent_revision"]) + (1 if eff_intent != cur["intent"] else 0)
    new_intent_digest = hashlib.sha256(eff_intent.encode("utf-8")).hexdigest()

    old_route = cur["route"]
    new_route = reclassify_task(
        root_res,
        cur,
        intent=eff_intent,
        base=eff_base,
        changed_override=changed_override,
    )

    completed_stages = [
        sid for sid, st in cur.get("stage_states", {}).items() if st.get("status") == "completed"
    ]
    eff_prior_ref = prior_receipt_ref or cur.get("completion_receipt_ref") or cur.get("completion_receipt_id")
    inv_receipt = (
        {
            "receipt_id": cur.get("completion_receipt_id"),
            "receipt_ref": eff_prior_ref,
            "attempt": cur["attempt"],
            "validity": "invalid",
            "reason": reason or "Input/intent changed after completion",
        }
        if eff_prior_ref
        else {
            "receipt_id": cur.get("completion_receipt_id"),
            "receipt_ref": f"attempt-{cur['attempt']}",
            "attempt": cur["attempt"],
            "validity": "invalid",
            "reason": reason or "Input/intent changed after completion",
        }
    )
    req_dig = _canon_digest(
        "indraloom.bump_attempt.in.v1",
        {
            "intent": eff_intent,
            "base": eff_base,
            "changed_override": sorted(changed_override) if changed_override is not None else None,
            "prior_receipt_ref": eff_prior_ref,
        },
    )
    snap, _, _ = _append_event_unlocked(
        tdir,
        task_id=task_id,
        event_type="attempt_bumped",
        actor=actor,
        authority="user",
        payload={
            "attempt": new_attempt,
            "workflow_instance_id": f"wf-{task_id}-a{new_attempt}",
            "intent": eff_intent,
            "explicit_requirements": intent_requirements(eff_intent),
            "intent_revision": new_intent_rev,
            "intent_digest": new_intent_digest,
            "base": eff_base,
            "route": new_route,
            "invalidated_receipt": inv_receipt,
            "invalidated_stages": completed_stages,
        },
        reason=reason or f"Opened attempt {new_attempt} after input change",
        request_id=request_id,
        request_payload_digest=req_dig,
    )
    return snap, list(old_route.get("workflows", [])), list(new_route.get("workflows", []))


def bump_attempt_on_input_change(
    root: Path,
    task_id: str,
    *,
    new_intent: str | None = None,
    new_base: str | None = None,
    changed_override: list[str] | None = None,
    prior_receipt_ref: str | None = None,
    actor: str = "user",
    reason: str = "",
    request_id: str | None = None,
    sentinels: list[str] | None = None,
) -> dict[str, Any]:
    """Open attempt + 1 when input/intent changes after completion; invalidates prior receipt and keeps full history."""
    if new_intent is None and new_base is None and changed_override is None:
        raise ValueError("At least one of new_intent, new_base, or changed_override is required")

    root_res = Path(root).resolve()
    tdir = _task_dir(root_res, task_id, create=False)
    with locked_dir(tdir):
        snap, old_wfs, new_wfs = _bump_attempt_unlocked(
            tdir,
            root_res,
            task_id,
            new_intent=new_intent,
            new_base=new_base,
            changed_override=changed_override,
            prior_receipt_ref=prior_receipt_ref,
            actor=actor,
            reason=reason,
            request_id=request_id,
            sentinels=sentinels,
        )
    for wf_name in old_wfs:
        run_workflow(root_res, "reset", wf_name, task_id=task_id)
    _sync_workflows_started(root_res, task_id, new_wfs)
    return snap


def record_task_checkpoint(
    root: Path,
    task_id: str,
    *,
    stage: str,
    checkpoint_id: str,
    artifact: str,
    sha256: str,
    actor: str = "runtime",
    expected_revision: int | None = None,
    request_id: str | None = None,
    checkpoint_record: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Record a completed stage checkpoint on the task event log and rebuild projections atomically."""
    root_res = Path(root).resolve()
    tdir = _task_dir(root_res, task_id, create=False)
    req_dig = _canon_digest(
        "indraloom.checkpoint_recorded.in.v1",
        {"stage": stage, "checkpoint_id": checkpoint_id, "artifact": artifact, "sha256": sha256},
    )
    payload: dict[str, Any] = {
        "stage": stage,
        "checkpoint_id": checkpoint_id,
        "artifact": artifact,
        "sha256": sha256,
    }
    if checkpoint_record is not None:
        payload["checkpoint"] = checkpoint_record
    with locked_dir(tdir):
        cur, _ = _replay_events_unlocked(tdir)
        if any(b.get("stage") == stage for b in cur.get("blocked_nodes", [])):
            raise ValueError(f"Cannot complete blocked stage {stage!r} before decision is resolved")
        if (
            checkpoint_record
            and checkpoint_record.get("stage_role") == "verify"
            and (checkpoint_record.get("discovered_state_digest") != cur.get("discovered_state_digest"))
        ):
            raise RevisionConflictError("Registered invariants changed during checkpoint submission")
        snap, _, _ = _append_event_unlocked(
            tdir,
            task_id=task_id,
            event_type="checkpoint_recorded",
            actor=actor,
            authority="runtime",
            payload=payload,
            reason=f"Recorded checkpoint {checkpoint_id} for {stage}",
            expected_revision=expected_revision,
            request_id=request_id,
            request_payload_digest=req_dig,
        )
    return snap


def completed_checkpoints(task: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Return completed stage checkpoint metadata keyed by stage ID."""
    out: dict[str, dict[str, Any]] = {}
    for sid, info in (task.get("stage_states") or {}).items():
        if isinstance(info, dict) and info.get("status") == "completed":
            out[str(sid)] = info
    return out


def invalidate_task_checkpoints(
    root: Path,
    task_id: str,
    *,
    stages: list[str],
    receipts: list[dict[str, Any]] | None = None,
    actor: str = "runtime",
    reason: str = "",
    request_id: str | None = None,
) -> dict[str, Any]:
    """Selectively invalidate dependent checkpoints and receipts on a task."""
    root_res = Path(root).resolve()
    tdir = _task_dir(root_res, task_id, create=False)
    with locked_dir(tdir):
        snap, _, _ = _append_event_unlocked(
            tdir,
            task_id=task_id,
            event_type="checkpoints_invalidated",
            actor=actor,
            authority="runtime",
            payload={"stages": list(stages), "invalidated_receipts": list(receipts or [])},
            reason=reason or "Selective checkpoint invalidation",
            request_id=request_id,
        )
    return snap


def task_exists(root: Path, task_id: str) -> bool:
    """Return True if task_id is valid and has an initialized event log in this repo/worktree."""
    try:
        root_res = Path(root).resolve()
        tdir = _task_dir(root_res, task_id, create=False)
    except ValueError:
        return False
    return (tdir / "events.jsonl").is_file()


def _summarize_verification_report(task_id: str, report: dict[str, Any]) -> dict[str, Any]:
    plan_obj = report.get("plan") if isinstance(report.get("plan"), dict) else {}
    dec = report.get("decision") if isinstance(report.get("decision"), dict) else {}
    evidence_raw = report.get("evidence") if isinstance(report.get("evidence"), list) else []
    compact_ev: list[dict[str, Any]] = []
    for entry in evidence_raw:
        if not isinstance(entry, dict):
            continue
        raw_det = entry.get("details") if isinstance(entry.get("details"), dict) else {}
        keep_det: dict[str, Any] = {}
        for dk in (
            "code",
            "exit_code",
            "timed_out",
            "error",
            "error_type",
            "traceback_tail",
            "log_digests",
            "sanitized_command",
            "effective_interpreter",
            "runtime_versions",
            "lockfile_digest",
            "duration_seconds",
            "executed_at",
            "executed",
            "failed",
            "skipped",
            "missing",
            "witness",
        ):
            if dk in raw_det:
                keep_det[dk] = raw_det[dk]
        compact_ev.append(
            {
                "id": entry.get("id"),
                "kind": entry.get("kind"),
                "status": entry.get("status"),
                "summary": entry.get("summary"),
                "count": entry.get("count"),
                "seconds": entry.get("seconds"),
                "details": keep_det,
            }
        )

    ass_raw = dec.get("assurance")
    ass_summary = None
    if isinstance(ass_raw, dict):
        ass_summary = {
            "status": ass_raw.get("status"),
            "failed_obligations": list(ass_raw.get("failed_obligations") or []),
            "unbound_obligations": list(ass_raw.get("unbound_obligations") or []),
            "unmet_messages": list(ass_raw.get("unmet_messages") or []),
            "unmet_obligations": list(ass_raw.get("unmet_obligations") or []),
            "obligations": [
                {k: o.get(k) for k in ("id", "method", "status", "reasons")}
                for o in ass_raw.get("obligations", [])
                if o.get("status") != "pass"
            ],
        }

    return {
        "task_id": task_id,
        "run_id": report.get("run"),
        "report_ref": report.get("report_ref"),
        "executed_at_utc": report.get("executed_at_utc"),
        "plan_digest": plan_obj.get("digest"),
        "subject_digest": plan_obj.get("subject"),
        "policy_digest": plan_obj.get("policy"),
        "context_digest": plan_obj.get("context_digest"),
        "scope": plan_obj.get("scope", "full"),
        "profile": plan_obj.get("profile", "project"),
        "status": dec.get("status", "inconclusive"),
        "failed": list(dec.get("failed") or []),
        "issues": list(dec.get("issues") or []),
        "all_checks_passed": bool(compact_ev) and all(e.get("status") == "pass" for e in compact_ev),
        "evidence": compact_ev,
        "execution_receipts": list(report.get("execution_receipts") or []),
        "assurance": ass_summary,
    }


def record_verification_run(
    root: Path,
    task_id: str,
    report: dict[str, Any],
    *,
    actor: str = "runtime",
    request_id: str | None = None,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Append a task-bound verification run (pass, fail, or inconclusive) to the task event log."""
    root_res = Path(root).resolve()
    tdir = _task_dir(root_res, task_id, create=False)
    if not (tdir / "events.jsonl").is_file():
        raise ValueError(f"Unknown task: {task_id!r}")
    summary = _summarize_verification_report(task_id, report)
    req_dig = _canon_digest(
        "indraloom.verification_recorded.in.v1",
        {
            "task_id": task_id,
            "run_id": summary.get("run_id"),
            "report_ref": summary.get("report_ref"),
            "plan_digest": summary.get("plan_digest"),
            "status": summary.get("status"),
        },
    )
    with locked_dir(tdir):
        snap, _, _ = _append_event_unlocked(
            tdir,
            task_id=task_id,
            event_type="verification_recorded",
            actor=actor,
            authority="runtime",
            payload={"verification": summary},
            reason=f"Recorded verification run {summary.get('run_id') or ''} ({summary.get('status')})",
            request_id=request_id,
            request_payload_digest=req_dig,
            now_utc=now_utc,
        )
    return snap


def _record_repair_attempt_unlocked(
    tdir: Path,
    task_id: str,
    *,
    failure_fingerprint: str,
    retry_key: str,
    error_kind: str,
    attempt_id: str | None = None,
    work_item_id: str | None = None,
    phase: str | None = None,
    counts_toward_budget: bool = True,
    check_id: str | None = None,
    stage: str | None = None,
    command: str | None = None,
    status: str = "attempted",
    blocked_reason: str | None = None,
    escalated: bool = False,
    new_status: str | None = None,
    pre_input_digest: str | None = None,
    pre_env_digest: str | None = None,
    post_input_digest: str | None = None,
    post_env_digest: str | None = None,
    cost: float = 0.0,
    duration_seconds: float = 0.0,
    lease_expires_at: str | None = None,
    release_lease: bool = False,
    report_ref: str | None = None,
    details: dict[str, Any] | None = None,
    actor: str = "agent",
    authority: str | None = None,
    request_id: str | None = None,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Append a repair attempt event while the caller already holds locked_dir(tdir)."""
    if not isinstance(failure_fingerprint, str) or not failure_fingerprint.strip():
        raise ValueError("failure_fingerprint must be a nonblank string")
    if not isinstance(retry_key, str) or not retry_key.strip():
        raise ValueError("retry_key must be a nonblank string")
    now = _now_utc(now_utc)
    next_ev_idx = len(_read_events_unlocked(tdir)) + 1
    att_id = attempt_id or (
        f"rep-{_canon_digest('indraloom.repair_id.v1', {'t': task_id, 'n': next_ev_idx, 'fp': failure_fingerprint, 'rk': retry_key, 'ts': _fmt_utc(now), 'ph': phase or status, 'wi': work_item_id})[:12]}"
    )
    attempt_rec: dict[str, Any] = {
        "attempt_id": att_id,
        "work_item_id": work_item_id,
        "phase": phase or status,
        "counts_toward_budget": bool(counts_toward_budget),
        "failure_fingerprint": failure_fingerprint,
        "retry_key": retry_key,
        "error_kind": str(error_kind),
        "check_id": check_id,
        "stage": stage,
        "command": command,
        "status": status,
        "blocked_reason": blocked_reason,
        "escalated": bool(escalated),
        "pre_input_digest": pre_input_digest,
        "pre_env_digest": pre_env_digest,
        "post_input_digest": post_input_digest,
        "post_env_digest": post_env_digest,
        "cost": max(0.0, float(cost or 0.0)),
        "duration_seconds": max(0.0, float(duration_seconds or 0.0)),
        "lease_expires_at": lease_expires_at,
        "release_lease": bool(release_lease),
        "report_ref": report_ref,
        "actor": actor,
        "recorded_at": _fmt_utc(now),
        "details": dict(details or {}),
    }
    req_dig = _canon_digest(
        "indraloom.repair_attempt_recorded.in.v1",
        {
            "task_id": task_id,
            "attempt_id": att_id,
            "work_item_id": work_item_id,
            "phase": phase or status,
            "counts_toward_budget": bool(counts_toward_budget),
            "failure_fingerprint": failure_fingerprint,
            "retry_key": retry_key,
            "status": status,
            "escalated": bool(escalated),
        },
    )
    payload: dict[str, Any] = {"repair_attempt": attempt_rec}
    if new_status is not None:
        payload["new_status"] = new_status
    eff_auth = (
        authority if authority in ("runtime", "agent", "user") else ("runtime" if escalated else "agent")
    )
    snap, _, _ = _append_event_unlocked(
        tdir,
        task_id=task_id,
        event_type="repair_attempt_recorded",
        actor=actor,
        authority=eff_auth,
        payload=payload,
        reason=f"Recorded repair attempt ({phase or status}/{error_kind})",
        request_id=request_id,
        request_payload_digest=req_dig,
        now_utc=now,
    )
    return snap


def record_repair_attempt(
    root: Path,
    task_id: str,
    *,
    failure_fingerprint: str,
    retry_key: str,
    error_kind: str,
    attempt_id: str | None = None,
    work_item_id: str | None = None,
    phase: str | None = None,
    counts_toward_budget: bool = True,
    check_id: str | None = None,
    stage: str | None = None,
    command: str | None = None,
    status: str = "attempted",
    blocked_reason: str | None = None,
    escalated: bool = False,
    new_status: str | None = None,
    pre_input_digest: str | None = None,
    pre_env_digest: str | None = None,
    post_input_digest: str | None = None,
    post_env_digest: str | None = None,
    cost: float = 0.0,
    duration_seconds: float = 0.0,
    lease_expires_at: str | None = None,
    release_lease: bool = False,
    report_ref: str | None = None,
    details: dict[str, Any] | None = None,
    actor: str = "agent",
    authority: str | None = None,
    request_id: str | None = None,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Append a repair attempt record to the task event log without rewriting prior history."""
    root_res = Path(root).resolve()
    tdir = _task_dir(root_res, task_id, create=False)
    if not (tdir / "events.jsonl").is_file():
        raise ValueError(f"Unknown task: {task_id!r}")
    with locked_dir(tdir):
        return _record_repair_attempt_unlocked(
            tdir,
            task_id,
            failure_fingerprint=failure_fingerprint,
            retry_key=retry_key,
            error_kind=error_kind,
            attempt_id=attempt_id,
            work_item_id=work_item_id,
            phase=phase,
            counts_toward_budget=counts_toward_budget,
            check_id=check_id,
            stage=stage,
            command=command,
            status=status,
            blocked_reason=blocked_reason,
            escalated=escalated,
            new_status=new_status,
            pre_input_digest=pre_input_digest,
            pre_env_digest=pre_env_digest,
            post_input_digest=post_input_digest,
            post_env_digest=post_env_digest,
            cost=cost,
            duration_seconds=duration_seconds,
            lease_expires_at=lease_expires_at,
            release_lease=release_lease,
            report_ref=report_ref,
            details=details,
            actor=actor,
            authority=authority,
            request_id=request_id,
            now_utc=now_utc,
        )
