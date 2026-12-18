"""H07 Generic Failure Classifier, Stable Fingerprinting, Retry Budgets, and Repair Coordinator."""

from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path
import re
import shlex
from typing import Any, Callable

from .assurance.loop import run_cegis_loop
from .config import load as load_config, review_settings
from .contracts import build_work_item, canon_digest
from .core import _inputs, digest as core_digest
from .decisions import check_rule_provenance_gate, delegation_covering, list_questions
from .review import (
    BLOCKING_REVIEW_SEVERITIES,
    compute_review_binding,
    finding_resolution_evidence,
    invalidate_stale_reviews,
    list_open_review_findings,
    load_review_record,
    run_independent_review,
    update_finding_status,
)
from .storage import locked_dir
from .tasks import (
    _fmt_utc,
    _now_utc,
    _parse_utc,
    _record_repair_attempt_unlocked,
    _replay_events_unlocked,
    _task_dir,
    check_rebind,
    completed_checkpoints,
    load_task,
)

DEFAULT_MAX_ATTEMPTS_PER_FP = 3
DEFAULT_MAX_TOTAL_REPAIR_ATTEMPTS = 10

_APP_EXCEPTION_TYPES = frozenset(
    {
        "AssertionError",
        "ValueError",
        "KeyError",
        "TypeError",
        "ZeroDivisionError",
        "AttributeError",
        "IndexError",
        "LookupError",
        "NotImplementedError",
        "NameError",
        "ArithmeticError",
        "RuntimeError",
    }
)
_SQLITE_VERSION_SYNTAX_RE = re.compile(
    r"(?:near\s+['\"](?:RETURNING|STRICT|ON|FILTER|WINDOW|MATERIALIZED|GENERATED|DO)['\"]\s*:\s*syntax\s+error"
    r"|sqlite[0-9.]*\s*(?:>=|<=|<|>|version|required|incompatib)"
    r"|requires\s+sqlite)",
    re.IGNORECASE,
)
_PYTHON_VERSION_SYNTAX_RE = re.compile(
    r"(?:requires\s+python\s*[><=]|python\s+\d+\.\d+.*required|unsupported\s+python\s+version)",
    re.IGNORECASE,
)
_TS_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\b")
_RUN_ID_RE = re.compile(r"\b\d{8}T\d{12,}Z-[A-Za-z0-9_-]+\b")
_TMP_DIR_RE = re.compile(
    r"(?:/tmp/|/var/folders/[^\s'\"]+/)[^\s'\"/:]+|process-[A-Za-z0-9_.-]+|indraloom-env-[A-Za-z0-9_.-]+"
)
_PID_RE = re.compile(r"\bpid\s*[=:]\s*\d+\b|\[\d{2,7}\]", re.IGNORECASE)
_HEX_ADDR_RE = re.compile(r"\b0x[0-9a-fA-F]{4,}\b")
_DUR_RE = re.compile(r"\b\d+\.\d+s\b")


def normalize_witness_text(text: str) -> str:
    """Strip ephemeral timestamps, temp paths, PIDs, memory addresses, and durations."""
    out = _RUN_ID_RE.sub("<RUN_ID>", str(text or ""))
    out = _TS_RE.sub("<TS>", out)
    out = _TMP_DIR_RE.sub("<TMP>", out)
    out = _PID_RE.sub("<PID>", out)
    out = _HEX_ADDR_RE.sub("<ADDR>", out)
    out = _DUR_RE.sub("<DUR>", out)
    return " ".join(out.split())[:500]


def compute_failure_fingerprint(
    *,
    error_kind: str,
    stage: str | None,
    check_id: str | None,
    witness_text: str,
    location: str | None = None,
) -> str:
    """Compute stable failure fingerprint across ephemeral timestamps/temp dirs/PIDs."""
    return canon_digest(
        "indraloom.failure_fp/v1",
        {
            "error_kind": str(error_kind),
            "stage": str(stage or ""),
            "check_id": str(check_id or ""),
            "normalized_witness": normalize_witness_text(witness_text),
            "normalized_location": normalize_witness_text(location or ""),
        },
    )


def compute_env_digest(
    *,
    effective_interpreter: str | None = None,
    runtime_versions: dict[str, Any] | None = None,
    lockfile_digest: str | None = None,
    sanitized_command: list[str] | None = None,
) -> str:
    """Compute canonical environment digest from observed execution metadata."""
    return canon_digest(
        "indraloom.env/v1",
        {
            "effective_interpreter": effective_interpreter,
            "runtime_versions": dict(runtime_versions or {}),
            "lockfile_digest": lockfile_digest,
            "sanitized_command": list(sanitized_command or []),
        },
    )


def compute_retry_key(
    *,
    fingerprint: str,
    input_digest: str,
    env_digest: str,
) -> str:
    """Compute retry deduplication key from fingerprint, project input digest, and env digest."""
    return canon_digest(
        "indraloom.retry_key/v1",
        {
            "fingerprint": str(fingerprint),
            "input_digest": str(input_digest),
            "env_digest": str(env_digest),
        },
    )


def _has_executed_test_assertions(combined_text: str, details: dict[str, Any], error_type: str) -> bool:
    if error_type == "AssertionError" or "AssertionError" in combined_text:
        return True
    if details.get("failed"):
        return True
    if re.search(r"\bRan \d+ tests? in\b", combined_text) and "FAILED" in combined_text:
        return True
    if error_type in _APP_EXCEPTION_TYPES and error_type not in (
        "FileNotFoundError",
        "ModuleNotFoundError",
        "ImportError",
        "SyntaxError",
    ):
        return True
    return False


def classify_check_evidence(
    ev: dict[str, Any],
    receipt: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Classify a single non-passing check evidence + execution receipt generically."""
    status = ev.get("status")
    if status == "pass":
        return None

    check_id = str(ev.get("id") or "")
    details = ev.get("details") if isinstance(ev.get("details"), dict) else {}
    rec_witness = receipt.get("witness") if isinstance(receipt, dict) else None
    witness_dict = (
        rec_witness
        if isinstance(rec_witness, dict)
        else (details.get("witness") if isinstance(details.get("witness"), dict) else {})
    )

    error_type = str(details.get("error_type") or witness_dict.get("error_type") or "")
    tb_tail = str(details.get("traceback_tail") or witness_dict.get("traceback_tail") or "")
    err_msg = str(details.get("error") or witness_dict.get("error") or "")
    summary = str(ev.get("summary") or "")
    exit_code = details.get("exit_code", details.get("code", witness_dict.get("exit_code")))
    timed_out = bool(details.get("timed_out") or witness_dict.get("timed_out"))
    rt_versions = (
        receipt.get("runtime_versions")
        if isinstance(receipt, dict) and isinstance(receipt.get("runtime_versions"), dict)
        else (details.get("runtime_versions") if isinstance(details.get("runtime_versions"), dict) else {})
    )
    eff_interp = (
        receipt.get("effective_interpreter")
        if isinstance(receipt, dict)
        else details.get("effective_interpreter")
    )
    lockfile_digest = (
        receipt.get("lockfile_digest") if isinstance(receipt, dict) else details.get("lockfile_digest")
    )
    sanitized_cmd = (
        receipt.get("sanitized_command")
        if isinstance(receipt, dict) and isinstance(receipt.get("sanitized_command"), list)
        else (details.get("sanitized_command") if isinstance(details.get("sanitized_command"), list) else [])
    )

    combined_text = "\n".join(part for part in (err_msg, tb_tail, summary) if part)
    assertions_ran = _has_executed_test_assertions(combined_text, details, error_type)

    # Guard: ordinary AssertionError or application exception inside executed tests is ALWAYS failed_check.
    if assertions_ran:
        error_kind = "failed_check"
    elif timed_out or error_type == "TimeoutExpired" or "strong_isolation_unavailable" in combined_text:
        error_kind = "infra_error"
    elif (
        error_type == "FileNotFoundError"
        or "No such file or directory" in err_msg
        or "command not found" in combined_text.lower()
        or exit_code == 127
    ):
        error_kind = "environment_setup_error"
    elif (
        error_type in ("ModuleNotFoundError", "ImportError")
        or "No module named " in combined_text
        or "ERROR collecting " in combined_text
        or "ImportError while importing test module" in combined_text
    ):
        error_kind = "environment_setup_error"
    elif (
        (error_type == "SyntaxError" and not details.get("executed"))
        or _PYTHON_VERSION_SYNTAX_RE.search(combined_text)
        or (
            ("OperationalError" in error_type or "OperationalError" in combined_text)
            and _SQLITE_VERSION_SYNTAX_RE.search(combined_text)
            and bool(rt_versions.get("sqlite") or not details.get("executed"))
        )
    ):
        error_kind = "environment_setup_error"
    elif status == "inconclusive":
        if "Truncated output" in combined_text or error_type == "ExecutionError":
            error_kind = "infra_error"
        elif "Blocked by prerequisite" in summary:
            error_kind = "infra_error"
        else:
            error_kind = "infra_error" if "timed out" in combined_text.lower() else "failed_check"
    else:
        error_kind = "failed_check"

    witness_excerpt = tb_tail or err_msg or summary
    location = None
    m_loc = re.search(r'File "([^"]+)", line \d+', witness_excerpt)
    if m_loc:
        location = Path(m_loc.group(1)).name
    fp = compute_failure_fingerprint(
        error_kind=error_kind,
        stage="verify",
        check_id=check_id,
        witness_text=f"{error_type}:{witness_excerpt}",
        location=location,
    )
    env_dig = compute_env_digest(
        effective_interpreter=eff_interp,
        runtime_versions=rt_versions,
        lockfile_digest=lockfile_digest,
        sanitized_command=sanitized_cmd,
    )
    return {
        "check_id": check_id,
        "status": status,
        "error_kind": error_kind,
        "error_type": error_type or None,
        "summary": summary,
        "witness_excerpt": witness_excerpt[-800:] if witness_excerpt else "",
        "failure_fingerprint": fp,
        "env_digest": env_dig,
        "effective_interpreter": eff_interp,
        "runtime_versions": rt_versions,
        "lockfile_digest": lockfile_digest,
        "sanitized_command": sanitized_cmd,
    }


def classify_verification_run(
    verification: dict[str, Any],
    report: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Classify all non-passing checks and assurance obligation gaps in a verification run."""
    src = report if isinstance(report, dict) and report.get("evidence") else verification
    evidence = src.get("evidence") if isinstance(src.get("evidence"), list) else []
    receipts = src.get("execution_receipts") if isinstance(src.get("execution_receipts"), list) else []
    by_check = {
        str(r.get("check_id")): r
        for r in receipts
        if isinstance(r, dict) and isinstance(r.get("check_id"), str)
    }

    findings: list[dict[str, Any]] = []
    for ev in evidence:
        if not isinstance(ev, dict):
            continue
        item = classify_check_evidence(ev, by_check.get(str(ev.get("id") or "")))
        if item is not None:
            findings.append(item)
    return findings


def _compute_repair_budget_metrics(
    task: dict[str, Any],
    *,
    failure_fingerprint: str,
    elapsed_seconds: float = 0.0,
    total_cost: float = 0.0,
    pending_cost: float = 0.0,
    now_utc: datetime | None = None,
) -> tuple[int, dict[str, Any] | None, int, float, float, datetime, dict[str, Any]]:
    attempts_map = task.get("repair_attempts") or {}
    fp_entry = attempts_map.get(failure_fingerprint) if isinstance(attempts_map, dict) else None
    hist = task.get("repair_history") or []
    counted_hist = [h for h in hist if isinstance(h, dict) and h.get("counts_toward_budget", True)]
    fp_hist_count = sum(1 for h in counted_hist if h.get("failure_fingerprint") == failure_fingerprint)
    fp_count = max(int((fp_entry or {}).get("count", 0) or 0), fp_hist_count)

    budget_state = dict(task.get("repair_budget_state") or {})
    total_count = max(int(budget_state.get("total_attempts", 0) or 0), len(counted_hist))

    now_dt = _now_utc(now_utc)
    ts_candidates: list[datetime] = []
    for raw_ts in (
        budget_state.get("first_repair_started_at"),
        budget_state.get("max_observed_event_ts"),
        *(h.get("recorded_at") for h in hist if isinstance(h, dict)),
    ):
        if isinstance(raw_ts, str) and raw_ts.strip():
            try:
                ts_candidates.append(_parse_utc(raw_ts))
            except ValueError:
                pass
    if ts_candidates:
        first_raw = budget_state.get("first_repair_started_at")
        try:
            first_dt = _parse_utc(str(first_raw)) if first_raw else min(ts_candidates)
        except ValueError:
            first_dt = min(ts_candidates)
        max_ts = max(ts_candidates)
        eff_now = max(now_dt, max_ts)
        wall_elapsed = max(0.0, (eff_now - first_dt).total_seconds())
    else:
        eff_now = now_dt
        wall_elapsed = 0.0

    sum_dur = max(
        float(budget_state.get("total_duration_seconds") or 0.0),
        sum(max(0.0, float(h.get("duration_seconds") or 0.0)) for h in hist if isinstance(h, dict)),
    )
    effective_elapsed = round(max(max(0.0, float(elapsed_seconds or 0.0)), wall_elapsed, sum_dur), 6)

    hist_cost = sum(max(0.0, float(h.get("cost") or 0.0)) for h in hist if isinstance(h, dict))
    recorded_cost = max(float(budget_state.get("total_cost") or 0.0), hist_cost)
    effective_cost = round(
        max(0.0, float(total_cost or 0.0), recorded_cost) + max(0.0, float(pending_cost or 0.0)), 6
    )
    return fp_count, fp_entry, total_count, effective_elapsed, effective_cost, eff_now, budget_state


def evaluate_retry_budget(
    task: dict[str, Any],
    *,
    failure_fingerprint: str,
    retry_key: str,
    error_kind: str,
    transient_evidence: bool = False,
    max_attempts_per_fingerprint: int = DEFAULT_MAX_ATTEMPTS_PER_FP,
    max_total_repair_attempts: int = DEFAULT_MAX_TOTAL_REPAIR_ATTEMPTS,
    elapsed_seconds: float = 0.0,
    max_seconds: float | None = None,
    total_cost: float = 0.0,
    max_cost: float | None = None,
    pending_cost: float = 0.0,
    pre_input_digest: str | None = None,
    pre_env_digest: str | None = None,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Check monotonic fingerprint, task, time, cost repair budgets and no-progress retry rules."""
    fp_count, fp_entry, total_count, eff_elapsed, eff_cost, _, budget_state = _compute_repair_budget_metrics(
        task,
        failure_fingerprint=failure_fingerprint,
        elapsed_seconds=elapsed_seconds,
        total_cost=total_cost,
        pending_cost=pending_cost,
        now_utc=now_utc,
    )
    last_retry_key = (fp_entry or {}).get("last_retry_key")
    is_transient = bool(transient_evidence and error_kind == "infra_error")

    base: dict[str, Any] = {
        "fingerprint_attempts": fp_count,
        "fingerprint_max": max_attempts_per_fingerprint,
        "remaining_fingerprint_attempts": max(0, max_attempts_per_fingerprint - fp_count),
        "total_attempts": total_count,
        "total_max": max_total_repair_attempts,
        "remaining_total_attempts": max(0, max_total_repair_attempts - total_count),
        "elapsed_seconds": eff_elapsed,
        "max_seconds": max_seconds,
        "remaining_seconds": round(max(0.0, max_seconds - eff_elapsed), 6)
        if max_seconds is not None
        else None,
        "total_cost": eff_cost,
        "max_cost": max_cost,
        "remaining_cost": round(max(0.0, max_cost - eff_cost), 6) if max_cost is not None else None,
    }

    if task.get("status") == "blocked" and bool(budget_state.get("escalated")):
        return {
            "allowed": False,
            "escalated": True,
            "blocked_reason": str(budget_state.get("escalated_reason") or "repair_budget_exhausted"),
            **base,
        }
    if fp_count >= max_attempts_per_fingerprint or total_count >= max_total_repair_attempts:
        return {
            "allowed": False,
            "escalated": True,
            "blocked_reason": "repair_budget_exhausted",
            **base,
        }
    if max_seconds is not None and eff_elapsed > max_seconds:
        return {
            "allowed": False,
            "escalated": True,
            "blocked_reason": "repair_time_budget_exceeded",
            **base,
        }
    if max_cost is not None and eff_cost > max_cost:
        return {
            "allowed": False,
            "escalated": True,
            "blocked_reason": "repair_cost_budget_exceeded",
            **base,
        }
    if last_retry_key is not None and last_retry_key == retry_key and not is_transient:
        return {
            "allowed": False,
            "escalated": False,
            "blocked_reason": "no_progress_identical_retry",
            **base,
        }
    return {
        "allowed": True,
        "escalated": False,
        "blocked_reason": None,
        **base,
    }


def _find_conflicting_lease(
    task: dict[str, Any],
    *,
    work_item_id: str | None,
    failure_fingerprint: str,
    actor: str,
    attempt_id: str | None,
    eff_now: datetime,
) -> dict[str, Any] | None:
    leases = task.get("repair_leases") or {}
    if isinstance(leases, dict) and work_item_id and isinstance(leases.get(work_item_id), dict):
        cur = dict(leases[work_item_id])
        exp = cur.get("expires_at")
        unexpired = True
        if isinstance(exp, str) and exp.strip():
            try:
                unexpired = _parse_utc(exp) > eff_now
            except ValueError:
                unexpired = True
        if unexpired and (attempt_id is None or cur.get("attempt_id") != attempt_id):
            return cur
    budget_state = task.get("repair_budget_state") or {}
    active = budget_state.get("active_attempt")
    if isinstance(active, dict) and work_item_id:
        exp = active.get("expires_at")
        unexpired = True
        if isinstance(exp, str) and exp.strip():
            try:
                unexpired = _parse_utc(exp) > eff_now
            except ValueError:
                unexpired = True
        if (
            unexpired
            and (
                active.get("work_item_id") == work_item_id
                or active.get("failure_fingerprint") == failure_fingerprint
            )
            and active.get("actor") != actor
            and (attempt_id is None or active.get("attempt_id") != attempt_id)
        ):
            return dict(active)
    return None


def _attempt_repair_step_unlocked(
    root_res: Path,
    tdir: Path,
    task_id: str,
    *,
    failure_fingerprint: str,
    retry_key: str,
    error_kind: str,
    check_id: str | None = None,
    stage: str | None = None,
    command: str | None = None,
    work_item_id: str | None = None,
    attempt_id: str | None = None,
    phase: str = "attempted",
    pre_input_digest: str | None = None,
    pre_env_digest: str | None = None,
    cost: float = 0.0,
    duration_seconds: float = 0.0,
    transient_evidence: bool = False,
    max_attempts_per_fingerprint: int = DEFAULT_MAX_ATTEMPTS_PER_FP,
    max_total_repair_attempts: int = DEFAULT_MAX_TOTAL_REPAIR_ATTEMPTS,
    max_seconds: float | None = None,
    max_cost: float | None = None,
    lease_ttl_seconds: int | None = None,
    actor: str = "agent",
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    task, _ = _replay_events_unlocked(tdir)
    _, _, _, _, _, eff_now, _ = _compute_repair_budget_metrics(
        task,
        failure_fingerprint=failure_fingerprint,
        now_utc=now_utc,
    )
    if phase == "started" and work_item_id:
        conflict = _find_conflicting_lease(
            task,
            work_item_id=work_item_id,
            failure_fingerprint=failure_fingerprint,
            actor=actor,
            attempt_id=attempt_id,
            eff_now=eff_now,
        )
        if conflict is not None:
            verdict = evaluate_retry_budget(
                task,
                failure_fingerprint=failure_fingerprint,
                retry_key=retry_key,
                error_kind=error_kind,
                transient_evidence=transient_evidence,
                max_attempts_per_fingerprint=max_attempts_per_fingerprint,
                max_total_repair_attempts=max_total_repair_attempts,
                max_seconds=max_seconds,
                max_cost=max_cost,
                pre_input_digest=pre_input_digest,
                pre_env_digest=pre_env_digest,
                now_utc=now_utc,
            )
            return {
                **verdict,
                "allowed": False,
                "escalated": bool(task.get("status") == "blocked" and verdict.get("escalated")),
                "blocked_reason": "repair_work_item_locked",
                "lease": conflict,
                "task": task,
            }

    verdict = evaluate_retry_budget(
        task,
        failure_fingerprint=failure_fingerprint,
        retry_key=retry_key,
        error_kind=error_kind,
        transient_evidence=transient_evidence,
        max_attempts_per_fingerprint=max_attempts_per_fingerprint,
        max_total_repair_attempts=max_total_repair_attempts,
        pending_cost=cost,
        max_seconds=max_seconds,
        max_cost=max_cost,
        pre_input_digest=pre_input_digest,
        pre_env_digest=pre_env_digest,
        now_utc=now_utc,
    )
    limits_detail = {
        "max_attempts_per_fingerprint": max_attempts_per_fingerprint,
        "max_total_repair_attempts": max_total_repair_attempts,
        "max_seconds": max_seconds,
        "max_cost": max_cost,
    }
    now_dt = _now_utc(now_utc)
    if verdict["escalated"]:
        already_escalated = task.get("status") == "blocked" and bool(
            (task.get("repair_budget_state") or {}).get("escalated")
        )
        updated = _record_repair_attempt_unlocked(
            tdir,
            task_id,
            failure_fingerprint=failure_fingerprint,
            retry_key=retry_key,
            error_kind=error_kind,
            attempt_id=attempt_id,
            work_item_id=work_item_id,
            phase="escalated",
            counts_toward_budget=False if already_escalated else False,
            check_id=check_id,
            stage=stage,
            command=command,
            status="escalated",
            blocked_reason=verdict["blocked_reason"],
            escalated=True,
            new_status="blocked",
            pre_input_digest=pre_input_digest,
            pre_env_digest=pre_env_digest,
            cost=0.0 if already_escalated else cost,
            duration_seconds=duration_seconds,
            release_lease=True,
            details={"limits": limits_detail},
            actor=actor,
            now_utc=now_dt,
        )
        return {
            **verdict,
            "task": updated,
            "attempt_id": (updated.get("repair_budget_state") or {}).get("last_attempt_id"),
        }

    if not verdict["allowed"]:
        updated = _record_repair_attempt_unlocked(
            tdir,
            task_id,
            failure_fingerprint=failure_fingerprint,
            retry_key=retry_key,
            error_kind=error_kind,
            attempt_id=attempt_id,
            work_item_id=work_item_id,
            phase="blocked",
            counts_toward_budget=True,
            check_id=check_id,
            stage=stage,
            command=command,
            status="blocked",
            blocked_reason=verdict["blocked_reason"],
            escalated=False,
            pre_input_digest=pre_input_digest,
            pre_env_digest=pre_env_digest,
            cost=cost,
            duration_seconds=duration_seconds,
            release_lease=False,
            details={"limits": limits_detail},
            actor=actor,
            now_utc=now_dt,
        )
        fp_c, _, tot_c, eff_el, eff_co, _, _ = _compute_repair_budget_metrics(
            updated, failure_fingerprint=failure_fingerprint, now_utc=now_dt
        )
        out_blk: dict[str, Any] = {
            **verdict,
            "fingerprint_attempts": fp_c,
            "remaining_fingerprint_attempts": max(0, max_attempts_per_fingerprint - fp_c),
            "total_attempts": tot_c,
            "remaining_total_attempts": max(0, max_total_repair_attempts - tot_c),
            "elapsed_seconds": eff_el,
            "remaining_seconds": round(max(0.0, max_seconds - eff_el), 6)
            if max_seconds is not None
            else None,
            "total_cost": eff_co,
            "remaining_cost": round(max(0.0, max_cost - eff_co), 6) if max_cost is not None else None,
            "task": updated,
            "attempt_id": (updated.get("repair_budget_state") or {}).get("last_attempt_id"),
        }
        if verdict["blocked_reason"] == "no_progress_identical_retry":
            out_blk["identical_retry_no_change"] = True
            out_blk["recommendation"] = (
                "Identical retry blocked (unchanged failure_fingerprint, input_digest, env_digest). "
                "Modify implementation or environment before re-verifying, or escalate."
            )
        return out_blk

    lease_exp = None
    if phase == "started" and lease_ttl_seconds is not None and lease_ttl_seconds > 0:
        lease_exp = _fmt_utc(eff_now + timedelta(seconds=int(lease_ttl_seconds)))
    updated = _record_repair_attempt_unlocked(
        tdir,
        task_id,
        failure_fingerprint=failure_fingerprint,
        retry_key=retry_key,
        error_kind=error_kind,
        attempt_id=attempt_id,
        work_item_id=work_item_id,
        phase=phase,
        counts_toward_budget=True,
        check_id=check_id,
        stage=stage,
        command=command,
        status=phase,
        pre_input_digest=pre_input_digest,
        pre_env_digest=pre_env_digest,
        cost=cost,
        duration_seconds=duration_seconds,
        lease_expires_at=lease_exp,
        details={"limits": limits_detail},
        actor=actor,
        now_utc=now_dt,
    )
    post_verdict = evaluate_retry_budget(
        updated,
        failure_fingerprint=failure_fingerprint,
        retry_key=retry_key,
        error_kind=error_kind,
        transient_evidence=transient_evidence,
        max_attempts_per_fingerprint=max_attempts_per_fingerprint,
        max_total_repair_attempts=max_total_repair_attempts,
        max_seconds=max_seconds,
        max_cost=max_cost,
        now_utc=now_dt,
    )
    return {
        **verdict,
        "fingerprint_attempts": post_verdict["fingerprint_attempts"],
        "remaining_fingerprint_attempts": post_verdict["remaining_fingerprint_attempts"],
        "total_attempts": post_verdict["total_attempts"],
        "remaining_total_attempts": post_verdict["remaining_total_attempts"],
        "elapsed_seconds": post_verdict["elapsed_seconds"],
        "remaining_seconds": post_verdict["remaining_seconds"],
        "total_cost": post_verdict["total_cost"],
        "remaining_cost": post_verdict["remaining_cost"],
        "attempt_id": (updated.get("repair_budget_state") or {}).get("last_attempt_id"),
        "task": updated,
    }


def attempt_repair_step(
    root: Path,
    task_id: str,
    *,
    failure_fingerprint: str,
    retry_key: str,
    error_kind: str,
    check_id: str | None = None,
    stage: str | None = None,
    command: str | None = None,
    work_item_id: str | None = None,
    attempt_id: str | None = None,
    phase: str = "attempted",
    pre_input_digest: str | None = None,
    pre_env_digest: str | None = None,
    cost: float = 0.0,
    duration_seconds: float = 0.0,
    transient_evidence: bool = False,
    max_attempts_per_fingerprint: int = DEFAULT_MAX_ATTEMPTS_PER_FP,
    max_total_repair_attempts: int = DEFAULT_MAX_TOTAL_REPAIR_ATTEMPTS,
    max_seconds: float | None = None,
    max_cost: float | None = None,
    lease_ttl_seconds: int | None = None,
    actor: str = "agent",
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Enforce retry budgets atomically under task lock and record repair attempt or escalation."""
    root_res = Path(root).resolve()
    tdir = _task_dir(root_res, task_id, create=False)
    if not (tdir / "events.jsonl").is_file():
        raise ValueError(f"Unknown task: {task_id!r}")
    with locked_dir(tdir):
        res = _attempt_repair_step_unlocked(
            root_res,
            tdir,
            task_id,
            failure_fingerprint=failure_fingerprint,
            retry_key=retry_key,
            error_kind=error_kind,
            check_id=check_id,
            stage=stage,
            command=command,
            work_item_id=work_item_id,
            attempt_id=attempt_id,
            phase=phase,
            pre_input_digest=pre_input_digest,
            pre_env_digest=pre_env_digest,
            cost=cost,
            duration_seconds=duration_seconds,
            transient_evidence=transient_evidence,
            max_attempts_per_fingerprint=max_attempts_per_fingerprint,
            max_total_repair_attempts=max_total_repair_attempts,
            max_seconds=max_seconds,
            max_cost=max_cost,
            lease_ttl_seconds=lease_ttl_seconds,
            actor=actor,
            now_utc=now_utc,
        )
    if res["escalated"] or not res["allowed"]:
        res["work_items"] = build_repair_work_items(
            root_res,
            task_id,
            max_attempts_per_fingerprint=max_attempts_per_fingerprint,
            max_total_repair_attempts=max_total_repair_attempts,
            max_seconds=max_seconds,
            max_cost=max_cost,
            now_utc=now_utc,
        )
    return res


def _downstream_stage_count(stages: list[dict[str, Any]], stage_ref: str | None) -> int:
    if not stage_ref:
        return 0
    matched = {
        st["id"]
        for st in stages
        if st["id"] == stage_ref or (":" in st["id"] and st["id"].split(":", 1)[1] == stage_ref)
    }
    if not matched:
        return 0
    affected = set(matched)
    changed = True
    while changed:
        changed = False
        for st in stages:
            sid = st["id"]
            if sid in affected:
                continue
            if any(dep in affected for dep in st.get("needs", [])):
                affected.add(sid)
                changed = True
    return len(affected)


def _check_dependency_fanout(cfg_checks: dict[str, Any], check_id: str) -> int:
    affected = {check_id}
    changed = True
    while changed:
        changed = False
        for cid, spec in cfg_checks.items():
            if cid not in affected and any(dep in affected for dep in spec.get("needs", [])):
                affected.add(cid)
                changed = True
    return len(affected) - 1


def _resolve_effective_limits(
    task: dict[str, Any],
    *,
    max_attempts_per_fingerprint: int = DEFAULT_MAX_ATTEMPTS_PER_FP,
    max_total_repair_attempts: int = DEFAULT_MAX_TOTAL_REPAIR_ATTEMPTS,
    max_seconds: float | None = None,
    max_cost: float | None = None,
) -> tuple[int, int, float | None, float | None]:
    """Resolve monotonic tightest limits seen across caller args and prior repair events."""
    eff_fp = int(max_attempts_per_fingerprint)
    eff_total = int(max_total_repair_attempts)
    eff_sec = float(max_seconds) if max_seconds is not None else None
    eff_cost = float(max_cost) if max_cost is not None else None

    for item in task.get("repair_history") or []:
        if not isinstance(item, dict):
            continue
        det = item.get("details")
        lim = det.get("limits") if isinstance(det, dict) else None
        if not isinstance(lim, dict):
            continue
        if lim.get("max_attempts_per_fingerprint") is not None:
            eff_fp = min(eff_fp, max(1, int(lim["max_attempts_per_fingerprint"])))
        if lim.get("max_total_repair_attempts") is not None:
            eff_total = min(eff_total, max(1, int(lim["max_total_repair_attempts"])))
        if lim.get("max_seconds") is not None:
            v = max(0.0, float(lim["max_seconds"]))
            eff_sec = v if eff_sec is None else min(eff_sec, v)
        if lim.get("max_cost") is not None:
            v = max(0.0, float(lim["max_cost"]))
            eff_cost = v if eff_cost is None else min(eff_cost, v)
    return eff_fp, eff_total, eff_sec, eff_cost


def build_repair_work_items(
    root: Path,
    task_id: str,
    *,
    max_attempts_per_fingerprint: int = DEFAULT_MAX_ATTEMPTS_PER_FP,
    max_total_repair_attempts: int = DEFAULT_MAX_TOTAL_REPAIR_ATTEMPTS,
    max_seconds: float | None = None,
    max_cost: float | None = None,
    now_utc: datetime | None = None,
    task_override: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Build sorted indraloom.work_item/v1 backlog ordered by dependency unlock fanout (read-only)."""
    root_res = Path(root).resolve()
    task = task_override if task_override is not None else load_task(root_res, task_id)
    eff_fp, eff_total, eff_sec, eff_cost = _resolve_effective_limits(
        task,
        max_attempts_per_fingerprint=max_attempts_per_fingerprint,
        max_total_repair_attempts=max_total_repair_attempts,
        max_seconds=max_seconds,
        max_cost=max_cost,
    )
    max_attempts_per_fingerprint = eff_fp
    max_total_repair_attempts = eff_total
    attempt = int(task.get("attempt", 1))
    route = task.get("route") or {}
    stages = list(route.get("stages") or [])
    verify_stage_ids = [
        st["id"]
        for st in stages
        if st.get("verified")
        or st.get("step") in ("verify", "readiness")
        or st.get("capability") == "verification.evidence"
    ]
    verify_stage = verify_stage_ids[0] if verify_stage_ids else None

    try:
        cfg = load_config(root_res)
        cfg_checks = cfg.get("checks") or {}
    except ValueError:
        cfg_checks = {}

    # Compile obligations read-only so unbound obligations are NEVER dropped.
    obligations: list[dict[str, Any]] = []
    unbound_obs: list[str] = []
    discovery_issues: list[str] = []
    if (root_res / "indraloom.toml").is_file() or task.get("discovered_plan_digest"):
        try:
            from .assurance.compiler import compile_assurance_plan

            compiled = compile_assurance_plan(
                root_res, task=task.get("intent", ""), base=task.get("base"), task_id=task_id
            )
            obligations = list(compiled.get("obligations") or [])
            unbound_obs = list(compiled.get("unbound_required_obligations") or [])
            discovery_issues = compiled.get("discovered_invariants", {}).get("issues", [])
        except (OSError, ValueError):
            if task.get("discovered_plan_digest"):
                raise

    cur_subject = core_digest(dict(_inputs(root_res)))
    last_ver = task.get("last_verification")
    has_matching_ver = isinstance(last_ver, dict) and last_ver.get("task_id") == task_id
    open_qs = list_questions(root_res, task_id, include_closed=False)
    drift = check_rebind(root_res, task_id)
    done_cps = completed_checkpoints(task)
    _, _, total_repair_count, _, _, eff_now, _ = _compute_repair_budget_metrics(
        task, failure_fingerprint="__summary__", now_utc=now_utc
    )
    leases = task.get("repair_leases") or {}

    raw_items: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    def _add_item(**kwargs: Any) -> None:
        wid = kwargs["work_item_id"]
        if wid in seen_ids:
            return
        seen_ids.add(wid)
        raw_items.append(kwargs)

    # 1. Rebind drift
    if drift["rebind_required"]:
        _add_item(
            work_item_id=f"wi-rebind-{task_id}",
            reason_code="stale_checkpoint",
            failure_fingerprint=None,
            source="context_rebind",
            blocker=f"Workspace drifted ({', '.join(drift['drifted_fields'])}); rebind required.",
            stage=None,
            required_authority="human_user",
            next_action=f"Confirm rebind with `indraloom task resume {task_id} --rebind`.",
            command=f"indraloom task resume {task_id} --rebind",
            exit_criteria=["Task bound to current repo/worktree/branch/HEAD."],
            budget={
                "fingerprint_attempts": 0,
                "fingerprint_max": max_attempts_per_fingerprint,
                "total_attempts": total_repair_count,
                "total_max": max_total_repair_attempts,
            },
            unlocks_count=len(stages) + len(obligations),
        )

    # 2. Open blocking/critical human decisions
    for q in open_qs:
        if q.get("severity") not in ("blocking", "critical"):
            continue
        qid = str(q["question_id"])
        reach = sum(_downstream_stage_count(stages, b) for b in q.get("blocked_nodes") or [q.get("stage")])
        _add_item(
            work_item_id=f"wi-decision-{qid}",
            reason_code="missing_decision",
            failure_fingerprint=None,
            source=qid,
            blocker=str(q.get("problem") or q.get("unknown") or f"Open decision {qid}"),
            stage=q.get("stage"),
            required_authority="human_user",
            next_action=f"Present question {qid} to user and record answer via `indraloom task answer {task_id} --question {qid}`.",
            command=f"indraloom task questions {task_id}",
            exit_criteria=[
                f"Valid decision recorded for {qid}",
                f"Run `indraloom verify --task-id {task_id}`",
            ],
            budget={
                "fingerprint_attempts": 0,
                "fingerprint_max": max_attempts_per_fingerprint,
                "total_attempts": total_repair_count,
                "total_max": max_total_repair_attempts,
            },
            unlocks_count=max(1, reach),
        )

    # 3. Rule provenance gate
    if any(st.get("step") == "scope" or st.get("id") == "lifecycle:scope" for st in stages):
        ok_prov, prov_reasons = check_rule_provenance_gate(root_res, task_id)
        if not ok_prov:
            _add_item(
                work_item_id=f"wi-rules-{task_id}",
                reason_code="missing_decision",
                failure_fingerprint=None,
                source="rule_provenance",
                blocker=f"Unresolved rule provenance gate: {', '.join(prov_reasons)}",
                stage="lifecycle:scope",
                required_authority="human_user",
                next_action=f"Resolve unconfirmed high-impact business rules via `indraloom task questions {task_id}`.",
                command=f"indraloom task questions {task_id}",
                exit_criteria=["All high-impact rules confirmed or declined with user authority"],
                budget={
                    "fingerprint_attempts": 0,
                    "fingerprint_max": max_attempts_per_fingerprint,
                    "total_attempts": total_repair_count,
                    "total_max": max_total_repair_attempts,
                },
                unlocks_count=max(1, _downstream_stage_count(stages, "lifecycle:scope")),
            )

    # 4. Verification failures & execution receipt classifications
    if has_matching_ver:
        findings = classify_verification_run(last_ver)
        for finding in findings:
            cid = finding["check_id"]
            fp = finding["failure_fingerprint"]
            err_kind = finding["error_kind"]
            cfg_c = cfg_checks.get(cid) or {}
            san_cmd = finding.get("sanitized_command") or cfg_c.get("argv") or []
            cmd_str = (
                shlex.join([str(x) for x in san_cmd]) if san_cmd else f"indraloom verify --task-id {task_id}"
            )
            rkey = compute_retry_key(
                fingerprint=fp,
                input_digest=cur_subject,
                env_digest=finding["env_digest"],
            )
            bud = evaluate_retry_budget(
                task,
                failure_fingerprint=fp,
                retry_key=rkey,
                error_kind=err_kind,
                max_attempts_per_fingerprint=max_attempts_per_fingerprint,
                max_total_repair_attempts=max_total_repair_attempts,
                max_seconds=eff_sec,
                max_cost=eff_cost,
                pre_input_digest=cur_subject,
                pre_env_digest=finding["env_digest"],
                now_utc=now_utc,
            )

            bound_ob_count = sum(1 for o in obligations if cid in (o.get("checks") or []))
            dep_checks = _check_dependency_fanout(cfg_checks, cid) if cid in cfg_checks else 0
            stage_reach = _downstream_stage_count(stages, verify_stage)
            # Active verification failure blocks verification + completion + bound obligations + dependent checks
            base_unlock = 1 + bound_ob_count + dep_checks + max(stage_reach, len(stages))
            if err_kind == "environment_setup_error":
                base_unlock += len(cfg_checks) + len(obligations)

            wid = f"wi-check-{cid}-{fp[:8]}"
            cur_lease = leases.get(wid) if isinstance(leases, dict) else None
            active_lease = None
            if isinstance(cur_lease, dict):
                exp = cur_lease.get("expires_at")
                unexpired = True
                if isinstance(exp, str) and exp.strip():
                    try:
                        unexpired = _parse_utc(exp) > eff_now
                    except ValueError:
                        unexpired = True
                if unexpired:
                    active_lease = dict(cur_lease)

            eff_reason = err_kind
            req_auth = "agent"
            if err_kind == "environment_setup_error":
                req_perms = ["environment_config", "workspace_write", "verification_run"]
            else:
                req_perms = ["workspace_write", "verification_run"]
            action_cmd = f"indraloom task repair {task_id} --work-item {wid}"

            fp_rec = (task.get("repair_attempts") or {}).get(fp) or {}
            had_blocked_identical = (
                fp_rec.get("last_status") in ("blocked", "no_progress")
                or fp_rec.get("blocked_reason") == "no_progress_identical_retry"
            )
            if bud["escalated"]:
                eff_reason = bud["blocked_reason"] or "repair_budget_exhausted"
                req_auth = "human_user"
                req_perms = ["human_approval"]
                action_cmd = f"indraloom task status {task_id}"
                next_act = (
                    f"Repair budget exhausted for check {cid!r} ({err_kind}); escalate to human owner "
                    f"with witness and remaining obligations."
                )
            elif (
                not bud["allowed"]
                and bud["blocked_reason"] == "no_progress_identical_retry"
                and had_blocked_identical
            ):
                eff_reason = "no_progress_identical_retry"
                next_act = (
                    f"Blocked identical retry for check {cid!r}; change code, interpreter/environment, "
                    f"or command before running `{action_cmd}` and `{cmd_str}`."
                )
            elif err_kind == "environment_setup_error":
                next_act = (
                    f"Start repair via `{action_cmd}`, fix execution environment/interpreter for check {cid!r} "
                    f"(observed interpreter={finding.get('effective_interpreter')}, "
                    f"versions={finding.get('runtime_versions')}), rerun targeted check `{cmd_str}`, then full verify."
                )
            else:
                next_act = (
                    f"Start repair via `{action_cmd}`, fix failure in check {cid!r} "
                    f"({finding.get('error_type') or err_kind}), rerun `{cmd_str}`, then run `indraloom verify --task-id {task_id}`."
                )

            _add_item(
                work_item_id=wid,
                reason_code=eff_reason,
                failure_fingerprint=fp,
                source=cid,
                blocker=f"{err_kind} in check {cid!r}: {finding.get('summary') or finding.get('witness_excerpt')[:120]}",
                stage=verify_stage,
                required_authority=req_auth,
                next_action=next_act,
                command=action_cmd,
                targeted_command=cmd_str,
                failure_classification=err_kind,
                check_id=cid,
                required_permissions=req_perms,
                active_lease=active_lease,
                evidence={
                    "summary": finding.get("summary"),
                    "witness_excerpt": str(finding.get("witness_excerpt") or "")[:180],
                    "error_type": finding.get("error_type"),
                    "exit_code": finding.get("exit_code"),
                    "effective_interpreter": finding.get("effective_interpreter"),
                    "runtime_versions": finding.get("runtime_versions"),
                    "env_digest": finding.get("env_digest"),
                    "report_ref": last_ver.get("report_ref"),
                },
                exit_criteria=[
                    f"Targeted check {cid!r} passes (`{cmd_str}`)",
                    f"Full `indraloom verify --task-id {task_id}` passes on current snapshot",
                ],
                budget={
                    k: v
                    for k, v in {
                        "fingerprint_attempts": bud["fingerprint_attempts"],
                        "fingerprint_max": bud["fingerprint_max"],
                        "remaining_fingerprint_attempts": bud["remaining_fingerprint_attempts"],
                        "total_attempts": bud["total_attempts"],
                        "total_max": bud["total_max"],
                        "remaining_total_attempts": bud["remaining_total_attempts"],
                        "elapsed_seconds": bud["elapsed_seconds"],
                        "max_seconds": bud["max_seconds"],
                        "remaining_seconds": bud["remaining_seconds"],
                        "total_cost": bud["total_cost"],
                        "max_cost": bud["max_cost"],
                        "remaining_cost": bud["remaining_cost"],
                        "retry_key": rkey,
                    }.items()
                    if v is not None
                },
                unlocks_count=base_unlock,
            )

    # 5. Unbound required obligations (including registered task claims).
    gaps = {}
    for ob_id in unbound_obs:
        ob_obj = next((o for o in obligations if o.get("id") == ob_id), {})
        gaps[ob_id] = (
            f"Required assurance obligation {ob_id!r} ({ob_obj.get('severity', 'required')}) is unbound."
        )
    if discovery_issues:
        gaps["task:invariants"] = discovery_issues[0]
    for ob_id, blocker in gaps.items():
        registered = ob_id == "task:invariants"
        target = "all registered invariant methods" if registered else f"obligation {ob_id!r}"
        _add_item(
            work_item_id=f"wi-ob-{ob_id}",
            reason_code="unbound_obligation",
            failure_fingerprint=None,
            source=ob_id,
            blocker=blocker,
            stage=verify_stage,
            required_authority="agent",
            next_action=f"Bind {target} to executable checks in the assurance manifest and run `indraloom verify --task-id {task_id}`.",
            command=f"indraloom obligations --task-id {task_id}" if registered else "indraloom obligations",
            exit_criteria=[
                f"Bind {target} to valid checks",
                f"Full `indraloom verify --task-id {task_id}` passes",
            ],
            budget={
                "fingerprint_attempts": 0,
                "fingerprint_max": max_attempts_per_fingerprint,
                "total_attempts": total_repair_count,
                "total_max": max_total_repair_attempts,
            },
            unlocks_count=max(1, _downstream_stage_count(stages, verify_stage)),
        )

    # 6. Stale / missing checkpoints & authority gaps
    stale_ids_raw = list(task.get("stale_checkpoints") or [])
    stale_rep = None
    if stale_ids_raw:
        from .checkpoints import check_checkpoints_freshness

        stale_rep = check_checkpoints_freshness(root_res, task_id, persist_invalidation=False).get(
            "staleness_report"
        )
    for sid in stale_ids_raw:
        extra_stale = {"staleness_report": stale_rep} if stale_rep is not None else {}
        _add_item(
            work_item_id=f"wi-stale-{sid}",
            reason_code="stale_checkpoint",
            failure_fingerprint=None,
            source=sid,
            blocker=f"Checkpoint {sid!r} is stale and must be recomputed.",
            stage=sid,
            required_authority="agent",
            next_action=f"Recompute and submit fresh checkpoint for {sid!r}.",
            command=f"indraloom task next {task_id}",
            exit_criteria=[f"Fresh checkpoint submitted for {sid!r}"],
            budget={
                "fingerprint_attempts": 0,
                "fingerprint_max": max_attempts_per_fingerprint,
                "total_attempts": total_repair_count,
                "total_max": max_total_repair_attempts,
            },
            unlocks_count=max(1, _downstream_stage_count(stages, sid)),
            **extra_stale,
        )

    # 7. Open blocking review findings -> agent repair work (never a wait for a human)
    review_stage_ids = [
        st["id"]
        for st in stages
        if st.get("step") == "review" or st.get("capability") in ("review.diff", "design.review")
    ]
    default_review_stage = review_stage_ids[0] if review_stage_ids else verify_stage
    persisted_open_findings = [
        f
        for f in list_open_review_findings(
            root_res, task_id, blocking_only=True, current_snapshot_only=False, task=task
        )
        if f.get("review_id")  # structured findings from review.py records
    ]
    for f in persisted_open_findings:
        fid = str(f.get("id") or "")
        dom = str(f.get("domain") or "spec")
        sev = str(f.get("severity") or "high").lower()
        rscope = str(f.get("review_scope") or "code_review")
        repro = f.get("repro") or f.get("counterexample") or ""
        repro_str = repro if isinstance(repro, str) else str(repro)
        f_diff = str(f.get("diff_sha256") or "")
        f_subj = str(f.get("subject_digest") or cur_subject)
        f_stage = default_review_stage
        fp = compute_failure_fingerprint(
            error_kind="review_finding",
            stage=f_stage or rscope,
            check_id=f"{rscope}:{dom}:{fid}",
            witness_text=f"{sev}:{f.get('summary') or ''}:{repro_str}",
        )
        rkey = compute_retry_key(
            fingerprint=fp,
            input_digest=cur_subject,
            env_digest=f_diff or f_subj,
        )
        bud = evaluate_retry_budget(
            task,
            failure_fingerprint=fp,
            retry_key=rkey,
            error_kind="failed_check",
            max_attempts_per_fingerprint=max_attempts_per_fingerprint,
            max_total_repair_attempts=max_total_repair_attempts,
            max_seconds=eff_sec,
            max_cost=eff_cost,
            pre_input_digest=cur_subject,
            pre_env_digest=f_diff or f_subj,
            now_utc=now_utc,
        )
        wid = finding_work_item_id(fid, rscope)
        fp_rec = (task.get("repair_attempts") or {}).get(fp) or {}
        had_blocked_identical = (
            fp_rec.get("last_status") in ("blocked", "no_progress")
            or fp_rec.get("blocked_reason") == "no_progress_identical_retry"
        )
        req_steps = [
            "red_regression_test",
            "fix",
            "re_verify",
            "invalidate_stale_reviews",
            "re_review",
        ]
        if bud["escalated"]:
            eff_reason = bud["blocked_reason"] or "repair_budget_exhausted"
            req_auth = "human_user"
            req_perms = ["human_approval"]
            action_cmd = f"indraloom task status {task_id}"
            next_act = (
                f"Repair budget exhausted for {sev} review finding {fid!r} ({dom}); "
                f"escalate to human owner with repro and bound diff {f_diff[:12]}."
            )
        elif (
            not bud["allowed"]
            and bud["blocked_reason"] == "no_progress_identical_retry"
            and had_blocked_identical
        ):
            eff_reason = "no_progress_identical_retry"
            req_auth = "agent"
            req_perms = ["workspace_write", "verification_run"]
            action_cmd = f"indraloom task repair {task_id} --work-item {wid}"
            next_act = (
                f"Blocked identical retry for review finding {fid!r}; add a failing regression test and modify "
                f"code/spec so diff_sha256 changes before retrying `{action_cmd}`."
            )
        else:
            eff_reason = "failed_check"
            req_auth = "agent"
            req_perms = ["workspace_write", "verification_run"]
            action_cmd = f"indraloom task repair {task_id} --work-item {wid}"
            next_act = (
                f"Repair {sev} {dom} review finding {fid!r}: "
                f"(1) reproduce with a failing assertion containing {fid!r} and run "
                f"`indraloom verify --task-id {task_id}`, (2) implement fix, "
                f"(3) re-run `indraloom verify --task-id {task_id}`, "
                f"(4) have the host call indraloom.repair.execute_finding_repair_cycle with finding_id={fid!r}, "
                f"review_scope={rscope!r} and independent re_review_runners for {dom!r}."
            )

        _add_item(
            work_item_id=wid,
            reason_code=eff_reason,
            failure_fingerprint=fp,
            source=fid,
            blocker=f"Open {sev} {dom} review finding {fid!r} (diff={f_diff[:12]}): {f.get('summary') or ''}",
            stage=f_stage,
            required_authority=req_auth,
            next_action=next_act,
            command=action_cmd,
            targeted_command=f"indraloom verify --task-id {task_id}",
            failure_classification="review_finding",
            check_id=f"{dom}:{fid}",
            required_permissions=req_perms,
            evidence={
                "finding_id": fid,
                "domain": dom,
                "severity": sev,
                "summary": f.get("summary"),
                "repro": repro,
                "counterexample": f.get("counterexample") or repro,
                "diff_sha256": f_diff,
                "subject_digest": f_subj,
                "env_digest": f_diff or f_subj,
                "review_scope": rscope,
                "review_id": f.get("review_id"),
                "stale": bool(f.get("stale")),
                "required_steps": req_steps,
            },
            exit_criteria=[
                f"Red regression test reproduces finding {fid!r} counterexample before fix",
                f"Fix changes snapshot/diff from {f_diff[:12]} and passes `indraloom verify --task-id {task_id}`",
                f"Stale {rscope} artifacts bound to old diff invalidated",
                f"Fresh independent {rscope} passes with finding {fid!r} resolved or authorized waiver recorded",
            ],
            budget={
                k: v
                for k, v in {
                    "fingerprint_attempts": bud["fingerprint_attempts"],
                    "fingerprint_max": bud["fingerprint_max"],
                    "remaining_fingerprint_attempts": bud["remaining_fingerprint_attempts"],
                    "total_attempts": bud["total_attempts"],
                    "total_max": bud["total_max"],
                    "remaining_total_attempts": bud["remaining_total_attempts"],
                    "elapsed_seconds": bud["elapsed_seconds"],
                    "max_seconds": bud["max_seconds"],
                    "remaining_seconds": bud["remaining_seconds"],
                    "total_cost": bud["total_cost"],
                    "max_cost": bud["max_cost"],
                    "remaining_cost": bud["remaining_cost"],
                    "retry_key": rkey,
                }.items()
                if v is not None
            },
            unlocks_count=max(2, _downstream_stage_count(stages, f_stage) + (2 if sev == "critical" else 1)),
        )

    for sid, blk in sorted((task.get("review_blockers") or {}).items()):
        if sid in done_cps:
            continue
        n_open = len(blk.get("findings") or [])
        _add_item(
            work_item_id=f"wi-review-{sid}",
            reason_code="failed_check",
            failure_fingerprint=None,
            source=sid,
            blocker=f"Review of {sid!r} has {n_open} open blocking finding(s).",
            stage=sid,
            required_authority="agent",
            next_action=(
                f"Fix each open blocking finding, re-run `indraloom verify --task-id {task_id}`, then have the "
                f"reviewer re-check and resubmit {sid!r} with every finding dispositioned."
            ),
            command=f"indraloom task next {task_id}",
            failure_classification="review_finding",
            evidence={
                "findings": list(blk.get("findings") or [])[:10],
                "reviewers": blk.get("reviewers") or [],
            },
            exit_criteria=[f"Review checkpoint for {sid!r} recorded with no open blocking findings"],
            budget={
                "fingerprint_attempts": 0,
                "fingerprint_max": max_attempts_per_fingerprint,
                "total_attempts": total_repair_count,
                "total_max": max_total_repair_attempts,
            },
            unlocks_count=max(1, _downstream_stage_count(stages, sid)),
        )

    try:
        review_mode = review_settings(root_res)["mode"]
    except ValueError:
        review_mode = "auto"
    has_verify_findings = any(
        isinstance(w.get("stage"), str)
        and w["stage"] == verify_stage
        and w["reason_code"] not in ("unbound_obligation",)
        for w in raw_items
    )
    for st in stages:
        sid = st["id"]
        if sid not in set(route.get("required_stages") or []):
            continue
        if sid in done_cps or sid in (task.get("stale_checkpoints") or []):
            continue
        if sid == verify_stage and has_verify_findings:
            continue
        is_review = st.get("step") == "review" or st.get("capability") in ("review.diff", "design.review")
        is_approval = bool(st.get("approval"))
        if (
            is_approval
            and delegation_covering(task, st, require_verified=True, allow_conversational=True) is not None
        ):
            is_approval = False
        if is_review and review_mode != "human":
            is_review = False
        reason_code = "authority_gap" if (is_review or is_approval) else "pending_stage"
        req_auth = "maintainer" if is_review else ("human_user" if is_approval else "agent")
        _add_item(
            work_item_id=f"wi-stage-{sid}",
            reason_code=reason_code,
            failure_fingerprint=None,
            source=sid,
            blocker=f"Required stage {sid!r} is not completed.",
            stage=sid,
            required_authority=req_auth,
            next_action=(
                f"Run `indraloom verify --task-id {task_id}` and submit verify checkpoint."
                if sid == verify_stage
                else f"Complete stage {sid!r} via `indraloom task next {task_id}`."
            ),
            command=f"indraloom verify --task-id {task_id}"
            if sid == verify_stage
            else f"indraloom task next {task_id}",
            exit_criteria=[f"Stage {sid!r} checkpoint recorded on current snapshot"],
            budget={
                "fingerprint_attempts": 0,
                "fingerprint_max": max_attempts_per_fingerprint,
                "total_attempts": total_repair_count,
                "total_max": max_total_repair_attempts,
            },
            unlocks_count=max(0, _downstream_stage_count(stages, sid) - 1),
        )

    # Sort deterministically by highest unlocks_count first (then authority/reason/id)
    reason_order = {
        "environment_setup_error": 0,
        "missing_decision": 1,
        "no_progress_identical_retry": 2,
        "repair_budget_exhausted": 3,
        "failed_check": 4,
        "unbound_obligation": 5,
        "authority_gap": 6,
        "stale_checkpoint": 7,
        "pending_stage": 8,
        "infra_error": 9,
    }
    raw_items.sort(
        key=lambda item: (
            -int(item["unlocks_count"]),
            reason_order.get(str(item["reason_code"]), 99),
            str(item["work_item_id"]),
        )
    )

    built: list[dict[str, Any]] = []
    for prio, item in enumerate(raw_items, 1):
        wi_built = build_work_item(
            work_item_id=item["work_item_id"],
            task_id=task_id,
            attempt=attempt,
            reason_code=item["reason_code"],
            failure_fingerprint=item["failure_fingerprint"],
            source=item["source"],
            blocker=item["blocker"],
            stage=item["stage"],
            required_authority=item["required_authority"],
            next_action=item["next_action"],
            command=item["command"],
            exit_criteria=item["exit_criteria"],
            budget=item["budget"],
            unlocks_count=item["unlocks_count"],
            priority=prio,
            failure_classification=item.get("failure_classification"),
            evidence=item.get("evidence"),
            required_permissions=item.get("required_permissions"),
            targeted_command=item.get("targeted_command"),
            check_id=item.get("check_id"),
            active_lease=item.get("active_lease"),
        )
        if item.get("staleness_report") is not None:
            wi_built["staleness_report"] = item["staleness_report"]
        built.append(wi_built)
    return built


def _select_repair_work_item(
    items: list[dict[str, Any]],
    *,
    work_item_id: str | None = None,
    check_id: str | None = None,
    failure_fingerprint: str | None = None,
) -> dict[str, Any] | None:
    if work_item_id:
        for it in items:
            if it.get("work_item_id") == work_item_id:
                return it
        return None
    if failure_fingerprint:
        for it in items:
            if it.get("failure_fingerprint") == failure_fingerprint:
                return it
    if check_id:
        for it in items:
            if it.get("check_id") == check_id or it.get("source") == check_id:
                if it.get("failure_fingerprint"):
                    return it
    for it in items:
        if it.get("failure_fingerprint"):
            return it
    return None


def start_repair_attempt(
    root: Path,
    task_id: str,
    *,
    work_item_id: str | None = None,
    check_id: str | None = None,
    failure_fingerprint: str | None = None,
    actor: str = "agent",
    cost: float = 0.0,
    max_attempts_per_fingerprint: int = DEFAULT_MAX_ATTEMPTS_PER_FP,
    max_total_repair_attempts: int = DEFAULT_MAX_TOTAL_REPAIR_ATTEMPTS,
    max_seconds: float | None = None,
    max_cost: float | None = None,
    transient_evidence: bool = False,
    lease_ttl_seconds: int = 1800,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Acquire a repair work-item lease, enforce retry budgets, and start a repair attempt."""
    root_res = Path(root).resolve()
    tdir = _task_dir(root_res, task_id, create=False)
    if not (tdir / "events.jsonl").is_file():
        raise ValueError(f"Unknown task: {task_id!r}")
    items = build_repair_work_items(
        root_res,
        task_id,
        max_attempts_per_fingerprint=max_attempts_per_fingerprint,
        max_total_repair_attempts=max_total_repair_attempts,
        max_seconds=max_seconds,
        max_cost=max_cost,
        now_utc=now_utc,
    )
    selected = _select_repair_work_item(
        items,
        work_item_id=work_item_id,
        check_id=check_id,
        failure_fingerprint=failure_fingerprint,
    )
    if selected is None:
        if work_item_id:
            match = next((it for it in items if it.get("work_item_id") == work_item_id), None)
            if match is not None and not match.get("failure_fingerprint"):
                return {
                    "status": "blocked",
                    "allowed": False,
                    "escalated": False,
                    "blocked_reason": f"work_item_not_repairable:{match.get('reason_code')}",
                    "work_item": match,
                    "work_items": items,
                }
        return {
            "status": "blocked",
            "allowed": False,
            "escalated": False,
            "blocked_reason": "no_repair_work_item_available",
            "work_item": None,
            "work_items": items,
        }

    wid = str(selected["work_item_id"])
    fp = str(selected["failure_fingerprint"])
    ev_info = selected.get("evidence") or {}
    err_kind = str(selected.get("failure_classification") or selected.get("reason_code") or "failed_check")
    if err_kind in (
        "repair_budget_exhausted",
        "repair_time_budget_exceeded",
        "repair_cost_budget_exceeded",
        "no_progress_identical_retry",
    ):
        err_kind = "failed_check"
    cid = selected.get("check_id") or selected.get("source")
    cmd_str = selected.get("targeted_command") or selected.get("command")
    cur_subject = core_digest(dict(_inputs(root_res)))
    env_digest = str(ev_info.get("env_digest") or compute_env_digest(None, cmd_str))
    rkey = compute_retry_key(fingerprint=fp, input_digest=cur_subject, env_digest=env_digest)

    task_cur = load_task(root_res, task_id)
    eff_fp, eff_total, eff_sec, eff_cost = _resolve_effective_limits(
        task_cur,
        max_attempts_per_fingerprint=max_attempts_per_fingerprint,
        max_total_repair_attempts=max_total_repair_attempts,
        max_seconds=max_seconds,
        max_cost=max_cost,
    )

    with locked_dir(tdir):
        res = _attempt_repair_step_unlocked(
            root_res,
            tdir,
            task_id,
            failure_fingerprint=fp,
            retry_key=rkey,
            error_kind=err_kind,
            check_id=str(cid) if cid else None,
            stage=selected.get("stage"),
            command=str(cmd_str) if cmd_str else None,
            work_item_id=wid,
            phase="started",
            pre_input_digest=cur_subject,
            pre_env_digest=env_digest,
            cost=cost,
            transient_evidence=transient_evidence,
            max_attempts_per_fingerprint=eff_fp,
            max_total_repair_attempts=eff_total,
            max_seconds=eff_sec,
            max_cost=eff_cost,
            lease_ttl_seconds=lease_ttl_seconds,
            actor=actor,
            now_utc=now_utc,
        )

    updated_task = res["task"]
    updated_items = build_repair_work_items(
        root_res,
        task_id,
        max_attempts_per_fingerprint=eff_fp,
        max_total_repair_attempts=eff_total,
        max_seconds=eff_sec,
        max_cost=eff_cost,
        now_utc=now_utc,
        task_override=updated_task,
    )
    unbound_items = [it["source"] for it in updated_items if it.get("reason_code") == "unbound_obligation"]
    if res["allowed"]:
        status = "pass"
        next_steps = [
            f"Apply targeted repair for {selected.get('source')} ({selected.get('failure_classification') or err_kind}).",
            f"Run `{selected.get('targeted_command') or selected.get('command')}` and then `indraloom verify --task-id {task_id}`.",
        ]
    elif res["escalated"]:
        status = "fail"
        next_steps = [
            f"Repair budget exhausted ({res.get('blocked_reason')}); task is now blocked.",
            "Escalate remaining obligations and failure witness to human maintainer.",
        ]
    else:
        status = "inconclusive"
        next_steps = [str(res.get("blocked_reason") or "Repair blocked")]
    step_out = {
        "schema": "indraloom.repair_step/v1",
        "status": status,
        "allowed": res["allowed"],
        "escalated": res["escalated"],
        "blocked_reason": res.get("blocked_reason"),
        "attempt_id": res.get("attempt_id"),
        "work_item_id": wid,
        "work_item": selected,
        "task_status": updated_task.get("status"),
        "lease": res.get("lease") or (updated_task.get("repair_leases") or {}).get(wid),
        "budget": {
            "fingerprint_attempts": res["fingerprint_attempts"],
            "fingerprint_max": res["fingerprint_max"],
            "remaining_fingerprint_attempts": res["remaining_fingerprint_attempts"],
            "total_attempts": res["total_attempts"],
            "total_max": res["total_max"],
            "remaining_total_attempts": res["remaining_total_attempts"],
            "elapsed_seconds": res["elapsed_seconds"],
            "max_seconds": res["max_seconds"],
            "remaining_seconds": res["remaining_seconds"],
            "total_cost": res["total_cost"],
            "max_cost": res["max_cost"],
            "remaining_cost": res["remaining_cost"],
            "retry_key": rkey,
        },
        "remaining_obligations": unbound_items,
        "work_items": updated_items,
        "next_steps": next_steps,
    }
    if res.get("identical_retry_no_change"):
        step_out["identical_retry_no_change"] = True
    if res.get("recommendation"):
        step_out["recommendation"] = res["recommendation"]
    return step_out


def complete_repair_attempt(
    root: Path,
    task_id: str,
    *,
    attempt_id: str | None = None,
    work_item_id: str | None = None,
    outcome: str = "completed",
    actor: str = "agent",
    cost: float = 0.0,
    duration_seconds: float = 0.0,
    report_ref: str | None = None,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Close an active repair attempt without double-counting retry budget and release its lease."""
    root_res = Path(root).resolve()
    tdir = _task_dir(root_res, task_id, create=False)
    if not (tdir / "events.jsonl").is_file():
        raise ValueError(f"Unknown task: {task_id!r}")
    cur_subject = core_digest(dict(_inputs(root_res)))
    with locked_dir(tdir):
        task, _ = _replay_events_unlocked(tdir)
        budget_state = task.get("repair_budget_state") or {}
        leases = task.get("repair_leases") or {}
        target_lease = None
        if work_item_id and isinstance(leases.get(work_item_id), dict):
            target_lease = dict(leases[work_item_id])
        elif attempt_id:
            for lval in leases.values():
                if isinstance(lval, dict) and lval.get("attempt_id") == attempt_id:
                    target_lease = dict(lval)
                    break
            if target_lease is None:
                active = budget_state.get("active_attempt")
                if isinstance(active, dict) and active.get("attempt_id") == attempt_id:
                    target_lease = dict(active)
        elif isinstance(budget_state.get("active_attempt"), dict):
            target_lease = dict(budget_state["active_attempt"])
        elif leases:
            first_key = sorted(leases.keys())[0]
            target_lease = dict(leases[first_key])

        if target_lease is None:
            return {
                "schema": "indraloom.repair_complete/v1",
                "status": "inconclusive",
                "closed": False,
                "blocked_reason": "no_active_repair_attempt",
                "task_status": task.get("status"),
            }
        fp = str(target_lease.get("failure_fingerprint") or "manual")
        env_digest = str(target_lease.get("pre_env_digest") or compute_env_digest(None, None))
        post_rkey = compute_retry_key(fingerprint=fp, input_digest=cur_subject, env_digest=env_digest)
        phase = "abandoned" if outcome == "abandoned" else "completed"
        updated = _record_repair_attempt_unlocked(
            tdir,
            task_id,
            failure_fingerprint=fp,
            retry_key=post_rkey,
            error_kind=str(target_lease.get("error_kind") or "failed_check"),
            attempt_id=str(target_lease.get("attempt_id")),
            work_item_id=target_lease.get("work_item_id"),
            phase=phase,
            counts_toward_budget=False,
            check_id=target_lease.get("check_id"),
            stage=target_lease.get("stage"),
            status=phase,
            pre_input_digest=target_lease.get("pre_input_digest"),
            pre_env_digest=target_lease.get("pre_env_digest"),
            post_input_digest=cur_subject,
            post_env_digest=env_digest,
            cost=cost,
            duration_seconds=duration_seconds,
            release_lease=True,
            report_ref=report_ref,
            actor=actor,
            now_utc=now_utc,
        )
    return {
        "schema": "indraloom.repair_complete/v1",
        "status": "pass",
        "closed": True,
        "attempt_id": target_lease.get("attempt_id"),
        "work_item_id": target_lease.get("work_item_id"),
        "outcome": phase,
        "task_status": updated.get("status"),
        "repair_budget": updated.get("repair_budget_state"),
    }


def reconcile_verification_with_repair(
    root: Path,
    task_id: str,
    report: dict[str, Any],
    *,
    max_attempts_per_fingerprint: int = DEFAULT_MAX_ATTEMPTS_PER_FP,
    max_total_repair_attempts: int = DEFAULT_MAX_TOTAL_REPAIR_ATTEMPTS,
    max_seconds: float | None = None,
    max_cost: float | None = None,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Reconcile a newly recorded verification run with active repairs, budgets, and escalations."""
    root_res = Path(root).resolve()
    tdir = _task_dir(root_res, task_id, create=False)
    if not (tdir / "events.jsonl").is_file():
        return {"status": "no_task", "work_items": []}

    ver_status = str((report.get("decision") or {}).get("status") or "inconclusive")
    plan_obj = report.get("plan") or {}
    cur_subject = str(plan_obj.get("subject") or core_digest(dict(_inputs(root_res))))

    with locked_dir(tdir):
        task, _ = _replay_events_unlocked(tdir)
        eff_fp, eff_total, eff_sec, eff_cost = _resolve_effective_limits(
            task,
            max_attempts_per_fingerprint=max_attempts_per_fingerprint,
            max_total_repair_attempts=max_total_repair_attempts,
            max_seconds=max_seconds,
            max_cost=max_cost,
        )
        budget_state = dict(task.get("repair_budget_state") or {})
        active_att = budget_state.get("active_attempt")
        is_escalated = task.get("status") == "blocked" and bool(budget_state.get("escalated"))
        last_ver = task.get("last_verification") or {}
        findings = classify_verification_run(last_ver, report)
        findings.sort(
            key=lambda f: (
                0 if f.get("error_kind") == "environment_setup_error" else 1,
                str(f.get("check_id") or ""),
            )
        )

        if is_escalated:
            work_items = build_repair_work_items(
                root_res,
                task_id,
                max_attempts_per_fingerprint=eff_fp,
                max_total_repair_attempts=eff_total,
                max_seconds=eff_sec,
                max_cost=eff_cost,
                now_utc=now_utc,
                task_override=task,
            )
            return {
                "action": "already_escalated",
                "escalated": True,
                "blocked_reason": budget_state.get("escalated_reason") or "repair_budget_exhausted",
                "task_status": task.get("status"),
                "budget": budget_state,
                "work_items": work_items,
            }

        action = "none"
        reconcile_verdict: dict[str, Any] | None = None
        if ver_status == "pass" or not findings:
            if isinstance(active_att, dict) and active_att.get("attempt_id"):
                pending_review = active_att.get("error_kind") == "review_finding"
                fp = str(active_att.get("failure_fingerprint") or "resolved")
                env_digest = str(active_att.get("pre_env_digest") or compute_env_digest(None, None))
                post_rkey = compute_retry_key(fingerprint=fp, input_digest=cur_subject, env_digest=env_digest)
                task = _record_repair_attempt_unlocked(
                    tdir,
                    task_id,
                    failure_fingerprint=fp,
                    retry_key=post_rkey,
                    error_kind=str(active_att.get("error_kind") or "failed_check"),
                    attempt_id=str(active_att["attempt_id"]),
                    work_item_id=active_att.get("work_item_id"),
                    phase="completed" if pending_review else "resolved",
                    counts_toward_budget=False,
                    check_id=active_att.get("check_id"),
                    stage=active_att.get("stage"),
                    status="completed" if pending_review else "resolved",
                    pre_input_digest=active_att.get("pre_input_digest"),
                    pre_env_digest=active_att.get("pre_env_digest"),
                    post_input_digest=cur_subject,
                    post_env_digest=env_digest,
                    release_lease=True,
                    report_ref=report.get("report_ref"),
                    actor=str(active_att.get("actor") or "agent"),
                    authority="runtime",
                    now_utc=now_utc,
                )
                action = "re_review_required" if pending_review else "attempt_resolved"
        else:
            primary = findings[0]
            if isinstance(active_att, dict) and active_att.get("failure_fingerprint"):
                matched = next(
                    (
                        f
                        for f in findings
                        if f["failure_fingerprint"] == active_att.get("failure_fingerprint")
                    ),
                    primary,
                )
            else:
                matched = primary
            fp = str(matched["failure_fingerprint"])
            env_digest = str(matched["env_digest"])
            err_kind = str(matched["error_kind"])
            cid = str(matched["check_id"])
            post_rkey = compute_retry_key(fingerprint=fp, input_digest=cur_subject, env_digest=env_digest)
            san_cmd = matched.get("sanitized_command") or []
            cmd_str = shlex.join([str(x) for x in san_cmd]) if san_cmd else None

            if isinstance(active_att, dict) and active_att.get("attempt_id"):
                active_fp = str(active_att.get("failure_fingerprint") or fp)
                close_rkey = compute_retry_key(
                    fingerprint=active_fp, input_digest=cur_subject, env_digest=env_digest
                )
                no_change = (
                    active_att.get("pre_input_digest") == cur_subject
                    and active_att.get("pre_env_digest") == env_digest
                )
                task = _record_repair_attempt_unlocked(
                    tdir,
                    task_id,
                    failure_fingerprint=active_fp,
                    retry_key=close_rkey,
                    error_kind=err_kind,
                    attempt_id=str(active_att["attempt_id"]),
                    work_item_id=active_att.get("work_item_id"),
                    phase="failed",
                    counts_toward_budget=False,
                    check_id=cid,
                    stage=active_att.get("stage"),
                    command=cmd_str,
                    status="no_progress" if no_change else "failed",
                    blocked_reason="no_progress_identical_retry" if no_change else None,
                    pre_input_digest=active_att.get("pre_input_digest"),
                    pre_env_digest=active_att.get("pre_env_digest"),
                    post_input_digest=cur_subject,
                    post_env_digest=env_digest,
                    release_lease=True,
                    report_ref=report.get("report_ref"),
                    details={"observed_failure_fingerprint": fp},
                    actor=str(active_att.get("actor") or "agent"),
                    authority="runtime",
                    now_utc=now_utc,
                )
                post_check = evaluate_retry_budget(
                    task,
                    failure_fingerprint=fp,
                    retry_key=post_rkey,
                    error_kind=err_kind,
                    max_attempts_per_fingerprint=eff_fp,
                    max_total_repair_attempts=eff_total,
                    max_seconds=eff_sec,
                    max_cost=eff_cost,
                    now_utc=now_utc,
                )
                if post_check["escalated"]:
                    task = _record_repair_attempt_unlocked(
                        tdir,
                        task_id,
                        failure_fingerprint=fp,
                        retry_key=post_rkey,
                        error_kind=err_kind,
                        work_item_id=active_att.get("work_item_id"),
                        phase="escalated",
                        counts_toward_budget=False,
                        check_id=cid,
                        stage=active_att.get("stage"),
                        command=cmd_str,
                        status="escalated",
                        blocked_reason=post_check["blocked_reason"],
                        escalated=True,
                        new_status="blocked",
                        post_input_digest=cur_subject,
                        post_env_digest=env_digest,
                        release_lease=True,
                        report_ref=report.get("report_ref"),
                        details={
                            "limits": {
                                "max_attempts_per_fingerprint": eff_fp,
                                "max_total_repair_attempts": eff_total,
                                "max_seconds": eff_sec,
                                "max_cost": eff_cost,
                            }
                        },
                        actor="runtime",
                        authority="runtime",
                        now_utc=now_utc,
                    )
                    action = "escalated"
                else:
                    action = "attempt_failed"
                reconcile_verdict = post_check
            else:
                runs = list(task.get("verification_runs") or [])
                prior_fails = sum(
                    1
                    for r in runs[:-1]
                    if isinstance(r, dict) and (r.get("status") == "fail" or not r.get("all_checks_passed"))
                )
                total_prior_attempts = int(
                    (task.get("repair_budget_state") or {}).get("total_attempts", 0) or 0
                )
                if prior_fails == 0 and total_prior_attempts == 0:
                    action = "repair_work_items_created"
                else:
                    res = _attempt_repair_step_unlocked(
                        root_res,
                        tdir,
                        task_id,
                        failure_fingerprint=fp,
                        retry_key=post_rkey,
                        error_kind=err_kind,
                        check_id=cid,
                        command=cmd_str,
                        work_item_id=f"wi-check-{cid}-{fp[:8]}",
                        phase="attempted",
                        pre_input_digest=cur_subject,
                        pre_env_digest=env_digest,
                        max_attempts_per_fingerprint=eff_fp,
                        max_total_repair_attempts=eff_total,
                        max_seconds=eff_sec,
                        max_cost=eff_cost,
                        actor="runtime",
                        now_utc=now_utc,
                    )
                    task = res["task"]
                    reconcile_verdict = {k: v for k, v in res.items() if k != "task"}
                    action = "escalated" if res.get("escalated") else "unmanaged_retry_recorded"

        work_items = build_repair_work_items(
            root_res,
            task_id,
            max_attempts_per_fingerprint=eff_fp,
            max_total_repair_attempts=eff_total,
            max_seconds=eff_sec,
            max_cost=eff_cost,
            now_utc=now_utc,
            task_override=task,
        )

    return {
        "action": action,
        "task_status": task.get("status"),
        "escalated": bool((task.get("repair_budget_state") or {}).get("escalated")),
        "blocked_reason": (task.get("repair_budget_state") or {}).get("escalated_reason")
        or (reconcile_verdict or {}).get("blocked_reason"),
        "budget": task.get("repair_budget_state"),
        "verdict": reconcile_verdict,
        "work_items": work_items,
    }


def finding_work_item_id(finding_id: str, review_scope: str) -> str:
    prefix = "wi-review-finding-" if review_scope == "code_review" else "wi-review-finding-spec:"
    return prefix + finding_id


def build_finding_repair_work_items(
    root: Path,
    task_id: str,
    *,
    max_attempts_per_fingerprint: int = DEFAULT_MAX_ATTEMPTS_PER_FP,
    max_total_repair_attempts: int = DEFAULT_MAX_TOTAL_REPAIR_ATTEMPTS,
    max_seconds: float | None = None,
    max_cost: float | None = None,
    now_utc: datetime | None = None,
) -> list[dict[str, Any]]:
    """Return actionable repair work items specifically for open critical/high review findings."""
    all_items = build_repair_work_items(
        root,
        task_id,
        max_attempts_per_fingerprint=max_attempts_per_fingerprint,
        max_total_repair_attempts=max_total_repair_attempts,
        max_seconds=max_seconds,
        max_cost=max_cost,
        now_utc=now_utc,
    )
    return [
        it
        for it in all_items
        if it.get("failure_classification") == "review_finding"
        and str(it.get("work_item_id") or "").startswith("wi-review-finding-")
    ]


def review_verified_changes(
    root: Path, task_id: str, runners: dict[str, Callable[[dict[str, Any]], list[dict[str, Any]]]]
) -> dict[str, Any]:
    """Host integration: run supplied reviewers or process one bounded, verified repair at a time."""
    task = load_task(root, task_id)
    if review_settings(root)["mode"] != "auto":
        return {"status": "not_automatic"}
    open_findings = list_open_review_findings(root, task_id, task=task)
    if not open_findings:
        return run_independent_review(root, task_id, reviewer_runners=runners)
    for finding in open_findings:
        if not finding.get("review_id") or finding["domain"] not in runners:
            continue
        scope = finding["review_scope"]
        live = compute_review_binding(root, task_id, review_scope=scope, task=task)
        if finding_resolution_evidence(root, task, finding, live):
            return execute_finding_repair_cycle(
                root, task_id, finding_id=finding["id"], review_scope=scope, re_review_runners=runners
            )
    return {"status": "repair_required", "open_findings": open_findings}


def execute_finding_repair_cycle(
    root: Path,
    task_id: str,
    *,
    finding_id: str,
    review_scope: str = "code_review",
    regression_test_failed: bool = False,
    fix_applied: bool = False,
    verify_passed: bool = False,
    re_review_runners: dict[str, Callable[[dict[str, Any]], list[dict[str, Any]]]] | None = None,
    re_review_findings: list[dict[str, Any]] | None = None,
    host_supports_subagents: bool = True,
    reviewer_id: str | None = None,
    actor: str = "agent",
    max_attempts_per_fingerprint: int = DEFAULT_MAX_ATTEMPTS_PER_FP,
    max_total_repair_attempts: int = DEFAULT_MAX_TOTAL_REPAIR_ATTEMPTS,
    max_seconds: float | None = None,
    max_cost: float | None = None,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Run one bounded findings-to-repair cycle: red regression test -> fix -> re-verify -> invalidate -> re-review."""
    root_res = Path(root).resolve()
    rec = load_review_record(root_res, task_id, review_scope)
    if rec is None:
        raise ValueError(f"No {review_scope!r} record found for task {task_id!r}")
    target_finding = next(
        (f for f in (rec.get("findings") or []) if isinstance(f, dict) and f.get("id") == finding_id),
        None,
    )
    if target_finding is None:
        raise ValueError(f"Finding {finding_id!r} not found in {review_scope!r} for task {task_id!r}")
    if str(target_finding.get("severity") or "").lower() not in BLOCKING_REVIEW_SEVERITIES:
        raise ValueError(f"Finding {finding_id!r} is non-blocking ({target_finding.get('severity')!r})")
    if str(target_finding.get("status") or "open").lower() != "open":
        return {
            "schema": "indraloom.finding_repair/v1",
            "status": "pass",
            "resolved": True,
            "finding_id": finding_id,
            "review_scope": review_scope,
            "already_closed": True,
        }

    wid = finding_work_item_id(finding_id, review_scope)
    start_res = start_repair_attempt(
        root_res,
        task_id,
        work_item_id=wid,
        actor=actor,
        max_attempts_per_fingerprint=max_attempts_per_fingerprint,
        max_total_repair_attempts=max_total_repair_attempts,
        max_seconds=max_seconds,
        max_cost=max_cost,
        now_utc=now_utc,
    )
    if not start_res.get("allowed"):
        return {
            "schema": "indraloom.finding_repair/v1",
            "status": "fail" if start_res.get("escalated") else "inconclusive",
            "resolved": False,
            "escalated": bool(start_res.get("escalated")),
            "blocked_reason": start_res.get("blocked_reason"),
            "finding_id": finding_id,
            "review_scope": review_scope,
            "work_item_id": wid,
            "budget": start_res.get("budget"),
            "work_items": start_res.get("work_items") or [],
        }

    attempt_id = start_res.get("attempt_id")
    old_diff = str(target_finding.get("diff_sha256") or "")
    old_subject = str(target_finding.get("subject_digest") or "")
    live_binding = compute_review_binding(root_res, task_id, review_scope=review_scope)
    snapshot_changed = (
        live_binding["diff_sha256"] != old_diff or live_binding["subject_digest"] != old_subject
    )

    # Legacy boolean hints are not evidence. Recompute from task-bound verification receipts.
    evidence = finding_resolution_evidence(
        root_res, load_task(root_res, task_id), target_finding, live_binding
    )
    missing_steps: list[str] = []
    if not evidence:
        missing_steps.extend(["red_regression_test", "re_verify"])
    if not snapshot_changed:
        missing_steps.append("fix")
    if not host_supports_subagents or target_finding["domain"] not in (re_review_runners or {}):
        missing_steps.append("re_review")

    if missing_steps:
        complete_repair_attempt(
            root_res,
            task_id,
            attempt_id=attempt_id,
            work_item_id=wid,
            outcome="abandoned",
            actor=actor,
            now_utc=now_utc,
        )
        return {
            "schema": "indraloom.finding_repair/v1",
            "status": "fail",
            "resolved": False,
            "escalated": False,
            "finding_id": finding_id,
            "review_scope": review_scope,
            "work_item_id": wid,
            "attempt_id": attempt_id,
            "missing_steps": missing_steps,
            "snapshot_changed": snapshot_changed,
            "old_diff_sha256": old_diff,
            "new_diff_sha256": live_binding["diff_sha256"],
            "budget": start_res.get("budget"),
        }

    # Invalidate stale review artifacts bound to the pre-fix diff/subject
    inv_res = invalidate_stale_reviews(
        root_res,
        task_id,
        scopes=[review_scope],
        reason=f"repair_finding:{finding_id}",
        force=True,
    )

    # Re-run independent read-only review on the changed scope
    re_review_rec = run_independent_review(
        root_res,
        task_id,
        review_scope=review_scope,
        domains=[str(target_finding.get("domain") or "spec")],
        reviewer_runners=re_review_runners,
        findings=re_review_findings,
        host_supports_subagents=host_supports_subagents,
        reviewer_id=reviewer_id,
    )

    resolved_ok = (
        re_review_rec["review_basis"] == "independent_agent_review" and not re_review_rec["reported_ids"]
    )
    if resolved_ok:
        re_review_rec = update_finding_status(
            root_res,
            task_id,
            finding_id,
            review_scope=review_scope,
            status="resolved",
            resolution_evidence=evidence,
        )["record"]
    remaining_blocking = [
        f
        for f in (re_review_rec.get("findings") or [])
        if str(f.get("severity") or "").lower() in BLOCKING_REVIEW_SEVERITIES
        and str(f.get("status") or "open").lower() == "open"
    ]

    complete_repair_attempt(
        root_res,
        task_id,
        attempt_id=attempt_id,
        work_item_id=wid,
        outcome="completed" if resolved_ok else "abandoned",
        actor=actor,
        now_utc=now_utc,
    )

    return {
        "schema": "indraloom.finding_repair/v1",
        "status": "pass" if resolved_ok and not remaining_blocking else "fail",
        "resolved": resolved_ok,
        "escalated": False,
        "finding_id": finding_id,
        "review_scope": review_scope,
        "work_item_id": wid,
        "attempt_id": attempt_id,
        "steps_completed": [
            "red_regression_test",
            "fix",
            "re_verify",
            "invalidate_stale_reviews",
            "re_review",
        ],
        "old_diff_sha256": old_diff,
        "new_diff_sha256": live_binding["diff_sha256"],
        "invalidated_reviews": inv_res.get("invalidated") or [],
        "re_review_record": re_review_rec,
        "remaining_blocking_findings": remaining_blocking,
        "obligation_gaps": list(re_review_rec.get("obligation_gaps") or []),
        "budget": start_res.get("budget"),
    }


def suggest_invariant_repair_cegis(
    root: Path,
    *,
    proposer: Callable[[int, list[dict], list[dict]], dict],
    corpus_verifier: Callable[[object, list[dict]], dict],
    generator_verifier: Callable[[object], dict],
    shrinker: Callable[[dict, object], dict] | None = None,
    max_rounds: int = 5,
    max_seconds: float = 30.0,
    max_cost: float | None = None,
) -> dict[str, Any]:
    """Run bounded CEGIS invariant repair search using indraloom.assurance.loop.run_cegis_loop."""
    root_res = Path(root).resolve()
    return run_cegis_loop(
        root_res,
        proposer=proposer,
        corpus_verifier=corpus_verifier,
        generator_verifier=generator_verifier,
        scope_digest_fn=lambda: core_digest(dict(_inputs(root_res))),
        shrinker=shrinker,
        max_rounds=max_rounds,
        max_seconds=max_seconds,
        max_cost=max_cost,
    )
