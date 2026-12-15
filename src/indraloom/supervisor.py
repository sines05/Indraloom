"""H08 External Completion Supervisor & Supervised Host Launcher."""

from __future__ import annotations

import os
from pathlib import Path
import shlex
import subprocess
import sys
from typing import Any

from .completion import audit_completion_receipt, evaluate_completion
from .process import _redact_string
from .repair import build_repair_work_items
from .tasks import load_task, resolve_task

EXTERNAL_SCOPE_LIMITATION = (
    "external_only_certification: certifies observed repository/worktree state, "
    "verification reports, and audited completion receipts from outside the host process; "
    "does not verify host-internal memory, prose claims, or unconfigured checks."
)


def _compute_resume_command(
    task_id: str,
    *,
    turn_result: str,
    blockers: list[str],
    work_items: list[dict[str, Any]],
) -> str:
    if any(b.startswith("rebind_required:") for b in blockers):
        return f"indraloom task resume {task_id} --rebind"
    if turn_result == "awaiting_user":
        return f"indraloom task questions {task_id}"
    if turn_result == "crashed":
        return f"indraloom task resume {task_id}"
    if work_items and isinstance(work_items[0].get("command"), str) and work_items[0]["command"].strip():
        return str(work_items[0]["command"])
    return f"indraloom verify --task-id {task_id}"


def supervise_command(
    root: Path,
    task_id: str | None,
    argv: list[str],
    *,
    require_completion: bool = False,
    release_requested: bool = False,
    actor: str = "agent",
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Run a host command and certify completion strictly from external repo state and audited receipts.

    Never parses host stdout/stderr prose as proof of completion.
    """
    if not isinstance(argv, list) or not argv or not all(isinstance(a, str) and a for a in argv):
        raise ValueError("argv must be a nonempty list of strings")
    if env is not None and (
        not isinstance(env, dict)
        or not all(isinstance(k, str) and isinstance(v, str) for k, v in env.items())
    ):
        raise ValueError("env must be a string-to-string mapping")

    root_res = Path(root).resolve()

    # 1. Read-only preflight: verify task exists in current repo/worktree and gather initial work items.
    pre_task = resolve_task(root_res, task_id)
    tid = str(pre_task["task_id"])
    pre_eval = evaluate_completion(root_res, tid, release_requested=release_requested)
    pre_work_items = build_repair_work_items(root_res, tid)
    preflight = {
        "task_id": tid,
        "status": pre_task.get("status"),
        "workflow_status": pre_eval.get("workflow_status"),
        "completion": pre_eval.get("completion"),
        "work_items_count": len(pre_work_items),
        "next_work_item": pre_work_items[0]["work_item_id"] if pre_work_items else None,
    }

    # 2. Execute host subprocess (capture output for observability only; NEVER treat prose as proof).
    launch_env = {**os.environ, **env} if env is not None else None
    host_error: str | None = None
    host_stdout_tail = ""
    host_stderr_tail = ""
    try:
        proc = subprocess.run(
            argv,
            cwd=root_res,
            env=launch_env,
            capture_output=True,
            text=True,
        )
        host_exit = int(proc.returncode)
        host_stdout_tail = _redact_string(proc.stdout[-1000:]) if proc.stdout else ""
        host_stderr_tail = _redact_string(proc.stderr[-1000:]) if proc.stderr else ""
    except OSError as exc:
        host_exit = 127
        host_error = _redact_string(str(exc))

    # 3. Post-exit independent evaluation & receipt audit on live workspace snapshot.
    task = load_task(root_res, tid)
    ev = evaluate_completion(root_res, tid, release_requested=release_requested)
    work_items = build_repair_work_items(root_res, tid)

    receipt_ref = ev.get("receipt_ref") or task.get("completion_receipt_ref")
    receipt_verified = False
    audit_error: str | None = None
    if ev.get("completion") == "granted" and isinstance(receipt_ref, str) and receipt_ref.strip():
        try:
            audit_res = audit_completion_receipt(
                root_res,
                receipt_ref,
                expected_task_id=tid,
                release_requested=release_requested,
            )
            receipt_verified = audit_res.get("status") == "pass" and (
                not release_requested or audit_res.get("release_authorization") == "granted"
            )
        except ValueError as exc:
            audit_error = str(exc)

    # 4. Strictly separate host_exit, turn_result, task_completion, and release_authorization.
    if receipt_verified and host_exit == 0:
        turn_result = "completed"
    elif ev.get("workflow_status") == "awaiting_user" or ev.get("completion") == "pending_user":
        turn_result = "awaiting_user"
    elif host_exit != 0:
        turn_result = "crashed"
    elif (
        ev.get("workflow_status") == "repair_required"
        or ev.get("technical_verdict") == "fail"
        or ev.get("completion") == "denied"
    ):
        turn_result = "repair_required"
    elif ev.get("workflow_status") == "blocked" or ev.get("completion") == "blocked":
        turn_result = "blocked"
    else:
        turn_result = "unverified"

    task_completion = str(ev.get("completion") or "blocked")
    if audit_error and task_completion == "granted":
        task_completion = "blocked"
    release_authorization = str(ev.get("release_authorization") or "not_requested")

    blockers: list[str] = list(ev.get("reasons") or [])
    if audit_error:
        blockers.append(f"receipt_audit_failed:{audit_error}")
    if host_error:
        blockers.append(f"host_exec_error:{host_error}")
    elif host_exit != 0:
        blockers.append(f"host_nonzero_exit:{host_exit}")

    completion_allowed = bool(receipt_verified and host_exit == 0)
    verdict_label = "VERIFIED COMPLETE" if completion_allowed else "NOT VERIFIED"
    can_end_turn = bool(completion_allowed or (turn_result == "awaiting_user" and not require_completion))

    if completion_allowed:
        exit_code = 0
    elif turn_result == "awaiting_user" and not require_completion:
        exit_code = 0
    elif (
        turn_result in ("repair_required", "crashed")
        or ev.get("status") == "fail"
        or task_completion == "denied"
    ):
        exit_code = 1
    else:
        exit_code = 2

    if require_completion and not completion_allowed and exit_code == 0:
        exit_code = 2

    resume_command = _compute_resume_command(
        tid,
        turn_result=turn_result,
        blockers=blockers,
        work_items=work_items,
    )

    return {
        "schema": "indraloom.supervisor_report/v1",
        "task_id": tid,
        "actor": actor,
        "verdict_label": verdict_label,
        "host_exit": host_exit,
        "turn_result": turn_result,
        "task_completion": task_completion,
        "release_authorization": release_authorization,
        "completion_allowed": completion_allowed,
        "can_end_turn": can_end_turn,
        "require_completion": bool(require_completion),
        "release_requested": bool(release_requested),
        "exit_code": exit_code,
        "technical_verdict": ev.get("technical_verdict"),
        "workflow_status": ev.get("workflow_status"),
        "blockers": blockers,
        "work_items": work_items,
        "resume_command": resume_command,
        "receipt_ref": receipt_ref if completion_allowed else None,
        "preflight": preflight,
        "host_stdout_tail": host_stdout_tail,
        "host_stderr_tail": host_stderr_tail,
        "certification_scope": "external_only_certification",
        "scope_limitation": EXTERNAL_SCOPE_LIMITATION,
    }


def render_supervised_launcher_script(
    root: Path,
    host_argv: list[str],
    *,
    task_id: str | None = None,
    indraloom_cmd: list[str] | None = None,
    require_completion: bool = False,
    release_requested: bool = False,
) -> str:
    """Render a POSIX shell launcher running host_argv under Indraloom's external supervisor."""
    if (
        not isinstance(host_argv, list)
        or not host_argv
        or not all(isinstance(a, str) and a for a in host_argv)
    ):
        raise ValueError("host_argv must be a nonempty list of strings")
    root_res = Path(root).resolve()
    base_cmd = list(indraloom_cmd) if indraloom_cmd else [sys.executable, "-m", "indraloom"]
    sup_cmd: list[str] = [*base_cmd, "--root", str(root_res), "supervise"]
    if task_id is not None:
        sup_cmd.extend(["--task-id", task_id])
    if require_completion:
        sup_cmd.append("--require-completion")
    if release_requested:
        sup_cmd.append("--release")
    sup_cmd.append("--")
    sup_cmd.extend(host_argv)

    quoted_sup = " ".join(shlex.quote(part) for part in sup_cmd)
    return f'#!/usr/bin/env sh\nset -eu\ncd {shlex.quote(str(root_res))}\nexec {quoted_sup} "$@"\n'
