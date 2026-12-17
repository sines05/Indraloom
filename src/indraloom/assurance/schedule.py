"""Controlled concurrency schedules, virtual clock/network faults, and deterministic replay."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import ExitStack
import copy
from dataclasses import dataclass, field
import inspect
import json
import os
from pathlib import Path
import random
import selectors
import shutil
import signal
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from typing import Any

from .records import loads_strict
from .trace import VirtualClock

_VALID_MODES = frozenset({"parallel_independent", "true_interleaving"})
_VALID_KILL_POINTS = frozenset({"after_claim", "after_claim_before_commit", "mid_transaction"})


class _ScheduleCampaignResult(dict):
    """Dict result carrying any unclosed simulated-crash generators only for its own lifetime."""

    def __init__(self, *args: Any, suspended_generators: list[Any] | None = None, **kwargs: Any):
        super().__init__(*args, **kwargs)
        self._suspended_generators = suspended_generators or []


class VirtualNetwork:
    """Deterministic virtual transport distinguishing pre-ACK vs post-accept ACK timeouts."""

    def __init__(self, clock: VirtualClock | None = None):
        self.clock = clock or VirtualClock()
        self.submit_attempts = 0
        self.poll_calls = 0
        self.remote_accepted: dict[str, str] = {}
        self.events: list[dict[str, Any]] = []
        self.next_fault: str | None = None

    def inject_fault(self, fault: str | None) -> None:
        if fault not in (None, "timeout_before_ack", "timeout_after_ack"):
            raise ValueError(f"Unsupported network fault: {fault!r}")
        self.next_fault = fault

    def send_submit(self, job_id: str, actor: str, payload: str = "work") -> str:
        self.submit_attempts += 1
        t = self.clock.advance_ns(1_000_000)
        self.events.append({"t_ns": t, "actor": actor, "job_id": job_id, "kind": "request_sent"})
        fault = self.next_fault
        self.next_fault = None

        if fault == "timeout_before_ack":
            self.events.append({"t_ns": t, "actor": actor, "job_id": job_id, "kind": "timeout_before_ack"})
            raise TimeoutError(f"Timed out before remote accepted {job_id}")

        receipt = f"rcpt-{job_id}"
        self.remote_accepted[job_id] = receipt
        self.events.append(
            {"t_ns": t, "actor": actor, "job_id": job_id, "kind": "remote_accepted", "receipt": receipt}
        )
        if fault == "timeout_after_ack":
            self.events.append({"t_ns": t, "actor": actor, "job_id": job_id, "kind": "timeout_after_ack"})
            raise ConnectionError(f"Lost ACK after remote accepted {job_id}")

        self.events.append(
            {"t_ns": t, "actor": actor, "job_id": job_id, "kind": "ack_delivered", "receipt": receipt}
        )
        return receipt

    def poll(self, job_id: str, actor: str) -> str | None:
        self.poll_calls += 1
        t = self.clock.advance_ns(1_000_000)
        receipt = self.remote_accepted.get(job_id)
        self.events.append(
            {"t_ns": t, "actor": actor, "job_id": job_id, "kind": "poll", "found": receipt is not None}
        )
        return receipt


def run_schedule_campaign(
    *,
    mode: str,
    actors: dict[str, Callable[[random.Random], Any]],
    schedule: list[dict],
    max_steps: int = 100,
    seed: int = 0,
    clock: VirtualClock | None = None,
    step_duration_ns: int = 1_000_000,
) -> dict:
    """Drive explicit yield-point actor generators along a schedule with VirtualClock and overlap checks."""
    if mode not in _VALID_MODES:
        raise ValueError(f"mode must be one of {sorted(_VALID_MODES)}, got {mode!r}")
    if type(max_steps) is not int or max_steps < 1:
        raise ValueError("max_steps must be a positive integer")
    if type(step_duration_ns) is not int or step_duration_ns < 1:
        raise ValueError("step_duration_ns must be a positive integer")
    if len(schedule) > max_steps:
        return _ScheduleCampaignResult(
            {
                "status": "inconclusive",
                "reason": "schedule_bound_exceeded",
                "evidence_class": "cooperative_simulation",
                "accepted_as_hard_crash": False,
                "hard_crash_evidence": False,
                "liveness_proved": False,
                "mode": mode,
                "seed": seed,
                "max_steps": max_steps,
                "schedule": list(schedule),
                "order": [],
                "faults": [],
                "crashes": [],
                "history": [],
                "overlap_verified": False,
            }
        )

    eff_clock = clock or VirtualClock()
    rng = random.Random(seed)
    generators: dict[str, Any] = {}
    suspended_crashed: list[Any] = []
    finished: set[str] = set()
    crashes: list[dict] = []
    faults: list[dict] = []
    order: list[str] = []
    history: list[dict] = []
    actor_first_invoke_ns: dict[str, int] = {}
    actor_last_return_ns: dict[str, int] = {}
    actor_resource: dict[str, str] = {}
    explicit_ops: list[ConcurrencyOperation] = []

    for name, factory in actors.items():
        gen = factory(rng)
        # Prime generator to first yield point.
        try:
            next(gen)
            generators[name] = gen
        except StopIteration:
            finished.add(name)

    for step_idx, entry in enumerate(schedule):
        actor_name = entry["actor"]
        fault = entry.get("fault")
        if actor_name not in actors:
            raise ValueError(f"Unknown actor in schedule step {step_idx}: {actor_name!r}")
        if actor_name in finished:
            continue

        order.append(actor_name)
        if fault == "crash":
            crashes.append({"step": step_idx, "actor": actor_name})
        if fault is not None:
            faults.append({"step": step_idx, "actor": actor_name, "fault": fault})

        invoke_ns = entry.get("invoke_ns") if type(entry.get("invoke_ns")) is int else eff_clock.now_ns()
        if actor_name not in actor_first_invoke_ns:
            actor_first_invoke_ns[actor_name] = invoke_ns
        if entry.get("resource_key"):
            actor_resource[actor_name] = str(entry["resource_key"])

        gen = generators[actor_name]
        step_returned = False
        outcome: Any = None
        try:
            outcome = gen.send(fault)
        except StopIteration as stop:
            finished.add(actor_name)
            step_returned = True
            outcome = stop.value

        if type(entry.get("return_ns")) is int:
            return_ns = entry["return_ns"]
            if return_ns >= eff_clock.now_ns():
                eff_clock.advance_to_ns(return_ns)
        else:
            return_ns = eff_clock.advance_ns(step_duration_ns)
        actor_last_return_ns[actor_name] = return_ns

        if isinstance(outcome, dict):
            hist_entry = {
                "step": step_idx,
                "actor": actor_name,
                "fault": fault,
                "t_ns": return_ns,
                "invoke_ns": invoke_ns,
                "return_ns": return_ns,
                **outcome,
            }
            history.append(hist_entry)
            if outcome.get("resource_key"):
                actor_resource[actor_name] = str(outcome["resource_key"])
            if "invoke_ns" in outcome and "return_ns" in outcome:
                explicit_ops.append(
                    ConcurrencyOperation(
                        op_id=str(outcome.get("op_id") or f"op-{step_idx}"),
                        actor=actor_name,
                        resource_key=str(
                            outcome.get("resource_key") or entry.get("resource_key") or "shared"
                        ),
                        action=str(
                            outcome["action"].get("op")
                            if isinstance(outcome.get("action"), dict)
                            else (outcome.get("action") or "step")
                        ),
                        args=outcome.get("args") or {},
                        invoke_ns=int(outcome["invoke_ns"]),
                        return_ns=int(outcome["return_ns"]),
                        result=outcome.get("observation"),
                        error=outcome.get("error"),
                        commit_status=str(outcome.get("commit_status") or "committed"),
                    )
                )

        if step_returned:
            continue

        if fault in ("crash", "cancel"):
            finished.add(actor_name)
            gen_obj = generators.pop(actor_name, None)
            if fault == "cancel" and gen_obj is not None:
                gen_obj.close()
            elif gen_obj is not None:
                # Retain simulated-crash generator only on this campaign result (never a global deque)
                # while keeping cooperative simulation strictly marked as non-hard-crash evidence.
                suspended_crashed.append(gen_obj)

    end_ns = eff_clock.now_ns()
    # Active actor intervals: suspended (unclosed) actors stay live through end_ns; finished/crashed closed at last_return_ns.
    actor_ops: list[ConcurrencyOperation] = []
    if explicit_ops:
        actor_ops = explicit_ops
    else:
        for actor_name, inv_ns in actor_first_invoke_ns.items():
            still_open = actor_name in generators and actor_name not in finished
            ret_ns = end_ns if still_open else actor_last_return_ns.get(actor_name, inv_ns)
            actor_ops.append(
                ConcurrencyOperation(
                    op_id=f"actor-span:{actor_name}",
                    actor=actor_name,
                    resource_key=actor_resource.get(actor_name, "shared"),
                    action="actor_execution",
                    args={},
                    invoke_ns=inv_ns,
                    return_ns=ret_ns,
                    commit_status="committed",
                )
            )

    overlap_report = verify_history_overlap(
        ConcurrencyHistory(history_id=f"sched-{seed}", operations=actor_ops)
    )
    overlap_verified = bool(overlap_report.get("overlap_verified"))

    if mode == "true_interleaving" and not overlap_verified:
        return _ScheduleCampaignResult(
            {
                "status": "fail",
                "reason": "no_overlapping_intervals",
                "evidence_class": "cooperative_simulation",
                "accepted_as_hard_crash": False,
                "hard_crash_evidence": False,
                "liveness_proved": False,
                "mode": mode,
                "seed": seed,
                "max_steps": max_steps,
                "schedule": [dict(s) for s in schedule],
                "order": order,
                "faults": faults,
                "crashes": crashes,
                "history": history,
                "actors_finished": sorted(finished),
                "clock_ns": end_ns,
                "overlap_verified": False,
                "overlap_report": overlap_report,
                "intervals": [
                    {
                        "op_id": op.op_id,
                        "actor": op.actor,
                        "resource_key": op.resource_key,
                        "invoke_ns": op.invoke_ns,
                        "return_ns": op.return_ns,
                    }
                    for op in actor_ops
                ],
            },
            suspended_generators=suspended_crashed,
        )

    return _ScheduleCampaignResult(
        {
            "status": "pass",
            "reason": "schedule_completed",
            "evidence_class": "cooperative_simulation",
            "accepted_as_hard_crash": False,
            "hard_crash_evidence": False,
            "liveness_proved": False,
            "mode": mode,
            "seed": seed,
            "max_steps": max_steps,
            "schedule": [dict(s) for s in schedule],
            "order": order,
            "faults": faults,
            "crashes": crashes,
            "history": history,
            "actors_finished": sorted(finished),
            "clock_ns": end_ns,
            "overlap_verified": overlap_verified,
            "overlap_report": overlap_report,
            "intervals": [
                {
                    "op_id": op.op_id,
                    "actor": op.actor,
                    "resource_key": op.resource_key,
                    "invoke_ns": op.invoke_ns,
                    "return_ns": op.return_ns,
                }
                for op in actor_ops
            ],
        },
        suspended_generators=suspended_crashed,
    )


def replay_schedule(
    campaign_record: dict,
    actors_factory: Callable[[], dict[str, Callable[[random.Random], Any]]],
) -> dict:
    """Deterministically replay a saved schedule campaign and check exact history parity."""
    replayed = run_schedule_campaign(
        mode=campaign_record["mode"],
        actors=actors_factory(),
        schedule=campaign_record["schedule"],
        max_steps=int(campaign_record["max_steps"]),
        seed=int(campaign_record["seed"]),
    )
    matched = (
        replayed["status"] == campaign_record["status"]
        and replayed["order"] == campaign_record["order"]
        and replayed["history"] == campaign_record["history"]
    )
    return {
        "status": "pass" if matched else "fail",
        "matched": matched,
        "replayed": replayed,
    }


def run_commit_interruption_campaign(db_path: Path, job_id: str) -> dict:
    """Exercise interrupted SQLite transaction rollback on an isolated new DB without touching user data."""
    if db_path.exists() and db_path.stat().st_size > 0:
        return {
            "status": "inconclusive",
            "reason": "existing_db_prohibited",
            "interrupted": False,
            "summary": "Refused to run commit interruption campaign against non-empty existing DB.",
        }
    conn = sqlite3.connect(db_path, timeout=5.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS jobs ("
            "id TEXT PRIMARY KEY, status TEXT NOT NULL, owner TEXT, receipt TEXT, result TEXT)"
        )
        conn.execute(
            "INSERT INTO jobs (id, status, owner, receipt, result) VALUES (?, 'pending', 'w1', 'rcpt-1', NULL)",
            (job_id,),
        )
        before_rows = [dict(r) for r in conn.execute("SELECT * FROM jobs ORDER BY id").fetchall()]
        interrupted = False
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "UPDATE jobs SET status = 'completed', result = 'uncommitted-phantom' WHERE id = ?",
                (job_id,),
            )
            raise RuntimeError("Simulated worker crash mid-commit before COMMIT")
        except RuntimeError:
            interrupted = True
            conn.execute("ROLLBACK")
    finally:
        conn.close()

    verify_conn = sqlite3.connect(db_path, timeout=5.0)
    verify_conn.row_factory = sqlite3.Row
    try:
        after_rows = [dict(r) for r in verify_conn.execute("SELECT * FROM jobs ORDER BY id").fetchall()]
    finally:
        verify_conn.close()
    row = next((r for r in after_rows if r["id"] == job_id), None)
    clean = (
        row is not None and after_rows == before_rows and row["status"] == "pending" and row["result"] is None
    )
    return {
        "status": "pass" if (interrupted and clean) else "fail",
        "interrupted": interrupted,
        "snapshot_preserved": after_rows == before_rows,
        "job_after": row,
    }


_HARD_CRASH_WORKER_SCRIPT = """
from pathlib import Path
import sqlite3
import sys

db_path = Path(sys.argv[1])
job_id = sys.argv[2]
kill_point = sys.argv[3]
marker_path = Path(sys.argv[4])

conn = sqlite3.connect(db_path, timeout=5.0, isolation_level=None)
try:
    if kill_point in ("after_claim", "after_claim_before_commit"):
        conn.execute("BEGIN IMMEDIATE")
        cur = conn.execute(
            "UPDATE jobs SET status = 'running', owner = 'worker-sigkill' WHERE id = ? AND status = 'pending'",
            (job_id,),
        )
        if cur.rowcount != 1:
            raise RuntimeError("Failed to claim job")
        conn.execute("COMMIT")
    if kill_point in ("after_claim_before_commit", "mid_transaction"):
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            "UPDATE jobs SET status = 'completed', result = 'uncommitted-phantom' WHERE id = ?",
            (job_id,),
        )
    print(f"KILL_POINT:{kill_point}", flush=True)
    sys.stdin.read()
finally:
    marker_path.write_text("finally_executed\\n", encoding="utf-8")
    try:
        conn.execute("UPDATE jobs SET result = 'finally-cleanup' WHERE id = ?", (job_id,))
    except Exception:
        pass
    conn.close()
"""


def run_hard_crash_campaign(
    db_path: Path | None = None,
    job_id: str = "hard-crash-job",
    *,
    kill_point: str = "after_claim_before_commit",
    timeout: float = 10.0,
) -> dict:
    """Spawn a real worker subprocess on a fresh disposable SQLite DB, SIGKILL at handshake, and verify durability."""
    if kill_point not in _VALID_KILL_POINTS:
        raise ValueError(f"kill_point must be one of {sorted(_VALID_KILL_POINTS)}, got {kill_point!r}")

    with ExitStack() as stack:
        marker_dir = Path(stack.enter_context(TemporaryDirectory(prefix="indraloom-hc-marker-")))
        finally_marker = marker_dir / "finally_ran.txt"
        if db_path is None:
            db_dir = Path(stack.enter_context(TemporaryDirectory(prefix="indraloom-hc-db-")))
            target_db = db_dir / "hard_crash.db"
        else:
            target_db = Path(db_path)
            sidecars = [
                target_db,
                Path(f"{target_db}-wal"),
                Path(f"{target_db}-journal"),
                Path(f"{target_db}-shm"),
            ]
            if any(p.exists() for p in sidecars):
                return {
                    "status": "inconclusive",
                    "evidence_class": "os_hard_crash",
                    "accepted_as_hard_crash": False,
                    "hard_crash_evidence": False,
                    "reason": "existing_db_prohibited",
                    "db_path": str(target_db),
                    "job_id": job_id,
                    "summary": "Refused to run hard crash campaign against pre-existing DB.",
                }
            target_db.parent.mkdir(parents=True, exist_ok=True)

        init_conn = sqlite3.connect(target_db, timeout=5.0, isolation_level=None)
        try:
            init_conn.execute(
                "CREATE TABLE jobs ("
                "id TEXT PRIMARY KEY, status TEXT NOT NULL, owner TEXT, receipt TEXT, result TEXT)"
            )
            init_conn.execute("BEGIN IMMEDIATE")
            init_conn.execute(
                "INSERT INTO jobs (id, status, owner, receipt, result) VALUES (?, 'pending', NULL, 'rcpt-1', NULL)",
                (job_id,),
            )
            init_conn.execute("COMMIT")
        finally:
            init_conn.close()

        sigkill_num = int(getattr(signal, "SIGKILL", signal.SIGTERM))
        proc = subprocess.Popen(
            [
                sys.executable,
                "-c",
                _HARD_CRASH_WORKER_SCRIPT,
                str(target_db),
                job_id,
                kill_point,
                str(finally_marker),
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        handshake_line = ""
        handshake_confirmed = False
        rc: int | None = None
        try:
            assert proc.stdout is not None
            handshake_line = proc.stdout.readline().strip()
            expected_handshake = f"KILL_POINT:{kill_point}"
            handshake_confirmed = handshake_line == expected_handshake
            if not handshake_confirmed:
                proc.kill()
                rc = proc.wait(timeout=timeout)
            else:
                os.kill(proc.pid, sigkill_num)
                rc = proc.wait(timeout=timeout)
        finally:
            if proc.poll() is None:
                proc.kill()
                rc = proc.wait(timeout=timeout)
            for pipe in (proc.stdin, proc.stdout, proc.stderr):
                if pipe is not None:
                    pipe.close()

        killed_by_sigkill = rc == -sigkill_num
        finally_executed = finally_marker.exists()

        verify_conn = sqlite3.connect(target_db, timeout=5.0, isolation_level=None)
        verify_conn.row_factory = sqlite3.Row
        try:
            row_after_crash = verify_conn.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
            job_after_crash = dict(row_after_crash) if row_after_crash is not None else None
        finally:
            verify_conn.close()

        phantom_rolled_back = (
            job_after_crash is not None
            and job_after_crash["result"] is None
            and job_after_crash["status"] != "completed"
        )
        if kill_point in ("after_claim", "after_claim_before_commit"):
            committed_claim_persisted = (
                job_after_crash is not None
                and job_after_crash["status"] == "running"
                and job_after_crash["owner"] == "worker-sigkill"
            )
        else:
            committed_claim_persisted = (
                job_after_crash is not None
                and job_after_crash["status"] == "pending"
                and job_after_crash["owner"] is None
            )

        rec_conn = sqlite3.connect(target_db, timeout=5.0, isolation_level=None)
        rec_conn.row_factory = sqlite3.Row
        try:
            rec_conn.execute("BEGIN IMMEDIATE")
            if kill_point in ("after_claim", "after_claim_before_commit"):
                rec_conn.execute(
                    "UPDATE jobs SET status = 'recovered', owner = 'recovery-worker' "
                    "WHERE id = ? AND status = 'running'",
                    (job_id,),
                )
            else:
                rec_conn.execute(
                    "UPDATE jobs SET status = 'recovered', owner = 'recovery-worker' "
                    "WHERE id = ? AND status = 'pending'",
                    (job_id,),
                )
            rec_conn.execute("COMMIT")
        finally:
            rec_conn.close()

        check_conn = sqlite3.connect(target_db, timeout=5.0)
        check_conn.row_factory = sqlite3.Row
        try:
            row_after_recovery = check_conn.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
            job_after_recovery = dict(row_after_recovery) if row_after_recovery is not None else None
        finally:
            check_conn.close()

        recovery_verified = (
            job_after_recovery is not None
            and job_after_recovery["status"] == "recovered"
            and job_after_recovery["owner"] == "recovery-worker"
            and job_after_recovery["result"] is None
        )
        ok = (
            handshake_confirmed
            and killed_by_sigkill
            and not finally_executed
            and phantom_rolled_back
            and committed_claim_persisted
            and recovery_verified
        )
        return {
            "status": "pass" if ok else "fail",
            "evidence_class": "os_hard_crash",
            "accepted_as_hard_crash": bool(ok),
            "hard_crash_evidence": bool(ok),
            "reason": "sigkill_verified_durable_recovery" if ok else "hard_crash_verification_failed",
            "db_path": str(target_db),
            "job_id": job_id,
            "pid": proc.pid,
            "signal": "SIGKILL",
            "signal_num": sigkill_num,
            "returncode": rc,
            "killed_by_sigkill": killed_by_sigkill,
            "finally_executed": finally_executed,
            "kill_point": {
                "name": kill_point,
                "handshake": handshake_line,
                "confirmed": handshake_confirmed,
                "worker_pid": proc.pid,
            },
            "durability": {
                "committed_claim_persisted": committed_claim_persisted,
                "phantom_uncommitted_rolled_back": phantom_rolled_back,
                "recovery_verified": recovery_verified,
                "job_after_crash": job_after_crash,
                "job_after_recovery": job_after_recovery,
            },
        }


CONCURRENCY_OPERATION_SCHEMA = "indraloom.assurance.concurrency.operation/v1"
CONCURRENCY_HISTORY_SCHEMA = "indraloom.assurance.concurrency.history/v1"
VALID_COMMIT_STATUSES = frozenset(
    {"committed", "aborted", "rolled_back", "failed", "rejected", "in_flight", "unknown", "converged"}
)
VALID_CONSISTENCY_CONTRACTS = frozenset(
    {"atomicity", "serializability", "linearizability", "eventual_convergence"}
)
_SYNC_MOCK_MODES = frozenset(
    {"sync_promise_all", "synchronous", "single_thread_mock", "sequential_barrier", "sequential_mock"}
)


@dataclass
class ConcurrencyOperation:
    """Single concurrent/recovery operation record with invocation/response interval and durable ref."""

    op_id: str
    actor: str
    resource_key: str
    action: str
    args: Any = field(default_factory=dict)
    invoke_ns: int = 0
    return_ns: int | None = 0
    result: Any = None
    error: str | None = None
    commit_status: str = "committed"
    retry_id: str | None = None
    durable_snapshot_ref: str | None = None
    seq: int | None = None
    replica_id: str | None = None
    effects: list[Any] | None = None
    before_state: dict[str, Any] | None = None
    after_state: dict[str, Any] | None = None

    def __post_init__(self) -> None:
        for fname in ("op_id", "actor", "resource_key", "action"):
            val = getattr(self, fname)
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"ConcurrencyOperation.{fname} must be a nonblank string")
        if type(self.invoke_ns) is not int or self.invoke_ns < 0:
            raise ValueError("ConcurrencyOperation.invoke_ns must be a non-negative integer")
        if self.return_ns is not None:
            if type(self.return_ns) is not int or self.return_ns < self.invoke_ns:
                raise ValueError("ConcurrencyOperation.return_ns must be an integer >= invoke_ns (or None)")
        if self.commit_status not in VALID_COMMIT_STATUSES:
            raise ValueError(f"Unsupported commit_status: {self.commit_status!r}")

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "schema": CONCURRENCY_OPERATION_SCHEMA,
            "op_id": self.op_id,
            "actor": self.actor,
            "resource_key": self.resource_key,
            "action": self.action,
            "args": copy.deepcopy(self.args),
            "invoke_ns": self.invoke_ns,
            "return_ns": self.return_ns,
            "result": copy.deepcopy(self.result),
            "error": self.error,
            "commit_status": self.commit_status,
            "retry_id": self.retry_id,
            "durable_snapshot_ref": self.durable_snapshot_ref,
        }
        if self.seq is not None:
            out["seq"] = self.seq
        if self.replica_id is not None:
            out["replica_id"] = self.replica_id
        if self.effects is not None:
            out["effects"] = copy.deepcopy(self.effects)
        if self.before_state is not None:
            out["before_state"] = copy.deepcopy(self.before_state)
        if self.after_state is not None:
            out["after_state"] = copy.deepcopy(self.after_state)
        return out

    @classmethod
    def from_dict(cls, data: ConcurrencyOperation | dict[str, Any]) -> ConcurrencyOperation:
        if isinstance(data, cls):
            return data
        if not isinstance(data, dict):
            raise ValueError("ConcurrencyOperation entry must be a dict or ConcurrencyOperation")
        return cls(
            op_id=str(data["op_id"]),
            actor=str(data["actor"]),
            resource_key=str(data["resource_key"]),
            action=str(data["action"]),
            args=data.get("args", {}),
            invoke_ns=data["invoke_ns"],
            return_ns=data.get("return_ns"),
            result=data.get("result"),
            error=data.get("error"),
            commit_status=str(data.get("commit_status", "committed")),
            retry_id=data.get("retry_id"),
            durable_snapshot_ref=data.get("durable_snapshot_ref"),
            seq=data.get("seq"),
            replica_id=data.get("replica_id"),
            effects=data.get("effects", data.get("partial_effects")),
            before_state=data.get("before_state"),
            after_state=data.get("after_state"),
        )

    def __getitem__(self, key: str) -> Any:
        if hasattr(self, key):
            return getattr(self, key)
        raise KeyError(key)

    def get(self, key: str, default: Any = None) -> Any:
        return getattr(self, key, default)


@dataclass
class ConcurrencyHistory:
    """Recorded concurrent execution history with optional durable snapshots and replica quiescence state."""

    operations: list[ConcurrencyOperation] = field(default_factory=list)
    history_id: str = "history-1"
    execution_mode: str = "concurrent"
    sync_promise_all_wrapper: bool = False
    sequential_barrier_mock: bool = False
    final_durable_state: dict[str, Any] | None = None
    snapshots: dict[str, Any] = field(default_factory=dict)
    replicas: dict[str, Any] | None = None
    reconciled: bool | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.operations = [ConcurrencyOperation.from_dict(op) for op in self.operations]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": CONCURRENCY_HISTORY_SCHEMA,
            "history_id": self.history_id,
            "execution_mode": self.execution_mode,
            "sync_promise_all_wrapper": self.sync_promise_all_wrapper,
            "sequential_barrier_mock": self.sequential_barrier_mock,
            "operations": [op.to_dict() for op in self.operations],
            "final_durable_state": copy.deepcopy(self.final_durable_state),
            "snapshots": copy.deepcopy(self.snapshots),
            "replicas": copy.deepcopy(self.replicas),
            "reconciled": self.reconciled,
            "metadata": copy.deepcopy(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: ConcurrencyHistory | dict[str, Any] | list[Any]) -> ConcurrencyHistory:
        if isinstance(data, cls):
            return data
        if isinstance(data, list):
            return cls(operations=[ConcurrencyOperation.from_dict(x) for x in data])
        if not isinstance(data, dict):
            raise ValueError("history must be ConcurrencyHistory, dict, or list of operations")
        return cls(
            operations=[ConcurrencyOperation.from_dict(x) for x in data.get("operations", [])],
            history_id=str(data.get("history_id") or "history-1"),
            execution_mode=str(data.get("execution_mode") or "concurrent"),
            sync_promise_all_wrapper=bool(data.get("sync_promise_all_wrapper", False)),
            sequential_barrier_mock=bool(data.get("sequential_barrier_mock", False)),
            final_durable_state=data.get("final_durable_state"),
            snapshots=dict(data.get("snapshots") or {}),
            replicas=data.get("replicas"),
            reconciled=data.get("reconciled"),
            metadata=dict(data.get("metadata") or {}),
        )


def verify_history_overlap(
    history: ConcurrencyHistory | dict[str, Any] | list[Any],
    *,
    resource_key: str | None = None,
) -> dict[str, Any]:
    """Verify real interval overlap (`invoke_b < return_a and invoke_a < return_b`) on contested resource_key."""
    hist = ConcurrencyHistory.from_dict(history)
    mode = hist.execution_mode.strip().lower()
    if hist.sync_promise_all_wrapper or hist.sequential_barrier_mock or mode in _SYNC_MOCK_MODES:
        return {
            "status": "fail",
            "overlap_verified": False,
            "reason": "sync_promise_all_rejected",
            "resource_key": resource_key,
            "contested_resources": [],
            "overlapping_pairs": [],
            "pair_count": 0,
            "distinct_actors": sorted({op.actor for op in hist.operations}),
            "real_contention": False,
        }

    ops = [op for op in hist.operations if resource_key is None or op.resource_key == resource_key]
    if len(ops) < 2:
        return {
            "status": "fail",
            "overlap_verified": False,
            "reason": "insufficient_operations_for_overlap",
            "resource_key": resource_key,
            "contested_resources": [],
            "overlapping_pairs": [],
            "pair_count": 0,
            "distinct_actors": sorted({op.actor for op in ops}),
            "real_contention": False,
        }

    max_ts = max(
        [op.invoke_ns for op in ops] + [op.return_ns for op in ops if op.return_ns is not None] + [0]
    )
    inf_end = max_ts + 1

    overlapping_pairs: list[dict[str, Any]] = []
    contested_resources: set[str] = set()
    by_resource: dict[str, list[ConcurrencyOperation]] = {}
    for op in ops:
        by_resource.setdefault(op.resource_key, []).append(op)

    for res_k, res_ops in sorted(by_resource.items()):
        for i in range(len(res_ops)):
            a = res_ops[i]
            ret_a = inf_end if a.return_ns is None else a.return_ns
            for j in range(i + 1, len(res_ops)):
                b = res_ops[j]
                ret_b = inf_end if b.return_ns is None else b.return_ns
                if b.invoke_ns < ret_a and a.invoke_ns < ret_b:
                    contested_resources.add(res_k)
                    overlapping_pairs.append(
                        {
                            "resource_key": res_k,
                            "op_a": a.op_id,
                            "op_b": b.op_id,
                            "actor_a": a.actor,
                            "actor_b": b.actor,
                        }
                    )

    overlap_ok = len(overlapping_pairs) > 0
    return {
        "status": "pass" if overlap_ok else "fail",
        "overlap_verified": overlap_ok,
        "reason": "overlapping_intervals_verified" if overlap_ok else "no_overlapping_intervals",
        "resource_key": resource_key,
        "contested_resources": sorted(contested_resources),
        "overlapping_pairs": overlapping_pairs,
        "pair_count": len(overlapping_pairs),
        "distinct_actors": sorted({op.actor for op in ops}),
        "real_contention": overlap_ok,
    }


def _canon_state_key(state: Any) -> str:
    return json.dumps(state, sort_keys=True, separators=(",", ":"), default=str)


def _strict_obs_eq(expected: Any, actual: Any) -> bool:
    if isinstance(expected, bool) or isinstance(actual, bool):
        return type(expected) is type(actual) and expected == actual
    if type(expected) is not type(actual):
        return False
    if isinstance(expected, dict):
        return set(expected) == set(actual) and all(_strict_obs_eq(expected[k], actual[k]) for k in expected)
    if isinstance(expected, list):
        return len(expected) == len(actual) and all(_strict_obs_eq(x, y) for x, y in zip(expected, actual))
    return expected == actual


def _invoke_step_fn(
    step_fn: Callable[..., Any], state: Any, op: ConcurrencyOperation
) -> tuple[Any, Any, Any]:
    """Call step_fn(state, op) or step_fn(state, action, args) and normalize (next_state, result, error)."""
    try:
        sig = inspect.signature(step_fn)
        pos_params = [
            p
            for p in sig.parameters.values()
            if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        ]
        arity = len(pos_params)
    except (TypeError, ValueError):
        arity = 2

    st_copy = copy.deepcopy(state)
    try:
        if arity >= 3:
            raw = step_fn(st_copy, op.action, copy.deepcopy(op.args))
        else:
            raw = step_fn(st_copy, op)
    except Exception as exc:
        return st_copy, None, f"{type(exc).__name__}: {exc}"

    if isinstance(raw, dict) and ("state" in raw or "next_state" in raw):
        nxt = raw.get("state", raw.get("next_state"))
        return nxt, raw.get("result"), raw.get("error")
    if isinstance(raw, tuple):
        if len(raw) == 3:
            return raw[0], raw[1], raw[2]
        if len(raw) == 2:
            return raw[0], raw[1], None
    raise ValueError(
        "step_fn must return (next_state, result, error), (next_state, result), or dict with 'state'"
    )


def _check_ordered_consistency(
    ops: list[ConcurrencyOperation],
    *,
    contract: str,
    initial_state: Any,
    step_fn: Callable[..., Any],
    final_durable_state: dict[str, Any] | None,
    snapshots: dict[str, Any],
    max_ops: int,
    max_states: int,
    enforce_realtime: bool,
) -> dict[str, Any]:
    n = len(ops)
    if n > max_ops:
        return {
            "status": "unknown",
            "reason": "history_bound_exceeded",
            "contract": contract,
            "consistent": None,
            "op_count": n,
            "max_ops": max_ops,
            "states_explored": 0,
            "max_states": max_states,
        }

    def _build_prereqs(sub_ops: list[ConcurrencyOperation]) -> list[int]:
        m = len(sub_ops)
        prereq_masks = [0] * m
        if enforce_realtime:
            for i in range(m):
                ri = sub_ops[i].return_ns
                if ri is None:
                    continue
                for j in range(m):
                    if i != j and ri < sub_ops[j].invoke_ns:
                        prereq_masks[j] |= 1 << i
        # Per-actor program order always applies within an actor
        by_actor: dict[str, list[int]] = {}
        for idx, op in enumerate(sub_ops):
            by_actor.setdefault(op.actor, []).append(idx)
        for actor_idxs in by_actor.values():
            actor_idxs.sort(
                key=lambda k: (
                    sub_ops[k].seq if sub_ops[k].seq is not None else sub_ops[k].invoke_ns,
                    sub_ops[k].invoke_ns,
                    k,
                )
            )
            for pos in range(1, len(actor_idxs)):
                prereq_masks[actor_idxs[pos]] |= 1 << actor_idxs[pos - 1]
        return prereq_masks

    def _search(
        sub_ops: list[ConcurrencyOperation],
        check_final_state: dict[str, Any] | None,
    ) -> dict[str, Any]:
        m = len(sub_ops)
        if m == 0:
            ok_fin = check_final_state is None or _strict_obs_eq(check_final_state, initial_state)
            return {
                "found": ok_fin,
                "unknown": False,
                "order": [],
                "final_state": copy.deepcopy(initial_state),
                "states_explored": 1,
                "deepest": 0,
                "mismatches": [],
            }
        prereqs = _build_prereqs(sub_ops)
        full_mask = (1 << m) - 1
        visited: set[tuple[int, int, str]] = set()
        states_explored = 0
        deepest = 0
        best_mismatches: list[dict[str, Any]] = []

        # Stack / DFS with memoization over (completed_or_applied_mask, dropped_inflight_mask, state)
        def _dfs(
            done_mask: int,
            dropped_mask: int,
            cur_state: Any,
            seq_order: list[int],
        ) -> tuple[bool, bool, list[int] | None, Any]:
            nonlocal states_explored, deepest, best_mismatches
            states_explored += 1
            if states_explored > max_states:
                return False, True, None, None
            if len(seq_order) > deepest:
                deepest = len(seq_order)
            handled_mask = done_mask | dropped_mask
            if handled_mask == full_mask:
                if check_final_state is not None and not _strict_obs_eq(check_final_state, cur_state):
                    best_mismatches.append(
                        {
                            "reason": "final_durable_state_mismatch",
                            "expected": check_final_state,
                            "observed": cur_state,
                        }
                    )
                    return False, False, None, None
                return True, False, list(seq_order), cur_state

            memo_key = (done_mask, dropped_mask, _canon_state_key(cur_state))
            if memo_key in visited:
                return False, False, None, None
            visited.add(memo_key)

            for i in range(m):
                bit = 1 << i
                if handled_mask & bit:
                    continue
                if (prereqs[i] & handled_mask) != prereqs[i]:
                    continue
                op = sub_ops[i]
                # Option A: Execute op i next
                nxt_state, res, err = _invoke_step_fn(step_fn, cur_state, op)
                res_ok = _strict_obs_eq(op.result, res)
                err_ok = op.error == err
                snap_ok = True
                if op.durable_snapshot_ref and op.durable_snapshot_ref in snapshots:
                    snap_ok = _strict_obs_eq(snapshots[op.durable_snapshot_ref], nxt_state)
                if res_ok and err_ok and snap_ok:
                    seq_order.append(i)
                    ok, unk, sol, fin = _dfs(done_mask | bit, dropped_mask, nxt_state, seq_order)
                    seq_order.pop()
                    if unk:
                        return False, True, None, None
                    if ok:
                        return True, False, sol, fin
                else:
                    if len(seq_order) >= deepest:
                        best_mismatches.append(
                            {
                                "op_id": op.op_id,
                                "action": op.action,
                                "expected_result": op.result,
                                "observed_result": res,
                                "expected_error": op.error,
                                "observed_error": err,
                                "snapshot_ok": snap_ok,
                            }
                        )

                # Option B: In-flight/aborted op with return_ns is None may fail to linearize (no effect)
                if op.return_ns is None and op.commit_status in ("in_flight", "aborted", "unknown"):
                    ok, unk, sol, fin = _dfs(done_mask, dropped_mask | bit, cur_state, seq_order)
                    if unk:
                        return False, True, None, None
                    if ok:
                        return True, False, sol, fin

            return False, False, None, None

        found, hit_bound, sol, fin_state = _dfs(0, 0, initial_state, [])
        return {
            "found": found,
            "unknown": hit_bound,
            "order": sol or [],
            "final_state": fin_state,
            "states_explored": states_explored,
            "deepest": deepest,
            "mismatches": best_mismatches[-3:],
        }

    res = _search(ops, final_durable_state)
    if res["unknown"]:
        return {
            "status": "unknown",
            "reason": "history_bound_exceeded",
            "contract": contract,
            "consistent": None,
            "op_count": n,
            "max_ops": max_ops,
            "states_explored": res["states_explored"],
            "max_states": max_states,
        }
    if res["found"]:
        return {
            "status": "pass",
            "reason": f"{contract}_verified",
            "contract": contract,
            "consistent": True,
            "witness_order": [ops[i].op_id for i in res["order"]],
            "final_state": res["final_state"],
            "states_explored": res["states_explored"],
        }

    # Minimize violating witness when final_durable_state is unconstrained (prefix/subset preserving violation)
    minimal_ops = list(ops)
    if final_durable_state is None and len(minimal_ops) > 2:
        sorted_by_time = sorted(minimal_ops, key=lambda o: (o.invoke_ns, o.op_id))
        for k in range(1, len(sorted_by_time) + 1):
            sub = _search(sorted_by_time[:k], None)
            if not sub["found"] and not sub["unknown"]:
                minimal_ops = sorted_by_time[:k]
                break
        # Try dropping redundant earlier ops while preserving violation
        idx = 0
        while len(minimal_ops) > 2 and idx < len(minimal_ops):
            cand = minimal_ops[:idx] + minimal_ops[idx + 1 :]
            sub = _search(cand, None)
            if not sub["found"] and not sub["unknown"]:
                minimal_ops = cand
            else:
                idx += 1

    return {
        "status": "fail",
        "reason": f"{contract}_violation",
        "contract": contract,
        "consistent": False,
        "minimal_witness": [op.to_dict() for op in minimal_ops],
        "mismatches": res["mismatches"],
        "states_explored": res["states_explored"],
    }


def _check_atomicity(
    hist: ConcurrencyHistory,
    *,
    initial_state: Any,
    step_fn: Callable[..., Any] | None,
    max_ops: int,
    max_states: int,
) -> dict[str, Any]:
    """Verify every aborted/failed op has zero committed partial effects."""
    aborted_statuses = {"aborted", "rolled_back", "failed", "rejected"}
    aborted_ops = [
        op
        for op in hist.operations
        if op.commit_status in aborted_statuses or (op.error is not None and op.commit_status != "committed")
    ]
    violations: list[dict[str, Any]] = []

    for op in hist.operations:
        if op.commit_status == "committed" and op.error is not None:
            violations.append(
                {
                    "op_id": op.op_id,
                    "reason": "committed_with_error",
                    "error": op.error,
                }
            )
    for op in aborted_ops:
        if op.effects:
            violations.append(
                {
                    "op_id": op.op_id,
                    "reason": "aborted_op_emitted_effects",
                    "effects": op.effects,
                }
            )
        if (
            op.before_state is not None
            and op.after_state is not None
            and not _strict_obs_eq(op.before_state, op.after_state)
        ):
            violations.append(
                {
                    "op_id": op.op_id,
                    "reason": "aborted_op_mutated_state",
                    "before_state": op.before_state,
                    "after_state": op.after_state,
                }
            )
        if op.durable_snapshot_ref and op.durable_snapshot_ref in hist.snapshots:
            snap = hist.snapshots[op.durable_snapshot_ref]
            base = op.before_state if op.before_state is not None else initial_state
            if base is not None and not _strict_obs_eq(base, snap):
                violations.append(
                    {
                        "op_id": op.op_id,
                        "reason": "aborted_op_leaked_durable_snapshot",
                        "expected": base,
                        "observed": snap,
                    }
                )

    if not violations and step_fn is not None and hist.final_durable_state is not None:
        committed_ops = [op for op in hist.operations if op.commit_status == "committed"]
        res = _check_ordered_consistency(
            committed_ops,
            contract="serializability",
            initial_state=initial_state,
            step_fn=step_fn,
            final_durable_state=hist.final_durable_state,
            snapshots=hist.snapshots,
            max_ops=max_ops,
            max_states=max_states,
            enforce_realtime=False,
        )
        if res["status"] == "unknown":
            return {**res, "contract": "atomicity"}
        if res["status"] == "fail":
            violations.append(
                {
                    "reason": "final_durable_state_differs_from_committed_only",
                    "expected_from_committed": res.get("mismatches"),
                    "final_durable_state": hist.final_durable_state,
                }
            )

    if violations:
        return {
            "status": "fail",
            "reason": "atomicity_violation",
            "contract": "atomicity",
            "consistent": False,
            "aborted_ops_checked": len(aborted_ops),
            "violations": violations,
            "minimal_witness": [
                op.to_dict() for op in hist.operations if any(v.get("op_id") == op.op_id for v in violations)
            ]
            or [op.to_dict() for op in aborted_ops[:1]],
        }

    return {
        "status": "pass",
        "reason": "atomicity_verified",
        "contract": "atomicity",
        "consistent": True,
        "aborted_ops_checked": len(aborted_ops),
    }


def _check_eventual_convergence(hist: ConcurrencyHistory) -> dict[str, Any]:
    """Verify quiescent state convergence across replicas after reconciliation."""
    replica_states: dict[str, Any] = {}
    if isinstance(hist.replicas, dict) and hist.replicas:
        replica_states = dict(hist.replicas)
    else:
        for op in sorted(hist.operations, key=lambda o: (o.invoke_ns, o.return_ns or o.invoke_ns)):
            if op.replica_id and op.after_state is not None:
                replica_states[op.replica_id] = op.after_state

    if len(replica_states) < 2:
        return {
            "status": "inconclusive",
            "reason": "insufficient_replicas_for_convergence",
            "contract": "eventual_convergence",
            "consistent": None,
            "replica_count": len(replica_states),
        }

    if hist.reconciled is False:
        return {
            "status": "fail",
            "reason": "reconciliation_not_completed",
            "contract": "eventual_convergence",
            "consistent": False,
            "minimal_witness": {"replicas": replica_states, "reconciled": False},
        }

    canonical_by_rep = {rep: _canon_state_key(st) for rep, st in sorted(replica_states.items())}
    unique_states = set(canonical_by_rep.values())
    if len(unique_states) > 1:
        return {
            "status": "fail",
            "reason": "replica_divergence_after_reconciliation",
            "contract": "eventual_convergence",
            "consistent": False,
            "minimal_witness": {"replicas": replica_states},
        }

    converged_state = next(iter(replica_states.values()))
    if hist.final_durable_state is not None and not _strict_obs_eq(hist.final_durable_state, converged_state):
        return {
            "status": "fail",
            "reason": "converged_state_mismatch_with_durable",
            "contract": "eventual_convergence",
            "consistent": False,
            "minimal_witness": {
                "expected": hist.final_durable_state,
                "converged": converged_state,
            },
        }

    return {
        "status": "pass",
        "reason": "eventual_convergence_verified",
        "contract": "eventual_convergence",
        "consistent": True,
        "replica_count": len(replica_states),
        "replicas": sorted(replica_states),
        "converged_state": converged_state,
    }


def check_history_consistency(
    history: ConcurrencyHistory | dict[str, Any] | list[Any],
    *,
    contract: str,
    initial_state: Any,
    step_fn: Callable[..., Any] | None,
    max_ops: int = 12,
    max_states: int = 4096,
) -> dict[str, Any]:
    """Check concurrency history consistency against one distinct contract:
    'atomicity', 'serializability', 'linearizability', or 'eventual_convergence'.
    """
    if contract not in VALID_CONSISTENCY_CONTRACTS:
        raise ValueError(f"contract must be one of {sorted(VALID_CONSISTENCY_CONTRACTS)}, got {contract!r}")
    if type(max_ops) is not int or max_ops < 1:
        raise ValueError("max_ops must be a positive integer")
    if type(max_states) is not int or max_states < 1:
        raise ValueError("max_states must be a positive integer")

    hist = ConcurrencyHistory.from_dict(history)
    if contract == "atomicity":
        return _check_atomicity(
            hist, initial_state=initial_state, step_fn=step_fn, max_ops=max_ops, max_states=max_states
        )
    if contract == "eventual_convergence":
        return _check_eventual_convergence(hist)
    if step_fn is None or not callable(step_fn):
        raise ValueError(f"step_fn is required for contract={contract!r}")
    return _check_ordered_consistency(
        hist.operations,
        contract=contract,
        initial_state=initial_state,
        step_fn=step_fn,
        final_durable_state=hist.final_durable_state,
        snapshots=hist.snapshots,
        max_ops=max_ops,
        max_states=max_states,
        enforce_realtime=(contract == "linearizability"),
    )


def _format_argv_template(
    argv: list[str] | Callable[[str, Path], list[str]],
    kill_point: str,
    db_target: Path,
) -> list[str]:
    if callable(argv):
        return [str(x) for x in argv(kill_point, db_target)]
    return [str(arg).replace("{kill_point}", kill_point).replace("{db_path}", str(db_target)) for arg in argv]


def _read_handshake_line(
    proc: subprocess.Popen[str], expected_prefix: str, timeout: float
) -> tuple[bool, str, bool]:
    """Read stdout lines with a hard deadline until `expected_prefix` is seen."""
    assert proc.stdout is not None
    deadline = time.monotonic() + timeout
    sel = selectors.DefaultSelector()
    sel.register(proc.stdout, selectors.EVENT_READ)
    buf = ""
    try:
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                return False, buf.strip(), True
            events = sel.select(timeout=rem)
            if not events:
                return False, buf.strip(), True
            chunk = os.read(proc.stdout.fileno(), 4096).decode("utf-8", errors="replace")
            if not chunk:
                return False, buf.strip(), False
            buf += chunk
            while "\n" in buf:
                line, buf = buf.split("\n", 1)
                stripped = line.strip()
                if stripped == expected_prefix:
                    return True, stripped, False
    finally:
        sel.close()


def _parse_optional_json(text: str) -> Any:
    raw = (text or "").strip()
    if not raw:
        return None
    try:
        return loads_strict(raw)
    except (ValueError, UnicodeDecodeError):
        return {"raw_stdout": raw[:1000]}


def _copy_store_with_sidecars(src: Path, dst: Path) -> None:
    if src.is_dir():
        shutil.copytree(src, dst)
        return
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)
    for suffix in ("-wal", "-shm", "-journal"):
        sidecar = Path(f"{src}{suffix}")
        if sidecar.exists():
            shutil.copy2(sidecar, Path(f"{dst}{suffix}"))


def run_application_crash_recovery_campaign(
    root: Path,
    *,
    spawn_worker_argv: list[str] | Callable[[str, Path], list[str]],
    restart_argv: list[str] | Callable[[str, Path], list[str]],
    inspect_durable_state_argv: list[str] | Callable[[str, Path], list[str]],
    kill_points: tuple[str, ...] | list[str] = ("before_commit", "after_commit"),
    db_path: Path | None = None,
    setup_argv: list[str] | Callable[[str, Path], list[str]] | None = None,
    verify_invariants_fn: Callable[[str, Any, Any], dict[str, Any] | bool] | None = None,
    env: dict[str, str] | None = None,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Generic OS SIGKILL crash-and-restart campaign against real application durable stores (never blank DB)."""
    eff_root = Path(root).resolve()
    kp_list = [str(kp).strip() for kp in kill_points if isinstance(kp, str) and kp.strip()]
    if not kp_list:
        raise ValueError("kill_points must be a non-empty sequence of strings")

    sigkill_num = int(getattr(signal, "SIGKILL", signal.SIGTERM))
    kp_results: list[dict[str, Any]] = []
    all_passed = True
    any_inconclusive = False
    any_fault_reached = True
    any_blank_db = False

    with TemporaryDirectory(prefix="indraloom-app-crash-") as tmp_dir:
        tmp_root = Path(tmp_dir)
        for idx, kp in enumerate(kp_list):
            if db_path is None:
                kp_db = tmp_root / f"kp-{idx:02d}-{kp}" / "durable.db"
                kp_db.parent.mkdir(parents=True, exist_ok=True)
            else:
                src_db = Path(db_path)
                if len(kp_list) == 1:
                    kp_db = src_db
                elif src_db.exists():
                    kp_db = tmp_root / f"kp-{idx:02d}-{kp}" / src_db.name
                    _copy_store_with_sidecars(src_db, kp_db)
                else:
                    kp_db = tmp_root / f"kp-{idx:02d}-{kp}" / src_db.name
                    kp_db.parent.mkdir(parents=True, exist_ok=True)

            sub_env = {
                **os.environ,
                **(env or {}),
                "INDRALOOM_KILL_POINT": kp,
                "INDRALOOM_DB_PATH": str(kp_db),
                "INDRALOOM_ROOT": str(eff_root),
            }

            if setup_argv is not None:
                s_argv = _format_argv_template(setup_argv, kp, kp_db)
                s_run = subprocess.run(
                    s_argv,
                    cwd=str(eff_root),
                    env=sub_env,
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                )
                if s_run.returncode != 0:
                    all_passed = False
                    any_inconclusive = True
                    kp_results.append(
                        {
                            "kill_point": kp,
                            "status": "inconclusive",
                            "reason": "setup_failed",
                            "returncode": s_run.returncode,
                            "stderr": s_run.stderr[:500],
                        }
                    )
                    continue

            pre_crash_state: Any = None
            if kp_db.exists():
                pre_insp = subprocess.run(
                    _format_argv_template(inspect_durable_state_argv, kp, kp_db),
                    cwd=str(eff_root),
                    env=sub_env,
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                )
                if pre_insp.returncode == 0:
                    pre_crash_state = _parse_optional_json(pre_insp.stdout)

            worker_argv = _format_argv_template(spawn_worker_argv, kp, kp_db)
            proc = subprocess.Popen(
                worker_argv,
                cwd=str(eff_root),
                env=sub_env,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            expected_handshake = f"KILL_POINT:{kp}"
            handshake_ok = False
            handshake_line = ""
            timed_out = False
            rc: int | None = None
            try:
                handshake_ok, handshake_line, timed_out = _read_handshake_line(
                    proc, expected_handshake, timeout
                )
                if handshake_ok:
                    os.kill(proc.pid, sigkill_num)
                else:
                    proc.kill()
                rc = proc.wait(timeout=timeout)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    rc = proc.wait(timeout=timeout)
                for pipe in (proc.stdin, proc.stdout, proc.stderr):
                    if pipe is not None:
                        pipe.close()

            killed_by_sigkill = rc == -sigkill_num
            if not handshake_ok:
                any_fault_reached = False
                all_passed = False
                if timed_out:
                    any_inconclusive = True
                kp_results.append(
                    {
                        "kill_point": kp,
                        "status": "inconclusive" if timed_out else "fail",
                        "reason": "kill_point_handshake_timeout" if timed_out else "kill_point_not_reached",
                        "handshake_confirmed": False,
                        "fault_reached_sut": False,
                        "pid": proc.pid,
                        "returncode": rc,
                        "killed_by_sigkill": killed_by_sigkill,
                        "blank_db_restart": False,
                    }
                )
                continue

            # Confirm durable store is non-blank before restarting against it.
            store_exists = kp_db.exists()
            store_nonblank = (kp_db.is_dir() and any(kp_db.iterdir())) or (
                kp_db.is_file() and kp_db.stat().st_size > 0
            )
            blank_db = not (store_exists and store_nonblank)
            if blank_db:
                any_blank_db = True
                all_passed = False
                kp_results.append(
                    {
                        "kill_point": kp,
                        "status": "fail",
                        "reason": "blank_db_before_restart",
                        "handshake_confirmed": True,
                        "fault_reached_sut": True,
                        "pid": proc.pid,
                        "returncode": rc,
                        "killed_by_sigkill": killed_by_sigkill,
                        "blank_db_restart": True,
                    }
                )
                continue

            post_crash_insp = subprocess.run(
                _format_argv_template(inspect_durable_state_argv, kp, kp_db),
                cwd=str(eff_root),
                env=sub_env,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            state_after_crash = (
                _parse_optional_json(post_crash_insp.stdout) if post_crash_insp.returncode == 0 else None
            )

            # Restart against the EXISTING durable store
            r_argv = _format_argv_template(restart_argv, kp, kp_db)
            try:
                restart_run = subprocess.run(
                    r_argv,
                    cwd=str(eff_root),
                    env=sub_env,
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                )
            except subprocess.TimeoutExpired:
                all_passed = False
                any_inconclusive = True
                kp_results.append(
                    {
                        "kill_point": kp,
                        "status": "inconclusive",
                        "reason": "restart_timeout",
                        "handshake_confirmed": True,
                        "fault_reached_sut": True,
                        "killed_by_sigkill": killed_by_sigkill,
                        "blank_db_restart": False,
                    }
                )
                continue

            insp_run = subprocess.run(
                _format_argv_template(inspect_durable_state_argv, kp, kp_db),
                cwd=str(eff_root),
                env=sub_env,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            durable_state = _parse_optional_json(insp_run.stdout) if insp_run.returncode == 0 else None
            restart_ok = restart_run.returncode == 0 and insp_run.returncode == 0

            inv_ok = True
            inv_reason = "durable_invariants_preserved"
            if isinstance(durable_state, dict):
                if durable_state.get("ok") is False or durable_state.get("clean") is False:
                    inv_ok = False
                    inv_reason = str(durable_state.get("reason") or "durable_state_unclean")
                elif int(durable_state.get("lost_commits", 0) or 0) > 0:
                    inv_ok = False
                    inv_reason = "lost_commit_detected"
                elif int(durable_state.get("duplicate_effects", 0) or 0) > 0:
                    inv_ok = False
                    inv_reason = "duplicate_effect_detected"
                elif int(durable_state.get("phantom_commits", 0) or 0) > 0:
                    inv_ok = False
                    inv_reason = "phantom_commit_detected"
            if inv_ok and verify_invariants_fn is not None:
                chk = verify_invariants_fn(kp, durable_state, pre_crash_state)
                if isinstance(chk, dict):
                    inv_ok = bool(chk.get("ok", chk.get("status") == "pass"))
                    if not inv_ok:
                        inv_reason = str(chk.get("reason") or "invariant_check_failed")
                else:
                    inv_ok = bool(chk)
                    if not inv_ok:
                        inv_reason = "invariant_check_failed"

            kp_ok = handshake_ok and killed_by_sigkill and not blank_db and restart_ok and inv_ok
            if not kp_ok:
                all_passed = False
            kp_results.append(
                {
                    "kill_point": kp,
                    "status": "pass" if kp_ok else "fail",
                    "reason": "sigkill_crash_recovery_verified"
                    if kp_ok
                    else (inv_reason if restart_ok else "restart_or_inspect_failed"),
                    "handshake": handshake_line,
                    "handshake_confirmed": handshake_ok,
                    "fault_reached_sut": True,
                    "fault_site": kp,
                    "pid": proc.pid,
                    "signal": "SIGKILL",
                    "signal_num": sigkill_num,
                    "returncode": rc,
                    "killed_by_sigkill": killed_by_sigkill,
                    "blank_db_restart": False,
                    "durable_store_path": str(kp_db),
                    "state_before": pre_crash_state,
                    "state_after_crash": state_after_crash,
                    "state_after_restart": durable_state,
                    "restart_output": _parse_optional_json(restart_run.stdout),
                    "durable_effect": durable_state,
                }
            )

    if all_passed:
        status = "pass"
        reason = "application_crash_recovery_verified"
    elif any_inconclusive and all(r.get("status") == "inconclusive" for r in kp_results):
        status = "inconclusive"
        reason = kp_results[0].get("reason", "crash_recovery_inconclusive")
    else:
        status = "fail"
        first_bad = next((r for r in kp_results if r.get("status") != "pass"), {})
        reason = str(first_bad.get("reason") or "application_crash_recovery_failed")

    return {
        "status": status,
        "reason": reason,
        "evidence_class": "os_hard_crash",
        "accepted_as_hard_crash": bool(all_passed),
        "hard_crash_evidence": bool(all_passed),
        "fault_reached_sut": any_fault_reached,
        "blank_db_restart": any_blank_db,
        "kill_points": kp_list,
        "results": kp_results,
    }


def history_check(check: dict, root: Path, out: Path) -> dict:
    """Check a recorded history against a finite transition relation, not a contention claim."""
    from ..process import execute

    result = execute(check["argv"], root, out, check.get("timeout", 60))
    if result["error"] or result["timed_out"] or result["truncated"] or result["code"] != 0:
        raise ValueError("history collection failed")
    hist = ConcurrencyHistory.from_dict(json.loads(result["stdout"]))
    if not hist.operations or hist.final_durable_state is None:
        raise ValueError("missing operations or durable state")

    def step(state, op):
        matches = [
            row
            for row in check["transitions"]
            if row["action"] == op.action
            and _strict_obs_eq(row["before"], state)
            and _strict_obs_eq(row.get("args", {}), op.args)
        ]
        if len(matches) != 1:
            raise ValueError("unmapped or ambiguous transition")
        row = matches[0]
        return row["after"], row.get("result"), row.get("error")

    verdict = check_history_consistency(
        hist,
        contract=check["contract"],
        initial_state=check["initial_state"],
        step_fn=step,
        max_ops=check.get("max_ops", 12),
        max_states=check.get("max_states", 4096),
    )
    status = verdict["status"]
    return {
        "status": "inconclusive" if status == "unknown" else status,
        "count": len(hist.operations),
        "summary": verdict["reason"],
        "details": {
            "consistency": verdict,
            "overlap": verify_history_overlap(hist),
            "scope": "recorded_history_only",
            "contract": check["contract"],
        },
    }
