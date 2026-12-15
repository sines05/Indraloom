"""Controlled concurrency schedules, virtual clock/network faults, and deterministic replay."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import ExitStack
import os
from pathlib import Path
import random
import signal
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from typing import Any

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
) -> dict:
    """Drive explicit yield-point actor generators along a schedule and capture trace history."""
    if mode not in _VALID_MODES:
        raise ValueError(f"mode must be one of {sorted(_VALID_MODES)}, got {mode!r}")
    if type(max_steps) is not int or max_steps < 1:
        raise ValueError("max_steps must be a positive integer")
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
            }
        )

    rng = random.Random(seed)
    generators: dict[str, Any] = {}
    suspended_crashed: list[Any] = []
    finished: set[str] = set()
    crashes: list[dict] = []
    faults: list[dict] = []
    order: list[str] = []
    history: list[dict] = []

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

        gen = generators[actor_name]
        try:
            outcome = gen.send(fault)
        except StopIteration as stop:
            finished.add(actor_name)
            if isinstance(stop.value, dict):
                history.append({"step": step_idx, "actor": actor_name, "fault": fault, **stop.value})
            continue

        if isinstance(outcome, dict):
            history.append({"step": step_idx, "actor": actor_name, "fault": fault, **outcome})
        if fault in ("crash", "cancel"):
            finished.add(actor_name)
            gen_obj = generators.pop(actor_name, None)
            if fault == "cancel" and gen_obj is not None:
                gen_obj.close()
            elif gen_obj is not None:
                # Retain simulated-crash generator only on this campaign result (never a global deque)
                # while keeping cooperative simulation strictly marked as non-hard-crash evidence.
                suspended_crashed.append(gen_obj)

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
