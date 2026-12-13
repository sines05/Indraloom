"""Controlled concurrency schedules, virtual clock/network faults, and deterministic replay."""

from __future__ import annotations

from collections import deque
from collections.abc import Callable
from pathlib import Path
import random
import sqlite3
from typing import Any

from .trace import VirtualClock

_VALID_MODES = frozenset({"parallel_independent", "true_interleaving"})
_CRASHED_GENERATORS: deque[Any] = deque(maxlen=256)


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
        return {
            "status": "inconclusive",
            "reason": "schedule_bound_exceeded",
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

    rng = random.Random(seed)
    generators: dict[str, Any] = {}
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
                # Simulated SIGKILL/crash must never execute cooperative `try/finally` blocks.
                _CRASHED_GENERATORS.append(gen_obj)

    return {
        "status": "pass",
        "reason": "schedule_completed",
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
    }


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
