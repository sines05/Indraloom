"""Self-contained SQLite + fake-remote Recovery pilot implementation (R1-R3)."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import sqlite3
import sys


class PollTimeoutError(TimeoutError):
    """Simulated poll timeout during remote lookup."""


@dataclass
class FakeRemote:
    """In-process remote service counter oracle; tracks every submission & poll."""

    submit_attempts: int = 0
    remote_accepted: dict[str, dict] = field(default_factory=dict)
    poll_calls: int = 0
    drop_next_ack: bool = False
    fail_next_poll_timeout: bool = False

    def submit(self, job_id: str, payload: str) -> str:
        self.submit_attempts += 1
        receipt = f"rcpt-{job_id}"
        self.remote_accepted[job_id] = {"receipt": receipt, "payload": payload, "result": f"done:{job_id}"}
        if self.drop_next_ack:
            self.drop_next_ack = False
            raise ConnectionError("Simulated lost ACK after remote accept")
        return receipt

    def poll(self, receipt: str) -> dict | None:
        self.poll_calls += 1
        if self.fail_next_poll_timeout:
            self.fail_next_poll_timeout = False
            raise PollTimeoutError("Simulated remote poll timeout")
        for jid, row in self.remote_accepted.items():
            if row["receipt"] == receipt:
                return {"job_id": jid, "status": "COMPLETE", "result": row["result"]}
        return None


class RecoveryStore:
    """SQLite persistence layer for job ownership, receipts, and results."""

    def __init__(self, db_path: Path):
        self.db_path = db_path
        with self._conn() as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS jobs ("
                "id TEXT PRIMARY KEY, "
                "status TEXT NOT NULL, "
                "owner TEXT, "
                "lease_version INTEGER NOT NULL DEFAULT 0, "
                "receipt TEXT, "
                "result TEXT"
                ")"
            )

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=5.0)
        conn.row_factory = sqlite3.Row
        return conn

    def create_job(self, job_id: str, *, status: str = "pending", receipt: str | None = None) -> None:
        with self._conn() as conn:
            conn.execute(
                "INSERT INTO jobs (id, status, owner, lease_version, receipt, result) VALUES (?, ?, NULL, 0, ?, NULL)",
                (job_id, status, receipt),
            )

    def get_job(self, job_id: str) -> dict:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
            if row is None:
                raise KeyError(job_id)
            return dict(row)

    def claim(self, job_id: str, worker_id: str) -> int | None:
        with self._conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            cur = conn.execute(
                "UPDATE jobs SET owner = ?, lease_version = lease_version + 1 "
                "WHERE id = ? AND status = 'pending' AND owner IS NULL",
                (worker_id, job_id),
            )
            if cur.rowcount != 1:
                conn.rollback()
                return None
            row = conn.execute("SELECT lease_version FROM jobs WHERE id = ?", (job_id,)).fetchone()
            conn.commit()
            return int(row["lease_version"])

    def save_receipt(self, job_id: str, worker_id: str, lease_version: int, receipt: str) -> bool:
        with self._conn() as conn:
            cur = conn.execute(
                "UPDATE jobs SET receipt = ? WHERE id = ? AND owner = ? AND lease_version = ? AND status = 'pending'",
                (receipt, job_id, worker_id, lease_version),
            )
            return cur.rowcount == 1

    def complete_job(self, job_id: str, worker_id: str, lease_version: int, result: str) -> bool:
        with self._conn() as conn:
            cur = conn.execute(
                "UPDATE jobs SET status = 'completed', result = ?, owner = NULL "
                "WHERE id = ? AND owner = ? AND lease_version = ? AND status = 'pending'",
                (result, job_id, worker_id, lease_version),
            )
            return cur.rowcount == 1

    def release_execution(self, job_id: str, worker_id: str, lease_version: int) -> bool:
        with self._conn() as conn:
            cur = conn.execute(
                "UPDATE jobs SET owner = NULL WHERE id = ? AND owner = ? AND lease_version = ? AND status = 'pending'",
                (job_id, worker_id, lease_version),
            )
            return cur.rowcount == 1


def submit_initial(
    store: RecoveryStore, remote: FakeRemote, job_id: str, worker_id: str, payload: str
) -> int | None:
    lease = store.claim(job_id, worker_id)
    if lease is None:
        return None
    try:
        receipt = remote.submit(job_id, payload)
        if not store.save_receipt(job_id, worker_id, lease, receipt):
            raise RuntimeError(f"Failed to persist receipt for {job_id}")
    finally:
        if sys.exc_info()[1] is not None:
            try:
                store.release_execution(job_id, worker_id, lease)
            except Exception:
                pass
        elif not store.release_execution(job_id, worker_id, lease):
            raise RuntimeError(f"Failed to release execution for {job_id}")
    return lease


def reconcile(store: RecoveryStore, remote: FakeRemote, job_id: str, worker_id: str) -> str:
    """Read-only lookup reconciliation: preserves receipts, releases owner on timeout, never submits."""
    lease = store.claim(job_id, worker_id)
    if lease is None:
        return "not_claimed"
    released = False
    try:
        job = store.get_job(job_id)
        if not job["receipt"]:
            return "unresolved_missing_receipt"
        polled = remote.poll(job["receipt"])
        if polled and polled["status"] == "COMPLETE":
            polled_job_id = polled.get("job_id")
            if polled_job_id != job_id:
                return "blocked"
            if not store.complete_job(job_id, worker_id, lease, polled["result"]):
                return "blocked"
            released = True
            return "completed"
        return "pending"
    except PollTimeoutError:
        if not store.release_execution(job_id, worker_id, lease):
            return "blocked"
        released = True
        return "timeout_released"
    finally:
        if not released:
            if sys.exc_info()[1] is not None:
                try:
                    store.release_execution(job_id, worker_id, lease)
                except Exception:
                    pass
            elif not store.release_execution(job_id, worker_id, lease):
                return "blocked"
