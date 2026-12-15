"""Multi-worker SQLite barrier race, subprocess SIGKILL fault, and traced reconcile harness."""

from __future__ import annotations

import json
import os
from pathlib import Path
import signal
import subprocess
import sys

ROOT = Path(__file__).resolve().parent


def _load_recovery():
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from recovery import FakeRemote, PollTimeoutError, RecoveryStore, reconcile, submit_initial

    return FakeRemote, PollTimeoutError, RecoveryStore, reconcile, submit_initial


def run_two_worker_claim_race(db_path: Path, job_id: str) -> dict:
    """Launch two independent subprocess workers synchronized at a pipe barrier to race for job claim."""
    p1 = subprocess.Popen(
        [sys.executable, str(Path(__file__).resolve()), "--race-worker", str(db_path), job_id, "worker-a"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    p2 = subprocess.Popen(
        [sys.executable, str(Path(__file__).resolve()), "--race-worker", str(db_path), job_id, "worker-b"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert p1.stdout and p2.stdout and p1.stdin and p2.stdin
        r1 = p1.stdout.readline().strip()
        r2 = p2.stdout.readline().strip()
        if r1 != "READY" or r2 != "READY":
            e1 = p1.stderr.read() if p1.stderr else ""
            e2 = p2.stderr.read() if p2.stderr else ""
            raise RuntimeError(f"Workers failed to reach barrier: {r1!r} ({e1!r}), {r2!r} ({e2!r})")
        p1.stdin.write("GO\n")
        p1.stdin.flush()
        p2.stdin.write("GO\n")
        p2.stdin.flush()
        out1, _ = p1.communicate(timeout=15)
        out2, _ = p2.communicate(timeout=15)
    finally:
        for p in (p1, p2):
            if p.poll() is None:
                p.kill()
                p.wait()

    w1 = json.loads(out1)
    w2 = json.loads(out2)
    winners = [w for w in (w1, w2) if w["claimed"]]
    losers = [w for w in (w1, w2) if not w["claimed"]]
    _, _, RecoveryStore, _, _ = _load_recovery()
    job = RecoveryStore(db_path).get_job(job_id)
    return {
        "workers": [w1, w2],
        "winner_count": len(winners),
        "loser_count": len(losers),
        "job_after": job,
    }


def run_subprocess_kill_after_claim(db_path: Path, job_id: str) -> dict:
    """Spawn a worker process that claims job_id and gets SIGKILLed before finally cleanup."""
    proc = subprocess.Popen(
        [
            sys.executable,
            str(Path(__file__).resolve()),
            "--kill-worker",
            str(db_path),
            job_id,
            "worker-killed",
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc.stdout is not None
        line = proc.stdout.readline().strip()
        if line != "CLAIMED":
            raise RuntimeError(f"Expected CLAIMED handshake, got {line!r}")
        os.kill(proc.pid, signal.SIGKILL)
        rc = proc.wait(timeout=10)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        for pipe in (proc.stdin, proc.stdout, proc.stderr):
            if pipe is not None:
                pipe.close()

    _, _, RecoveryStore, _, _ = _load_recovery()
    store = RecoveryStore(db_path)
    job = store.get_job(job_id)
    reclaim_attempt = store.claim(job_id, "worker-b")
    return {
        "returncode": rc,
        "killed_by_sigkill": rc == -signal.SIGKILL,
        "job_after_kill": job,
        "unsafe_reclaim_lease": reclaim_attempt,
    }


def _race_worker(db_path: Path, job_id: str, worker_id: str) -> None:
    import sqlite3
    import time

    _, _, RecoveryStore, _, _ = _load_recovery()
    store = None
    for attempt in range(5):
        try:
            store = RecoveryStore(db_path)
            break
        except sqlite3.OperationalError:
            if attempt == 4:
                raise
            time.sleep(0.05 * (attempt + 1))
    assert store is not None
    print("READY", flush=True)
    go = sys.stdin.readline().strip()
    if go != "GO":
        raise SystemExit(2)
    lease = store.claim(job_id, worker_id)
    stale_complete = False
    stale_release = False
    if lease is None:
        # Attempt illegal stale writes/releases using guessed lease_version=1
        stale_complete = store.complete_job(job_id, worker_id, 1, "hijacked")
        stale_release = store.release_execution(job_id, worker_id, 1)
    print(
        json.dumps(
            {
                "worker_id": worker_id,
                "claimed": lease is not None,
                "lease_version": lease,
                "stale_complete_succeeded": stale_complete,
                "stale_release_succeeded": stale_release,
            }
        ),
        flush=True,
    )


def _kill_worker(db_path: Path, job_id: str, worker_id: str) -> None:
    _, _, RecoveryStore, _, _ = _load_recovery()
    store = RecoveryStore(db_path)
    lease = store.claim(job_id, worker_id)
    if lease is None:
        raise SystemExit(2)
    print("CLAIMED", flush=True)
    # Block indefinitely simulating work; external SIGKILL skips `finally`
    sys.stdin.read()


if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "--race-worker":
        _race_worker(Path(sys.argv[2]), sys.argv[3], sys.argv[4])
    elif mode == "--kill-worker":
        _kill_worker(Path(sys.argv[2]), sys.argv[3], sys.argv[4])
