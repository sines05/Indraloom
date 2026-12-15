"""R2/B5 Mutant: issues remote.submit at start of except PollTimeoutError during reconcile."""

from __future__ import annotations

import sys

try:
    from ..recovery import FakeRemote, PollTimeoutError, RecoveryStore
except ImportError:
    from recovery import FakeRemote, PollTimeoutError, RecoveryStore


def reconcile_timeout_post(store: RecoveryStore, remote: FakeRemote, job_id: str, worker_id: str) -> str:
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
            if not store.complete_job(job_id, worker_id, lease, polled["result"]):
                return "blocked"
            released = True
            return "completed"
        return "pending"
    except PollTimeoutError:
        # Deliberate B5 red mutant: submits unexpected retry POST at start of PollTimeoutError handler
        remote.submit(job_id, "unexpected retry")
        if not store.release_execution(job_id, worker_id, lease):
            return "blocked"
        released = True
        return "timeout_released"
    finally:
        if not released:
            if sys.exc_info()[1] is None and not store.release_execution(job_id, worker_id, lease):
                return "blocked"
