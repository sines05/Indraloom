"""R1 Mutant: omits release_execution on poll timeout, leaving job stranded/locked."""

from __future__ import annotations

try:
    from ..recovery import FakeRemote, PollTimeoutError, RecoveryStore
except ImportError:
    from recovery import FakeRemote, PollTimeoutError, RecoveryStore


def reconcile_no_release(store: RecoveryStore, remote: FakeRemote, job_id: str, worker_id: str) -> str:
    lease = store.claim(job_id, worker_id)
    if lease is None:
        return "not_claimed"
    try:
        job = store.get_job(job_id)
        if not job["receipt"]:
            return "unresolved_missing_receipt"
        polled = remote.poll(job["receipt"])
        if polled and polled["status"] == "COMPLETE":
            store.complete_job(job_id, worker_id, lease, polled["result"])
            return "completed"
        store.release_execution(job_id, worker_id, lease)
        return "pending"
    except PollTimeoutError:
        # Deliberate R1 defect: forgets to release ownership on normal poll timeout
        return "timeout_stranded"
