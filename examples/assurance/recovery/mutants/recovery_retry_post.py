"""R2 Mutant: issues a retry submit POST during reconcile when receipt is missing."""

from __future__ import annotations

try:
    from ..recovery import FakeRemote, PollTimeoutError, RecoveryStore
except ImportError:
    from recovery import FakeRemote, PollTimeoutError, RecoveryStore


def reconcile_retry_post(store: RecoveryStore, remote: FakeRemote, job_id: str, worker_id: str) -> str:
    lease = store.claim(job_id, worker_id)
    if lease is None:
        return "not_claimed"
    try:
        job = store.get_job(job_id)
        if not job["receipt"]:
            # Deliberate R2 defect: retries remote.submit inside reconcile when receipt was lost
            receipt = remote.submit(job_id, "retry-payload")
            store.save_receipt(job_id, worker_id, lease, receipt)
            return "resubmitted"
        polled = remote.poll(job["receipt"])
        if polled and polled["status"] == "COMPLETE":
            store.complete_job(job_id, worker_id, lease, polled["result"])
            return "completed"
        return "pending"
    except PollTimeoutError:
        return "timeout_released"
    finally:
        store.release_execution(job_id, worker_id, lease)
