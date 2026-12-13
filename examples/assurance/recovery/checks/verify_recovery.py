"""Plugin checks and negative controls for the Recovery (R1/R2) vertical slice."""

from __future__ import annotations

import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]


def _mods():
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from mutants.recovery_no_release import reconcile_no_release
    from mutants.recovery_retry_post import reconcile_retry_post
    from recovery import FakeRemote, RecoveryStore, reconcile, submit_initial

    return FakeRemote, RecoveryStore, reconcile, submit_initial, reconcile_no_release, reconcile_retry_post


def run_r1() -> dict:
    FakeRemote, RecoveryStore, reconcile, _, _, _ = _mods()
    with TemporaryDirectory() as tmp:
        db = Path(tmp) / "recovery.db"
        store_a = RecoveryStore(db)
        store_a.create_job("j1", status="pending", receipt="rcpt-j1")
        remote = FakeRemote(fail_next_poll_timeout=True)
        outcome = reconcile(store_a, remote, "j1", "worker-a")
        store_b = RecoveryStore(db)
        job = store_b.get_job("j1")
        lease_b = store_b.claim("j1", "worker-b")
        ok = (
            outcome == "timeout_released"
            and job["receipt"] == "rcpt-j1"
            and job["owner"] is None
            and job["status"] == "pending"
            and lease_b is not None
        )
        return {
            "status": "pass" if ok else "fail",
            "count": 1 if ok else 0,
            "summary": "R1 timeout released ownership and preserved receipt for worker-b reclaim"
            if ok
            else f"R1 failed: {outcome} {job}",
            "details": {
                "witnesses": ["receipt-preserved", "owner-released", "worker-b-reclaimed"] if ok else []
            },
        }


def run_r2() -> dict:
    FakeRemote, RecoveryStore, reconcile, submit_initial, _, _ = _mods()
    with TemporaryDirectory() as tmp:
        db = Path(tmp) / "recovery.db"
        store = RecoveryStore(db)
        store.create_job("j2", status="pending")
        remote = FakeRemote(drop_next_ack=True)
        try:
            submit_initial(store, remote, "j2", "worker-init", "payload-2")
        except ConnectionError:
            pass
        before_submits = remote.submit_attempts
        reconcile_store = RecoveryStore(db)
        outcome = reconcile(reconcile_store, remote, "j2", "worker-reconcile")
        delta = remote.submit_attempts - before_submits
        ok = (
            "j2" in remote.remote_accepted
            and before_submits == 1
            and outcome == "unresolved_missing_receipt"
            and delta == 0
        )
        return {
            "status": "pass" if ok else "fail",
            "count": 1 if ok else 0,
            "summary": f"R2 reconcile observed delta_submit_attempts={delta} after lost ACK"
            if ok
            else f"R2 failed: delta={delta}",
            "details": {
                "witnesses": ["remote-accepted", "response-lost", "reconcile-entered", "observer-active"]
                if ok
                else []
            },
        }


def run_neg_r1() -> dict:
    FakeRemote, RecoveryStore, _, _, reconcile_no_release, _ = _mods()
    with TemporaryDirectory() as tmp:
        db = Path(tmp) / "recovery.db"
        store_a = RecoveryStore(db)
        store_a.create_job("j1", status="pending", receipt="rcpt-j1")
        remote = FakeRemote(fail_next_poll_timeout=True)
        reconcile_no_release(store_a, remote, "j1", "worker-a")
        store_b = RecoveryStore(db)
        reclaimed = store_b.claim("j1", "worker-b")
        caught = reclaimed is None
        return {
            "status": "pass" if caught else "fail",
            "count": 1,
            "summary": "Negative control caught recovery_no_release stranded owner"
            if caught
            else "Mutant escaped!",
            "details": {"witnesses": ["mutant-r1-caught"] if caught else []},
        }


def run_neg_r2() -> dict:
    FakeRemote, RecoveryStore, _, submit_initial, _, reconcile_retry_post = _mods()
    with TemporaryDirectory() as tmp:
        db = Path(tmp) / "recovery.db"
        store = RecoveryStore(db)
        store.create_job("j2", status="pending")
        remote = FakeRemote(drop_next_ack=True)
        try:
            submit_initial(store, remote, "j2", "worker-init", "payload-2")
        except ConnectionError:
            pass
        before_submits = remote.submit_attempts
        reconcile_retry_post(RecoveryStore(db), remote, "j2", "worker-reconcile")
        delta = remote.submit_attempts - before_submits
        caught = delta > 0
        return {
            "status": "pass" if caught else "fail",
            "count": 1,
            "summary": f"Negative control caught extra reconcile submit (delta={delta})"
            if caught
            else "Mutant escaped!",
            "details": {"witnesses": ["mutant-r2-caught"] if caught else []},
        }


def main() -> None:
    req = json.load(sys.stdin)
    mode = sys.argv[1]
    dispatch = {"r1": run_r1, "r2": run_r2, "neg-r1": run_neg_r1, "neg-r2": run_neg_r2}
    res = dispatch[mode]()
    print(json.dumps({"id": req["check"]["id"], **res}))


if __name__ == "__main__":
    main()
