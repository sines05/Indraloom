"""Run one model trace against a fresh SQLite job and report committed state."""

import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

from recovery import RecoveryStore


def replay(store, steps):
    store.create_job("job")
    trace = []
    for step in steps:
        worker = step["worker"]
        if step["api"] == "RecoveryStore.claim":
            enabled = store.claim("job", worker) is not None
        elif step["api"] == "RecoveryStore.complete_job":
            # Give both workers the same lease version to isolate the owner guard.
            enabled = store.complete_job("job", worker, 1, worker)
        else:
            raise ValueError(step["api"])
        row = store.get_job("job")
        trace.append(
            {
                "enabled": enabled,
                "status": row["status"],
                "lease_version": row["lease_version"],
                "owner": 0 if row["owner"] is None else int(row["owner"]),
                "result": 0 if row["result"] is None else int(row["result"]),
            }
        )
    return trace


if __name__ == "__main__":
    with TemporaryDirectory() as tmp:
        store = RecoveryStore(Path(tmp) / "jobs.sqlite")
        print(json.dumps({"trace": replay(store, json.load(sys.stdin))}))
