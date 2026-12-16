"""Run the full test suite in parallel as an explicit nonempty evidence producer."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys

_ROOT = str(Path(__file__).resolve().parents[1])
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from scripts.test_runner import run_suite  # noqa: E402

request = json.load(sys.stdin)
workers = int(os.environ.get("INDRALOOM_TEST_WORKERS", str(min(8, os.cpu_count() or 1))))
summary = run_suite("full", workers=max(1, workers), no_cache=True, json_out=True)
count = int(summary["tests"]) - int(summary["skipped"])
status = "pass" if summary["passed"] else "fail"
if status == "pass" and (
    not count or summary["skipped"] or summary["modules_ran"] < summary["modules_discovered"]
):
    status = "inconclusive"

print(
    json.dumps(
        {
            "id": request["check"]["id"],
            "count": count,
            "status": status,
            "summary": (
                f"{count} tests ran across {summary['modules_ran']} modules "
                f"in {summary['wall_s']:.2f}s ({summary['skipped']} skipped)"
            ),
            "details": {
                "failed": [f["id"] for f in summary["failed"]],
                "inventory_errors": summary["inventory_errors"][:20],
                "unexpected_successes": summary["unexpected_successes"],
                "skipped_ids": summary["skipped_ids"],
                "modules_ran": summary["modules_ran"],
                "modules_discovered": summary["modules_discovered"],
                "wall_s": summary["wall_s"],
                "workers": summary["workers"],
            },
        }
    )
)
