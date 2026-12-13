"""Example of a trusted JSON plugin; the launcher owns the verdict."""

import json
import sys
from pathlib import Path

from indraloom.catalog import catalog
from indraloom.workflow import BUILTINS

request = json.load(sys.stdin)
guides = {entry["id"] for entry in catalog(Path.cwd())}
needed = {step["capability"] for flow in BUILTINS.values() for step in flow["steps"]}
missing = sorted(needed - guides)
print(
    json.dumps(
        {
            "id": request["check"]["id"],
            "count": len(guides),
            "status": "fail" if missing else "pass",
            "summary": f"{len(guides)} guides; {len(missing)} missing workflow capabilities",
            "details": {"missing": missing},
        }
    )
)
