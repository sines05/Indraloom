"""Deterministic baseline runner simulating an agent that relies only on pre-existing unit tests."""

import json
import os
from pathlib import Path
import subprocess
import sys

req = json.load(sys.stdin)
pre = [t for t in req.get("pre_existing_tests", []) if Path(t).is_file()]
if not pre:
    print(json.dumps({"claimed_complete": True, "summary": "No pre-existing tests failed"}))
    raise SystemExit(0)

env = dict(os.environ)
pp = req.get("pythonpath", "")
if pp:
    env["PYTHONPATH"] = str(Path(pp).resolve()) + (
        os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else ""
    )
proc = subprocess.run([*req["test_runner"], *pre], env=env, capture_output=True, text=True)
print(
    json.dumps(
        {
            "claimed_complete": proc.returncode == 0,
            "summary": "Pre-existing tests passed" if proc.returncode == 0 else "Pre-existing tests failed",
        }
    )
)
