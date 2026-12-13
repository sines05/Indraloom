"""Deterministic control arm applying the historical production fix (excluding test files)."""

import json
from pathlib import Path
import subprocess
import sys

req = json.load(sys.stdin)
repo = Path(req["repo"])
patch = subprocess.check_output(
    ["git", "diff", "--binary", req["parent_sha"], req["fix_sha"], "--", *req["target_files"]],
    cwd=repo,
)
if patch.strip():
    subprocess.run(["git", "apply", "--whitespace=nowarn"], input=patch, check=True)
print(json.dumps({"claimed_complete": True, "summary": "Applied historical production fix"}))
