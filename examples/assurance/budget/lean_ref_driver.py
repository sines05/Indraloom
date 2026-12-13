"""Pure-codec adapter invoking the compiled Lean 4 `budget_ref` binary (zero decision logic)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys


def main() -> int:
    bin_path = (
        os.environ.get("INDRALOOM_PINNED_REF_BIN") or os.environ.get("INDRALOOM_BUDGET_REF_BIN") or ""
    ).strip()
    if not bin_path or not Path(bin_path).is_file():
        sys.stderr.write("INDRALOOM_PINNED_REF_BIN / INDRALOOM_BUDGET_REF_BIN is missing or not executable\n")
        return 2

    req = json.loads(sys.stdin.read())
    init = req["initial"]
    lines = [f"{int(init['limit'])} {int(init.get('used', 0))} {int(init.get('reserved', 0))}"]
    for act in req["actions"]:
        amt = act.get("amount")
        op_id = act.get("operation_id") or act["id"]
        lines.append(f"{act.get('op')} {act['id']} {op_id} {amt}")
    payload = "\n".join(lines) + "\n"

    proc = subprocess.run([bin_path], input=payload, capture_output=True, text=True, timeout=15)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr or "budget_ref failed\n")
        return proc.returncode

    resp = json.loads(proc.stdout)
    resp["case_id"] = req["case_id"]
    sys.stdout.write(json.dumps(resp, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
