"""Calibration checker confirming recovery lease/no-POST invariant discrimination."""

from pathlib import Path
import json
import sys


def main() -> int:
    data = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    if data["delta_submit_attempts"] > 0 or data["stranded_owner"]:
        print("DEFECT_FOUND")
        return 1
    print("OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
