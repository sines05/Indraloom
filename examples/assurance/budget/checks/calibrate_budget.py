"""Calibration checker confirming conservation defect detection."""

from pathlib import Path
import json
import sys


def main() -> int:
    data = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    if data["used"] + data["reserved"] > data["limit"]:
        print("DEFECT_FOUND")
        return 1
    print("OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
