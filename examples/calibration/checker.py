import sys
from pathlib import Path

text = Path(sys.argv[1]).read_text(encoding="utf-8")
if "ALLOW_ALL_BYPASS" in text:
    print("DEFECT_FOUND: insecure bypass token", file=sys.stderr)
    sys.exit(1)
print("OK")
