"""Run the test suite as an explicit nonempty evidence producer."""

import json
from pathlib import Path
import sys
import unittest

_ROOT = str(Path(__file__).resolve().parents[1])
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

request = json.load(sys.stdin)
suite = unittest.defaultTestLoader.discover("tests")
result = unittest.TextTestRunner(verbosity=2).run(suite)
count = result.testsRun - len(result.skipped)
status = "pass" if result.wasSuccessful() else "fail"
if status == "pass" and (not count or result.skipped):
    status = "inconclusive"
print(
    json.dumps(
        {
            "id": request["check"]["id"],
            "count": count,
            "status": status,
            "summary": f"{count} tests ran, {len(result.skipped)} skipped",
            "details": {"failed": [str(test) for test, _ in result.failures + result.errors]},
        }
    )
)
