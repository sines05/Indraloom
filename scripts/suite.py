"""Run the test suite as an explicit nonempty evidence producer."""

import json
import sys
import unittest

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
