"""External adapters take one JSON request on stdin and return one result."""

import json
from .process import execute


def plugin(check, root, out):
    request = {"version": 1, "check": check, "out": str(out)}
    run = execute(check["argv"], root, out, timeout=check.get("timeout", 60), stdin=json.dumps(request))
    if run["code"] != 0 or run["error"] or run["truncated"] or run["timed_out"]:
        raise ValueError("Plugin transport error, timeout or truncated response; inspect captured logs")
    result = json.loads(run["stdout"])
    if not isinstance(result, dict) or result.get("id") != check["id"]:
        raise ValueError("Plugin did not report the requested check ID")
    return result
