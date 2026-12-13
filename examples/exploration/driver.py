"""Small examples of a property, a reference model and a fault injection seam."""

from collections import deque
import json
import sys
from urllib.parse import quote, unquote


def roundtrip(value, repeat):
    text = value * repeat
    encoded = quote(text, safe="")
    return unquote(encoded) == text, {"encoded": encoded}


def queue(actions):
    actual = deque()
    expected = []
    for i, action in enumerate(actions):
        if action == "push":
            actual.append(i)
            expected.append(i)
        elif action == "pop":
            if expected:
                expected.pop(0)
            if actual:
                actual.popleft()
        else:
            raise ValueError(action)
        if list(actual) != expected:
            break
    return list(actual) == expected, {"actual": list(actual), "expected": expected}


def fetch(read):
    try:
        return read()
    except (TimeoutError, ConnectionError):
        return read()


def retry(fault):
    calls = []

    def read():
        if not calls:
            calls.append(fault)
            raise {"timeout": TimeoutError, "disconnect": ConnectionError}[fault]()
        calls.append("success")
        return "data"

    result = fetch(read)
    return result == "data" and len(calls) == 2, {"injected": calls[0], "calls": calls}


request = json.load(sys.stdin)
if request["kind"] == "property":
    ok, witness = roundtrip(**request["inputs"])
elif request["kind"] == "stateful":
    ok, witness = queue(request["actions"])
else:
    ok, witness = retry(request["fault"])
print(json.dumps({"ok": ok, "witness": witness}))
