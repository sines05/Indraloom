import json
import sys

request = json.load(sys.stdin)
expected = {"lines": "2", "words": "6"}[request["id"]]
print(
    json.dumps(
        {
            "id": request["id"],
            "accept": request["proposal"] == {"summary": expected},
            "reason": f"Expected {expected} {request['id']} in the fixture.",
        }
    )
)
