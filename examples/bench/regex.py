import json
import re
import sys

text = json.load(sys.stdin)
accepted = bool(re.fullmatch("[0-9]+", text))
print(json.dumps({"accepted": accepted, "output": int(text) if accepted else None}))
