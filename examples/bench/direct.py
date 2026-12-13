import json
import sys

text = json.load(sys.stdin)
accepted = text.isascii() and text.isdecimal()
print(json.dumps({"accepted": accepted, "output": int(text) if accepted else None}))
