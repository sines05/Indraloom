import json
from pathlib import Path
import sys

request = json.load(sys.stdin)
text = Path("note.txt").read_text()
parts = text.split() if request["id"] == "words" else text.splitlines()
print(json.dumps({"summary": str(len(parts))}))
