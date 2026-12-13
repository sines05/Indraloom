# Capability packs

A capability is a guide, not an executable check. Its steps suggest work and its checks are review questions. Selecting a capability does not execute commands or establish that any check passed.

```python
from pathlib import Path
from indraloom.catalog import catalog, search

root = Path.cwd()
entries = catalog(root)  # ascending ID
matches = search(root, "keyboard contrast", limit=3)
```

Search considers distinct case-insensitive words in ID, title and tags (5 points per matching word across those fields) and summary (1 additional point per word). Common English function words are ignored. Exact ID matches come first, then higher scores, then ascending IDs. No stemming or fuzzy matching is performed. A blank query browses the catalog; unmatched queries and nonpositive limits return no entries. The default limit is five.

## Add a local guide

Save a UTF-8 JSON array in `.indraloom/packs/team.json` under the project root:

```json
[
  {
    "id": "team.handoff",
    "title": "Prepare an on-call handoff",
    "summary": "Transfer unresolved alerts to the incoming responder.",
    "inputs": ["Open alert list", "Shift roster"],
    "outputs": ["Acknowledged handoff note"],
    "steps": ["List each active alert with its current owner and next action.", "Confirm receipt with the incoming responder."],
    "checks": ["Does every active alert have an owner after the shift change?"],
    "tags": ["operations", "oncall"]
  }
]
```

All shown fields are required. Strings must be nonblank and lists must contain at least one nonblank string with no other item types or blank items. IDs use lowercase ASCII letters and digits with optional single `.`, `_` or `-` separators. Use a team prefix to avoid collisions. Each load reads packaged guides followed by local `*.json` files directly in the packs directory. Invalid entries or duplicate IDs anywhere reject the entire catalog with `ValueError`; local packs cannot override built-ins.
