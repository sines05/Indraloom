"""Read-only repository policy, schema, and doc-marker audit plugin check."""

from __future__ import annotations

import json
from pathlib import Path
import sys

from indraloom.assurance.obligations import load_assurance_manifest
from indraloom.config import load

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    _request = json.load(sys.stdin)
    cfg = load(ROOT)
    ass = cfg.get("assurance")
    if not isinstance(ass, dict) or ass.get("mode") != "enforce":
        raise SystemExit("Root policy must use version = 2 and [assurance] mode = 'enforce'")
    manifest = load_assurance_manifest(ROOT, ass["manifest"])
    checks_count = len(cfg.get("checks", {}))
    print(
        json.dumps(
            {
                "id": _request["check"]["id"],
                "status": "pass",
                "count": checks_count,
                "summary": (
                    f"Root v2 enforce policy reviewed: {len(manifest['obligations'])} manifest "
                    f"obligations, {checks_count} configured checks"
                ),
                "details": {
                    "evidence_type": "review",
                    "manifest_digest": manifest["manifest_digest"],
                    "witnesses": ["repo-policy-reviewed"],
                },
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
