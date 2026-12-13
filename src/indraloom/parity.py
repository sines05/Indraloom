"""Lexical JSON comparison using the vendored MIT gstack comparator."""

import json
from pathlib import Path

from .config import identifier
from .process import execute


def parity(check, root, out):
    cases = check.get("cases")
    if not isinstance(cases, list) or not cases:
        raise ValueError("Provide at least one JSON comparison case")
    ids = set()
    for case in cases:
        if set(case) != {"id", "reference", "candidate"} or not all(
            isinstance(s, str) for s in case.values()
        ):
            raise ValueError("Cases require string id, reference and candidate JSON texts")
        name = identifier(case["id"])
        if name in ids:
            raise ValueError(f"Repeated case {name}")
        ids.add(name)
    worker = Path(__file__).resolve().parent / "vendor/gstack/run.mjs"
    data = json.dumps({"cases": cases, "tolerances": check.get("tolerances", [])}, allow_nan=False)
    proc = execute(
        ["node", "--experimental-strip-types", str(worker)], root, out, check.get("timeout", 60), stdin=data
    )
    if proc["code"] != 0 or proc["error"] or proc["timed_out"] or proc["truncated"]:
        raise ValueError(
            proc["error"] or "Invalid JSON comparison, expired rule or missing Node support; inspect stderr"
        )
    rows = json.loads(proc["stdout"])
    if len(rows) != len(ids) or {r["id"] for r in rows} != ids:
        raise ValueError("Missing comparison result")
    bad = [r["id"] for r in rows if r["equal"] is not True]
    return dict(
        status="fail" if bad else "pass",
        count=len(rows),
        summary=f"{len(bad)} JSON mismatches",
        details={"cases": rows},
    )
