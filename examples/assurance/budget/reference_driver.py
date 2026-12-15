"""Completely independent executable mathematical reference for the Budget model (imports no target code)."""

from __future__ import annotations

import json
import sys


def _is_nat(value: object) -> bool:
    return type(value) is int and value >= 0


def main() -> int:
    req = json.loads(sys.stdin.read())
    init = req["initial"]
    limit = init["limit"]
    used = init.get("used", 0)
    reserved = init.get("reserved", 0)
    if not (_is_nat(limit) and _is_nat(used) and _is_nat(reserved)) or used + reserved > limit:
        raise ValueError("Invalid initial budget ledger")

    memo: dict[str, tuple[str, int, bool]] = {}
    observations = []

    for act in req["actions"]:
        aid = act["id"]
        key = act["operation_id"] if "operation_id" in act and act["operation_id"] is not None else aid
        op = act.get("op")
        amount = act.get("amount")
        accepted = False
        err = None

        if not isinstance(key, str) or not key.strip():
            err = "Operation id must be a nonblank string"
        elif not _is_nat(amount):
            err = f"amount must be non-negative int, got {amount!r}"
        elif key in memo:
            prev_op, prev_amt, prev_acc = memo[key]
            if (prev_op, prev_amt) != (str(op), amount):
                err = f"idempotency conflict on {key!r}"
            else:
                accepted = prev_acc
        elif op == "reserve":
            if amount > 0 and (limit - used - reserved) >= amount:
                reserved += amount
                accepted = True
            memo[key] = (op, amount, accepted)
        elif op == "commit":
            if 0 < amount <= reserved:
                reserved -= amount
                used += amount
                accepted = True
            memo[key] = (op, amount, accepted)
        elif op == "release":
            if 0 < amount <= reserved:
                reserved -= amount
                accepted = True
            memo[key] = (op, amount, accepted)
        else:
            err = f"unsupported op {op!r}"

        observations.append(
            {
                "id": aid,
                "operation_id": key,
                "accepted": accepted,
                "error": err,
                "state": {"limit": limit, "used": used, "reserved": reserved},
                "effects": [],
            }
        )

    out = {
        "schema": 1,
        "case_id": req["case_id"],
        "initial": {"limit": init["limit"], "used": init.get("used", 0), "reserved": init.get("reserved", 0)},
        "observations": observations,
    }
    sys.stdout.write(json.dumps(out, sort_keys=True, ensure_ascii=False) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
