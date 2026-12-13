"""Python reference driver for the cross-language ledger port (X02)."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import re
import sys
import unicodedata

_BIGINT_RE = re.compile(r"^-?\d+$")


def _parse_amount(val: object) -> int:
    if isinstance(val, dict) and set(val) == {"$bigint"}:
        raw = val["$bigint"]
        if not isinstance(raw, str) or not _BIGINT_RE.fullmatch(raw):
            raise ValueError("INVALID_AMOUNT")
        return int(raw)
    if type(val) is int:
        return val
    raise ValueError("INVALID_AMOUNT")


def _encode_amount(n: int) -> dict[str, str]:
    return {"$bigint": str(n)}


def _norm_ts(raw: str) -> str:
    dt = datetime.fromisoformat(raw)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def main() -> int:
    req = json.loads(sys.stdin.read())
    init = req["initial"]
    balance = _parse_amount(init["balance"])
    tags = sorted({unicodedata.normalize("NFC", t) for t in init.get("tags", [])})
    entries: list[dict] = []

    observations = []
    for act in req["actions"]:
        aid = act["id"]
        op = act.get("op")
        accepted = False
        err = None
        try:
            amt = _parse_amount(act.get("amount"))
            if amt <= 0:
                raise ValueError("NON_POSITIVE_AMOUNT")
            if op == "credit":
                balance += amt
                accepted = True
            elif op == "debit":
                if balance >= amt:
                    balance -= amt
                    accepted = True
            else:
                raise ValueError("UNSUPPORTED_OP")
            if accepted:
                label = unicodedata.normalize("NFC", str(act.get("label", "")))
                entry: dict = {
                    "id": aid,
                    "label": label,
                    "ts": _norm_ts(str(act["ts"])),
                    "amount": _encode_amount(amt),
                }
                if "memo" in act:
                    m = act["memo"]
                    entry["memo"] = None if m is None else unicodedata.normalize("NFC", str(m))
                entries.append(entry)
                for tag in act.get("tags", []):
                    nt = unicodedata.normalize("NFC", str(tag))
                    if nt not in tags:
                        tags.append(nt)
                tags.sort()
        except ValueError as exc:
            err = str(exc)

        observations.append(
            {
                "id": aid,
                "accepted": accepted,
                "error": err,
                "state": {
                    "balance": _encode_amount(balance),
                    "tags": list(tags),
                    "entries": list(entries),
                },
                "effects": [],
            }
        )

    out = {
        "schema": 1,
        "case_id": req["case_id"],
        "initial": {
            "balance": _encode_amount(_parse_amount(init["balance"])),
            "tags": sorted({unicodedata.normalize("NFC", t) for t in init.get("tags", [])}),
            "entries": [],
        },
        "observations": observations,
    }
    sys.stdout.write(json.dumps(out, ensure_ascii=False) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
