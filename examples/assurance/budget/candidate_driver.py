"""Candidate driver invoking the real Budget implementation (or explicit mutant)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import budget  # noqa: E402
from mutants import budget_always_reject, budget_bad_guard  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Budget candidate alignment driver")
    parser.add_argument("--buggy", action="store_true", help="Execute budget_bad_guard.step_buggy instead")
    parser.add_argument(
        "--always-reject",
        action="store_true",
        help="Execute budget_always_reject.step_always_reject negative control",
    )
    args = parser.parse_args()

    req = json.loads(sys.stdin.read())
    init = req["initial"]
    state = budget.BudgetState(
        limit=init["limit"], used=init.get("used", 0), reserved=init.get("reserved", 0)
    )
    step_fn = budget_bad_guard.step_buggy if args.buggy else budget.step
    if args.always_reject:
        step_fn = budget_always_reject.step_always_reject

    observations = []
    for act in req["actions"]:
        err = None
        accepted = False
        step_id = act["id"]
        op_id = act["operation_id"] if "operation_id" in act and act["operation_id"] is not None else step_id
        step_act = dict(act)
        step_act["id"] = op_id
        try:
            state, accepted = step_fn(state, step_act)
        except ValueError as exc:
            err = str(exc)
        observations.append(
            {
                "id": step_id,
                "operation_id": op_id,
                "accepted": accepted,
                "error": err,
                "state": {"limit": state.limit, "used": state.used, "reserved": state.reserved},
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
