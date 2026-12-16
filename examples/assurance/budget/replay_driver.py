"""Replay unit operations at the capacity selected in model/Budget.cfg."""

import json
import sys

from budget import BudgetState, step


if __name__ == "__main__":
    state = BudgetState(limit=2)
    trace = []
    for action in json.load(sys.stdin):
        state, accepted = step(state, action)
        trace.append({"used": state.used, "reserved": state.reserved, "enabled": accepted})
    json.dump({"trace": trace}, sys.stdout)
