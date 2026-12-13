"""Budget mutant: reserve guard ignores `reserved` (`used + amount <= limit`)."""

from __future__ import annotations

try:
    from ..budget import BudgetState, _check_replay, _require_nat
except ImportError:
    from budget import BudgetState, _check_replay, _require_nat


def step_buggy(state: BudgetState, action: dict) -> tuple[BudgetState, bool]:
    op = action.get("op")
    amount = _require_nat(action.get("amount"), "amount")
    op_id = action.get("id")
    next_state = BudgetState(
        limit=state.limit,
        used=state.used,
        reserved=state.reserved,
        seen=dict(state.seen),
    )
    replayed, prev_acc = _check_replay(next_state, op_id, str(op), amount)
    if replayed:
        return next_state, prev_acc

    accepted = False
    if op == "reserve":
        # Deliberate defect (BUD-1): ignores currently reserved funds
        if amount > 0 and next_state.used + amount <= next_state.limit:
            next_state.reserved += amount
            accepted = True
    elif op == "commit":
        if 0 < amount <= next_state.reserved:
            next_state.reserved -= amount
            next_state.used += amount
            accepted = True
    elif op == "release":
        if 0 < amount <= next_state.reserved:
            next_state.reserved -= amount
            accepted = True
    else:
        raise ValueError(f"Unsupported budget op: {op!r}")

    if op_id is not None:
        next_state.seen[op_id] = (str(op), amount, accepted)
    return next_state, accepted
