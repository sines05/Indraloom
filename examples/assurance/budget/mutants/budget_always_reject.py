"""Negative-control Budget mutant that always rejects every action.

This mutant trivially satisfies conservation (`used + reserved <= limit`) and
`reject_preserves_state`, demonstrating why total-conservation theorems alone
are insufficient without `reserve_iff_eligible`, `commit_iff_eligible`, and
`release_iff_eligible`.
"""

from __future__ import annotations

try:
    from ..budget import BudgetState, _check_replay, _require_nat
except ImportError:
    from budget import BudgetState, _check_replay, _require_nat


def step_always_reject(state: BudgetState, action: dict) -> tuple[BudgetState, bool]:
    """Validate inputs/replay and always reject state transitions."""
    op = action.get("op")
    amount = _require_nat(action.get("amount"), "amount")
    op_id = action.get("id")
    if op_id is not None and (not isinstance(op_id, str) or not op_id.strip()):
        raise ValueError("Operation id must be a nonblank string")

    next_state = BudgetState(
        limit=state.limit,
        used=state.used,
        reserved=state.reserved,
        seen=dict(state.seen),
    )
    replayed, prev_acc = _check_replay(next_state, op_id, str(op), amount)
    if replayed:
        return next_state, prev_acc

    if op not in ("reserve", "commit", "release"):
        raise ValueError(f"Unsupported budget op: {op!r}")

    if op_id is not None:
        next_state.seen[op_id] = (str(op), amount, False)
    return next_state, False
