"""Clean sequential + idempotent-retry reference implementation for the Budget assurance pilot."""

from __future__ import annotations

from dataclasses import dataclass, field


def _require_nat(val: object, name: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
        raise ValueError(f"{name} must be a non-negative integer, got {val!r}")
    return val


@dataclass
class BudgetState:
    limit: int
    used: int = 0
    reserved: int = 0
    seen: dict[str, tuple[str, int, bool]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.limit = _require_nat(self.limit, "limit")
        self.used = _require_nat(self.used, "used")
        self.reserved = _require_nat(self.reserved, "reserved")
        if self.used + self.reserved > self.limit:
            raise ValueError("Initial state violates used + reserved <= limit")


def _check_replay(state: BudgetState, op_id: str | None, op: str, amount: int) -> tuple[bool, bool]:
    """Return (is_replay, stored_accepted) or raise ValueError on conflict."""
    if op_id is None or op_id not in state.seen:
        return False, False
    prev_op, prev_amt, prev_acc = state.seen[op_id]
    if (prev_op, prev_amt) != (op, amount):
        raise ValueError(f"Idempotency conflict on {op_id!r}: {(prev_op, prev_amt)} != {(op, amount)}")
    return True, prev_acc


def step(state: BudgetState, action: dict) -> tuple[BudgetState, bool]:
    """Execute one reserve, commit, or release action cleanly on a copied state."""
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

    accepted = False
    if op == "reserve":
        if amount > 0 and next_state.used + next_state.reserved + amount <= next_state.limit:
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


def run_actions(initial: BudgetState, actions: list[dict]) -> tuple[BudgetState, list[dict]]:
    """Run an action sequence, returning final state and per-action step observations."""
    cur = initial
    observations: list[dict] = []
    for idx, act in enumerate(actions):
        aid = str(act.get("id") or f"a{idx + 1}")
        try:
            nxt, accepted = step(cur, act)
            cur = nxt
            observations.append(
                {
                    "id": aid,
                    "accepted": accepted,
                    "error": None,
                    "state": {"limit": cur.limit, "used": cur.used, "reserved": cur.reserved},
                }
            )
        except ValueError as exc:
            observations.append(
                {
                    "id": aid,
                    "accepted": False,
                    "error": str(exc),
                    "state": {"limit": cur.limit, "used": cur.used, "reserved": cur.reserved},
                }
            )
    return cur, observations
