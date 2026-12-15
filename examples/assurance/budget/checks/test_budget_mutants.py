"""Focused unit assertions used as baseline for Python AST mutation testing on budget.py."""

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from budget import BudgetState, _check_replay, step  # noqa: E402


def _assert_all() -> None:
    b_def = BudgetState(limit=10)
    assert b_def.used == 0 and b_def.reserved == 0
    b_exact = BudgetState(limit=10, used=4, reserved=6)
    assert b_exact.used + b_exact.reserved == 10

    for bad in (-1, True, "bad"):
        try:
            BudgetState(limit=bad)
            raise AssertionError(f"Expected ValueError for limit={bad!r}")
        except ValueError:
            pass

    assert _check_replay(b_def, None, "reserve", 1) == (False, False)
    assert _check_replay(b_def, "missing", "reserve", 1) == (False, False)

    s0 = BudgetState(limit=100, used=10, reserved=20)
    s1, acc1 = step(s0, {"id": "m1", "op": "reserve", "amount": 70})
    assert acc1 is True and s1.reserved == 90

    _, acc_over = step(s0, {"id": "m2", "op": "reserve", "amount": 71})
    assert acc_over is False

    _, acc_zero = step(s0, {"id": "m3", "op": "reserve", "amount": 0})
    assert acc_zero is False

    s2, acc_commit = step(s1, {"id": "m4", "op": "commit", "amount": 30})
    assert acc_commit is True and s2.used == 40 and s2.reserved == 60

    s3, acc_rel = step(s2, {"id": "m5", "op": "release", "amount": 15})
    assert acc_rel is True and s3.reserved == 45

    s4, acc_rep = step(s3, {"id": "m5", "op": "release", "amount": 15})
    assert acc_rep is True and s4.reserved == 45


try:
    _assert_all()
except AssertionError:
    raise
except Exception as exc:
    raise AssertionError(f"Mutant triggered unexpected {type(exc).__name__}: {exc}") from exc
