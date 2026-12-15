"""Focused baseline tests for Python AST mutation testing on recovery.py."""

from pathlib import Path
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from recovery import FakeRemote, PollTimeoutError, RecoveryStore, reconcile, submit_initial  # noqa: E402

r_default = FakeRemote()
assert r_default.submit_attempts == 0
assert r_default.poll_calls == 0
assert r_default.drop_next_ack is False
assert r_default.fail_next_poll_timeout is False
assert r_default.poll("rcpt-none") is None
assert r_default.poll_calls == 1

r_ack = FakeRemote(drop_next_ack=True, fail_next_poll_timeout=True)
try:
    r_ack.submit("jx", "p")
    raise AssertionError("Expected ConnectionError")
except ConnectionError:
    pass
assert r_ack.drop_next_ack is False
assert r_ack.submit_attempts == 1
rcpt_y = r_ack.submit("jy", "p2")
assert rcpt_y == "rcpt-jy" and r_ack.submit_attempts == 2
try:
    r_ack.poll("rcpt-jy")
    raise AssertionError("Expected PollTimeoutError")
except PollTimeoutError:
    pass
assert r_ack.fail_next_poll_timeout is False
assert r_ack.poll("rcpt-jx")["job_id"] == "jx"
assert r_ack.poll("rcpt-wrong") is None

with TemporaryDirectory() as tmp:
    db = Path(tmp) / "mut.db"
    store = RecoveryStore(db)
    store.create_job("j1", status="pending", receipt="rcpt-j1")
    remote = FakeRemote(fail_next_poll_timeout=True)
    res = reconcile(store, remote, "j1", "worker-a")
    assert res == "timeout_released"
    assert remote.submit_attempts == 0
    assert store.claim("j1", "worker-b") is not None

    db2 = Path(tmp) / "mut2.db"
    s2 = RecoveryStore(db2)
    s2.create_job("j2", status="pending")
    r2 = FakeRemote()
    lease = submit_initial(s2, r2, "j2", "w1", "payload")
    assert lease == 1
    assert s2.get_job("j2")["receipt"] == "rcpt-j2"
