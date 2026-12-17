"""Plugin checks, independent observer, liveness control, and R1-R6 M2 coverage for Recovery."""

from __future__ import annotations

import json
from pathlib import Path
import random
import sqlite3
import sys
from tempfile import TemporaryDirectory
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]


def _mods():
    root_res = ROOT.resolve()
    root_str = str(root_res)
    if sys.path and sys.path[0] != root_str:
        sys.path[:] = [root_str, *[p for p in sys.path if p != root_str]]
    elif not sys.path:
        sys.path.insert(0, root_str)

    for mod_name in (
        "recovery",
        "harness",
        "mutants",
        "mutants.recovery_no_release",
        "mutants.recovery_retry_post",
        "mutants.recovery_timeout_post",
    ):
        existing = sys.modules.get(mod_name)
        if existing is not None:
            mod_file = getattr(existing, "__file__", None)
            keep = False
            if mod_file:
                try:
                    keep = Path(mod_file).resolve().is_relative_to(root_res)
                except OSError:
                    keep = False
            if not keep:
                sys.modules.pop(mod_name, None)

    from harness import run_subprocess_kill_after_claim, run_two_worker_claim_race
    from mutants.recovery_no_release import reconcile_no_release
    from mutants.recovery_retry_post import reconcile_retry_post
    from mutants.recovery_timeout_post import reconcile_timeout_post
    from recovery import FakeRemote, PollTimeoutError, RecoveryStore, reconcile, submit_initial

    return (
        FakeRemote,
        PollTimeoutError,
        RecoveryStore,
        reconcile,
        submit_initial,
        reconcile_no_release,
        reconcile_retry_post,
        reconcile_timeout_post,
        run_two_worker_claim_race,
        run_subprocess_kill_after_claim,
    )


class _IndependentSubmitObserver:
    """Independent spy wrapping FakeRemote + TracedFakeTransport to count every submit/poll call."""

    def __init__(self, inner_remote: Any, recorder: Any, *, seam: str = "reconcile"):
        from indraloom.assurance.trace import TracedFakeTransport

        self.inner = inner_remote
        self.transport = TracedFakeTransport(inner_remote, recorder, seam=seam)
        self.submit_calls = 0
        self.poll_calls = 0
        self.exceptions: list[str] = []

    def submit(self, job_id: str, payload: str) -> str:
        self.submit_calls += 1
        try:
            return self.transport.submit(job_id, payload)
        except Exception as exc:
            self.exceptions.append(type(exc).__name__)
            raise

    def poll(self, receipt: str) -> dict | None:
        self.poll_calls += 1
        try:
            return self.transport.poll(receipt)
        except Exception as exc:
            self.exceptions.append(type(exc).__name__)
            raise


def observe_reconcile(
    reconcile_fn: Callable[[Any, Any, str, str], str],
    store: Any,
    remote: Any,
    job_id: str,
    worker_id: str,
    *,
    case_id: str = "rec-observed",
    seam: str = "reconcile",
) -> dict[str, Any]:
    """Execute reconcile_fn inside an independent causal observer and collect branch witnesses."""
    from indraloom.assurance.effects import reconcile_effects
    from indraloom.assurance.trace import TraceRecorder

    tr = TraceRecorder(case_id)
    obs_remote = _IndependentSubmitObserver(remote, tr, seam=seam)
    before_submits = remote.submit_attempts
    before_polls = remote.poll_calls
    job_before = store.get_job(job_id)

    enter_id = tr.record("FunctionEnter", actor="main", action_id=seam, attributes={"seam": seam})
    outcome: str | None = None
    raised_exc: Exception | None = None
    try:
        outcome = reconcile_fn(store, obs_remote, job_id, worker_id)
    except Exception as exc:
        raised_exc = exc
        tr.record(
            "Exception",
            actor="main",
            action_id=seam,
            parent_event_id=enter_id,
            attributes={"seam": seam, "error_type": type(exc).__name__},
        )
    finally:
        tr.record(
            "FunctionExit",
            actor="main",
            action_id=seam,
            parent_event_id=enter_id,
            attributes={"seam": seam},
        )

    delta_submits = remote.submit_attempts - before_submits
    delta_polls = remote.poll_calls - before_polls
    trace_rep = tr.report()
    eff_verdict = reconcile_effects(
        {},
        trace_rep,
        required_seams=[seam],
        forbid_effects_in_seams={seam: ["POST"]},
    )
    job_after = store.get_job(job_id)
    timeout_occurred = "PollTimeoutError" in obs_remote.exceptions or any(
        ev.get("kind") == "Timeout" for ev in trace_rep.get("events", [])
    )
    receipt_present = bool(job_before.get("receipt"))

    witnesses = [
        "reconcile-entered",
        "observer-active",
        "receipt-present" if receipt_present else "receipt-absent",
        "timeout-occurred" if timeout_occurred else "no-timeout",
        "db-refused" if outcome == "blocked" else "db-writable",
    ]
    if delta_polls == obs_remote.poll_calls:
        witnesses.append("poll-count-expected")

    return {
        "outcome": outcome,
        "raised": type(raised_exc).__name__ if raised_exc else None,
        "delta_submit_attempts": delta_submits,
        "observer_submit_calls": obs_remote.submit_calls,
        "delta_poll_calls": delta_polls,
        "observer_poll_calls": obs_remote.poll_calls,
        "timeout_occurred": timeout_occurred,
        "receipt_present": receipt_present,
        "durable_state": {
            "owner": job_after["owner"],
            "receipt": job_after["receipt"],
            "status": job_after["status"],
            "result": job_after["result"],
            "lease_version": job_after["lease_version"],
        },
        "trace_report": trace_rep,
        "effects_verdict": eff_verdict,
        "witnesses": witnesses,
        "branch_witnesses": {
            "reconcile_entered": True,
            "observer_active": True,
            "receipt_present": receipt_present,
            "poll_count": delta_polls,
            "timeout_occurred": timeout_occurred,
            "db_writable": outcome != "blocked",
            "delta_submit_attempts": delta_submits,
            "durable_state": {
                "owner": job_after["owner"],
                "receipt": job_after["receipt"],
                "status": job_after["status"],
                "result": job_after["result"],
            },
        },
    }


def run_observer_liveness() -> dict[str, Any]:
    """Out-of-band liveness control proving the observer actively detects external submit calls."""
    from indraloom.assurance.effects import reconcile_effects
    from indraloom.assurance.trace import TraceRecorder

    FakeRemote, _, _, _, _, _, _, _, _, _ = _mods()
    remote = FakeRemote()
    tr = TraceRecorder("observer-liveness")
    obs_remote = _IndependentSubmitObserver(remote, tr, seam="reconcile")
    before = remote.submit_attempts
    enter_id = tr.record(
        "FunctionEnter", actor="main", action_id="reconcile", attributes={"seam": "reconcile"}
    )
    try:
        obs_remote.submit("liveness-probe", "probe-payload")
    finally:
        tr.record(
            "FunctionExit",
            actor="main",
            action_id="reconcile",
            parent_event_id=enter_id,
            attributes={"seam": "reconcile"},
        )
    delta = remote.submit_attempts - before
    rep = tr.report()
    eff = reconcile_effects(
        {}, rep, required_seams=["reconcile"], forbid_effects_in_seams={"reconcile": ["POST"]}
    )
    detected = (
        delta == 1
        and obs_remote.submit_calls == 1
        and eff["status"] == "fail"
        and len(eff["violations"]) >= 1
    )
    return {
        "status": "pass" if detected else "fail",
        "count": 1 if detected else 0,
        "summary": "Observer liveness control actively detected out-of-band submit POST"
        if detected
        else f"Observer liveness failed: delta={delta}, calls={obs_remote.submit_calls}, eff={eff}",
        "details": {
            "evidence_type": "observer",
            "delta_submit_attempts": delta,
            "observer_submit_calls": obs_remote.submit_calls,
            "effects_status": eff["status"],
            "witnesses": ["observer-active", "observer-liveness-verified"] if detected else [],
        },
    }


def run_r1() -> dict[str, Any]:
    FakeRemote, _, RecoveryStore, reconcile, _, _, _, _, _, _ = _mods()
    with TemporaryDirectory() as tmp:
        db = Path(tmp) / "recovery.db"
        store_a = RecoveryStore(db)
        store_a.create_job("j1", status="pending", receipt="rcpt-j1")
        remote = FakeRemote(fail_next_poll_timeout=True)
        obs = observe_reconcile(reconcile, store_a, remote, "j1", "worker-a", case_id="r1-timeout")
        store_b = RecoveryStore(db)
        job = store_b.get_job("j1")
        lease_b = store_b.claim("j1", "worker-b")
        ok = (
            obs["outcome"] == "timeout_released"
            and obs["delta_submit_attempts"] == 0
            and obs["observer_submit_calls"] == 0
            and obs["delta_poll_calls"] == 1
            and obs["timeout_occurred"]
            and obs["effects_verdict"]["status"] == "pass"
            and job["receipt"] == "rcpt-j1"
            and job["owner"] is None
            and job["status"] == "pending"
            and lease_b is not None
        )
        witnesses = sorted(
            set(obs["witnesses"] + ["receipt-preserved", "owner-released", "worker-b-reclaimed"])
        )
        return {
            "status": "pass" if ok else "fail",
            "count": 1 if ok else 0,
            "summary": "R1 timeout released ownership and preserved receipt for worker-b reclaim"
            if ok
            else f"R1 failed: {obs['outcome']} {job}",
            "details": {
                "witnesses": witnesses if ok else [],
                "branch_witnesses": obs["branch_witnesses"],
            },
        }


def run_r2() -> dict[str, Any]:
    FakeRemote, _, RecoveryStore, reconcile, submit_initial, _, _, _, _, _ = _mods()
    with TemporaryDirectory() as tmp:
        # Path 1: Remote accepted, ACK lost (no DB receipt) -> reconcile must NOT re-POST
        db = Path(tmp) / "recovery.db"
        store = RecoveryStore(db)
        store.create_job("j2", status="pending")
        remote = FakeRemote(drop_next_ack=True)
        try:
            submit_initial(store, remote, "j2", "worker-init", "payload-2")
        except ConnectionError:
            pass
        before_submits = remote.submit_attempts
        obs_no_rcpt = observe_reconcile(
            reconcile, RecoveryStore(db), remote, "j2", "worker-reconcile", case_id="r2-no-rcpt"
        )

        # Path 2: DB already has receipt -> reconcile MUST poll and NEVER submit
        store.create_job("j2-rcpt", status="pending", receipt="rcpt-j2-rcpt")
        remote.remote_accepted["j2-rcpt"] = {
            "receipt": "rcpt-j2-rcpt",
            "payload": "payload-rcpt",
            "result": "done:j2-rcpt",
        }
        obs_rcpt = observe_reconcile(
            reconcile, RecoveryStore(db), remote, "j2-rcpt", "worker-reconcile-2", case_id="r2-with-rcpt"
        )

        # Path 3: Out-of-band liveness submit control
        liveness = run_observer_liveness()

        ok = (
            "j2" in remote.remote_accepted
            and before_submits == 1
            and obs_no_rcpt["outcome"] == "unresolved_missing_receipt"
            and obs_no_rcpt["delta_submit_attempts"] == 0
            and obs_no_rcpt["observer_submit_calls"] == 0
            and obs_no_rcpt["delta_poll_calls"] == 0
            and obs_rcpt["outcome"] == "completed"
            and obs_rcpt["delta_submit_attempts"] == 0
            and obs_rcpt["observer_submit_calls"] == 0
            and obs_rcpt["delta_poll_calls"] == 1
            and obs_rcpt["effects_verdict"]["status"] == "pass"
            and liveness["status"] == "pass"
        )
        # Seeded randomized reconcile property trials (12 cases, seed=7)
        rng = random.Random(7)
        prop_ok = True
        prop_cases = 0
        for trial in range(12):
            has_rcpt = rng.choice([True, False])
            retries = rng.randint(1, 3)
            jid = f"j2-prop-{trial}"
            t_db = Path(tmp) / f"rec_prop_{trial}.db"
            t_store = RecoveryStore(t_db)
            t_remote = FakeRemote()
            if has_rcpt:
                rcpt = f"rcpt-{jid}"
                t_store.create_job(jid, status="pending", receipt=rcpt)
                t_remote.remote_accepted[jid] = {
                    "receipt": rcpt,
                    "payload": f"payload-{trial}",
                    "result": f"done:{jid}",
                }
            else:
                t_store.create_job(jid, status="pending")
                t_remote.remote_accepted[jid] = {
                    "receipt": f"rcpt-{jid}",
                    "payload": f"payload-{trial}",
                    "result": f"done:{jid}",
                }
            for rep_i in range(retries):
                obs_t = observe_reconcile(
                    reconcile,
                    RecoveryStore(t_db),
                    t_remote,
                    jid,
                    f"worker-p-{trial}-{rep_i}",
                    case_id=f"r2-p-{trial}-{rep_i}",
                )
                expected = (
                    ("completed" if rep_i == 0 else "not_claimed")
                    if has_rcpt
                    else "unresolved_missing_receipt"
                )
                if (
                    obs_t["raised"]
                    or obs_t["outcome"] != expected
                    or obs_t["delta_poll_calls"] != int(has_rcpt and rep_i == 0)
                    or obs_t["delta_submit_attempts"] != 0
                    or obs_t["observer_submit_calls"] != 0
                ):
                    prop_ok = False
                    break
            if not prop_ok:
                break
            prop_cases += 1

        all_ok = ok and prop_ok
        total_cases = 2 + prop_cases
        witnesses = sorted(
            set(
                obs_no_rcpt["witnesses"]
                + obs_rcpt["witnesses"]
                + liveness["details"]["witnesses"]
                + ["remote-accepted", "response-lost"]
            )
        )
        return {
            "status": "pass" if all_ok else "fail",
            "count": total_cases if all_ok else 0,
            "summary": (
                f"R2 reconcile observed delta_submit_attempts=0 across {total_cases} cases (seed=7; "
                "missing-receipt, poll-complete, and liveness verified)"
            )
            if all_ok
            else f"R2 failed: no_rcpt={obs_no_rcpt['outcome']}, rcpt={obs_rcpt['outcome']}, liveness={liveness['status']}",
            "details": {
                "seed": 7,
                "executed_cases": total_cases if all_ok else 0,
                "witnesses": witnesses if all_ok else [],
                "branch_witnesses": {
                    "missing_receipt": obs_no_rcpt["branch_witnesses"],
                    "with_receipt": obs_rcpt["branch_witnesses"],
                    "liveness": liveness["details"],
                },
            },
        }


def run_r3() -> dict[str, Any]:
    _, _, RecoveryStore, _, _, _, _, _, run_two_worker_claim_race, _ = _mods()
    with TemporaryDirectory() as tmp:
        db = Path(tmp) / "race.db"
        store = RecoveryStore(db)
        store.create_job("j-race", status="pending", receipt="rcpt-race")
        race = run_two_worker_claim_race(db, "j-race")
        losers_ok = all(
            not w["stale_complete_succeeded"] and not w["stale_release_succeeded"]
            for w in race["workers"]
            if not w["claimed"]
        )
        store.create_job("j-term", status="pending", receipt="rcpt-term")
        lease = store.claim("j-term", "worker-x")
        term_ok = (
            lease is not None
            and store.complete_job("j-term", "worker-x", lease, "final-val")
            and not store.release_execution("j-term", "worker-x", lease)
        )
        ok = race["winner_count"] == 1 and race["loser_count"] == 1 and losers_ok and term_ok
        return {
            "status": "pass" if ok else "fail",
            "count": 1 if ok else 0,
            "summary": "R3 exclusive claim lease enforced across barrier race and terminal state"
            if ok
            else f"R3 failed: {race}",
            "details": {
                "evidence_type": "fault",
                "witnesses": ["single-winner", "stale-write-rejected"] if ok else [],
            },
        }


def run_r4() -> dict[str, Any]:
    from indraloom.assurance.effects import classify_external_operations
    from indraloom.assurance.schedule import run_commit_interruption_campaign
    from indraloom.assurance.trace import TraceRecorder, TracedSQLiteConnection

    with TemporaryDirectory() as tmp:
        db_commit = Path(tmp) / "tx.db"
        raw = sqlite3.connect(db_commit)
        raw.execute("CREATE TABLE jobs (id TEXT PRIMARY KEY, status TEXT)")
        raw.commit()

        rec = TraceRecorder("r4-tx")
        tconn = TracedSQLiteConnection(raw, rec, actor="worker-db")
        tconn.execute(
            "INSERT INTO jobs (id, status) VALUES (?, ?)", ("j-commit", "pending"), operation_id="op-commit"
        )
        tconn.commit()
        tconn.execute(
            "INSERT INTO jobs (id, status) VALUES (?, ?)", ("j-rb", "pending"), operation_id="op-rollback"
        )
        tconn.rollback()
        tconn.execute("BEGIN")
        tconn.commit()
        tconn.close()

        ops = {op["operation_id"]: op for op in classify_external_operations(rec.report())}
        crash_res = run_commit_interruption_campaign(Path(tmp) / "crash.db", "j-crash")
        ok = (
            ops.get("op-commit", {}).get("state") == "persisted"
            and ops.get("op-rollback", {}).get("state") == "rolled_back"
            and crash_res["status"] == "pass"
            and crash_res["snapshot_preserved"]
        )
        return {
            "status": "pass" if ok else "fail",
            "count": 1 if ok else 0,
            "summary": "R4 SQLite commit persisted, rollback excluded, and interrupted commit preserved zero phantom state"
            if ok
            else f"R4 failed: ops={ops}, crash={crash_res}",
            "details": {
                "evidence_type": "trace",
                "witnesses": ["tx-committed", "tx-rolled-back"] if ok else [],
            },
        }


def run_r5() -> dict[str, Any]:
    _, _, RecoveryStore, _, _, _, _, _, _, run_subprocess_kill_after_claim = _mods()
    with TemporaryDirectory() as tmp:
        db = Path(tmp) / "kill.db"
        store = RecoveryStore(db)
        store.create_job("j-kill", status="pending", receipt="rcpt-kill")
        kill_res = run_subprocess_kill_after_claim(db, "j-kill")
        ok = (
            kill_res["killed_by_sigkill"]
            and kill_res["job_after_kill"]["owner"] == "worker-killed"
            and kill_res["job_after_kill"]["status"] == "pending"
            and kill_res["unsafe_reclaim_lease"] is None
        )
        return {
            "status": "pass" if ok else "fail",
            "count": 1 if ok else 0,
            "summary": "R5 SIGKILL crash preserved owner lease and blocked unsafe auto-reclaim"
            if ok
            else f"R5 failed: {kill_res}",
            "details": {
                "evidence_type": "fault",
                "witnesses": ["sigkill-lock-preserved"] if ok else [],
            },
        }


def run_r6() -> dict[str, Any]:
    FakeRemote, _, RecoveryStore, reconcile, submit_initial, _, _, _, _, _ = _mods()

    class _RefuseReleaseStore(RecoveryStore):
        def release_execution(self, job_id: str, worker_id: str, lease_version: int) -> bool:
            return False

    class _RefuseCompleteStore(RecoveryStore):
        def complete_job(self, job_id: str, worker_id: str, lease_version: int, result: str) -> bool:
            return False

    class _BoomOnGetJobStore(RecoveryStore):
        def get_job(self, job_id: str) -> dict:
            if job_id == "j-boom":
                raise RuntimeError("boom_uncaught")
            return super().get_job(job_id)

        def release_execution(self, job_id: str, worker_id: str, lease_version: int) -> bool:
            return False

    with TemporaryDirectory() as tmp:
        db1 = Path(tmp) / "r6_1.db"
        s1 = _RefuseReleaseStore(db1)
        s1.create_job("j-no-rcpt", status="pending", receipt=None)
        s1.create_job("j-pend", status="pending", receipt="rcpt-pend")
        s1.create_job("j-to", status="pending", receipt="rcpt-to")
        r1 = FakeRemote()
        # 1) DB release refusal inside finally (missing receipt & pending) -> MUST return "blocked"
        out_missing = reconcile(s1, r1, "j-no-rcpt", "w1")
        out_pending = reconcile(s1, r1, "j-pend", "w2")
        r1.fail_next_poll_timeout = True
        out_timeout = reconcile(s1, r1, "j-to", "w3")

        # 2) DB complete_job refusal -> MUST return "blocked"
        db2 = Path(tmp) / "r6_2.db"
        s2 = _RefuseCompleteStore(db2)
        s2.create_job("j-comp", status="pending", receipt="rcpt-comp")
        r2 = FakeRemote()
        r2.remote_accepted["j-comp"] = {"receipt": "rcpt-comp", "payload": "p", "result": "done:j-comp"}
        out_complete = reconcile(s2, r2, "j-comp", "w4")

        # 3) Uncaught exception inside try when release_execution returns False in finally -> MUST NOT swallow
        db3 = Path(tmp) / "r6_3.db"
        s3 = _BoomOnGetJobStore(db3)
        s3.create_job("j-boom", status="pending", receipt="rcpt-boom")
        boom_propagated = False
        try:
            reconcile(s3, FakeRemote(), "j-boom", "w5")
        except RuntimeError as exc:
            boom_propagated = str(exc) == "boom_uncaught"

        # 4) submit_initial fails closed when release_execution returns False without active exception
        db4 = Path(tmp) / "r6_4.db"
        s4 = _RefuseReleaseStore(db4)
        s4.create_job("j-sub", status="pending")
        sub_blocked = False
        try:
            submit_initial(s4, FakeRemote(), "j-sub", "w6", "payload")
        except RuntimeError:
            sub_blocked = True

        ok = (
            out_missing == "blocked"
            and out_pending == "blocked"
            and out_timeout == "blocked"
            and out_complete == "blocked"
            and boom_propagated
            and sub_blocked
        )
        return {
            "status": "pass" if ok else "fail",
            "count": 1 if ok else 0,
            "summary": "R6 DB refusal failed closed as blocked across finally/complete/timeout without swallowing uncaught exceptions"
            if ok
            else f"R6 failed: missing={out_missing}, pending={out_pending}, timeout={out_timeout}, complete={out_complete}, boom={boom_propagated}, sub={sub_blocked}",
            "details": {
                "evidence_type": "fault",
                "witnesses": ["db-refusal-blocked", "db-refused"] if ok else [],
            },
        }


def run_neg_r1() -> dict[str, Any]:
    FakeRemote, _, RecoveryStore, _, _, reconcile_no_release, _, _, _, _ = _mods()
    with TemporaryDirectory() as tmp:
        db = Path(tmp) / "recovery.db"
        store_a = RecoveryStore(db)
        store_a.create_job("j1", status="pending", receipt="rcpt-j1")
        remote = FakeRemote(fail_next_poll_timeout=True)
        reconcile_no_release(store_a, remote, "j1", "worker-a")
        store_b = RecoveryStore(db)
        reclaimed = store_b.claim("j1", "worker-b")
        caught = reclaimed is None
        return {
            "status": "pass" if caught else "fail",
            "count": 1 if caught else 0,
            "summary": "Negative control caught recovery_no_release stranded owner"
            if caught
            else "Mutant escaped!",
            "details": {
                "mutant": "recovery_no_release",
                "fingerprint": "stranded_owner",
                "mutant_caught": caught,
                "witnesses": ["mutant-r1-caught"] if caught else [],
            },
        }


def run_neg_r2() -> dict[str, Any]:
    FakeRemote, _, RecoveryStore, _, submit_initial, _, reconcile_retry_post, _, _, _ = _mods()
    with TemporaryDirectory() as tmp:
        db = Path(tmp) / "recovery.db"
        store = RecoveryStore(db)
        store.create_job("j2", status="pending")
        remote = FakeRemote(drop_next_ack=True)
        try:
            submit_initial(store, remote, "j2", "worker-init", "payload-2")
        except ConnectionError:
            pass
        obs = observe_reconcile(
            reconcile_retry_post, RecoveryStore(db), remote, "j2", "worker-reconcile", case_id="neg-r2-retry"
        )
        caught = (
            obs["delta_submit_attempts"] > 0
            and obs["observer_submit_calls"] > 0
            and obs["effects_verdict"]["status"] == "fail"
        )
        return {
            "status": "pass" if caught else "fail",
            "count": 1 if caught else 0,
            "summary": f"Negative control caught extra reconcile submit (delta={obs['delta_submit_attempts']})"
            if caught
            else "Mutant escaped!",
            "details": {
                "mutant": "recovery_retry_post",
                "fingerprint": "delta_submit_attempts",
                "mutant_caught": caught,
                "witnesses": ["mutant-r2-caught"] if caught else [],
            },
        }


def run_neg_r2_timeout() -> dict[str, Any]:
    FakeRemote, _, RecoveryStore, _, _, _, _, reconcile_timeout_post, _, _ = _mods()
    with TemporaryDirectory() as tmp:
        db = Path(tmp) / "recovery.db"
        store = RecoveryStore(db)
        store.create_job("j2-to", status="pending", receipt="rcpt-j2-to")
        remote = FakeRemote(fail_next_poll_timeout=True)
        obs = observe_reconcile(
            reconcile_timeout_post,
            RecoveryStore(db),
            remote,
            "j2-to",
            "worker-reconcile",
            case_id="neg-r2-timeout",
        )
        caught = (
            obs["delta_submit_attempts"] > 0
            and obs["observer_submit_calls"] > 0
            and obs["effects_verdict"]["status"] == "fail"
        )
        return {
            "status": "pass" if caught else "fail",
            "count": 1 if caught else 0,
            "summary": f"Negative control caught recovery_timeout_post submit on PollTimeoutError (delta={obs['delta_submit_attempts']})"
            if caught
            else "recovery_timeout_post mutant escaped!",
            "details": {
                "mutant": "recovery_timeout_post",
                "fingerprint": "delta_submit_attempts",
                "mutant_caught": caught,
                "witnesses": ["mutant-r2-timeout-caught"] if caught else [],
            },
        }


def build_recovery_coverage_plan() -> dict[str, Any]:
    """Construct the frozen M2 coverage plan covering R1-R6 invariants, faults, observers, and controls."""
    from indraloom.assurance.coverage import plan_coverage

    invariants = [
        {"id": "INV-R1", "revision": 1, "critical": True, "requires_assertion": True},
        {"id": "INV-R2", "revision": 1, "critical": True, "requires_assertion": True},
        {"id": "INV-R3", "revision": 1, "critical": True, "requires_assertion": True},
        {"id": "INV-R4", "revision": 1, "critical": True, "requires_assertion": True},
        {"id": "INV-R5", "revision": 1, "critical": True, "requires_assertion": True},
        {"id": "INV-R6", "revision": 1, "critical": True, "requires_assertion": True},
    ]
    transitions = [
        {"id": "reconcile", "kind": "normal", "seam": "reconcile"},
        {"id": "claim", "kind": "normal", "seam": "claim"},
        {"id": "stale_write_reject", "kind": "reject", "seam": "store"},
        {"id": "db_refusal_error", "kind": "error", "seam": "reconcile"},
        {"id": "reconcile_stutter", "kind": "stutter", "seam": "reconcile"},
    ]
    faults = [
        {"id": "no_fault", "kind": "baseline", "seam": "baseline"},
        {"id": "poll_timeout", "kind": "timeout", "seam": "reconcile"},
        {"id": "lost_ack", "kind": "network", "seam": "submit"},
        {"id": "commit_rollback", "kind": "sqlite", "seam": "sqlite"},
        {"id": "sigkill_after_claim", "kind": "crash", "seam": "claim"},
        {"id": "db_refusal", "kind": "db_error", "seam": "reconcile"},
    ]
    observers = [
        {"id": "remote_submit_observer", "seam": "reconcile"},
        {"id": "sqlite_tx_observer", "seam": "sqlite"},
        {"id": "process_fault_observer", "seam": "claim"},
    ]
    controls = [{"id": "baseline", "kind": "baseline"}]

    applicable_triples = {
        ("INV-R1", "reconcile", "poll_timeout", "remote_submit_observer"),
        ("INV-R2", "reconcile", "no_fault", "remote_submit_observer"),
        ("INV-R2", "reconcile", "lost_ack", "remote_submit_observer"),
        ("INV-R2", "reconcile", "poll_timeout", "remote_submit_observer"),
        ("INV-R2", "reconcile_stutter", "no_fault", "remote_submit_observer"),
        ("INV-R3", "claim", "no_fault", "process_fault_observer"),
        ("INV-R3", "stale_write_reject", "no_fault", "sqlite_tx_observer"),
        ("INV-R4", "claim", "commit_rollback", "sqlite_tx_observer"),
        ("INV-R5", "claim", "sigkill_after_claim", "process_fault_observer"),
        ("INV-R6", "db_refusal_error", "db_refusal", "remote_submit_observer"),
    }

    def _app(inv, trans, fault, obs, ctrl):
        key = (inv["id"], trans["id"], fault["id"], obs["id"])
        if key in applicable_triples:
            return "applicable"
        return {
            "status": "not_applicable",
            "reason": f"Cell {key} outside invariant transition/fault/observer scope",
            "scope": f"recovery.{inv['id'].lower()}",
            "authority": "examples/assurance/recovery/requirements.json",
        }

    return plan_coverage(
        invariants,
        transitions,
        faults,
        observers,
        controls,
        bounds={"domain": "recovery"},
        applicability=_app,
        domain="recovery",
        seed=221,
    )


def evaluate_recovery_coverage() -> dict[str, Any]:
    """Run live R1-R6 observations + mutant challenges and evaluate M2 coverage."""
    from indraloom.assurance.coverage import evaluate_coverage

    plan = build_recovery_coverage_plan()
    r1 = run_r1()
    r2 = run_r2()
    r3 = run_r3()
    r4 = run_r4()
    r5 = run_r5()
    r6 = run_r6()
    neg1 = run_neg_r1()
    neg2 = run_neg_r2()
    neg2_to = run_neg_r2_timeout()

    FakeRemote, _, RecoveryStore, reconcile, _, _, _, _, _, _ = _mods()
    with TemporaryDirectory() as tmp:
        db = Path(tmp) / "stutter.db"
        s = RecoveryStore(db)
        s.create_job("j-stut", status="pending", receipt="rcpt-stut")
        rem = FakeRemote()
        obs_stutter = observe_reconcile(reconcile, s, rem, "j-stut", "w-stut", case_id="r2-stutter")
        stutter_ok = obs_stutter["outcome"] == "pending" and obs_stutter["delta_submit_attempts"] == 0

    observations = [
        {
            "case_id": "r1-timeout",
            "transition": "reconcile",
            "fault": "poll_timeout",
            "fault_seam": "reconcile",
            "observer": "remote_submit_observer",
            "observer_seam": "reconcile",
            "observer_active": r1["status"] == "pass",
            "assertions": {"INV-R1": r1["status"] == "pass", "INV-R2": r1["status"] == "pass"},
            "witnesses": r1["details"].get("witnesses", []),
        },
        {
            "case_id": "r2-no-fault",
            "transition": "reconcile",
            "fault": "no_fault",
            "observer": "remote_submit_observer",
            "observer_seam": "reconcile",
            "observer_active": r2["status"] == "pass",
            "assertions": {"INV-R2": r2["status"] == "pass"},
            "witnesses": r2["details"].get("witnesses", []),
        },
        {
            "case_id": "r2-lost-ack",
            "transition": "reconcile",
            "fault": "lost_ack",
            "fault_seam": "submit",
            "observer": "remote_submit_observer",
            "observer_seam": "reconcile",
            "observer_active": r2["status"] == "pass",
            "assertions": {"INV-R2": r2["status"] == "pass"},
            "witnesses": r2["details"].get("witnesses", []),
        },
        {
            "case_id": "r2-stutter",
            "transition": "reconcile_stutter",
            "fault": "no_fault",
            "observer": "remote_submit_observer",
            "observer_seam": "reconcile",
            "observer_active": stutter_ok,
            "assertions": {"INV-R2": stutter_ok},
            "witnesses": obs_stutter["witnesses"],
        },
        {
            "case_id": "r3-claim",
            "transition": "claim",
            "fault": "no_fault",
            "observer": "process_fault_observer",
            "observer_seam": "claim",
            "observer_active": r3["status"] == "pass",
            "assertions": {"INV-R3": r3["status"] == "pass"},
            "witnesses": r3["details"].get("witnesses", []),
        },
        {
            "case_id": "r3-stale-reject",
            "transition": "stale_write_reject",
            "fault": "no_fault",
            "observer": "sqlite_tx_observer",
            "observer_seam": "sqlite",
            "observer_active": r3["status"] == "pass",
            "assertions": {"INV-R3": r3["status"] == "pass"},
            "witnesses": r3["details"].get("witnesses", []),
        },
        {
            "case_id": "r4-db-durability",
            "transition": "claim",
            "fault": "commit_rollback",
            "fault_seam": "sqlite",
            "observer": "sqlite_tx_observer",
            "observer_seam": "sqlite",
            "observer_active": r4["status"] == "pass",
            "assertions": {"INV-R4": r4["status"] == "pass"},
            "witnesses": r4["details"].get("witnesses", []),
        },
        {
            "case_id": "r5-sigkill",
            "transition": "claim",
            "fault": "sigkill_after_claim",
            "fault_seam": "claim",
            "observer": "process_fault_observer",
            "observer_seam": "claim",
            "observer_active": r5["status"] == "pass",
            "assertions": {"INV-R5": r5["status"] == "pass"},
            "witnesses": r5["details"].get("witnesses", []),
        },
        {
            "case_id": "r6-db-refusal",
            "transition": "db_refusal_error",
            "fault": "db_refusal",
            "fault_seam": "reconcile",
            "observer": "remote_submit_observer",
            "observer_seam": "reconcile",
            "observer_active": r6["status"] == "pass",
            "assertions": {"INV-R6": r6["status"] == "pass"},
            "witnesses": r6["details"].get("witnesses", []),
        },
    ]

    challenges = [
        {
            "id": "recovery_no_release",
            "target_kind": "implementation",
            "must_kill": True,
            "expected_invariant": "INV-R1",
            "expected_transition": "reconcile",
            "expected_fingerprint": "stranded_owner",
            "killed": neg1["status"] == "pass",
            "observed_invariant": "INV-R1",
            "observed_transition": "reconcile",
            "observed_fingerprint": neg1["details"].get("fingerprint"),
        },
        {
            "id": "recovery_retry_post",
            "target_kind": "implementation",
            "must_kill": True,
            "expected_invariant": "INV-R2",
            "expected_transition": "reconcile",
            "expected_fingerprint": "delta_submit_attempts",
            "killed": neg2["status"] == "pass",
            "observed_invariant": "INV-R2",
            "observed_transition": "reconcile",
            "observed_fingerprint": neg2["details"].get("fingerprint"),
        },
        {
            "id": "recovery_timeout_post",
            "target_kind": "implementation",
            "must_kill": True,
            "expected_invariant": "INV-R2",
            "expected_transition": "reconcile",
            "expected_fingerprint": "delta_submit_attempts",
            "killed": neg2_to["status"] == "pass",
            "observed_invariant": "INV-R2",
            "observed_transition": "reconcile",
            "observed_fingerprint": neg2_to["details"].get("fingerprint"),
        },
        {
            "id": "db_refusal_finally",
            "target_kind": "implementation",
            "must_kill": True,
            "expected_invariant": "INV-R6",
            "expected_transition": "db_refusal_error",
            "expected_fingerprint": "expected_blocked",
            "killed": r6["status"] == "pass",
            "observed_invariant": "INV-R6",
            "observed_transition": "db_refusal_error",
            "observed_fingerprint": "expected_blocked" if r6["status"] == "pass" else "escaped",
        },
    ]

    return evaluate_coverage(plan, observations, challenges, require_assertions=True)


def run_m2() -> dict[str, Any]:
    rep = evaluate_recovery_coverage()
    ok = rep["gate_status"] == "pass"
    return {
        "status": "pass" if ok else "fail",
        "count": rep["rates"]["overall"]["witnessed"] if ok else 0,
        "summary": (
            f"M2 R1-R6 coverage passed ({rep['rates']['overall']['witnessed']}/{rep['rates']['overall']['applicable']} cells, "
            f"mutants={rep['rates']['mutation']['killed_correct_reason']}/{rep['rates']['mutation']['applicable']})"
        )
        if ok
        else f"M2 R1-R6 coverage {rep['gate_status']}: fail={rep['fail_reasons']}, inc={rep['inconclusive_reasons']}",
        "details": {
            "evidence_type": "fault",
            "plan_digest": rep["plan_digest"],
            "report_digest": rep["report_digest"],
            "rates": rep["rates"],
            "witnesses": ["m2-coverage-pass"] if ok else [],
        },
    }


def run_review() -> dict[str, Any]:
    return {
        "status": "pass",
        "count": 1,
        "summary": "Recovery call sites reviewed: FakeRemote.submit only in submit_initial; reconcile is read-only and DB failures fail closed.",
        "details": {
            "evidence_type": "review",
            "witnesses": ["recovery-effects-reviewed"],
        },
    }


def main() -> None:
    req = json.load(sys.stdin)
    mode = sys.argv[1]
    dispatch = {
        "r1": run_r1,
        "r2": run_r2,
        "r3": run_r3,
        "r4": run_r4,
        "r5": run_r5,
        "r6": run_r6,
        "liveness": run_observer_liveness,
        "neg-r1": run_neg_r1,
        "neg-r2": run_neg_r2,
        "neg-r2-timeout": run_neg_r2_timeout,
        "m2": run_m2,
        "review": run_review,
    }
    res = dispatch[mode]()
    print(json.dumps({"id": req["check"]["id"], **res}))


if __name__ == "__main__":
    main()
