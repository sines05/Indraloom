"""Unit and integration tests for v2.4 W04 differential oracle, TLC DOT synthesis, replay, concurrency, and SIGKILL crash recovery."""

from __future__ import annotations

from decimal import Decimal
from fractions import Fraction
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
from typing import Any
import unittest

from indraloom.assurance.alignment import verify_reference_independence
from indraloom.assurance.drt import quantize_rational, run_differential_campaign, to_exact_rational
from indraloom.assurance.schedule import (
    ConcurrencyHistory,
    ConcurrencyOperation,
    check_history_consistency,
    run_application_crash_recovery_campaign,
    verify_history_overlap,
)
from indraloom.formal import formal, resolve_tlc_command, verify_model_to_code_replay


def _ref_split_fee(payload: dict) -> dict:
    amt = to_exact_rational(payload["amount"])
    rate = to_exact_rational(payload["rate"])
    if amt < 0 or rate < 0 or rate > 1:
        return {"rejected": True, "error_class": "InvalidInput"}
    fee = quantize_rational(amt * rate, quantum=Fraction(1, 100), rounding="ROUND_HALF_EVEN")
    rem = amt - fee
    return {
        "rejected": False,
        "state": {"fee": fee, "net": rem, "total": fee + rem},
    }


def _cand_good_integer_cents(payload: dict) -> dict:
    # Independent integer arithmetic in scaled integer-percent basis points -> exact rational equivalence
    amt_str = str(payload["amount"])
    rate_str = str(payload["rate"])
    amt_d = Decimal(amt_str)
    rate_d = Decimal(rate_str)
    if amt_d < 0 or rate_d < 0 or rate_d > 1:
        return {"rejected": True, "error_class": "InvalidInput"}
    from decimal import ROUND_HALF_EVEN

    fee_d = (amt_d * rate_d).quantize(Decimal("0.01"), rounding=ROUND_HALF_EVEN)
    rem_d = amt_d - fee_d
    return {
        "rejected": False,
        "state": {
            "fee": Fraction(fee_d),
            "net": Fraction(rem_d),
            "total": Fraction(fee_d + rem_d),
        },
    }


def _cand_buggy_float(payload: dict) -> dict:
    amt = float(payload["amount"])
    rate = float(payload["rate"])
    if amt < 0 or rate < 0 or rate > 1:
        return {"rejected": True, "error_class": "InvalidInput"}
    # Bug: binary float representation + floor truncation instead of HALF_EVEN
    fee_cents = int(amt * rate * 100.0)
    fee = Fraction(fee_cents, 100)
    rem = to_exact_rational(payload["amount"]) - fee
    return {
        "rejected": False,
        "state": {"fee": fee, "net": rem, "total": fee + rem},
    }


def _ref_wrapper(payload: dict) -> dict:
    return _cand_good_integer_cents(payload)


def _cand_clone_a(payload: dict) -> dict:
    return {"rejected": False, "state": {"x": int(payload["x"]) + 1}}


def _cand_clone_b(payload: dict) -> dict:
    return {"rejected": False, "state": {"x": int(payload["x"]) + 1}}


class W04ReplayConcurrencyTests(unittest.TestCase):
    def setUp(self) -> None:
        self._orig_tlc_jar: str | None = os.environ.get("INDRALOOM_TLC_JAR")
        if not self._orig_tlc_jar:
            home_jar = Path.home() / ".local" / "share" / "indraloom" / "tools" / "tla2tools.jar"
            if home_jar.is_file():
                self._orig_tlc_jar = str(home_jar)
        tmp = tempfile.TemporaryDirectory(prefix="indraloom-v24-w04-")
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.prev_home = os.environ.get("INDRALOOM_HOME")
        self.prev_user_home = os.environ.get("HOME")
        os.environ["INDRALOOM_HOME"] = str(self.base / "indraloom-home")
        os.environ["HOME"] = str(self.base / "user-home")
        (self.base / "user-home").mkdir(parents=True, exist_ok=True)
        if self._orig_tlc_jar:
            os.environ["INDRALOOM_TLC_JAR"] = self._orig_tlc_jar
        self.addCleanup(self._restore_env)

    def _restore_env(self) -> None:
        if self.prev_home is None:
            os.environ.pop("INDRALOOM_HOME", None)
        else:
            os.environ["INDRALOOM_HOME"] = self.prev_home
        if self.prev_user_home is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = self.prev_user_home
        if self._orig_tlc_jar is None:
            os.environ.pop("INDRALOOM_TLC_JAR", None)

    def test_cedar_differential_rational_and_independence_ev03(self) -> None:
        self.assertEqual(
            quantize_rational(Fraction(5, 200), quantum=Fraction(1, 100), rounding="ROUND_HALF_EVEN"),
            Fraction(2, 100),
        )
        self.assertEqual(
            quantize_rational(Fraction(5, 200), quantum=Fraction(1, 100), rounding="ROUND_HALF_UP"),
            Fraction(3, 100),
        )
        self.assertEqual(to_exact_rational({"num": 3, "den": 4}), Fraction(3, 4))

        cases = [
            {"input_class": "valid", "input": {"amount": "10.00", "rate": "0.15"}},
            {"input_class": "boundary", "input": {"amount": "0.05", "rate": "0.50"}},
            {"input_class": "boundary", "input": {"amount": "0.07", "rate": "0.50"}},
            {"input_class": "boundary", "input": {"amount": "10.05", "rate": "0.50"}},
            {"input_class": "invalid", "input": {"amount": "-1.00", "rate": "0.10"}},
        ]
        good = run_differential_campaign(
            reference=_ref_split_fee,
            candidate=_cand_good_integer_cents,
            cases=cases,
            exact_rational_mode=True,
            root=self.base,
            name="fee-split-good",
        )
        self.assertEqual(good["status"], "pass", good)
        self.assertFalse(good["general_equivalence_proved"])
        self.assertFalse(good["absolute_independence_proved"])

        bad = run_differential_campaign(
            reference=_ref_split_fee,
            candidate=_cand_buggy_float,
            cases=cases,
            exact_rational_mode=True,
            root=self.base,
            name="fee-split-buggy",
        )
        self.assertEqual(bad["status"], "fail", bad)
        self.assertTrue(bad["counterexamples"])

        # EV03: Same callable, wrapper delegate, AST clone, and conservation-only all rejected
        ind_same = verify_reference_independence(reference=_ref_split_fee, candidate=_ref_split_fee)
        self.assertEqual(ind_same["status"], "fail")
        self.assertFalse(ind_same["independent"])

        ind_wrap = verify_reference_independence(reference=_ref_wrapper, candidate=_cand_good_integer_cents)
        self.assertEqual(ind_wrap["status"], "fail")

        ind_ast = verify_reference_independence(reference=_cand_clone_a, candidate=_cand_clone_b)
        self.assertEqual(ind_ast["status"], "fail")
        self.assertEqual(ind_ast["detail"], "identical_callable_ast")

        camp_cons = run_differential_campaign(
            reference=_ref_split_fee,
            candidate=_cand_good_integer_cents,
            cases=cases,
            conservation_only=True,
            root=self.base,
        )
        self.assertEqual(camp_cons["status"], "fail")

    def test_tlc_dot_auto_trace_synthesis_and_ev04_replay(self) -> None:
        if resolve_tlc_command() is None or shutil.which("java") is None:
            self.skipTest("TLC/Java not available in environment")

        repo = self.base / "tlc-repo"
        repo.mkdir(parents=True, exist_ok=True)
        out = self.base / "tlc-out"
        out.mkdir(parents=True, exist_ok=True)

        (repo / "SlotCounter.tla").write_text(
            "---- MODULE SlotCounter ----\n"
            "EXTENDS Naturals\n"
            "VARIABLES count, mode\n"
            "Init == count = 0 /\\ mode = 0\n"
            "Reserve == count < 2 /\\ count' = count + 1 /\\ (mode' = 1 \\/ mode' = 2)\n"
            "Release == count > 0 /\\ count' = count - 1 /\\ mode' = 0\n"
            "Next == Reserve \\/ Release\n"
            "TypeOK == count >= 0 /\\ count <= 2 /\\ mode \\in {0, 1, 2}\n"
            "Spec == Init /\\ [][Next]_<<count, mode>>\n"
            "====\n",
            encoding="utf-8",
        )
        (repo / "SlotCounter.cfg").write_text("SPECIFICATION Spec\nINVARIANT TypeOK\n", encoding="utf-8")

        driver_code = (
            "import json, sys\n"
            "steps = json.load(sys.stdin)\n"
            "mode_flag = sys.argv[1]\n"
            "count, mode = 0, 0\n"
            "trace = []\n"
            "for s in steps:\n"
            "    op = s['op']\n"
            "    if mode_flag == 'const':\n"
            "        trace.append({'count': 1, 'mode': 1, 'enabled': True})\n"
            "        continue\n"
            "    if op == 'Reserve':\n"
            "        if count < 2:\n"
            "            count += 1\n"
            "            mode = 1 if mode_flag != 'buggy' else 9\n"
            "            enabled = True\n"
            "        else:\n"
            "            enabled = False\n"
            "    elif op == 'Release':\n"
            "        if count > 0:\n"
            "            count -= 1\n"
            "            mode = 0\n"
            "            enabled = True\n"
            "        else:\n"
            "            enabled = False\n"
            "    else:\n"
            "        enabled = False\n"
            "    trace.append({'count': count, 'mode': mode, 'enabled': enabled})\n"
            "print(json.dumps({'trace': trace}))\n"
        )
        (repo / "driver.py").write_text(driver_code, encoding="utf-8")

        (repo / "replay.json").write_text(
            json.dumps(
                {
                    "model_version": "1.0.0",
                    "traces": "auto",
                    "state": {"count": "count", "mode": "mode"},
                    "actions": {
                        "Reserve": {"api": "reserve", "op": "Reserve"},
                        "Release": {"api": "release", "op": "Release"},
                    },
                    "assumptions": ["single writer slot model"],
                }
            ),
            encoding="utf-8",
        )

        # Positive replay with DOT auto-synthesis + nondeterministic frontier (mode in {1, 2})
        good_check = {
            "id": "slot-tlc",
            "kind": "tlc",
            "file": "SlotCounter.tla",
            "cfg": "SlotCounter.cfg",
            "replay": "replay.json",
            "replay_argv": [sys.executable, "driver.py", "good"],
        }
        res_good = formal(good_check, repo, out / "good")
        self.assertEqual(res_good["status"], "pass", res_good)
        self.assertTrue(res_good["details"]["closes_implementation_obligation"])
        self.assertEqual(list(repo.glob("_TTrace_*")), [])

        # Buggy replay caught at step index
        bug_check = {**good_check, "replay_argv": [sys.executable, "driver.py", "buggy"]}
        res_bug = formal(bug_check, repo, out / "buggy")
        self.assertEqual(res_bug["status"], "fail", res_bug)

        # EV04: Constant replay driver caught (both via real TLC trace replay and equal-length constant-driver check)
        const_check = {**good_check, "replay_argv": [sys.executable, "driver.py", "const"]}
        res_const = formal(const_check, repo, out / "const")
        self.assertEqual(res_const["status"], "fail", res_const)
        self.assertIn(
            res_const["details"]["reason"], ("constant_replay_detected", "model_code_state_divergence")
        )

        const_direct = verify_model_to_code_replay(
            model_digest="sha256:" + ("b" * 64),
            traces=[
                [
                    {"action": "Reserve", "expected_state": {"count": 1, "enabled": True}},
                    {"action": "Reserve", "expected_state": {"count": 2, "enabled": True}},
                ],
                [
                    {"action": "Reserve", "expected_state": {"count": 1, "enabled": True}},
                    {"action": "Release", "expected_state": {"count": 0, "enabled": True}},
                ],
            ],
            action_map={"Reserve": "reserve", "Release": "release"},
            code_runner=lambda _steps: [{"count": 1, "enabled": True}, {"count": 2, "enabled": True}],
        )
        self.assertEqual(const_direct["status"], "fail")
        self.assertEqual(const_direct["reason"], "constant_replay_detected")

        # Mapping change shifts replay_config_digest
        r1 = verify_model_to_code_replay(
            model_digest="sha256:" + ("a" * 64),
            traces=[
                [{"action": "Reserve", "expected_state": {"count": 1, "enabled": True}}],
                [{"action": "Release", "expected_state": {"count": 0, "enabled": False}}],
            ],
            action_map={"Reserve": "reserve", "Release": "release"},
            mapping={"v": 1},
            code_runner=lambda steps: [
                {
                    "count": 1 if steps[0]["mapped_api"] == "reserve" else 0,
                    "enabled": steps[0]["mapped_api"] == "reserve",
                }
            ],
        )
        r2 = verify_model_to_code_replay(
            model_digest="sha256:" + ("a" * 64),
            traces=[
                [{"action": "Reserve", "expected_state": {"count": 1, "enabled": True}}],
                [{"action": "Release", "expected_state": {"count": 0, "enabled": False}}],
            ],
            action_map={"Reserve": "reserve", "Release": "release"},
            mapping={"v": 2},
            code_runner=lambda steps: [
                {
                    "count": 1 if steps[0]["mapped_api"] == "reserve" else 0,
                    "enabled": steps[0]["mapped_api"] == "reserve",
                }
            ],
        )
        self.assertEqual(r1["status"], "pass")
        self.assertNotEqual(r1["replay_config_digest"], r2["replay_config_digest"])

    def test_concurrency_history_overlap_and_consistency_contracts(self) -> None:
        # Sequential intervals & sync wrapper rejected
        seq_hist = ConcurrencyHistory(
            operations=[
                ConcurrencyOperation(
                    op_id="op1",
                    actor="w1",
                    resource_key="slot:1",
                    action="dec",
                    invoke_ns=0,
                    return_ns=10,
                    result=9,
                ),
                ConcurrencyOperation(
                    op_id="op2",
                    actor="w2",
                    resource_key="slot:1",
                    action="dec",
                    invoke_ns=20,
                    return_ns=30,
                    result=8,
                ),
            ]
        )
        ov_seq = verify_history_overlap(seq_hist)
        self.assertEqual(ov_seq["status"], "fail")
        self.assertEqual(ov_seq["reason"], "no_overlapping_intervals")

        mock_hist = ConcurrencyHistory(
            operations=seq_hist.operations,
            sync_promise_all_wrapper=True,
        )
        ov_mock = verify_history_overlap(mock_hist)
        self.assertEqual(ov_mock["status"], "fail")
        self.assertEqual(ov_mock["reason"], "sync_promise_all_rejected")

        # True overlapping intervals verified
        def step_fn(state: dict, op: ConcurrencyOperation) -> tuple[dict, Any]:
            val = int(state["x"])
            if op.action == "write":
                nv = int(op.args["v"])
                return {"x": nv}, nv
            return {"x": val}, val

        # w1 writes x=1 during [0, 50]; w2 reads stale x=0 during [60, 70] -> sequential order (read then write) is
        # NOT compatible with real-time order [0,50] < [60,70], so serializable=pass while linearizable=fail!
        hist_stale_read = ConcurrencyHistory(
            operations=[
                ConcurrencyOperation(
                    op_id="w1",
                    actor="a1",
                    resource_key="reg",
                    action="write",
                    args={"v": 1},
                    invoke_ns=0,
                    return_ns=50,
                    result=1,
                ),
                ConcurrencyOperation(
                    op_id="r1",
                    actor="a2",
                    resource_key="reg",
                    action="read",
                    args={},
                    invoke_ns=60,
                    return_ns=70,
                    result=0,
                ),
            ],
            final_durable_state={"x": 1},
        )
        ser_res = check_history_consistency(
            hist_stale_read, contract="serializability", initial_state={"x": 0}, step_fn=step_fn
        )
        lin_res = check_history_consistency(
            hist_stale_read, contract="linearizability", initial_state={"x": 0}, step_fn=step_fn
        )
        self.assertEqual(ser_res["status"], "pass", ser_res)
        self.assertEqual(lin_res["status"], "fail", lin_res)

        # True overlapping history check
        hist_overlap = ConcurrencyHistory(
            operations=[
                ConcurrencyOperation(
                    op_id="o1",
                    actor="a1",
                    resource_key="reg",
                    action="write",
                    args={"v": 1},
                    invoke_ns=0,
                    return_ns=40,
                    result=1,
                ),
                ConcurrencyOperation(
                    op_id="o2",
                    actor="a2",
                    resource_key="reg",
                    action="read",
                    args={},
                    invoke_ns=10,
                    return_ns=30,
                    result=1,
                ),
            ],
            final_durable_state={"x": 1},
        )
        ov_ok = verify_history_overlap(hist_overlap)
        self.assertEqual(ov_ok["status"], "pass")
        self.assertEqual(
            check_history_consistency(
                hist_overlap, contract="linearizability", initial_state={"x": 0}, step_fn=step_fn
            )["status"],
            "pass",
        )

        # Atomicity contract catches aborted operation leaving visible partial effect
        aborted_leak = ConcurrencyHistory(
            operations=[
                ConcurrencyOperation(
                    op_id="tx1",
                    actor="w1",
                    resource_key="acct",
                    action="transfer",
                    invoke_ns=0,
                    return_ns=10,
                    commit_status="aborted",
                    effects=[{"debit": 50}],
                )
            ]
        )
        self.assertEqual(
            check_history_consistency(
                aborted_leak, contract="atomicity", initial_state={"x": 100}, step_fn=step_fn
            )["status"],
            "fail",
        )

        # Eventual convergence
        conv_bad = ConcurrencyHistory(replicas={"r1": {"v": 1}, "r2": {"v": 2}}, reconciled=True)
        self.assertEqual(
            check_history_consistency(
                conv_bad, contract="eventual_convergence", initial_state=None, step_fn=None
            )["status"],
            "fail",
        )
        conv_ok = ConcurrencyHistory(replicas={"r1": {"v": 2}, "r2": {"v": 2}}, reconciled=True)
        self.assertEqual(
            check_history_consistency(
                conv_ok, contract="eventual_convergence", initial_state=None, step_fn=None
            )["status"],
            "pass",
        )

        # Bound exhaustion -> inconclusive
        big_hist = ConcurrencyHistory(
            operations=[
                ConcurrencyOperation(
                    op_id=f"op{i}",
                    actor=f"a{i}",
                    resource_key="reg",
                    action="read",
                    invoke_ns=0,
                    return_ns=10,
                    result=0,
                )
                for i in range(4)
            ]
        )
        bnd = check_history_consistency(
            big_hist, contract="linearizability", initial_state={"x": 0}, step_fn=step_fn, max_ops=2
        )
        self.assertIn(bnd["status"], ("unknown", "inconclusive"))

    def test_real_application_sigkill_crash_recovery_sqlite(self) -> None:
        app_dir = self.base / "app-crash"
        app_dir.mkdir(parents=True, exist_ok=True)
        (app_dir / "setup_db.py").write_text(
            "import os, sqlite3\n"
            "conn = sqlite3.connect(os.environ['INDRALOOM_DB_PATH'])\n"
            "conn.execute('CREATE TABLE IF NOT EXISTS acct (id TEXT PRIMARY KEY, bal INTEGER NOT NULL)')\n"
            "conn.execute('CREATE TABLE IF NOT EXISTS applied (op_id TEXT PRIMARY KEY)')\n"
            "conn.execute('INSERT OR REPLACE INTO acct(id, bal) VALUES (\"main\", 100)')\n"
            "conn.commit()\n",
            encoding="utf-8",
        )
        (app_dir / "worker.py").write_text(
            "import os, sqlite3, sys, time\n"
            "kp = os.environ['INDRALOOM_KILL_POINT']\n"
            "conn = sqlite3.connect(os.environ['INDRALOOM_DB_PATH'])\n"
            "conn.execute('BEGIN IMMEDIATE')\n"
            "conn.execute('UPDATE acct SET bal = bal - 25 WHERE id = \"main\"')\n"
            "conn.execute('INSERT INTO applied(op_id) VALUES (\"op-1\")')\n"
            "if kp == 'after_commit':\n"
            "    conn.commit()\n"
            "print(f'KILL_POINT:{kp}', flush=True)\n"
            "time.sleep(30)\n",
            encoding="utf-8",
        )
        (app_dir / "restart.py").write_text(
            "import os, sqlite3, sys\n"
            "buggy = (sys.argv[1] == 'buggy')\n"
            "conn = sqlite3.connect(os.environ['INDRALOOM_DB_PATH'])\n"
            "conn.execute('BEGIN IMMEDIATE')\n"
            "seen = conn.execute('SELECT 1 FROM applied WHERE op_id = \"op-1\"').fetchone()\n"
            "if buggy or not seen:\n"
            "    conn.execute('UPDATE acct SET bal = bal - 25 WHERE id = \"main\"')\n"
            "    if not seen:\n"
            "        conn.execute('INSERT INTO applied(op_id) VALUES (\"op-1\")')\n"
            "conn.commit()\n",
            encoding="utf-8",
        )
        (app_dir / "inspect_db.py").write_text(
            "import json, os, sqlite3\n"
            "conn = sqlite3.connect(os.environ['INDRALOOM_DB_PATH'])\n"
            "bal = conn.execute('SELECT bal FROM acct WHERE id = \"main\"').fetchone()[0]\n"
            "cnt = conn.execute('SELECT COUNT(*) FROM applied').fetchone()[0]\n"
            "print(json.dumps({'bal': bal, 'cnt': cnt}))\n",
            encoding="utf-8",
        )

        def _inv(_kp: str, post: dict, _pre: dict) -> dict:
            ok = isinstance(post, dict) and post.get("bal") == 75 and post.get("cnt") == 1
            return {"ok": ok, "reason": "ok" if ok else "balance_or_idempotency_violated"}

        good_res = run_application_crash_recovery_campaign(
            app_dir,
            setup_argv=[sys.executable, "setup_db.py"],
            spawn_worker_argv=[sys.executable, "worker.py"],
            restart_argv=[sys.executable, "restart.py", "good"],
            inspect_durable_state_argv=[sys.executable, "inspect_db.py"],
            kill_points=("before_commit", "after_commit"),
            db_path=app_dir / "app.db",
            verify_invariants_fn=_inv,
        )
        self.assertEqual(good_res["status"], "pass", good_res)
        for kp_row in good_res["results"]:
            self.assertTrue(kp_row["killed_by_sigkill"])
            self.assertFalse(kp_row["blank_db_restart"])

        bug_res = run_application_crash_recovery_campaign(
            app_dir,
            setup_argv=[sys.executable, "setup_db.py"],
            spawn_worker_argv=[sys.executable, "worker.py"],
            restart_argv=[sys.executable, "restart.py", "buggy"],
            inspect_durable_state_argv=[sys.executable, "inspect_db.py"],
            kill_points=("after_commit",),
            db_path=app_dir / "bug.db",
            verify_invariants_fn=_inv,
        )
        self.assertEqual(bug_res["status"], "fail", bug_res)


if __name__ == "__main__":
    unittest.main()
