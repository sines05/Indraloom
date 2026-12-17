"""Complementary verifier smoke tests (positive, 1-bug negative, and renamed-entity controls)."""

from __future__ import annotations

from fractions import Fraction
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from indraloom.assurance.drt import quantize_rational, run_differential_campaign, to_exact_rational
from indraloom.assurance.interactions import (
    detect_interactions,
    extract_action_specs,
    synthesize_interaction_sequences,
)
from indraloom.assurance.schedule import (
    ConcurrencyHistory,
    ConcurrencyOperation,
    check_history_consistency,
    verify_history_overlap,
)
from indraloom.completion import evaluate_requirement_coverage
from indraloom.formal import formal, resolve_tlc_command
from indraloom.mutants import generate_claim_mutants, run_submitted_mutant_campaign
from indraloom.tasks import start_task


class AcceptanceAvVrTests(unittest.TestCase):
    def setUp(self) -> None:
        self._orig_tlc_jar: str | None = os.environ.get("INDRALOOM_TLC_JAR")
        if not self._orig_tlc_jar:
            home_jar = Path.home() / ".local" / "share" / "indraloom" / "tools" / "tla2tools.jar"
            if home_jar.is_file():
                self._orig_tlc_jar = str(home_jar)
        tmp = tempfile.TemporaryDirectory(prefix="indraloom-v24-avvr-")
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

    def test_conservation_refund_differential_and_renamed_control(self) -> None:
        def _ref_ledger(p: dict) -> dict:
            bal = to_exact_rational(p["bal"])
            amt = to_exact_rational(p["amt"])
            rate = to_exact_rational(p["rate"])
            if amt <= 0 or amt > bal:
                return {"rejected": True, "error_class": "InsufficientFunds"}
            fee = quantize_rational(amt * rate, quantum=Fraction(1, 100), rounding="ROUND_HALF_EVEN")
            return {"rejected": False, "state": {"bal": bal - amt, "fee": fee, "net": amt - fee}}

        def _cand_good(p: dict) -> dict:
            b_num, b_den = Fraction(str(p["bal"])).numerator, Fraction(str(p["bal"])).denominator
            a_f = Fraction(str(p["amt"]))
            r_f = Fraction(str(p["rate"]))
            if a_f <= 0 or a_f > Fraction(b_num, b_den):
                return {"rejected": True, "error_class": "InsufficientFunds"}
            scaled = (a_f * r_f) * 100
            q, rem = divmod(scaled.numerator, scaled.denominator)
            if rem * 2 > scaled.denominator or (rem * 2 == scaled.denominator and q % 2 == 1):
                q += 1
            fee = Fraction(q, 100)
            return {
                "rejected": False,
                "state": {"bal": Fraction(b_num, b_den) - a_f, "fee": fee, "net": a_f - fee},
            }

        def _cand_bug(p: dict) -> dict:
            out = _cand_good(p)
            if not out["rejected"]:
                # 1-bug: floor-truncate odd half instead of HALF_EVEN
                out["state"]["fee"] = Fraction(int(float(p["amt"]) * float(p["rate"]) * 100.0), 100)
                out["state"]["net"] = to_exact_rational(p["amt"]) - out["state"]["fee"]
            return out

        def _ref_renamed(p: dict) -> dict:
            pool = to_exact_rational(p["pool_units"])
            shift = to_exact_rational(p["shift_units"])
            ratio = to_exact_rational(p["ratio"])
            if shift <= 0 or shift > pool:
                return {"rejected": True, "error_class": "InsufficientFunds"}
            cut = quantize_rational(shift * ratio, quantum=Fraction(1, 100), rounding="ROUND_HALF_EVEN")
            return {"rejected": False, "state": {"pool": pool - shift, "cut": cut, "rem": shift - cut}}

        def _cand_renamed_bug(p: dict) -> dict:
            pool = to_exact_rational(p["pool_units"])
            shift = to_exact_rational(p["shift_units"])
            if shift <= 0 or shift > pool:
                return {"rejected": True, "error_class": "InsufficientFunds"}
            cut = Fraction(int(float(p["shift_units"]) * float(p["ratio"]) * 100.0), 100)
            return {"rejected": False, "state": {"pool": pool - shift, "cut": cut, "rem": shift - cut}}

        cases = [
            {"input_class": "valid", "input": {"bal": "10.00", "amt": "1.00", "rate": "0.10"}},
            {"input_class": "boundary", "input": {"bal": "5.00", "amt": "0.07", "rate": "0.50"}},
            {"input_class": "invalid", "input": {"bal": "1.00", "amt": "2.00", "rate": "0.10"}},
        ]
        pos = run_differential_campaign(
            reference=_ref_ledger, candidate=_cand_good, cases=cases, root=self.base
        )
        self.assertEqual(pos["status"], "pass", pos)

        neg = run_differential_campaign(
            reference=_ref_ledger, candidate=_cand_bug, cases=cases, root=self.base
        )
        self.assertEqual(neg["status"], "fail", neg)
        self.assertTrue(neg["counterexamples"])

        renamed_cases = [
            {
                "input_class": c["input_class"],
                "input": {
                    "pool_units": c["input"]["bal"],
                    "shift_units": c["input"]["amt"],
                    "ratio": c["input"]["rate"],
                },
            }
            for c in cases
        ]
        neg_ren = run_differential_campaign(
            reference=_ref_renamed, candidate=_cand_renamed_bug, cases=renamed_cases, root=self.base
        )
        self.assertEqual(neg_ren["status"], "fail", neg_ren)
        self.assertEqual(
            neg_ren["counterexamples"][0]["divergence_class"], neg["counterexamples"][0]["divergence_class"]
        )

    def test_interaction_tlc_replay_and_renamed_control(self) -> None:
        if resolve_tlc_command() is None or shutil.which("java") is None:
            self.skipTest("TLC/Java not available")

        # Interaction extraction catches shared key across different action names identically after renaming
        src_a = (
            "def hold_asset(store, key):\n"
            "    if store[key]['status'] == 'free':\n"
            "        store[key]['status'] = 'held'\n"
            "def settle_asset(store, key):\n"
            "    if store[key]['status'] == 'held':\n"
            "        store[key]['status'] = 'settled'\n"
            "def cancel_asset(store, key):\n"
            "    if store[key]['status'] == 'held':\n"
            "        store[key]['status'] = 'free'\n"
        )
        src_b = (
            "def op_alpha(reg, tok):\n"
            "    if reg[tok]['state'] == 'idle':\n"
            "        reg[tok]['state'] = 'locked'\n"
            "def op_beta(reg, tok):\n"
            "    if reg[tok]['state'] == 'locked':\n"
            "        reg[tok]['state'] = 'closed'\n"
            "def op_gamma(reg, tok):\n"
            "    if reg[tok]['state'] == 'locked':\n"
            "        reg[tok]['state'] = 'idle'\n"
        )
        r_a, r_b = self.base / "ia", self.base / "ib"
        r_a.mkdir(), r_b.mkdir()
        (r_a / "m.py").write_text(src_a, encoding="utf-8")
        (r_b / "n.py").write_text(src_b, encoding="utf-8")
        det_a = detect_interactions(extract_action_specs(r_a, files=["m.py"]))
        det_b = detect_interactions(extract_action_specs(r_b, files=["n.py"]))
        self.assertTrue(det_a["interactions"])
        self.assertEqual(len(det_a["interactions"]), len(det_b["interactions"]))
        seqs_a = synthesize_interaction_sequences(
            det_a["interactions"], extract_action_specs(r_a, files=["m.py"])
        )
        self.assertTrue(seqs_a["sequences"])

        # TLC DOT auto-synthesis + replay (positive vs disabled-guard bug vs renamed model)
        for label, var_name, act1, act2 in (
            ("escrow", "st", "Hold", "Cancel"),
            ("neutral", "slot_val", "AcquireOp", "DropOp"),
        ):
            m_dir = self.base / f"tlc-{label}"
            m_dir.mkdir(parents=True, exist_ok=True)
            (m_dir / "Machine.tla").write_text(
                f"---- MODULE Machine ----\nEXTENDS Naturals\nVARIABLES {var_name}\n"
                f"Init == {var_name} = 0\n"
                f"{act1} == {var_name} = 0 /\\ {var_name}' = 1\n"
                f"{act2} == {var_name} = 1 /\\ {var_name}' = 0\n"
                f"Next == {act1} \\/ {act2}\n"
                f"Safe == {var_name} \\in {{0, 1}}\n"
                f"Spec == Init /\\ [][Next]_<<{var_name}>>\n====\n",
                encoding="utf-8",
            )
            (m_dir / "Machine.cfg").write_text("SPECIFICATION Spec\nINVARIANT Safe\n", encoding="utf-8")
            (m_dir / "replay.json").write_text(
                json.dumps(
                    {
                        "model_version": "1.0.0",
                        "traces": "auto",
                        "state": {var_name: var_name},
                        "actions": {act1: {"api": "a1", "op": act1}, act2: {"api": "a2", "op": act2}},
                    }
                ),
                encoding="utf-8",
            )
            (m_dir / "drv.py").write_text(
                f"import json, sys\nmode = sys.argv[1]\nv = 0\ntrace = []\n"
                f"for s in json.load(sys.stdin):\n"
                f"    op = s['op']\n"
                f"    if op == {act1!r}:\n"
                f"        if v == 0:\n            v = 1\n            en = True\n"
                f"        else:\n            en = False\n"
                f"            if mode == 'bug': v = 2\n"
                f"    else:\n"
                f"        if v == 1:\n            v = 0\n            en = True\n"
                f"        else:\n            en = False\n"
                f"    trace.append({{{var_name!r}: v, 'enabled': en}})\n"
                f"print(json.dumps({{'trace': trace}}))\n",
                encoding="utf-8",
            )
            chk = {
                "id": f"tlc-{label}",
                "kind": "tlc",
                "file": "Machine.tla",
                "cfg": "Machine.cfg",
                "replay": "replay.json",
                "replay_argv": [sys.executable, "drv.py", "good"],
            }
            p_res = formal(chk, m_dir, self.base / f"out-{label}-good")
            self.assertEqual(p_res["status"], "pass", p_res)
            n_res = formal(
                {**chk, "replay_argv": [sys.executable, "drv.py", "bug"]},
                m_dir,
                self.base / f"out-{label}-bug",
            )
            self.assertEqual(n_res["status"], "fail", n_res)
            self.assertIn(
                n_res["details"]["reason"],
                ("rejected_action_mutated_state", "model_code_state_divergence", "enabled_mismatch"),
                n_res,
            )

    def test_concurrency_crash_recovery_and_renamed_control(self) -> None:
        def _step(state: dict, op: ConcurrencyOperation):
            if op.action == "dec":
                if state["qty"] >= op.args["n"]:
                    return {"qty": state["qty"] - op.args["n"]}, True
                return state, False
            return state, state["qty"]

        for res_key in ("inventory:item1", "capacity:unit_alpha"):
            good_h = ConcurrencyHistory(
                operations=[
                    ConcurrencyOperation(
                        op_id="o1",
                        actor="w1",
                        resource_key=res_key,
                        action="dec",
                        args={"n": 1},
                        invoke_ns=0,
                        return_ns=30,
                        result=True,
                    ),
                    ConcurrencyOperation(
                        op_id="o2",
                        actor="w2",
                        resource_key=res_key,
                        action="dec",
                        args={"n": 1},
                        invoke_ns=10,
                        return_ns=40,
                        result=False,
                    ),
                ],
                final_durable_state={"qty": 0},
            )
            self.assertEqual(verify_history_overlap(good_h, resource_key=res_key)["status"], "pass")
            self.assertEqual(
                check_history_consistency(
                    good_h, contract="linearizability", initial_state={"qty": 1}, step_fn=_step
                )["status"],
                "pass",
            )

            double_grant_h = ConcurrencyHistory(
                operations=[
                    ConcurrencyOperation(
                        op_id="o1",
                        actor="w1",
                        resource_key=res_key,
                        action="dec",
                        args={"n": 1},
                        invoke_ns=0,
                        return_ns=30,
                        result=True,
                    ),
                    ConcurrencyOperation(
                        op_id="o2",
                        actor="w2",
                        resource_key=res_key,
                        action="dec",
                        args={"n": 1},
                        invoke_ns=10,
                        return_ns=40,
                        result=True,
                    ),
                ],
                final_durable_state={"qty": 0},
            )
            bad_lin = check_history_consistency(
                double_grant_h, contract="linearizability", initial_state={"qty": 1}, step_fn=_step
            )
            self.assertEqual(bad_lin["status"], "fail", bad_lin)

    def test_ui_write_effect_and_mutation_slice(self) -> None:
        # Write requirement with real write vs GET-only stub + renamed entity
        for req_id, chk_id in (("REQ-ITEM-CREATE", "chk-item"), ("REQ-UNIT-APPEND", "chk-unit")):
            repo = self.base / f"av04-{req_id}"
            repo.mkdir(parents=True, exist_ok=True)
            subprocess.run(["git", "init", str(repo)], check=True, capture_output=True)
            subprocess.run(
                ["git", "config", "user.email", "t@example.com"], cwd=repo, check=True, capture_output=True
            )
            subprocess.run(
                ["git", "config", "user.name", "Tester"], cwd=repo, check=True, capture_output=True
            )
            (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)
            t = start_task(repo, intent=f"add POST handler for {req_id}")
            t_req = {
                **t,
                "explicit_requirements": [
                    {"id": req_id, "kind": "write", "method": "POST", "checks": [chk_id]}
                ],
            }

            pos_cov = evaluate_requirement_coverage(
                repo,
                t["task_id"],
                task=t_req,
                report={
                    "evidence": [
                        {
                            "id": chk_id,
                            "kind": "journey",
                            "status": "pass",
                            "details": {
                                "http_methods": ["GET", "POST"],
                                "state_mutations": True,
                                "covers": [req_id],
                            },
                        }
                    ],
                    "decision": {},
                    "plan": {},
                },
            )
            self.assertEqual(pos_cov["status"], "pass")

            stub_cov = evaluate_requirement_coverage(
                repo,
                t["task_id"],
                task=t_req,
                report={
                    "evidence": [
                        {
                            "id": chk_id,
                            "kind": "browser",
                            "status": "pass",
                            "details": {"http_methods": ["GET"], "demo_only": True, "covers": [req_id]},
                        }
                    ],
                    "decision": {},
                    "plan": {},
                },
            )
            self.assertEqual(stub_cov["status"], "fail")
            self.assertIn(f"stub_or_readonly_coverage:{req_id}", stub_cov["reasons"])

        # Semantic mutation catches 1-bug/weak-oracle survival identically across original & renamed auth guard
        for mod_name, fn_src, test_src, weak_src in (
            (
                "auth_guard.py",
                "def allow_op(actor, owner, limit, amt):\n    if actor != owner:\n        raise PermissionError('denied')\n    if amt > limit:\n        raise ValueError('limit')\n    return amt\n",
                "import unittest\nfrom auth_guard import allow_op\nclass T(unittest.TestCase):\n    def test_all(self):\n        try: self.assertEqual(allow_op('a','a',10,10), 10)\n        except (ValueError,PermissionError): self.fail('valid boundary rejected')\n        with self.assertRaises(PermissionError): allow_op('b','a',10,1)\n        with self.assertRaises(ValueError): allow_op('a','a',10,11)\n",
                "import unittest\nfrom auth_guard import allow_op\nclass T(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(allow_op('a','a',10,5), 5)\n",
            ),
            (
                "slot_policy.py",
                "def check_tok(caller, holder, cap, req):\n    if caller != holder:\n        raise PermissionError('denied')\n    if req > cap:\n        raise ValueError('cap')\n    return req\n",
                "import unittest\nfrom slot_policy import check_tok\nclass T(unittest.TestCase):\n    def test_all(self):\n        try: self.assertEqual(check_tok('a','a',10,10), 10)\n        except (ValueError,PermissionError): self.fail('valid boundary rejected')\n        with self.assertRaises(PermissionError): check_tok('b','a',10,1)\n        with self.assertRaises(ValueError): check_tok('a','a',10,11)\n",
                "import unittest\nfrom slot_policy import check_tok\nclass T(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(check_tok('a','a',10,5), 5)\n",
            ),
        ):
            r = self.base / f"vr01-{mod_name[:-3]}"
            r.mkdir(parents=True, exist_ok=True)
            (r / mod_name).write_text(fn_src, encoding="utf-8")
            (r / "test_good.py").write_text(test_src, encoding="utf-8")
            (r / "test_weak.py").write_text(weak_src, encoding="utf-8")
            muts = generate_claim_mutants(
                fn_src,
                claim_id="CLAIM-GUARD",
                operators=["bypass_authorization_check", "swap_comparison_boundary"],
            )
            self.assertTrue(muts)
            good_m = run_submitted_mutant_campaign(
                r,
                mode="production_mutation",
                source_rel=mod_name,
                mutants=muts,
                runner_cmd=[sys.executable, "-m", "unittest", "test_good.py"],
            )
            self.assertEqual(good_m["status"], "pass", good_m)
            weak_m = run_submitted_mutant_campaign(
                r,
                mode="oracle_calibration",
                source_rel=mod_name,
                mutants=muts,
                runner_cmd=[sys.executable, "-m", "unittest", "test_weak.py"],
            )
            self.assertEqual(weak_m["status"], "fail", weak_m)
            self.assertIn("oracle_insufficient", weak_m["reason_codes"])


if __name__ == "__main__":
    unittest.main()
