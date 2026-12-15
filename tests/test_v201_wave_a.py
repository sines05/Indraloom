"""Wave A (v2.0.1) regression tests reproducing every false-PASS and safety defect from REVIEW-v2.0.0."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import shutil
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from indraloom.assurance.alignment import (
    ProjectionError,
    project_observation,
    run_alignment,
    run_proof_pinned_alignment,
)
from indraloom.assurance.lifecycle import approve_invariant, review_candidate, submit_candidate
from indraloom.assurance.records import SCHEMA_VERSION
from indraloom.assurance.refinement import check_refinement
from indraloom.assurance.schedule import (
    VirtualNetwork,
    run_commit_interruption_campaign,
    run_schedule_campaign,
)
from indraloom.behavior import behavior
from indraloom.cli import main as cli_main
from indraloom.formal import (
    classify_spurious_trace,
    evaluate_spec_quality,
    resolve_z3_executable,
    verify_lean_proof_receipt,
)
from indraloom.hypotheses import shrink_sequence_case

ROOT = Path(__file__).resolve().parents[1]

_BUDGET_EXPECTED_THEOREMS = {
    "Budget.init_valid": (
        "theorem Budget.init_valid (limit used reserved : Nat) (h : used + reserved ≤ limit) : "
        "ValidState (initState limit used reserved h)"
    ),
    "Budget.reserve_preserves": (
        "theorem Budget.reserve_preserves (s : State) (amount : Nat) (h : ValidState s) : "
        "ValidState (step s (.reserve amount)).1"
    ),
    "Budget.commit_preserves": (
        "theorem Budget.commit_preserves (s : State) (amount : Nat) (h : ValidState s) : "
        "ValidState (step s (.commit amount)).1"
    ),
    "Budget.release_preserves": (
        "theorem Budget.release_preserves (s : State) (amount : Nat) (h : ValidState s) : "
        "ValidState (step s (.release amount)).1"
    ),
    "Budget.retry_valid_preserves": (
        "theorem Budget.retry_valid_preserves (seen : List (String × Action × Bool)) (opId : String) "
        "(s : State) (act : Action) (h : ValidState s) : "
        "ValidState (stepWithRetry seen opId s act).1"
    ),
    "Budget.retry_idempotent": (
        "theorem Budget.retry_idempotent (seen : List (String × Action × Bool)) (opId : String) "
        "(s : State) (act : Action) (prevOk : Bool) "
        "(hseen : seen.find? (fun entry => entry.1 == opId) = some (opId, act, prevOk)) : "
        "stepWithRetry seen opId s act = (s, prevOk, none, seen)"
    ),
    "Budget.retry_conflict_rejected": (
        "theorem Budget.retry_conflict_rejected (seen : List (String × Action × Bool)) (opId : String) "
        "(s : State) (prevAct act : Action) (prevOk : Bool) "
        "(hseen : seen.find? (fun entry => entry.1 == opId) = some (opId, prevAct, prevOk)) "
        "(hne : prevAct ≠ act) : "
        'stepWithRetry seen opId s act = (s, false, some "Idempotency conflict", seen)'
    ),
    "Budget.fold_preserves": (
        "theorem Budget.fold_preserves (acts : List Action) (s : State) (h : ValidState s) : "
        "ValidState (runActions s acts)"
    ),
}


def _budget_valid_transcript() -> str:
    lines = []
    for name, decl in _BUDGET_EXPECTED_THEOREMS.items():
        lines.append(f"{decl} := by trivial")
        lines.append(f"'{name}' depends on axioms: [propext]")
    return "\n".join(lines) + "\n"


class WaveACorrectnessAndSafetyTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name).resolve()

    def test_f08_commit_interruption_never_overwrites_existing_db_and_r5_crash_skips_finally(self):
        # F08: existing non-empty SQLite DB must not be touched!
        db_existing = self.work / "existing.db"
        conn = sqlite3.connect(db_existing)
        conn.execute(
            "CREATE TABLE jobs (id TEXT PRIMARY KEY, status TEXT NOT NULL, owner TEXT, receipt TEXT, result TEXT)"
        )
        conn.execute("INSERT INTO jobs VALUES ('A', 'completed', NULL, 'rcpt-A', 'done:A')")
        conn.commit()
        conn.close()
        before_sha = hashlib.sha256(db_existing.read_bytes()).hexdigest()

        refused = run_commit_interruption_campaign(db_existing, "A")
        self.assertEqual(refused["status"], "inconclusive", refused)
        self.assertEqual(refused["reason"], "existing_db_prohibited")
        self.assertFalse(refused["interrupted"])
        self.assertEqual(hashlib.sha256(db_existing.read_bytes()).hexdigest(), before_sha)

        # Fresh empty DB runs safely and verifies full snapshot equality
        fresh = run_commit_interruption_campaign(self.work / "fresh.db", "job-fresh")
        self.assertEqual(fresh["status"], "pass", fresh)
        self.assertTrue(fresh["snapshot_preserved"])

        # R5 crash vs cancel: simulated crash must NOT invoke `finally:` cleanup
        finally_ran: list[str] = []

        def actor_crash(_rng):
            try:
                _ = yield {"phase": "init"}
                _ = yield {"phase": "claimed"}
                _ = yield {"phase": "done"}
            finally:
                finally_ran.append("ran")

        res_crash = run_schedule_campaign(
            mode="parallel_independent",
            actors={"w1": actor_crash},
            schedule=[{"actor": "w1", "fault": None}, {"actor": "w1", "fault": "crash"}],
        )
        self.assertEqual(res_crash["status"], "pass")
        self.assertEqual(finally_ran, [])

        res_cancel = run_schedule_campaign(
            mode="parallel_independent",
            actors={"w1": actor_crash},
            schedule=[{"actor": "w1", "fault": None}, {"actor": "w1", "fault": "cancel"}],
        )
        self.assertEqual(res_cancel["status"], "pass")
        self.assertEqual(finally_ran, ["ran"])

        # R2 VirtualNetwork counts pre-ACK failed submit attempt
        net = VirtualNetwork()
        net.inject_fault("timeout_before_ack")
        with self.assertRaises(TimeoutError):
            net.send_submit("J1", "w1")
        self.assertEqual(net.submit_attempts, 1)
        self.assertEqual(net.remote_accepted, {})

    def test_f01_obligations_reject_dangling_missing_approvals_same_neg_control_and_method_mismatch(self):
        proj = self.work / "ob_test"
        proj.mkdir()
        (proj / "indraloom.toml").write_text(
            "version = 2\n"
            "[assurance]\n"
            'mode = "enforce"\n'
            'manifest = "assurance.json"\n'
            'approvals_dir = "nonexistent-approvals"\n'
            "[[checks]]\n"
            'id = "simple"\n'
            'kind = "command"\n'
            f"argv = {json.dumps([sys.executable, '-c', 'print(1)'])}\n",
            encoding="utf-8",
        )
        (proj / "assurance.json").write_text(
            json.dumps(
                {
                    "schema": "indraloom.assurance.manifest/v2",
                    "requirements": ["REQ-1"],
                    "invariants": ["INV-1"],
                    "obligations": [
                        {
                            "id": "O-1",
                            "requirement_id": "REQ-2",
                            "invariant_id": "INV-2",
                            "method": "lean",
                            "scope": "implementation",
                            "checks": ["simple"],
                            "negative_controls": ["simple"],
                            "critical": True,
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = cli_main(["--json", "--root", str(proj), "invariants", "verify"])
        rep = json.loads(buf.getvalue())
        self.assertEqual(code, 2, rep)
        reasons = rep["decision"]["assurance"]["obligations"][0]["reasons"]
        self.assertIn("dangling_invariant:INV-2", reasons)
        self.assertIn("dangling_requirement:REQ-2", reasons)
        self.assertIn("missing_approvals_dir", reasons)
        self.assertIn("negative_control_same_as_check:simple", reasons)
        self.assertIn("method_evidence_mismatch:lean:command", reasons)

        # Positive control with real approval record + matching requirement/invariant + command method passes
        app_dir = proj / "approvals"
        app_dir.mkdir()
        raw_inv = {
            "schema": SCHEMA_VERSION,
            "type": "invariant",
            "id": "INV-1",
            "revision": 1,
            "subject": "core",
            "producer": {"name": "alice", "version": "2.0.0"},
            "source_refs": [],
            "body": {
                "category": "safety",
                "severity": "critical",
                "variables": ["used", "reserved", "limit"],
                "transitions": ["reserve", "commit", "release"],
                "predicate_ref": "used + reserved <= limit",
                "assumptions": ["limit >= 0"],
                "scope": "core",
                "excludes": [],
                "harm": "over_commit",
                "owner": "alice",
                "author": "alice",
            },
            "links": [],
        }
        reviewed = review_candidate(submit_candidate(raw_inv), reviewer="bob", note="reviewed")
        approved_inv, rev_rec = approve_invariant(
            reviewed,
            approver="bob",
            authority="tech-lead",
            reason="verified",
            expiry="2099-01-01T00:00:00Z",
        )
        (app_dir / "inv1.json").write_text(json.dumps(approved_inv), encoding="utf-8")
        (app_dir / "inv1.approval.json").write_text(json.dumps(rev_rec), encoding="utf-8")
        (proj / "cal_chk.py").write_text(
            "import sys\ntxt = open(sys.argv[1]).read()\n"
            "if 'DEFECT' in txt:\n    print('DEFECT_FOUND')\n    raise SystemExit(1)\nprint('OK')\n",
            encoding="utf-8",
        )
        (proj / "good.txt").write_text("OK\n", encoding="utf-8")
        (proj / "bad.txt").write_text("DEFECT\n", encoding="utf-8")
        (proj / "drv.py").write_text(
            "import json, sys\nreq = json.load(sys.stdin)\nprint(json.dumps({'ok': True, 'witness': req}))\n",
            encoding="utf-8",
        )
        (proj / "logic_target.py").write_text("def inc(x):\n    return x + 1\n", encoding="utf-8")
        (proj / "test_logic_target.py").write_text(
            "from logic_target import inc\nassert inc(1) == 2\n", encoding="utf-8"
        )
        (proj / "indraloom.toml").write_text(
            "version = 2\n"
            "[assurance]\n"
            'mode = "enforce"\n'
            'manifest = "assurance.json"\n'
            'approvals_dir = "approvals"\n'
            "[[checks]]\n"
            'id = "simple"\n'
            'kind = "command"\n'
            f"argv = {json.dumps([sys.executable, '-c', 'print(1)'])}\n"
            "[[checks]]\n"
            'id = "prop_chk"\nkind = "property"\n'
            'driver = "drv.py"\nseed = 1\ncases = 2\ndomains = {x = [1, 2]}\n'
            "[[checks]]\n"
            'id = "cal_chk"\nkind = "calibration"\n'
            f"argv = {json.dumps([sys.executable, 'cal_chk.py', '{target}'])}\n"
            'positive = "good.txt"\nnegative = "bad.txt"\nfingerprint = "DEFECT_FOUND"\n'
            'include = ["cal_chk.py"]\n'
            "[[checks]]\n"
            'id = "cal_neg"\nkind = "calibration"\n'
            f"argv = {json.dumps([sys.executable, 'cal_chk.py', '{target}'])}\n"
            'positive = "good.txt"\nnegative = "bad.txt"\nfingerprint = "DEFECT_FOUND"\n'
            'include = ["cal_chk.py"]\n'
            "[[checks]]\n"
            'id = "mut_chk"\nkind = "python_mutation"\n'
            'source = "logic_target.py"\ninclude = ["test_logic_target.py"]\n'
            'fingerprint = "AssertionError"\nlimit = 5\n'
            f"argv = {json.dumps([sys.executable, 'test_logic_target.py'])}\n",
            encoding="utf-8",
        )
        (proj / "assurance.json").write_text(
            json.dumps(
                {
                    "schema": "indraloom.assurance.manifest/v2",
                    "requirements": ["REQ-1"],
                    "invariants": ["INV-1"],
                    "obligations": [
                        {
                            "id": "O-1",
                            "requirement_id": "REQ-1",
                            "invariant_id": "INV-1",
                            "method": "command",
                            "checks": ["simple", "prop_chk", "cal_chk", "mut_chk"],
                            "negative_controls": ["cal_neg"],
                            "covers": ["OBL-LOGIC-CORE", "OBL-VERIFIER-CHALLENGE", "OBL-RESOLVE-UNRESOLVED"],
                            "critical": True,
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        buf2 = io.StringIO()
        with contextlib.redirect_stdout(buf2):
            code2 = cli_main(["--json", "--root", str(proj), "invariants", "verify"])
        rep2 = json.loads(buf2.getvalue())
        self.assertEqual(code2, 0, rep2)
        self.assertEqual(rep2["decision"]["assurance"]["status"], "pass")

    def test_s01_s02_s03_alignment_binding_empty_actions_and_obs_fields(self):
        # S02: empty actions blocked unless allow_init_only=True
        driver = self.work / "drv.py"
        driver.write_text(
            "import json, sys\nreq = json.loads(sys.stdin.read())\n"
            "print(json.dumps({'schema': 1, 'case_id': req['case_id'], 'initial': req['initial'], 'observations': []}))\n",
            encoding="utf-8",
        )
        empty_res = run_alignment(
            self.work,
            self.work / "out_empty",
            reference=[sys.executable, str(driver)],
            candidate=[sys.executable, str(driver)],
            cases=[{"case_id": "empty", "initial": {}, "actions": []}],
        )
        self.assertEqual(empty_res["status"], "inconclusive", empty_res)
        self.assertEqual(empty_res["details"]["cases"][0]["reason"], "empty_actions_not_allowed")

        init_ok = run_alignment(
            self.work,
            self.work / "out_init_ok",
            reference=[sys.executable, str(driver)],
            candidate=[sys.executable, str(driver)],
            cases=[{"case_id": "empty", "initial": {}, "actions": []}],
            allow_init_only=True,
        )
        self.assertEqual(init_ok["status"], "pass", init_ok)

        # S03: missing error/effects rejected, and obs_fields values compared strictly!
        with self.assertRaises(ProjectionError):
            project_observation({"id": "s1", "accepted": True, "state": {"x": 1}})

        emit_a = self.work / "emit_a.py"
        emit_b = self.work / "emit_b.py"
        emit_a.write_text(
            "import json, sys\nreq = json.loads(sys.stdin.read())\n"
            "print(json.dumps({'schema': 1, 'case_id': req['case_id'], 'initial': {}, "
            "'observations': [{'id': 's1', 'accepted': True, 'error': None, 'state': {}, 'effects': [], 'receipt': 'R1'}]}))\n",
            encoding="utf-8",
        )
        emit_b.write_text(
            emit_a.read_text(encoding="utf-8").replace("'receipt': 'R1'", "'receipt': 'DIFFERENT'"),
            encoding="utf-8",
        )
        obs_diff = run_alignment(
            self.work,
            self.work / "out_obs",
            reference=[sys.executable, str(emit_a)],
            candidate=[sys.executable, str(emit_b)],
            cases=[{"case_id": "c1", "initial": {}, "actions": [{"id": "s1", "op": "noop"}]}],
            projection={"obs_fields": ["receipt"]},
        )
        self.assertEqual(obs_diff["status"], "fail", obs_diff)
        self.assertEqual(obs_diff["first_failure"]["first_divergence"]["path"], "observations[0].receipt")

        # S01: swapping reference_argv to buggy script while keeping binary hash must block!
        shutil.copytree(ROOT / "examples/assurance/budget", self.work / "budget")

        model_files = [
            "budget/model/lean-toolchain",
            "budget/model/Budget.lean",
            "budget/model/Main.lean",
            "budget/model/lakefile.lean",
        ]
        receipt = verify_lean_proof_receipt(
            self.work,
            toolchain_file="budget/model/lean-toolchain",
            expected_toolchain="leanprover/lean4:v4.16.0",
            module_files=model_files[1:],
            primary_module="budget/model/Budget.lean",
            expected_theorems=_BUDGET_EXPECTED_THEOREMS,
            transcript=_budget_valid_transcript(),
        )
        self.assertEqual(receipt["status"], "pass", receipt)
        self.assertFalse(receipt["certified_execution"])
        ref_bin = self.work / "budget/reference_driver.py"
        ref_sha = hashlib.sha256(ref_bin.read_bytes()).hexdigest()
        s01_blocked = run_proof_pinned_alignment(
            self.work,
            self.work / "out_s01",
            proof_receipt=receipt,
            expected_toolchain="leanprover/lean4:v4.16.0",
            model_files=model_files,
            reference_argv=[sys.executable, str(self.work / "budget/candidate_driver.py"), "--buggy"],
            reference_binary_rel="budget/reference_driver.py",
            expected_binary_sha256=ref_sha,
            candidate_argv=[sys.executable, str(self.work / "budget/candidate_driver.py"), "--buggy"],
            cases=[
                {
                    "case_id": "c",
                    "initial": {"limit": 1, "used": 0, "reserved": 0},
                    "actions": [
                        {"id": "a1", "op": "reserve", "amount": 1},
                        {"id": "a2", "op": "reserve", "amount": 1},
                    ],
                }
            ],
            oracle_digest_fn=lambda: "o1",
            expected_oracle_digest="o1",
        )
        self.assertEqual(s01_blocked["status"], "inconclusive", s01_blocked)
        self.assertEqual(s01_blocked["reason"], "unpinned_reference_argv")

        # Require certified live execution blocks offline-parsed transcript!
        offline_blocked = run_proof_pinned_alignment(
            self.work,
            self.work / "out_cert",
            proof_receipt=receipt,
            expected_toolchain="leanprover/lean4:v4.16.0",
            model_files=model_files,
            reference_argv=[sys.executable, str(ref_bin)],
            reference_binary_rel="budget/reference_driver.py",
            expected_binary_sha256=ref_sha,
            candidate_argv=[sys.executable, str(self.work / "budget/candidate_driver.py")],
            cases=[
                {
                    "case_id": "retry-conflict",
                    "initial": {"limit": 100, "used": 0, "reserved": 0},
                    "actions": [
                        {"id": "s1", "operation_id": "k1", "op": "reserve", "amount": 10},
                        {"id": "s2", "operation_id": "k1", "op": "reserve", "amount": 20},
                    ],
                }
            ],
            oracle_digest_fn=lambda: "o1",
            expected_oracle_digest="o1",
            require_certified_receipt=True,
        )
        self.assertEqual(offline_blocked["status"], "inconclusive")
        self.assertEqual(offline_blocked["reason"], "uncertified_proof_receipt")

        # F04: operation_id allows replay & conflict alignment without duplicate action id error
        retry_ok = run_alignment(
            self.work,
            self.work / "out_retry",
            reference=[sys.executable, str(ref_bin)],
            candidate=[sys.executable, str(self.work / "budget/candidate_driver.py")],
            cases=[
                {
                    "case_id": "retry-conflict",
                    "initial": {"limit": 100, "used": 0, "reserved": 0},
                    "actions": [
                        {"id": "s1", "operation_id": "k1", "op": "reserve", "amount": 10},
                        {"id": "s2", "operation_id": "k1", "op": "reserve", "amount": 10},
                        {"id": "s3", "operation_id": "k1", "op": "reserve", "amount": 20},
                    ],
                }
            ],
            error_taxonomy={
                "Idempotency conflict": "IDEMPOTENCY_CONFLICT",
                "idempotency conflict": "IDEMPOTENCY_CONFLICT",
            },
        )
        self.assertEqual(retry_ok["status"], "pass", retry_ok)

    def test_s04_f02_f05_l02_l03_p03_and_recovery_f07(self):
        # S04: durable_no_extra_post on {} returns inconclusive
        empty_meta = self.work / "empty_meta.py"
        empty_meta.write_text("print('{}')\n", encoding="utf-8")
        res_s04 = behavior(
            {
                "kind": "metamorphic",
                "relation": "durable_no_extra_post",
                "source_argv": [sys.executable, str(empty_meta)],
                "followup_argv": [sys.executable, str(empty_meta)],
            },
            self.work,
            self.work / "out_s04",
        )
        self.assertEqual(res_s04["status"], "inconclusive", res_s04)

        # F02: unsatisfiable invariant x < 0 on x: Nat rejected!
        z3_bin = resolve_z3_executable()
        spec_unsat = {
            "name": "Contradiction",
            "variables": {"x": "Nat"},
            "preconditions": [{"op": ">=", "args": [{"var": "x"}, {"const": 0}]}],
            "assumptions": [],
            "invariant": {"op": "<", "args": [{"var": "x"}, {"const": 0}]},
            "reference_requirement": {"op": "=", "args": [{"var": "x"}, {"const": 18}]},
        }
        if z3_bin:
            res_f02 = evaluate_spec_quality(spec_unsat, self.work, self.work / "z3_f02", executable=z3_bin)
        else:
            # Deterministic solver stub when Z3 binary unavailable in minimal env
            fake_runs = iter(
                [
                    {
                        "code": 0,
                        "stdout": "sat\n",
                        "stderr": "",
                        "timed_out": False,
                        "error": None,
                        "truncated": False,
                    },
                    {
                        "code": 0,
                        "stdout": "unsat\n",
                        "stderr": "",
                        "timed_out": False,
                        "error": None,
                        "truncated": False,
                    },
                ]
            )
            with (
                patch("indraloom.formal.resolve_z3_executable", return_value="z3"),
                patch("indraloom.formal.execute", side_effect=lambda *a, **k: next(fake_runs)),
            ):
                res_f02 = evaluate_spec_quality(spec_unsat, self.work, self.work / "z3_f02")
        self.assertEqual(res_f02["status"], "fail", res_f02)
        self.assertEqual(res_f02["finding"], "unsatisfiable_invariant")

        # F05: stale transcript closure rejected even if offline signatures look intact
        shutil.copytree(ROOT / "examples/assurance/budget", self.work / "bud5")

        f05_res = verify_lean_proof_receipt(
            self.work,
            toolchain_file="bud5/model/lean-toolchain",
            expected_toolchain="leanprover/lean4:v4.16.0",
            module_files=["bud5/model/Budget.lean", "bud5/model/Main.lean", "bud5/model/lakefile.lean"],
            primary_module="bud5/model/Budget.lean",
            expected_theorems=_BUDGET_EXPECTED_THEOREMS,
            transcript=_budget_valid_transcript(),
            transcript_closure_sha256="0" * 64,
        )
        self.assertEqual(f05_res["status"], "fail")
        self.assertEqual(f05_res["reason"], "stale_transcript_for_source")

        # L03: bare dict model transition must fail when expected effects=['POST']
        ref_res = check_refinement(
            trace={
                "initial_observation": {"n": 0},
                "steps": [
                    {"action": {"op": "send"}, "observation": {"n": 1}, "effects": ["POST"]},
                ],
            },
            initial_states=lambda _: [{"n": 0}],
            step_transitions=lambda s, a, _: [{"n": 1}],
            observe=lambda s: dict(s),
        )
        self.assertEqual(ref_res["status"], "fail", ref_res)

        # P03: empty counterexample cannot classify as reproduced
        empty_spurious = classify_spurious_trace([], {"status": "fail"})
        self.assertEqual(empty_spurious["status"], "inconclusive", empty_spurious)
        self.assertEqual(empty_spurious["reason"], "empty_counterexample")

        # L02: shrunk replay with DIFFERENT divergence class returns inconclusive
        calls = {"n": 0}

        def ev(case):
            calls["n"] += 1
            if calls["n"] == 1:
                return {
                    "status": "fail",
                    "reason": "step_mismatch",
                    "first_divergence": {"index": 0, "path": "observations[0].accepted"},
                }
            return {
                "status": "fail",
                "reason": "candidate_protocol_error",
                "first_divergence": {"index": -1, "path": "stdout"},
            }

        shrunk = shrink_sequence_case({"case_id": "shrink-1", "actions": [{"id": "a1"}]}, ev)
        self.assertFalse(shrunk["reproducible"], shrunk)
        self.assertEqual(shrunk["status"], "inconclusive")

        # F07 & R4/R6: recovery checks reject injected POST in receipt-present reconcile + blocked DB update
        rec_dir = self.work / "rec"
        shutil.copytree(ROOT / "examples/assurance/recovery", rec_dir)
        rec_file = rec_dir / "recovery.py"
        orig_rec = rec_file.read_text(encoding="utf-8")
        # Inject unauthorized submit right before poll!
        rec_file.write_text(
            orig_rec.replace(
                '        polled = remote.poll(job["receipt"])',
                '        remote.submit(job_id, "unexpected retry")\n        polled = remote.poll(job["receipt"])',
            ),
            encoding="utf-8",
        )
        old_path = list(sys.path)
        try:
            sys.path.insert(0, str(rec_dir))
            for m in list(sys.modules):
                if m in ("recovery", "mutants", "mutants.recovery_no_release", "mutants.recovery_retry_post"):
                    sys.modules.pop(m, None)
            import importlib.util

            spec = importlib.util.spec_from_file_location("vr_probe", rec_dir / "checks/verify_recovery.py")
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            r2_check = mod.run_r2()
            self.assertEqual(r2_check["status"], "fail", r2_check)

            # Clean recovery rejects mismatched polled job_id and SQLite trigger RAISE(IGNORE) -> "blocked"
            rec_file.write_text(orig_rec, encoding="utf-8")
            for m in list(sys.modules):
                if m in ("recovery",):
                    sys.modules.pop(m, None)
            import recovery as clean_rec

            db_block = self.work / "block.db"
            st = clean_rec.RecoveryStore(db_block)
            st.create_job("j9", status="pending", receipt="rcpt-j9")
            with sqlite3.connect(db_block) as c:
                c.execute(
                    "CREATE TRIGGER block_complete BEFORE UPDATE OF result ON jobs "
                    "BEGIN SELECT RAISE(IGNORE); END;"
                )
            rem = clean_rec.FakeRemote()
            rem.remote_accepted["j9"] = {"receipt": "rcpt-j9", "payload": "p", "result": "done:j9"}
            outcome = clean_rec.reconcile(st, rem, "j9", "w1")
            self.assertEqual(outcome, "blocked")
        finally:
            sys.path[:] = old_path


if __name__ == "__main__":
    unittest.main()
