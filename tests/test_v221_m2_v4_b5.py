"""Comprehensive tests for Indraloom v2.2.1 Milestone B: M2 Coverage Engine, V4 Trace/Effects, and B5 Recovery."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
from pathlib import Path
import shutil
import sqlite3
import sys
import tempfile
import unittest

from indraloom.assurance.coverage import (
    CHALLENGE_BUCKETS,
    COVERAGE_PLAN_SCHEMA,
    COVERAGE_REPORT_SCHEMA,
    diff_coverage,
    evaluate_coverage,
    plan_coverage,
)
from indraloom.assurance.effects import classify_external_operations, reconcile_effects
from indraloom.assurance.trace import (
    TraceRecorder,
    TracedFakeTransport,
    TracedSQLiteConnection,
    validate_trace,
)
from indraloom.cli import main as cli_main
from indraloom.core import run as indraloom_run

REPO_ROOT = Path(__file__).resolve().parents[1]
REC_DIR = REPO_ROOT / "examples" / "assurance" / "recovery"


def _load_mod(name: str, path: Path):
    if str(REC_DIR) not in sys.path:
        sys.path.insert(0, str(REC_DIR))
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class M2CoverageEngineTests(unittest.TestCase):
    def test_m2_independent_domains_recovery_budget_and_ports(self):
        # 1. Recovery R1-R6 plan & evaluation via verify_recovery module
        vr = _load_mod("verify_recovery_b5", REC_DIR / "checks" / "verify_recovery.py")
        rec_plan = vr.build_recovery_coverage_plan()
        self.assertEqual(rec_plan["schema"], COVERAGE_PLAN_SCHEMA)
        self.assertEqual(rec_plan["domain"], "recovery")
        self.assertGreater(rec_plan["applicable_denominator"], 0)
        self.assertEqual(len(rec_plan["critical_cells"]), rec_plan["applicable_denominator"])
        rec_rep = vr.evaluate_recovery_coverage()
        self.assertEqual(rec_rep["schema"], COVERAGE_REPORT_SCHEMA)
        self.assertEqual(rec_rep["gate_status"], "pass", rec_rep)
        self.assertEqual(rec_rep["rates"]["overall"]["rate"], 1.0)

        # 2. Budget domain plan (no hardcoded Recovery assumptions)
        bud_plan = plan_coverage(
            invariants=[
                {"id": "INV-BUD-1", "revision": 2, "critical": True},
                {"id": "INV-BUD-2", "revision": 1, "critical": True},
                {"id": "INV-BUD-LOW", "revision": 1, "critical": False},
            ],
            transitions=[
                {"id": "reserve", "kind": "normal", "seam": "budget"},
                {"id": "over_limit_reject", "kind": "reject", "seam": "budget"},
                {"id": "noop_stutter", "kind": "stutter", "seam": "budget"},
            ],
            faults=["concurrent_reserve"],
            observer_specs=[{"id": "ledger_observer", "seam": "budget"}],
            controls=["baseline"],
            bounds={"sampling": {"mode": "pairwise", "max_non_critical": 2, "seed": 11}},
            domain="budget",
            seed=11,
        )
        self.assertEqual(bud_plan["domain"], "budget")
        self.assertTrue(any(c["fault"] == "no_fault" for c in bud_plan["cells"]))
        # Critical cells never reduced by pairwise sampling; non-critical cells bounded to 2
        crit_count = len(bud_plan["critical_cells"])
        self.assertEqual(crit_count, 12)  # 2 critical invs * 3 trans * 2 faults * 1 obs * 1 ctrl
        self.assertEqual(bud_plan["applicable_denominator"], crit_count + 2)
        self.assertEqual(len(bud_plan["excluded_by_bound_cells"]), 4)

        bud_obs = [
            {
                "case_id": f"b-{t}-{f}",
                "transition": t,
                "fault": f,
                "fault_seam": "budget",
                "observer": "ledger_observer",
                "observer_seam": "budget",
                "observer_active": True,
                "witnesses": ["budget-invariant-checked"],
            }
            for t in ("reserve", "over_limit_reject", "noop_stutter")
            for f in ("no_fault", "concurrent_reserve")
        ]
        bud_rep = evaluate_coverage(bud_plan, bud_obs, [])
        self.assertEqual(bud_rep["gate_status"], "pass", bud_rep)

        # 3. Verifier / Ports domain plan
        ports_plan = plan_coverage(
            invariants=[{"id": "INV-PORT-PARITY", "revision": 1, "critical": True}],
            transitions=[
                {"id": "parse_imports", "kind": "normal", "seam": "ports"},
                {"id": "reject_dynamic_require", "kind": "reject", "seam": "ports"},
                {"id": "policy_error", "kind": "error", "seam": "policy"},
            ],
            faults=None,
            observer_specs=[{"id": "ast_parity_observer", "seam": "ports"}],
            controls=["baseline"],
            domain="ports",
            seed=5,
        )
        self.assertEqual(ports_plan["applicable_denominator"], 3)
        ports_obs = [
            {
                "case_id": f"p-{t}",
                "transition": t,
                "fault": "no_fault",
                "observer": "ast_parity_observer",
                "observer_active": True,
            }
            for t in ("parse_imports", "reject_dynamic_require", "policy_error")
        ]
        ports_rep = evaluate_coverage(ports_plan, ports_obs, [])
        self.assertEqual(ports_rep["gate_status"], "pass", ports_rep)

    def test_m2_validation_auto_attachment_and_deleting_components_flips_exact_cells(self):
        # Unapproved invariant rejected; not_applicable without (reason, scope, authority) fails validation
        with self.assertRaises(ValueError):
            plan_coverage([{"id": "INV-DRAFT", "approved": False}], ["t1"], None, ["obs1"])
        with self.assertRaises(ValueError):
            plan_coverage(
                ["INV-1"],
                ["t1"],
                None,
                ["obs1"],
                applicability=lambda *_: {"status": "not_applicable", "reason": "only reason"},
            )
        with self.assertRaises(ValueError):
            plan_coverage(
                ["INV-1"],
                ["t1"],
                None,
                ["obs1"],
                bounds={"exclude_critical": True},
            )

        # Unchecked feasibility produces "unknown" and blocks gate as inconclusive
        unk_plan = plan_coverage([{"id": "INV-UNK", "feasibility_checked": False}], ["t1"], None, ["obs1"])
        self.assertEqual(len(unk_plan["unknown_cells"]), 1)
        unk_rep = evaluate_coverage(unk_plan, [], [])
        self.assertEqual(unk_rep["gate_status"], "inconclusive")

        # Auto-attachment of ALL applicable invariants per trace prefix regardless of test_name
        plan = plan_coverage(
            invariants=[
                {"id": "INV-1", "revision": 1, "critical": True, "requires_assertion": True},
                {"id": "INV-2", "revision": 1, "critical": True, "requires_assertion": True},
            ],
            transitions=[{"id": "reconcile", "kind": "normal", "seam": "reconcile"}],
            faults=[{"id": "poll_timeout", "kind": "timeout", "seam": "reconcile"}],
            observer_specs=[{"id": "obs_remote", "seam": "reconcile"}],
            controls=["baseline"],
            domain="generic",
            seed=99,
        )
        # 2 invariants * 1 trans * 2 faults (no_fault + poll_timeout) * 1 obs * 1 ctrl = 4 cells
        self.assertEqual(plan["applicable_denominator"], 4)

        tr_ok = TraceRecorder("c-ok")
        tr_ok.record("FunctionEnter", actor="main", attributes={"seam": "reconcile"})
        tr_ok.record("FunctionExit", actor="main", attributes={"seam": "reconcile"})
        ok_trace_rep = tr_ok.report()

        # Test named "test_only_inv1" runs on trace prefix -> evaluators check BOTH INV-1 and INV-2!
        auto_rep = evaluate_coverage(
            plan,
            [
                {
                    "case_id": "c-no-fault",
                    "test_name": "test_only_inv1",
                    "transition": "reconcile",
                    "fault": "no_fault",
                    "observer": "obs_remote",
                    "observer_active": True,
                    "trace": ok_trace_rep,
                },
                {
                    "case_id": "c-timeout",
                    "test_name": "test_only_inv1",
                    "transition": "reconcile",
                    "fault": "poll_timeout",
                    "fault_seam": "reconcile",
                    "observer": "obs_remote",
                    "observer_active": True,
                    "trace": ok_trace_rep,
                    "extra_submit": True,  # violates INV-2!
                },
            ],
            invariant_evaluators={
                "INV-1": lambda obs, _c: True,
                "INV-2": lambda obs, _c: not obs.get("extra_submit", False),
            },
        )
        self.assertEqual(auto_rep["gate_status"], "fail", auto_rep)
        inv2_timeout_cell = next(
            c for c in auto_rep["cells"] if c["invariant_id"] == "INV-2" and c["fault"] == "poll_timeout"
        )
        self.assertEqual(inv2_timeout_cell["status"], "violated")

        # Baseline passing observations + challenge
        base_obs = [
            {
                "case_id": "c-nf",
                "seed": 1,
                "transition": "reconcile",
                "fault": "no_fault",
                "observer": "obs_remote",
                "observer_active": True,
                "assertions": {"INV-1": True, "INV-2": True},
            },
            {
                "case_id": "c-to",
                "seed": 1,
                "transition": "reconcile",
                "fault": "poll_timeout",
                "fault_seam": "reconcile",
                "observer": "obs_remote",
                "observer_active": True,
                "assertions": {"INV-1": True, "INV-2": True},
            },
        ]
        base_ch = [
            {
                "id": "mut-1",
                "target_kind": "implementation",
                "must_kill": True,
                "expected_invariant": "INV-2",
                "expected_transition": "reconcile",
                "expected_fingerprint": "delta_submit",
                "killed": True,
                "observed_invariant": "INV-2",
                "observed_transition": "reconcile",
                "observed_fingerprint": "delta_submit=1",
            }
        ]
        self.assertEqual(evaluate_coverage(plan, base_obs, base_ch)["gate_status"], "pass")

        # 1) Deleting observer flips exact cells to missing & blocks gate
        no_obs = [dict(base_obs[0]), {**base_obs[1], "observer_active": False}]
        r_no_obs = evaluate_coverage(plan, no_obs, base_ch)
        self.assertEqual(r_no_obs["gate_status"], "inconclusive")
        self.assertTrue(
            all(c["status"] == "missing" for c in r_no_obs["cells"] if c["fault"] == "poll_timeout")
        )

        # 2) Deleting fault (not injected or wrong seam) flips exact cells to not_reached & blocks gate
        no_flt = [dict(base_obs[0]), {**base_obs[1], "fault_seam": "wrong_seam"}]
        r_no_flt = evaluate_coverage(plan, no_flt, base_ch)
        self.assertEqual(r_no_flt["gate_status"], "inconclusive")
        self.assertTrue(
            all(c["status"] == "not_reached" for c in r_no_flt["cells"] if c["fault"] == "poll_timeout")
        )

        # 3) Deleting assertion for INV-2 flips exact INV-2 cells to missing & blocks gate
        no_assert = [{**o, "assertions": {"INV-1": True}} for o in base_obs]
        r_no_assert = evaluate_coverage(plan, no_assert, base_ch)
        self.assertEqual(r_no_assert["gate_status"], "inconclusive")
        self.assertTrue(
            all(c["status"] == "missing" for c in r_no_assert["cells"] if c["invariant_id"] == "INV-2")
        )
        self.assertTrue(
            all(c["status"] == "witnessed" for c in r_no_assert["cells"] if c["invariant_id"] == "INV-1")
        )

        # 4) Deleting/surviving control mutant blocks gate (fail) even though all observations pass
        surv_ch = [{**base_ch[0], "killed": False, "survived": True}]
        r_surv = evaluate_coverage(plan, base_obs, surv_ch)
        self.assertEqual(r_surv["gate_status"], "fail")

    def test_m2_retry_dedup_buckets_rates_seed_stability_constraints_and_diff(self):
        # Same seed produces identical cell IDs and plan digest
        p1 = plan_coverage(
            [{"id": "INV-A", "revision": 1, "constraints": {"max_steps": 10}}],
            ["t1"],
            ["f1"],
            ["obs1"],
            ["ctrl1"],
            seed=42,
        )
        p2 = plan_coverage(
            [{"id": "INV-A", "revision": 1, "constraints": {"max_steps": 10}}],
            ["t1"],
            ["f1"],
            ["obs1"],
            ["ctrl1"],
            seed=42,
        )
        self.assertEqual(p1["plan_digest"], p2["plan_digest"])
        self.assertEqual([c["cell_id"] for c in p1["cells"]], [c["cell_id"] for c in p2["cells"]])

        # Constraint change invalidates cell IDs and blocks old observations
        p_changed = plan_coverage(
            [{"id": "INV-A", "revision": 1, "constraints": {"max_steps": 25}}],
            ["t1"],
            ["f1"],
            ["obs1"],
            ["ctrl1"],
            seed=42,
        )
        self.assertNotEqual(p1["cells"][0]["cell_id"], p_changed["cells"][0]["cell_id"])
        stale_rep = evaluate_coverage(
            p_changed,
            [
                {
                    "case_id": "c1",
                    "seed": 42,
                    "transition": "t1",
                    "fault": "no_fault",
                    "observer": "obs1",
                    "control": "ctrl1",
                    "observer_active": True,
                    "constraints": {"max_steps": 10},
                }
            ],
            [],
        )
        self.assertEqual(stale_rep["gate_status"], "inconclusive")

        # Retry deduplication: 3 retries of same (case_id, seed) count as 1 unique witness
        rep_dedup = evaluate_coverage(
            p1,
            [
                {
                    "case_id": "same-case",
                    "seed": 7,
                    "transition": "t1",
                    "fault": f,
                    "observer": "obs1",
                    "control": "ctrl1",
                    "observer_active": True,
                    "constraints": {"max_steps": 10},
                }
                for _ in range(3)
                for f in ("no_fault", "f1")
            ],
            [],
        )
        self.assertEqual(rep_dedup["gate_status"], "pass")
        self.assertEqual(rep_dedup["deduped_retries"], 4)  # 2 retries * 2 cells
        for c in rep_dedup["cells"]:
            self.assertEqual(c["witness_count"], 1)
            self.assertEqual(c["raw_attempt_count"], 3)

        # Challenge buckets, compile/import -> infra_error, anti-masking, and zero-denom N/A
        challenges = [
            {
                "id": "m_ok",
                "target_kind": "implementation",
                "must_kill": True,
                "expected_invariant": "INV-A",
                "expected_transition": "t1",
                "expected_fingerprint": "AssertionError",
                "killed": True,
                "observed_invariant": "INV-A",
                "observed_transition": "t1",
                "observed_fingerprint": "AssertionError: bad",
            },
            {
                "id": "m_compile",
                "target_kind": "spec",
                "must_kill": True,
                "killed": True,  # falsely claims killed, but error_type is SyntaxError!
                "error_type": "SyntaxError",
                "observed_fingerprint": "SyntaxError: invalid syntax",
            },
            {
                "id": "m_import",
                "target_kind": "model",
                "must_kill": True,
                "import_error": True,
            },
            {
                "id": "m_wrong",
                "target_kind": "projected_obs",
                "must_kill": True,
                "expected_invariant": "INV-A",
                "expected_transition": "t1",
                "expected_fingerprint": "DEFECT",
                "killed": True,
                "observed_invariant": "INV-OTHER",
                "observed_transition": "t1",
                "observed_fingerprint": "DEFECT",
            },
            {
                "id": "m_not_reached",
                "target_kind": "checker",
                "must_kill": True,
                "reached": False,
            },
            {
                "id": "m_timeout",
                "target_kind": "implementation",
                "must_kill": True,
                "timed_out": True,
            },
            {
                "id": "m_equiv_ok",
                "target_kind": "implementation",
                "must_kill": False,
                "equivalent_reviewed": True,
                "reason": "Dead code equivalence verified",
                "authority": "reviewer-1",
            },
            {
                "id": "m_masked_surv",
                "target_kind": "implementation",
                "must_kill": True,
                "equivalent_reviewed": True,
                "survived": True,
                "reason": "attempting to mask survivor",
                "authority": "reviewer-1",
            },
        ]
        ch_rep = evaluate_coverage(
            p1,
            [
                {
                    "case_id": "c",
                    "transition": "t1",
                    "fault": f,
                    "observer": "obs1",
                    "control": "ctrl1",
                    "observer_active": True,
                    "constraints": {"max_steps": 10},
                }
                for f in ("no_fault", "f1")
            ],
            challenges,
        )
        buckets = ch_rep["rates"]["mutation"]["buckets"]
        self.assertEqual(set(buckets.keys()), set(CHALLENGE_BUCKETS))
        self.assertEqual(buckets["killed_correct_reason"], 1)
        self.assertEqual(buckets["infra_error"], 2)
        self.assertEqual(buckets["wrong_failure"], 1)
        self.assertEqual(buckets["not_reached"], 1)
        self.assertEqual(buckets["timeout"], 1)
        self.assertEqual(buckets["equivalent_reviewed"], 1)
        self.assertEqual(buckets["survived"], 1)  # masked survivor NOT masked!
        # Gate stays 'fail' (survived must-kill) even though inconclusive issues also exist!
        self.assertEqual(ch_rep["gate_status"], "fail")

        # Zero denominator -> "N/A"
        na_plan = plan_coverage(
            ["INV-NA"],
            ["t1"],
            None,
            ["obs1"],
            applicability=lambda *_: {
                "status": "not_applicable",
                "reason": "out of scope",
                "scope": "none",
                "authority": "spec",
            },
        )
        na_rep = evaluate_coverage(na_plan, [], [])
        self.assertEqual(na_rep["rates"]["overall"]["rate"], "N/A")
        self.assertEqual(na_rep["rates"]["mutation"]["rate"], "N/A")

        # diff_coverage flags requires_rereview when denominator shrinks
        d = diff_coverage(p1, na_plan)
        self.assertTrue(d["denominator_shrunk"])
        self.assertTrue(d["requires_rereview"])
        self.assertTrue(d["dropped_cells"])
        self.assertTrue(d["next_steps"])


class V4TraceAndEffectsTests(unittest.TestCase):
    def test_v4_email_redaction_all_fields_preserves_distinct_non_pii_op_ids(self):
        with tempfile.TemporaryDirectory() as tmp:
            tr = TraceRecorder(
                case_id="alice@example.org",
                forbid_sentinels=["alice@example.org", "bob@example.org", "sk-TEST-SECRET-123456"],
                metadata={"owner": "alice@example.org", "note": "bob@example.org"},
                stderr="error for bob@example.org with Bearer tok123",
            )
            tr.record(
                "HttpRequest",
                actor="alice@example.org",
                action_id="notify-bob@example.org",
                operation_id="job-101",
                phase="phase-alice@example.org",
                attributes={"worker_id": "bob@example.org", "status": "ok"},
                metadata={"contact": "alice@example.org"},
                stderr="failed alice@example.org",
            )
            tr.record(
                "HttpRequest",
                actor="bob@example.org",
                action_id="notify-alice@example.org",
                operation_id="job-102",
                phase="phase-bob@example.org",
            )
            rep = tr.report()
            out_path = Path(tmp) / "v4.jsonl"
            tr.save_jsonl(out_path)
            raw_rep = json.dumps(rep)
            raw_jsonl = out_path.read_text(encoding="utf-8")
            for needle in ("alice@example.org", "bob@example.org", "sk-TEST-SECRET-123456"):
                self.assertNotIn(needle, raw_rep)
                self.assertNotIn(needle, raw_jsonl)
            self.assertEqual(rep["events"][0]["operation_id"], "job-101")
            self.assertEqual(rep["events"][1]["operation_id"], "job-102")
            self.assertNotEqual(rep["events"][0]["actor"], rep["events"][1]["actor"])

    def test_v4_causal_seam_reconciliation_and_concurrent_isolation(self):
        class _DummyRemote:
            def submit(self, job_id, payload):
                return f"rcpt-{job_id}"

        # 1. FunctionEnter(seam="reconcile", actor="main") wrapping TracedFakeTransport(default actor="http_client")
        #    MUST be caught causally!
        tr = TraceRecorder("causal-wrap")
        tremote = TracedFakeTransport(_DummyRemote(), tr)  # default actor="http_client", seam="default"
        tr.record("FunctionEnter", actor="main", action_id="reconcile", attributes={"seam": "reconcile"})
        tremote.submit("j1", "p1")
        tr.record("FunctionExit", actor="main", action_id="reconcile", attributes={"seam": "reconcile"})
        rep = tr.report()
        self.assertEqual(rep["status"], "pass")
        verdict = reconcile_effects(
            {},
            rep,
            required_seams=["reconcile"],
            forbid_effects_in_seams={"reconcile": ["POST"]},
        )
        self.assertEqual(verdict["status"], "fail", verdict)
        self.assertEqual(verdict["violations"][0]["seam"], "reconcile")

        # 2. Unrelated concurrent worker's legitimate POST (distinct causal chain & actor) NOT falsely flagged!
        tr_conc = TraceRecorder("causal-concurrent")
        e_main = tr_conc.record(
            "FunctionEnter",
            actor="main",
            correlation_id="corr-main",
            attributes={"seam": "reconcile"},
        )
        tr_conc.record(
            "HttpRequest",
            actor="worker-2",
            correlation_id="corr-w2",
            operation_id="op-w2",
            attributes={"method": "POST", "seam": "submit"},
        )
        tr_conc.record(
            "HttpResponse",
            actor="worker-2",
            correlation_id="corr-w2",
            operation_id="op-w2",
            attributes={"method": "POST", "status_code": 200, "seam": "submit"},
        )
        tr_conc.record(
            "HttpRequest",
            actor="main",
            parent_event_id=e_main,
            correlation_id="corr-main",
            operation_id="op-main-poll",
            attributes={"method": "GET", "seam": "reconcile"},
        )
        tr_conc.record(
            "FunctionExit",
            actor="main",
            parent_event_id=e_main,
            correlation_id="corr-main",
            attributes={"seam": "reconcile"},
        )
        verdict_conc = reconcile_effects(
            {},
            tr_conc.report(),
            required_seams=["reconcile"],
            forbid_effects_in_seams={"reconcile": ["POST"]},
        )
        self.assertEqual(verdict_conc["status"], "pass", verdict_conc)
        self.assertEqual(verdict_conc["violations"], [])

        # 3. Ambiguous / unlinked POST while forbidden seam is open -> inconclusive
        tr_amb = TraceRecorder("causal-ambiguous")
        tr_amb.record("FunctionEnter", actor="main", attributes={"seam": "reconcile"})
        tr_amb.record(
            "HttpRequest",
            actor="http_client",
            operation_id="op-unlinked",
            attributes={"method": "POST"},
        )
        tr_amb.record("FunctionExit", actor="main", attributes={"seam": "reconcile"})
        verdict_amb = reconcile_effects(
            {},
            tr_amb.report(),
            required_seams=["reconcile"],
            forbid_effects_in_seams={"reconcile": ["POST"]},
        )
        self.assertEqual(verdict_amb["status"], "inconclusive", verdict_amb)
        self.assertTrue(any("ambiguous_causal_scope" in r for r in verdict_amb["reasons"]))

    def test_v4_sqlite_tx_rollback_vs_commit_and_validate_trace_rejections(self):
        # 1. Manual sequence: DbWrite -> TransactionRollback -> TransactionBegin -> TransactionCommit on SAME op_id
        tr_rb = TraceRecorder("tx-rb-seq")
        tr_rb.record(
            "DbWrite",
            actor="sqlite",
            operation_id="op-same",
            attributes={"op": "INSERT", "table": "jobs", "conn_id": "c1", "tx_id": "tx-1"},
        )
        tr_rb.record(
            "TransactionRollback",
            actor="sqlite",
            operation_id="op-same",
            attributes={"op": "ROLLBACK", "conn_id": "c1", "tx_id": "tx-1"},
        )
        tr_rb.record(
            "TransactionBegin",
            actor="sqlite",
            operation_id="op-same",
            attributes={"op": "BEGIN", "conn_id": "c1", "tx_id": "tx-2"},
        )
        tr_rb.record(
            "TransactionCommit",
            actor="sqlite",
            operation_id="op-same",
            attributes={"op": "COMMIT", "conn_id": "c1", "tx_id": "tx-2"},
        )
        ops_rb = {o["operation_id"]: o for o in classify_external_operations(tr_rb.report())}
        self.assertNotEqual(ops_rb["op-same"]["state"], "persisted")
        self.assertEqual(ops_rb["op-same"]["state"], "rolled_back")

        # 2. Real TracedSQLiteConnection INSERT + commit() IS persisted; INSERT + rollback() is NOT persisted
        raw = sqlite3.connect(":memory:")
        raw.execute("CREATE TABLE jobs (id TEXT PRIMARY KEY, val TEXT)")
        raw.commit()
        tr_sql = TraceRecorder("real-sqlite")
        tconn = TracedSQLiteConnection(raw, tr_sql, actor="worker-db")
        tconn.execute("INSERT INTO jobs VALUES (?, ?)", ("j-ok", "secret"), operation_id="op-real-commit")
        tconn.commit()
        tconn.execute("INSERT INTO jobs VALUES (?, ?)", ("j-rb", "secret"), operation_id="op-real-rb")
        tconn.rollback()
        tconn.execute(
            "INSERT INTO jobs VALUES (?, ?)", ("j-un", "secret"), operation_id="op-real-uncommitted"
        )
        tconn.close()

        sql_rep = tr_sql.report()
        self.assertEqual(sql_rep["status"], "pass")
        self.assertTrue(
            all(
                "conn_id" in e["sanitized_attributes"] and "tx_id" in e["sanitized_attributes"]
                for e in sql_rep["events"]
                if e["kind"] in ("DbWrite", "TransactionCommit", "TransactionRollback")
            )
        )
        ops_sql = {o["operation_id"]: o for o in classify_external_operations(sql_rep)}
        self.assertEqual(ops_sql["op-real-commit"]["state"], "persisted")
        self.assertEqual(ops_sql["op-real-rb"]["state"], "rolled_back")
        self.assertEqual(ops_sql["op-real-uncommitted"]["state"], "uncommitted_write")

        # 3. validate_trace rejections: duplicate event_id, truncated tail, out-of-order seq, detached observer
        base = TraceRecorder("val-base")
        base.record("FunctionEnter", actor="main", attributes={"seam": "s"})
        base.record("FunctionExit", actor="main", attributes={"seam": "s"})
        good = base.report()

        dup = json.loads(json.dumps(good))
        dup["events"][1]["event_id"] = dup["events"][0]["event_id"]
        v_dup = validate_trace(dup)
        self.assertEqual(v_dup["status"], "inconclusive")
        self.assertTrue(any("duplicate_event_id" in r for r in v_dup["inconclusive_reasons"]))

        trunc_tail = json.loads(json.dumps(good))
        trunc_tail["events"].pop()
        v_tail = validate_trace(trunc_tail)
        self.assertEqual(v_tail["status"], "inconclusive")
        self.assertTrue(any("truncated_event_tail" in r for r in v_tail["inconclusive_reasons"]))

        ooo = json.loads(json.dumps(good))
        ooo["events"][0]["seq"], ooo["events"][1]["seq"] = 2, 1
        v_ooo = validate_trace(ooo)
        self.assertEqual(v_ooo["status"], "inconclusive")
        self.assertTrue(any("out_of_order_seq" in r for r in v_ooo["inconclusive_reasons"]))

        det = json.loads(json.dumps(good))
        det["observer_attached"] = False
        v_det = validate_trace(det)
        self.assertEqual(v_det["status"], "inconclusive")
        self.assertIn("observer_detached", v_det["inconclusive_reasons"])


class B5RecoveryVerticalSliceTests(unittest.TestCase):
    def test_b5_clean_recovery_all_mutants_db_refusal_finally_and_fresh_reclaim(self):
        rec = _load_mod("recovery", REC_DIR / "recovery.py")
        vr = _load_mod("verify_recovery", REC_DIR / "checks" / "verify_recovery.py")
        mut_timeout_post = _load_mod(
            "recovery_timeout_post_b5", REC_DIR / "mutants" / "recovery_timeout_post.py"
        )

        # Clean R1-R6 & observer liveness & M2 all pass
        for fn in (
            vr.run_r1,
            vr.run_r2,
            vr.run_r3,
            vr.run_r4,
            vr.run_r5,
            vr.run_r6,
            vr.run_observer_liveness,
            vr.run_neg_r1,
            vr.run_neg_r2,
            vr.run_neg_r2_timeout,
            vr.run_m2,
        ):
            res = fn()
            self.assertEqual(res["status"], "pass", (fn.__name__, res))

        # Verify recovery_timeout_post mutant specifically emits POST in PollTimeoutError and is caught
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "mut_to.db"
            store = rec.RecoveryStore(db)
            store.create_job("j-to-mut", status="pending", receipt="rcpt-j-to-mut")
            rem = rec.FakeRemote(fail_next_poll_timeout=True)
            obs = vr.observe_reconcile(
                mut_timeout_post.reconcile_timeout_post, store, rem, "j-to-mut", "w-mut"
            )
            self.assertEqual(obs["outcome"], "timeout_released")
            self.assertEqual(obs["delta_submit_attempts"], 1)
            self.assertEqual(obs["effects_verdict"]["status"], "fail")

            # Worker-B reclaim on fresh connection after commit AND rollback durability
            db2 = Path(tmp) / "reclaim.db"
            s_a = rec.RecoveryStore(db2)
            s_a.create_job("j-reclaim", status="pending", receipt="rcpt-orig")
            rem2 = rec.FakeRemote(fail_next_poll_timeout=True)
            self.assertEqual(rec.reconcile(s_a, rem2, "j-reclaim", "worker-a"), "timeout_released")
            # Rollback an external uncommitted change on another connection: receipt stays intact
            with sqlite3.connect(db2) as conn_rb:
                conn_rb.execute("UPDATE jobs SET receipt = 'bad' WHERE id = 'j-reclaim'")
                conn_rb.rollback()
            s_b = rec.RecoveryStore(db2)
            self.assertEqual(s_b.get_job("j-reclaim")["receipt"], "rcpt-orig")
            self.assertIsNotNone(s_b.claim("j-reclaim", "worker-b"))

            # DB refusal inside finally returns "blocked" without swallowing uncaught exception
            class _FailRelease(rec.RecoveryStore):
                def release_execution(self, job_id, worker_id, lease_version):
                    return False

            db3 = Path(tmp) / "refuse.db"
            s_ref = _FailRelease(db3)
            s_ref.create_job("j-ref", status="pending", receipt=None)
            self.assertEqual(rec.reconcile(s_ref, rec.FakeRemote(), "j-ref", "w1"), "blocked")

            class _BoomStore(_FailRelease):
                def get_job(self, job_id):
                    raise ValueError("uncaught_db_error")

            s_boom = _BoomStore(db3)
            s_boom.create_job("j-boom", status="pending", receipt="r")
            with self.assertRaisesRegex(ValueError, "uncaught_db_error"):
                rec.reconcile(s_boom, rec.FakeRemote(), "j-boom", "w2")

    def test_b5_indraloom_enforce_run_and_missing_observer_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            rec_copy = Path(tmp).resolve() / "recovery"
            shutil.copytree(REC_DIR, rec_copy)
            res = indraloom_run(rec_copy)
            self.assertEqual(res["decision"]["status"], "pass", res["decision"])
            self.assertEqual(res["decision"]["assurance"]["mode"], "enforce")
            self.assertEqual(res["decision"]["assurance"]["status"], "pass")

            # Missing observer / missed fault in check -> CLI returns exit 2 (inconclusive)!
            bad_proj = Path(tmp).resolve() / "missing_obs"
            (bad_proj / "assurance").mkdir(parents=True)
            no_obs_code = (
                "import json, sys; c=json.load(sys.stdin)['check']; "
                "print(json.dumps({'id': c['id'], 'status': 'pass', 'count': 1, 'summary': 'ok', 'details': {'witnesses': []}}))"
            )
            (bad_proj / "indraloom.toml").write_text(
                'version = 2\n[assurance]\nmanifest = "assurance/manifest.json"\nmode = "enforce"\n'
                f'[[checks]]\nid = "chk"\nkind = "plugin"\nargv = {json.dumps([sys.executable, "-c", no_obs_code])}\n',
                encoding="utf-8",
            )
            (bad_proj / "assurance" / "manifest.json").write_text(
                json.dumps(
                    {
                        "schema": "indraloom.assurance.manifest/v2",
                        "requirements": ["REQ-R2"],
                        "invariants": ["INV-R2"],
                        "obligations": [
                            {
                                "id": "O-OBS",
                                "invariant_id": "INV-R2",
                                "method": "fault+observer",
                                "checks": ["chk"],
                                "witnesses": ["observer-active", "reconcile-entered"],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                exit_code = cli_main(["--json", "--root", str(bad_proj), "verify"])
            self.assertEqual(exit_code, 2, out_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
