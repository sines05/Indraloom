"""H06 Traceability & Obligation Binding Coordinator tests across av_fixture and queue_fixture."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

from indraloom.assurance.assess import assess_risk
from indraloom.assurance.compiler import (
    BINDING_PLAN_SCHEMA,
    COMPILED_PLAN_SCHEMA,
    compile_assurance_plan,
    validate_binding_proposal,
)
from indraloom.assurance.coverage import plan_coverage
from indraloom.assurance.evidence_types import (
    OBLIGATION_FAMILIES,
    compile_claim_decomposition,
    trace_claim_graph,
    validate_claim_completeness,
)
from indraloom.assurance.obligations import (
    _negative_control_valid,
    evaluate_obligations,
    load_assurance_manifest,
)
from indraloom.core import run as core_run
from indraloom.handoff import scaffold
from indraloom.mcp import _reply
from indraloom.storage import ExternalArtifactStore, is_store_ref

REPO_ROOT = Path(__file__).resolve().parents[1]
AV_FIXTURE = REPO_ROOT / "examples" / "eval" / "av_fixture"
QUEUE_FIXTURE = REPO_ROOT / "examples" / "eval" / "queue_fixture"


def _mcp_call(root: Path, name: str, arguments: dict | None = None, *, req_id: int = 1) -> dict:
    resp = _reply(
        root,
        {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments or {}},
        },
    )
    assert resp is not None
    return resp


class H06TraceabilityBindingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="indraloom-h06-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name).resolve()

    def test_claim_decomposition_and_missing_complementary_transitions(self) -> None:
        # 1. Incomplete auction claim: "bid" without "close", "winner", or "settlement"
        bad_auc = compile_claim_decomposition("Allow users to place an auction bid")
        self.assertEqual(bad_auc["execution_mode"], "api_only")
        self.assertTrue(bad_auc["incomplete_lifecycle_claims"], bad_auc)
        self.assertTrue(bad_auc["unmapped_intent_components"], bad_auc)
        missing = bad_auc["incomplete_lifecycle_claims"][0]["missing_transitions"]
        for expected_missing in ("close", "winner", "settlement"):
            self.assertIn(expected_missing, missing)
            self.assertIn(expected_missing, bad_auc["unmapped_intent_components"])

        # Independent challenge catches missing transitions even if existing_transitions only covers "bid"
        challenged = validate_claim_completeness(bad_auc, existing_transitions=["bid"])
        self.assertFalse(challenged["complete"])
        self.assertEqual(challenged["status"], "inconclusive")
        self.assertTrue(challenged["incomplete_lifecycle_claims"])
        self.assertIn("close", challenged["unmapped_intent_components"])
        self.assertIn("winner", challenged["unmapped_intent_components"])
        self.assertIn("settlement", challenged["unmapped_intent_components"])

        # Complete auction claim passes completeness
        good_auc = compile_claim_decomposition(
            "Auction bidding lifecycle with bid, reject invalid bids, close, winner selection, and settlement",
            spec={
                "execution_mode": "ui_journey",
                "transitions": ["bid", "reject", "close", "winner", "settlement"],
            },
        )
        self.assertEqual(good_auc["execution_mode"], "ui_journey")
        self.assertEqual(good_auc["incomplete_lifecycle_claims"], [])
        self.assertEqual(good_auc["unmapped_intent_components"], [])
        self.assertTrue(good_auc["completeness"]["complete"])

        # 2. Domain-neutrality: queue_fixture manifest requirements pass; incomplete queue claim fails
        q_manifest = json.loads((QUEUE_FIXTURE / "assurance" / "manifest.json").read_text(encoding="utf-8"))
        good_queue = compile_claim_decomposition(
            "Bounded reservation queue engine",
            spec=q_manifest,
        )
        self.assertEqual(good_queue["execution_mode"], "api_only")
        self.assertEqual(good_queue["incomplete_lifecycle_claims"], [], good_queue)
        self.assertEqual(good_queue["unmapped_intent_components"], [], good_queue)

        bad_queue = compile_claim_decomposition("Support reservation queue enqueue only")
        self.assertTrue(bad_queue["incomplete_lifecycle_claims"], bad_queue)
        for tr in ("reject_full", "cancel", "expire", "replay"):
            self.assertIn(tr, bad_queue["incomplete_lifecycle_claims"][0]["missing_transitions"])

        # 3. Readonly demo mode detection
        ro = compile_claim_decomposition("Provide a read-only demo preview of ledger entries")
        self.assertEqual(ro["execution_mode"], "demo_readonly")
        self.assertIn("no_state_mutation", ro["claims"][0]["observables"])

    def test_structured_source_refs_and_binding_plan_with_anti_bypass_and_external_scaffold(self) -> None:
        # 1. assess_risk preserves exact file:line:symbol source_refs for unresolved calls and AST findings
        proj = self.base / "refs_proj"
        proj.mkdir()
        (proj / "worker.py").write_text(
            "import requests\n\n"
            "def dispatch(client, url):\n"
            "    try:\n"
            "        requests.post(url)\n"
            "    except Exception:\n"
            "        client.notify(url)\n",
            encoding="utf-8",
        )
        risk = assess_risk(proj, changed=["worker.py"])
        by_id = {o["id"]: o for o in risk["obligations"]}
        self.assertIn("OBL-RESOLVE-UNRESOLVED", by_id)
        unres_refs = by_id["OBL-RESOLVE-UNRESOLVED"]["source_refs"]
        self.assertTrue(unres_refs)
        self.assertTrue(
            any(
                r["path"] == "worker.py" and r["symbol"].endswith("dispatch") and r["start_line"] == 7
                for r in unres_refs
            ),
            unres_refs,
        )
        self.assertTrue(any(r["ref"].startswith("worker.py:7:") for r in unres_refs), unres_refs)
        self.assertIn("OBL-EFFECT-SAFETY", by_id)
        self.assertTrue(
            any(
                r["path"] == "worker.py" and r["start_line"] == 5
                for r in by_id["OBL-EFFECT-SAFETY"]["source_refs"]
            )
        )

        # 2. compile_assurance_plan emits binding_plan (indraloom.binding_plan/v1) + work items + toy rejection
        (proj / "assurance").mkdir()
        (proj / "assurance" / "manifest.json").write_text(
            json.dumps(
                {
                    "schema": "indraloom.assurance.manifest/v2",
                    "requirements": ["REQ-1"],
                    "invariants": ["INV-1"],
                    "obligations": [
                        {
                            "id": "O-PARTIAL",
                            "invariant_id": "INV-1",
                            "requirement_id": "REQ-1",
                            "method": "calibration",
                            "scope": "selected",
                            "checks": ["cal_ok"],
                            "negative_controls": [],
                            "critical": True,
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        (proj / "indraloom.toml").write_text(
            "version = 2\n"
            "[assurance]\n"
            'manifest = "assurance/manifest.json"\n'
            'mode = "enforce"\n'
            "[[checks]]\n"
            'id = "toy_print"\nkind = "command"\n'
            f"argv = {json.dumps([sys.executable, '-c', 'print(1)'])}\n"
            "[[checks]]\n"
            'id = "cal_ok"\nkind = "calibration"\n'
            f"argv = {json.dumps([sys.executable, '-c', 'pass'])}\n"
            'positive = "good.txt"\nnegative = "bad.txt"\nfingerprint = "DEFECT"\n'
            "[[checks]]\n"
            'id = "real_prop"\nkind = "property"\n'
            'driver = "drv.py"\nseed = 1\ncases = 2\ndomains = {x = [1, 2]}\n',
            encoding="utf-8",
        )

        # Toy print-number command rejected from candidate_checks; missing checker emits write_checker work item;
        # missing negative_controls emits gap_missing_control; missing formal tool emits gap_missing_tool;
        # partial scope on critical obligation emits gap_scope_mismatch.
        (proj / "spec.tla").write_text("---- MODULE spec ----\n====\n", encoding="utf-8")
        with patch("indraloom.assurance.compiler._formal_tool_available", return_value=False):
            compiled = compile_assurance_plan(proj)
        self.assertEqual(compiled["schema"], COMPILED_PLAN_SCHEMA)
        bp = compiled["binding_plan"]
        self.assertEqual(bp["schema"], BINDING_PLAN_SCHEMA)
        self.assertTrue(bp["policy_separation_enforced"])
        self.assertIn({"id": "toy_print", "reason": "toy_command_rejected"}, bp["rejected_candidate_checks"])

        entries = {e["obligation_id"]: e for e in bp["entries"]}
        self.assertEqual(entries["O-PARTIAL"]["status"], "gap_missing_control")
        self.assertEqual(entries["OBL-LOGIC-CORE"]["status"], "gap_missing_checker")
        self.assertNotIn("toy_print", entries["OBL-LOGIC-CORE"]["candidate_checks"])
        self.assertIn("real_prop", entries["OBL-LOGIC-CORE"]["candidate_checks"])
        self.assertEqual(entries["OBL-LOGIC-CORE"]["work_item"]["action"], "write_checker")
        self.assertTrue(
            any(
                w["action"] == "write_checker" and w["obligation_id"] == "OBL-LOGIC-CORE"
                for w in bp["work_items"]
            )
        )
        self.assertEqual(entries["OBL-TLC-MODEL"]["status"], "gap_missing_tool")

        # Partial scope mismatch
        compiled_partial = compile_assurance_plan(proj, changed=["worker.py"])
        p_entries = {e["obligation_id"]: e for e in compiled_partial["binding_plan"]["entries"]}
        self.assertEqual(p_entries["O-PARTIAL"]["status"], "gap_scope_mismatch")

        # 3. Anti-bypass rules: block auto-covers, method downgrade, toy commands, agent self-approval, and keep proposed separate
        with self.assertRaisesRegex(ValueError, "auto_adding_covers_forbidden"):
            compile_assurance_plan(proj, agent_requests=[{"id": "O-NEW", "covers": ["OBL-LOGIC-CORE"]}])
        with self.assertRaisesRegex(ValueError, "method_downgrade_forbidden"):
            compile_assurance_plan(proj, agent_requests=[{"id": "OBL-LOGIC-CORE", "method": "command"}])
        with self.assertRaisesRegex(ValueError, "agent_self_approval_forbidden"):
            validate_binding_proposal(
                {"actor": "agent", "approved": True, "author": "alice", "reviewer": "alice"},
                effective_plan=compiled,
            )
        with self.assertRaisesRegex(ValueError, "toy_command_evidence_forbidden"):
            validate_binding_proposal(
                {"checks": [{"id": "t", "kind": "command", "argv": [sys.executable, "-c", "print(42)"]}]},
                effective_plan=compiled,
            )

        # Valid proposed_policy remains strictly separate from effective_policy
        with_prop = compile_assurance_plan(
            proj,
            proposed_policy={
                "actor": "agent",
                "obligations": [{"id": "O-PROP-EXTRA", "method": "property"}],
            },
        )
        self.assertFalse(with_prop["proposed_policy"]["applied"])
        self.assertTrue(with_prop["proposed_policy"]["requires_independent_approval"])
        self.assertNotIn("O-PROP-EXTRA", [o["id"] for o in with_prop["obligations"]])

        # 4. External-store scaffold -> explicit export_consent
        ext_home = self.base / "ext_home"
        ext_repo = self.base / "ext_scaffold_repo"
        ext_repo.mkdir()
        (ext_repo / "app.py").write_text("x = 1\n", encoding="utf-8")
        with patch.dict(
            os.environ,
            {"INDRALOOM_HOME": str(ext_home), "INDRALOOM_STORAGE_MODE": "external"},
        ):
            draft_res = scaffold(
                ext_repo,
                "testing.strategy",
                Path("briefs/check_plan.md"),
                external_draft=True,
                export_consent=False,
                task_id="tsk-h06",
            )
            self.assertTrue(is_store_ref(draft_res["ref"]), draft_res)
            self.assertFalse(draft_res["exported"])
            self.assertFalse((ext_repo / "briefs" / "check_plan.md").exists())
            blob_path, _ = ExternalArtifactStore(ext_repo).resolve(
                draft_res["ref"], expected_task_id="tsk-h06"
            )
            self.assertIn("Draft", blob_path.read_text(encoding="utf-8"))

            # Direct checkout write without export_consent in external mode fails
            with self.assertRaisesRegex(ValueError, "export_consent=True"):
                scaffold(ext_repo, "testing.strategy", Path("briefs/check_plan.md"), external_draft=False)

            # With explicit export_consent=True, writes to project checkout
            exp_res = scaffold(
                ext_repo,
                "testing.strategy",
                Path("briefs/check_plan.md"),
                external_draft=True,
                export_consent=True,
                task_id="tsk-h06",
            )
            self.assertTrue(exp_res["exported"])
            self.assertTrue((ext_repo / "briefs" / "check_plan.md").is_file())

    def test_unified_evaluator_families_and_negative_control_rejects_crashes(self) -> None:
        self.assertEqual(
            set(OBLIGATION_FAMILIES.keys()),
            {
                "OBL-EFFECT-SAFETY",
                "OBL-ESCALATE-FULL-REVIEW",
                "OBL-IDEMPOTENCY-FAULT",
                "OBL-LOGIC-CORE",
                "OBL-POLICY-DOC",
                "OBL-RESOLVE-UNRESOLVED",
                "OBL-UI-JOURNEY",
                "OBL-VERIFIER-CHALLENGE",
            },
        )

        # Reject SyntaxError / ImportError / ModuleNotFoundError / setup crash as a killed mutant!
        for crash_ev in (
            {
                "id": "neg_syn",
                "kind": "python_mutation",
                "plan": "pd",
                "status": "pass",
                "count": 1,
                "summary": "SyntaxError: invalid syntax",
                "details": {"error_type": "SyntaxError", "killed": 1},
            },
            {
                "id": "neg_imp",
                "kind": "calibration",
                "plan": "pd",
                "status": "pass",
                "count": 1,
                "summary": "ImportError: cannot import name foo",
                "details": {"import_error": True},
            },
            {
                "id": "neg_mod",
                "kind": "plugin",
                "plan": "pd",
                "status": "pass",
                "count": 1,
                "summary": "killed",
                "details": {
                    "evidence_type": "mutation",
                    "killed": 1,
                    "traceback": "ModuleNotFoundError: No module named 'missing_dep'",
                },
            },
            {
                "id": "neg_setup",
                "kind": "plugin",
                "plan": "pd",
                "status": "pass",
                "count": 1,
                "summary": "killed",
                "details": {"evidence_type": "calibration", "setup_crash": True, "matched": True},
            },
        ):
            ok, reason = _negative_control_valid(crash_ev, require_mutant_evidence=True)
            self.assertFalse(ok, crash_ev)
            self.assertIn("infra_crash", str(reason))

        # Valid oracle assertion failure with matching defect class passes
        good_neg = {
            "id": "neg_real",
            "kind": "python_mutation",
            "plan": "pd",
            "status": "pass",
            "count": 1,
            "summary": "1 killed, 0 survived, 0 errors",
            "details": {
                "killed": 1,
                "survived": 0,
                "errors": 0,
                "expected_defect_class": "invariant_violation",
                "observed_defect_class": "invariant_violation",
                "observed_fingerprint": "AssertionError: ledger imbalance",
            },
        }
        self.assertEqual(_negative_control_valid(good_neg, require_mutant_evidence=True), (True, None))

        # Unified evaluate_obligations + M2 coverage integration
        cov_plan = plan_coverage(
            invariants=[{"id": "INV-1", "revision": 1}],
            transitions=["enqueue"],
            faults=None,
            observer_specs=["obs"],
        )
        cfg = {
            "mode": "enforce",
            "requirements": ["REQ-1"],
            "invariants": ["INV-1"],
            "obligations": [
                {
                    "id": "OBL-LOGIC-CORE",
                    "invariant_id": "INV-1",
                    "requirement_id": "REQ-1",
                    "method": "examples+property+mutation",
                    "checks": ["c_prop", "c_mut"],
                    "negative_controls": ["neg_imp"],
                    "witnesses": [],
                    "coverage_plan": cov_plan,
                    "coverage_observations": [
                        {
                            "transition": "enqueue",
                            "fault": "no_fault",
                            "observer": "obs",
                            "observer_active": True,
                        }
                    ],
                }
            ],
        }
        ev = {
            "c_prop": {"id": "c_prop", "kind": "property", "plan": "pd", "status": "pass", "count": 2},
            "c_mut": {"id": "c_mut", "kind": "python_mutation", "plan": "pd", "status": "pass", "count": 1},
            "neg_imp": {
                "id": "neg_imp",
                "kind": "calibration",
                "plan": "pd",
                "status": "pass",
                "count": 1,
                "summary": "ImportError: bad import",
                "details": {"error_type": "ImportError"},
            },
        }
        res_bad = evaluate_obligations(cfg, ev, plan_digest="pd", scope="full")
        self.assertEqual(res_bad["status"], "inconclusive")
        self.assertTrue(any("negative_control_infra_crash:ImportError" in r for r in res_bad["reason_codes"]))

        # Replace crashing negative control with valid defect-killed negative control -> pass!
        cfg["obligations"][0]["negative_controls"] = ["neg_real"]
        ev["neg_real"] = good_neg
        res_ok = evaluate_obligations(cfg, ev, plan_digest="pd", scope="full")
        self.assertEqual(res_ok["status"], "pass", res_ok)
        self.assertIn("guidance", res_ok["obligations"][0])
        self.assertEqual(res_ok["obligations"][0]["coverage_summary"]["gate_status"], "pass")

    def test_bidirectional_trace_and_readonly_mcp_on_av_and_queue_fixtures(self) -> None:
        # --- Fixture A: examples/eval/queue_fixture ---
        q_dir = self.base / "queue_fixture"
        shutil.copytree(QUEUE_FIXTURE, q_dir)

        manifest_data = load_assurance_manifest(q_dir, "assurance/manifest.json")
        self.assertEqual(manifest_data["requirements"], ["REQ-QUEUE-CAP"])

        with patch("subprocess.Popen", side_effect=AssertionError("MCP must not spawn Popen")):
            mcp_obl_q = _mcp_call(q_dir, "obligations")
            self.assertFalse(mcp_obl_q["result"]["isError"], mcp_obl_q)
            obl_q_data = json.loads(mcp_obl_q["result"]["content"][0]["text"])
            self.assertTrue(obl_q_data["read_only"])
            self.assertEqual(obl_q_data["binding_plan"]["schema"], BINDING_PLAN_SCHEMA)
            self.assertEqual(obl_q_data["evaluation_summary"]["status"], "not_run")

            mcp_exp_q = _mcp_call(q_dir, "explain", {"id": "OBL-LOGIC-CORE"})
            self.assertFalse(mcp_exp_q["result"]["isError"], mcp_exp_q)
            exp_q_data = json.loads(mcp_exp_q["result"]["content"][0]["text"])
            self.assertTrue(exp_q_data["read_only"])
            self.assertIn("claim_trace", exp_q_data)
            self.assertIn("binding_entries", exp_q_data)

            mcp_int_q = _mcp_call(q_dir, "integration_status")
            self.assertFalse(mcp_int_q["result"]["isError"], mcp_int_q)
            int_q_data = json.loads(mcp_int_q["result"]["content"][0]["text"])
            self.assertTrue(int_q_data["read_only"])
            self.assertFalse(int_q_data["host_cli_probed"])

        # Run core_run on queue_fixture and trace bidirectionally across all layers + diagnostic views
        q_rep = core_run(q_dir)
        q_cov_plan = plan_coverage(
            invariants=[{"id": "INV-QUEUE-CAP", "revision": 1}, {"id": "INV-QUEUE-EXPIRY", "revision": 1}],
            transitions=["enqueue", "cancel", "expire", "replay", "reject_full"],
            faults=None,
            observer_specs=["queue_obs"],
        )
        q_decomp = compile_claim_decomposition(
            "Bounded reservation queue",
            spec=json.loads((q_dir / "assurance" / "manifest.json").read_text(encoding="utf-8")),
        )
        # Add stale evidence + partial scope + orphaned test + unmapped invariant to test all 4 views
        q_rep_aug = json.loads(json.dumps(q_rep))
        q_rep_aug["plan"]["scope"] = "selected"
        q_rep_aug["plan"]["checks"].append(
            {"id": "orphan_chk", "kind": "command", "min_count": 1, "needs": []}
        )
        q_rep_aug["evidence"].append(
            {"id": "stale_ev", "kind": "command", "plan": "old-digest", "status": "pass", "count": 1}
        )
        tr_q = trace_claim_graph(
            q_rep_aug,
            "unit",
            intent=q_decomp,
            decisions=[{"decision_id": "DEC-1", "affected_requirements": ["REQ-QUEUE-CAP"]}],
            coverage_plan=q_cov_plan,
            binding_plan=obl_q_data["binding_plan"],
        )
        self.assertIn("REQ-QUEUE-CAP", tr_q["requirements"])
        self.assertIn("INV-QUEUE-CAP", tr_q["invariants"])
        self.assertIn("DEC-1", tr_q["layers"]["decisions"])
        self.assertTrue(tr_q["layers"]["intents"])
        self.assertTrue(tr_q["layers"]["transitions"])
        self.assertTrue(tr_q["layers"]["coverage_cells"])
        self.assertTrue(tr_q["layers"]["code"])
        self.assertIn("unit", tr_q["layers"]["tests"])
        self.assertTrue(tr_q["layers"]["evidence"])
        self.assertTrue(tr_q["layers"]["verdicts"])
        # Diagnostic views
        self.assertTrue(any(u["id"] == "INV-QUEUE-EXPIRY" for u in tr_q["unmapped"]), tr_q["unmapped"])
        self.assertTrue(any(o["id"] == "orphan_chk" for o in tr_q["orphaned"]), tr_q["orphaned"])
        self.assertTrue(any(s["id"] == "stale_ev" for s in tr_q["stale"]), tr_q["stale"])
        self.assertTrue(tr_q["scope_mismatch"], tr_q["scope_mismatch"])

        # --- Fixture B: examples/eval/av_fixture (unconfigured source fixture -> advisory assessed mode) ---
        av_dir = self.base / "av_fixture"
        shutil.copytree(AV_FIXTURE, av_dir)

        with patch("subprocess.Popen", side_effect=AssertionError("MCP must not spawn Popen")):
            mcp_obl_av = _mcp_call(av_dir, "obligations")
            self.assertFalse(mcp_obl_av["result"]["isError"], mcp_obl_av)
            obl_av_data = json.loads(mcp_obl_av["result"]["content"][0]["text"])
            self.assertTrue(obl_av_data["read_only"])
            self.assertEqual(obl_av_data["source"], "assessed")
            self.assertEqual(obl_av_data["binding_plan"]["schema"], BINDING_PLAN_SCHEMA)
            av_obs = {o["id"]: o for o in obl_av_data["obligations"]}
            self.assertIn("OBL-LOGIC-CORE", av_obs)
            self.assertIn("OBL-EFFECT-SAFETY", av_obs)

            mcp_exp_av = _mcp_call(av_dir, "explain", {"id": "OBL-EFFECT-SAFETY"})
            self.assertFalse(mcp_exp_av["result"]["isError"], mcp_exp_av)
            exp_av_data = json.loads(mcp_exp_av["result"]["content"][0]["text"])
            self.assertTrue(exp_av_data["read_only"])
            self.assertIn("claim_trace", exp_av_data)
            self.assertTrue(exp_av_data["binding_entries"])

            mcp_int_av = _mcp_call(av_dir, "integration_status")
            self.assertFalse(mcp_int_av["result"]["isError"], mcp_int_av)
            int_av_data = json.loads(mcp_int_av["result"]["content"][0]["text"])
            self.assertTrue(int_av_data["read_only"])
            self.assertFalse(int_av_data["host_cli_probed"])


if __name__ == "__main__":
    unittest.main()
