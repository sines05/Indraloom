"""Comprehensive tests for v2.2.1 M3 Trusted Build Provenance and B4 Proof-Pinned Lean Alignment."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from indraloom.assurance.alignment import run_alignment, run_proof_pinned_alignment
from indraloom.assurance.provenance import (
    BUILD_PROVENANCE_SCHEMA,
    INTOTO_STATEMENT_TYPE,
    LOCAL_HMAC_TRUST_MODEL,
    build_and_attest,
    canonical_digest,
    digest_proof_receipt,
    export_intoto_statement,
    resolve_source_closure,
    verify_build,
)
from indraloom.formal import build_lean_proof_receipt, verify_lean_proof_receipt

ROOT = Path(__file__).resolve().parents[1]
BUDGET_SRC = ROOT / "examples/assurance/budget"
PORTS_SRC = ROOT / "examples/assurance/ports"

EXPECTED_THEOREMS_V221 = {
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
    "Budget.step_preserves": (
        "theorem Budget.step_preserves (s : State) (act : Action) (h : ValidState s) : "
        "ValidState (step s act).1"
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
    "Budget.reserve_iff_eligible": (
        "theorem Budget.reserve_iff_eligible (s : State) (amount : Nat) : "
        "(step s (.reserve amount)).snd = true ↔ amount > 0 ∧ s.used + s.reserved + amount ≤ s.limit"
    ),
    "Budget.commit_iff_eligible": (
        "theorem Budget.commit_iff_eligible (s : State) (amount : Nat) : "
        "(step s (.commit amount)).snd = true ↔ amount > 0 ∧ amount ≤ s.reserved"
    ),
    "Budget.release_iff_eligible": (
        "theorem Budget.release_iff_eligible (s : State) (amount : Nat) : "
        "(step s (.release amount)).snd = true ↔ amount > 0 ∧ amount ≤ s.reserved"
    ),
    "Budget.reject_preserves_state": (
        "theorem Budget.reject_preserves_state (s : State) (act : Action) : "
        "(step s act).snd = false → (step s act).1 = s"
    ),
}

TAXONOMY = {
    "non-negative": "INVALID_AMOUNT",
    "Unsupported budget op": "UNSUPPORTED_OP",
    "unsupported op": "UNSUPPORTED_OP",
    "Idempotency conflict": "IDEMPOTENCY_CONFLICT",
    "idempotency conflict": "IDEMPOTENCY_CONFLICT",
}


def _find_lean_tool(name: str) -> str:
    found = shutil.which(name)
    if found:
        return found
    elan = Path.home() / ".elan" / "bin" / name
    assert elan.is_file(), f"Required Lean tool {name!r} not found in PATH or ~/.elan/bin"
    return str(elan)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class V221M3B4Tests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name).resolve()
        self.key_env = "INDRALOOM_TEST_M3_SIGNING_KEY"
        self.alt_key_env = "INDRALOOM_TEST_M3_WRONG_KEY"
        self.env_patch = patch.dict(
            os.environ,
            {
                self.key_env: "m3-trusted-hmac-secret-0123456789",
                self.alt_key_env: "m3-wrong-hmac-secret-9999999999",
            },
        )
        self.env_patch.start()
        self.addCleanup(self.env_patch.stop)

        self.lean_bin = _find_lean_tool("lean")
        self.lake_bin = _find_lean_tool("lake")

    def _build_lean_bundle(
        self,
        work: Path,
        *,
        theorems: dict[str, str] | None = None,
        oracle_digest: str = "oracle-v1",
        projection: dict | None = None,
        commit: str = "deadbeef01",
    ) -> dict:
        model_files = [
            "budget/model/lean-toolchain",
            "budget/model/Budget.lean",
            "budget/model/Main.lean",
            "budget/model/lakefile.lean",
        ]
        receipt = build_lean_proof_receipt(
            work,
            toolchain_file="budget/model/lean-toolchain",
            expected_toolchain="leanprover/lean4:v4.16.0",
            module_files=model_files[1:],
            primary_module="budget/model/Budget.lean",
            expected_theorems=theorems or EXPECTED_THEOREMS_V221,
            executable=self.lean_bin,
        )
        self.assertEqual(receipt["status"], "pass", receipt)

        adapter_rel = "budget/lean_ref_driver.py"
        adapter_sha = _sha256(work / adapter_rel)
        proj = projection or {"state_fields": ["limit", "used", "reserved"]}
        bin_out = work / "bundle"
        att = build_and_attest(
            {
                "root": work,
                "sources": model_files,
            },
            {
                "kind": "lean_lake",
                "workdir": "budget/model",
                "command": [self.lake_bin, "build"],
                "tool": self.lake_bin,
                "lean_executable": self.lean_bin,
                "expected_tool_version": "4.16.0",
                "products": [{"path": "budget/model/.lake/build/bin/budget_ref", "role": "executable"}],
                "proof_receipt": receipt,
                "adapter_rel": adapter_rel,
                "adapter_digest": adapter_sha,
                "oracle_digest": oracle_digest,
                "projection_digest": canonical_digest(proj),
                "taxonomy_digest": canonical_digest(TAXONOMY),
                "generator_digest": "gen-v1",
                "context_digest": "ctx-v1",
                "commit": commit,
            },
            {
                "issuer": "indraloom.local_builder",
                "key_env": self.key_env,
            },
            output_dir=bin_out,
        )
        self.assertEqual(att["status"], "pass", att)
        return {
            "receipt": receipt,
            "attestation": att,
            "statement": att["statement"],
            "bin_rel": "bundle/budget_ref",
            "bin_path": bin_out / "budget_ref",
            "bin_sha": _sha256(bin_out / "budget_ref"),
            "adapter_rel": adapter_rel,
            "adapter_sha": adapter_sha,
            "model_files": model_files,
            "projection": proj,
            "oracle_digest": oracle_digest,
        }

    def test_live_lean_b4_red_to_green_matrix_and_protocol_unicode_spaces(self):
        # 1. Model A / Binary A: clean Budget.lean + live lake build + M3 attestation -> PASS
        work_a = self.tmp / "model_a"
        shutil.copytree(BUDGET_SRC, work_a / "budget")
        bundle_a = self._build_lean_bundle(work_a)

        # Ensure source repo examples/assurance/budget/model/.lake was NEVER created
        self.assertFalse((BUDGET_SRC / "model" / ".lake").exists())
        self.assertFalse((work_a / "budget" / "model" / ".lake").exists())

        trust_root = {
            "key_env": self.key_env,
            "allowed_issuers": ["indraloom.local_builder"],
            "max_age_seconds": 3600,
        }
        cases_protocol = [
            {
                "case_id": "op-id-spaces-and-unicode",
                "seed": 7,
                "initial": {"limit": 100, "used": 10, "reserved": 0},
                "actions": [
                    {"id": "step-1", "operation_id": "order 1", "op": "reserve", "amount": 25},
                    {"id": "step-2", "operation_id": "order 1", "op": "reserve", "amount": 25},
                    {"id": "step-3", "operation_id": "order 1", "op": "reserve", "amount": 30},
                    {"id": "step-4", "operation_id": 'op-α-🚀 "quote"', "op": "commit", "amount": 10},
                    {"id": "step-5", "operation_id": 'op-α-🚀 "quote"', "op": "commit", "amount": 10},
                    {"id": "step-6", "operation_id": 'op-α-🚀 "quote"', "op": "release", "amount": 10},
                ],
            }
        ]
        res_a = run_proof_pinned_alignment(
            work_a,
            work_a / "out_a",
            proof_receipt=bundle_a["receipt"],
            expected_toolchain="leanprover/lean4:v4.16.0",
            model_files=bundle_a["model_files"],
            reference_argv=[sys.executable, str(work_a / bundle_a["adapter_rel"])],
            reference_binary_rel=bundle_a["bin_rel"],
            expected_binary_sha256=bundle_a["bin_sha"],
            reference_adapter_rel=bundle_a["adapter_rel"],
            expected_adapter_sha256=bundle_a["adapter_sha"],
            candidate_argv=[sys.executable, str(work_a / "budget/candidate_driver.py")],
            cases=cases_protocol,
            oracle_digest_fn=lambda: bundle_a["oracle_digest"],
            expected_oracle_digest=bundle_a["oracle_digest"],
            projection=bundle_a["projection"],
            error_taxonomy=TAXONOMY,
            require_certified_receipt=True,
            build_statement=bundle_a["statement"],
            trust_root=trust_root,
            require_provenance=True,
        )
        self.assertEqual(res_a["status"], "pass", res_a)
        self.assertTrue(res_a["build_provenance_verified"])
        self.assertEqual(res_a["provenance_trust_model"], LOCAL_HMAC_TRUST_MODEL)
        self.assertEqual(res_a["cases_compared"], 1)

        # Also verify independent reference_driver.py matches candidate_driver.py on spaces & Unicode
        ref_py_res = run_alignment(
            work_a,
            work_a / "out_ref_py",
            reference=[sys.executable, str(work_a / "budget/reference_driver.py")],
            candidate=[sys.executable, str(work_a / "budget/candidate_driver.py")],
            cases=cases_protocol,
            projection={"obs_fields": ["operation_id"], "state_fields": ["limit", "used", "reserved"]},
            error_taxonomy=TAXONOMY,
        )
        self.assertEqual(ref_py_res["status"], "pass", ref_py_res)

        # 2. Model B (amount > 1 guard in Lean) -> build Proof B and Binary B
        work_b = self.tmp / "model_b"
        shutil.copytree(BUDGET_SRC, work_b / "budget")
        lean_b = work_b / "budget/model/Budget.lean"
        b_src = lean_b.read_text(encoding="utf-8")
        b_src = b_src.replace(
            "if amount > 0 ∧ s.used + s.reserved + amount ≤ s.limit then",
            "if amount > 1 ∧ s.used + s.reserved + amount ≤ s.limit then",
        )
        b_src = b_src.replace(
            "by_cases hg : amount > 0 ∧ s.used + s.reserved + amount ≤ s.limit",
            "by_cases hg : amount > 1 ∧ s.used + s.reserved + amount ≤ s.limit",
        )
        b_src = b_src.replace(
            "(step s (.reserve amount)).snd = true ↔ amount > 0 ∧ s.used + s.reserved + amount ≤ s.limit",
            "(step s (.reserve amount)).snd = true ↔ amount > 1 ∧ s.used + s.reserved + amount ≤ s.limit",
        )
        lean_b.write_text(b_src, encoding="utf-8")
        theorems_b = dict(EXPECTED_THEOREMS_V221)
        theorems_b["Budget.reserve_iff_eligible"] = (
            "theorem Budget.reserve_iff_eligible (s : State) (amount : Nat) : "
            "(step s (.reserve amount)).snd = true ↔ amount > 1 ∧ s.used + s.reserved + amount ≤ s.limit"
        )
        bundle_b = self._build_lean_bundle(work_b, theorems=theorems_b)

        # 3. RED: Proof B paired with Binary A (even with valid SHA of Binary A and valid Proof B!)
        # Copy Binary A into work_b/bundle/binary_a so reference_binary_rel is inside work_b
        shutil.copy2(bundle_a["bin_path"], work_b / "bundle/binary_a")
        cand_sentinel = work_b / "cand_should_not_run.py"
        marker_file = work_b / "cand_was_executed.txt"
        cand_sentinel.write_text(
            f"from pathlib import Path\nPath({str(marker_file)!r}).write_text('ran')\n",
            encoding="utf-8",
        )
        # Case 3a: Proof B + Model B on disk + Binary A + build_statement A -> blocked BEFORE any case!
        blocked_b_on_a_stmt_a = run_proof_pinned_alignment(
            work_b,
            work_b / "out_red_stmt_a",
            proof_receipt=bundle_b["receipt"],
            expected_toolchain="leanprover/lean4:v4.16.0",
            model_files=bundle_b["model_files"],
            reference_argv=[sys.executable, str(work_b / bundle_b["adapter_rel"])],
            reference_binary_rel="bundle/binary_a",
            expected_binary_sha256=bundle_a["bin_sha"],
            reference_adapter_rel=bundle_b["adapter_rel"],
            expected_adapter_sha256=bundle_b["adapter_sha"],
            candidate_argv=[sys.executable, str(cand_sentinel)],
            cases=cases_protocol,
            oracle_digest_fn=lambda: bundle_a["oracle_digest"],
            expected_oracle_digest=bundle_a["oracle_digest"],
            projection=bundle_b["projection"],
            error_taxonomy=TAXONOMY,
            require_certified_receipt=True,
            build_statement=bundle_a["statement"],
            trust_root=trust_root,
            require_provenance=True,
        )
        self.assertEqual(blocked_b_on_a_stmt_a["status"], "fail", blocked_b_on_a_stmt_a)
        self.assertEqual(blocked_b_on_a_stmt_a["reason"], "build_provenance_mismatch")
        self.assertEqual(blocked_b_on_a_stmt_a["cases_compared"], 0)
        self.assertFalse(marker_file.exists())

        # Case 3b: Proof B + Model B on disk + Binary A + build_statement B -> blocked BEFORE any case!
        blocked_b_on_a_stmt_b = run_proof_pinned_alignment(
            work_b,
            work_b / "out_red_stmt_b",
            proof_receipt=bundle_b["receipt"],
            expected_toolchain="leanprover/lean4:v4.16.0",
            model_files=bundle_b["model_files"],
            reference_argv=[sys.executable, str(work_b / bundle_b["adapter_rel"])],
            reference_binary_rel="bundle/binary_a",
            expected_binary_sha256=bundle_a["bin_sha"],
            reference_adapter_rel=bundle_b["adapter_rel"],
            expected_adapter_sha256=bundle_b["adapter_sha"],
            candidate_argv=[sys.executable, str(cand_sentinel)],
            cases=cases_protocol,
            oracle_digest_fn=lambda: bundle_b["oracle_digest"],
            expected_oracle_digest=bundle_b["oracle_digest"],
            projection=bundle_b["projection"],
            error_taxonomy=TAXONOMY,
            require_certified_receipt=True,
            build_statement=bundle_b["statement"],
            trust_root=trust_root,
            require_provenance=True,
        )
        self.assertEqual(blocked_b_on_a_stmt_b["status"], "fail", blocked_b_on_a_stmt_b)
        self.assertEqual(blocked_b_on_a_stmt_b["reason"], "build_provenance_mismatch")
        self.assertEqual(blocked_b_on_a_stmt_b["cases_compared"], 0)
        self.assertFalse(marker_file.exists())

        # 4. GREEN-catch: Model B / Binary B runs and detects divergence vs valid Python candidate on (limit=1, reserve(1))
        div_case = [
            {
                "case_id": "reserve-1-boundary",
                "seed": 7,
                "initial": {"limit": 1, "used": 0, "reserved": 0},
                "actions": [{"id": "r1", "operation_id": "order 1", "op": "reserve", "amount": 1}],
            }
        ]
        res_b = run_proof_pinned_alignment(
            work_b,
            work_b / "out_b",
            proof_receipt=bundle_b["receipt"],
            expected_toolchain="leanprover/lean4:v4.16.0",
            model_files=bundle_b["model_files"],
            reference_argv=[sys.executable, str(work_b / bundle_b["adapter_rel"])],
            reference_binary_rel=bundle_b["bin_rel"],
            expected_binary_sha256=bundle_b["bin_sha"],
            reference_adapter_rel=bundle_b["adapter_rel"],
            expected_adapter_sha256=bundle_b["adapter_sha"],
            candidate_argv=[sys.executable, str(work_b / "budget/candidate_driver.py")],
            cases=div_case,
            oracle_digest_fn=lambda: bundle_b["oracle_digest"],
            expected_oracle_digest=bundle_b["oracle_digest"],
            projection=bundle_b["projection"],
            error_taxonomy=TAXONOMY,
            require_certified_receipt=True,
            build_statement=bundle_b["statement"],
            trust_root=trust_root,
            require_provenance=True,
        )
        self.assertEqual(res_b["status"], "fail", res_b)
        self.assertEqual(res_b["cases_compared"], 1)
        self.assertEqual(res_b["first_failure"]["first_divergence"]["path"], "observations[0].accepted")
        self.assertIs(res_b["first_failure"]["first_divergence"]["expected"], False)
        self.assertIs(res_b["first_failure"]["first_divergence"]["actual"], True)

    def test_m3_provenance_tamper_matrix_and_saved_bundle_after_workspace_deletion(self):
        # Multi-module Lean snapshot with secondary import (Helper.lean)
        proj = self.tmp / "multi_lean"
        shutil.copytree(BUDGET_SRC / "model", proj / "model")
        (proj / "model/Helper.lean").write_text("def helperTag : Nat := 1\n", encoding="utf-8")
        lake_txt = (proj / "model/lakefile.lean").read_text(encoding="utf-8")
        (proj / "model/lakefile.lean").write_text(
            lake_txt + "\nlean_lib Helper where\n  roots := #[`Helper]\n",
            encoding="utf-8",
        )
        main_txt = (proj / "model/Main.lean").read_text(encoding="utf-8")
        (proj / "model/Main.lean").write_text("import Helper\n" + main_txt, encoding="utf-8")

        # Verify resolve_source_closure automatically resolves secondary import Helper.lean
        _, resolved_closure = resolve_source_closure(
            {
                "root": proj,
                "sources": [
                    "model/lean-toolchain",
                    "model/Budget.lean",
                    "model/Main.lean",
                    "model/lakefile.lean",
                ],
            }
        )
        self.assertIn("model/Helper.lean", resolved_closure["files"])

        receipt = build_lean_proof_receipt(
            proj,
            toolchain_file="model/lean-toolchain",
            expected_toolchain="leanprover/lean4:v4.16.0",
            module_files=["model/Budget.lean", "model/Helper.lean", "model/Main.lean", "model/lakefile.lean"],
            primary_module="model/Budget.lean",
            expected_theorems=EXPECTED_THEOREMS_V221,
            executable=self.lean_bin,
        )
        self.assertEqual(receipt["status"], "pass", receipt)

        saved_bundle = self.tmp / "saved_bundle"
        saved_bundle.mkdir()
        att = build_and_attest(
            {
                "root": proj,
                "sources": [
                    "model/lean-toolchain",
                    "model/Budget.lean",
                    "model/Main.lean",
                    "model/lakefile.lean",
                ],
            },
            {
                "kind": "lean_lake",
                "workdir": "model",
                "command": [self.lake_bin, "build"],
                "tool": self.lake_bin,
                "lean_executable": self.lean_bin,
                "expected_tool_version": "4.16.0",
                "products": [{"path": "model/.lake/build/bin/budget_ref", "role": "executable"}],
                "proof_receipt": receipt,
                "adapter_digest": "adapter-sha-1",
                "oracle_digest": "oracle-1",
                "projection_digest": "proj-1",
                "taxonomy_digest": "tax-1",
                "generator_digest": "gen-1",
                "context_digest": "ctx-1",
                "commit": "commit-abc123",
            },
            {
                "issuer": "indraloom.local_builder",
                "key_env": self.key_env,
                "execution_time_utc": "2026-12-13T15:00:00Z",
            },
            output_dir=saved_bundle,
        )
        self.assertEqual(att["status"], "pass", att)
        stmt = att["statement"]
        self.assertEqual(stmt["schema"], BUILD_PROVENANCE_SCHEMA)
        self.assertEqual(stmt["trust_model"], LOCAL_HMAC_TRUST_MODEL)
        self.assertFalse(stmt["slsa_claimed"])
        self.assertNotIn(self.key_env, stmt["recipe"]["env_keys"])

        # Export in-toto v1 statement
        intoto = export_intoto_statement(stmt)
        self.assertEqual(intoto["_type"], INTOTO_STATEMENT_TYPE)
        self.assertFalse(intoto["predicate"]["slsa_claimed"])
        self.assertEqual(intoto["predicate"]["trust_model"], LOCAL_HMAC_TRUST_MODEL)
        self.assertIn("HMAC", intoto["predicate"]["trust_assumptions"])

        (saved_bundle / "statement.json").write_text(json.dumps(stmt, indent=2), encoding="utf-8")
        saved_bin = saved_bundle / "budget_ref"
        expected_base = {
            "files": dict(resolved_closure["files"]),
            "closure_sha256": resolved_closure["closure_sha256"],
            "proof_receipt_digest": digest_proof_receipt(receipt),
            "adapter_digest": "adapter-sha-1",
            "oracle_digest": "oracle-1",
            "projection_digest": "proj-1",
            "taxonomy_digest": "tax-1",
            "generator_digest": "gen-1",
            "context_digest": "ctx-1",
            "commit": "commit-abc123",
        }
        now_valid = datetime(2026, 12, 13, 15, 5, 0, tzinfo=timezone.utc)
        trust_root = {
            "key_env": self.key_env,
            "allowed_issuers": ["indraloom.local_builder"],
            "max_age_seconds": 3600,
            "now_utc": now_valid,
        }

        # Delete the entire original source/build workspace, then verify the saved bundle!
        shutil.rmtree(proj)
        self.assertFalse(proj.exists())

        ok_ver = verify_build(saved_bundle / "statement.json", expected_base, saved_bin, trust_root)
        self.assertTrue(ok_ver["valid"], ok_ver)
        self.assertEqual(ok_ver["status"], "pass")
        self.assertIsNotNone(ok_ver["invocation"])
        staged_path = Path(ok_ver["invocation"]["staged_product_path"])
        self.assertTrue(staged_path.is_file())
        self.assertEqual(staged_path.stat().st_mode & 0o777, 0o555)
        # Execute staged binary cleanly after original workspace deletion
        run_staged = subprocess.run(
            ok_ver["invocation"]["argv"],
            input='{"limit":10,"used":0,"reserved":0}\n{"op":"reserve","step_id":"s1","operation_id":"order 1","amount":4}\n',
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(run_staged.returncode, 0, run_staged.stderr)
        self.assertTrue(json.loads(run_staged.stdout)["observations"][0]["accepted"])

        # Tamper 1: Source edited after proof (primary module mismatch)
        bad_src = {**expected_base, "files": {**expected_base["files"], "model/Budget.lean": "0" * 64}}
        r = verify_build(stmt, bad_src, saved_bin, trust_root)
        self.assertFalse(r["valid"])
        self.assertEqual(r["reason"], "materials_mismatch")

        # Tamper 2: Secondary import modified (Helper.lean)
        bad_sec = {**expected_base, "files": {**expected_base["files"], "model/Helper.lean": "1" * 64}}
        r = verify_build(stmt, bad_sec, saved_bin, trust_root)
        self.assertFalse(r["valid"])
        self.assertEqual(r["reason"], "materials_mismatch")

        # Tamper 3: Adapter swapped
        r = verify_build(stmt, {**expected_base, "adapter_digest": "swapped-adapter"}, saved_bin, trust_root)
        self.assertFalse(r["valid"])
        self.assertEqual(r["reason"], "adapter_digest_mismatch")

        # Tamper 4: Commit mismatch
        r = verify_build(stmt, {**expected_base, "commit": "wrong-commit"}, saved_bin, trust_root)
        self.assertFalse(r["valid"])
        self.assertEqual(r["reason"], "commit_mismatch")

        # Tamper 5: Expired timestamp
        r = verify_build(
            stmt,
            expected_base,
            saved_bin,
            {**trust_root, "now_utc": now_valid + timedelta(hours=2)},
        )
        self.assertFalse(r["valid"])
        self.assertEqual(r["reason"], "provenance_expired")

        # Tamper 6: Untrusted signer (wrong key, unsigned downgrade, untrusted issuer, spoofed signature.key_env)
        r = verify_build(stmt, expected_base, saved_bin, {**trust_root, "key_env": self.alt_key_env})
        self.assertFalse(r["valid"])
        self.assertEqual(r["reason"], "untrusted_signature")

        unsigned_stmt = {**stmt, "signature": None}
        r = verify_build(unsigned_stmt, expected_base, saved_bin, trust_root)
        self.assertFalse(r["valid"])
        self.assertEqual(r["reason"], "unsigned_downgrade")

        r = verify_build(stmt, expected_base, saved_bin, {**trust_root, "allowed_issuers": ["other-builder"]})
        self.assertFalse(r["valid"])
        self.assertEqual(r["reason"], "untrusted_issuer")

        spoof_key_env_stmt = json.loads(json.dumps(stmt))
        spoof_key_env_stmt["signature"]["key_env"] = self.alt_key_env
        r = verify_build(
            spoof_key_env_stmt, expected_base, saved_bin, {**trust_root, "key_env": self.alt_key_env}
        )
        self.assertFalse(r["valid"])
        self.assertEqual(r["reason"], "untrusted_signature")

        # Tamper 7: Replay protection via seen_nonces
        seen: set[str] = set()
        r1 = verify_build(stmt, expected_base, saved_bin, {**trust_root, "seen_nonces": seen})
        self.assertTrue(r1["valid"])
        r2 = verify_build(stmt, expected_base, saved_bin, {**trust_root, "seen_nonces": seen})
        self.assertFalse(r2["valid"])
        self.assertEqual(r2["reason"], "provenance_replay")

        # Tamper 8: Revocation (by digest and by statement_id)
        r = verify_build(
            stmt,
            expected_base,
            saved_bin,
            {**trust_root, "revoked_digests": [_sha256(saved_bin)]},
        )
        self.assertFalse(r["valid"])
        self.assertEqual(r["reason"], "revoked_provenance")

        r = verify_build(
            stmt,
            expected_base,
            saved_bin,
            {**trust_root, "revoked_ids": [stmt["statement_id"]]},
        )
        self.assertFalse(r["valid"])
        self.assertEqual(r["reason"], "revoked_provenance")

        # Tamper 9: Stale/swapped binary on disk
        tampered_bin = saved_bundle / "budget_ref_tampered"
        tampered_bin.write_bytes(b"not-the-attested-binary")
        r = verify_build(stmt, expected_base, tampered_bin, trust_root)
        self.assertFalse(r["valid"])
        self.assertEqual(r["reason"], "product_digest_mismatch")

    def test_m3_rejects_wrong_theorem_stale_transcript_build_env_leak_and_missing_tools(self):
        proj = self.tmp / "neg_proj"
        shutil.copytree(BUDGET_SRC / "model", proj / "model")

        # Wrong theorem rejected
        bad_thms = dict(EXPECTED_THEOREMS_V221)
        bad_thms["Budget.reserve_iff_eligible"] = "theorem Budget.reserve_iff_eligible (n : Nat) : n = n"
        res_thm = build_lean_proof_receipt(
            proj,
            toolchain_file="model/lean-toolchain",
            expected_toolchain="leanprover/lean4:v4.16.0",
            module_files=["model/Budget.lean", "model/Main.lean", "model/lakefile.lean"],
            primary_module="model/Budget.lean",
            expected_theorems=bad_thms,
            executable=self.lean_bin,
        )
        self.assertEqual(res_thm["status"], "fail")
        self.assertEqual(res_thm["reason"], "theorem_declaration_mismatch")

        # Stale transcript rejected
        res_stale_tr = verify_lean_proof_receipt(
            proj,
            toolchain_file="model/lean-toolchain",
            expected_toolchain="leanprover/lean4:v4.16.0",
            module_files=["model/Budget.lean", "model/Main.lean", "model/lakefile.lean"],
            primary_module="model/Budget.lean",
            expected_theorems=EXPECTED_THEOREMS_V221,
            transcript="",
            transcript_closure_sha256="0" * 64,
        )
        self.assertEqual(res_stale_tr["status"], "fail")
        self.assertEqual(res_stale_tr["reason"], "stale_transcript_for_source")

        # Path traversal, symlink, and unpinned cache entries rejected
        with self.assertRaises(ValueError):
            resolve_source_closure({"root": proj, "sources": ["../outside.lean"]})

        sym = proj / "model/sym.lean"
        sym.symlink_to(proj / "model/Budget.lean")
        with self.assertRaises(ValueError):
            resolve_source_closure({"root": proj, "sources": ["model/sym.lean"]})
        sym.unlink()

        (proj / "model/.lake").mkdir()
        (proj / "model/.lake/unpinned.olean").write_bytes(b"cache")
        with self.assertRaises(ValueError):
            resolve_source_closure({"root": proj, "sources": ["model/.lake/unpinned.olean"]})
        shutil.rmtree(proj / "model/.lake")

        # Build script attempting to access signing key_env fails (key_env is NEVER in build env)
        py_proj = self.tmp / "env_leak_test"
        py_proj.mkdir()
        (py_proj / "build.py").write_text(
            "import os\nfrom pathlib import Path\n"
            f"assert {self.key_env!r} not in os.environ, 'signing key leaked!'\n"
            "Path('out.txt').write_text('ok\\n')\n",
            encoding="utf-8",
        )
        att_env = build_and_attest(
            {"root": py_proj, "sources": ["build.py"]},
            {
                "kind": "command",
                "command": [sys.executable, "build.py"],
                "tool": sys.executable,
                "products": ["out.txt"],
            },
            {"issuer": "local", "key_env": self.key_env},
        )
        self.assertEqual(att_env["status"], "pass", att_env)
        self.assertNotIn(self.key_env, att_env["statement"]["recipe"]["env_keys"])

        # Passing key_env explicitly in recipe.env is rejected
        att_bad_env = build_and_attest(
            {"root": py_proj, "sources": ["build.py"]},
            {
                "kind": "command",
                "command": [sys.executable, "build.py"],
                "tool": sys.executable,
                "env": {self.key_env: "leak"},
                "products": ["out.txt"],
            },
            {"issuer": "local", "key_env": self.key_env},
        )
        self.assertEqual(att_bad_env["status"], "fail")
        self.assertEqual(att_bad_env["reason"], "unsafe_build_env")

        # Build script mutating source closure during build fails closed
        (py_proj / "mutate.py").write_text(
            "from pathlib import Path\nPath('mutate.py').write_text('# mutated\\n')\nPath('out.txt').write_text('ok')\n",
            encoding="utf-8",
        )
        att_mut = build_and_attest(
            {"root": py_proj, "sources": ["mutate.py"]},
            {
                "kind": "command",
                "command": [sys.executable, "mutate.py"],
                "tool": sys.executable,
                "products": ["out.txt"],
            },
            {"issuer": "local", "key_env": self.key_env},
        )
        self.assertEqual(att_mut["status"], "fail")
        self.assertEqual(att_mut["reason"], "source_closure_mutated_during_build")

        # Missing tool fails closed cleanly without skipTest
        with patch("indraloom.formal.shutil.which", return_value=None):
            missing_rcpt = build_lean_proof_receipt(
                proj,
                toolchain_file="model/lean-toolchain",
                expected_toolchain="leanprover/lean4:v4.16.0",
                module_files=["model/Budget.lean"],
                primary_module="model/Budget.lean",
                expected_theorems=EXPECTED_THEOREMS_V221,
            )
        self.assertEqual(missing_rcpt["status"], "inconclusive")
        self.assertEqual(missing_rcpt["reason"], "lean_toolchain_unavailable")

        with patch("indraloom.assurance.provenance.shutil.which", return_value=None):
            missing_build = build_and_attest(
                {"root": proj, "sources": ["model/Budget.lean", "model/lean-toolchain"]},
                {
                    "kind": "lean_lake",
                    "workdir": "model",
                    "command": ["lake", "build"],
                    "tool": "lake",
                    "products": ["model/.lake/build/bin/budget_ref"],
                },
                {"issuer": "local", "key_env": self.key_env},
            )
        self.assertEqual(missing_build["status"], "inconclusive")
        self.assertIn("builder_tool_unavailable", missing_build["reason"])

    def test_m3_reuse_python_wheel_and_ports_driver_and_interpreter_pinning(self):
        # 1. Build and attest a real Python .whl package in isolated TemporaryDirectory
        wheel_src = self.tmp / "wheel_proj"
        (wheel_src / "ports_pkg").mkdir(parents=True)
        (wheel_src / "ports_pkg/__init__.py").write_text('PKG_NAME = "ports_pkg"\n', encoding="utf-8")
        (wheel_src / "ports_pkg/__main__.py").write_text(
            "import json, sys\nfrom . import PKG_NAME\n"
            "print(json.dumps({'ok': True, 'pkg': PKG_NAME, 'args': sys.argv[1:]}))\n",
            encoding="utf-8",
        )
        (wheel_src / "make_wheel.py").write_text(
            "from pathlib import Path\nimport zipfile\n"
            "Path('dist').mkdir(exist_ok=True)\n"
            "with zipfile.ZipFile('dist/ports_pkg-0.1.0-py3-none-any.whl', 'w') as zf:\n"
            "    zf.write('ports_pkg/__init__.py')\n"
            "    zf.write('ports_pkg/__main__.py')\n"
            "    zf.writestr('ports_pkg-0.1.0.dist-info/METADATA', 'Metadata-Version: 2.1\\nName: ports_pkg\\nVersion: 0.1.0\\n')\n"
            "    zf.writestr('ports_pkg-0.1.0.dist-info/WHEEL', 'Wheel-Version: 1.0\\nGenerator: indraloom\\nRoot-Is-Purelib: true\\nTag: py3-none-any\\n')\n",
            encoding="utf-8",
        )
        wheel_out = self.tmp / "wheel_bundle"
        att_whl = build_and_attest(
            {"root": wheel_src, "sources": ["make_wheel.py", "ports_pkg/__main__.py"]},
            {
                "kind": "python_wheel",
                "command": [sys.executable, "make_wheel.py"],
                "tool": sys.executable,
                "expected_tool_version": f"{sys.version_info.major}.{sys.version_info.minor}",
                "products": [{"path": "dist/ports_pkg-0.1.0-py3-none-any.whl", "role": "wheel"}],
                "runtime_entrypoint": [sys.executable, "-m", "ports_pkg"],
            },
            {"issuer": "indraloom.py_builder", "key_env": self.key_env},
            output_dir=wheel_out,
        )
        self.assertEqual(att_whl["status"], "pass", att_whl)
        whl_stmt = att_whl["statement"]
        # Transitive Python import ports_pkg/__init__.py automatically captured
        self.assertIn("ports_pkg/__init__.py", whl_stmt["materials"]["files"])

        trust_root = {
            "key_env": self.key_env,
            "allowed_issuers": ["indraloom.py_builder"],
            "expected_interpreter": sys.executable,
        }
        v_whl = verify_build(
            whl_stmt,
            whl_stmt["materials"],
            wheel_out / "ports_pkg-0.1.0-py3-none-any.whl",
            trust_root,
        )
        self.assertTrue(v_whl["valid"], v_whl)
        run_whl = subprocess.run(
            [*v_whl["invocation"]["argv"], "--hello"],
            env={**os.environ, **v_whl["invocation"]["env"]},
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(run_whl.returncode, 0, run_whl.stderr)
        self.assertEqual(json.loads(run_whl.stdout), {"ok": True, "pkg": "ports_pkg", "args": ["--hello"]})

        # Interpreter swap rejected!
        bad_interp_stmt = json.loads(json.dumps(whl_stmt))
        sh_bin = shutil.which("sh") or "/bin/sh"
        r_bad_interp = verify_build(
            bad_interp_stmt,
            whl_stmt["materials"],
            wheel_out / "ports_pkg-0.1.0-py3-none-any.whl",
            {**trust_root, "expected_interpreter": sh_bin},
        )
        self.assertFalse(r_bad_interp["valid"])
        self.assertEqual(r_bad_interp["reason"], "untrusted_interpreter")

        # 2. Ports driver (examples/assurance/ports/py_driver.py) attested and executed from read-only stage
        ports_copy = self.tmp / "ports_copy"
        shutil.copytree(PORTS_SRC, ports_copy)
        ports_out = self.tmp / "ports_bundle"
        att_ports = build_and_attest(
            {"root": ports_copy, "sources": ["py_driver.py"]},
            {
                "kind": "python_script",
                "tool": sys.executable,
                "products": [{"path": "py_driver.py", "role": "driver"}],
                "runtime_entrypoint": [sys.executable, "py_driver.py"],
            },
            {"issuer": "indraloom.py_builder", "key_env": self.key_env},
            output_dir=ports_out,
        )
        self.assertEqual(att_ports["status"], "pass", att_ports)
        v_ports = verify_build(
            att_ports["statement"],
            att_ports["statement"]["materials"],
            ports_out / "py_driver.py",
            trust_root,
        )
        self.assertTrue(v_ports["valid"], v_ports)
        self.assertEqual(v_ports["invocation"]["argv"][0], str(Path(sys.executable).resolve()))

    def test_always_reject_mutant_satisfies_conservation_but_fails_iff_and_alignment(self):
        # 1. Verify negative-control plugin check catches always_reject against reserve_iff_eligible
        chk_proc = subprocess.run(
            [sys.executable, str(BUDGET_SRC / "checks/verify_budget.py"), "neg-bud-always-reject"],
            input=json.dumps({"check": {"id": "neg-bud-always-reject"}}),
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(chk_proc.returncode, 0, chk_proc.stderr)
        chk_res = json.loads(chk_proc.stdout)
        self.assertEqual(chk_res["status"], "pass", chk_res)

        # 2. Differential alignment against Lean reference catches always_reject on eligible action
        work = self.tmp / "always_reject_align"
        shutil.copytree(BUDGET_SRC, work / "budget")
        bundle = self._build_lean_bundle(work)
        res = run_proof_pinned_alignment(
            work,
            work / "out",
            proof_receipt=bundle["receipt"],
            expected_toolchain="leanprover/lean4:v4.16.0",
            model_files=bundle["model_files"],
            reference_argv=[sys.executable, str(work / bundle["adapter_rel"])],
            reference_binary_rel=bundle["bin_rel"],
            expected_binary_sha256=bundle["bin_sha"],
            reference_adapter_rel=bundle["adapter_rel"],
            expected_adapter_sha256=bundle["adapter_sha"],
            candidate_argv=[sys.executable, str(work / "budget/candidate_driver.py"), "--always-reject"],
            cases=[
                {
                    "case_id": "eligible-reserve",
                    "seed": 7,
                    "initial": {"limit": 100, "used": 10, "reserved": 0},
                    "actions": [{"id": "s1", "operation_id": "order 1", "op": "reserve", "amount": 10}],
                }
            ],
            oracle_digest_fn=lambda: bundle["oracle_digest"],
            expected_oracle_digest=bundle["oracle_digest"],
            projection=bundle["projection"],
            error_taxonomy=TAXONOMY,
            require_certified_receipt=True,
            build_statement=bundle["statement"],
            trust_root={"key_env": self.key_env, "allowed_issuers": ["indraloom.local_builder"]},
            require_provenance=True,
        )
        self.assertEqual(res["status"], "fail", res)
        self.assertEqual(res["first_failure"]["first_divergence"]["path"], "observations[0].accepted")
        self.assertIs(res["first_failure"]["first_divergence"]["expected"], True)
        self.assertIs(res["first_failure"]["first_divergence"]["actual"], False)


if __name__ == "__main__":
    unittest.main()
