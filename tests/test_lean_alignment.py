"""Tests for P02 proof-pinned executable reference alignment and scope separation."""

from __future__ import annotations

import ast
import hashlib
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

from indraloom.assurance.alignment import run_proof_pinned_alignment
from indraloom.formal import verify_lean_proof_receipt

ROOT = Path(__file__).resolve().parents[1]
EXPECTED_THEOREMS = {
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


def _valid_transcript() -> str:
    lines = []
    for name, decl in EXPECTED_THEOREMS.items():
        lines.append(f"{decl} := by trivial")
        lines.append(f"'{name}' depends on axioms: [propext]")
    return "\n".join(lines) + "\n"


TAXONOMY = {
    "non-negative": "INVALID_AMOUNT",
    "Unsupported budget op": "UNSUPPORTED_OP",
    "unsupported op": "UNSUPPORTED_OP",
    "Idempotency conflict": "IDEMPOTENCY_CONFLICT",
    "idempotency conflict": "IDEMPOTENCY_CONFLICT",
}


class LeanPinnedAlignmentTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name).resolve()
        shutil.copytree(ROOT / "examples/assurance/budget", self.work / "budget")
        self.model_files = [
            "budget/model/lean-toolchain",
            "budget/model/Budget.lean",
            "budget/model/Main.lean",
            "budget/model/lakefile.lean",
        ]
        self.ref_bin_rel = "budget/reference_driver.py"
        self.ref_bin_sha = hashlib.sha256((self.work / self.ref_bin_rel).read_bytes()).hexdigest()
        self.receipt = verify_lean_proof_receipt(
            self.work,
            toolchain_file="budget/model/lean-toolchain",
            expected_toolchain="leanprover/lean4:v4.16.0",
            module_files=[
                "budget/model/Budget.lean",
                "budget/model/Main.lean",
                "budget/model/lakefile.lean",
            ],
            primary_module="budget/model/Budget.lean",
            expected_theorems=EXPECTED_THEOREMS,
            transcript=_valid_transcript(),
        )
        self.assertEqual(self.receipt["status"], "pass", self.receipt)
        self.cases = [
            {
                "case_id": "pin-double-reserve",
                "seed": 7,
                "initial": {"limit": 100, "used": 10, "reserved": 0},
                "actions": [
                    {"id": "a1", "op": "reserve", "amount": 50},
                    {"id": "a2", "op": "reserve", "amount": 60},
                    {"id": "a3", "op": "commit", "amount": 20},
                ],
            }
        ]

    def test_reference_and_candidate_do_not_share_decision_code(self):
        ref_tree = ast.parse(
            (ROOT / "examples/assurance/budget/reference_driver.py").read_text(encoding="utf-8")
        )
        imported_mods: set[str] = set()
        for node in ast.walk(ref_tree):
            if isinstance(node, ast.Import):
                imported_mods.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported_mods.add(node.module)
        self.assertNotIn("budget", imported_mods)
        self.assertNotIn("mutants", imported_mods)

    def test_positive_and_all_pinning_blocks_plus_python_and_reference_mutants(self):
        out = self.work / "out"
        ref_argv = [sys.executable, str(self.work / self.ref_bin_rel)]
        cand_argv = [sys.executable, str(self.work / "budget/candidate_driver.py")]
        buggy_argv = [sys.executable, str(self.work / "budget/candidate_driver.py"), "--buggy"]

        # 1. Positive pinned alignment passes with clear model-only vs bounded implementation scope.
        pos = run_proof_pinned_alignment(
            self.work,
            out / "pos",
            proof_receipt=self.receipt,
            expected_toolchain="leanprover/lean4:v4.16.0",
            model_files=self.model_files,
            reference_argv=ref_argv,
            reference_binary_rel=self.ref_bin_rel,
            expected_binary_sha256=self.ref_bin_sha,
            candidate_argv=cand_argv,
            cases=self.cases,
            oracle_digest_fn=lambda: "oracle-v1",
            expected_oracle_digest="oracle-v1",
            error_taxonomy=TAXONOMY,
            seed=7,
        )
        self.assertEqual(pos["status"], "pass", pos)
        self.assertEqual(pos["model_proof_scope"], "lean_model_only")
        self.assertFalse(pos["implementation_proved"])
        self.assertEqual(pos["alignment_evidence_scope"], "bounded_differential_execution")

        # 2. Missing proof blocks alignment.
        no_proof = run_proof_pinned_alignment(
            self.work,
            out / "noproof",
            proof_receipt=None,
            expected_toolchain="leanprover/lean4:v4.16.0",
            model_files=self.model_files,
            reference_argv=ref_argv,
            reference_binary_rel=self.ref_bin_rel,
            expected_binary_sha256=self.ref_bin_sha,
            candidate_argv=cand_argv,
            cases=self.cases,
            oracle_digest_fn=lambda: "oracle-v1",
            expected_oracle_digest="oracle-v1",
        )
        self.assertEqual(no_proof["status"], "inconclusive")
        self.assertEqual(no_proof["reason"], "missing_or_invalid_proof_receipt")

        # 3. Wrong Lean toolchain blocks alignment.
        wrong_tc = run_proof_pinned_alignment(
            self.work,
            out / "tc",
            proof_receipt=self.receipt,
            expected_toolchain="leanprover/lean4:v4.15.0",
            model_files=self.model_files,
            reference_argv=ref_argv,
            reference_binary_rel=self.ref_bin_rel,
            expected_binary_sha256=self.ref_bin_sha,
            candidate_argv=cand_argv,
            cases=self.cases,
            oracle_digest_fn=lambda: "oracle-v1",
            expected_oracle_digest="oracle-v1",
        )
        self.assertEqual(wrong_tc["status"], "inconclusive")
        self.assertEqual(wrong_tc["reason"], "lean_toolchain_mismatch")

        # 4. Oracle digest mismatch blocks alignment with FAIL.
        bad_oracle = run_proof_pinned_alignment(
            self.work,
            out / "oracle",
            proof_receipt=self.receipt,
            expected_toolchain="leanprover/lean4:v4.16.0",
            model_files=self.model_files,
            reference_argv=ref_argv,
            reference_binary_rel=self.ref_bin_rel,
            expected_binary_sha256=self.ref_bin_sha,
            candidate_argv=cand_argv,
            cases=self.cases,
            oracle_digest_fn=lambda: "oracle-tampered",
            expected_oracle_digest="oracle-v1",
        )
        self.assertEqual(bad_oracle["status"], "fail")
        self.assertEqual(bad_oracle["reason"], "oracle_digest_mismatch")

        # 5. Stale/tampered binary hash blocks alignment.
        bad_bin = run_proof_pinned_alignment(
            self.work,
            out / "bin",
            proof_receipt=self.receipt,
            expected_toolchain="leanprover/lean4:v4.16.0",
            model_files=self.model_files,
            reference_argv=ref_argv,
            reference_binary_rel=self.ref_bin_rel,
            expected_binary_sha256="0" * 64,
            candidate_argv=cand_argv,
            cases=self.cases,
            oracle_digest_fn=lambda: "oracle-v1",
            expected_oracle_digest="oracle-v1",
        )
        self.assertEqual(bad_bin["status"], "inconclusive")
        self.assertEqual(bad_bin["reason"], "reference_binary_hash_mismatch")

        # 6. Stale model file edit (closure mismatch) blocks alignment.
        lean_file = self.work / "budget/model/Budget.lean"
        orig_lean = lean_file.read_text(encoding="utf-8")
        lean_file.write_text(orig_lean + "\n-- edited model\n", encoding="utf-8")
        stale_model = run_proof_pinned_alignment(
            self.work,
            out / "stale",
            proof_receipt=self.receipt,
            expected_toolchain="leanprover/lean4:v4.16.0",
            model_files=self.model_files,
            reference_argv=ref_argv,
            reference_binary_rel=self.ref_bin_rel,
            expected_binary_sha256=self.ref_bin_sha,
            candidate_argv=cand_argv,
            cases=self.cases,
            oracle_digest_fn=lambda: "oracle-v1",
            expected_oracle_digest="oracle-v1",
        )
        self.assertEqual(stale_model["status"], "inconclusive")
        self.assertEqual(stale_model["reason"], "stale_model_or_binary")
        lean_file.write_text(orig_lean, encoding="utf-8")

        # 7. Buggy Python candidate detected under valid pinned reference.
        buggy_py = run_proof_pinned_alignment(
            self.work,
            out / "buggy_py",
            proof_receipt=self.receipt,
            expected_toolchain="leanprover/lean4:v4.16.0",
            model_files=self.model_files,
            reference_argv=ref_argv,
            reference_binary_rel=self.ref_bin_rel,
            expected_binary_sha256=self.ref_bin_sha,
            candidate_argv=buggy_argv,
            cases=self.cases,
            oracle_digest_fn=lambda: "oracle-v1",
            expected_oracle_digest="oracle-v1",
            error_taxonomy=TAXONOMY,
            seed=7,
        )
        self.assertEqual(buggy_py["status"], "fail", buggy_py)
        self.assertEqual(buggy_py["first_failure"]["first_divergence"]["index"], 1)

        # 8. Reference mutant (clean Python vs mutated reference executable re-pinned) detected as divergence!
        mut_ref_path = self.work / self.ref_bin_rel
        mut_src = mut_ref_path.read_text(encoding="utf-8").replace(
            "(limit - used - reserved) >= amount",
            "(limit - used) >= amount",
        )
        mut_ref_path.write_text(mut_src, encoding="utf-8")
        mut_sha = hashlib.sha256(mut_ref_path.read_bytes()).hexdigest()
        mut_ref = run_proof_pinned_alignment(
            self.work,
            out / "mut_ref",
            proof_receipt=self.receipt,
            expected_toolchain="leanprover/lean4:v4.16.0",
            model_files=self.model_files,
            reference_argv=ref_argv,
            reference_binary_rel=self.ref_bin_rel,
            expected_binary_sha256=mut_sha,
            candidate_argv=cand_argv,
            cases=self.cases,
            oracle_digest_fn=lambda: "oracle-v1",
            expected_oracle_digest="oracle-v1",
            error_taxonomy=TAXONOMY,
            seed=7,
        )
        self.assertEqual(mut_ref["status"], "fail", mut_ref)
        self.assertEqual(mut_ref["first_failure"]["first_divergence"]["index"], 1)


if __name__ == "__main__":
    unittest.main()
