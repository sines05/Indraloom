"""Tests for P01 Lean Budget model proof receipt verification and shortcut rejection."""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from indraloom.formal import build_lean_proof_receipt, verify_lean_proof_receipt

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


def _valid_transcript(
    theorems: dict[str, str] | None = None, axioms_suffix: str = "depends on axioms: [propext]"
) -> str:
    items = theorems if theorems is not None else EXPECTED_THEOREMS
    lines = []
    for name, decl in items.items():
        lines.append(f"{decl} := by trivial")
        lines.append(f"'{name}' {axioms_suffix}")
    return "\n".join(lines) + "\n"


class LeanProofReceiptTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name).resolve()
        shutil.copytree(ROOT / "examples/assurance/budget/model", self.work / "model")

    def _verify(self, root: Path, *, expected=None, transcript=None, expected_tc="leanprover/lean4:v4.16.0"):
        return verify_lean_proof_receipt(
            root,
            toolchain_file="model/lean-toolchain"
            if root == self.work
            else "examples/assurance/budget/model/lean-toolchain",
            expected_toolchain=expected_tc,
            module_files=(
                ["model/Budget.lean", "model/Main.lean", "model/lakefile.lean"]
                if root == self.work
                else [
                    "examples/assurance/budget/model/Budget.lean",
                    "examples/assurance/budget/model/Main.lean",
                    "examples/assurance/budget/model/lakefile.lean",
                ]
            ),
            primary_module="model/Budget.lean"
            if root == self.work
            else "examples/assurance/budget/model/Budget.lean",
            expected_theorems=expected if expected is not None else EXPECTED_THEOREMS,
            transcript=transcript if transcript is not None else _valid_transcript(),
        )

    def test_positive_real_budget_lean_model_and_closure(self):
        res = self._verify(ROOT)
        self.assertEqual(res["status"], "pass", res)
        self.assertTrue(res["model_only"])
        self.assertFalse(res["implementation_proved"])
        self.assertEqual(set(res["theorems_verified"]), set(EXPECTED_THEOREMS))
        self.assertEqual(res["toolchain"], "leanprover/lean4:v4.16.0")

    def test_rejects_sorry_custom_axiom_missing_theorem_narrowed_premise_unrelated_and_toolchain(self):
        # 1. sorry in source rejected
        budget_file = self.work / "model/Budget.lean"
        orig = budget_file.read_text(encoding="utf-8")
        budget_file.write_text(orig.replace("exact h", "sorry", 1), encoding="utf-8")
        res_sorry = self._verify(self.work)
        self.assertEqual(res_sorry["status"], "fail")
        self.assertEqual(res_sorry["reason"], "forbidden_sorry_or_axiom_in_source")

        # 2. axiom declaration in source rejected
        budget_file.write_text(orig + "\naxiom cheat : False\n", encoding="utf-8")
        res_ax_src = self._verify(self.work)
        self.assertEqual(res_ax_src["status"], "fail")
        self.assertEqual(res_ax_src["reason"], "forbidden_sorry_or_axiom_in_source")
        budget_file.write_text(orig, encoding="utf-8")

        # 3. sorryAx and unapproved custom axiom in transcript
        res_sorry_tr = self._verify(
            self.work, transcript=_valid_transcript(axioms_suffix="depends on axioms: [sorryAx]")
        )
        self.assertEqual(res_sorry_tr["status"], "fail")
        self.assertEqual(res_sorry_tr["reason"], "lean_transcript_error_or_sorry")

        res_ax_tr = self._verify(
            self.work, transcript=_valid_transcript(axioms_suffix="depends on axioms: [customAxiom]")
        )
        self.assertEqual(res_ax_tr["status"], "fail")
        self.assertEqual(res_ax_tr["reason"], "unapproved_axioms")

        # 4. added unapproved narrowing hypothesis in theorem signature -> fails signature parity
        budget_file.write_text(
            orig.replace(
                "theorem reserve_preserves (s : State) (amount : Nat) (h : ValidState s) :",
                "theorem reserve_preserves (s : State) (amount : Nat) (h : ValidState s) (hres : s.reserved = 0) :",
            ),
            encoding="utf-8",
        )
        narrowed = dict(EXPECTED_THEOREMS)
        narrowed["Budget.reserve_preserves"] = narrowed["Budget.reserve_preserves"].replace(
            "(h : ValidState s) :", "(h : ValidState s) (hres : s.reserved = 0) :"
        )
        res_narrow = self._verify(self.work, transcript=_valid_transcript(narrowed))
        self.assertEqual(res_narrow["status"], "fail")
        self.assertEqual(res_narrow["reason"], "theorem_declaration_mismatch")
        budget_file.write_text(orig, encoding="utf-8")

        # 5. unrelated theorem n = n substituted for reserve_preserves
        unrelated = dict(EXPECTED_THEOREMS)
        unrelated["Budget.reserve_preserves"] = "theorem Budget.reserve_preserves (n : Nat) : n = n"
        res_unrel = self._verify(self.work, transcript=_valid_transcript(unrelated))
        self.assertEqual(res_unrel["status"], "fail")
        self.assertEqual(res_unrel["reason"], "theorem_declaration_mismatch")

        # 6. missing theorem from transcript
        missing = dict(EXPECTED_THEOREMS)
        missing.pop("Budget.fold_preserves")
        res_miss = self._verify(self.work, transcript=_valid_transcript(missing))
        self.assertEqual(res_miss["status"], "fail")
        self.assertEqual(res_miss["reason"], "missing_theorem_in_transcript")

        # 7. wrong toolchain version
        res_tc = self._verify(self.work, expected_tc="leanprover/lean4:v4.15.0")
        self.assertEqual(res_tc["status"], "fail")
        self.assertEqual(res_tc["reason"], "lean_toolchain_mismatch")

    def test_build_lean_proof_receipt_fails_closed_when_toolchain_unavailable(self):
        with patch("indraloom.formal.shutil.which", return_value=None):
            res = build_lean_proof_receipt(
                self.work,
                toolchain_file="model/lean-toolchain",
                expected_toolchain="leanprover/lean4:v4.16.0",
                module_files=["model/Budget.lean"],
                primary_module="model/Budget.lean",
                expected_theorems=EXPECTED_THEOREMS,
            )
        self.assertEqual(res["status"], "inconclusive")
        self.assertEqual(res["reason"], "lean_toolchain_unavailable")
        self.assertTrue(res["model_only"])

    def test_accepts_lean4_print_quantifier_and_projection_notation_and_rejects_narrowing(self):
        lean4_print_lines = [
            "theorem Budget.init_valid : ∀ (limit used reserved : Nat) (h : used + reserved ≤ limit), "
            "Budget.ValidState (Budget.initState limit used reserved h) := fun limit used reserved h => h",
            "'Budget.init_valid' depends on axioms: [propext, Quot.sound]",
            "theorem Budget.reserve_preserves : ∀ (s : Budget.State) (amount : Nat), "
            "Budget.ValidState s → Budget.ValidState (Budget.step s (Budget.Action.reserve amount)).fst := fun s amount h => h",
            "'Budget.reserve_preserves' depends on axioms: [propext, Quot.sound]",
            "theorem Budget.commit_preserves : ∀ (s : Budget.State) (amount : Nat), "
            "Budget.ValidState s → Budget.ValidState (Budget.step s (Budget.Action.commit amount)).fst := fun s amount h => h",
            "'Budget.commit_preserves' depends on axioms: [propext, Quot.sound]",
            "theorem Budget.release_preserves : ∀ (s : Budget.State) (amount : Nat), "
            "Budget.ValidState s → Budget.ValidState (Budget.step s (Budget.Action.release amount)).fst := fun s amount h => h",
            "'Budget.release_preserves' depends on axioms: [propext, Quot.sound]",
            "theorem Budget.retry_valid_preserves : ∀ (seen : List (String × Budget.Action × Bool)) (opId : String) "
            "(s : Budget.State) (act : Budget.Action), Budget.ValidState s → "
            "Budget.ValidState (Budget.stepWithRetry seen opId s act).fst := fun seen opId s act h => h",
            "'Budget.retry_valid_preserves' depends on axioms: [propext, Quot.sound]",
            "theorem Budget.retry_idempotent : ∀ (seen : List (String × Budget.Action × Bool)) (opId : String) "
            "(s : Budget.State) (act : Budget.Action) (prevOk : Bool), "
            "List.find? (fun entry => entry.fst == opId) seen = some (opId, act, prevOk) → "
            "Budget.stepWithRetry seen opId s act = (s, prevOk, none, seen) := fun _ _ _ _ _ _ => rfl",
            "'Budget.retry_idempotent' depends on axioms: [propext, Quot.sound]",
            "theorem Budget.retry_conflict_rejected : ∀ (seen : List (String × Budget.Action × Bool)) (opId : String) "
            "(s : Budget.State) (prevAct act : Budget.Action) (prevOk : Bool), "
            "List.find? (fun entry => entry.fst == opId) seen = some (opId, prevAct, prevOk) → "
            "prevAct ≠ act → "
            'Budget.stepWithRetry seen opId s act = (s, false, some "Idempotency conflict", seen) := fun _ _ _ _ _ _ _ _ => rfl',
            "'Budget.retry_conflict_rejected' depends on axioms: [propext, Quot.sound]",
            "theorem Budget.fold_preserves : ∀ (acts : List Budget.Action) (s : Budget.State), "
            "Budget.ValidState s → Budget.ValidState (Budget.runActions s acts) := fun acts s h => h",
            "'Budget.fold_preserves' depends on axioms: [propext, Quot.sound]",
        ]
        res_ok = self._verify(ROOT, transcript="\n".join(lean4_print_lines) + "\n")
        self.assertEqual(res_ok["status"], "pass", res_ok)

        # Narrowed hypothesis inside #print transcript must still be rejected
        narrowed_lines = list(lean4_print_lines)
        narrowed_lines[2] = (
            "theorem Budget.reserve_preserves : ∀ (s : Budget.State) (amount : Nat), "
            "Budget.ValidState s → s.reserved = 0 → "
            "Budget.ValidState (Budget.step s (Budget.Action.reserve amount)).fst := by trivial"
        )
        res_narrow = self._verify(ROOT, transcript="\n".join(narrowed_lines) + "\n")
        self.assertEqual(res_narrow["status"], "fail")
        self.assertEqual(res_narrow["reason"], "theorem_declaration_mismatch")


if __name__ == "__main__":
    unittest.main()
