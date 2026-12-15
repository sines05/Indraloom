"""End-to-end Budget demo: M3 build -> Proof A/Binary A pass -> Proof B/Binary A blocked -> B/B divergence."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile

from indraloom.assurance.alignment import run_proof_pinned_alignment
from indraloom.assurance.provenance import build_and_attest
from indraloom.core import run as core_run
from indraloom.formal import build_lean_proof_receipt

REPO_ROOT = Path(__file__).resolve().parents[2]
BUDGET_SRC = REPO_ROOT / "examples" / "assurance" / "budget"

EXPECTED_RESERVE = (
    "theorem Budget.reserve_preserves (s : State) (amount : Nat) (h : ValidState s) : "
    "ValidState (step s (.reserve amount)).1"
)


def run_demo() -> dict:
    """Run Budget M3+B4 lifecycle: A/A pass, Proof B + Binary A blocked pre-alignment, B/B catches guard bug."""
    with tempfile.TemporaryDirectory(prefix="indraloom-demo-bud-") as tmp:
        root_tmp = Path(tmp)
        repo_a = root_tmp / "budget_a"
        shutil.copytree(BUDGET_SRC, repo_a)

        model_files = ["model/Budget.lean", "model/Main.lean", "model/lakefile.lean"]
        thms = {"Budget.reserve_preserves": EXPECTED_RESERVE}
        os.environ["INDRALOOM_DEMO_BUD_KEY"] = "demo-bud-key"
        tc_text = (repo_a / "model/lean-toolchain").read_text(encoding="utf-8").strip()

        rcpt_a = build_lean_proof_receipt(
            repo_a,
            toolchain_file="model/lean-toolchain",
            expected_toolchain=tc_text,
            module_files=model_files,
            primary_module="model/Budget.lean",
            expected_theorems=thms,
        )
        if rcpt_a.get("status") != "pass":
            # Portable missing-tool path: clean fail-closed inconclusive
            rep_port = core_run(repo_a, profile="portable")
            return {
                "demo": "budget",
                "mode": "offline_portable_missing_lean",
                "status": rep_port["decision"]["status"],
                "release_eligible": rep_port["decision"]["release_eligible"],
                "unverified_tools": rep_port["decision"]["unverified_tools"],
            }

        built_a = build_and_attest(
            repo_a,
            {
                "kind": "lean_lake",
                "workdir": "model",
                "command": ["lake", "build"],
                "materials": [
                    "model/lean-toolchain",
                    "model/lakefile.lean",
                    "model/Budget.lean",
                    "model/Main.lean",
                ],
                "products": ["model/.lake/build/bin/budget_ref"],
                "proof_receipt": rcpt_a,
            },
            {"issuer": "demo-ci", "key_env": "INDRALOOM_DEMO_BUD_KEY"},
            output_dir=root_tmp / "prod_a",
        )
        assert built_a["status"] == "pass", built_a

        bin_a_rel = ".indraloom/demo_bin/budget_ref_a"
        (repo_a / ".indraloom/demo_bin").mkdir(parents=True, exist_ok=True)
        shutil.copy2(built_a["product_paths"]["model/.lake/build/bin/budget_ref"], repo_a / bin_a_rel)
        bin_a_sha = built_a["statement"]["products"]["model/.lake/build/bin/budget_ref"]["sha256"]

        cases = [
            {
                "case_id": "reserve-1",
                "initial": {"limit": 1, "used": 0, "reserved": 0},
                "actions": [{"id": "order 1", "op": "reserve", "amount": 1}],
            }
        ]
        # 1. A / A passes cleanly using pinned adapter SHA and M3 build statement
        ad_sha = hashlib.sha256((repo_a / "lean_ref_driver.py").read_bytes()).hexdigest()
        res_aa = run_proof_pinned_alignment(
            repo_a,
            root_tmp / "out_aa2",
            proof_receipt=rcpt_a,
            expected_toolchain=tc_text,
            model_files=["model/lean-toolchain", *model_files],
            reference_argv=[sys.executable, str(repo_a / "lean_ref_driver.py")],
            reference_binary_rel=bin_a_rel,
            expected_binary_sha256=bin_a_sha,
            candidate_argv=[sys.executable, str(repo_a / "candidate_driver.py")],
            cases=cases,
            oracle_digest_fn=lambda: "oracle-1",
            expected_oracle_digest="oracle-1",
            reference_adapter_rel="lean_ref_driver.py",
            expected_adapter_sha256=ad_sha,
            require_certified_receipt=True,
        )
        assert res_aa["status"] == "pass", res_aa

        # 2. Mutate model guard `amount > 0` -> `amount > 1` -> build B -> mix Proof B + Binary A MUST block!
        repo_b = root_tmp / "budget_b"
        shutil.copytree(BUDGET_SRC, repo_b)
        b_txt = (repo_b / "model/Budget.lean").read_text(encoding="utf-8")
        assert "amount > 0" in b_txt
        (repo_b / "model/Budget.lean").write_text(
            b_txt.replace("amount > 0", "amount > 1"),
            encoding="utf-8",
        )
        rcpt_b = build_lean_proof_receipt(
            repo_b,
            toolchain_file="model/lean-toolchain",
            expected_toolchain=tc_text,
            module_files=model_files,
            primary_module="model/Budget.lean",
            expected_theorems=thms,
        )
        assert rcpt_b["status"] == "pass", rcpt_b
        (repo_b / ".indraloom/demo_bin").mkdir(parents=True, exist_ok=True)
        shutil.copy2(built_a["product_paths"]["model/.lake/build/bin/budget_ref"], repo_b / bin_a_rel)
        res_mix = run_proof_pinned_alignment(
            repo_b,
            root_tmp / "out_mix",
            proof_receipt=rcpt_b,
            expected_toolchain=tc_text,
            model_files=["model/lean-toolchain", *model_files],
            reference_argv=[sys.executable, str(repo_b / "lean_ref_driver.py")],
            reference_binary_rel=bin_a_rel,
            expected_binary_sha256=bin_a_sha,
            candidate_argv=[sys.executable, str(repo_b / "candidate_driver.py")],
            cases=cases,
            oracle_digest_fn=lambda: "oracle-1",
            expected_oracle_digest="oracle-1",
            reference_adapter_rel="lean_ref_driver.py",
            expected_adapter_sha256=ad_sha,
            build_statement=built_a["statement"],
            trust_root={"allowed_issuers": ["demo-ci"], "key_env": "INDRALOOM_DEMO_BUD_KEY"},
            require_certified_receipt=True,
        )
        assert res_mix["status"] == "fail", res_mix
        assert res_mix["reason"] == "build_provenance_mismatch", res_mix
        assert res_mix["cases_compared"] == 0, res_mix

        # 2b. B / B catches guard bug against clean candidate (`reserve(1)` disagrees!)
        built_b = build_and_attest(
            repo_b,
            {
                "kind": "lean_lake",
                "workdir": "model",
                "command": ["lake", "build"],
                "materials": [
                    "model/lean-toolchain",
                    "model/lakefile.lean",
                    "model/Budget.lean",
                    "model/Main.lean",
                ],
                "products": ["model/.lake/build/bin/budget_ref"],
                "proof_receipt": rcpt_b,
            },
            {"issuer": "demo-ci", "key_env": "INDRALOOM_DEMO_BUD_KEY"},
            output_dir=root_tmp / "prod_b",
        )
        assert built_b["status"] == "pass", built_b
        bin_b_rel = ".indraloom/demo_bin/budget_ref_b"
        shutil.copy2(built_b["product_paths"]["model/.lake/build/bin/budget_ref"], repo_b / bin_b_rel)
        bin_b_sha = built_b["statement"]["products"]["model/.lake/build/bin/budget_ref"]["sha256"]
        res_bb = run_proof_pinned_alignment(
            repo_b,
            root_tmp / "out_bb",
            proof_receipt=rcpt_b,
            expected_toolchain=tc_text,
            model_files=["model/lean-toolchain", *model_files],
            reference_argv=[sys.executable, str(repo_b / "lean_ref_driver.py")],
            reference_binary_rel=bin_b_rel,
            expected_binary_sha256=bin_b_sha,
            candidate_argv=[sys.executable, str(repo_b / "candidate_driver.py")],
            cases=cases,
            oracle_digest_fn=lambda: "oracle-1",
            expected_oracle_digest="oracle-1",
            reference_adapter_rel="lean_ref_driver.py",
            expected_adapter_sha256=ad_sha,
            build_statement=built_b["statement"],
            trust_root={"allowed_issuers": ["demo-ci"], "key_env": "INDRALOOM_DEMO_BUD_KEY"},
            require_certified_receipt=True,
        )
        assert res_bb["status"] == "fail", res_bb

        # 3. Enforce run on Budget vertical slice passes cleanly
        rep_full = core_run(repo_a)
        assert rep_full["decision"]["status"] == "pass", rep_full

        return {
            "demo": "budget",
            "mode": "offline_live_lean",
            "status": "pass",
            "aa_alignment": res_aa["status"],
            "mixed_ba_status": res_mix["status"],
            "mixed_ba_reason": res_mix["reason"],
            "bb_alignment": res_bb["status"],
            "full_enforce_status": rep_full["decision"]["status"],
        }


if __name__ == "__main__":
    print(json.dumps(run_demo(), indent=2))
