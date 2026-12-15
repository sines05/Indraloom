"""End-to-end Self-Verifying Verifier demo: live Lean receipt + M4 DRT mutant catch + M3 verification."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from indraloom.assurance.drt import PR_BUDGET, run_campaign
from indraloom.assurance.provenance import build_and_attest, verify_build
from indraloom.core import decide as py_decide, digest
from indraloom.formal import build_lean_proof_receipt

REPO_ROOT = Path(__file__).resolve().parents[2]
VER_MODEL = REPO_ROOT / "examples" / "assurance" / "verifier" / "model"

VERIFY_THM = {
    "Verifier.stale_evidence_never_pass": (
        "theorem Verifier.stale_evidence_never_pass (p : Plan) (evList : List Evidence) "
        "(ev : Evidence) (hmem : ev ∈ evList) (hstale : ev.planDigest ≠ p.planDigest) : "
        "decide p evList ≠ Verdict.pass"
    )
}


def run_demo() -> dict:
    """Verify Verifier Lean model, build binary via M3, run M4 DRT mutant discovery, verify post-cleanup."""
    with tempfile.TemporaryDirectory(prefix="indraloom-demo-self-") as tmp:
        td = Path(tmp)
        snap = td / "verifier_model"
        out_dir = td / "products"
        shutil.copytree(VER_MODEL, snap)
        tc_text = (snap / "lean-toolchain").read_text(encoding="utf-8").strip()

        rcpt = build_lean_proof_receipt(
            snap,
            toolchain_file="lean-toolchain",
            expected_toolchain=tc_text,
            module_files=["Verifier.lean", "Main.lean", "lakefile.lean"],
            primary_module="Verifier.lean",
            expected_theorems=VERIFY_THM,
        )
        if rcpt.get("status") != "pass":
            return {
                "demo": "verifier_self",
                "mode": "offline_portable_missing_lean",
                "status": "inconclusive",
                "reason": rcpt.get("reason"),
            }

        os.environ["INDRALOOM_DEMO_SELF_KEY"] = "demo-self-key"
        built = build_and_attest(
            snap,
            {
                "kind": "lean_lake",
                "command": ["lake", "build"],
                "materials": ["lean-toolchain", "lakefile.lean", "Verifier.lean", "Main.lean"],
                "products": [".lake/build/bin/verifier_ref"],
                "proof_receipt_digest": digest(rcpt),
            },
            {"issuer": "self-demo-ci", "key_env": "INDRALOOM_DEMO_SELF_KEY"},
            output_dir=out_dir,
        )
        assert built["status"] == "pass", built
        stmt = built["statement"]
        prod_copy = Path(built["product_paths"][".lake/build/bin/verifier_ref"])
        expected_materials = stmt["materials"]

        # Delete the build workspace to prove post-workspace-cleanup M3 verification!
        shutil.rmtree(snap)
        ver = verify_build(
            stmt,
            expected_materials,
            prod_copy,
            {"allowed_issuers": ["self-demo-ci"], "key_env": "INDRALOOM_DEMO_SELF_KEY"},
        )
        assert ver["valid"], ver
        staged_exe = ver["invocation"]["staged_product_path"]

        def lean_side(payload: dict) -> dict:
            res = subprocess.run(
                [staged_exe], input=json.dumps(payload), capture_output=True, text=True, check=True
            )
            v = json.loads(res.stdout.strip())["verdict"]
            return {"status": v, "verdict": v, "rejected": v != "pass"}

        def py_mut_stale(payload: dict) -> dict:
            try:
                pdig = payload["plan"]["digest"]
                evs = [{**e, "plan": pdig} if isinstance(e, dict) else e for e in payload.get("evidence", [])]
                d = py_decide(
                    payload["plan"], evs, payload.get("actual_subject", payload["plan"].get("subject", "s"))
                )
                return {"status": d["status"], "verdict": d["status"], "rejected": d["status"] != "pass"}
            except (KeyError, TypeError, ValueError) as exc:
                return {
                    "status": "inconclusive",
                    "verdict": "inconclusive",
                    "rejected": True,
                    "error": str(exc),
                }

        def gen(*, seed: int, budget: dict, uncovered_cells: list) -> list[dict]:
            cases = []
            for i in range(6):
                pc = {
                    "schema": 1,
                    "version": "2.2.1",
                    "subject": f"s-{seed}-{i}",
                    "policy": "p",
                    "scope": "full",
                    "checks": [
                        {"id": "c1", "kind": "command", "min_count": 1, "needs": [], "reasons": ["full"]}
                    ],
                }
                pd = digest(pc)
                cases.append(
                    {
                        "input_class": "valid",
                        "input": {
                            "plan": {**pc, "digest": pd},
                            "computed_digest": pd,
                            "actual_subject": f"s-{seed}-{i}",
                            "approvals": [],
                            "evidence": [
                                {
                                    "id": "c1",
                                    "kind": "command",
                                    "plan": pd,
                                    "status": "pass",
                                    "count": 1,
                                    "summary": "ok",
                                    "details": {},
                                }
                            ],
                        },
                        "expect_pass": True,
                    }
                )
            for i in range(3):
                cases.append(
                    {
                        "input_class": "malformed_structure",
                        "input": {
                            "plan": {"digest": f"d{i}", "subject": "s", "scope": "full", "checks": []},
                            "evidence": [{}],
                        },
                    }
                )
            for i in range(3):
                pc = {
                    "schema": 1,
                    "version": "2.2.1",
                    "subject": f"st-{i}",
                    "policy": "p",
                    "scope": "full",
                    "checks": [
                        {"id": "c1", "kind": "command", "min_count": 1, "needs": [], "reasons": ["full"]}
                    ],
                }
                pd = digest(pc)
                cases.append(
                    {
                        "input_class": "semantic_contradiction",
                        "input": {
                            "plan": {**pc, "digest": pd},
                            "computed_digest": pd,
                            "actual_subject": f"st-{i}",
                            "approvals": [],
                            "evidence": [
                                {
                                    "id": "c1",
                                    "kind": "command",
                                    "plan": "old",
                                    "status": "pass",
                                    "count": 1,
                                    "summary": "ok",
                                    "details": {},
                                }
                            ],
                        },
                    }
                )
            return cases

        mut_camp = run_campaign(
            {"name": "verifier_self", "reference": lean_side, "candidate": py_mut_stale},
            gen,
            budget=PR_BUDGET,
            seeds=[7],
        )
        assert mut_camp["status"] == "fail" and mut_camp["counterexamples"], mut_camp

        return {
            "demo": "verifier_self",
            "mode": "offline_live_lean",
            "status": "pass",
            "verified_post_cleanup": ver["valid"],
            "drt_caught_mutant": mut_camp["counterexamples"][0]["case_id"],
        }


if __name__ == "__main__":
    print(json.dumps(run_demo(), indent=2))
