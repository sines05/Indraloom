"""Milestone D verification: V1 release gating, M5 CLI/SDK, bounded handoff, and offline demos."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from unittest.mock import patch

from indraloom.assurance.compiler import compile_assurance_plan
from indraloom.assurance.coverage import plan_coverage
from indraloom.assurance.drt import DRT_CASE_SCHEMA
from indraloom.assurance.provenance import build_and_attest, resolve_source_closure, verify_build
from indraloom.doctor import PINNED_TOOL_VERSIONS, doctor
from indraloom.formal import resolve_tlc_command, resolve_z3_executable
from indraloom.handoff import assurance_packet

REPO_ROOT = Path(__file__).resolve().parents[1]


def _cli(root: Path, *args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    run_env = os.environ.copy()
    if env:
        run_env.update(env)
    return subprocess.run(
        [sys.executable, "-m", "indraloom.cli", "--root", str(root), "--json", *args],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        env=run_env,
        timeout=60,
    )


class V221MilestoneDTests(unittest.TestCase):
    def test_v1_doctor_pinned_versions_and_missing_tool_detection(self) -> None:
        rep = doctor(REPO_ROOT, deep=False, probe_versions=True)
        by_id = {c["id"]: c for c in rep["capabilities"]}
        self.assertEqual(PINNED_TOOL_VERSIONS["formal-lean"], "4.16.0")
        self.assertEqual(PINNED_TOOL_VERSIONS["parity"], "22.23.2")
        self.assertTrue(by_id["formal-lean"]["available"], by_id["formal-lean"])
        self.assertIn("4.16.0", str(by_id["formal-lean"]["version"]))
        self.assertTrue(by_id["parity"]["available"], by_id["parity"])
        self.assertEqual(by_id["parity"]["version"], "22.23.2")

        # Negative control: missing Lean/Node on stripped PATH fails closed in doctor
        with tempfile.TemporaryDirectory(prefix="indraloom-doc-miss-") as tmp:
            td = Path(tmp)
            shutil.copytree(REPO_ROOT / "examples" / "assurance" / "budget", td / "budget")
            prev_path = os.environ.get("PATH", "")
            prev_lean = os.environ.get("INDRALOOM_LEAN")
            try:
                os.environ["PATH"] = ""
                os.environ.pop("INDRALOOM_LEAN", None)
                with patch.dict(os.environ, {"ELAN_HOME": str(td / "empty-elan")}):
                    doc_miss = doctor(td / "budget", deep=False)
                miss_by_id = {c["id"]: c for c in doc_miss["capabilities"]}
                self.assertFalse(miss_by_id["formal-lean"]["available"])
                self.assertIsNone(miss_by_id["formal-lean"]["version"])
                self.assertIn("formal-lean", doc_miss["missing_for_project"])
            finally:
                os.environ["PATH"] = prev_path
                if prev_lean is not None:
                    os.environ["INDRALOOM_LEAN"] = prev_lean

    def test_v1_root_assurance_plan_profiles_and_release_negative_controls(self) -> None:
        p_port = compile_assurance_plan(REPO_ROOT, profile="portable")
        p_rel = compile_assurance_plan(REPO_ROOT, profile="release")
        self.assertEqual(p_port["mode"], "enforce")
        self.assertEqual(p_port["unbound_required_obligations"], [])
        self.assertEqual(p_rel["unbound_required_obligations"], [])

        # Release verifier negative control: missing binary fails closed (works both with and without formal tools)
        if os.environ.get("INDRALOOM_SKIP_RELEASE_SELF_TEST") == "1":
            with tempfile.TemporaryDirectory(prefix="indraloom-m3-neg-") as tmp:
                td = Path(tmp)
                (td / "src.py").write_text("print('ok')\n", encoding="utf-8")
                with patch.dict(os.environ, {"INDRALOOM_M3_NEG_KEY": "neg-key"}):
                    built = build_and_attest(
                        td,
                        {
                            "kind": "command",
                            "command": [
                                sys.executable,
                                "-c",
                                "from pathlib import Path; Path('bin.out').write_text('x')",
                            ],
                            "materials": ["src.py"],
                            "products": ["bin.out"],
                        },
                        {"issuer": "indraloom-release-gate", "key_env": "INDRALOOM_M3_NEG_KEY"},
                        output_dir=td / "out",
                    )
                    prod = Path(built["product_paths"]["bin.out"])
                    prod.unlink()
                    ver = verify_build(
                        built["statement"],
                        built["statement"]["materials"],
                        prod,
                        {"allowed_issuers": ["indraloom-release-gate"], "key_env": "INDRALOOM_M3_NEG_KEY"},
                    )
                    self.assertFalse(ver["valid"])
                    self.assertEqual(ver["reason"], "invalid_requested_product")
            return

        has_formal = bool(
            shutil.which("lean")
            and shutil.which("lake")
            and resolve_tlc_command()
            and resolve_z3_executable()
            and shutil.which("node")
            and shutil.which("git")
        )
        if has_formal:
            proc_neg = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "scripts" / "release_verify.py"),
                    "--no-browser",
                    "--simulate-missing-binary",
                ],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                timeout=120,
            )
            self.assertEqual(proc_neg.returncode, 2, proc_neg.stdout + proc_neg.stderr)
            payload = json.loads(proc_neg.stdout)
            self.assertEqual(payload["status"], "inconclusive")
            self.assertFalse(payload["release_eligible"])
            self.assertIn("m3_verify_failed:invalid_requested_product", payload["reasons"])
        else:
            if str(REPO_ROOT) not in sys.path:
                sys.path.insert(0, str(REPO_ROOT))
            import scripts.release_verify as rv

            # Without formal binaries, release gate fails closed reporting missing formal tools
            miss_doc_gate = rv.run_release_gate(REPO_ROOT, require_browser=False)
            self.assertEqual(miss_doc_gate["status"], "inconclusive")
            self.assertFalse(miss_doc_gate["release_eligible"])
            self.assertTrue(any(r.startswith("missing_tool:") for r in miss_doc_gate["reasons"]))

            # Isolate missing-binary M3 failure with doctor mocked as available & local M3 build artifact unlinked
            with tempfile.TemporaryDirectory(prefix="indraloom-m3-portable-neg-") as tmp:
                td = Path(tmp)
                (td / "src.py").write_text("print('ok')\n", encoding="utf-8")
                with patch.dict(os.environ, {"INDRALOOM_M3_NEG_KEY": "neg-key"}):
                    built = build_and_attest(
                        td,
                        {
                            "kind": "command",
                            "command": [
                                sys.executable,
                                "-c",
                                "from pathlib import Path; Path('verifier_ref').write_text('bin')",
                            ],
                            "materials": ["src.py"],
                            "products": ["verifier_ref"],
                        },
                        {"issuer": "indraloom-release-gate", "key_env": "INDRALOOM_M3_NEG_KEY"},
                        output_dir=td / "out",
                    )
                fake_doc = {
                    "capabilities": [
                        {"id": cap, "available": True, "version": "mock", "pinned_version": None}
                        for cap in ("formal-lean", "formal-tlc", "formal-z3", "parity", "git", "browser")
                    ]
                }

                def _mock_m3_worker(_root, target_ctx, *, simulate_missing_binary=False, **_kw):
                    prod = Path(built["product_paths"]["verifier_ref"])
                    if simulate_missing_binary:
                        prod.unlink(missing_ok=True)
                    with patch.dict(os.environ, {"INDRALOOM_M3_NEG_KEY": "neg-key"}):
                        ver = verify_build(
                            built["statement"],
                            built["statement"]["materials"],
                            prod,
                            {
                                "allowed_issuers": ["indraloom-release-gate"],
                                "key_env": "INDRALOOM_M3_NEG_KEY",
                            },
                        )
                    return rv._make_job_receipt(
                        "lean_proof_and_m3_drt",
                        "pass" if ver["valid"] else "inconclusive",
                        target_ctx,
                        {"m3_verified": ver["valid"], "reason": ver["reason"]},
                        reason=None if ver["valid"] else f"m3_verify_failed:{ver['reason']}",
                    )

                with (
                    patch.object(rv, "doctor", return_value=fake_doc),
                    patch.object(rv, "worker_lean_proof_and_m3_drt", side_effect=_mock_m3_worker),
                ):
                    payload = rv.run_release_gate(
                        REPO_ROOT, require_browser=False, simulate_missing_binary=True
                    )
                self.assertEqual(payload["status"], "inconclusive")
                self.assertFalse(payload["release_eligible"])
                self.assertIn("m3_verify_failed:invalid_requested_product", payload["reasons"])

    def test_m5_cli_coverage_provenance_drt_explain_and_bounded_handoff(self) -> None:
        with tempfile.TemporaryDirectory(prefix="indraloom-m5-cli-") as tmp:
            td = Path(tmp)

            # 1. coverage show + coverage diff (shrinkage flagged inconclusive exit=2)
            base_cov = plan_coverage(
                invariants=[{"id": "I1", "revision": 1}, {"id": "I2", "revision": 1}],
                transitions=["step"],
                faults=["no_fault"],
                observer_specs=["obs"],
                controls=["c0"],
            )
            shrunk_cov = plan_coverage(
                invariants=[{"id": "I1", "revision": 1}],
                transitions=["step"],
                faults=["no_fault"],
                observer_specs=["obs"],
                controls=["c0"],
            )
            (td / "base_cov.json").write_text(json.dumps(base_cov), encoding="utf-8")
            (td / "shrunk_cov.json").write_text(json.dumps(shrunk_cov), encoding="utf-8")
            obs_list = [
                {
                    "invariant_id": "I1",
                    "invariant_revision": "I1@r1",
                    "transition": "step",
                    "fault": "no_fault",
                    "observer": "obs",
                    "control": "c0",
                    "observer_active": True,
                    "passed": True,
                    "assertion_passed": True,
                    "witness_key": "k1",
                },
                {
                    "invariant_id": "I2",
                    "invariant_revision": "I2@r1",
                    "transition": "step",
                    "fault": "no_fault",
                    "observer": "obs",
                    "control": "c0",
                    "observer_active": True,
                    "passed": True,
                    "assertion_passed": True,
                    "witness_key": "k2",
                },
            ]
            (td / "obs.json").write_text(json.dumps(obs_list), encoding="utf-8")

            r_cov_show = _cli(td, "coverage", "show", "--plan", "base_cov.json", "--observations", "obs.json")
            self.assertEqual(r_cov_show.returncode, 0, r_cov_show.stdout + r_cov_show.stderr)
            cov_rep = json.loads(r_cov_show.stdout)
            self.assertEqual(cov_rep["gate_status"], "pass")

            r_cov_diff = _cli(
                td, "coverage", "diff", "--baseline", "base_cov.json", "--current", "shrunk_cov.json"
            )
            self.assertEqual(r_cov_diff.returncode, 2, r_cov_diff.stdout + r_cov_diff.stderr)
            diff_out = json.loads(r_cov_diff.stdout)
            self.assertTrue(diff_out["requires_rereview"])

            # 2. provenance build + verify + bad material negative control
            (td / "src.py").write_text("print('built artifact')\n", encoding="utf-8")
            recipe = {
                "kind": "python",
                "command": [
                    sys.executable,
                    "-c",
                    "from pathlib import Path; Path('out.bin').write_text('ok')",
                ],
                "materials": ["src.py"],
                "products": ["out.bin"],
            }
            policy = {"issuer": "m5-cli-test", "key_env": "INDRALOOM_M5_KEY"}
            (td / "recipe.json").write_text(json.dumps(recipe), encoding="utf-8")
            (td / "policy.json").write_text(json.dumps(policy), encoding="utf-8")

            r_bld = _cli(
                td,
                "provenance",
                "build",
                "--recipe",
                "recipe.json",
                "--trust-policy",
                "policy.json",
                "--output-dir",
                "dist_out",
                env={"INDRALOOM_M5_KEY": "secret-m5"},
            )
            self.assertEqual(r_bld.returncode, 0, r_bld.stdout + r_bld.stderr)
            bld_out = json.loads(r_bld.stdout)
            self.assertEqual(bld_out["status"], "pass")
            (td / "stmt.json").write_text(json.dumps(bld_out["statement"]), encoding="utf-8")
            _, closure = resolve_source_closure(td, recipe)
            (td / "exp_mats.json").write_text(json.dumps(closure), encoding="utf-8")
            (td / "trust_root.json").write_text(
                json.dumps({"allowed_issuers": ["m5-cli-test"], "key_env": "INDRALOOM_M5_KEY"}),
                encoding="utf-8",
            )
            r_ver = _cli(
                td,
                "provenance",
                "verify",
                "--statement",
                "stmt.json",
                "--expected-materials",
                "exp_mats.json",
                "--product",
                "dist_out/out.bin",
                "--trust-root",
                "trust_root.json",
                env={"INDRALOOM_M5_KEY": "secret-m5"},
            )
            self.assertEqual(r_ver.returncode, 0, r_ver.stdout + r_ver.stderr)
            self.assertTrue(json.loads(r_ver.stdout)["valid"])

            # Wrong expected materials must fail (exit=1)
            (td / "bad_mats.json").write_text(json.dumps({"files": {"src.py": "0" * 64}}), encoding="utf-8")
            r_ver_bad = _cli(
                td,
                "provenance",
                "verify",
                "--statement",
                "stmt.json",
                "--expected-materials",
                "bad_mats.json",
                "--product",
                "dist_out/out.bin",
                "--trust-root",
                "trust_root.json",
                env={"INDRALOOM_M5_KEY": "secret-m5"},
            )
            self.assertEqual(r_ver_bad.returncode, 1, r_ver_bad.stdout + r_ver_bad.stderr)
            self.assertFalse(json.loads(r_ver_bad.stdout)["valid"])

            # 3. drt crystallize + replay (reproduce & verify_fix) + replay-corpus
            (td / "ref.py").write_text(
                "import json, sys\nx = json.loads(sys.stdin.read())['x']\nprint(json.dumps({'status': 'pass' if x < 10 else 'fail'}))\n",
                encoding="utf-8",
            )
            (td / "buggy.py").write_text(
                "import json, sys\nx = json.loads(sys.stdin.read())['x']\nprint(json.dumps({'status': 'pass' if x < 4 else 'fail'}))\n",
                encoding="utf-8",
            )
            ce_rec = {
                "schema": DRT_CASE_SCHEMA,
                "case_id": "drt-valid-0001",
                "target": "bound",
                "input_class": "valid",
                "seed": 7,
                "divergence_class": "verdict_mismatch",
                "fingerprint": "verdict_mismatch:1",
                "original_input": {"x": 8},
                "minimized_input": {"x": 5},
            }
            (td / "ce.json").write_text(json.dumps(ce_rec), encoding="utf-8")

            r_cry = _cli(
                td, "drt", "crystallize", "--case", "ce.json", "--corpus-dir", "corpus", "--name", "c1"
            )
            self.assertEqual(r_cry.returncode, 0, r_cry.stdout + r_cry.stderr)
            ref_cmd = json.dumps([sys.executable, "ref.py"])
            bug_cmd = json.dumps([sys.executable, "buggy.py"])

            r_rep_bug = _cli(
                td,
                "drt",
                "replay",
                "--case",
                "corpus/c1.json",
                "--ref-cmd",
                ref_cmd,
                "--cand-cmd",
                bug_cmd,
                "--mode",
                "reproduce",
            )
            self.assertEqual(r_rep_bug.returncode, 0, r_rep_bug.stdout + r_rep_bug.stderr)
            self.assertEqual(json.loads(r_rep_bug.stdout)["status"], "reproduced")

            r_cor_fail = _cli(
                td,
                "drt",
                "replay-corpus",
                "--corpus-dir",
                "corpus",
                "--ref-cmd",
                ref_cmd,
                "--cand-cmd",
                bug_cmd,
                "--mode",
                "verify_fix",
            )
            self.assertEqual(r_cor_fail.returncode, 1, r_cor_fail.stdout + r_cor_fail.stderr)
            self.assertEqual(json.loads(r_cor_fail.stdout)["status"], "fail")

            r_cor_fix = _cli(
                td,
                "drt",
                "replay-corpus",
                "--corpus-dir",
                "corpus",
                "--ref-cmd",
                ref_cmd,
                "--cand-cmd",
                ref_cmd,
                "--mode",
                "verify_fix",
            )
            self.assertEqual(r_cor_fix.returncode, 0, r_cor_fix.stdout + r_cor_fix.stderr)
            self.assertEqual(json.loads(r_cor_fix.stdout)["status"], "pass")

        # 4. explain --invariant & bounded handoff packet without trimming gates
        r_exp = _cli(REPO_ROOT / "examples" / "assurance" / "recovery", "explain", "O-R1-1", "--invariant")
        self.assertEqual(r_exp.returncode, 0, r_exp.stdout + r_exp.stderr)
        exp_out = json.loads(r_exp.stdout)
        self.assertEqual(exp_out["obligations"][0]["id"], "O-R1-1")

        pkt = assurance_packet(
            REPO_ROOT / "examples" / "assurance" / "recovery", task="Check recovery", budget=250
        )
        self.assertTrue(pkt["incomplete"])
        self.assertIn("O-R1-1", pkt["obligation_ids"])
        self.assertTrue(pkt["paged_pointers"])

    def test_m5_offline_demos_end_to_end(self) -> None:
        for script in ("demo_recovery.py", "demo_budget.py", "demo_verifier_self.py"):
            proc = subprocess.run(
                [sys.executable, str(REPO_ROOT / "examples" / "demos" / script)],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                timeout=120,
            )
            self.assertEqual(proc.returncode, 0, f"{script} failed:\n{proc.stdout}\n{proc.stderr}")
            data = json.loads(proc.stdout)
            self.assertEqual(data["status"], "pass", data)


if __name__ == "__main__":
    unittest.main()
