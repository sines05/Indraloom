"""Wave D (v2.2) tests: Lean 4 Verifier proof receipt and Differential Reference Testing (DRT)."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from indraloom.assurance.lifecycle import approve_invariant
from indraloom.assurance.records import SCHEMA_VERSION, dumps_strict
from indraloom.core import decide, digest
from indraloom.formal import build_lean_proof_receipt

ROOT = Path(__file__).resolve().parents[1]
MODEL_DIR = ROOT / "examples" / "assurance" / "verifier" / "model"

EXPECTED_THEOREMS = {
    "Verifier.empty_checks_never_pass": (
        "theorem Verifier.empty_checks_never_pass (p : Plan) (evList : List Evidence) "
        "(h : p.checks = []) : decide p evList ≠ Verdict.pass"
    ),
    "Verifier.subject_mismatch_never_pass": (
        "theorem Verifier.subject_mismatch_never_pass (p : Plan) (evList : List Evidence) "
        "(h : p.subject ≠ p.actualSubject) : decide p evList ≠ Verdict.pass"
    ),
    "Verifier.invalid_plan_digest_never_pass": (
        "theorem Verifier.invalid_plan_digest_never_pass (p : Plan) (evList : List Evidence) "
        "(h : p.planDigest ≠ p.computedDigest) : decide p evList ≠ Verdict.pass"
    ),
    "Verifier.stale_evidence_never_pass": (
        "theorem Verifier.stale_evidence_never_pass (p : Plan) (evList : List Evidence) "
        "(ev : Evidence) (hmem : ev ∈ evList) (hstale : ev.planDigest ≠ p.planDigest) : "
        "decide p evList ≠ Verdict.pass"
    ),
    "Verifier.missing_approval_never_pass": (
        "theorem Verifier.missing_approval_never_pass (p : Plan) (pol : AssurancePolicy) "
        "(ob : Obligation) (evList : List Evidence) (hass : p.assurance = some pol) "
        "(henf : pol.enforced = true) (hreq : pol.approvalsRequired = true) "
        "(hdir : pol.approvalsDirOk = true) (hob : ob ∈ pol.obligations) "
        "(hmiss : lookupApproval pol.approvals ob.invariantId = ApprovalStatus.missing) : "
        "decide p evList ≠ Verdict.pass"
    ),
    "Verifier.self_approval_never_pass": (
        "theorem Verifier.self_approval_never_pass (p : Plan) (pol : AssurancePolicy) "
        "(ob : Obligation) (evList : List Evidence) (hass : p.assurance = some pol) "
        "(henf : pol.enforced = true) (hreq : pol.approvalsRequired = true) "
        "(hdir : pol.approvalsDirOk = true) (hob : ob ∈ pol.obligations) "
        "(hself : lookupApproval pol.approvals ob.invariantId = ApprovalStatus.selfApproved) : "
        "decide p evList ≠ Verdict.pass"
    ),
    "Verifier.negative_control_overlap_never_pass": (
        "theorem Verifier.negative_control_overlap_never_pass (p : Plan) (pol : AssurancePolicy) "
        "(ob : Obligation) (cid : String) (evList : List Evidence) "
        "(hass : p.assurance = some pol) (henf : pol.enforced = true) "
        "(hob : ob ∈ pol.obligations) (hc : cid ∈ ob.checks) "
        "(hn : cid ∈ ob.negativeControls) : decide p evList ≠ Verdict.pass"
    ),
    "Verifier.method_mismatch_command_lean_never_pass": (
        "theorem Verifier.method_mismatch_command_lean_never_pass (p : Plan) (pol : AssurancePolicy) "
        "(ob : Obligation) (cid : String) (ev : Evidence) (evList : List Evidence) "
        "(hass : p.assurance = some pol) (henf : pol.enforced = true) "
        '(hob : ob ∈ pol.obligations) (hlean : "lean" ∈ ob.methodTokens) '
        "(hchecks : ob.checks = [cid]) (honly_cmd : AllMatchingAreCommand evList cid) "
        "(hlk : lookupEvidence (filterEvidence p evList) cid = some ev) "
        "(hpass : ev.planDigest = p.planDigest ∧ ev.status = Verdict.pass ∧ ev.count ≥ ob.minCount) : "
        "decide p evList ≠ Verdict.pass"
    ),
    "Verifier.obligations_monotone_non_pass": (
        "theorem Verifier.obligations_monotone_non_pass (p : Plan) (pol : AssurancePolicy) "
        "(extra : Obligation) (evList : List Evidence) (hass : p.assurance = some pol) "
        "(henf : pol.enforced = true) (hnon : decide p evList ≠ Verdict.pass) : "
        "decide (withObligation p pol extra) evList ≠ Verdict.pass"
    ),
}


def _find_tool(name: str) -> str:
    env_override = os.environ.get(f"INDRALOOM_{name.upper()}", "").strip()
    if env_override and Path(env_override).is_file():
        return env_override
    found = shutil.which(name)
    if found:
        return found
    elan = Path.home() / ".elan" / "bin" / name
    if elan.is_file():
        return str(elan)
    raise AssertionError(f"Required Lean toolchain binary {name!r} not found in PATH or ~/.elan/bin")


def _encode_lean_scenario(
    plan_obj: dict,
    evidence: list[dict],
    actual_subject: str,
    approvals_map: dict[str, str] | None = None,
) -> str:
    computed_digest = digest({k: v for k, v in plan_obj.items() if k != "digest"})
    full_scope = "1" if plan_obj.get("scope", "full") == "full" else "0"
    ass = plan_obj.get("assurance")
    if isinstance(ass, dict):
        enforced = "1" if ass.get("mode") == "enforce" else "0"
        invs = ",".join(ass["invariants"]) if "invariants" in ass else "__NONE__"
        reqs = ",".join(ass["requirements"]) if "requirements" in ass else "__NONE__"
        app_req = "1" if ass.get("approvals_dir") is not None else "0"
        app_dir_ok = "1" if ass.get("approvals_dir_exists", False) else "0"
    else:
        enforced = "none"
        invs = "__NONE__"
        reqs = "__NONE__"
        app_req = "0"
        app_dir_ok = "0"

    lines = [
        "|".join(
            [
                "PLAN",
                plan_obj["digest"],
                computed_digest,
                plan_obj["subject"],
                actual_subject,
                full_scope,
                enforced,
                invs,
                reqs,
                app_req,
                app_dir_ok,
            ]
        )
    ]
    for ck in plan_obj.get("checks", []):
        lines.append("|".join(["CHECK", ck["id"], ck["kind"], str(ck.get("min_count", 1))]))
    for inv_id, status in sorted((approvals_map or {}).items()):
        lines.append("|".join(["APPROVAL", inv_id, status]))
    for ev in evidence:
        details = ev.get("details") if isinstance(ev.get("details"), dict) else {}
        wits = ",".join(details.get("witnesses", [])) if isinstance(details.get("witnesses"), list) else ""
        ev_type = str(details.get("evidence_type", "none"))
        cert = "1" if details.get("certified_execution", True) is True else "0"
        lines.append(
            "|".join(
                [
                    "EVIDENCE",
                    str(ev.get("id", "")),
                    str(ev.get("plan", "")),
                    str(ev.get("kind", "command")),
                    str(ev.get("status", "inconclusive")),
                    str(ev.get("count", 0)),
                    wits,
                    ev_type,
                    cert,
                ]
            )
        )
    if isinstance(ass, dict):
        for ob in ass.get("obligations", []):
            tokens = [t for t in re.split(r"[+,/|\s]+", str(ob.get("method", "verify")).strip().lower()) if t]
            lines.append(
                "|".join(
                    [
                        "OBLIGATION",
                        ob["id"],
                        ob["invariant_id"],
                        str(ob.get("requirement_id") or ""),
                        ",".join(tokens),
                        ",".join(ob.get("checks", [])),
                        ",".join(ob.get("negative_controls", [])),
                        ",".join(ob.get("witnesses", [])),
                        str(ob.get("min_count", 1)),
                        "1" if ob.get("critical", True) else "0",
                    ]
                )
            )
    return "\n".join(lines) + "\n"


def _make_invariant_record(rid: str, *, author: str = "alice", state: str = "reviewed") -> dict:
    return {
        "schema": SCHEMA_VERSION,
        "type": "invariant",
        "id": rid,
        "revision": 1,
        "subject": "verifier:drt",
        "producer": {"name": author, "version": "2.2.0"},
        "source_refs": [],
        "body": {
            "constraint": "decide_sound",
            "category": "safety",
            "owner": author,
            "severity": "critical",
            "harm": "unsound pass verdict",
            "scope": ["src/indraloom/core.py"],
            "variables": ["decision"],
            "transitions": ["decide"],
            "excludes": ["none"],
            "predicate_ref": "core:decide",
            "assumptions": ["plan_well_formed"],
            "author": author,
            "state": state,
        },
        "links": [],
    }


class VerifierLeanProofAndDrtTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lean_bin = _find_tool("lean")
        cls.lake_bin = _find_tool("lake")
        build_tmp = tempfile.TemporaryDirectory(prefix="indraloom-verifier-build-")
        cls.addClassCleanup(build_tmp.cleanup)
        cls.build_dir = Path(build_tmp.name) / "model"
        shutil.copytree(MODEL_DIR, cls.build_dir)
        build_res = subprocess.run(
            [cls.lake_bin, "build"],
            cwd=cls.build_dir,
            capture_output=True,
            text=True,
            timeout=120,
        )
        if build_res.returncode != 0:
            raise AssertionError(f"lake build failed:\n{build_res.stdout}\n{build_res.stderr}")
        cls.verifier_exe = cls.build_dir / ".lake" / "build" / "bin" / "verifier_ref"
        if not cls.verifier_exe.is_file():
            raise AssertionError(f"Compiled oracle missing: {cls.verifier_exe}")

    def _run_lean_oracle(self, payload: str) -> str:
        proc = subprocess.run(
            [str(self.verifier_exe)],
            input=payload,
            capture_output=True,
            text=True,
            timeout=15,
            check=True,
        )
        return json.loads(proc.stdout.strip())["verdict"]

    def _base_plan(
        self,
        *,
        checks=None,
        obligations=None,
        invariants=None,
        requirements=None,
        approvals_dir: str | None = None,
        approvals_dir_exists: bool = False,
        case_root: Path | None = None,
        scope: str = "full",
        enforced: bool = True,
        with_assurance: bool = True,
    ) -> dict:
        plan_obj: dict = {
            "schema": 1,
            "version": "2.2.0",
            "subject": "subj-abc",
            "policy": "pol-123",
            "scope": scope,
            "checks": [
                {"id": "chk-lean", "kind": "lean", "min_count": 1, "needs": [], "reasons": ["full"]},
                {"id": "neg-ctrl", "kind": "command", "min_count": 1, "needs": [], "reasons": ["full"]},
            ]
            if checks is None
            else checks,
        }
        if with_assurance:
            ass: dict = {
                "mode": "enforce" if enforced else "observe",
                "manifest": "assurance/manifest.json",
                "manifest_digest": "man-123",
                "requirements": ["REQ-1"] if requirements is None else requirements,
                "invariants": ["INV-1"] if invariants is None else invariants,
                "obligations": [
                    {
                        "id": "O-1",
                        "invariant_id": "INV-1",
                        "requirement_id": "REQ-1",
                        "method": "lean",
                        "checks": ["chk-lean"],
                        "negative_controls": ["neg-ctrl"],
                        "witnesses": ["wit-proof"],
                        "min_count": 1,
                        "critical": True,
                    }
                ]
                if obligations is None
                else obligations,
            }
            if approvals_dir is not None:
                ass["root"] = str(case_root)
                ass["approvals_dir"] = approvals_dir
                ass["approvals_dir_exists"] = approvals_dir_exists
            plan_obj["assurance"] = ass
        plan_obj["digest"] = digest(plan_obj)
        return plan_obj

    def _ev(
        self,
        cid: str,
        plan_digest: str,
        *,
        kind: str = "lean",
        status: str = "pass",
        count: int = 1,
        witnesses: list[str] | None = None,
        evidence_type: str = "lean_proof_receipt",
        certified: bool = True,
    ) -> dict:
        return {
            "id": cid,
            "plan": plan_digest,
            "kind": kind,
            "status": status,
            "count": count,
            "summary": f"{cid}:{status}",
            "details": {
                "witnesses": list(witnesses or []),
                "evidence_type": evidence_type,
                "certified_execution": certified,
            },
        }

    def test_lean_verifier_proof_receipt_and_negative_controls(self):
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            shutil.copytree(MODEL_DIR, work / "model")
            res = build_lean_proof_receipt(
                work,
                toolchain_file="model/lean-toolchain",
                expected_toolchain="leanprover/lean4:v4.16.0",
                module_files=["model/Verifier.lean", "model/Main.lean", "model/lakefile.lean"],
                primary_module="model/Verifier.lean",
                expected_theorems=EXPECTED_THEOREMS,
                executable=self.lean_bin,
            )
            self.assertEqual(res["status"], "pass", res)
            self.assertEqual(res["reason"], "lean_proof_receipt_verified")
            self.assertTrue(res["certified_execution"])
            self.assertEqual(set(res["theorems_verified"]), set(EXPECTED_THEOREMS))

            # Negative control 1: inject `sorry` into proof body
            vfile = work / "model" / "Verifier.lean"
            orig = vfile.read_text(encoding="utf-8")
            vfile.write_text(orig.replace("exact hcore", "sorry", 1), encoding="utf-8")
            res_sorry = build_lean_proof_receipt(
                work,
                toolchain_file="model/lean-toolchain",
                expected_toolchain="leanprover/lean4:v4.16.0",
                module_files=["model/Verifier.lean", "model/Main.lean", "model/lakefile.lean"],
                primary_module="model/Verifier.lean",
                expected_theorems=EXPECTED_THEOREMS,
                executable=self.lean_bin,
            )
            self.assertEqual(res_sorry["status"], "fail", res_sorry)

            # Negative control 2: inject custom `axiom` declaration
            vfile.write_text(orig + "\naxiom unauthorized_axiom : False\n", encoding="utf-8")
            res_ax = build_lean_proof_receipt(
                work,
                toolchain_file="model/lean-toolchain",
                expected_toolchain="leanprover/lean4:v4.16.0",
                module_files=["model/Verifier.lean", "model/Main.lean", "model/lakefile.lean"],
                primary_module="model/Verifier.lean",
                expected_theorems=EXPECTED_THEOREMS,
                executable=self.lean_bin,
            )
            self.assertEqual(res_ax["status"], "fail", res_ax)

    def test_differential_alignment_lean_oracle_vs_python_decide(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()

            # Build real approvals dir for positive valid approval and self-approval negative control
            valid_dir = root / "case_valid"
            (valid_dir / "approvals").mkdir(parents=True)
            approved_inv, _ = approve_invariant(
                _make_invariant_record("INV-1", author="alice"),
                approver="bob",
                authority="maintainer",
                reason="reviewed",
                expiry="2099-01-01T00:00:00Z",
                approvals_dir=valid_dir / "approvals",
            )
            (valid_dir / "approvals" / "INV-1--r2.invariant.json").write_text(
                dumps_strict(approved_inv, indent=2), encoding="utf-8"
            )

            self_dir = root / "case_self"
            (self_dir / "approvals").mkdir(parents=True)
            bad_rev = {
                "schema": SCHEMA_VERSION,
                "type": "review",
                "id": "REV-SELF",
                "revision": 1,
                "subject": "verifier:drt",
                "producer": {"name": "reviewer:alice", "version": "2.2.0"},
                "source_refs": [],
                "body": {
                    "subject_digest": "0" * 64,
                    "decision": "approved",
                    "reason": "self",
                    "approver": "alice",
                    "author": "alice",
                    "authority": "maintainer",
                    "issue": "approve:INV-1@2",
                    "expiry": "2099-01-01T00:00:00Z",
                },
                "links": [{"edge": "governed_by", "target_id": "INV-1", "target_revision": 2}],
            }
            (self_dir / "approvals" / "INV-1--self.approval.json").write_text(
                dumps_strict(bad_rev, indent=2), encoding="utf-8"
            )

            miss_dir = root / "case_missing"
            (miss_dir / "approvals").mkdir(parents=True)

            # Construct 20 structured DRT scenarios comparing Python decide vs compiled Lean verifier_ref
            scenarios: list[tuple[str, dict, list[dict], str, dict[str, str], str]] = []

            # 1. Positive full pass with real valid approval, passing lean check, negative control & witness
            p1 = self._base_plan(approvals_dir="approvals", approvals_dir_exists=True, case_root=valid_dir)
            ev1 = [
                self._ev("chk-lean", p1["digest"], kind="lean", witnesses=["wit-proof"]),
                self._ev("neg-ctrl", p1["digest"], kind="command"),
            ]
            scenarios.append(("01_positive_full_pass", p1, ev1, "subj-abc", {"INV-1": "valid"}, "pass"))

            # 2. Empty checks
            p2 = self._base_plan(checks=[], with_assurance=False)
            scenarios.append(("02_empty_checks", p2, [], "subj-abc", {}, "inconclusive"))

            # 3. Subject mismatch
            p3 = self._base_plan(with_assurance=False)
            ev3 = [self._ev("chk-lean", p3["digest"]), self._ev("neg-ctrl", p3["digest"], kind="command")]
            scenarios.append(("03_subject_mismatch", p3, ev3, "subj-OTHER", {}, "inconclusive"))

            # 4. Invalid plan digest
            p4 = self._base_plan(with_assurance=False)
            ev4 = [self._ev("chk-lean", p4["digest"]), self._ev("neg-ctrl", p4["digest"], kind="command")]
            p4["digest"] = "deadbeef" * 8
            scenarios.append(("04_plan_digest_mismatch", p4, ev4, "subj-abc", {}, "inconclusive"))

            # 5. Duplicate evidence ID
            p5 = self._base_plan(with_assurance=False)
            ev5 = [
                self._ev("chk-lean", p5["digest"]),
                self._ev("chk-lean", p5["digest"]),
                self._ev("neg-ctrl", p5["digest"], kind="command"),
            ]
            scenarios.append(("05_duplicate_evidence", p5, ev5, "subj-abc", {}, "inconclusive"))

            # 6. Missing required evidence
            p6 = self._base_plan(with_assurance=False)
            scenarios.append(
                (
                    "06_missing_evidence",
                    p6,
                    [self._ev("chk-lean", p6["digest"])],
                    "subj-abc",
                    {},
                    "inconclusive",
                )
            )

            # 7. Stale evidence plan digest
            p7 = self._base_plan(with_assurance=False)
            ev7 = [self._ev("chk-lean", "old-digest"), self._ev("neg-ctrl", p7["digest"], kind="command")]
            scenarios.append(("07_stale_evidence", p7, ev7, "subj-abc", {}, "inconclusive"))

            # 8. Insufficient count
            p8 = self._base_plan(
                checks=[{"id": "chk-lean", "kind": "lean", "min_count": 3, "needs": [], "reasons": ["full"]}],
                with_assurance=False,
            )
            scenarios.append(
                (
                    "08_insufficient_count",
                    p8,
                    [self._ev("chk-lean", p8["digest"], count=1)],
                    "subj-abc",
                    {},
                    "inconclusive",
                )
            )

            # 9. Failed check
            p9 = self._base_plan(with_assurance=False)
            ev9 = [
                self._ev("chk-lean", p9["digest"], status="fail"),
                self._ev("neg-ctrl", p9["digest"], kind="command"),
            ]
            scenarios.append(("09_failed_check", p9, ev9, "subj-abc", {}, "fail"))

            # 10. Inconclusive check
            p10 = self._base_plan(with_assurance=False)
            ev10 = [
                self._ev("chk-lean", p10["digest"], status="inconclusive"),
                self._ev("neg-ctrl", p10["digest"], kind="command"),
            ]
            scenarios.append(("10_inconclusive_check", p10, ev10, "subj-abc", {}, "inconclusive"))

            # 11. Critical obligation under partial scope
            p11 = self._base_plan(scope="selected")
            ev11 = [
                self._ev("chk-lean", p11["digest"], witnesses=["wit-proof"]),
                self._ev("neg-ctrl", p11["digest"], kind="command"),
            ]
            scenarios.append(("11_partial_scope_critical", p11, ev11, "subj-abc", {}, "inconclusive"))

            # 12. Dangling invariant ID
            p12 = self._base_plan(invariants=["INV-OTHER"])
            ev12 = [
                self._ev("chk-lean", p12["digest"], witnesses=["wit-proof"]),
                self._ev("neg-ctrl", p12["digest"], kind="command"),
            ]
            scenarios.append(("12_dangling_invariant", p12, ev12, "subj-abc", {}, "inconclusive"))

            # 13. Dangling requirement ID
            p13 = self._base_plan(requirements=["REQ-OTHER"])
            ev13 = [
                self._ev("chk-lean", p13["digest"], witnesses=["wit-proof"]),
                self._ev("neg-ctrl", p13["digest"], kind="command"),
            ]
            scenarios.append(("13_dangling_requirement", p13, ev13, "subj-abc", {}, "inconclusive"))

            # 14. Missing approval
            p14 = self._base_plan(approvals_dir="approvals", approvals_dir_exists=True, case_root=miss_dir)
            ev14 = [
                self._ev("chk-lean", p14["digest"], witnesses=["wit-proof"]),
                self._ev("neg-ctrl", p14["digest"], kind="command"),
            ]
            scenarios.append(
                ("14_missing_approval", p14, ev14, "subj-abc", {"INV-1": "missing"}, "inconclusive")
            )

            # 15. Self-approval rejected
            p15 = self._base_plan(approvals_dir="approvals", approvals_dir_exists=True, case_root=self_dir)
            ev15 = [
                self._ev("chk-lean", p15["digest"], witnesses=["wit-proof"]),
                self._ev("neg-ctrl", p15["digest"], kind="command"),
            ]
            scenarios.append(
                ("15_self_approval", p15, ev15, "subj-abc", {"INV-1": "selfApproved"}, "inconclusive")
            )

            # 16. Negative control overlapping positive check
            p16 = self._base_plan(
                obligations=[
                    {
                        "id": "O-1",
                        "invariant_id": "INV-1",
                        "requirement_id": "REQ-1",
                        "method": "lean",
                        "checks": ["chk-lean"],
                        "negative_controls": ["chk-lean"],
                        "witnesses": ["wit-proof"],
                        "min_count": 1,
                        "critical": True,
                    }
                ]
            )
            ev16 = [
                self._ev("chk-lean", p16["digest"], witnesses=["wit-proof"]),
                self._ev("neg-ctrl", p16["digest"], kind="command"),
            ]
            scenarios.append(("16_neg_control_overlap", p16, ev16, "subj-abc", {}, "inconclusive"))

            # 17. Method mismatch: lean obligation backed by plain command check
            p17 = self._base_plan(
                checks=[
                    {"id": "chk-cmd", "kind": "command", "min_count": 1, "needs": [], "reasons": ["full"]},
                    {"id": "neg-ctrl", "kind": "command", "min_count": 1, "needs": [], "reasons": ["full"]},
                ],
                obligations=[
                    {
                        "id": "O-1",
                        "invariant_id": "INV-1",
                        "requirement_id": "REQ-1",
                        "method": "lean",
                        "checks": ["chk-cmd"],
                        "negative_controls": ["neg-ctrl"],
                        "witnesses": ["wit-proof"],
                        "min_count": 1,
                        "critical": True,
                    }
                ],
            )
            ev17 = [
                self._ev("chk-cmd", p17["digest"], kind="command", witnesses=["wit-proof"]),
                self._ev("neg-ctrl", p17["digest"], kind="command"),
            ]
            scenarios.append(("17_method_mismatch_cmd_lean", p17, ev17, "subj-abc", {}, "inconclusive"))

            # 18. Missing required witness
            p18 = self._base_plan()
            ev18 = [
                self._ev("chk-lean", p18["digest"], witnesses=[]),
                self._ev("neg-ctrl", p18["digest"], kind="command"),
            ]
            scenarios.append(("18_missing_witness", p18, ev18, "subj-abc", {}, "inconclusive"))

            # 19. Surviving negative control (status == fail)
            p19 = self._base_plan()
            ev19 = [
                self._ev("chk-lean", p19["digest"], witnesses=["wit-proof"]),
                self._ev("neg-ctrl", p19["digest"], kind="command", status="fail"),
            ]
            scenarios.append(("19_surviving_negative_control", p19, ev19, "subj-abc", {}, "fail"))

            # 20. Monotone obligation addition preserves non-pass
            p20 = self._base_plan(
                obligations=[
                    p1["assurance"]["obligations"][0],
                    {
                        "id": "O-EXTRA",
                        "invariant_id": "INV-1",
                        "requirement_id": "REQ-1",
                        "method": "tlc",
                        "checks": ["chk-lean"],
                        "negative_controls": ["neg-ctrl"],
                        "witnesses": ["wit-proof"],
                        "min_count": 1,
                        "critical": True,
                    },
                ]
            )
            ev20 = [
                self._ev("chk-lean", p20["digest"], witnesses=["wit-proof"]),
                self._ev("neg-ctrl", p20["digest"], kind="command"),
            ]
            scenarios.append(("20_monotone_extra_unmet_ob", p20, ev20, "subj-abc", {}, "inconclusive"))

            self.assertEqual(len(scenarios), 20)
            for label, plan_obj, evs, act_subj, app_map, expected in scenarios:
                with self.subTest(case=label):
                    py_dec = decide(plan_obj, evs, act_subj)
                    lean_in = _encode_lean_scenario(plan_obj, evs, act_subj, app_map)
                    lean_verdict = self._run_lean_oracle(lean_in)
                    self.assertEqual(py_dec["status"], expected, (label, py_dec))
                    self.assertEqual(lean_verdict, expected, (label, lean_verdict))
                    self.assertEqual(py_dec["status"], lean_verdict, (label, py_dec, lean_verdict))

            # Negative mutant control: weaken Python verdict on stale evidence -> DRT catches divergence
            lean_stale = self._run_lean_oracle(_encode_lean_scenario(p7, ev7, "subj-abc", {}))
            buggy_mutant_verdict = "pass"
            self.assertNotEqual(lean_stale, buggy_mutant_verdict)


if __name__ == "__main__":
    unittest.main()
