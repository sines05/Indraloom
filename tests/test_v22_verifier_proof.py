"""Wave D (v2.2) tests: Lean 4 Verifier 12-theorem proof receipt and JSON Differential Reference Testing (DRT)."""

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
from indraloom.config import KINDS as CONFIG_KINDS
from indraloom.core import decide, digest
from indraloom.formal import build_lean_proof_receipt, verify_lean_proof_receipt

ROOT = Path(__file__).resolve().parents[1]
MODEL_DIR = ROOT / "examples" / "assurance" / "verifier" / "model"

ALL_CHECK_KINDS = sorted(CONFIG_KINDS)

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
        "(hmiss : hasValidApproval pol.approvals ob.invariantId = false) : "
        "decide p evList ≠ Verdict.pass"
    ),
    "Verifier.self_approval_never_pass": (
        "theorem Verifier.self_approval_never_pass (p : Plan) (pol : AssurancePolicy) "
        "(ob : Obligation) (evList : List Evidence) (hass : p.assurance = some pol) "
        "(henf : pol.enforced = true) (hreq : pol.approvalsRequired = true) "
        "(hdir : pol.approvalsDirOk = true) (hob : ob ∈ pol.obligations) "
        "(hself : AllApprovalsSelf pol.approvals ob.invariantId) : "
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
    "Verifier.empty_obligation_checks_never_pass": (
        "theorem Verifier.empty_obligation_checks_never_pass (p : Plan) (pol : AssurancePolicy) "
        "(ob : Obligation) (evList : List Evidence) (hass : p.assurance = some pol) "
        "(henf : pol.enforced = true) (hob : ob ∈ pol.obligations) (hempty : ob.checks = []) : "
        "decide p evList ≠ Verdict.pass"
    ),
    "Verifier.unknown_method_never_pass": (
        "theorem Verifier.unknown_method_never_pass (p : Plan) (pol : AssurancePolicy) "
        "(ob : Obligation) (tok : String) (evList : List Evidence) (hass : p.assurance = some pol) "
        "(henf : pol.enforced = true) (hob : ob ∈ pol.obligations) "
        "(htok : tok ∈ ob.methodTokens) (hunk : isKnownMethodToken tok = false) : "
        "decide p evList ≠ Verdict.pass"
    ),
    "Verifier.unbound_required_obligation_never_pass": (
        "theorem Verifier.unbound_required_obligation_never_pass (p : Plan) (pol : AssurancePolicy) "
        "(evList : List Evidence) (hass : p.assurance = some pol) (henf : pol.enforced = true) "
        "(hunbound : pol.unboundRequiredObligations ≠ []) : decide p evList ≠ Verdict.pass"
    ),
    "Verifier.obligations_monotone_non_pass": (
        "theorem Verifier.obligations_monotone_non_pass (p : Plan) (pol : AssurancePolicy) "
        "(extra : Obligation) (evList : List Evidence) (hass : p.assurance = some pol) "
        "(henf : pol.enforced = true) (hnon : decide p evList ≠ Verdict.pass) : "
        "decide (withObligation p pol extra) evList ≠ Verdict.pass"
    ),
    "Verifier.contradictory_unbound_never_pass": (
        "theorem Verifier.contradictory_unbound_never_pass (p : Plan) (pol : AssurancePolicy) "
        "(ob : Obligation) (evList : List Evidence) (hass : p.assurance = some pol) "
        "(henf : pol.enforced = true) (hob : ob ∈ pol.obligations) "
        "(hcon : ob.id ∈ pol.unboundRequiredObligations) : decide p evList ≠ Verdict.pass"
    ),
    "Verifier.malformed_evidence_never_pass": (
        "theorem Verifier.malformed_evidence_never_pass (p : Plan) (evList : List Evidence) "
        "(ev : Evidence) (hmem : ev ∈ evList) "
        "(hbad : ev.summaryNonEmpty = false ∨ ev.detailsValid = false ∨ ev.countValid = false) : "
        "decide p evList ≠ Verdict.pass"
    ),
}

_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _find_tool(name: str) -> str | None:
    env_override = os.environ.get(f"INDRALOOM_{name.upper()}", "").strip()
    if env_override and Path(env_override).is_file():
        return env_override
    found = shutil.which(name)
    if found:
        return found
    elan = Path.home() / ".elan" / "bin" / name
    if elan.is_file():
        return str(elan)
    return None


def _encode_json_scenario(
    plan_obj: dict,
    evidence: list[dict],
    actual_subject: str,
    approvals: list[dict] | None = None,
) -> str:
    computed_digest = digest({k: v for k, v in plan_obj.items() if k != "digest"})
    encoded_evs = []
    for ev in evidence:
        if not isinstance(ev, dict):
            encoded_evs.append(ev)
            continue
        ev_copy = json.loads(json.dumps(ev))
        det = ev_copy.get("details")
        if isinstance(det, dict):
            src_sha = det.get("source_closure_sha256")
            tr_sha = det.get("transcript_closure_sha256")
            thms = det.get("theorems_verified")
            det["lean_receipt_ok"] = bool(
                isinstance(src_sha, str)
                and isinstance(tr_sha, str)
                and _HEX64.fullmatch(src_sha)
                and set(src_sha) != {"0"}
                and src_sha == tr_sha
                and isinstance(thms, dict)
                and bool(thms)
                and all(
                    v is not False and not (isinstance(v, dict) and v.get("verified") is False)
                    for v in thms.values()
                )
            )
        encoded_evs.append(ev_copy)
    return json.dumps(
        {
            "plan": plan_obj,
            "computed_digest": computed_digest,
            "actual_subject": actual_subject,
            "approvals": approvals or [],
            "evidence": encoded_evs,
        }
    )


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
        cls.verifier_exe: Path | None = None
        if cls.lean_bin and cls.lake_bin:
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
        assert self.verifier_exe is not None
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
        unbound_required=None,
        approvals_dir: str | None = None,
        approvals_dir_exists: bool = False,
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
                "unbound_required_obligations": list(unbound_required or []),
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
        count: object = 1,
        summary: object = "ok",
        details: object = None,
        witnesses: list[str] | None = None,
        evidence_type: str = "lean_proof_receipt",
        certified: bool = True,
    ) -> dict:
        det = (
            details
            if details is not None
            else {
                "witnesses": list(witnesses or []),
                "evidence_type": evidence_type,
                "certified_execution": certified,
            }
        )
        ev = {
            "id": cid,
            "plan": plan_digest,
            "kind": kind,
            "status": status,
            "count": count,
            "details": det,
        }
        if summary is not None:
            ev["summary"] = summary
        return ev

    def test_lean_verifier_proof_receipt_and_negative_controls(self):
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            shutil.copytree(MODEL_DIR, work / "model")
            vfile = work / "model" / "Verifier.lean"
            orig = vfile.read_text(encoding="utf-8")

            if self.lean_bin is None:
                unavail = build_lean_proof_receipt(
                    work,
                    toolchain_file="model/lean-toolchain",
                    expected_toolchain="leanprover/lean4:v4.16.0",
                    module_files=["model/Verifier.lean", "model/Main.lean", "model/lakefile.lean"],
                    primary_module="model/Verifier.lean",
                    expected_theorems=EXPECTED_THEOREMS,
                    executable=None,
                )
                self.assertEqual(unavail["status"], "inconclusive")
                self.assertEqual(unavail["reason"], "lean_toolchain_unavailable")
                vfile.write_text(orig.replace("exact hcore", "sorry", 1), encoding="utf-8")
                res_sorry = verify_lean_proof_receipt(
                    work,
                    toolchain_file="model/lean-toolchain",
                    expected_toolchain="leanprover/lean4:v4.16.0",
                    module_files=["model/Verifier.lean", "model/Main.lean", "model/lakefile.lean"],
                    primary_module="model/Verifier.lean",
                    expected_theorems=EXPECTED_THEOREMS,
                    transcript="",
                )
                self.assertEqual(res_sorry["status"], "fail")
                return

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

            # Real approvals dirs on disk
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
            valid_lean_app = [
                {
                    "inv_id": "INV-1",
                    "author": "alice",
                    "approver": "bob",
                    "expired": False,
                    "digest_valid": True,
                    "invariant_present": True,
                    "decision_approved": True,
                }
            ]

            self_dir = root / "case_self"
            (self_dir / "approvals").mkdir(parents=True)
            (self_dir / "approvals" / "INV-1.invariant.json").write_text(
                dumps_strict(_make_invariant_record("INV-1", author="alice", state="approved"), indent=2),
                encoding="utf-8",
            )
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
                    "issue": "approve:INV-1@1",
                    "expiry": "2099-01-01T00:00:00Z",
                },
                "links": [{"edge": "governed_by", "target_id": "INV-1", "target_revision": 1}],
            }
            (self_dir / "approvals" / "INV-1--self.approval.json").write_text(
                dumps_strict(bad_rev, indent=2), encoding="utf-8"
            )
            self_lean_app = [
                {
                    "inv_id": "INV-1",
                    "author": "alice",
                    "approver": "alice",
                    "expired": False,
                    "digest_valid": True,
                    "invariant_present": True,
                    "decision_approved": True,
                }
            ]

            miss_dir = root / "case_missing"
            (miss_dir / "approvals").mkdir(parents=True)

            # Format: (label, plan_obj, evs, actual_subj, root_dir, lean_approvals, expected)
            scenarios: list[tuple[str, dict, list[dict], str, Path | None, list[dict], str]] = []

            # 1. Positive full pass with real valid approval
            p1 = self._base_plan(approvals_dir="approvals", approvals_dir_exists=True)
            ev1 = [
                self._ev("chk-lean", p1["digest"], kind="lean", witnesses=["wit-proof"]),
                self._ev("neg-ctrl", p1["digest"], kind="command"),
            ]
            scenarios.append(
                ("01_positive_full_pass", p1, ev1, "subj-abc", valid_dir, valid_lean_app, "pass")
            )

            # 2-10 Core checks
            p2 = self._base_plan(checks=[], with_assurance=False)
            scenarios.append(("02_empty_checks", p2, [], "subj-abc", None, [], "inconclusive"))

            p3 = self._base_plan(with_assurance=False)
            ev3 = [self._ev("chk-lean", p3["digest"]), self._ev("neg-ctrl", p3["digest"], kind="command")]
            scenarios.append(("03_subject_mismatch", p3, ev3, "subj-OTHER", None, [], "inconclusive"))

            p4 = self._base_plan(with_assurance=False)
            ev4 = [self._ev("chk-lean", p4["digest"]), self._ev("neg-ctrl", p4["digest"], kind="command")]
            p4["digest"] = "deadbeef" * 8
            scenarios.append(("04_plan_digest_mismatch", p4, ev4, "subj-abc", None, [], "inconclusive"))

            p5 = self._base_plan(with_assurance=False)
            ev5 = [
                self._ev("chk-lean", p5["digest"]),
                self._ev("chk-lean", p5["digest"]),
                self._ev("neg-ctrl", p5["digest"], kind="command"),
            ]
            scenarios.append(("05_duplicate_evidence", p5, ev5, "subj-abc", None, [], "inconclusive"))

            p6 = self._base_plan(with_assurance=False)
            scenarios.append(
                (
                    "06_missing_evidence",
                    p6,
                    [self._ev("chk-lean", p6["digest"])],
                    "subj-abc",
                    None,
                    [],
                    "inconclusive",
                )
            )

            p7 = self._base_plan(with_assurance=False)
            ev7 = [self._ev("chk-lean", "old-digest"), self._ev("neg-ctrl", p7["digest"], kind="command")]
            scenarios.append(("07_stale_evidence", p7, ev7, "subj-abc", None, [], "inconclusive"))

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
                    None,
                    [],
                    "inconclusive",
                )
            )

            p9 = self._base_plan(with_assurance=False)
            scenarios.append(
                (
                    "09_failed_check",
                    p9,
                    [
                        self._ev("chk-lean", p9["digest"], status="fail"),
                        self._ev("neg-ctrl", p9["digest"], kind="command"),
                    ],
                    "subj-abc",
                    None,
                    [],
                    "fail",
                )
            )

            p10 = self._base_plan(with_assurance=False)
            scenarios.append(
                (
                    "10_inconclusive_check",
                    p10,
                    [
                        self._ev("chk-lean", p10["digest"], status="inconclusive"),
                        self._ev("neg-ctrl", p10["digest"], kind="command"),
                    ],
                    "subj-abc",
                    None,
                    [],
                    "inconclusive",
                )
            )

            # 11-20 Obligation & Assurance checks
            p11 = self._base_plan(scope="selected")
            ev11 = [
                self._ev("chk-lean", p11["digest"], witnesses=["wit-proof"]),
                self._ev("neg-ctrl", p11["digest"], kind="command"),
            ]
            scenarios.append(("11_partial_scope_critical", p11, ev11, "subj-abc", None, [], "inconclusive"))

            p12 = self._base_plan(invariants=["INV-OTHER"])
            scenarios.append(
                (
                    "12_dangling_invariant",
                    p12,
                    [
                        self._ev("chk-lean", p12["digest"], witnesses=["wit-proof"]),
                        self._ev("neg-ctrl", p12["digest"], kind="command"),
                    ],
                    "subj-abc",
                    None,
                    [],
                    "inconclusive",
                )
            )

            p13 = self._base_plan(requirements=["REQ-OTHER"])
            scenarios.append(
                (
                    "13_dangling_requirement",
                    p13,
                    [
                        self._ev("chk-lean", p13["digest"], witnesses=["wit-proof"]),
                        self._ev("neg-ctrl", p13["digest"], kind="command"),
                    ],
                    "subj-abc",
                    None,
                    [],
                    "inconclusive",
                )
            )

            p14 = self._base_plan(approvals_dir="approvals", approvals_dir_exists=True)
            ev14 = [
                self._ev("chk-lean", p14["digest"], witnesses=["wit-proof"]),
                self._ev("neg-ctrl", p14["digest"], kind="command"),
            ]
            scenarios.append(("14_missing_approval", p14, ev14, "subj-abc", miss_dir, [], "inconclusive"))

            p15 = self._base_plan(approvals_dir="approvals", approvals_dir_exists=True)
            ev15 = [
                self._ev("chk-lean", p15["digest"], witnesses=["wit-proof"]),
                self._ev("neg-ctrl", p15["digest"], kind="command"),
            ]
            scenarios.append(
                ("15_self_approval", p15, ev15, "subj-abc", self_dir, self_lean_app, "inconclusive")
            )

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
            scenarios.append(("16_neg_control_overlap", p16, ev16, "subj-abc", None, [], "inconclusive"))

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
            scenarios.append(("17_method_mismatch_cmd_lean", p17, ev17, "subj-abc", None, [], "inconclusive"))

            p18 = self._base_plan()
            ev18 = [
                self._ev("chk-lean", p18["digest"], witnesses=[]),
                self._ev("neg-ctrl", p18["digest"], kind="command"),
            ]
            scenarios.append(("18_missing_witness", p18, ev18, "subj-abc", None, [], "inconclusive"))

            p19 = self._base_plan()
            ev19 = [
                self._ev("chk-lean", p19["digest"], witnesses=["wit-proof"]),
                self._ev("neg-ctrl", p19["digest"], kind="command", status="fail"),
            ]
            scenarios.append(("19_surviving_negative_control", p19, ev19, "subj-abc", None, [], "fail"))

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
            scenarios.append(("20_monotone_extra_unmet_ob", p20, ev20, "subj-abc", None, [], "inconclusive"))

            # B3/B4 closed-review cases: unknown methods, checks=[], unverified plugin receipt, unbound_required
            p21 = self._base_plan(
                checks=[{"id": "c1", "kind": "command", "min_count": 1, "needs": [], "reasons": ["full"]}],
                obligations=[
                    {
                        "id": "O-U",
                        "invariant_id": "INV-1",
                        "requirement_id": "REQ-1",
                        "method": "lean4",
                        "checks": ["c1"],
                        "negative_controls": [],
                        "witnesses": [],
                        "min_count": 1,
                        "critical": True,
                    }
                ],
            )
            scenarios.append(
                (
                    "21_unknown_method_lean4",
                    p21,
                    [self._ev("c1", p21["digest"], kind="command")],
                    "subj-abc",
                    None,
                    [],
                    "inconclusive",
                )
            )

            p22 = self._base_plan(
                checks=[{"id": "c1", "kind": "command", "min_count": 1, "needs": [], "reasons": ["full"]}],
                obligations=[
                    {
                        "id": "O-E",
                        "invariant_id": "INV-1",
                        "requirement_id": "REQ-1",
                        "method": "lean",
                        "checks": [],
                        "negative_controls": [],
                        "witnesses": [],
                        "min_count": 1,
                        "critical": True,
                    }
                ],
            )
            scenarios.append(
                (
                    "22_empty_obligation_checks",
                    p22,
                    [self._ev("c1", p22["digest"], kind="command")],
                    "subj-abc",
                    None,
                    [],
                    "inconclusive",
                )
            )

            p23 = self._base_plan(
                checks=[{"id": "c1", "kind": "plugin", "min_count": 1, "needs": [], "reasons": ["full"]}],
                obligations=[
                    {
                        "id": "O-P",
                        "invariant_id": "INV-1",
                        "requirement_id": "REQ-1",
                        "method": "lean",
                        "checks": ["c1"],
                        "negative_controls": [],
                        "witnesses": [],
                        "min_count": 1,
                        "critical": True,
                    }
                ],
            )
            scenarios.append(
                (
                    "23_plugin_omitted_certified_exec",
                    p23,
                    [
                        self._ev(
                            "c1",
                            p23["digest"],
                            kind="plugin",
                            details={"evidence_type": "lean_proof_receipt"},
                        )
                    ],
                    "subj-abc",
                    None,
                    [],
                    "inconclusive",
                )
            )

            p24 = self._base_plan(unbound_required=["OBL-EFFECT-SAFETY"])
            scenarios.append(
                (
                    "24_unbound_required_obligation",
                    p24,
                    [
                        self._ev("chk-lean", p24["digest"], witnesses=["wit-proof"]),
                        self._ev("neg-ctrl", p24["digest"], kind="command"),
                    ],
                    "subj-abc",
                    None,
                    [],
                    "inconclusive",
                )
            )

            # B4 delimiter-adversarial witnesses (pipe & comma inside JSON strings)
            p25 = self._base_plan(
                checks=[{"id": "c1", "kind": "command", "min_count": 1, "needs": [], "reasons": ["full"]}],
                obligations=[
                    {
                        "id": "O-W1",
                        "invariant_id": "INV-1",
                        "requirement_id": "REQ-1",
                        "method": "command",
                        "checks": ["c1"],
                        "negative_controls": [],
                        "witnesses": ["a", "b"],
                        "min_count": 1,
                        "critical": True,
                    }
                ],
            )
            scenarios.append(
                (
                    "25_witness_split_vs_joined_comma",
                    p25,
                    [self._ev("c1", p25["digest"], kind="command", witnesses=["a,b"])],
                    "subj-abc",
                    None,
                    [],
                    "inconclusive",
                )
            )

            p26 = self._base_plan(
                checks=[{"id": "c1", "kind": "command", "min_count": 1, "needs": [], "reasons": ["full"]}],
                obligations=[
                    {
                        "id": "O-W2",
                        "invariant_id": "INV-1",
                        "requirement_id": "REQ-1",
                        "method": "command",
                        "checks": ["c1"],
                        "negative_controls": [],
                        "witnesses": ["a|b"],
                        "min_count": 1,
                        "critical": True,
                    }
                ],
            )
            scenarios.append(
                (
                    "26_witness_pipe_missing",
                    p26,
                    [self._ev("c1", p26["digest"], kind="command", witnesses=[])],
                    "subj-abc",
                    None,
                    [],
                    "inconclusive",
                )
            )
            scenarios.append(
                (
                    "27_witness_pipe_present",
                    p26,
                    [self._ev("c1", p26["digest"], kind="command", witnesses=["a|b"])],
                    "subj-abc",
                    None,
                    [],
                    "pass",
                )
            )

            # B4 _valid() checks: empty summary, missing summary, invalid details, bool count
            p28 = self._base_plan(with_assurance=False)
            scenarios.append(
                (
                    "28_empty_summary",
                    p28,
                    [
                        self._ev("chk-lean", p28["digest"], summary="   "),
                        self._ev("neg-ctrl", p28["digest"], kind="command"),
                    ],
                    "subj-abc",
                    None,
                    [],
                    "inconclusive",
                )
            )
            scenarios.append(
                (
                    "29_missing_summary",
                    p28,
                    [
                        self._ev("chk-lean", p28["digest"], summary=None),
                        self._ev("neg-ctrl", p28["digest"], kind="command"),
                    ],
                    "subj-abc",
                    None,
                    [],
                    "inconclusive",
                )
            )
            scenarios.append(
                (
                    "30_invalid_details_list",
                    p28,
                    [
                        self._ev("chk-lean", p28["digest"], details=["bad"]),
                        self._ev("neg-ctrl", p28["digest"], kind="command"),
                    ],
                    "subj-abc",
                    None,
                    [],
                    "inconclusive",
                )
            )

            # B4 duplicate first-wins semantics on obligation checks
            p31 = self._base_plan(
                checks=[{"id": "c1", "kind": "command", "min_count": 1, "needs": [], "reasons": ["full"]}],
                obligations=[
                    {
                        "id": "O-D",
                        "invariant_id": "INV-1",
                        "requirement_id": "REQ-1",
                        "method": "command",
                        "checks": ["c1"],
                        "negative_controls": [],
                        "witnesses": [],
                        "min_count": 1,
                        "critical": True,
                    }
                ],
            )
            scenarios.append(
                (
                    "31_dup_pass_then_fail_inconclusive",
                    p31,
                    [
                        self._ev("c1", p31["digest"], kind="command", status="pass"),
                        self._ev("c1", p31["digest"], kind="command", status="fail"),
                    ],
                    "subj-abc",
                    None,
                    [],
                    "inconclusive",
                )
            )
            scenarios.append(
                (
                    "32_dup_fail_then_pass_fail",
                    p31,
                    [
                        self._ev("c1", p31["digest"], kind="command", status="fail"),
                        self._ev("c1", p31["digest"], kind="command", status="pass"),
                    ],
                    "subj-abc",
                    None,
                    [],
                    "fail",
                )
            )

            # B4 FULL 27x27 CheckKind mismatch pairs dynamically derived from config.KINDS
            self.assertEqual(len(ALL_CHECK_KINDS), 27)
            for k_spec in ALL_CHECK_KINDS:
                for k_ev in ALL_CHECK_KINDS:
                    if k_spec == k_ev:
                        continue
                    pk = self._base_plan(
                        checks=[
                            {"id": "k1", "kind": k_spec, "min_count": 1, "needs": [], "reasons": ["full"]}
                        ],
                        with_assurance=False,
                    )
                    scenarios.append(
                        (
                            f"kind_mismatch_{k_spec}_vs_{k_ev}",
                            pk,
                            [self._ev("k1", pk["digest"], kind=k_ev)],
                            "subj-abc",
                            None,
                            [],
                            "inconclusive",
                        )
                    )

            # V2 corpus discrepancies (all 6 table rows + raw parser boundary cases)
            p_v2_contradict = self._base_plan(unbound_required=["O-1"])
            scenarios.append(
                (
                    "33_v2_contradictory_unbound_O1",
                    p_v2_contradict,
                    [
                        self._ev("chk-lean", p_v2_contradict["digest"], witnesses=["wit-proof"]),
                        self._ev("neg-ctrl", p_v2_contradict["digest"], kind="command"),
                    ],
                    "subj-abc",
                    None,
                    [],
                    "inconclusive",
                )
            )

            p_v2_surr = self._base_plan(
                checks=[{"id": "c1", "kind": "command", "min_count": 1, "needs": [], "reasons": ["full"]}],
                obligations=[
                    {
                        "id": "O-SURR",
                        "invariant_id": "INV-1",
                        "requirement_id": "REQ-1",
                        "method": "command",
                        "checks": ["c1"],
                        "negative_controls": [],
                        "witnesses": ["😀"],
                        "min_count": 1,
                        "critical": True,
                    }
                ],
            )
            scenarios.append(
                (
                    "34_v2_surrogate_pair_mismatch",
                    p_v2_surr,
                    [self._ev("c1", p_v2_surr["digest"], kind="command", witnesses=["😁"])],
                    "subj-abc",
                    None,
                    [],
                    "inconclusive",
                )
            )
            scenarios.append(
                (
                    "35_v2_surrogate_pair_exact",
                    p_v2_surr,
                    [self._ev("c1", p_v2_surr["digest"], kind="command", witnesses=["😀"])],
                    "subj-abc",
                    None,
                    [],
                    "pass",
                )
            )

            p_v2_mal = self._base_plan(with_assurance=False)
            scenarios.append(
                (
                    "36_v2_evidence_plus_empty_obj",
                    p_v2_mal,
                    [
                        self._ev("chk-lean", p_v2_mal["digest"]),
                        self._ev("neg-ctrl", p_v2_mal["digest"], kind="command"),
                        {},
                    ],
                    "subj-abc",
                    None,
                    [],
                    "inconclusive",
                )
            )
            scenarios.append(
                (
                    "37_v2_evidence_plus_null",
                    p_v2_mal,
                    [
                        self._ev("chk-lean", p_v2_mal["digest"]),
                        self._ev("neg-ctrl", p_v2_mal["digest"], kind="command"),
                        None,
                    ],
                    "subj-abc",
                    None,
                    [],
                    "inconclusive",
                )
            )

            scenarios.append(
                (
                    "38_v2_nbsp_summary",
                    p_v2_mal,
                    [
                        self._ev("chk-lean", p_v2_mal["digest"], summary="\u00a0\u00a0"),
                        self._ev("neg-ctrl", p_v2_mal["digest"], kind="command"),
                    ],
                    "subj-abc",
                    None,
                    [],
                    "inconclusive",
                )
            )

            p_v2_req_int = self._base_plan(
                obligations=[
                    {
                        **p1["assurance"]["obligations"][0],
                        "requirement_id": 123,
                    }
                ]
            )
            scenarios.append(
                (
                    "39_v2_numeric_requirement_id",
                    p_v2_req_int,
                    [
                        self._ev("chk-lean", p_v2_req_int["digest"], witnesses=["wit-proof"]),
                        self._ev("neg-ctrl", p_v2_req_int["digest"], kind="command"),
                    ],
                    "subj-abc",
                    None,
                    [],
                    "inconclusive",
                )
            )

            for sep_label, sep_char in (
                ("newline", "\n"),
                ("plus", "+"),
                ("comma", ","),
                ("slash", "/"),
                ("pipe", "|"),
                ("tab", "\t"),
                ("crlf", "\r\n"),
            ):
                p_sep = self._base_plan(
                    checks=[
                        {"id": "c1", "kind": "command", "min_count": 1, "needs": [], "reasons": ["full"]}
                    ],
                    obligations=[
                        {
                            "id": f"O-SEP-{sep_label}",
                            "invariant_id": "INV-1",
                            "requirement_id": "REQ-1",
                            "method": f"command{sep_char}unit",
                            "checks": ["c1"],
                            "negative_controls": [],
                            "witnesses": [],
                            "min_count": 1,
                            "critical": True,
                        }
                    ],
                )
                scenarios.append(
                    (
                        f"40_v2_method_sep_{sep_label}",
                        p_sep,
                        [self._ev("c1", p_sep["digest"], kind="command")],
                        "subj-abc",
                        None,
                        [],
                        "pass",
                    )
                )

            scenarios.append(
                (
                    "41_v2_string_count",
                    p_v2_mal,
                    [
                        self._ev("chk-lean", p_v2_mal["digest"], count="2"),
                        self._ev("neg-ctrl", p_v2_mal["digest"], kind="command"),
                    ],
                    "subj-abc",
                    None,
                    [],
                    "inconclusive",
                )
            )
            scenarios.append(
                (
                    "42_v2_bool_count",
                    p_v2_mal,
                    [
                        self._ev("chk-lean", p_v2_mal["digest"], count=True),
                        self._ev("neg-ctrl", p_v2_mal["digest"], kind="command"),
                    ],
                    "subj-abc",
                    None,
                    [],
                    "inconclusive",
                )
            )

            for label, plan_obj, evs, act_subj, rdir, app_recs, expected in scenarios:
                with self.subTest(case=label):
                    py_dec = decide(plan_obj, evs, act_subj, root=rdir)
                    self.assertEqual(py_dec["status"], expected, (label, py_dec))
                    if self.verifier_exe is not None:
                        if label == "34_v2_surrogate_pair_mismatch":
                            # Send explicit JSON \uD83D\uDE00 / \uD83D\uDE01 escapes (`ensure_ascii=True`)
                            lean_in = json.dumps(
                                {
                                    "plan": plan_obj,
                                    "computed_digest": digest(
                                        {k: v for k, v in plan_obj.items() if k != "digest"}
                                    ),
                                    "actual_subject": act_subj,
                                    "approvals": app_recs,
                                    "evidence": evs,
                                },
                                ensure_ascii=True,
                            )
                            self.assertIn("\\ud83d\\ude00", lean_in.lower())
                        else:
                            lean_in = _encode_json_scenario(plan_obj, evs, act_subj, app_recs)
                        lean_verdict = self._run_lean_oracle(lean_in)
                        self.assertEqual(lean_verdict, expected, (label, lean_verdict))
                        self.assertEqual(py_dec["status"], lean_verdict, (label, py_dec, lean_verdict))

            # Verify matching pairs across all configured KINDS pass identically in both Python and Lean
            for k in ALL_CHECK_KINDS:
                pk_ok = self._base_plan(
                    checks=[{"id": "k1", "kind": k, "min_count": 1, "needs": [], "reasons": ["full"]}],
                    with_assurance=False,
                )
                ev_ok = [self._ev("k1", pk_ok["digest"], kind=k)]
                py_ok = decide(pk_ok, ev_ok, "subj-abc")
                self.assertEqual(py_ok["status"], "pass", (k, py_ok))
                if self.verifier_exe is not None:
                    self.assertEqual(
                        self._run_lean_oracle(_encode_json_scenario(pk_ok, ev_ok, "subj-abc")),
                        "pass",
                        k,
                    )

            # Verify raw JSON parser hardening boundaries on compiled Lean oracle & Python json/loads_strict
            if self.verifier_exe is not None:
                ok_json = _encode_json_scenario(
                    p1,
                    [
                        self._ev("chk-lean", p1["digest"], witnesses=["wit-proof"]),
                        self._ev("neg-ctrl", p1["digest"], kind="command"),
                    ],
                    "subj-abc",
                )
                self.assertEqual(self._run_lean_oracle(ok_json + " trailing_garbage"), "inconclusive")
                dup_json = ok_json[:-1] + ',"actual_subject":"other"}'
                self.assertEqual(self._run_lean_oracle(dup_json), "inconclusive")
                lone_surr = ok_json.replace("wit-proof", "\\ud83d")
                self.assertEqual(self._run_lean_oracle(lone_surr), "inconclusive")

            # Monotonicity pair check across base vs extended obligation in BOTH Python & Lean
            p_base_mono = self._base_plan()
            ev_mono = [
                self._ev("chk-lean", p_base_mono["digest"], witnesses=["wit-proof"]),
                self._ev("neg-ctrl", p_base_mono["digest"], kind="command"),
            ]
            p_ext_mono = self._base_plan(
                obligations=[
                    p_base_mono["assurance"]["obligations"][0],
                    {
                        "id": "O-MONO",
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
            ev_ext_mono = [
                self._ev("chk-lean", p_ext_mono["digest"], witnesses=["wit-proof"]),
                self._ev("neg-ctrl", p_ext_mono["digest"], kind="command"),
            ]
            self.assertEqual(decide(p_base_mono, ev_mono, "subj-abc")["status"], "pass")
            self.assertEqual(decide(p_ext_mono, ev_ext_mono, "subj-abc")["status"], "inconclusive")
            if self.verifier_exe is not None:
                self.assertEqual(
                    self._run_lean_oracle(_encode_json_scenario(p_base_mono, ev_mono, "subj-abc")), "pass"
                )
                self.assertEqual(
                    self._run_lean_oracle(_encode_json_scenario(p_ext_mono, ev_ext_mono, "subj-abc")),
                    "inconclusive",
                )

            # Real EXECUTED Python mutants in isolated sandboxed subprocesses (NO fake mocks!)
            import sys

            mutant_specs = [
                (
                    "mutant_drop_stale_check",
                    p7,
                    ev7,
                    None,
                    [],
                    "src/indraloom/core.py",
                    'r.get("plan") != p["digest"]',
                    "False",
                ),
                (
                    "mutant_drop_method_mismatch",
                    p17,
                    ev17,
                    None,
                    [],
                    "src/indraloom/assurance/evidence_types.py",
                    # Mutate the decision at the evidence leaf. Removing just the
                    # adapter allowlist now leaves the provenance guard intact.
                    "ok, reason = _matches_method_token(token, ev, trust_policy=trust_policy, check_config=check_config)",
                    'if token == "lean" and ev.get("kind") == "command":\n        return []\n    '
                    "ok, reason = _matches_method_token(token, ev, trust_policy=trust_policy, check_config=check_config)",
                ),
                (
                    "mutant_drop_approval_check",
                    p15,
                    ev15,
                    self_dir,
                    self_lean_app,
                    "src/indraloom/assurance/obligations.py",
                    "if has_approvals_dir:",
                    "if False and has_approvals_dir:",
                ),
                (
                    "mutant_drop_summary_valid",
                    p28,
                    [
                        self._ev("chk-lean", p28["digest"], summary="   "),
                        self._ev("neg-ctrl", p28["digest"], kind="command"),
                    ],
                    None,
                    [],
                    "src/indraloom/core.py",
                    'if not isinstance(result.get("summary"), str) or not result["summary"].strip():',
                    "if False:",
                ),
            ]
            for m_name, mp, mevs, mrdir, mapp, target_rel, needle, repl in mutant_specs:
                with self.subTest(mutant=m_name):
                    clean_py = decide(mp, mevs, "subj-abc", root=mrdir)["status"]
                    self.assertNotEqual(clean_py, "pass")
                    if self.verifier_exe is not None:
                        lean_v = self._run_lean_oracle(_encode_json_scenario(mp, mevs, "subj-abc", mapp))
                        self.assertEqual(clean_py, lean_v, m_name)

                    mut_root = Path(td) / f"src_{m_name}"
                    shutil.copytree(ROOT / "src", mut_root)
                    src_file = mut_root / Path(target_rel).relative_to("src")
                    orig_txt = src_file.read_text(encoding="utf-8")
                    self.assertIn(needle, orig_txt, f"{m_name} pattern missing in {target_rel}")
                    src_file.write_text(orig_txt.replace(needle, repl, 1), encoding="utf-8")

                    driver_code = (
                        "import json, sys\n"
                        f"sys.path.insert(0, {str(mut_root)!r})\n"
                        "from pathlib import Path\n"
                        "from indraloom.core import decide\n"
                        "payload = json.loads(sys.stdin.read())\n"
                        "rdir = Path(payload['root']) if payload['root'] else None\n"
                        "dec = decide(payload['plan'], payload['evs'], 'subj-abc', root=rdir)\n"
                        "print(json.dumps({'verdict': dec['status']}))\n"
                    )
                    mut_proc = subprocess.run(
                        [sys.executable, "-c", driver_code],
                        input=json.dumps({"plan": mp, "evs": mevs, "root": str(mrdir) if mrdir else None}),
                        capture_output=True,
                        text=True,
                        timeout=15,
                        check=True,
                    )
                    mut_verdict = json.loads(mut_proc.stdout.strip())["verdict"]
                    self.assertEqual(mut_verdict, "pass", f"Mutant {m_name} did not bypass when weakened!")
                    if self.verifier_exe is not None:
                        lean_ref = self._run_lean_oracle(_encode_json_scenario(mp, mevs, "subj-abc", mapp))
                        self.assertNotEqual(mut_verdict, lean_ref, f"Lean oracle failed to catch {m_name}!")


if __name__ == "__main__":
    unittest.main()
