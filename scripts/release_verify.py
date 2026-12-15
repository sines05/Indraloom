"""V1 Release Verification Gate: pinned tools, target-bound workers, read-only aggregator, fail-closed checks."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import random
import secrets
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile

from indraloom.assurance.compiler import compile_assurance_plan
from indraloom.assurance.drt import RELEASE_BUDGET, run_campaign, verify_drt_receipt
from indraloom.assurance.provenance import build_and_attest, verify_build
from indraloom.config import load as load_config
from indraloom.core import _inputs, decide as py_decide, digest, run as core_run
from indraloom.design import design as run_design_check
from indraloom.doctor import doctor
from indraloom.formal import build_lean_proof_receipt, formal as formal_adapter, resolve_z3_executable
from indraloom.governance import (
    sign_record_payload,
    verify_bound_job_receipts,
    verify_record_signature,
)
from indraloom.journey import journey as run_journey_check
from indraloom.mutants import mutate as run_mutation_check

ROOT = Path(__file__).resolve().parents[1]

MANDATORY_RELEASE_JOBS: tuple[str, ...] = (
    "root_release_verify",
    "lean_proof_and_m3_drt",
    "tlc_recovery",
    "z3_smt_live",
    "vertical_slices",
    "browser_and_mutation",
    "packaging",
    "policy_approvals",
)

VERIFIER_THEOREMS: dict[str, str] = {
    "Verifier.stale_evidence_never_pass": (
        "theorem Verifier.stale_evidence_never_pass (p : Plan) (evList : List Evidence) "
        "(ev : Evidence) (hmem : ev ∈ evList) (hstale : ev.planDigest ≠ p.planDigest) : "
        "decide p evList ≠ Verdict.pass"
    )
}

DEFAULT_RELEASE_POLICY: dict = {
    "schema": "indraloom.release_policy/v1",
    "mandatory_jobs": list(MANDATORY_RELEASE_JOBS),
    "drt_budget": RELEASE_BUDGET,
    "require_browser": True,
    "required_tlc_configs": ["Recovery.cfg", "RecoveryTwoJobs.cfg"],
    "required_slices": ["budget", "recovery", "ports"],
    "require_z3_live": True,
    "require_proof_receipt_binding": True,
}


def compute_target_context(root: Path) -> dict[str, str | None]:
    """Compute canonical target_subject_digest, target_tree_digest, and combined target_digest."""
    root_res = Path(root).resolve()
    subject_digest = digest(dict(_inputs(root_res)))
    git_head: str | None = None
    git_tree: str | None = None
    git_status = ""
    if (root_res / ".git").exists():
        try:
            h = subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=root_res, capture_output=True, text=True, timeout=10
            )
            if h.returncode == 0:
                git_head = h.stdout.strip() or None
            t = subprocess.run(
                ["git", "rev-parse", "HEAD^{tree}"], cwd=root_res, capture_output=True, text=True, timeout=10
            )
            if t.returncode == 0:
                git_tree = t.stdout.strip() or None
            st = subprocess.run(
                ["git", "status", "--porcelain"], cwd=root_res, capture_output=True, text=True, timeout=10
            )
            if st.returncode == 0:
                git_status = st.stdout
        except (OSError, subprocess.SubprocessError):
            pass

    if git_tree:
        tree_digest = digest(
            {"git_head": git_head, "git_tree": git_tree, "git_status": git_status, "subject": subject_digest}
        )
    else:
        tree_digest = subject_digest

    target_digest = digest({"target_subject_digest": subject_digest, "target_tree_digest": tree_digest})
    return {
        "target_subject_digest": subject_digest,
        "target_tree_digest": tree_digest,
        "target_digest": target_digest,
        "git_head": git_head,
    }


def _make_job_receipt(
    job_id: str,
    status: str,
    target_ctx: dict[str, str | None],
    evidence: dict,
    *,
    reason: str | None = None,
    attestation_mode: str | None = None,
    external_attestation: bool = False,
) -> dict:
    body: dict = {
        "schema": "indraloom.release_job_receipt/v1",
        "job_id": job_id,
        "status": status,
        "target_subject_digest": target_ctx["target_subject_digest"],
        "target_tree_digest": target_ctx["target_tree_digest"],
        "target_digest": target_ctx["target_digest"],
        "evidence": evidence,
        "executed_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    if reason is not None:
        body["reason"] = reason
    if attestation_mode is not None:
        body["attestation_mode"] = attestation_mode
    body["external_attestation"] = bool(external_attestation)
    return {**body, "receipt_digest": digest(body)}


def _build_plan_payload(
    *,
    subject: str,
    actual_subject: str | None = None,
    scope: str = "full",
    checks: list[dict] | None = None,
    assurance: dict | None = None,
    approvals: list[dict] | None = None,
    evidence: list[dict] | None = None,
    stale_plan: bool = False,
    tamper_digest: bool = False,
) -> dict:
    if checks is None:
        checks = [{"id": "c1", "kind": "command", "min_count": 1, "needs": [], "reasons": [scope]}]
    plan_core: dict = {
        "schema": 1,
        "version": "2.2.1",
        "subject": subject,
        "policy": "rel-pol",
        "scope": scope,
        "checks": checks,
    }
    if assurance is not None:
        plan_core["assurance"] = assurance
    p_dig = digest(plan_core)
    plan_obj = {**plan_core, "digest": ("tampered-plan-digest" if tamper_digest else p_dig)}
    ev_list = (
        evidence
        if evidence is not None
        else [
            {
                "id": c["id"],
                "kind": c["kind"],
                "plan": ("stale-plan-digest" if stale_plan else p_dig),
                "status": "pass",
                "count": max(1, int(c.get("min_count", 1))),
                "summary": "ok",
                "details": {"witnesses": []},
            }
            for c in checks
        ]
    )
    return {
        "plan": plan_obj,
        "computed_digest": p_dig,
        "actual_subject": subject if actual_subject is None else actual_subject,
        "approvals": approvals if approvals is not None else [],
        "evidence": ev_list,
    }


def _drt_gen(*, seed: int, budget: dict, uncovered_cells: list) -> list[dict]:
    """Generate genuinely diverse semantic scenarios across valid, malformed, and contradiction classes."""
    rng = random.Random(seed)
    cases: list[dict] = []

    # --- VALID CLASS (>= 15 semantically distinct scenarios) ---
    # 1. Minimal single check
    cases.append(
        {"input_class": "valid", "input": _build_plan_payload(subject=f"v1-{seed}"), "expect_pass": True}
    )

    # 2. Exact boundary count min_count=3, count=3
    cases.append(
        {
            "input_class": "valid",
            "input": _build_plan_payload(
                subject=f"v2-{seed}",
                checks=[{"id": "c1", "kind": "command", "min_count": 3, "needs": [], "reasons": ["full"]}],
            ),
            "expect_pass": True,
        }
    )

    # 3. Above boundary count min_count=2, count=5
    c3 = [{"id": "c1", "kind": "command", "min_count": 2, "needs": [], "reasons": ["full"]}]
    p3 = _build_plan_payload(subject=f"v3-{seed}", checks=c3)
    p3["evidence"][0]["count"] = 5
    cases.append({"input_class": "valid", "input": p3, "expect_pass": True})

    # 4. Zero min_count boundary (min_count=0, count=0)
    c4 = [{"id": "c1", "kind": "command", "min_count": 0, "needs": [], "reasons": ["full"]}]
    p4 = _build_plan_payload(subject=f"v4-{seed}", checks=c4)
    p4["evidence"][0]["count"] = 0
    cases.append({"input_class": "valid", "input": p4, "expect_pass": True})

    # 5. Multi-check heterogeneous kinds (command + property + stateful)
    cases.append(
        {
            "input_class": "valid",
            "input": _build_plan_payload(
                subject=f"v5-{seed}",
                checks=[
                    {"id": "c1", "kind": "command", "min_count": 1, "needs": [], "reasons": ["full"]},
                    {"id": "c2", "kind": "property", "min_count": 4, "needs": [], "reasons": ["full"]},
                    {"id": "c3", "kind": "stateful", "min_count": 2, "needs": [], "reasons": ["full"]},
                ],
            ),
            "expect_pass": True,
        }
    )

    # 6. Observe mode assurance (non-enforcing)
    cases.append(
        {
            "input_class": "valid",
            "input": _build_plan_payload(
                subject=f"v6-{seed}",
                assurance={
                    "mode": "observe",
                    "requirements": ["REQ-1"],
                    "invariants": ["INV-1"],
                    "unbound_required_obligations": [],
                    "obligations": [
                        {
                            "id": "O-OBS",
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
                },
            ),
            "expect_pass": True,
        }
    )

    # 7. Enforced assurance with witness
    p7 = _build_plan_payload(
        subject=f"v7-{seed}",
        assurance={
            "mode": "enforce",
            "requirements": ["REQ-1"],
            "invariants": ["INV-1"],
            "unbound_required_obligations": [],
            "obligations": [
                {
                    "id": "O-WIT",
                    "invariant_id": "INV-1",
                    "requirement_id": "REQ-1",
                    "method": "command",
                    "checks": ["c1"],
                    "negative_controls": [],
                    "witnesses": ["wit-alpha"],
                    "min_count": 1,
                    "critical": True,
                }
            ],
        },
    )
    p7["evidence"][0]["details"] = {"witnesses": ["wit-alpha"]}
    cases.append({"input_class": "valid", "input": p7, "expect_pass": True})

    # 8. Enforced multi-method (command+property) with 2 checks & 2 witnesses
    c8 = [
        {"id": "c1", "kind": "command", "min_count": 1, "needs": [], "reasons": ["full"]},
        {"id": "c2", "kind": "property", "min_count": 2, "needs": [], "reasons": ["full"]},
    ]
    p8 = _build_plan_payload(
        subject=f"v8-{seed}",
        checks=c8,
        assurance={
            "mode": "enforce",
            "requirements": ["REQ-1"],
            "invariants": ["INV-1"],
            "unbound_required_obligations": [],
            "obligations": [
                {
                    "id": "O-MULTI",
                    "invariant_id": "INV-1",
                    "requirement_id": "REQ-1",
                    "method": "command+property",
                    "checks": ["c1", "c2"],
                    "negative_controls": [],
                    "witnesses": ["w1", "w2"],
                    "min_count": 1,
                    "critical": True,
                }
            ],
        },
    )
    p8["evidence"][0]["details"] = {"witnesses": ["w1"]}
    p8["evidence"][1]["details"] = {"witnesses": ["w2"]}
    cases.append({"input_class": "valid", "input": p8, "expect_pass": True})

    # 9. Enforced mutation method with calibration negative control
    c9 = [
        {"id": "c1", "kind": "python_mutation", "min_count": 1, "needs": [], "reasons": ["full"]},
        {"id": "neg1", "kind": "calibration", "min_count": 1, "needs": [], "reasons": ["full"]},
    ]
    p9 = _build_plan_payload(
        subject=f"v9-{seed}",
        checks=c9,
        assurance={
            "mode": "enforce",
            "requirements": ["REQ-MUT"],
            "invariants": ["INV-MUT"],
            "unbound_required_obligations": [],
            "obligations": [
                {
                    "id": "O-MUT",
                    "invariant_id": "INV-MUT",
                    "requirement_id": "REQ-MUT",
                    "method": "mutation",
                    "checks": ["c1"],
                    "negative_controls": ["neg1"],
                    "witnesses": [],
                    "min_count": 1,
                    "critical": True,
                }
            ],
        },
    )
    cases.append({"input_class": "valid", "input": p9, "expect_pass": True})

    # 10-12. Enforced formal methods (lean, tlc, z3)
    for idx, kind in enumerate(("lean", "tlc", "z3"), start=10):
        cases.append(
            {
                "input_class": "valid",
                "input": _build_plan_payload(
                    subject=f"v{idx}-{seed}",
                    checks=[{"id": "f1", "kind": kind, "min_count": 1, "needs": [], "reasons": ["full"]}],
                    assurance={
                        "mode": "enforce",
                        "requirements": ["REQ-F"],
                        "invariants": ["INV-F"],
                        "unbound_required_obligations": [],
                        "obligations": [
                            {
                                "id": f"O-{kind.upper()}",
                                "invariant_id": "INV-F",
                                "requirement_id": "REQ-F",
                                "method": kind,
                                "checks": ["f1"],
                                "negative_controls": [],
                                "witnesses": [],
                                "min_count": 1,
                                "critical": True,
                            }
                        ],
                    },
                ),
                "expect_pass": True,
            }
        )

    # 13. Non-critical obligation under selected scope
    cases.append(
        {
            "input_class": "valid",
            "input": _build_plan_payload(
                subject=f"v13-{seed}",
                scope="selected",
                assurance={
                    "mode": "enforce",
                    "requirements": ["REQ-S"],
                    "invariants": ["INV-S"],
                    "unbound_required_obligations": [],
                    "obligations": [
                        {
                            "id": "O-SEL",
                            "invariant_id": "INV-S",
                            "requirement_id": "REQ-S",
                            "method": "command",
                            "checks": ["c1"],
                            "negative_controls": [],
                            "witnesses": [],
                            "min_count": 1,
                            "critical": False,
                        }
                    ],
                },
            ),
            "expect_pass": True,
        }
    )

    # 14. Unicode subject and summary (combining diacritics + CJK + emoji)
    p14 = _build_plan_payload(subject="cafe\u0301-\u96ea-\U0001f680")
    p14["evidence"][0]["summary"] = "Ti\u1ebfng Vi\u1ec7t \u2713"
    cases.append({"input_class": "valid", "input": p14, "expect_pass": True})

    # 15. Multiple enforced obligations with distinct invariants & null requirement_id
    c15 = [
        {"id": "c1", "kind": "command", "min_count": 2, "needs": [], "reasons": ["full"]},
        {"id": "c2", "kind": "fault", "min_count": 1, "needs": [], "reasons": ["full"]},
    ]
    cases.append(
        {
            "input_class": "valid",
            "input": _build_plan_payload(
                subject=f"v15-{seed}",
                checks=c15,
                assurance={
                    "mode": "enforce",
                    "requirements": ["REQ-1"],
                    "invariants": ["INV-1", "INV-2"],
                    "unbound_required_obligations": [],
                    "obligations": [
                        {
                            "id": "O-1",
                            "invariant_id": "INV-1",
                            "requirement_id": "REQ-1",
                            "method": "command",
                            "checks": ["c1"],
                            "negative_controls": [],
                            "witnesses": [],
                            "min_count": 2,
                            "critical": True,
                        },
                        {
                            "id": "O-2",
                            "invariant_id": "INV-2",
                            "requirement_id": None,
                            "method": "fault",
                            "checks": ["c2"],
                            "negative_controls": [],
                            "witnesses": [],
                            "min_count": 1,
                            "critical": True,
                        },
                    ],
                },
            ),
            "expect_pass": True,
        }
    )

    # 16-18. Seed-parameterized structural combinations so fresh seeds explore distinct check/boundary shapes
    for k in range(3):
        mc = rng.randint(1, 5) + k
        extra_cnt = rng.randint(0, 3)
        kind_choice = ("command", "property", "stateful", "fault", "alignment")[(seed + k) % 5]
        c_dyn = [
            {"id": "c1", "kind": kind_choice, "min_count": mc, "needs": [], "reasons": ["full"]},
            {"id": "c2", "kind": "command", "min_count": 1 + k, "needs": [], "reasons": ["full"]},
        ]
        p_dyn = _build_plan_payload(subject=f"vdyn-{seed}-{k}", checks=c_dyn)
        p_dyn["evidence"][0]["count"] = mc + extra_cnt
        cases.append({"input_class": "valid", "input": p_dyn, "expect_pass": True})

    # --- MALFORMED STRUCTURE CLASS (>= 6 semantically distinct scenarios) ---
    base_plan = _build_plan_payload(subject=f"mal-{seed}")["plan"]
    cases.extend(
        [
            {
                "input_class": "malformed_structure",
                "input": {"plan": {**base_plan, "checks": []}, "evidence": [{}]},
            },
            {"input_class": "malformed_structure", "input": {"plan": base_plan, "evidence": [None]}},
            {"input_class": "malformed_structure", "input": {"evidence": []}},
            {"input_class": "malformed_structure", "input": {"plan": "not-a-dict", "evidence": []}},
            {
                "input_class": "malformed_structure",
                "input": {
                    **_build_plan_payload(subject=f"mal-neg-{seed}"),
                    "evidence": [
                        {
                            "id": "c1",
                            "kind": "command",
                            "plan": base_plan["digest"],
                            "status": "pass",
                            "count": -1,
                            "summary": "ok",
                            "details": {},
                        }
                    ],
                },
            },
            {
                "input_class": "malformed_structure",
                "input": {
                    **_build_plan_payload(subject=f"mal-flt-{seed}"),
                    "evidence": [
                        {
                            "id": "c1",
                            "kind": "command",
                            "plan": base_plan["digest"],
                            "status": "pass",
                            "count": 1.5,
                            "summary": "ok",
                            "details": {},
                        }
                    ],
                },
            },
            {
                "input_class": "malformed_structure",
                "input": {
                    **_build_plan_payload(subject=f"mal-strcnt-{seed}"),
                    "evidence": [
                        {
                            "id": "c1",
                            "kind": "command",
                            "plan": base_plan["digest"],
                            "status": "pass",
                            "count": "1",
                            "summary": "ok",
                            "details": {},
                        }
                    ],
                },
            },
            {
                "input_class": "malformed_structure",
                "input": {
                    **_build_plan_payload(subject=f"mal-ws-{seed}"),
                    "evidence": [
                        {
                            "id": "c1",
                            "kind": "command",
                            "plan": base_plan["digest"],
                            "status": "pass",
                            "count": 1,
                            "summary": " \u00a0\u2003 ",
                            "details": {},
                        }
                    ],
                },
            },
            {
                "input_class": "malformed_structure",
                "input": _build_plan_payload(
                    subject=f"mal-reqint-{seed}",
                    assurance={
                        "mode": "enforce",
                        "requirements": ["REQ-1"],
                        "invariants": ["INV-1"],
                        "unbound_required_obligations": [],
                        "obligations": [
                            {
                                "id": "O-1",
                                "invariant_id": "INV-1",
                                "requirement_id": 123,
                                "method": "command",
                                "checks": ["c1"],
                                "negative_controls": [],
                                "witnesses": [],
                                "min_count": 1,
                                "critical": True,
                            }
                        ],
                    },
                ),
            },
            {
                "input_class": "malformed_structure",
                "input": _build_plan_payload(
                    subject=f"mal-obmc-{seed}",
                    assurance={
                        "mode": "enforce",
                        "requirements": ["REQ-1"],
                        "invariants": ["INV-1"],
                        "unbound_required_obligations": [],
                        "obligations": [
                            {
                                "id": "O-1",
                                "invariant_id": "INV-1",
                                "requirement_id": "REQ-1",
                                "method": "command",
                                "checks": ["c1"],
                                "negative_controls": [],
                                "witnesses": [],
                                "min_count": 0,
                                "critical": True,
                            }
                        ],
                    },
                ),
            },
        ]
    )

    # --- SEMANTIC CONTRADICTION CLASS (>= 6 semantically distinct scenarios) ---
    # 1. Stale evidence plan digest
    cases.append(
        {
            "input_class": "semantic_contradiction",
            "input": _build_plan_payload(subject=f"sc1-{seed}", stale_plan=True),
        }
    )
    # 2. Subject mismatch
    cases.append(
        {
            "input_class": "semantic_contradiction",
            "input": _build_plan_payload(subject=f"sc2-{seed}", actual_subject=f"other-{seed}"),
        }
    )
    # 3. Tampered plan digest != computed_digest
    cases.append(
        {
            "input_class": "semantic_contradiction",
            "input": _build_plan_payload(subject=f"sc3-{seed}", tamper_digest=True),
        }
    )
    # 4. Duplicate evidence ID
    p_dup = _build_plan_payload(subject=f"sc4-{seed}")
    p_dup["evidence"].append(dict(p_dup["evidence"][0]))
    cases.append({"input_class": "semantic_contradiction", "input": p_dup})
    # 5. Missing evidence for configured check
    cases.append(
        {
            "input_class": "semantic_contradiction",
            "input": _build_plan_payload(subject=f"sc5-{seed}", evidence=[]),
        }
    )
    # 6. Check kind mismatch
    p_kind = _build_plan_payload(subject=f"sc6-{seed}")
    p_kind["evidence"][0]["kind"] = "property"
    cases.append({"input_class": "semantic_contradiction", "input": p_kind})
    # 7. Boundary count shortfall (min_count=3, actual count=2)
    p_cnt = _build_plan_payload(
        subject=f"sc7-{seed}",
        checks=[{"id": "c1", "kind": "command", "min_count": 3, "needs": [], "reasons": ["full"]}],
    )
    p_cnt["evidence"][0]["count"] = 2
    cases.append({"input_class": "semantic_contradiction", "input": p_cnt})
    # 8. Critical obligation on selected scope
    cases.append(
        {
            "input_class": "semantic_contradiction",
            "input": _build_plan_payload(
                subject=f"sc8-{seed}",
                scope="selected",
                assurance={
                    "mode": "enforce",
                    "requirements": ["REQ-1"],
                    "invariants": ["INV-1"],
                    "unbound_required_obligations": [],
                    "obligations": [
                        {
                            "id": "O-CRIT",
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
                },
            ),
        }
    )
    # 9. Overlapping checks and negative_controls
    cases.append(
        {
            "input_class": "semantic_contradiction",
            "input": _build_plan_payload(
                subject=f"sc9-{seed}",
                assurance={
                    "mode": "enforce",
                    "requirements": ["REQ-1"],
                    "invariants": ["INV-1"],
                    "unbound_required_obligations": [],
                    "obligations": [
                        {
                            "id": "O-OV",
                            "invariant_id": "INV-1",
                            "requirement_id": "REQ-1",
                            "method": "command",
                            "checks": ["c1"],
                            "negative_controls": ["c1"],
                            "witnesses": [],
                            "min_count": 1,
                            "critical": True,
                        }
                    ],
                },
            ),
        }
    )
    # 10. Unbound required obligation
    cases.append(
        {
            "input_class": "semantic_contradiction",
            "input": _build_plan_payload(
                subject=f"sc10-{seed}",
                assurance={
                    "mode": "enforce",
                    "requirements": ["REQ-1"],
                    "invariants": ["INV-1"],
                    "unbound_required_obligations": ["O-MISSING"],
                    "obligations": [],
                },
            ),
        }
    )
    # 11. Missing required witness
    cases.append(
        {
            "input_class": "semantic_contradiction",
            "input": _build_plan_payload(
                subject=f"sc11-{seed}",
                assurance={
                    "mode": "enforce",
                    "requirements": ["REQ-1"],
                    "invariants": ["INV-1"],
                    "unbound_required_obligations": [],
                    "obligations": [
                        {
                            "id": "O-MW",
                            "invariant_id": "INV-1",
                            "requirement_id": "REQ-1",
                            "method": "command",
                            "checks": ["c1"],
                            "negative_controls": [],
                            "witnesses": ["needed-witness"],
                            "min_count": 1,
                            "critical": True,
                        }
                    ],
                },
            ),
        }
    )
    # 12. Approvals required with missing approvals_dir & self-approval
    cases.append(
        {
            "input_class": "semantic_contradiction",
            "input": _build_plan_payload(
                subject=f"sc12-{seed}",
                approvals=[
                    {
                        "inv_id": "INV-1",
                        "author": "alice",
                        "approver": "alice",
                        "expired": False,
                        "digest_valid": True,
                        "invariant_present": True,
                        "decision_approved": True,
                    }
                ],
                assurance={
                    "mode": "enforce",
                    "requirements": ["REQ-1"],
                    "invariants": ["INV-1"],
                    "approvals_dir": "approvals",
                    "approvals_dir_exists": True,
                    "unbound_required_obligations": [],
                    "obligations": [
                        {
                            "id": "O-APP",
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
                },
            ),
        }
    )
    return cases


def run_verifier_drt_campaign(
    lean_oracle,
    py_oracle,
    *,
    tool_identity: dict,
    target_digests: dict,
) -> dict:
    """Execute the production M4 DRT campaign with RELEASE_BUDGET and fresh runner entropy seeds."""
    return run_campaign(
        {
            "name": "release_verifier",
            "reference": lean_oracle,
            "candidate": py_oracle,
            "scope": "release",
            "tool_identity": tool_identity,
            "target_digests": target_digests,
        },
        _drt_gen,
        budget=RELEASE_BUDGET,
        seeds=None,
    )


def _resolve_signing_context(
    signing_key_env: str,
    *,
    require_configured_signing_key: bool = False,
) -> tuple[bool, str | None, str | None, bool, str]:
    """Resolve explicit configured or ephemeral HMAC key without silently claiming external attestation."""
    if not isinstance(signing_key_env, str) or not signing_key_env.strip():
        return False, None, None, False, "unsigned_key_env_missing"

    configured = os.environ.get(signing_key_env, "").strip()
    if configured:
        return True, signing_key_env, None, True, "configured_hmac"

    if require_configured_signing_key:
        return False, None, None, False, "missing_configured_signing_key"

    eph_env = f"_INDRALOOM_EPHEMERAL_HMAC_{secrets.token_hex(6)}"
    eph_secret = secrets.token_hex(32)
    return True, eph_env, eph_secret, False, "ephemeral_local_hmac"


def worker_root_release_verify(root: Path, target_ctx: dict[str, str | None]) -> dict:
    """Worker 1: run full root `indraloom verify --profile release` with recursion guard."""
    env = {**os.environ, "INDRALOOM_SKIP_RELEASE_SELF_TEST": "1"}
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "indraloom.cli",
            "--root",
            str(root),
            "--json",
            "verify",
            "-j",
            "2",
            "--profile",
            "release",
        ],
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
        timeout=2400,
    )
    if proc.returncode not in (0, 1, 2) or not proc.stdout.strip():
        return _make_job_receipt(
            "root_release_verify",
            "fail",
            target_ctx,
            {"returncode": proc.returncode, "stderr": proc.stderr[-1000:]},
            reason="root_release_verify_execution_error",
        )
    rep = json.loads(proc.stdout)
    dec = rep.get("decision", {})
    ok = proc.returncode == 0 and dec.get("status") == "pass" and dec.get("release_eligible") is True
    return _make_job_receipt(
        "root_release_verify",
        "pass" if ok else (dec.get("status") or "inconclusive"),
        target_ctx,
        {
            "run": rep.get("run"),
            "profile": dec.get("profile"),
            "status": dec.get("status"),
            "release_eligible": dec.get("release_eligible", False),
            "unverified_tools": dec.get("unverified_tools", []),
            "plan_digest": rep.get("plan", {}).get("digest"),
        },
        reason=None if ok else f"root_release_verify_failed:{dec.get('status')}",
    )


def worker_lean_proof_and_m3_drt(
    root: Path,
    target_ctx: dict[str, str | None],
    *,
    signing_key_env: str = "INDRALOOM_RELEASE_HMAC_KEY",
    require_configured_signing_key: bool = False,
    simulate_missing_binary: bool = False,
) -> dict:
    """Worker 2: live Lean proof receipt + M3 provenance binding + RELEASE_BUDGET DRT."""
    ok_key, active_key_env, eph_secret, external_att, att_mode = _resolve_signing_context(
        signing_key_env, require_configured_signing_key=require_configured_signing_key
    )
    if not ok_key or not active_key_env:
        return _make_job_receipt(
            "lean_proof_and_m3_drt",
            "inconclusive",
            target_ctx,
            {"attestation_mode": att_mode, "external_attestation": False},
            reason=att_mode,
            attestation_mode=att_mode,
            external_attestation=False,
        )

    ver_model = root / "examples" / "assurance" / "verifier" / "model"
    prev_eph = os.environ.get(active_key_env) if eph_secret is not None else None
    if eph_secret is not None:
        os.environ[active_key_env] = eph_secret

    try:
        with tempfile.TemporaryDirectory(prefix="indraloom-rel-m3-") as td:
            td_path = Path(td)
            snap = td_path / "ver_snap"
            out_dir = td_path / "ver_out"
            shutil.copytree(ver_model, snap)
            tc_text = (snap / "lean-toolchain").read_text(encoding="utf-8").strip()

            proof_rcpt = build_lean_proof_receipt(
                snap,
                toolchain_file="lean-toolchain",
                expected_toolchain=tc_text,
                module_files=["Verifier.lean", "Main.lean", "lakefile.lean"],
                primary_module="Verifier.lean",
                expected_theorems=VERIFIER_THEOREMS,
            )
            if proof_rcpt.get("status") != "pass":
                return _make_job_receipt(
                    "lean_proof_and_m3_drt",
                    "inconclusive",
                    target_ctx,
                    {"proof_status": proof_rcpt.get("status"), "proof_reason": proof_rcpt.get("reason")},
                    reason=f"lean_proof_failed:{proof_rcpt.get('reason')}",
                    attestation_mode=att_mode,
                    external_attestation=external_att,
                )
            proof_receipt_digest = digest(proof_rcpt)

            built = build_and_attest(
                snap,
                {
                    "kind": "lean_lake",
                    "command": ["lake", "build"],
                    "materials": ["lean-toolchain", "lakefile.lean", "Verifier.lean", "Main.lean"],
                    "products": [".lake/build/bin/verifier_ref"],
                    "proof_receipt_digest": proof_receipt_digest,
                    "context_digest": target_ctx["target_digest"],
                },
                {
                    "issuer": "indraloom-release-gate",
                    "key_env": active_key_env,
                    "context_digest": target_ctx["target_digest"],
                },
                output_dir=out_dir,
            )
            if built.get("status") != "pass" or not built.get("statement"):
                return _make_job_receipt(
                    "lean_proof_and_m3_drt",
                    "inconclusive",
                    target_ctx,
                    {
                        "proof_receipt_digest": proof_receipt_digest,
                        "m3_verified": False,
                        "reason": built.get("reason"),
                    },
                    reason=f"m3_build_failed:{built.get('reason')}",
                    attestation_mode=att_mode,
                    external_attestation=external_att,
                )

            st = built["statement"]
            prod_path = Path(built["product_paths"][".lake/build/bin/verifier_ref"])
            if simulate_missing_binary:
                prod_path.unlink(missing_ok=True)
            exp_mats = {**st["materials"], "proof_receipt_digest": proof_receipt_digest}
            ver_m3 = verify_build(
                st,
                exp_mats,
                prod_path,
                {"allowed_issuers": ["indraloom-release-gate"], "key_env": active_key_env},
            )
            prod_sha = st.get("products", {}).get(".lake/build/bin/verifier_ref", {}).get("sha256")
            if not ver_m3.get("valid"):
                return _make_job_receipt(
                    "lean_proof_and_m3_drt",
                    "inconclusive",
                    target_ctx,
                    {
                        "proof_receipt_digest": proof_receipt_digest,
                        "m3_verified": False,
                        "product_sha256": prod_sha,
                        "reason": ver_m3.get("reason"),
                    },
                    reason=f"m3_verify_failed:{ver_m3.get('reason')}",
                    attestation_mode=att_mode,
                    external_attestation=external_att,
                )

            staged_bin = ver_m3["invocation"]["staged_product_path"]

            def _lean_oracle(payload: dict) -> dict:
                p_res = subprocess.run(
                    [staged_bin],
                    input=json.dumps(payload),
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=True,
                )
                v = json.loads(p_res.stdout.strip())["verdict"]
                return {"status": v, "verdict": v, "rejected": v != "pass"}

            def _py_oracle(payload: dict) -> dict:
                try:
                    if (
                        not isinstance(payload, dict)
                        or not isinstance(payload.get("plan"), dict)
                        or not isinstance(payload.get("evidence"), list)
                    ):
                        return {
                            "status": "inconclusive",
                            "verdict": "inconclusive",
                            "rejected": True,
                            "error": "malformed_top_level",
                        }
                    act_subj = payload.get("actual_subject")
                    if not isinstance(act_subj, str):
                        act_subj = payload["plan"].get("subject", "s")
                    d = py_decide(
                        payload["plan"],
                        payload["evidence"],
                        act_subj,
                    )
                    return {"status": d["status"], "verdict": d["status"], "rejected": d["status"] != "pass"}
                except (KeyError, TypeError, ValueError, AttributeError) as exc:
                    return {
                        "status": "inconclusive",
                        "verdict": "inconclusive",
                        "rejected": True,
                        "error": str(exc),
                    }

            drt_res = run_verifier_drt_campaign(
                _lean_oracle,
                _py_oracle,
                tool_identity={
                    "target": "release_verifier",
                    "lean_toolchain": tc_text,
                    "product_sha256": prod_sha,
                    "proof_receipt_digest": proof_receipt_digest,
                },
                target_digests={
                    "target_subject_digest": target_ctx["target_subject_digest"],
                    "target_tree_digest": target_ctx["target_tree_digest"],
                    "target_digest": target_ctx["target_digest"],
                },
            )
            obs_rcpt = drt_res["observed_receipt"]
            drt_ver = verify_drt_receipt(RELEASE_BUDGET, obs_rcpt, expected_scope="release")
            ok = drt_res["status"] == "pass" and drt_ver["valid"]
            reason = (
                None
                if ok
                else (drt_ver["reason"] if not drt_ver["valid"] else f"drt_failed:{drt_res['status']}")
            )
            return _make_job_receipt(
                "lean_proof_and_m3_drt",
                "pass" if ok else "inconclusive",
                target_ctx,
                {
                    "proof_receipt_digest": proof_receipt_digest,
                    "m3_verified": True,
                    "product_sha256": prod_sha,
                    "drt_status": drt_res["status"],
                    "drt_receipt": obs_rcpt,
                    "drt_verification": drt_ver,
                },
                reason=reason,
                attestation_mode=att_mode,
                external_attestation=external_att,
            )
    finally:
        if eph_secret is not None:
            if prev_eph is None:
                os.environ.pop(active_key_env, None)
            else:
                os.environ[active_key_env] = prev_eph


def worker_tlc_recovery(root: Path, target_ctx: dict[str, str | None]) -> dict:
    """Worker 3: live TLC exhaustive model check on both Recovery.cfg and RecoveryTwoJobs.cfg."""
    rec_root = root / "examples" / "assurance" / "recovery"
    configs: dict[str, dict] = {}
    failed_cfg: list[str] = []
    for cfg_name in ("Recovery.cfg", "RecoveryTwoJobs.cfg"):
        with tempfile.TemporaryDirectory(prefix="indraloom-rel-tlc-") as td:
            res_tlc = formal_adapter(
                {"kind": "tlc", "file": "model/Recovery.tla", "cfg": f"model/{cfg_name}"},
                rec_root,
                Path(td),
            )
            configs[cfg_name] = {
                "status": res_tlc["status"],
                "generated": res_tlc.get("details", {}).get("generated"),
                "distinct": res_tlc.get("details", {}).get("distinct"),
                "summary": res_tlc.get("summary"),
            }
            if res_tlc["status"] != "pass":
                failed_cfg.append(f"tlc_failed:{cfg_name}:{res_tlc['summary']}")
    return _make_job_receipt(
        "tlc_recovery",
        "pass" if not failed_cfg else "inconclusive",
        target_ctx,
        {"configs": configs},
        reason=failed_cfg[0] if failed_cfg else None,
    )


def worker_z3_smt_live(root: Path, target_ctx: dict[str, str | None]) -> dict:
    """Worker 4: execute real Z3 formal SMT-LIB queries (both unsat and sat)."""
    z3_bin = resolve_z3_executable()
    if not z3_bin:
        return _make_job_receipt(
            "z3_smt_live",
            "inconclusive",
            target_ctx,
            {"queries_executed": 0},
            reason="missing_tool:formal-z3",
        )
    queries: list[dict] = []
    with tempfile.TemporaryDirectory(prefix="indraloom-rel-z3-") as td:
        res_unsat = formal_adapter(
            {"kind": "z3", "file": "examples/formal/bounds.smt2", "expected": "unsat"},
            root,
            Path(td),
        )
        queries.append(
            {
                "query": "examples/formal/bounds.smt2",
                "expected": "unsat",
                "status": res_unsat["status"],
                "actual": res_unsat.get("details", {}).get("actual"),
            }
        )
        sat_proc = subprocess.run(
            [z3_bin, "-smt2", "-in"],
            input="(set-logic QF_LIA)\n(declare-const x Int)\n(assert (> x 0))\n(assert (< x 3))\n(check-sat)\n",
            capture_output=True,
            text=True,
            timeout=15,
        )
        sat_ans = sat_proc.stdout.strip()
        sat_ok = sat_proc.returncode == 0 and sat_ans == "sat"
        queries.append(
            {
                "query": "inline_sat_bounds",
                "expected": "sat",
                "status": "pass" if sat_ok else "fail",
                "actual": sat_ans,
            }
        )
    ok = res_unsat["status"] == "pass" and sat_ok
    return _make_job_receipt(
        "z3_smt_live",
        "pass" if ok else "inconclusive",
        target_ctx,
        {"executable": z3_bin, "queries_executed": len(queries), "queries": queries, "doctor_only": False},
        reason=None if ok else "z3_live_query_failed",
    )


def worker_vertical_slices(root: Path, target_ctx: dict[str, str | None]) -> dict:
    """Worker 5: execute budget, recovery, and ports vertical slices under profile='release'."""
    slices: dict[str, dict] = {}
    failed: list[str] = []
    for slice_name in ("budget", "recovery", "ports"):
        with tempfile.TemporaryDirectory(prefix=f"indraloom-rel-{slice_name}-") as td:
            copy_dir = Path(td) / slice_name
            shutil.copytree(root / "examples" / "assurance" / slice_name, copy_dir)
            rep = core_run(copy_dir, profile="release")
            dec = rep["decision"]
            slices[slice_name] = {
                "status": dec["status"],
                "profile": dec.get("profile"),
                "release_eligible": dec.get("release_eligible", False),
                "unverified_tools": dec.get("unverified_tools", []),
                "plan_digest": rep["plan"]["digest"],
            }
            if dec["status"] != "pass" or not dec.get("release_eligible"):
                failed.append(f"slice_failed:{slice_name}:{dec['status']}")
    return _make_job_receipt(
        "vertical_slices",
        "pass" if not failed else "inconclusive",
        target_ctx,
        {"slices": slices},
        reason=failed[0] if failed else None,
    )


def worker_browser_and_mutation(
    root: Path,
    target_ctx: dict[str, str | None],
    *,
    require_browser: bool = True,
) -> dict:
    """Worker 6: browser/journey UI audit + mutation killer verification."""
    cfg = load_config(root)
    checks = cfg.get("checks", {})
    browser_verified = False
    journey_verified = False
    failures: list[str] = []
    details: dict = {"require_browser": require_browser}

    with tempfile.TemporaryDirectory(prefix="indraloom-rel-bm-") as td:
        td_path = Path(td)
        if require_browser:
            b_out = td_path / "browser"
            b_out.mkdir()
            b_res = run_design_check(checks["design-browser"], root, b_out)
            browser_verified = b_res.get("status") == "pass"
            details["browser"] = {"status": b_res.get("status"), "summary": b_res.get("summary")}
            if not browser_verified:
                failures.append(f"browser_failed:{b_res.get('summary')}")

            j_out = td_path / "journey"
            j_out.mkdir()
            j_res = run_journey_check(checks["design-journey"], root, j_out)
            journey_verified = j_res.get("status") == "pass"
            details["journey"] = {"status": j_res.get("status"), "summary": j_res.get("summary")}
            if not journey_verified:
                failures.append(f"journey_failed:{j_res.get('summary')}")

        mut_out = td_path / "mutants"
        mut_out.mkdir()
        mut_res = run_mutation_check(checks["budget-mutation"], root, mut_out)
        killed = int(mut_res.get("count") or 0)
        mut_ok = mut_res.get("status") == "pass" and killed >= 1
        details["mutation"] = {
            "status": mut_res.get("status"),
            "killed": killed,
            "summary": mut_res.get("summary"),
        }
        if not mut_ok:
            failures.append(f"mutation_failed:{mut_res.get('summary')}")

    details["browser_verified"] = browser_verified
    details["journey_verified"] = journey_verified
    details["mutation_killed"] = killed
    return _make_job_receipt(
        "browser_and_mutation",
        "pass" if not failures else "inconclusive",
        target_ctx,
        details,
        reason=failures[0] if failures else None,
    )


def worker_packaging(root: Path, target_ctx: dict[str, str | None]) -> dict:
    """Worker 7: clean wheel and sdist packaging verification."""
    with tempfile.TemporaryDirectory(prefix="indraloom-rel-pkg-") as td:
        td_path = Path(td)
        uv_bin = shutil.which("uv")
        if uv_bin:
            cmd = [uv_bin, "build", "--offline", "--out-dir", str(td_path)]
        else:
            cmd = [sys.executable, "-m", "build", "--no-isolation", "--outdir", str(td_path)]
        proc = subprocess.run(cmd, cwd=root, capture_output=True, text=True, timeout=120)
        wheels = sorted(td_path.glob("*.whl"))
        sdists = sorted(td_path.glob("*.tar.gz"))
        wheel_ok = False
        sdist_ok = False
        if wheels:
            with zipfile.ZipFile(wheels[0]) as zf:
                names = set(zf.namelist())
                wheel_ok = "indraloom/__init__.py" in names
        if sdists:
            with tarfile.open(sdists[0], "r:gz") as tf:
                names = set(tf.getnames())
                sdist_ok = any(n.endswith("/src/indraloom/__init__.py") for n in names)
        ok = proc.returncode == 0 and wheel_ok and sdist_ok
        return _make_job_receipt(
            "packaging",
            "pass" if ok else "inconclusive",
            target_ctx,
            {
                "wheel_built": wheel_ok,
                "sdist_built": sdist_ok,
                "wheels": [w.name for w in wheels],
                "sdists": [s.name for s in sdists],
                "stderr": "" if ok else proc.stderr[-500:],
            },
            reason=None if ok else "packaging_build_failed",
        )


def worker_policy_approvals(root: Path, target_ctx: dict[str, str | None]) -> dict:
    """Worker 8: policy review and release-profile assurance compilation verification."""
    compiled = compile_assurance_plan(root, profile="release")
    proc = subprocess.run(
        [sys.executable, str(root / "scripts" / "audit_policy_review.py")],
        cwd=root,
        input=json.dumps({"check": {"id": "policy-review"}}),
        capture_output=True,
        text=True,
        timeout=30,
    )
    audit_out = json.loads(proc.stdout) if proc.returncode == 0 and proc.stdout.strip() else {}
    ok = (
        proc.returncode == 0
        and audit_out.get("status") == "pass"
        and compiled.get("mode") == "enforce"
        and compiled.get("unbound_required_obligations") == []
        and compiled.get("merge_conflicts") == []
    )
    return _make_job_receipt(
        "policy_approvals",
        "pass" if ok else "inconclusive",
        target_ctx,
        {
            "policy_mode": compiled.get("mode"),
            "compiled_digest": compiled.get("digest"),
            "unbound_required_obligations": compiled.get("unbound_required_obligations", []),
            "merge_conflicts": compiled.get("merge_conflicts", []),
            "policy_review_status": audit_out.get("status"),
        },
        reason=None if ok else "policy_approvals_failed",
    )


def aggregate_release_receipts(
    expected_policy: dict | None,
    job_receipts: dict[str, dict] | list[dict] | None,
    *,
    target_digest: str | None = None,
    target_subject_digest: str | None = None,
) -> dict:
    """Read-only aggregator verifying every mandatory release receipt on the same target."""
    policy = dict(DEFAULT_RELEASE_POLICY if expected_policy is None else expected_policy)
    return verify_bound_job_receipts(
        policy,
        job_receipts,
        target_digest=target_digest,
        target_subject_digest=target_subject_digest,
    )


def verify_release_receipt(
    root: Path,
    receipt_obj: dict,
    *,
    expected_policy: dict | None = None,
    key_env: str | None = None,
    require_external_signature: bool = False,
) -> dict:
    """Verify a complete release receipt against live repo target digests, signatures, and job policy."""
    if not isinstance(receipt_obj, dict):
        return {
            "valid": False,
            "status": "fail",
            "reason": "malformed_release_receipt",
            "reasons": ["not_a_dict"],
        }

    root_res = Path(root).resolve()
    target_ctx = compute_target_context(root_res)
    reasons: list[str] = []

    if "receipt_digest" in receipt_obj:
        body = {k: v for k, v in receipt_obj.items() if k not in ("receipt_digest", "signature")}
        if receipt_obj.get("receipt_digest") != digest(body):
            reasons.append("release_receipt_digest_mismatch")

    if receipt_obj.get("target_subject_digest") != target_ctx["target_subject_digest"]:
        reasons.append("target_subject_digest_mismatch")
    if receipt_obj.get("target_digest") != target_ctx["target_digest"]:
        reasons.append("target_digest_mismatch")

    if receipt_obj.get("status") != "pass":
        reasons.append(f"release_status_{receipt_obj.get('status')}")
    if receipt_obj.get("release_eligible") is not True:
        reasons.append("release_not_eligible")
    if receipt_obj.get("release_authorization") != "granted":
        reasons.append("release_authorization_denied")

    ext_att = bool(receipt_obj.get("external_attestation", False))
    att_mode = receipt_obj.get("attestation_mode")
    sig = receipt_obj.get("signature")
    if ext_att:
        if att_mode != "configured_hmac" or not isinstance(sig, dict):
            reasons.append("unsigned_external_attestation_claim")
        else:
            body_for_sig = {k: v for k, v in receipt_obj.items() if k not in ("receipt_digest", "signature")}
            try:
                verify_record_signature(body_for_sig, sig, key_env=key_env)
            except ValueError as exc:
                reasons.append(f"invalid_release_signature:{exc}")
    elif require_external_signature:
        reasons.append("missing_external_signature")

    agg = aggregate_release_receipts(
        expected_policy,
        receipt_obj.get("job_receipts"),
        target_digest=target_ctx["target_digest"],
        target_subject_digest=target_ctx["target_subject_digest"],
    )
    if not agg["valid"]:
        reasons.extend(agg.get("reasons") or [agg["reason"]])

    first = (
        reasons[0].split(":", 1)[0]
        if reasons and ":" in reasons[0]
        else (reasons[0] if reasons else "verified")
    )
    return {
        "valid": not reasons,
        "status": "pass" if not reasons else "fail",
        "reason": first,
        "reasons": reasons,
        "target_digest": target_ctx["target_digest"],
        "release_authorization": "granted" if not reasons else "denied",
    }


def run_release_gate(
    root: Path = ROOT,
    *,
    require_browser: bool = True,
    signing_key_env: str = "INDRALOOM_RELEASE_HMAC_KEY",
    require_configured_signing_key: bool = False,
    simulate_missing_binary: bool = False,
) -> dict:
    """Execute full non-portable release assurance workers and read-only aggregator, failing closed."""
    root = Path(root).resolve()
    target_ctx = compute_target_context(root)
    failures: list[str] = []

    # 1. Tool identity & version inspection (diagnostic prerequisite only; NEVER counts as a receipt!)
    doc = doctor(root, deep=require_browser, probe_versions=True)
    caps = {c["id"]: c for c in doc["capabilities"]}
    for req_cap in ("formal-lean", "formal-tlc", "formal-z3", "parity", "git"):
        c = caps.get(req_cap, {})
        if not c.get("available"):
            failures.append(f"missing_tool:{req_cap}")
        elif c.get("pinned_version") is not None and c.get("version_matches") is False:
            failures.append(f"tool_version_mismatch:{req_cap}:{c.get('version')}!={c.get('pinned_version')}")
    if require_browser and not caps.get("browser", {}).get("available"):
        failures.append("missing_tool:browser")

    if failures:
        return {
            "status": "inconclusive",
            "release_eligible": False,
            "release_authorization": "denied",
            "reasons": failures,
            "doctor": doc,
            "target_subject_digest": target_ctx["target_subject_digest"],
            "target_tree_digest": target_ctx["target_tree_digest"],
            "target_digest": target_ctx["target_digest"],
            "executed_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }

    job_receipts: dict[str, dict] = {}
    job_receipts["lean_proof_and_m3_drt"] = worker_lean_proof_and_m3_drt(
        root,
        target_ctx,
        signing_key_env=signing_key_env,
        require_configured_signing_key=require_configured_signing_key,
        simulate_missing_binary=simulate_missing_binary,
    )
    if simulate_missing_binary and job_receipts["lean_proof_and_m3_drt"]["status"] != "pass":
        reason = job_receipts["lean_proof_and_m3_drt"].get("reason") or "m3_verify_failed"
        return {
            "status": "inconclusive",
            "release_eligible": False,
            "release_authorization": "denied",
            "reasons": [reason],
            "job_receipts": job_receipts,
            "target_subject_digest": target_ctx["target_subject_digest"],
            "target_tree_digest": target_ctx["target_tree_digest"],
            "target_digest": target_ctx["target_digest"],
            "executed_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }

    job_receipts["tlc_recovery"] = worker_tlc_recovery(root, target_ctx)
    job_receipts["z3_smt_live"] = worker_z3_smt_live(root, target_ctx)
    job_receipts["vertical_slices"] = worker_vertical_slices(root, target_ctx)
    job_receipts["browser_and_mutation"] = worker_browser_and_mutation(
        root, target_ctx, require_browser=require_browser
    )
    job_receipts["packaging"] = worker_packaging(root, target_ctx)
    job_receipts["policy_approvals"] = worker_policy_approvals(root, target_ctx)
    job_receipts["root_release_verify"] = worker_root_release_verify(root, target_ctx)

    policy = {**DEFAULT_RELEASE_POLICY, "require_browser": require_browser}
    agg = aggregate_release_receipts(
        policy,
        job_receipts,
        target_digest=target_ctx["target_digest"],
        target_subject_digest=target_ctx["target_subject_digest"],
    )

    m3_ev = job_receipts["lean_proof_and_m3_drt"].get("evidence", {})
    external_att = bool(job_receipts["lean_proof_and_m3_drt"].get("external_attestation", False))
    att_mode = str(job_receipts["lean_proof_and_m3_drt"].get("attestation_mode") or "unsigned")
    granted = bool(agg["valid"])
    body = {
        "schema": "indraloom.release_receipt/v1",
        "status": "pass" if granted else "inconclusive",
        "release_eligible": granted,
        "release_authorization": "granted" if granted else "denied",
        "reasons": agg["reasons"],
        "target_subject_digest": target_ctx["target_subject_digest"],
        "target_tree_digest": target_ctx["target_tree_digest"],
        "target_digest": target_ctx["target_digest"],
        "doctor_tools": {c["id"]: c.get("version") for c in doc["capabilities"] if c["available"]},
        "tlc": job_receipts["tlc_recovery"].get("evidence", {}).get("configs", {}),
        "provenance_and_drt": m3_ev,
        "slices": job_receipts["vertical_slices"].get("evidence", {}).get("slices", {}),
        "job_receipts": job_receipts,
        "aggregation": agg,
        "attestation_mode": att_mode,
        "external_attestation": external_att,
        "executed_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    out = {**body, "receipt_digest": digest(body)}
    if external_att and os.environ.get(signing_key_env, "").strip():
        out["signature"] = sign_record_payload(body, signing_key_env)
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Indraloom strict release verification gate")
    ap.add_argument("--no-browser", action="store_true", help="skip headless Chromium gate check")
    ap.add_argument("--simulate-missing-binary", action="store_true", help="negative control")
    ap.add_argument(
        "--require-configured-signing-key",
        action="store_true",
        help="fail closed unless signing key env is explicitly configured",
    )
    args = ap.parse_args(argv)
    out = run_release_gate(
        ROOT,
        require_browser=not args.no_browser,
        require_configured_signing_key=args.require_configured_signing_key,
        simulate_missing_binary=args.simulate_missing_binary,
    )
    print(json.dumps(out, indent=2, allow_nan=False))
    return 0 if out["status"] == "pass" else 2


if __name__ == "__main__":
    raise SystemExit(main())
