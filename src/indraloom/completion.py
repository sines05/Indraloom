"""S05 Unified completion gate, independent four-way verdicts, completion receipts, and audit."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

from .checkpoints import _stage_role, check_checkpoints_freshness, load_stage_checkpoint
from .contracts import build_task_binding, canon_digest, normalize_review_policy
from .core import _inputs, digest as core_digest, plan, require_pass, resolve_report_path
from .decisions import (
    conversational_allowed,
    check_rule_provenance_gate,
    get_task_readiness,
    list_decisions,
    list_questions,
)
from .governance import verify_bound_job_receipts
from .repair import classify_verification_run, finding_work_item_id
from .review import evaluate_review_gate
from .router import reclassify_task
from .storage import (
    ExternalArtifactStore,
    active_enforcement_mode,
    atomic_write_json,
    external_config_file,
    is_store_ref,
    locked_dir,
    resolve_repo_identity,
    runtime_subdir,
)
from .tasks import (
    _append_event_unlocked,
    _bump_attempt_unlocked,
    _project_from_events,
    _read_events_unlocked,
    _sync_workflows_started,
    _task_dir,
    _tasks_root,
    check_rebind,
    completed_checkpoints,
    load_task,
    resolve_task,
)
from .workflow import workflow as run_workflow

RECEIPT_SCHEMA = "indraloom.completion_receipt/v1"


def classify_verdict_dimensions(
    *,
    technical_verdict: str,
    completion: str,
    workflow_status: str,
    release_authorization: str,
    reasons: list[str] | None = None,
    missing: list[str] | None = None,
    review_waived: bool = False,
    self_review_used: bool = False,
    has_external_blocker: bool = False,
) -> dict[str, str]:
    """Compute distinct technical_verdict, workflow_completion, and release_authorization dimensions.

    Cleanly maps FAIL / INCONCLUSIVE / BLOCKED / N/A without breaking existing schema values.
    """
    tv = str(technical_verdict or "inconclusive")
    if tv not in ("pass", "fail", "inconclusive", "not_applicable"):
        tv = "inconclusive"

    if tv == "not_applicable":
        tech_class = "N/A"
    elif tv == "fail":
        tech_class = "FAIL"
    elif has_external_blocker:
        tech_class = "BLOCKED"
    elif tv == "inconclusive":
        tech_class = "INCONCLUSIVE"
    else:
        tech_class = "PASS"

    if completion == "granted":
        wf_completion = "granted"
    elif has_external_blocker or workflow_status in ("blocked", "awaiting_user", "cancelled", "missing_task"):
        wf_completion = "blocked"
    else:
        wf_completion = "incomplete"

    if review_waived or self_review_used:
        rel_auth_v2 = "waived_not_release_eligible"
    elif release_authorization == "granted":
        rel_auth_v2 = "authorized"
    else:
        rel_auth_v2 = "not_authorized"

    return {
        "technical_verdict": tv,
        "technical_classification": tech_class,
        "workflow_completion": wf_completion,
        "release_authorization": rel_auth_v2,
    }


def describe_host_enforcement_boundary(
    root: Path,
    *,
    enforcement: str | None = None,
) -> dict[str, Any]:
    """Honestly describe the host enforcement boundary (hook/runtime vs local-files-only hosts)."""
    root_res = Path(root).resolve()
    eff_enf = enforcement or active_enforcement_mode(root_res)
    detected_hosts: list[dict[str, Any]] = []
    hook_enforced = False

    installs_dir = runtime_subdir(root_res, "state", create=False) / "installations"
    if installs_dir.is_dir():
        for rec_path in sorted(installs_dir.glob("*.json")):
            if rec_path.is_symlink() or not rec_path.is_file():
                continue
            try:
                rec = json.loads(rec_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if not isinstance(rec, dict):
                continue
            h_cap = str(rec.get("host_capability") or "local_files_only")
            detected_hosts.append(
                {
                    "host": str(rec.get("host") or rec_path.stem),
                    "enforcement": str(rec.get("enforcement") or eff_enf),
                    "host_capability": h_cap,
                }
            )
            if h_cap == "enforced" and eff_enf in ("local-enforce", "team-enforce"):
                hook_enforced = True

    if hook_enforced:
        return {
            "enforcement": eff_enf,
            "mechanism": "hook_and_runtime",
            "runtime_enforced": True,
            "host_hook_enforced": True,
            "can_prevent_premature_host_exit": True,
            "detected_hosts": detected_hosts,
            "limitation": None,
        }
    return {
        "enforcement": eff_enf,
        "mechanism": "local_files_only",
        "runtime_enforced": True,
        "host_hook_enforced": False,
        "can_prevent_premature_host_exit": False,
        "detected_hosts": detected_hosts,
        "limitation": (
            "Local-files-only or advisory host boundary: Indraloom enforces completion gates in CLI/runtime "
            "(`indraloom verify`, `indraloom task finish`), but cannot externally prevent the host from "
            "ending a turn without invoking `task finish`."
        ),
    }


def _evaluate_verify_report(
    root: Path,
    task: dict[str, Any],
    *,
    report_artifact: str | None = None,
) -> tuple[str, dict[str, Any] | None, list[str], dict[str, str]]:
    """Verify technical evidence strictly against current full subject/policy/context."""
    route = task.get("route", {})
    if route.get("verification_applicability") == "not_applicable" and not task.get("discovered_plan_digest"):
        return "not_applicable", None, [], {}

    verify_stages = [st["id"] for st in route.get("stages", []) if _stage_role(st) == "verify"]
    checkpoints = completed_checkpoints(task)
    cand_refs: list[str] = []
    if report_artifact:
        cand_refs.append(report_artifact)
    for sid in verify_stages:
        if sid in checkpoints and checkpoints[sid].get("artifact"):
            cand_refs.append(str(checkpoints[sid]["artifact"]))

    if not cand_refs:
        last_ver = task.get("last_verification")
        if isinstance(last_ver, dict) and last_ver.get("task_id") == task["task_id"]:
            rep: dict[str, Any] | None = None
            last_ref = last_ver.get("report_ref")
            if isinstance(last_ref, str) and last_ref.strip():
                try:
                    rpath, _ = resolve_report_path(root, last_ref, task_id=task["task_id"])
                    loaded = json.loads(rpath.read_text(encoding="utf-8"))
                    if isinstance(loaded, dict) and loaded.get("task_id") == task["task_id"]:
                        rep = loaded
                except (OSError, ValueError, KeyError, TypeError):
                    rep = None
            ver_status = last_ver.get("status")
            if ver_status == "fail":
                failed_ids = list(last_ver.get("failed") or [])
                tech_reasons = [
                    f"failed_checks:{','.join(failed_ids)}"
                    if failed_ids
                    else "failed_checks:verification_failed"
                ]
                for cls_item in classify_verification_run(last_ver, rep):
                    tech_reasons.append(
                        f"failure_classification:{cls_item['error_kind']}:{cls_item['check_id']}"
                    )
                return "fail", rep, tech_reasons, {}
            if ver_status == "inconclusive":
                issues = [str(i) for i in (last_ver.get("issues") or []) if str(i).strip()]
                for cls_item in classify_verification_run(last_ver, rep):
                    issues.append(f"failure_classification:{cls_item['error_kind']}:{cls_item['check_id']}")
                return "inconclusive", rep, issues or ["verification_inconclusive"], {}
            if ver_status == "pass":
                if isinstance(last_ref, str) and last_ref.strip():
                    try:
                        require_pass(
                            root,
                            last_ref,
                            task=str(task.get("intent") or ""),
                            profile=str(last_ver.get("profile") or "project"),
                            require_full=True,
                            task_id=task["task_id"],
                        )
                        return "pass", rep, [], {}
                    except (OSError, ValueError, KeyError, TypeError) as exc:
                        return "inconclusive", rep, [f"verification_stale:{exc}"], {}
                return "inconclusive", rep, ["missing_verify_checkpoint"], {}
        return "inconclusive", None, ["missing_verification_report"], {}

    ref = cand_refs[0]
    try:
        rpath, _ = resolve_report_path(root, ref, task_id=task["task_id"])
        rep = json.loads(rpath.read_text(encoding="utf-8"))
        if rep.get("task_id") != task["task_id"]:
            return "fail", rep, ["verify_report_task_id_mismatch"], {}
        rep_task = str(rep.get("plan", {}).get("task") or "")
        task_intent = str(task.get("intent") or "")
        if rep_task.strip() and task_intent.strip() and rep_task.strip() != task_intent.strip():
            return "fail", rep, ["verify_report_intent_mismatch"], {}
        rep_prof = rep.get("plan", {}).get("profile", "project")
        require_pass(root, ref, task=rep_task, profile=rep_prof, require_full=True, task_id=task["task_id"])
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return "inconclusive", None, [f"verification_invalid:{exc}"], {}

    dec = rep.get("decision", {})
    ev_digests = {
        str(e["id"]): core_digest(e)
        for e in rep.get("evidence", [])
        if isinstance(e, dict) and isinstance(e.get("id"), str)
    }
    if dec.get("status") == "fail":
        return "fail", rep, [f"failed_checks:{','.join(dec.get('failed', []))}"], ev_digests
    if dec.get("status") != "pass":
        return "inconclusive", rep, list(dec.get("issues", ["verification_inconclusive"])), ev_digests
    return "pass", rep, [], ev_digests


def evaluate_completion(
    root: Path,
    task_id: str | None = None,
    *,
    current_context: dict[str, Any] | None = None,
    checkpoints: dict[str, Any] | None = None,
    decisions: list[dict[str, Any]] | None = None,
    report: str | None = None,
    policy: dict[str, Any] | None = None,
    release_requested: bool = False,
) -> dict[str, Any]:
    """Unified evaluator for completion receipts, hooks, CLI finish, and CI."""
    root_res = Path(root).resolve()
    enf_mode = active_enforcement_mode(root_res)
    if isinstance(policy, dict) and policy.get("enforcement") in (
        "advisory",
        "local-enforce",
        "team-enforce",
    ):
        rank = {"advisory": 0, "local-enforce": 1, "team-enforce": 2}
        if rank[policy["enforcement"]] > rank[enf_mode]:
            enf_mode = str(policy["enforcement"])

    host_boundary = describe_host_enforcement_boundary(root_res, enforcement=enf_mode)

    try:
        task = resolve_task(root_res, task_id)
    except ValueError as exc:
        msg = str(exc)
        rel_legacy = "denied" if release_requested else "not_requested"
        verdicts = classify_verdict_dimensions(
            technical_verdict="inconclusive",
            completion="blocked",
            workflow_status="missing_task",
            release_authorization=rel_legacy,
            has_external_blocker=True,
        )
        return {
            "schema": "indraloom.completion_eval/v1",
            "status": "inconclusive",
            "exit_code": 2,
            "completion": "blocked",
            "workflow_completion": verdicts["workflow_completion"],
            "technical_verdict": "inconclusive",
            "workflow_status": "missing_task",
            "release_authorization": rel_legacy,
            "release_authorization_status": verdicts["release_authorization"],
            "verdicts": verdicts,
            "enforcement": enf_mode,
            "host_enforcement_boundary": host_boundary,
            "scope": "none",
            "reasons": [msg],
            "missing": ["active_task"],
            "open_review_findings": [],
            "next": ['indraloom task start --intent "<describe task>"'],
            "can_end_turn": False,
            "receipt_ref": None,
        }

    tid = task["task_id"]
    if task["status"] == "cancelled":
        rel_legacy = "denied" if release_requested else "not_requested"
        verdicts = classify_verdict_dimensions(
            technical_verdict="inconclusive",
            completion="blocked",
            workflow_status="cancelled",
            release_authorization=rel_legacy,
            has_external_blocker=True,
        )
        return {
            "schema": "indraloom.completion_eval/v1",
            "task_id": tid,
            "status": "inconclusive",
            "exit_code": 2,
            "completion": "blocked",
            "workflow_completion": verdicts["workflow_completion"],
            "technical_verdict": "inconclusive",
            "workflow_status": "cancelled",
            "release_authorization": rel_legacy,
            "release_authorization_status": verdicts["release_authorization"],
            "verdicts": verdicts,
            "enforcement": enf_mode,
            "host_enforcement_boundary": host_boundary,
            "scope": task.get("route", {}).get("deliverable", "patch_ready"),
            "reasons": ["task_cancelled_not_completed"],
            "missing": [],
            "open_review_findings": [],
            "next": ["Start a new task if work should resume."],
            "can_end_turn": True,
            "receipt_ref": None,
        }

    reasons: list[str] = []
    missing: list[str] = []
    next_actions: list[str] = []

    if (
        task.get("status") == "completed"
        and task.get("completed_subject_digest")
        and task["completed_subject_digest"] != core_digest(dict(_inputs(root_res)))
    ):
        reasons.append("post_completion_subject_changed")
        next_actions.append(f"indraloom task finish {tid}")

    drift = check_rebind(root_res, tid)
    if drift["rebind_required"]:
        reasons.extend(f"rebind_required:{r}" for r in drift["drifted_fields"])
        missing.append("rebind_confirmation")
        next_actions.append(f"indraloom task resume {tid} --rebind")

    questions = list_questions(root_res, tid, include_closed=True)
    open_qs = [q for q in questions if q.get("status") == "open"]
    blocking_qs = [q for q in open_qs if q.get("severity") in ("blocking", "critical")]
    if blocking_qs or task["status"] == "awaiting_user":
        q_ids = [q["question_id"] for q in blocking_qs]
        rel_legacy = "denied" if release_requested else "not_requested"
        verdicts = classify_verdict_dimensions(
            technical_verdict="inconclusive",
            completion="pending_user",
            workflow_status="awaiting_user",
            release_authorization=rel_legacy,
            has_external_blocker=True,
        )
        return {
            "schema": "indraloom.completion_eval/v1",
            "task_id": tid,
            "status": "inconclusive",
            "exit_code": 2,
            "completion": "pending_user",
            "workflow_completion": verdicts["workflow_completion"],
            "technical_verdict": "inconclusive",
            "workflow_status": "awaiting_user",
            "release_authorization": rel_legacy,
            "release_authorization_status": verdicts["release_authorization"],
            "verdicts": verdicts,
            "enforcement": enf_mode,
            "host_enforcement_boundary": host_boundary,
            "scope": task.get("route", {}).get("deliverable", "patch_ready"),
            "reasons": ["awaiting_user_decision:" + ",".join(q_ids or ["open_question"])],
            "missing": q_ids,
            "open_review_findings": [],
            "next": [f"Present open question(s) {', '.join(q_ids)} to the user and await decision."],
            "can_end_turn": True,
            "receipt_ref": None,
        }

    eff_route = task["route"]
    reclass = reclassify_task(root_res, task)
    if reclass["escalated"]:
        reasons.append("route_reclassification_required")
        missing.extend(st for st in reclass["required_stages"] if st not in eff_route["required_stages"])
        next_actions.append(f"indraloom task next {tid}")

    # Enforce rule provenance gate if lifecycle:scope is required or high-impact rules are unresolved
    if any(
        st.get("step") == "scope" or st.get("id") == "lifecycle:scope" for st in eff_route.get("stages", [])
    ):
        ok_prov, prov_reasons = check_rule_provenance_gate(root_res, tid)
        if not ok_prov:
            reasons.extend(prov_reasons)

    # Check recorded stages and dependency/artifact/role freshness
    cp_map = checkpoints if checkpoints is not None else completed_checkpoints(task)
    fresh_info = check_checkpoints_freshness(root_res, tid, persist_invalidation=False)
    for sid, why in sorted(fresh_info["stale_checkpoints"].items()):
        reasons.append(f"stale_checkpoint:{sid}:{why}")
        missing.append(sid)

    for req_stage in eff_route.get("required_stages", []):
        if req_stage not in cp_map and req_stage not in missing:
            missing.append(req_stage)
            reasons.append(f"missing_stage:{req_stage}")

    # Verify independent review requirement using canonical ReviewPolicy + on-disk verified checkpoint
    rev_pol = normalize_review_policy(eff_route.get("review_policy"))
    review_stages = [
        st["id"] for st in eff_route.get("stages", []) if _stage_role(st) in ("code_review", "spec_review")
    ]
    cp_review_waived = False
    cp_self_review = False
    for rs in review_stages:
        cp_rec = load_stage_checkpoint(root_res, tid, rs)
        if cp_rec is not None:
            rl = str(cp_rec.get("review_level") or "")
            if rl == "waived":
                cp_review_waived = True
            elif rl == "self_review":
                cp_self_review = True

    review_gate = evaluate_review_gate(root_res, tid, task=task)
    open_review_findings = list(review_gate.get("open_blocking_findings") or [])
    for rg_reason in review_gate.get("reasons") or []:
        if rg_reason not in reasons:
            reasons.append(rg_reason)
    if open_review_findings:
        first_f = open_review_findings[0]
        next_actions.append(
            f"Repair open {first_f['severity']} review finding {first_f['id']!r} via "
            f"`indraloom task repair {tid} --work-item {finding_work_item_id(first_f['id'], first_f['review_scope'])}`"
        )

    if rev_pol.get("independent_required"):
        if not any(
            rs in cp_map
            and rs not in fresh_info["stale_checkpoints"]
            and load_stage_checkpoint(root_res, tid, rs) is not None
            for rs in review_stages
        ):
            if "review" not in missing:
                reasons.append("missing_independent_review")

    review_waived = bool(cp_review_waived or review_gate.get("waived"))
    self_review_used = bool(cp_self_review or review_gate.get("self_review_used"))

    tech_verdict, rep_obj, tech_reasons, ev_digests = _evaluate_verify_report(
        root_res, task, report_artifact=report
    )
    reasons.extend(tech_reasons)

    req_coverage = evaluate_requirement_coverage(root_res, tid, task=task, report=rep_obj)
    for rc_err in req_coverage.get("reasons") or []:
        if rc_err not in reasons:
            reasons.append(rc_err)
    for rid_miss in req_coverage.get("missing_requirements") or []:
        if f"requirement:{rid_miss}" not in missing:
            missing.append(f"requirement:{rid_miss}")
    for rc_act in req_coverage.get("next_actions") or []:
        if rc_act not in next_actions:
            next_actions.append(rc_act)

    raw_last_ver = task.get("last_verification")
    last_ver = raw_last_ver if isinstance(raw_last_ver, dict) and raw_last_ver.get("task_id") == tid else None
    failure_classifications: list[dict[str, Any]] = []
    if rep_obj is not None and isinstance(rep_obj.get("evidence"), list):
        failure_classifications = classify_verification_run(last_ver or {}, rep_obj)
    elif last_ver is not None:
        failure_classifications = classify_verification_run(last_ver)
    failed_checks = (
        list(rep_obj.get("decision", {}).get("failed") or [])
        if rep_obj is not None
        else list((last_ver or {}).get("failed") or [])
    )

    want_release = release_requested or eff_route.get("deliverable") == "release_ready"
    strict_approval = want_release or not conversational_allowed(task)
    local_only = strict_approval and (
        any(
            d.get("trust_level") == "conversational" and d.get("validity") == "valid"
            for d in list_decisions(root_res, tid)
        )
        or any(
            str((load_stage_checkpoint(root_res, tid, sid) or {}).get("approval_basis")).startswith(
                "conversational:"
            )
            for sid in cp_map
        )
    )
    if local_only:
        reasons.append("conversational_approval_requires_confirmation")
    legacy_single_run_eligible = bool(
        tech_verdict == "pass"
        and rep_obj is not None
        and rep_obj.get("decision", {}).get("release_eligible") is True
        and rep_obj.get("plan", {}).get("profile") == "release"
    )
    release_job_receipts = None
    if isinstance(policy, dict):
        release_job_receipts = policy.get("release_job_receipts") or (
            (policy.get("release_receipt") or {}).get("job_receipts")
            if isinstance(policy.get("release_receipt"), dict)
            else None
        )
    if release_job_receipts is None and isinstance(task.get("release_receipt"), dict):
        release_job_receipts = task["release_receipt"].get("job_receipts")

    if not want_release:
        rel_auth = "not_requested"
    elif local_only:
        rel_auth = "denied"
    elif review_waived or self_review_used:
        rel_auth = "denied"
        reasons.append("waived_review_not_release_eligible")
    elif not legacy_single_run_eligible:
        rel_auth = "denied" if tech_verdict == "fail" else "inconclusive"
        reasons.append("release_authorization_not_satisfied")
    else:
        cur_subject = core_digest(dict(_inputs(root_res)))
        rel_policy = (
            policy.get("release_policy")
            if isinstance(policy, dict) and isinstance(policy.get("release_policy"), dict)
            else {
                "mandatory_jobs": [
                    "root_release_verify",
                    "lean_proof_and_m3_drt",
                    "tlc_recovery",
                    "z3_smt_live",
                    "vertical_slices",
                    "browser_and_mutation",
                    "packaging",
                    "policy_approvals",
                ],
                "require_z3_live": True,
                "require_proof_receipt_binding": True,
                "required_tlc_configs": ["Recovery.cfg", "RecoveryTwoJobs.cfg"],
                "required_slices": ["budget", "recovery", "ports"],
            }
        )
        rel_check = verify_bound_job_receipts(
            rel_policy,
            release_job_receipts,
            target_subject_digest=cur_subject,
        )
        if rel_check.get("valid"):
            rel_auth = "granted"
        else:
            rel_auth = "denied" if rel_check.get("status") == "fail" else "inconclusive"
            reasons.append(
                f"release_job_graph_not_satisfied:{rel_check.get('reason', 'missing_job_receipts')}"
            )

    budget_state = task.get("repair_budget_state") or {}
    if bool(budget_state.get("escalated")):
        esc_reason = str(budget_state.get("escalated_reason") or "repair_budget_exhausted")
        if esc_reason not in reasons:
            reasons.append(esc_reason)
    if task["status"] in ("repair_required", "blocked"):
        reasons.append(f"task_status_{task['status']}")

    readiness = get_task_readiness(root_res, tid)
    if task["status"] in ("repair_required", "blocked"):
        wf_status = task["status"]
    elif missing or reasons:
        wf_status = "incomplete" if readiness["ready"] else task["status"]
    else:
        wf_status = "ready_to_finish" if task["status"] != "completed" else "completed"

    failed = (
        tech_verdict == "fail"
        or bool(open_review_findings)
        or any(
            r.startswith("failed_checks:")
            or r.startswith("verify_report_")
            or r.startswith("open_review_finding:")
            or r.startswith("stub_or_readonly_coverage:")
            for r in reasons
        )
    )
    has_external_blocker = bool(
        task["status"] == "blocked" or bool(budget_state.get("escalated")) or drift["rebind_required"]
    )
    can_grant = (
        not reasons
        and not missing
        and not open_review_findings
        and tech_verdict in ("pass", "not_applicable")
        and (not want_release or rel_auth == "granted")
    )

    if can_grant:
        status = "pass"
        exit_code = 0
        completion = "granted"
    elif failed:
        status = "fail"
        exit_code = 1
        completion = "denied"
    else:
        status = "inconclusive"
        exit_code = 2
        completion = "blocked"

    verdicts = classify_verdict_dimensions(
        technical_verdict=tech_verdict,
        completion=completion,
        workflow_status=wf_status,
        release_authorization=rel_auth,
        reasons=reasons,
        missing=missing,
        review_waived=review_waived,
        self_review_used=self_review_used,
        has_external_blocker=has_external_blocker,
    )

    if not next_actions and not can_grant:
        if task["status"] == "blocked" and bool(budget_state.get("escalated")):
            next_actions.append(
                f"Repair budget exhausted ({budget_state.get('escalated_reason') or 'repair_budget_exhausted'}); "
                f"escalate task {tid} to human maintainer."
            )
        elif task["status"] == "repair_required":
            next_actions.append(
                f"Start targeted repair via `indraloom task repair {tid}` and inspect `indraloom task next {tid}`."
            )
        elif readiness["ready"]:
            next_actions.append(
                f"Complete next stage: {readiness['ready'][0]} via `indraloom task next {tid}`"
            )
        elif tech_verdict != "pass" and (
            eff_route.get("verification_applicability") == "required" or task.get("discovered_plan_digest")
        ):
            next_actions.append(f"Run `indraloom verify --task-id {tid}` and submit verify checkpoint")

    return {
        "schema": "indraloom.completion_eval/v1",
        "task_id": tid,
        "status": status,
        "exit_code": exit_code,
        "completion": completion,
        "workflow_completion": verdicts["workflow_completion"],
        "technical_verdict": tech_verdict,
        "legacy_single_run_eligible": legacy_single_run_eligible,
        "workflow_status": wf_status,
        "release_authorization": rel_auth,
        "release_authorization_status": verdicts["release_authorization"],
        "verdicts": verdicts,
        "enforcement": enf_mode,
        "host_enforcement_boundary": host_boundary,
        "scope": eff_route.get("deliverable", "patch_ready"),
        "reasons": reasons,
        "missing": missing,
        "open_review_findings": open_review_findings,
        "review_gate": review_gate,
        "requirement_coverage": req_coverage,
        "staleness_report": fresh_info.get("staleness_report"),
        "next": next_actions,
        "can_end_turn": can_grant or task["status"] == "blocked",
        "receipt_ref": task.get("completion_receipt_ref") if can_grant else None,
        "failed_checks": failed_checks,
        "failure_classifications": failure_classifications,
        "repair_budget": budget_state,
        "last_verification": last_ver,
        "_evidence_digests": ev_digests,
    }


def _is_write_requirement(req: dict[str, Any]) -> bool:
    kind = str(req.get("kind") or req.get("type") or req.get("access") or "").strip().lower()
    if kind in ("write", "mutation", "state_transition", "persist", "stateful"):
        return True
    if req.get("writes_state") is True or req.get("mutates_state") is True:
        return True
    method = str(req.get("method") or req.get("http_method") or "").strip().upper()
    if method in ("POST", "PUT", "PATCH", "DELETE"):
        return True
    methods = req.get("methods") or req.get("http_methods") or []
    if isinstance(methods, list) and any(
        str(m).strip().upper() in ("POST", "PUT", "PATCH", "DELETE") for m in methods
    ):
        return True
    return False


def _is_stub_or_readonly_evidence(ev: dict[str, Any]) -> bool:
    det = ev.get("details") if isinstance(ev.get("details"), dict) else {}
    if (
        det.get("stub") is True
        or det.get("demo_only") is True
        or det.get("get_only") is True
        or det.get("read_only") is True
    ):
        return True
    methods = det.get("http_methods") or ev.get("http_methods")
    if isinstance(methods, list) and methods:
        norm = {str(m).strip().upper() for m in methods if str(m).strip()}
        if (
            norm
            and norm <= {"GET", "HEAD", "OPTIONS"}
            and not (det.get("state_mutations") or det.get("writes_verified"))
        ):
            return True
    return not (
        det.get("writes_verified") is True
        or det.get("state_mutations") is True
        or any(
            type(det.get(key)) is int and det[key] > 0
            for key in ("state_mutations", "effect_assertions", "verified_effects")
        )
    )


def evaluate_requirement_coverage(
    root: Path,
    task_id: str,
    *,
    task: dict[str, Any] | None = None,
    report: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Verify every explicitly declared requirement is covered by non-stub/non-readonly passing evidence (CP03/A06)."""
    root_res = Path(root).resolve()
    task_obj = task if task is not None else resolve_task(root_res, task_id)
    route = task_obj.get("route") or {}
    deliverable = str(route.get("deliverable") or "patch_ready")
    workflows = list(route.get("workflows") or [])

    if deliverable in ("docs_only", "analysis_only", "answer_only") or workflows == ["trivial-docs"]:
        return {
            "schema": "indraloom.requirement_coverage/v1",
            "task_id": task_obj.get("task_id", task_id),
            "status": "pass",
            "skipped_lightweight": True,
            "requirements_checked": 0,
            "missing_requirements": [],
            "stub_requirements": [],
            "reasons": [],
            "next_actions": [],
        }

    # Gather explicit requirements from task metadata, report manifest/plan, and rule provenance
    req_by_id: dict[str, dict[str, Any]] = {}

    def _add_req(raw_r: Any) -> None:
        if isinstance(raw_r, str) and raw_r.strip():
            rid = raw_r.strip()
            req_by_id.setdefault(rid, {"id": rid})
        elif isinstance(raw_r, dict) and isinstance(raw_r.get("id"), str) and raw_r["id"].strip():
            rid = raw_r["id"].strip()
            merged = {**req_by_id.get(rid, {}), **raw_r, "id": rid}
            req_by_id[rid] = merged

    for r in task_obj.get("explicit_requirements") or []:
        _add_req(r)
    for r in route.get("explicit_requirements") or []:
        _add_req(r)

    rep = report
    if rep is None and isinstance(task_obj.get("last_verification"), dict):
        lv = task_obj["last_verification"]
        if lv.get("task_id") == task_obj.get("task_id") and lv.get("evidence"):
            rep = {
                "evidence": lv.get("evidence") or [],
                "decision": {"assurance": lv.get("assurance") or {}},
                "plan": {},
            }

    if isinstance(rep, dict):
        ass_plan = (rep.get("plan") or {}).get("assurance") or {}
        for r in ass_plan.get("requirement_specs") or ass_plan.get("requirements") or []:
            _add_req(r)
            if isinstance(r, dict) and isinstance(r.get("intent_ref"), str):
                ref = r["intent_ref"]
                if ref != r["id"] and any(
                    item.get("id") == ref
                    for item in task_obj.get("explicit_requirements", [])
                    if isinstance(item, dict)
                ):
                    req_by_id[ref]["binding"] = r["id"]

    if not req_by_id:
        return {
            "schema": "indraloom.requirement_coverage/v1",
            "task_id": task_obj.get("task_id", task_id),
            "status": "pass",
            "skipped_lightweight": False,
            "requirements_checked": 0,
            "missing_requirements": [],
            "stub_requirements": [],
            "reasons": [],
            "next_actions": [],
        }

    ev_list = [e for e in ((rep or {}).get("evidence") or []) if isinstance(e, dict) and e.get("id")]
    passing_ev = [e for e in ev_list if e.get("status") == "pass"]
    ass_plan_obs = list(
        (((rep or {}).get("plan") or {}).get("assurance") or {}).get("obligations") or []
    ) + list((((rep or {}).get("plan") or {}).get("assurance") or {}).get("assessed_obligations") or [])
    ass_dec_obs = {
        str(o.get("id")): o
        for o in ((((rep or {}).get("decision") or {}).get("assurance") or {}).get("obligations") or [])
        if isinstance(o, dict) and o.get("id")
    }

    missing_reqs: list[str] = []
    stub_reqs: list[str] = []
    reasons: list[str] = []
    next_actions: list[str] = []

    for rid, req in sorted(req_by_id.items()):
        bound = req_by_id.get(req.get("binding"), {})
        is_write = _is_write_requirement(req) or _is_write_requirement(bound)
        identifiers = {rid, bound.get("id", rid)}
        req = {**req, **bound}
        req_checks = {str(c) for c in (req.get("checks") or []) if isinstance(c, str) and c.strip()}
        req_obls = {str(o) for o in (req.get("obligations") or []) if isinstance(o, str) and o.strip()}
        for pob in ass_plan_obs:
            if isinstance(pob, dict) and pob.get("requirement_id") in identifiers and pob.get("id"):
                req_obls.add(str(pob["id"]))
                for c in pob.get("checks") or []:
                    if isinstance(c, str) and c.strip():
                        req_checks.add(c.strip())

        matched_ev: list[dict[str, Any]] = []
        for ev in passing_ev:
            eid = str(ev["id"])
            det = ev.get("details") if isinstance(ev.get("details"), dict) else {}
            cov_tokens = (
                {str(x) for x in (det.get("covers") or []) if isinstance(x, str)}
                | {str(x) for x in (det.get("requirements") or []) if isinstance(x, str)}
                | {str(x) for x in (det.get("witnesses") or []) if isinstance(x, str)}
                | {str(x) for x in (ev.get("covers") or []) if isinstance(x, str)}
            )
            if eid in req_checks or identifiers.intersection(cov_tokens):
                matched_ev.append(ev)

        if not matched_ev and req_obls and not is_write:
            for oid in req_obls:
                orow = ass_dec_obs.get(oid)
                if orow and orow.get("status") == "pass":
                    # Synthesize virtual evidence match from passing bound checks
                    matched_ev.append({"id": oid, "kind": "obligation", "status": "pass", "details": {}})

        if not matched_ev:
            missing_reqs.append(rid)
            reasons.append(f"missing_requirement_coverage:{rid}")
            next_actions.append(f"Bind and verify coverage check for requirement {rid!r}.")
            continue

        if is_write and all(_is_stub_or_readonly_evidence(ev) for ev in matched_ev):
            stub_reqs.append(rid)
            reasons.append(f"stub_or_readonly_coverage:{rid}")
            next_actions.append(
                f"Replace GET-only/demo-only stub coverage for write requirement {rid!r} with real state-mutating verification."
            )

    ok = not missing_reqs and not stub_reqs
    return {
        "schema": "indraloom.requirement_coverage/v1",
        "task_id": task_obj.get("task_id", task_id),
        "status": "pass" if ok else ("fail" if stub_reqs else "inconclusive"),
        "skipped_lightweight": False,
        "requirements_checked": len(req_by_id),
        "missing_requirements": missing_reqs,
        "stub_requirements": stub_reqs,
        "reasons": reasons,
        "next_actions": next_actions,
    }


def finish_task(
    root: Path,
    task_id: str,
    *,
    report: str | None = None,
    actor: str = "runtime",
    issuer: str = "indraloom.completion.v1",
    release_requested: bool = False,
    request_id: str | None = None,
) -> dict[str, Any]:
    """Evaluate completion strictly and idempotently mint indraloom.completion_receipt/v1 inside locked_dir."""
    root_res = Path(root).resolve()
    tdir = _task_dir(root_res, task_id, create=False)
    if not (tdir / "events.jsonl").is_file():
        raise ValueError(f"Unknown task: {task_id!r}")

    old_wfs_to_reset: list[str] = []
    new_wfs_to_start: list[str] = []

    with locked_dir(tdir):
        events = _read_events_unlocked(tdir)
        proj = _project_from_events(events)
        task = proj["snapshot"]
        cur_subject = core_digest(dict(_inputs(root_res)))

        req_dig = canon_digest(
            "indraloom.finish_task.in.v1",
            {
                "task_id": task_id,
                "report": report,
                "issuer": issuer,
                "release_requested": bool(release_requested),
                "subject_digest": cur_subject,
            },
        )
        if request_id is not None:
            for ev in events:
                if ev.get("request_id") == request_id:
                    if ev.get("event_type") != "task_completed" or ev.get("input_digest") != req_dig:
                        raise ValueError(
                            f"request_id_conflict: request_id {request_id!r} already committed with different payload"
                        )
                    audit_res = audit_completion_receipt(
                        root_res,
                        str(ev["payload"]["receipt_ref"]),
                        expected_task_id=task_id,
                        expected_issuer=issuer,
                        release_requested=release_requested,
                    )
                    return {
                        "status": "pass",
                        "exit_code": 0,
                        "completion": "granted",
                        "workflow_completion": audit_res["workflow_completion"],
                        "technical_verdict": audit_res["technical_verdict"],
                        "workflow_status": "completed",
                        "release_authorization": audit_res["release_authorization"],
                        "release_authorization_status": audit_res["release_authorization_status"],
                        "verdicts": audit_res["verdicts"],
                        "host_enforcement_boundary": audit_res["host_enforcement_boundary"],
                        "reused": True,
                        "receipt": audit_res["receipt"],
                        "receipt_ref": str(ev["payload"]["receipt_ref"]),
                        "task": task,
                    }

        # If already completed, verify cached receipt scope and freshness before reusing!
        if task["status"] == "completed" and task.get("completion_receipt_ref"):
            cache_valid = False
            scope_insufficient_for_release = False
            try:
                audit_res = audit_completion_receipt(
                    root_res,
                    str(task["completion_receipt_ref"]),
                    expected_task_id=task_id,
                    expected_issuer=issuer,
                )
                if audit_res["status"] == "pass":
                    if release_requested and (
                        audit_res["scope"] != "release_ready"
                        or audit_res["release_authorization"] != "granted"
                    ):
                        # NEVER reuse a patch_ready receipt when release_requested=True; re-evaluate & block!
                        scope_insufficient_for_release = True
                    else:
                        cache_valid = True
            except ValueError:
                cache_valid = False

            if cache_valid:
                return {
                    "status": "pass",
                    "exit_code": 0,
                    "completion": "granted",
                    "workflow_completion": audit_res["workflow_completion"],
                    "technical_verdict": audit_res["technical_verdict"],
                    "workflow_status": "completed",
                    "release_authorization": audit_res["release_authorization"],
                    "release_authorization_status": audit_res["release_authorization_status"],
                    "verdicts": audit_res["verdicts"],
                    "host_enforcement_boundary": audit_res["host_enforcement_boundary"],
                    "reused": True,
                    "receipt": audit_res["receipt"],
                    "receipt_ref": task["completion_receipt_ref"],
                    "task": task,
                }

            if not scope_insufficient_for_release:
                # Input/code changed or invalidated after prior completion -> open attempt + 1!
                task, old_wfs_to_reset, new_wfs_to_start = _bump_attempt_unlocked(
                    tdir,
                    root_res,
                    task_id,
                    new_intent=task["intent"],
                    reason="Project inputs changed after prior completion; opened new attempt",
                )

        if not old_wfs_to_reset:
            ev = evaluate_completion(root_res, task_id, report=report, release_requested=release_requested)
        else:
            ev = None

        if ev is not None and ev["completion"] == "granted":
            stage_digests: dict[str, str] = {}
            approvals: list[dict[str, str]] = []
            reviews: list[dict[str, Any]] = []
            done_cps = completed_checkpoints(task)
            for st_id in task["route"]["required_stages"]:
                cp_rec = load_stage_checkpoint(root_res, task_id, st_id)
                if cp_rec is not None:
                    stage_digests[st_id] = str(cp_rec["checkpoint_digest"])
                    if cp_rec.get("approval_basis"):
                        approvals.append({"stage": st_id, "basis": str(cp_rec["approval_basis"])})
                    if cp_rec.get("review_level"):
                        rev_entry: dict[str, Any] = {"stage": st_id, "level": str(cp_rec["review_level"])}
                        rid = cp_rec.get("review_identity") or {}
                        if rid.get("waiver_reason"):
                            rev_entry["waiver_reason"] = rid["waiver_reason"]
                        reviewers = [r.get("id") for r in rid.get("verified_reviewers") or []]
                        if reviewers:
                            rev_entry["reviewers"] = reviewers
                        reviews.append(rev_entry)
                elif st_id in done_cps:
                    stage_digests[st_id] = str(done_cps[st_id]["sha256"])

            dec_refs = [
                d["decision_id"] for d in list_decisions(root_res, task_id) if d.get("validity") == "valid"
            ]
            ident = resolve_repo_identity(root_res)
            cur_pol = task["policy_digest"]
            try:
                cur_pol = plan(root_res, task=task["intent"])["policy"]
            except ValueError:
                pass

            requested_scope = (
                "release_ready" if (release_requested or ev["scope"] == "release_ready") else ev["scope"]
            )
            binding = build_task_binding(task, requested_scope=requested_scope)

            issued_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            receipt_id = (
                "rcpt-"
                + canon_digest(
                    "indraloom.rcpt_id.v1",
                    {
                        "task_id": task_id,
                        "attempt": task["attempt"],
                        "revision": task["revision"],
                        "subject": cur_subject,
                        "stage_digests": stage_digests,
                        "requested_scope": requested_scope,
                    },
                )[:18]
            )
            body = {
                "schema": RECEIPT_SCHEMA,
                "receipt_id": receipt_id,
                "task_id": task_id,
                "repo_id": ident["repo_id"],
                "worktree_id": ident["worktree_id"],
                "attempt": int(task["attempt"]),
                "workflow_revision": int(task["revision"]),
                "workflow_digest": task["workflow_digest"],
                "policy_digest": cur_pol,
                "context_digest": task["context_digest"],
                "subject_digest": cur_subject,
                "binding_digest": binding["binding_digest"],
                "requested_scope": requested_scope,
                "stage_digests": stage_digests,
                "evidence_digests": dict(ev.get("_evidence_digests") or {}),
                "decision_refs": dec_refs,
                "approvals": approvals,
                "auto_approved_stages": [
                    a for a in approvals if a["basis"].startswith(("delegation:", "conversational:"))
                ],
                "reviews": reviews,
                "open_review_findings": list(ev.get("open_review_findings") or []),
                "review_summary": (ev.get("review_gate") or {}).get("records", {}),
                "technical_verdict": ev["technical_verdict"],
                "workflow_status": "completed",
                "completion": "granted",
                "workflow_completion": ev["workflow_completion"],
                "release_authorization": ev["release_authorization"],
                "release_authorization_status": ev["release_authorization_status"],
                "verdicts": dict(ev["verdicts"]),
                "host_enforcement_boundary": dict(ev["host_enforcement_boundary"]),
                "scope": ev["scope"],
                "issued_at": issued_at,
                "issuer": issuer,
                "validity": "valid",
            }
            receipt = {**body, "receipt_digest": canon_digest(RECEIPT_SCHEMA, body)}

            store = ExternalArtifactStore(root_res)
            stored = store.put(
                task_id=task_id,
                kind="receipt",
                name=f"{receipt_id}.json",
                data=json.dumps(receipt, indent=2, sort_keys=True, allow_nan=False) + "\n",
            )
            rcpt_dir = tdir / "receipts"
            rcpt_dir.mkdir(parents=True, exist_ok=True)
            atomic_write_json(rcpt_dir / f"{receipt_id}.json", receipt)
            updated, _, _ = _append_event_unlocked(
                tdir,
                task_id=task_id,
                event_type="task_completed",
                actor=actor,
                authority="completion_gate",
                payload={
                    "receipt_id": receipt_id,
                    "receipt_ref": stored["ref"],
                    "receipt_digest": receipt["receipt_digest"],
                    "subject_digest": cur_subject,
                    "issuer": issuer,
                    "scope": ev["scope"],
                    "release_authorization": ev["release_authorization"],
                },
                reason=f"Granted completion receipt {receipt_id}",
                request_id=request_id,
                request_payload_digest=req_dig,
            )
            return {
                "status": "pass",
                "exit_code": 0,
                "completion": "granted",
                "workflow_completion": ev["workflow_completion"],
                "technical_verdict": ev["technical_verdict"],
                "workflow_status": "completed",
                "release_authorization": ev["release_authorization"],
                "release_authorization_status": ev["release_authorization_status"],
                "verdicts": ev["verdicts"],
                "host_enforcement_boundary": ev["host_enforcement_boundary"],
                "reused": False,
                "receipt": receipt,
                "receipt_ref": stored["ref"],
                "task": updated,
            }

    # Outside lock: sync workflows if attempt was bumped, then evaluate
    if old_wfs_to_reset:
        for wf_name in old_wfs_to_reset:
            run_workflow(root_res, "reset", wf_name, task_id=task_id)
        _sync_workflows_started(root_res, task_id, new_wfs_to_start)
        ev = evaluate_completion(root_res, task_id, report=report, release_requested=release_requested)

    assert ev is not None
    if (
        ev["completion"] == "pending_user"
        or ev.get("workflow_status") == "blocked"
        or any(
            r.startswith(("rebind_required:", "awaiting_user_decision:", "repair_budget_exhausted"))
            for r in ev.get("reasons") or []
        )
    ):
        verdict_label = "BLOCKED"
    elif ev.get("status") == "fail":
        verdict_label = "FAILED"
    else:
        verdict_label = "INCOMPLETE"
    return {
        "status": ev["status"],
        "exit_code": ev["exit_code"],
        "verdict_label": verdict_label,
        "completion": ev["completion"],
        "workflow_completion": ev["workflow_completion"],
        "technical_verdict": ev["technical_verdict"],
        "workflow_status": ev["workflow_status"],
        "release_authorization": ev["release_authorization"],
        "release_authorization_status": ev["release_authorization_status"],
        "verdicts": ev["verdicts"],
        "host_enforcement_boundary": ev["host_enforcement_boundary"],
        "open_review_findings": ev.get("open_review_findings", []),
        "reasons": ev["reasons"],
        "missing": ev["missing"],
        "staleness_report": ev.get("staleness_report"),
        "next": ev["next"],
        "next_steps": list(ev.get("next") or []),
        "receipt": None,
        "receipt_ref": None,
    }


def _resolve_receipt_safely(
    root_res: Path,
    receipt_ref: str,
    *,
    expected_task_id: str | None,
) -> dict[str, Any]:
    if is_store_ref(receipt_ref):
        blob_path, _ = ExternalArtifactStore(root_res).resolve(
            receipt_ref,
            expected_task_id=expected_task_id,
            expected_kind="receipt",
        )
        return json.loads(blob_path.read_text(encoding="utf-8"))

    if not isinstance(receipt_ref, str) or not receipt_ref.strip():
        raise ValueError("Receipt reference must be non-empty")
    p_raw = Path(receipt_ref)
    if ".." in p_raw.parts:
        raise ValueError("Path traversal prohibited in receipt_ref")
    p = p_raw if p_raw.is_absolute() else (root_res / p_raw)
    if p.is_symlink():
        raise ValueError("Refusing symlink receipt file")
    resolved = p.resolve(strict=True)
    if not resolved.is_file():
        raise ValueError("Receipt path is not a regular file")

    allowed_roots: list[Path] = []
    if expected_task_id:
        allowed_roots.append(_task_dir(root_res, expected_task_id, create=False).resolve())
    else:
        allowed_roots.append(_tasks_root(root_res, create=False).resolve())
        allowed_roots.append((root_res / ".indraloom").resolve())
        allowed_roots.append(runtime_subdir(root_res, "state", create=False).resolve())

    if not any(resolved.is_relative_to(ar) for ar in allowed_roots):
        raise ValueError("Receipt path escapes task storage")
    return json.loads(resolved.read_text(encoding="utf-8"))


def audit_completion_receipt(
    root: Path,
    receipt_ref: str,
    *,
    expected_task_id: str | None = None,
    expected_issuer: str | None = None,
    expected_scope: str | None = None,
    release_requested: bool = False,
) -> dict[str, Any]:
    """Re-verify a completion receipt against current repo/worktree/task/snapshot/binding/stage digests."""
    root_res = Path(root).resolve()
    ident = resolve_repo_identity(root_res)
    rec = _resolve_receipt_safely(root_res, receipt_ref, expected_task_id=expected_task_id)

    if not isinstance(rec, dict) or rec.get("schema") != RECEIPT_SCHEMA:
        raise ValueError(f"Expected {RECEIPT_SCHEMA!r}")
    body = {k: v for k, v in rec.items() if k != "receipt_digest"}
    if rec.get("receipt_digest") != canon_digest(RECEIPT_SCHEMA, body):
        raise ValueError("Completion receipt digest mismatch")
    if rec.get("validity") != "valid" or rec.get("completion") != "granted":
        raise ValueError("Completion receipt does not grant valid completion")
    if rec.get("repo_id") != ident["repo_id"] or rec.get("worktree_id") != ident["worktree_id"]:
        raise ValueError("Cross-repo or cross-worktree receipt replay prohibited")
    if expected_task_id is not None and rec.get("task_id") != expected_task_id:
        raise ValueError(f"Receipt belongs to task {rec.get('task_id')!r}, not {expected_task_id!r}")

    rec_issuer = rec.get("issuer")
    if not isinstance(rec_issuer, str) or not rec_issuer.strip():
        raise ValueError("Missing receipt issuer")
    if expected_issuer is not None and rec_issuer != expected_issuer:
        raise ValueError(
            f"Receipt issuer mismatch (signer swap rejected): {rec_issuer!r} != {expected_issuer!r}"
        )

    cur_subject = core_digest(dict(_inputs(root_res)))
    if rec.get("subject_digest") != cur_subject:
        raise ValueError("Completion receipt is stale: project snapshot changed")

    task = load_task(root_res, rec["task_id"])
    if int(rec.get("attempt", 0)) != int(task.get("attempt", 0)):
        raise ValueError("Completion receipt invalidated by newer task attempt")
    if task.get("status") != "completed":
        raise ValueError(f"Task {rec['task_id']!r} is in status {task.get('status')!r}, not 'completed'")
    if task.get("completion_receipt_id") and rec.get("receipt_id") != task.get("completion_receipt_id"):
        raise ValueError("Receipt ID does not match task's active completion receipt")
    if task.get("completion_receipt_digest") and rec.get("receipt_digest") != task.get(
        "completion_receipt_digest"
    ):
        raise ValueError("Receipt digest does not match task's active completion receipt")
    if task.get("completion_issuer") and rec_issuer != task.get("completion_issuer"):
        raise ValueError(
            "Receipt issuer does not match committed task_completed issuer (signer swap rejected)"
        )

    rec_id = rec.get("receipt_id")
    for inv in task.get("invalidated_receipts") or []:
        if inv == rec_id or (
            isinstance(inv, dict) and rec_id in (inv.get("receipt_id"), inv.get("receipt_ref"))
        ):
            raise ValueError("Completion receipt has been invalidated")

    # Verify workflow_revision against committed task_completed event
    tdir = _task_dir(root_res, rec["task_id"], create=False)
    events = _read_events_unlocked(tdir)
    completed_events = [
        ev
        for ev in events
        if ev.get("event_type") == "task_completed" and ev.get("payload", {}).get("receipt_id") == rec_id
    ]
    if not completed_events:
        raise ValueError("Receipt has no matching committed task_completed event")
    comp_ev = completed_events[-1]
    if int(rec.get("workflow_revision", 0)) != int(comp_ev.get("revision_before", -1)):
        raise ValueError("Completion receipt workflow_revision mismatch")
    if any(ev.get("revision_after", 0) > comp_ev.get("revision_after", 0) for ev in events):
        raise ValueError("Completion receipt is stale: task mutated after completion")

    # Verify policy_digest & context_digest & binding_digest
    if rec.get("context_digest") != task.get("context_digest"):
        raise ValueError("Completion receipt context_digest mismatch")
    expected_pol = task.get("policy_digest")
    if (root_res / "indraloom.toml").is_file() or external_config_file(root_res).is_file():
        try:
            expected_pol = plan(root_res, task=task["intent"])["policy"]
        except ValueError:
            pass
    if rec.get("policy_digest") != expected_pol:
        raise ValueError("Completion receipt policy_digest mismatch")

    req_scope = rec.get("requested_scope") or rec.get("scope")
    if "binding_digest" in rec:
        expected_binding = build_task_binding(task, requested_scope=str(req_scope))
        if rec["binding_digest"] != expected_binding["binding_digest"]:
            raise ValueError("Completion receipt binding_digest mismatch")

    # Verify scope & release_authorization
    task_deliv = task.get("route", {}).get("deliverable", "patch_ready")
    if rec.get("scope") != task_deliv:
        raise ValueError(f"Completion receipt scope {rec.get('scope')!r} != task deliverable {task_deliv!r}")
    if expected_scope is not None and rec.get("scope") != expected_scope:
        raise ValueError(f"Completion receipt scope {rec.get('scope')!r} != expected {expected_scope!r}")
    if release_requested or expected_scope == "release_ready" or rec.get("scope") == "release_ready":
        if rec.get("release_authorization") != "granted" or rec.get("scope") != "release_ready":
            raise ValueError("Completion receipt does not grant release authorization")

    # Verify stage_digests & checkpoint freshness
    fresh = check_checkpoints_freshness(root_res, rec["task_id"], persist_invalidation=False)
    if fresh["stale_checkpoints"]:
        raise ValueError(
            f"Completion receipt stale: checkpoints invalidated ({sorted(fresh['stale_checkpoints'])})"
        )
    stage_digests = rec.get("stage_digests")
    if not isinstance(stage_digests, dict):
        raise ValueError("Missing stage_digests in receipt")
    done_cps = completed_checkpoints(task)
    for req_st in task.get("route", {}).get("required_stages", []):
        if req_st not in stage_digests:
            raise ValueError(f"Completion receipt missing required stage {req_st!r}")
    stage_by_id = {st["id"]: st for st in task.get("route", {}).get("stages", [])}
    for sid, exp_dig in stage_digests.items():
        cp_rec = load_stage_checkpoint(root_res, rec["task_id"], sid)
        st_spec = stage_by_id.get(sid, {})
        st_role = _stage_role(st_spec) if st_spec else ""
        if cp_rec is not None:
            if cp_rec.get("checkpoint_digest") != exp_dig:
                raise ValueError(f"Receipt stage_digest mismatch for {sid!r}")
        elif st_role in ("spec_review", "code_review"):
            raise ValueError(f"Receipt missing verified review checkpoint record for {sid!r}")
        elif sid not in done_cps or done_cps[sid].get("sha256") != exp_dig:
            raise ValueError(f"Receipt stage checkpoint missing or mismatched for {sid!r}")

    rev_pol = normalize_review_policy((task.get("route") or {}).get("review_policy"))
    if rev_pol.get("independent_required"):
        review_stages = [
            st["id"]
            for st in task.get("route", {}).get("stages", [])
            if _stage_role(st) in ("code_review", "spec_review")
        ]
        if not any(
            rs in stage_digests
            and rs in fresh["valid_checkpoints"]
            and load_stage_checkpoint(root_res, rec["task_id"], rs) is not None
            for rs in review_stages
        ):
            raise ValueError("Completion receipt lacks valid trusted independent review checkpoint")

    # Verify decision_refs validity and no open blocking questions
    decs = {d["decision_id"]: d for d in list_decisions(root_res, rec["task_id"])}
    if (
        release_requested
        or expected_scope == "release_ready"
        or rec.get("scope") == "release_ready"
        or not conversational_allowed(task)
    ) and (
        any(str(a.get("basis")).startswith("conversational:") for a in rec.get("approvals", []))
        or any(
            decs.get(ref, {}).get("trust_level") == "conversational" for ref in rec.get("decision_refs", [])
        )
    ):
        raise ValueError("conversational_approval_requires_confirmation")
    for dref in rec.get("decision_refs") or []:
        if dref not in decs or decs[dref].get("validity") != "valid":
            raise ValueError(f"Completion receipt references invalid/superseded decision {dref!r}")
    open_qs = [
        q
        for q in list_questions(root_res, rec["task_id"], include_closed=False)
        if q.get("severity") in ("blocking", "critical")
    ]
    if open_qs:
        raise ValueError("Completion receipt invalid while blocking questions remain open")

    # Verify no unresolved critical/high review findings or invalid self-review remain for current snapshot
    rev_gate = evaluate_review_gate(root_res, rec["task_id"], task=task)
    if rev_gate["open_blocking_findings"]:
        raise ValueError("Completion receipt invalid while open critical/high review findings remain")
    if any(r.startswith("self_review_cannot_satisfy_independent_review") for r in rev_gate["reasons"]):
        raise ValueError(
            "Completion receipt invalid: self_review cannot satisfy independent_review obligation"
        )
    if (release_requested or expected_scope == "release_ready" or rec.get("scope") == "release_ready") and (
        rev_gate["waived"] or rev_gate["self_review_used"]
    ):
        raise ValueError("Completion receipt not release eligible: review was waived or self-reviewed")

    if rev_gate["reasons"]:
        raise ValueError(f"Completion receipt invalid: {rev_gate['reasons']}")

    # Verify evidence_digests against fresh verification evidence
    if task.get("route", {}).get("verification_applicability") == "required" or task.get(
        "discovered_plan_digest"
    ):
        t_verdict, audited_report, _, cur_ev_digests = _evaluate_verify_report(root_res, task)
        if (
            evaluate_requirement_coverage(root_res, rec["task_id"], task=task, report=audited_report)[
                "status"
            ]
            != "pass"
        ):
            raise ValueError("Receipt lacks verified requirement coverage")
        if t_verdict != "pass" or rec.get("evidence_digests") != cur_ev_digests:
            raise ValueError("Completion receipt evidence_digests mismatch or verification no longer passing")

    verdicts = rec.get("verdicts") or classify_verdict_dimensions(
        technical_verdict=rec["technical_verdict"],
        completion=rec["completion"],
        workflow_status=rec.get("workflow_status", "completed"),
        release_authorization=rec["release_authorization"],
        review_waived=bool(rev_gate["waived"]),
        self_review_used=bool(rev_gate["self_review_used"]),
    )
    return {
        "schema": "indraloom.completion_audit/v1",
        "status": "pass",
        "valid": True,
        "task_id": rec["task_id"],
        "receipt_id": rec["receipt_id"],
        "scope": rec["scope"],
        "technical_verdict": rec["technical_verdict"],
        "completion": rec["completion"],
        "workflow_completion": rec.get("workflow_completion") or verdicts["workflow_completion"],
        "release_authorization": rec["release_authorization"],
        "release_authorization_status": rec.get("release_authorization_status")
        or verdicts["release_authorization"],
        "verdicts": verdicts,
        "host_enforcement_boundary": rec.get("host_enforcement_boundary")
        or describe_host_enforcement_boundary(root_res),
        "receipt": rec,
    }
