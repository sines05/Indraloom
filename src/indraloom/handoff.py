"""Build project briefs and read-only workflow packets from capability guides."""

import json
from pathlib import Path
import re
from typing import Any

from .catalog import _GUIDANCE_LEVELS, catalog
from .contracts import canon_digest
from .core import plan
from .workflow import workflow_preview

_CURSOR_RE = re.compile(r"^v1:([0-9a-f]{12}):([1-9]\d*)$")
_STRUCTURAL_REASON_PREFIXES = (
    "verification_plan_invalid",
    "architecture_plan_missing_required_sections",
    "missing_section:",
    "invalid_schema",
    "invalid_disposition",
    "orphan_requirement",
    "orphan_invariant",
    "orphan_dependency",
    "cyclic_dependency_binding",
    "duplicate_binding",
    "contradictory_binding",
    "scope_mismatch",
    "malformed_",
    "failed_claim_erasure_forbidden",
)


def _guide(root: Path, capability: str) -> dict:
    for item in catalog(root):
        if item["id"] == capability:
            return item
    raise ValueError(f"Unknown capability: {capability}")


def handoff(root: Path, name: str, step: str = "", budget: int = 3000, level: str = "assisted") -> dict:
    """Return one ready task. Never silently trim dependencies or gates."""
    if type(budget) is not int or budget <= 0:
        raise ValueError("Expected a positive integer budget")
    if level not in _GUIDANCE_LEVELS:
        raise ValueError(f"Expected guidance level in {_GUIDANCE_LEVELS}")
    snapshot = workflow_preview(root, name)
    key = step or snapshot["next"]
    if key is None:
        raise ValueError(f"Workflow {name} is complete")
    if key not in snapshot["ready"]:
        raise ValueError(f"Step {key} is not ready; ready: {snapshot['ready']}")
    task = next(row for row in snapshot["steps"] if row["id"] == key)
    guide = _guide(root, task["capability"])
    dependencies = []
    for dep in task["needs"]:
        record = snapshot["completed"][dep]
        dependencies.append(dict(step=dep, artifact=record["artifact"], sha256=record["sha256"]))

    gates = []
    if snapshot["status"] == "not_started":
        gates.append("Start the workflow before recording work.")
    if task["approval"]:
        gates.append("Prepare a draft only. Stop for explicit human approval before completion.")
    verification = None
    if task["verified"] or guide["id"] == "verification.evidence":
        current = plan(root)
        verification = dict(digest=current["digest"], checks=[c["id"] for c in current["checks"]])
        if not verification["checks"]:
            gates.append("No checks configured. Define project checks before claiming verification.")
    if task["verified"]:
        gates.append("Use a fresh passing full-run report.json as the artifact, not a brief.")

    packet = dict(
        workflow=name,
        status=snapshot["status"],
        step=key,
        capability=guide["id"],
        level=level,
        objective=guide["summary"],
        dependencies=dependencies,
        outputs=guide["outputs"],
        approval_required=task["approval"],
        verified_required=task["verified"],
        gates=gates,
        verification=verification,
    )
    if level == "native":
        if "adapters" in guide:
            packet["adapters"] = guide["adapters"]
    else:
        packet["inputs"] = guide["inputs"]
        packet["guidance"] = guide["steps"]
        packet["acceptance"] = guide["checks"]
        if "pitfalls" in guide:
            packet["pitfalls"] = guide["pitfalls"]
        if level == "guided":
            if "adapters" in guide:
                packet["adapters"] = guide["adapters"]
            if "execution_kind" in guide:
                packet["execution_kind"] = guide["execution_kind"]
            packet["scaffold_hint"] = f"indraloom scaffold {guide['id']} briefs/{key}.md"

    size = len(json.dumps(packet, ensure_ascii=False, separators=(",", ":")).encode())
    if size > budget:
        raise ValueError(f"Handoff needs {size} UTF-8 bytes; increase budget (currently {budget})")
    return packet


def select_guidance_level(
    *,
    unresolved_count: int = 0,
    has_previous_failure: bool = False,
    high_risk: bool = False,
) -> tuple[str, str]:
    """Select guidance verbosity monotonically from risk, ambiguity, and prior failures."""
    if unresolved_count >= 3 or has_previous_failure:
        return "guided", "Unresolved targets or prior failure warrant full fixture and recipe guidance"
    if unresolved_count > 0 or high_risk:
        return "assisted", "Targeted constraints and acceptance checks selected for elevated risk"
    return "native", "Low ambiguity; minimal metadata suffices"


def assurance_packet(
    root: Path,
    *,
    task: str,
    base: str | None = None,
    budget: int = 4000,
    level: str | None = None,
    previous_failure: str | None = None,
    profile: str = "project",
) -> dict:
    """Build a bounded assurance packet that never trims obligations or gates when over budget."""
    if type(budget) is not int or budget <= 0:
        raise ValueError("Expected a positive integer budget")
    from .assurance.compiler import compile_assurance_plan

    compiled = compile_assurance_plan(root, base=base, task=task, profile=profile)
    obligations = compiled["obligations"]
    unresolved = compiled["analysis_summary"]["unresolved_count"]
    high_risk = any(
        o.get("domain") in ("external_effects", "reliability", "concurrency", "verifier_policy")
        for o in obligations
    )
    if level is None:
        chosen_level, level_reason = select_guidance_level(
            unresolved_count=unresolved,
            has_previous_failure=bool(previous_failure),
            high_risk=high_risk,
        )
    else:
        if level not in _GUIDANCE_LEVELS:
            raise ValueError(f"Expected guidance level in {_GUIDANCE_LEVELS}")
        chosen_level = level
        level_reason = f"Explicit guidance level requested: {level}"

    # Select only capability guides relevant to assessed obligations (never load all 36)
    method_to_cap = {
        "fault": "testing.strategy",
        "property": "testing.strategy",
        "concurrency": "debugging.systematic",
        "review": "review.diff",
        "browser": "design.layout-responsive",
        "calibration": "verification.evidence",
    }
    needed_cap_ids: list[str] = ["verification.evidence"]
    for ob in obligations:
        for kw, cid in method_to_cap.items():
            if kw in ob.get("method", "") or kw in ob.get("domain", ""):
                if cid not in needed_cap_ids:
                    needed_cap_ids.append(cid)

    guides_by_id = {g["id"]: g for g in catalog(root)}
    loaded_guides = []
    for cid in needed_cap_ids[:4]:
        g = guides_by_id.get(cid)
        if g is None:
            continue
        if chosen_level == "native":
            loaded_guides.append({"id": g["id"], "title": g["title"], "summary": g["summary"]})
        elif chosen_level == "assisted":
            loaded_guides.append(
                {"id": g["id"], "title": g["title"], "checks": g["checks"], "steps": g["steps"]}
            )
        else:
            loaded_guides.append({k: v for k, v in g.items() if k != "guided_details"})

    obligation_ids = [o["id"] for o in obligations]
    prohibited_shortcuts = [
        "Do not weaken tests, invariants, assumptions, or manifest obligations.",
        "Do not treat lab exploration as release verification.",
        "Do not approve or attest your own changes.",
    ]
    packet = {
        "incomplete": False,
        "objective": task,
        "level": chosen_level,
        "level_reason": level_reason,
        "profile": compiled.get("profile", profile),
        "scope": compiled["scope"],
        "diff_status": compiled.get("diff_status"),
        "diff_source": compiled.get("diff_source"),
        "changed": compiled["changed"],
        "analysis_summary": compiled["analysis_summary"],
        "context_digest": compiled.get("context_digest"),
        "compiled_schema": compiled["schema"],
        "compiled_digest": compiled["digest"],
        "obligation_ids": obligation_ids,
        "obligations": obligations,
        "gaps": compiled.get("unbound_required_obligations", []),
        "prohibited_shortcuts": prohibited_shortcuts,
        "guides_loaded": loaded_guides,
        "previous_failure": previous_failure,
        "next_action": "Review obligations, run minimal distinguishing lab checks, then `indraloom verify`.",
    }
    encoded_size = len(json.dumps(packet, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
    if encoded_size > budget:
        # Compact verbose provenance arrays without ever cutting obligations or gates
        compact_obs: list[dict] = []
        for ob in obligations:
            item = dict(ob)
            srefs = item.get("source_refs")
            if isinstance(srefs, list) and len(srefs) > 6:
                item["source_refs_count"] = len(srefs)
                item["source_refs"] = [r.get("ref") if isinstance(r, dict) else r for r in srefs[:6]]
            rsns = item.get("reasons")
            if isinstance(rsns, list):
                dedup = list(dict.fromkeys(rsns))
                if len(dedup) > 6:
                    item["reasons_count"] = len(dedup)
                    item["reasons"] = dedup[:6]
                else:
                    item["reasons"] = dedup
            compact_obs.append(item)
        packet["obligations"] = compact_obs
        encoded_size = len(json.dumps(packet, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
    if encoded_size > budget:
        # Never cut obligations or gates to fit budget; return bounded pointers & incomplete=True
        return {
            "incomplete": True,
            "budget": budget,
            "required_budget": encoded_size,
            "level": chosen_level,
            "context_digest": compiled.get("context_digest"),
            "obligation_ids": obligation_ids,
            "obligations_count": len(obligation_ids),
            "gaps": compiled.get("unbound_required_obligations", []),
            "prohibited_shortcuts": prohibited_shortcuts,
            "paged_pointers": [
                "indraloom --json assess --compile --task ...",
                "indraloom --json plan",
            ],
            "next_action": f"Increase --budget to at least {encoded_size} bytes; gates cannot be trimmed.",
        }
    return packet


def _extract_failure_diagnostics(
    previous_failure: str | dict | None,
    work_items: list[dict[str, Any]],
    report: dict[str, Any] | None,
) -> tuple[list[dict[str, Any]], list[str], str | None, int, bool]:
    """Extract structured (reason_code, field_path, expected, observed) diagnostics and repeat signals."""
    diagnostics: list[dict[str, Any]] = []
    reason_codes: list[str] = []
    failure_fp: str | None = None
    repeat_count = 0
    structural_error = False

    def _is_structural(code: str) -> bool:
        return any(code == p or code.startswith(p) for p in _STRUCTURAL_REASON_PREFIXES)

    if isinstance(previous_failure, dict):
        if previous_failure.get("structural_error") is True:
            structural_error = True
        fp = previous_failure.get("failure_fingerprint") or previous_failure.get("fingerprint")
        if isinstance(fp, str) and fp.strip():
            failure_fp = fp.strip()
        if isinstance(previous_failure.get("repeat_count"), int):
            repeat_count = max(repeat_count, previous_failure["repeat_count"])
        rc = previous_failure.get("reason_code")
        if isinstance(rc, str) and rc.strip():
            reason_codes.append(rc.strip())
            if _is_structural(rc.strip()):
                structural_error = True
        for rc_item in previous_failure.get("reason_codes") or previous_failure.get("reasons") or []:
            if isinstance(rc_item, str) and rc_item.strip():
                reason_codes.append(rc_item.strip())
                if _is_structural(rc_item.strip()):
                    structural_error = True
        for d in previous_failure.get("diagnostics") or []:
            if isinstance(d, dict) and d.get("reason_code"):
                diagnostics.append(
                    {
                        "reason_code": str(d["reason_code"]),
                        "field_path": str(d.get("field_path") or "unknown"),
                        "expected": d.get("expected"),
                        "observed": d.get("observed"),
                    }
                )
                if _is_structural(str(d["reason_code"])):
                    structural_error = True
                if str(d["reason_code"]) not in reason_codes:
                    reason_codes.append(str(d["reason_code"]))
    elif isinstance(previous_failure, str) and previous_failure.strip():
        pf_txt = previous_failure.strip()
        reason_codes.append(pf_txt[:120])
        if _is_structural(pf_txt) or any(tok in pf_txt for tok in _STRUCTURAL_REASON_PREFIXES):
            structural_error = True
        diagnostics.append(
            {
                "reason_code": pf_txt[:80],
                "field_path": "verification_plan" if structural_error else "verification",
                "expected": "valid structured artifact or passing check",
                "observed": pf_txt[:160],
            }
        )

    for wi in work_items:
        rc = wi.get("reason_code")
        if isinstance(rc, str) and rc.strip():
            reason_codes.append(rc.strip())
            if _is_structural(rc.strip()):
                structural_error = True
        fp = wi.get("failure_fingerprint")
        if failure_fp is None and isinstance(fp, str) and fp.strip():
            failure_fp = fp.strip()
        att = wi.get("attempts")
        if isinstance(att, int) and att > repeat_count:
            repeat_count = att
        diagnostics.append(
            {
                "reason_code": str(rc or wi.get("failure_classification") or "repair_required"),
                "field_path": str(wi.get("stage") or wi.get("check_id") or "work_item"),
                "expected": "passing verification/checkpoint",
                "observed": str(wi.get("blocker") or rc or "failed")[:160],
            }
        )

    if isinstance(report, dict):
        dec = report.get("decision") if isinstance(report.get("decision"), dict) else {}
        ass = dec.get("assurance") if isinstance(dec.get("assurance"), dict) else {}
        for oid in ass.get("failed_obligations") or []:
            reason_codes.append(f"failed_obligation:{oid}")
        for oid in ass.get("unmet_obligations") or []:
            reason_codes.append(f"unmet_obligation:{oid}")
        for ob in ass.get("obligations") or []:
            if isinstance(ob, dict) and ob.get("status") != "pass":
                for rc_o in ob.get("reason_codes") or []:
                    if isinstance(rc_o, str) and rc_o.strip():
                        reason_codes.append(rc_o.strip())
                        diagnostics.append(
                            {
                                "reason_code": rc_o.strip(),
                                "field_path": f"obligations.{ob.get('id')}",
                                "expected": f"passing evidence for {ob.get('method') or ob.get('id')}",
                                "observed": ob.get("status") or rc_o,
                            }
                        )
        for ev in report.get("evidence") or []:
            if isinstance(ev, dict) and ev.get("status") in ("fail", "inconclusive"):
                rc_ev = f"check_{ev['status']}:{ev.get('id')}"
                reason_codes.append(rc_ev)
                diagnostics.append(
                    {
                        "reason_code": rc_ev,
                        "field_path": f"evidence.{ev.get('id')}",
                        "expected": "status='pass' with valid observations",
                        "observed": str(ev.get("summary") or ev.get("status"))[:160],
                    }
                )

    dedup_rc = list(dict.fromkeys(reason_codes))
    return diagnostics, dedup_rc, failure_fp, repeat_count, structural_error


def _build_guided_recipe(
    *,
    task_id: str | None,
    stage_spec: dict[str, Any] | None,
    next_command: str,
    bootstrap_verification: bool,
    mismatch_guidance: list[dict[str, Any]],
    guide: dict[str, Any] | None,
) -> dict[str, Any]:
    """Build actionable guided recipe WITHOUT ever embedding pre-filled PASS outputs to copy."""
    expected_shape: dict[str, Any] = {
        "note": "Populate from actual runtime execution; never copy pre-filled pass outputs.",
        "required_fields": ["status", "count", "details"],
    }
    if bootstrap_verification:
        return {
            "step": "Initialize policy, configure real checks, then verify.",
            "run_command": next_command,
        }
    if mismatch_guidance:
        first_mg = mismatch_guidance[0]
        return {
            "step": f"Resolve {first_mg['obligation_id']} via {first_mg['method']} ({first_mg['stack']}).",
            "install_command": first_mg.get("install_command"),
            "run_command": first_mg.get("run_command"),
            "config_snippet": first_mg.get("config_snippet"),
            "evidence_path": first_mg.get("evidence_path"),
            "exit_criteria": first_mg.get("exit_criteria"),
            "expected_shape": expected_shape,
        }
    if stage_spec is not None and (
        stage_spec.get("verified") or stage_spec.get("capability") == "verification.evidence"
    ):
        return {
            "step": f"Execute full verification for stage {stage_spec['id']!r}.",
            "run_command": next_command,
            "replay_command": f"indraloom verify --task-id {task_id}" if task_id else "indraloom verify",
            "expected_shape": {
                **expected_shape,
                "artifact_kind": "report.json from real `indraloom verify` execution",
            },
        }
    return {
        "step": f"Complete {stage_spec['id']!r}"
        if stage_spec
        else "Follow next_command to resolve active gate.",
        "run_command": next_command,
        "scaffold_command": (
            f"indraloom scaffold {guide['id']} briefs/{stage_spec['id'].split(':')[-1]}.md"
            + (f" --task-id {task_id}" if task_id else "")
            if guide and stage_spec
            else None
        ),
        "expected_shape": expected_shape,
    }


def resolve_next_guidance(
    root: Path,
    *,
    task_id: str | None = None,
    level: str | None = None,
    budget: int = 3000,
    page: int = 1,
    cursor: str | None = None,
    report: dict[str, Any] | None = None,
    previous_failure: str | dict | None = None,
    require_task: bool = False,
) -> dict:
    """Single canonical guidance resolver for task_handoff, MCP read-only tools, and CLI verify/status.

    Enforces A01 parity: semantic obligations, gates, authority, next_stage, blockers,
    reason_codes, and verdicts are computed ONCE independent of `level`. Auto-escalation
    applies ONLY when `level is None`.
    """
    if type(budget) is not int or budget <= 0:
        raise ValueError("Expected a positive integer budget")
    if type(page) is not int or page < 1:
        raise ValueError("Expected a positive integer page")
    if level is not None and level not in _GUIDANCE_LEVELS:
        raise ValueError(f"Expected guidance level in {_GUIDANCE_LEVELS}")

    from .assurance.compiler import compile_assurance_plan
    from .checkpoints import _load_discovered_invariants_state, _stage_role, check_checkpoints_freshness
    from .config import review_settings, verification_config_missing
    from .decisions import (
        conversational_allowed,
        delegation_basis,
        delegation_covering,
        get_task_readiness,
        list_delegations,
        list_questions,
    )
    from .detect import detect_stack
    from .repair import build_repair_work_items
    from .tasks import check_rebind, completed_checkpoints, resolve_task
    from .verification_plan import format_evidence_mismatch_guidance

    root_res = Path(root).resolve()
    task: dict[str, Any] | None = None
    if task_id is not None or require_task:
        task = resolve_task(root_res, task_id)
    else:
        try:
            task = resolve_task(root_res, None)
        except ValueError:
            task = None

    # ------------------------------------------------------------------
    # 1. Compute semantic state ONCE (completely independent of `level`)
    # ------------------------------------------------------------------
    tid: str | None = task["task_id"] if task is not None else None
    drift = check_rebind(root_res, tid) if tid else {"rebind_required": False, "drifted_fields": []}
    readiness = get_task_readiness(root_res, tid) if tid else {"ready": [], "blocked": []}
    open_qs = list_questions(root_res, tid, include_closed=False) if tid else []
    blocking_questions = [q for q in open_qs if q.get("severity") in ("blocking", "critical")]
    done_cps = completed_checkpoints(task) if task is not None else {}
    work_items = build_repair_work_items(root_res, tid) if tid else []
    disc_state = _load_discovered_invariants_state(root_res, tid) if tid else None

    route = (task or {}).get("route", {})
    stages = route.get("stages", [])
    by_id = {st["id"]: st for st in stages}
    ready_ids = list(readiness["ready"])
    next_id = ready_ids[0] if ready_ids else None
    stage_spec = by_id.get(next_id) if next_id else None

    guides_by_id = {g["id"]: g for g in catalog(root_res)}
    guide = guides_by_id.get(stage_spec["capability"]) if stage_spec else None

    required_artifacts: list[str] = []
    acceptance: list[str] = []
    gates: list[str] = []
    skill_refs: list[str] = ["src/indraloom/assets/skills/indraloom/SKILL.md"]
    missing_evidence: list[str] = []
    why = "No ready stages remain."
    authority = "agent"
    next_command = f"indraloom task finish {tid}" if tid else "indraloom verify"

    if task is not None:
        if drift["rebind_required"]:
            gates.append(
                f"Context drifted ({', '.join(drift['drifted_fields'])}); confirm `indraloom task resume {tid} --rebind`."
            )
            next_command = f"indraloom task resume {tid} --rebind"
            why = "Branch/HEAD/worktree shifted since last checkpoint."
        elif blocking_questions:
            q_ids = [q["question_id"] for q in blocking_questions]
            gates.append(f"Decision required: {', '.join(q_ids)}.")
            authority = "human_user"
            gates.append("Relay only genuine answers. Stage delegation is separate.")
            if any(q.get("sub_decisions") for q in blocking_questions):
                gates.append("Use JSON for the remaining parts.")
            next_command = f"indraloom task questions {tid}"
            why = "Resolve the blocking questions before proceeding."
        elif stage_spec is not None:
            why = (
                f"Stage {next_id!r} ({stage_spec['step']}) in workflow {stage_spec['workflow']!r} is ready "
                f"(risk={task.get('risk')}, deliverable={route.get('deliverable')})."
            )
            if guide:
                required_artifacts = list(guide.get("outputs", []))
                acceptance = list(guide.get("checks", []))
                skill_refs.append(f"capability:{guide['id']}")
            complete_cmd = (
                f"indraloom workflow complete {stage_spec['workflow']} --step {stage_spec['step']} "
                f"--task-id {tid} --artifact <ref>"
            )
            dlg = (
                delegation_covering(task, stage_spec, require_verified=True, allow_conversational=True)
                if stage_spec.get("approval")
                else None
            )
            if dlg is not None:
                complete_cmd += " --approve"
                gates.append(
                    f"Approval delegated by the user ({dlg['delegation_id']}: {dlg['statement']!r}). "
                    f"Self-approve with `{complete_cmd}`; the checkpoint records approval_basis "
                    f"{delegation_basis(dlg)}."
                )
            elif stage_spec.get("approval"):
                authority = "human_user"
                proof = (
                    "--source user_reply"
                    if conversational_allowed(task, stage=stage_spec["step"])
                    else "--nonce <nonce> --signature <signed-json>"
                )
                gates.append(
                    "User approval required. Stop and present ONE consolidated summary (scope, settled rules, "
                    "defaults chosen, open questions); ask the user to approve, or to delegate approvals "
                    f"(`indraloom task delegate {tid} --statement <words> --scope stages --stages {next_id} "
                    f"{proof}`). Do not write code first."
                )
            if _stage_role(stage_spec) in ("code_review", "spec_review"):
                mode = review_settings(root_res)["mode"]
                if mode == "human":
                    gates.append(
                        "Review mode 'human': requires a signed independent review (`indraloom review sign`)."
                    )
                elif mode in ("auto", "required"):
                    from .review import local_auto_review

                    if local_auto_review(root_res, task, mode):
                        gates.append(
                            "Prefer independent review. Without a trusted runner, perform a labelled local self-review. "
                            "Include finding, evidence, severity and disposition per check. Keep all open issues. "
                            f"Use indraloom review record --task-id {tid} --stage {next_id} --level self_review "
                            "--self-review-reason '<why unavailable>' --findings <json>. Not release eligible."
                        )
                    elif mode == "required" or task["route"]["review_policy"]["independent_required"]:
                        gates.append(
                            "Require a trusted independent runner record or a signed review; a reviewer ID alone is insufficient."
                        )
                    else:
                        gates.append("Use a separate read-only reviewer or label a self_review explicitly.")
                if mode != "off":
                    complete_cmd += " --review-approval <review-json>"
            if stage_spec.get("verified") or stage_spec.get("capability") == "verification.evidence":
                gates.append(
                    f"Requires fresh full-run passing report via `indraloom verify --task-id {tid}`."
                )
                missing_evidence.append("fresh_full_verification_report")
                next_command = f"indraloom verify --task-id {tid}"
            else:
                next_command = complete_cmd

        repair_budget = work_items[0]["budget"] if work_items else (task.get("repair_budget_state") or {})
        if work_items and not drift["rebind_required"] and not blocking_questions:
            top_item = work_items[0]
            if top_item.get("command") and not str(top_item["command"]).startswith("indraloom task next"):
                next_command = str(top_item["command"])
            if task.get("status") in ("repair_required", "blocked"):
                why = top_item.get("blocker") or why

        if task.get("stale_checkpoints"):
            missing_evidence.extend(f"stale_stage:{s}" for s in task["stale_checkpoints"])
            gates.append(
                "Stale checkpoints invalidated and must be recomputed: "
                + ", ".join(task["stale_checkpoints"])
            )
    else:
        repair_budget = {}

    if disc_state and disc_state.get("invariants") and disc_state.get("pending_reverification"):
        disc_ids = [str(i.get("id")) for i in disc_state["invariants"] if isinstance(i, dict) and i.get("id")]
        if disc_ids:
            gates.append(
                "Discovered invariant(s) require fresh verification before completion: " + ", ".join(disc_ids)
            )

    # Gather obligations once
    obligation_ids: list[str] = list(route.get("required_evidence") or [])
    if disc_state and isinstance(disc_state.get("invariants"), list):
        inv_ids = {inv["id"] for inv in disc_state["invariants"]}
        for inv in (disc_state.get("verification_plan") or {}).get("entries", []):
            if inv.get("invariant_id") in inv_ids:
                for oid in inv.get("obligation_ids") or []:
                    if isinstance(oid, str) and oid.strip() and oid.strip() not in obligation_ids:
                        obligation_ids.append(oid.strip())

    compiled_obs: list[dict[str, Any]] = []
    if task is None or report is not None:
        try:
            compiled = compile_assurance_plan(
                root_res,
                base=(task or {}).get("base"),
                task=(task or {}).get("intent", ""),
                task_id=tid,
            )
            compiled_obs = list(compiled.get("obligations") or [])
            for ob in compiled_obs:
                oid = str(ob.get("id") or "").strip()
                if oid and oid not in obligation_ids:
                    obligation_ids.append(oid)
        except (OSError, ValueError):
            compiled_obs = []

    eff_report = report
    if eff_report is None and task is not None and isinstance(task.get("last_verification"), dict):
        lv = task["last_verification"]
        if lv.get("task_id") == tid and lv.get("status") in ("fail", "inconclusive"):
            eff_report = {
                "decision": {
                    "status": lv["status"],
                    "failed": lv.get("failed") or [],
                    "issues": lv.get("issues") or [],
                    "assurance": lv.get("assurance") or {},
                },
                "evidence": lv.get("evidence") or [],
            }

    diagnostics, reason_codes, failure_fp, repeat_count, structural_error = _extract_failure_diagnostics(
        previous_failure,
        work_items,
        eff_report,
    )

    if task is not None and failure_fp:
        rep_att = (task.get("repair_attempts") or {}).get(failure_fp)
        if isinstance(rep_att, dict) and isinstance(rep_att.get("count"), int):
            repeat_count = max(repeat_count, rep_att["count"])
    if task is not None:
        # Check repeated verification run failures with matching failed checks/issues
        vruns = [r for r in (task.get("verification_runs") or []) if isinstance(r, dict)]
        if len(vruns) >= 2 and all(r.get("status") in ("fail", "inconclusive") for r in vruns[-2:]):
            last_sig = (tuple(vruns[-1].get("failed") or []), tuple(vruns[-1].get("issues") or []))
            prev_sig = (tuple(vruns[-2].get("failed") or []), tuple(vruns[-2].get("issues") or []))
            if last_sig == prev_sig and (last_sig[0] or last_sig[1]):
                repeat_count = max(repeat_count, 1)

    if drift["rebind_required"]:
        for df in drift["drifted_fields"]:
            reason_codes.append(f"rebind_required:{df}")
    for q in blocking_questions:
        reason_codes.append(f"awaiting_user_decision:{q['question_id']}")
    for st_id in (task or {}).get("stale_checkpoints") or []:
        reason_codes.append(f"stale_checkpoint:{st_id}")
    reason_codes = list(dict.fromkeys(reason_codes))

    # Build mismatch guidance for failed/unmet obligations
    mismatch_guidance: list[dict[str, Any]] = []
    try:
        stack_name = str(detect_stack(root_res).get("primary") or "python")
    except Exception:
        stack_name = "python"
    if isinstance(eff_report, dict):
        ass_dec = (eff_report.get("decision") or {}).get("assurance") or {}
        unmet_set = set(ass_dec.get("failed_obligations") or []) | set(ass_dec.get("unmet_obligations") or [])
        for ob in ass_dec.get("obligations") or []:
            if not isinstance(ob, dict):
                continue
            oid = str(ob.get("id") or "")
            if oid in unmet_set or ob.get("status") in ("fail", "inconclusive", "missing"):
                method_tok = str(ob.get("method") or "unit").split("+")[0].strip()
                r_str = ",".join(ob.get("reason_codes") or ob.get("reasons") or []) or str(
                    ob.get("status") or "missing"
                )
                if "fault_not_observed" in r_str:
                    method_tok = "fault"
                elif "missing_step_observations" in r_str:
                    method_tok = "stateful"
                elif ob.get("mismatch_guidance"):
                    method_tok = ob["mismatch_guidance"][0]["method"]
                mismatch_guidance.append(
                    format_evidence_mismatch_guidance(oid or "OBL", method_tok, r_str, stack=stack_name)
                )
        if not mismatch_guidance and (eff_report.get("decision") or {}).get("status") in (
            "fail",
            "inconclusive",
        ):
            for issue in (eff_report.get("decision") or {}).get("issues") or []:
                if isinstance(issue, str) and issue.strip() and issue.strip() not in reason_codes:
                    reason_codes.append(issue.strip())
                    if len(reason_codes) >= 8:
                        break
            if task is None:
                why = ((eff_report.get("decision") or {}).get("issues") or ["Verification did not pass."])[0]
                next_command = "indraloom obligations" if unmet_set else "indraloom verify"

    bootstrap_verification = (
        tid is not None
        and authority == "agent"
        and next_command == f"indraloom verify --task-id {tid}"
        and verification_config_missing(root_res)
    )
    if bootstrap_verification:
        next_command = "indraloom init"
        why = "Missing indraloom.toml. Initialize policy, configure checks, and bind required obligations before verification."
        gates.append(why)
        reason_codes.append("verification_config_missing")

    # Collect fresh reusable evidence refs so strong agents never re-run equivalent fresh checks
    evidence_refs: list[str] = []
    stale_set = set((task or {}).get("stale_checkpoints") or [])
    for sid, cp_info in done_cps.items():
        if sid not in stale_set and isinstance(cp_info, dict) and cp_info.get("artifact"):
            evidence_refs.append(str(cp_info["artifact"]))
    if isinstance(eff_report, dict) and (eff_report.get("plan") or {}).get("subject"):
        from .core import _inputs, digest

        current_subject = digest(dict(_inputs(root_res)))
        fresh_evidence = eff_report["evidence"] if eff_report["plan"]["subject"] == current_subject else []
        for ev in fresh_evidence:
            if isinstance(ev, dict) and ev.get("status") == "pass" and ev.get("id"):
                evidence_refs.append(f"check:{ev['id']}")
    evidence_refs = list(dict.fromkeys(evidence_refs))

    # Canonical verdict
    if drift["rebind_required"] or blocking_questions:
        verdict = "blocked"
    elif isinstance(eff_report, dict) and (eff_report.get("decision") or {}).get("status") == "fail":
        verdict = "fail"
    elif (
        (isinstance(eff_report, dict) and (eff_report.get("decision") or {}).get("status") == "inconclusive")
        or (task is not None and bool(task.get("stale_checkpoints")))
        or bool(work_items)
    ):
        verdict = "inconclusive" if not work_items else "fail"
    elif next_id is not None:
        verdict = "ready"
    else:
        verdict = "pass"

    open_q_entries = []
    for q in open_qs:
        qid = q["question_id"]
        entry = {
            "question_id": qid,
            "problem": q.get("problem") or q.get("unknown", ""),
            "unknown": q.get("unknown", ""),
            "severity": q["severity"],
            "blocked_nodes": q.get("blocked_nodes", []),
            "remaining_unknowns": q.get("remaining_unknowns", []),
        }
        if q["severity"] in ("blocking", "critical"):
            role = q["required_authority"]
            local_reply = (
                task is not None and role == "user" and conversational_allowed(task, stage=q["stage"])
            )
            source = "user_reply" if local_reply else "external_signed"
            answer = "<user-supplied JSON>" if q.get("sub_decisions") else "<actual user reply>"
            command = f"indraloom task answer {tid} --question {qid} --source {source} --role {role}"
            if source == "external_signed":
                command += " --signature '<signed-json>'"
            entry["answer_command"] = f"{command} --answer '{answer}'"
        open_q_entries.append(entry)
    delegation_entries = (
        [
            {k: d[k] for k in ("delegation_id", "statement", "scope", "stages", "exclude_stages")}
            for d in list_delegations(task, active_only=True)
        ]
        if task is not None
        else []
    )

    signals = []
    if (
        task
        and task["status"] not in ("cancelled", "completed")
        and route.get("verification_applicability") == "required"
    ):
        from .invariant_signals import invariant_signals

        signals = invariant_signals(root_res, task)

    semantic_payload = {
        "task_id": tid,
        "attempt": int(task["attempt"]) if task is not None else 0,
        "revision": int(task["revision"]) if task is not None else 0,
        "verdict": verdict,
        "next_stage": next_id,
        "ready": ready_ids,
        "blocked": readiness["blocked"],
        "authority": authority,
        "obligation_ids": obligation_ids,
        "gates": gates,
        "reason_codes": reason_codes,
        "missing_evidence": missing_evidence,
        "open_questions": open_q_entries,
        "next_command": next_command,
    }
    if signals:
        semantic_payload["invariant_signals"] = signals
    semantic_digest = canon_digest("indraloom.guidance_semantic.v1", semantic_payload)
    digest_prefix = semantic_digest[:12]

    # Parse stable pagination cursor if provided
    if cursor is not None:
        m_cur = _CURSOR_RE.match(str(cursor).strip())
        if not m_cur:
            raise ValueError(f"Invalid pagination cursor: {cursor!r}")
        cur_dig, cur_page_str = m_cur.group(1), m_cur.group(2)
        if cur_dig != digest_prefix:
            raise ValueError(
                "Stale pagination cursor: semantic state changed since cursor was issued; restart from page 1"
            )
        page = int(cur_page_str)

    # ------------------------------------------------------------------
    # 2. Choose guidance level (auto-escalation ONLY when level is None)
    # ------------------------------------------------------------------
    unresolved_count = (
        len(open_qs) + len(readiness["blocked"]) + len((task or {}).get("stale_checkpoints") or [])
    )
    if isinstance(eff_report, dict):
        ass_dec = (eff_report.get("decision") or {}).get("assurance") or {}
        unresolved_count += len(ass_dec.get("failed_obligations") or []) + len(
            ass_dec.get("unmet_obligations") or []
        )
    high_risk = (task or {}).get("risk") in ("high", "critical")
    has_prev_fail = (
        bool(previous_failure)
        or bool((task or {}).get("stale_checkpoints"))
        or ((task or {}).get("status") == "repair_required")
    )

    auto_escalated = False
    if level is None:
        if repeat_count >= 1 or structural_error or unresolved_count >= 3 or has_prev_fail:
            chosen_level = "guided"
            auto_escalated = True
            level_reason = (
                "Auto-escalated to guided due to repeated failure fingerprint, structural validation error, "
                "prior failure, or >=3 unresolved obligations/blockers."
            )
        elif unresolved_count > 0 or high_risk or bool(work_items):
            chosen_level = "assisted"
            level_reason = (
                "Targeted constraints and acceptance checks selected for elevated risk or unresolved item."
            )
        else:
            chosen_level = "native"
            level_reason = "Low ambiguity; minimal metadata suffices."
    else:
        chosen_level = level
        level_reason = f"Explicit guidance level requested: {level}"

    # ------------------------------------------------------------------
    # 3. Shape output by level (native < assisted < guided in UTF-8 bytes)
    # ------------------------------------------------------------------
    expand_pointer = (
        f"indraloom task next {tid} --level guided"
        if tid
        else "indraloom show verification.evidence --level guided"
    )

    work_items_first = work_items[:1] if work_items else []
    work_items_rest = work_items[1:] if len(work_items) > 1 else []

    optional_sections: list[tuple[str, object]] = []
    if signals:
        from .invariant_signals import discovery_hint

        optional_sections.append(("invariant_discovery", discovery_hint(tid, signals)))
    if task and task.get("explicit_requirements"):
        optional_sections.append(("intent_requirements", task["explicit_requirements"]))
        if chosen_level != "native":
            optional_sections.append(
                (
                    "binding_hint",
                    "Bind each original behavior using its ID or intent_ref in manifest.requirements with checks; write claims need observed effects.",
                )
            )
    if mismatch_guidance:
        first = mismatch_guidance[0]
        optional_sections.insert(
            0,
            (
                "repair_hint",
                {key: first[key] for key in ("obligation_id", "method", "reason", "exit_criteria")},
            ),
        )
    if chosen_level == "native":
        optional_sections.append(("expand_pointer", expand_pointer))
        if work_items_first:
            optional_sections.append(("work_items", work_items_first))
            optional_sections.append(("repair_budget", repair_budget))
    elif chosen_level == "assisted":
        if level is None:
            optional_sections.append(("level_reason", level_reason))
        optional_sections.append(("expand_pointer", expand_pointer))
        if guide:
            optional_sections.append(("inputs", list(guide.get("inputs", []))))
            optional_sections.append(("guidance", list(guide.get("steps", []))))
            if guide.get("pitfalls"):
                optional_sections.append(("pitfalls", list(guide.get("pitfalls", []))))
        else:
            optional_sections.append(
                (
                    "guidance",
                    [
                        f"Resolve active gate ({verdict}) and run `{next_command}`.",
                        "Pass `--level guided` for full scaffold and runnable config examples.",
                    ],
                )
            )
        if work_items_first:
            optional_sections.append(("work_items", work_items_first))
            optional_sections.append(("repair_budget", repair_budget))
        if mismatch_guidance:
            optional_sections.append(("mismatch_guidance", mismatch_guidance[:2]))
    else:  # guided
        optional_sections.append(("level_reason", level_reason))
        optional_sections.append(("auto_escalated", auto_escalated))
        if guide:
            optional_sections.append(("inputs", list(guide.get("inputs", []))))
            optional_sections.append(("guidance", list(guide.get("steps", []))))
            if guide.get("pitfalls"):
                optional_sections.append(("pitfalls", list(guide.get("pitfalls", []))))
            if guide.get("adapters"):
                optional_sections.append(("adapters", list(guide.get("adapters", []))))
        else:
            optional_sections.append(
                (
                    "guidance",
                    [
                        f"Resolve active gate ({verdict}) via `{next_command}`.",
                        "Inspect diagnostics and supply fresh observed evidence matching required controls.",
                    ],
                )
            )
        optional_sections.append(
            (
                "guided_recipe",
                _build_guided_recipe(
                    task_id=tid,
                    stage_spec=stage_spec,
                    next_command=next_command,
                    bootstrap_verification=bootstrap_verification,
                    mismatch_guidance=mismatch_guidance,
                    guide=guide,
                ),
            )
        )
        if work_items_first:
            optional_sections.append(("work_items", work_items_first))
            optional_sections.append(("repair_budget", repair_budget))
        if mismatch_guidance:
            optional_sections.append(("mismatch_guidance", mismatch_guidance))

    if stage_spec and stage_spec.get("needs"):
        optional_sections.append(
            (
                "dependencies",
                [
                    {
                        "stage": dep,
                        "artifact": done_cps[dep]["artifact"],
                        "sha256": done_cps[dep]["sha256"],
                    }
                    for dep in stage_spec["needs"]
                    if dep in done_cps
                ],
            )
        )
    if evidence_refs:
        optional_sections.append(("evidence_refs", evidence_refs))
    if task is not None and task.get("stale_checkpoints"):
        stale_rep = check_checkpoints_freshness(root_res, tid, persist_invalidation=False).get(
            "staleness_report"
        )
        if stale_rep:
            optional_sections.append(("staleness_report", stale_rep))
    if diagnostics:
        optional_sections.append(("diagnostics", diagnostics))
    if work_items_rest:
        optional_sections.append(("work_items_remaining", work_items_rest))
    if work_items:
        optional_sections.append(("next_work_item", work_items[0]))

    mandatory_base = {
        "schema": "indraloom.task_handoff/v1",
        "task_id": tid,
        "status": task["status"] if task is not None else verdict,
        "attempt": int(task["attempt"]) if task is not None else 0,
        "revision": int(task["revision"]) if task is not None else 0,
        "workflow": route.get("workflows", []),
        "deliverable": route.get("deliverable"),
        "risk": (task or {}).get("risk"),
        "level": chosen_level,
        "verdict": verdict,
        "ready": ready_ids,
        "blocked": readiness["blocked"],
        "next_stage": next_id,
        "why": why,
        "required_artifacts": required_artifacts,
        "acceptance": acceptance,
        "authority": authority,
        "gates": gates,
        "missing_evidence": missing_evidence,
        "obligation_ids": obligation_ids,
        "reason_codes": reason_codes,
        "open_questions": open_q_entries,
        "delegations": delegation_entries,
        "skill_refs": skill_refs,
        "next_command": next_command,
        "incomplete": False,
        "page": page,
        "total_pages": 1,
        "next_cursor": None,
        "semantic_digest": semantic_digest,
    }

    full_candidate = dict(mandatory_base)
    for k, v in optional_sections:
        if k == "work_items_remaining":
            continue
        full_candidate[k] = work_items if (k == "work_items" and work_items) else v

    encoded = len(json.dumps(full_candidate, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
    if encoded <= budget:
        if page > 1:
            raise ValueError(f"Page {page} out of range (total_pages=1)")
        return full_candidate

    # Bound optional guidance sections across pages, NEVER trimming blockers, questions, gates, obligation_ids, or authority.
    mandatory_size = len(
        json.dumps(mandatory_base, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    )
    if mandatory_size > budget:
        raise ValueError(
            f"Mandatory blockers/gates require {mandatory_size} UTF-8 bytes; increase budget (got {budget})"
        )

    def _fit_work_items(base_chunk: dict[str, object], items_list: list[Any]) -> list[object]:
        fitted_items: list[object] = []
        for item in items_list:
            cand_fit = fitted_items + [item]
            fit_trial = {
                **mandatory_base,
                **base_chunk,
                "work_items": cand_fit,
                "work_items_total": len(work_items),
                "incomplete": True,
                "page": 99,
                "total_pages": 99,
                "next_cursor": f"v1:{digest_prefix}:99",
                "budget": budget,
            }
            if (
                len(json.dumps(fit_trial, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
                <= budget
            ):
                fitted_items = cand_fit
                continue
            if isinstance(item, dict):
                compact_item = {
                    "work_item_id": item.get("work_item_id"),
                    "reason_code": item.get("reason_code"),
                    "failure_classification": item.get("failure_classification"),
                    "failure_fingerprint": item.get("failure_fingerprint"),
                    "source": item.get("source"),
                    "blocker": str(item.get("blocker") or "")[:140],
                    "stage": item.get("stage"),
                    "required_authority": item.get("required_authority"),
                    "command": item.get("command"),
                    "targeted_command": item.get("targeted_command"),
                    "priority": item.get("priority"),
                    "unlocks_count": item.get("unlocks_count"),
                }
                cand_fit = fitted_items + [compact_item]
                fit_trial["work_items"] = cand_fit
                if (
                    len(json.dumps(fit_trial, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
                    <= budget
                ):
                    fitted_items = cand_fit
                    continue
            break
        return fitted_items

    # A small first page must still tell the agent what to do, before explanatory prose.
    priority = {
        "work_items": 0,
        "auto_escalated": 1,
        "repair_hint": 2,
        "invariant_discovery": 3,
        "guided_recipe": 4,
    }
    optional_sections.sort(key=lambda row: priority.get(row[0], 4))
    pages: list[dict[str, object]] = []
    cur_chunk: dict[str, object] = {}
    for k, v in optional_sections:
        trial = {
            **mandatory_base,
            **cur_chunk,
            k: v,
            "incomplete": True,
            "page": 99,
            "total_pages": 99,
            "next_cursor": f"v1:{digest_prefix}:99",
            "budget": budget,
        }
        if len(json.dumps(trial, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) <= budget:
            cur_chunk[k] = v
        elif k in ("work_items", "work_items_remaining") and isinstance(v, list) and v:
            fitted_cur = _fit_work_items(cur_chunk, v)
            if fitted_cur:
                cur_chunk["work_items"] = fitted_cur
                cur_chunk["work_items_total"] = len(work_items)
            else:
                if cur_chunk:
                    pages.append(cur_chunk)
                    cur_chunk = {}
                fitted_fresh = _fit_work_items({}, v)
                if fitted_fresh:
                    cur_chunk["work_items"] = fitted_fresh
                    cur_chunk["work_items_total"] = len(work_items)
                else:
                    pages.append({f"{k}_truncated": True})
        else:
            if cur_chunk:
                pages.append(cur_chunk)
                cur_chunk = {}
            single_trial = {
                **mandatory_base,
                k: v,
                "incomplete": True,
                "page": 99,
                "total_pages": 99,
                "next_cursor": f"v1:{digest_prefix}:99",
                "budget": budget,
            }
            if (
                len(json.dumps(single_trial, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
                <= budget
            ):
                cur_chunk[k] = v
            else:
                if isinstance(v, list) and v:
                    batch = []
                    for item in v:
                        single_trial[k] = [*batch, item]
                        if (
                            len(json.dumps(single_trial, ensure_ascii=False, separators=(",", ":")).encode())
                            > budget
                        ):
                            if batch:
                                pages.append({k: batch})
                            batch = []
                            single_trial[k] = [item]
                            if (
                                len(
                                    json.dumps(
                                        single_trial, ensure_ascii=False, separators=(",", ":")
                                    ).encode()
                                )
                                > budget
                            ):
                                pages.append({f"{k}_truncated": True})
                                continue
                        batch.append(item)
                    if batch:
                        pages.append({k: batch})
                else:
                    pages.append({f"{k}_truncated": True})
    if cur_chunk or not pages:
        pages.append(cur_chunk)

    total_pages = len(pages)
    if page > total_pages:
        raise ValueError(f"Page {page} out of range (total_pages={total_pages})")
    next_cursor = f"v1:{digest_prefix}:{page + 1}" if page < total_pages else None
    out = {
        **mandatory_base,
        **pages[page - 1],
        "incomplete": True,
        "page": page,
        "total_pages": total_pages,
        "next_cursor": next_cursor,
        "budget": budget,
    }
    return out


def task_handoff(
    root: Path,
    task_id: str | None = None,
    *,
    level: str | None = None,
    budget: int = 3000,
    page: int = 1,
    cursor: str | None = None,
) -> dict:
    """Return bounded next-ready step handoff for a persistent SDLC task without trimming blockers/gates."""
    return resolve_next_guidance(
        root,
        task_id=task_id,
        level=level,
        budget=budget,
        page=page,
        cursor=cursor,
        require_task=True,
    )


def scaffold(
    root: Path,
    capability: str,
    path: Path | str,
    *,
    external_draft: bool | None = None,
    export_consent: bool = False,
    task_id: str | None = None,
) -> dict:
    """Create a draft in ExternalArtifactStore or (with consent/in-tree) in project checkout without overwriting."""
    from .storage import ExternalArtifactStore, is_external_runtime

    guide = _guide(root, capability)
    root = root.resolve()
    path_obj = Path(path)
    target = root / path_obj
    if (
        path_obj.is_absolute()
        or ".." in path_obj.parts
        or not target.is_relative_to(root)
        or target.suffix.lower() != ".md"
    ):
        raise ValueError("Expected a Markdown (.md) path inside the project")
    relative = target.relative_to(root)
    if not relative.parts or relative.parts[0] in (".git", ".indraloom"):
        raise ValueError("Choose a project document outside metadata and symlink directories")

    # Refuse symlink components along existing path prefixes in checkout
    cur = root
    for part in relative.parts[:-1]:
        cur = cur / part
        if cur.exists() and cur.is_symlink():
            raise ValueError("Choose a project document outside metadata and symlink directories")
    if target.exists() and target.is_symlink():
        raise ValueError("Choose a project document outside metadata and symlink directories")

    from .checkpoints import stage_scaffold_sections

    required_secs = stage_scaffold_sections(capability)
    lines = [f"# {guide['title']}", "", guide["summary"], "", f"Draft · `{capability}`", ""]
    lines.extend(["## Inputs and sources", ""])
    lines.extend(f"- {item}: <fill: source or observation>" for item in guide["inputs"])
    lines.extend(["", "## Work plan", ""])
    lines.extend(f"{i}. {item}" for i, item in enumerate(guide["steps"], 1))
    if guide.get("pitfalls"):
        lines.extend(["", "## Common pitfalls", ""])
        lines.extend(f"- {item}" for item in guide["pitfalls"])
    if required_secs:
        for sec in required_secs:
            lines.extend(["", f"## {sec['heading']}", "", sec["placeholder"]])
    for output in guide["outputs"]:
        if any(output.lower() == sec["heading"].lower() for sec in required_secs):
            continue
        lines.extend(
            [
                "",
                f"## {output}",
                "",
                "Decision or result: <fill: concrete decision or result>",
                "",
                "Evidence or file reference: <fill: file path or evidence reference>",
            ]
        )
    lines.extend(["", "## Acceptance checks", ""])
    lines.extend(f"- [ ] {item}" for item in guide["checks"])
    lines.extend(["", "## Open risks and follow-up owners", ""])
    content = "\n".join(lines)

    schema_meta: dict[str, object] = {}
    if required_secs:
        schema_meta["required_sections"] = [
            {
                "id": sec["id"],
                "heading": sec["heading"],
                "json_keys": list(sec["json_keys"]),
            }
            for sec in required_secs
        ]
        schema_meta["minimal_example"] = "\n\n".join(sec["example_md"] for sec in required_secs)

    ext_runtime = is_external_runtime(root)
    use_external_store = (external_draft is True and not export_consent) or (
        external_draft is None and ext_runtime and not export_consent
    )
    if use_external_store:
        eff_tid = task_id or "scaffold"
        safe_name = relative.as_posix().replace("/", "__")
        meta = ExternalArtifactStore(root).put(
            task_id=eff_tid,
            kind="scaffold_draft",
            name=safe_name,
            data=content,
        )
        return {
            "capability": capability,
            "path": relative.as_posix(),
            "ref": meta["ref"],
            "sha256": meta["sha256"],
            "storage": "external",
            "exported": False,
            "export_consent": False,
            "status": "draft",
            **schema_meta,
        }

    if ext_runtime and not export_consent:
        raise ValueError(
            "Writing scaffold into project checkout in external mode requires export_consent=True"
        )

    target.parent.mkdir(parents=True, exist_ok=True)
    if target.parent.resolve() != target.parent:
        raise ValueError("Choose a project document outside metadata and symlink directories")
    with target.open("x", encoding="utf-8") as stream:
        stream.write(content)
    out = dict(capability=capability, path=relative.as_posix(), status="draft", **schema_meta)
    if external_draft is True or export_consent:
        eff_tid = task_id or "scaffold"
        safe_name = relative.as_posix().replace("/", "__")
        meta = ExternalArtifactStore(root).put(
            task_id=eff_tid,
            kind="scaffold_draft",
            name=safe_name,
            data=content,
        )
        out.update(
            {
                "ref": meta["ref"],
                "sha256": meta["sha256"],
                "storage": "project",
                "exported": True,
                "export_consent": bool(export_consent),
            }
        )
    return out
