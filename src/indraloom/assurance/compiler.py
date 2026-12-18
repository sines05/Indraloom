"""Unified Obligation Compiler, Binding Plan Coordinator, and anti-bypass policy separation."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..config import load as load_config
from ..storage import external_config_file
from .assess import assess_risk
from .context import build_verification_context
from .evidence_types import (
    METHOD_REGISTRY,
    OBLIGATION_FAMILIES,
    canonical_obligation_id,
    compile_claim_decomposition,
    compile_requirements,
    formal_tool_for_token,
    is_toy_command_check,
    merge_obligations_monotone,
    split_method_tokens,
    validate_claim_completeness,
)
from .obligations import _formal_tool_available
from .records import normalize_rel_path
from .store import safe_load_record

COMPILED_PLAN_SCHEMA = "indraloom.assurance.plan/v2"
BINDING_PLAN_SCHEMA = "indraloom.binding_plan/v1"

_AGENT_ACTORS = frozenset({"agent", "coding-agent", "assistant", "bot", "llm", "subagent"})


def _normalize_checks_map(cfg: dict | None) -> dict[str, dict]:
    if not isinstance(cfg, dict):
        return {}
    raw_checks = cfg.get("checks")
    if isinstance(raw_checks, dict):
        return {str(k): v for k, v in raw_checks.items() if isinstance(v, dict)}
    if isinstance(raw_checks, list):
        return {
            str(c["id"]): c
            for c in raw_checks
            if isinstance(c, dict) and isinstance(c.get("id"), str) and c["id"].strip()
        }
    return {}


def validate_binding_proposal(
    proposal: dict,
    *,
    effective_plan: dict | None = None,
    actor: str = "agent",
) -> dict[str, Any]:
    """Enforce anti-bypass rules: block auto-covers, method downgrade, toy commands, and agent self-approval."""
    if not isinstance(proposal, dict):
        raise ValueError("Policy/binding proposal must be an object")

    violations: list[str] = []
    actor_norm = str(proposal.get("actor") or actor or "").strip().lower()
    author = str(proposal.get("author") or "").strip()
    reviewer = str(proposal.get("reviewer") or proposal.get("approver") or "").strip()

    # 1. Block agent self-approval of policy edits
    if (
        proposal.get("approved") is True
        or proposal.get("auto_approve") is True
        or proposal.get("apply_to_effective") is True
    ):
        if actor_norm in _AGENT_ACTORS or (author and reviewer and author == reviewer) or not reviewer:
            violations.append(
                "agent_self_approval_forbidden: policy edits require independent human approval"
            )

    # 2. Check proposed checks for toy print-number commands
    for chk in proposal.get("checks") or []:
        if isinstance(chk, dict) and is_toy_command_check(chk):
            violations.append(
                f"toy_command_evidence_forbidden: check {chk.get('id', '<unnamed>')!r} is a trivial print/no-op command"
            )

    # 3. Check proposed obligations for auto-adding `covers` or method downgrades
    eff_obs_by_id: dict[str, dict] = {}
    if isinstance(effective_plan, dict):
        for o in effective_plan.get("obligations") or []:
            if isinstance(o, dict) and o.get("id"):
                eff_obs_by_id[canonical_obligation_id(str(o["id"]))] = o

    for ob in proposal.get("obligations") or []:
        if not isinstance(ob, dict):
            continue
        oid = canonical_obligation_id(str(ob.get("id") or ""))
        if ob.get("covers") or ob.get("auto_covers"):
            violations.append(
                f"auto_adding_covers_forbidden: cannot auto-add `covers` on {oid or 'obligation'}"
            )
        if oid in eff_obs_by_id and ob.get("method"):
            eff_tokens = set(split_method_tokens(str(eff_obs_by_id[oid].get("method", ""))))
            prop_tokens = set(split_method_tokens(str(ob.get("method", ""))))
            dropped = sorted(eff_tokens - prop_tokens)
            if dropped:
                violations.append(f"method_downgrade_forbidden: {oid} cannot drop method tokens {dropped}")
        fam = OBLIGATION_FAMILIES.get(oid)
        if fam and ob.get("method"):
            fam_tokens = set(split_method_tokens(fam["default_method"]))
            prop_tokens = set(split_method_tokens(str(ob.get("method", ""))))
            dropped_fam = sorted(fam_tokens - prop_tokens)
            if dropped_fam:
                violations.append(
                    f"method_downgrade_forbidden: {oid} cannot downgrade required family methods {dropped_fam}"
                )

    if violations:
        raise ValueError("; ".join(violations))

    return {
        "schema": "indraloom.proposed_policy/v1",
        "applied": False,
        "requires_independent_approval": True,
        "actor": actor_norm or "unknown",
        "proposal": proposal,
        "violations": [],
    }


def _validate_agent_requests(agent_requests: list[dict] | None, baseline_obligations: list[dict]) -> None:
    if not agent_requests:
        return
    base_by_id = {
        canonical_obligation_id(str(o["id"])): o
        for o in baseline_obligations
        if isinstance(o, dict) and o.get("id")
    }
    for req in agent_requests:
        if not isinstance(req, dict):
            raise ValueError("agent_requests entries must be objects")
        if req.get("covers") or req.get("auto_covers"):
            raise ValueError("auto_adding_covers_forbidden: agent_requests cannot auto-add `covers`")
        if req.get("approved") is True or req.get("auto_approve") is True:
            raise ValueError(
                "agent_self_approval_forbidden: agents cannot self-approve obligations or policy"
            )
        oid = canonical_obligation_id(str(req.get("id") or ""))
        req_tokens = set(split_method_tokens(str(req.get("method", "command"))))
        if oid in base_by_id:
            base_tokens = set(split_method_tokens(str(base_by_id[oid].get("method", ""))))
            if base_tokens - req_tokens:
                raise ValueError(f"method_downgrade_forbidden: cannot downgrade method for {oid}")
        fam = OBLIGATION_FAMILIES.get(oid)
        if fam and req.get("method") is not None:
            fam_tokens = set(split_method_tokens(fam["default_method"]))
            if fam_tokens - req_tokens:
                raise ValueError(f"method_downgrade_forbidden: cannot downgrade family methods for {oid}")
        for chk in req.get("checks") or []:
            if isinstance(chk, dict) and is_toy_command_check(chk):
                raise ValueError("toy_command_evidence_forbidden: toy print-number command rejected")


def _build_binding_plan(
    *,
    compiled_obligations: list[dict],
    merge_conflicts: list[dict],
    checks_map: dict[str, dict],
    mode: str,
    profile: str,
    scope: str,
    target: str,
    approvals_dir: str | None,
    approvals_dir_exists: bool,
    approval_files_count: int,
    effective_policy_digest: str | None,
    proposed_policy_record: dict | None,
) -> dict[str, Any]:
    conflict_ids = {str(c.get("id")) for c in merge_conflicts}
    entries: list[dict[str, Any]] = []
    work_items: list[dict[str, Any]] = []
    rejected_candidates: list[dict[str, str]] = []

    for cid, chk in sorted(checks_map.items()):
        if is_toy_command_check(chk):
            rejected_candidates.append({"id": cid, "reason": "toy_command_rejected"})

    for ob in compiled_obligations:
        oid = str(ob["id"])
        canon_oid = canonical_obligation_id(oid)
        fam = OBLIGATION_FAMILIES.get(canon_oid)
        tokens = split_method_tokens(str(ob.get("method", "verify")))
        compatible_methods = [
            "custom" if t.startswith("custom:") else t
            for t in tokens
            if t in METHOD_REGISTRY or t.startswith("custom:")
        ]
        allowed_adapters: list[str] = []
        for t in compatible_methods:
            for adp in METHOD_REGISTRY[t]["allowed_adapters"]:
                if adp not in allowed_adapters:
                    allowed_adapters.append(adp)

        candidate_checks: list[str] = []
        for cid, chk in sorted(checks_map.items()):
            if is_toy_command_check(chk):
                continue
            if "model_replay" in tokens and not (chk.get("replay") and chk.get("replay_argv")):
                continue
            if str(chk.get("kind", "")) in allowed_adapters:
                candidate_checks.append(cid)

        required_tools: list[str] = []
        for t in compatible_methods:
            ft = formal_tool_for_token(t)
            if ft and ft not in required_tools:
                required_tools.append(ft)
        if (
            any(t in ("browser", "journey") for t in compatible_methods)
            and "playwright" not in required_tools
        ):
            required_tools.append("playwright")

        bound_checks = [str(c) for c in (ob.get("checks") or [])]
        neg_controls = [str(c) for c in (ob.get("negative_controls") or [])]
        source_refs = list(ob.get("source_refs") or [])
        ob_target = (
            [r.get("ref") or r.get("path") for r in source_refs if isinstance(r, dict)]
            if source_refs
            else target
        )
        ob_scope = str(ob.get("scope") or (fam["scope"] if fam and fam["scope"] == "full" else scope))
        if ob.get("id") == "OBL-ESCALATE-FULL-REVIEW":
            ob_scope = "full"

        owner = str(
            ob.get("owner")
            or (
                "human_reviewer"
                if any(t in ("review", "approval") for t in compatible_methods)
                else "project_maintainer"
            )
        )
        deps: list[str] = []
        if ob.get("invariant_id"):
            deps.append(f"invariant:{ob['invariant_id']}")
        if ob.get("requirement_id"):
            deps.append(f"requirement:{ob['requirement_id']}")
        for chk_id in bound_checks:
            chk_obj = checks_map.get(chk_id)
            if chk_obj:
                for need in chk_obj.get("needs") or []:
                    if str(need) not in deps:
                        deps.append(str(need))

        # Check which method tokens are covered by non-toy bound checks
        missing_methods: list[str] = []
        valid_bound_checks: list[str] = []
        for chk_id in bound_checks:
            chk_obj = checks_map.get(chk_id)
            if chk_obj is not None and not is_toy_command_check(chk_obj):
                valid_bound_checks.append(chk_id)
        for tok in compatible_methods:
            tok_adapters = METHOD_REGISTRY[tok]["allowed_adapters"]
            if not any(
                checks_map.get(cid) is not None
                and not is_toy_command_check(checks_map[cid])
                and str(checks_map[cid].get("kind", "")) in tok_adapters
                for cid in bound_checks
            ):
                missing_methods.append(tok)

        requires_neg = bool(
            (fam and fam["requires_negative_control"])
            or any(METHOD_REGISTRY[t]["requires_negative_control"] for t in compatible_methods)
        )
        missing_formal_tools = [
            ft for ft in required_tools if ft in ("lean", "tlc", "z3") and not _formal_tool_available(ft)
        ]

        # Determine exact binding status
        work_item: dict[str, Any] | None = None
        if (
            oid in conflict_ids
            or ob.get("waiver") is not None
            or (ob.get("critical", True) and scope != "full")
            or (ob_scope == "full" and scope != "full")
        ):
            status = "gap_scope_mismatch"
            gap_reason = (
                "waiver_not_technical_pass"
                if ob.get("waiver") is not None
                else f"scope_mismatch:obligation_requires_full_scope_got_{scope}"
            )
            next_command = "indraloom verify"
        elif missing_formal_tools:
            status = "gap_missing_tool"
            gap_reason = f"missing_required_tool:{','.join(missing_formal_tools)}"
            next_command = "indraloom doctor --strict"
        elif not bound_checks or missing_methods:
            status = "gap_missing_checker"
            req_m = missing_methods or compatible_methods or tokens
            gap_reason = f"missing_checker_for_methods:{','.join(req_m)}"
            missing_adps: list[str] = []
            for m in req_m:
                if m in METHOD_REGISTRY:
                    for adp in METHOD_REGISTRY[m]["allowed_adapters"]:
                        if adp not in missing_adps:
                            missing_adps.append(adp)
            work_item = {
                "action": "write_checker",
                "obligation_id": oid,
                "target": ob_target,
                "missing_methods": req_m,
                "allowed_adapters": missing_adps,
                "candidate_checks": candidate_checks,
                "source_refs": source_refs,
                "summary": f"Write compatible checker for {oid} covering {', '.join(req_m)}",
            }
            work_items.append(work_item)
            if candidate_checks:
                next_command = f"bind candidate_checks {candidate_checks} to {oid} in assurance/manifest.json"
            else:
                next_command = f"write_checker:{oid} ({','.join(req_m)}) -> indraloom lab check"
        elif requires_neg and not neg_controls:
            status = "gap_missing_control"
            gap_reason = "missing_negative_control"
            work_item = {
                "action": "add_negative_control",
                "obligation_id": oid,
                "target": ob_target,
                "source_refs": source_refs,
                "summary": f"Add calibrated negative control or mutant challenge for {oid}",
            }
            work_items.append(work_item)
            next_command = f"indraloom lab mutate ... # add negative_controls for {oid}"
        elif (
            fam
            and fam["requires_independent_review"]
            and approvals_dir is not None
            and (not approvals_dir_exists or approval_files_count == 0)
        ):
            status = "gap_missing_control"
            gap_reason = "missing_independent_approval_record"
            next_command = "indraloom invariants propose ..."
        else:
            status = "bound"
            gap_reason = None
            next_command = "indraloom verify"

        rules_list = list(ob.get("rules") or [])
        rule = (
            rules_list[0]
            if rules_list
            else (
                str(ob.get("rule_id") or "") or ("MANIFEST" if ob.get("source") == "manifest" else "ASSESSED")
            )
        )

        entry: dict[str, Any] = {
            "obligation_id": oid,
            "rule": rule,
            "source": ob.get("source", "assessed"),
            "source_refs": source_refs,
            "target": ob_target,
            "scope": ob_scope,
            "compatible_methods": compatible_methods,
            "candidate_checks": candidate_checks,
            "required_tools": required_tools,
            "positive_controls": valid_bound_checks,
            "negative_controls": neg_controls,
            "owner": owner,
            "dependencies": deps,
            "status": status,
            "gap_reason": gap_reason,
            "next_command": next_command,
        }
        if fam is not None:
            entry["guidance"] = fam["guidance"]
        if work_item is not None:
            entry["work_item"] = work_item
        entries.append(entry)

    by_status: dict[str, int] = {}
    for e in entries:
        by_status[e["status"]] = by_status.get(e["status"], 0) + 1

    return {
        "schema": BINDING_PLAN_SCHEMA,
        "read_only": True,
        "mode": mode,
        "profile": profile,
        "effective_policy_digest": effective_policy_digest,
        "proposed_policy": proposed_policy_record,
        "policy_separation_enforced": True,
        "entries": entries,
        "work_items": work_items,
        "rejected_candidate_checks": rejected_candidates,
        "summary": {
            "total": len(entries),
            "bound": by_status.get("bound", 0),
            "gaps": len(entries) - by_status.get("bound", 0),
            "by_status": by_status,
        },
    }


def compile_assurance_plan(
    root: Path,
    *,
    base: str | None = None,
    changed: list[str] | None = None,
    task: str = "",
    profile: str = "project",
    diff_source: str | None = None,
    config: dict | None = None,
    context: dict | None = None,
    analysis: dict | None = None,
    history_obligations: list[dict] | None = None,
    agent_requests: list[dict] | None = None,
    intent: str | dict | list | None = None,
    spec: dict | list | str | None = None,
    decisions: list[dict] | dict | None = None,
    proposed_policy: dict | None = None,
    raw_user_prompt: str = "",
    agent_summary: str = "",
    risk_declaration: dict | None = None,
    stack: str = "",
    intent_rules: dict | list | None = None,
    action_model: dict | list | None = None,
    interactions: dict | list | None = None,
    exclusions: list[dict] | None = None,
    current_assumptions: list[str] | None = None,
    current_model_digest: str | None = None,
    task_id: str | None = None,
) -> dict:
    """Compile a deterministic, read-only monotone union of manifest and assessed obligations with binding_plan."""
    from ..core import digest
    from ..invariant_proof import bind_task_proof, resolve_task_proof

    root_res = Path(root).resolve()
    task, discovered_state = resolve_task_proof(root_res, task, task_id)
    if discovered_state is not None and context is not None and context.get("task") != task:
        raise ValueError("Verification context does not match pinned task intent")
    cfg = config
    if cfg is None and ((root_res / "indraloom.toml").is_file() or external_config_file(root_res).is_file()):
        cfg = load_config(root_res)

    ass_cfg = cfg.get("assurance") if isinstance(cfg, dict) else None
    has_manifest = isinstance(ass_cfg, dict)
    if has_manifest:
        mode = str(ass_cfg.get("mode", "observe"))
        manifest = ass_cfg.get("manifest")
        manifest_digest = ass_cfg.get("manifest_digest")
        manifest_obligations = list(ass_cfg.get("obligations", []))
        approvals_dir = ass_cfg.get("approvals_dir")
        approvals_dir_exists = bool(ass_cfg.get("approvals_dir_exists", False))
        approvals_digest = ass_cfg.get("approvals_digest")
        trust_policy = ass_cfg.get("trust_policy")
    else:
        mode = "advisory"
        manifest = None
        manifest_digest = None
        manifest_obligations = []
        approvals_dir = None
        approvals_dir_exists = False
        approvals_digest = None
        trust_policy = None

    _validate_agent_requests(agent_requests, manifest_obligations)

    ctx = context
    if ctx is None:
        ctx = build_verification_context(
            root_res,
            base=base,
            changed_override=changed,
            task=task,
            profile=profile,
            diff_source=diff_source,
            config=cfg,
        )

    model_inputs = dict((ass_cfg or {}).get("interaction_inputs") or {})
    for key, value in (
        ("action_model", action_model),
        ("interactions", interactions),
        ("exclusions", exclusions),
        ("current_assumptions", current_assumptions),
        ("current_model_digest", current_model_digest),
    ):
        if value is not None:
            model_inputs[key] = value
    risk = assess_risk(
        root_res,
        changed=ctx["risk_files"],
        base=None,
        task=ctx["task"],
        raw_user_prompt=raw_user_prompt,
        agent_summary=agent_summary,
        stack=stack,
        risk_declaration=risk_declaration,
        analysis=analysis,
        baseline_obligations=manifest_obligations,
        agent_requests=agent_requests,
        history_obligations=history_obligations,
        intent_rules=intent_rules,
        **model_inputs,
    )

    compiled_obligations, merge_conflicts, unbound_required_obligations = merge_obligations_monotone(
        manifest_obligations, risk["obligations"]
    )

    policy_meta = {"mode": mode, "profile": ctx["profile"], "trust_policy": trust_policy}
    requirement_trees = {
        ob["id"]: compile_requirements(ob, policy=policy_meta) for ob in compiled_obligations
    }

    approval_files_count = 0
    invalid_approval_files: list[str] = []
    if approvals_dir is not None and approvals_dir_exists:
        app_path = root_res / normalize_rel_path(str(approvals_dir))
        if app_path.is_dir():
            for jf in sorted(app_path.glob("*.json")):
                if jf.is_symlink():
                    invalid_approval_files.append(jf.name)
                    continue
                try:
                    rec = safe_load_record(root_res, jf)
                except (OSError, ValueError):
                    invalid_approval_files.append(jf.name)
                    continue
                if rec.get("type") in ("review", "approval"):
                    approval_files_count += 1

    scope = (
        "full"
        if base is None
        and changed is None
        or risk["scope"] == "full"
        or any(o.get("scope") == "full" for o in compiled_obligations if o.get("source") == "manifest")
        else "selected"
    )
    manifest_obligation_ids = [o["id"] for o in compiled_obligations if o["source"] == "manifest"]
    assessed_obligation_ids = [o["id"] for o in compiled_obligations if o["source"] == "assessed"]

    reported_changed = (
        list(ctx["selection_changed"]) if (base is not None or changed is not None) else list(risk["changed"])
    )
    reported_affected = (
        list(ctx["selection_changed"])
        if (base is not None or changed is not None)
        else list(risk["affected"])
    )
    if base is not None or changed is not None:
        reported_affected = list(risk["affected"])

    effective_policy = {
        "mode": mode,
        "profile": ctx["profile"],
        "manifest": manifest,
        "manifest_digest": manifest_digest,
        "approvals_digest": approvals_digest,
        "obligations_count": len(compiled_obligations),
    }
    effective_policy_digest = digest(effective_policy)
    effective_policy["digest"] = effective_policy_digest

    proposed_policy_record: dict | None = None
    if proposed_policy is not None:
        proposed_policy_record = validate_binding_proposal(
            proposed_policy,
            effective_plan={"obligations": compiled_obligations},
        )

    checks_map = _normalize_checks_map(cfg)
    binding_plan = _build_binding_plan(
        compiled_obligations=compiled_obligations,
        merge_conflicts=merge_conflicts,
        checks_map=checks_map,
        mode=mode,
        profile=ctx["profile"],
        scope=scope,
        target=ctx["target"],
        approvals_dir=approvals_dir,
        approvals_dir_exists=approvals_dir_exists,
        approval_files_count=approval_files_count,
        effective_policy_digest=effective_policy_digest,
        proposed_policy_record=proposed_policy_record,
    )

    payload: dict[str, Any] = {
        "schema": COMPILED_PLAN_SCHEMA,
        "read_only": True,
        "mode": mode,
        "profile": ctx["profile"],
        "source": "manifest" if has_manifest else "assessed",
        "scope": scope,
        "base": base,
        "target": ctx["target"],
        "diff_source": ctx["diff_source"],
        "diff_status": ctx["diff_status"],
        "fallback_reasons": ctx["fallback_reasons"],
        "context_digest": ctx["context_digest"],
        "task": ctx["task"],
        "changed": reported_changed,
        "affected": reported_affected,
        "uncertain_graph": risk["uncertain_graph"],
        "analysis_summary": risk["analysis_summary"],
        "formal_selection": risk["formal_selection"],
        "discovered_rules": risk.get("discovered_rules", []),
        "interaction_inputs": model_inputs,
        "interaction_summary": risk.get("interaction_summary", {}),
        "manifest": manifest,
        "manifest_digest": manifest_digest,
        "approvals_digest": approvals_digest,
        "obligations": compiled_obligations,
        "requirement_trees": requirement_trees,
        "merge_conflicts": merge_conflicts,
        "manifest_obligation_ids": manifest_obligation_ids,
        "assessed_obligation_ids": assessed_obligation_ids,
        "unbound_required_obligations": unbound_required_obligations,
        "approvals_dir": approvals_dir,
        "approvals_dir_exists": approvals_dir_exists,
        "approval_files_count": approval_files_count,
        "invalid_approval_files": invalid_approval_files,
        "binding_plan": binding_plan,
        "effective_policy": effective_policy,
        "proposed_policy": proposed_policy_record,
    }
    if discovered_state is not None:
        payload["discovered_invariants"] = bind_task_proof(discovered_state, compiled_obligations, cfg)
    if has_manifest and ass_cfg.get("discovery"):
        payload["discovery"] = ass_cfg["discovery"]
    if intent is not None or spec is not None:
        eff_intent = intent if intent is not None else (ctx["task"] or "Assurance plan verification")
        decomp = compile_claim_decomposition(eff_intent, spec=spec, decisions=decisions)
        payload["claim_decomposition"] = decomp
        payload["claim_completeness"] = validate_claim_completeness(
            decomp, existing_obligations=compiled_obligations
        )
    return {**payload, "digest": digest(payload)}
