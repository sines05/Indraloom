"""Build project briefs and read-only workflow packets from capability guides."""

import json
from pathlib import Path

from .catalog import _GUIDANCE_LEVELS, catalog
from .core import plan
from .workflow import workflow_preview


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


def task_handoff(
    root: Path,
    task_id: str | None = None,
    *,
    level: str | None = None,
    budget: int = 3000,
    page: int = 1,
) -> dict:
    """Return bounded next-ready step handoff for a persistent SDLC task without trimming blockers/gates."""
    if type(budget) is not int or budget <= 0:
        raise ValueError("Expected a positive integer budget")
    if type(page) is not int or page < 1:
        raise ValueError("Expected a positive integer page")
    if level is not None and level not in _GUIDANCE_LEVELS:
        raise ValueError(f"Expected guidance level in {_GUIDANCE_LEVELS}")

    from .checkpoints import _stage_role
    from .config import review_settings
    from .decisions import delegation_covering, get_task_readiness, list_delegations, list_questions
    from .repair import build_repair_work_items
    from .tasks import check_rebind, completed_checkpoints, resolve_task

    root_res = Path(root).resolve()
    task = resolve_task(root_res, task_id)
    tid = task["task_id"]
    drift = check_rebind(root_res, tid)
    readiness = get_task_readiness(root_res, tid)
    open_qs = list_questions(root_res, tid, include_closed=False)
    done_cps = completed_checkpoints(task)

    route = task.get("route", {})
    stages = route.get("stages", [])
    by_id = {st["id"]: st for st in stages}
    ready_ids = list(readiness["ready"])
    next_id = ready_ids[0] if ready_ids else None
    stage_spec = by_id.get(next_id) if next_id else None

    if level is None:
        unresolved_approx = len(open_qs) + len(readiness["blocked"])
        high_risk = task.get("risk") in ("high", "critical")
        chosen_level, _ = select_guidance_level(
            unresolved_count=unresolved_approx,
            has_previous_failure=bool(task.get("stale_checkpoints")),
            high_risk=high_risk,
        )
    else:
        chosen_level = level

    guides_by_id = {g["id"]: g for g in catalog(root_res)}
    guide = guides_by_id.get(stage_spec["capability"]) if stage_spec else None

    required_artifacts: list[str] = []
    acceptance: list[str] = []
    gates: list[str] = []
    skill_refs: list[str] = ["src/indraloom/assets/skills/indraloom/SKILL.md"]
    missing_evidence: list[str] = []
    why = "No ready stages remain."
    authority = "agent"
    next_command = f"indraloom task finish {tid}"

    if drift["rebind_required"]:
        gates.append(
            f"Context drifted ({', '.join(drift['drifted_fields'])}); confirm `indraloom task resume {tid} --rebind`."
        )
        next_command = f"indraloom task resume {tid} --rebind"
        why = "Branch/HEAD/worktree shifted since last checkpoint."
    elif any(q.get("severity") in ("blocking", "critical") for q in open_qs):
        q_ids = [q["question_id"] for q in open_qs if q.get("severity") in ("blocking", "critical")]
        gates.append(f"Awaiting human decision for open blocking question(s): {', '.join(q_ids)}.")
        authority = "human_user"
        next_command = f"indraloom task questions {tid}"
        why = "Consequential business decision required before continuing blocked workflow stages."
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
            delegation_covering(task, stage_spec, require_verified=True)
            if stage_spec.get("approval")
            else None
        )
        if dlg is not None:
            complete_cmd += " --approve"
            gates.append(
                f"Approval delegated by the user ({dlg['delegation_id']}: {dlg['statement']!r}). "
                f"Self-approve with `{complete_cmd}`; the checkpoint records approval_basis "
                f"delegation:{dlg['delegation_id']}."
            )
        elif stage_spec.get("approval"):
            authority = "human_user"
            gates.append(
                "User approval required. Stop and present ONE consolidated summary (scope, settled rules, "
                "defaults chosen, open questions); ask the user to approve, or to delegate approvals "
                f"(`indraloom task delegate {tid} --statement <words> --scope stages --stages {next_id} "
                "--nonce <nonce> --signature <signed-json>`). Do not write code first."
            )
        if _stage_role(stage_spec) in ("code_review", "spec_review"):
            mode = review_settings(root_res)["mode"]
            if mode == "human":
                gates.append(
                    "Review mode 'human': requires a signed independent review (`indraloom review sign`)."
                )
            elif mode == "auto":
                gates.append(
                    "Spawn a separate read-only reviewer subagent; record its findings with dispositions as "
                    "review_level agent_independent (or self_review, labelled, if subagents are unavailable)."
                )
        if stage_spec.get("verified") or stage_spec.get("capability") == "verification.evidence":
            gates.append(f"Requires fresh full-run passing report via `indraloom verify --task-id {tid}`.")
            missing_evidence.append("fresh_full_verification_report")
            next_command = f"indraloom verify --task-id {tid}"
        else:
            next_command = complete_cmd

    work_items = build_repair_work_items(root_res, tid)
    repair_budget = work_items[0]["budget"] if work_items else (task.get("repair_budget_state") or {})
    if (
        work_items
        and not drift["rebind_required"]
        and not any(q.get("severity") in ("blocking", "critical") for q in open_qs)
    ):
        top_item = work_items[0]
        # A work item that just points back to `task next` must not replace the stage command.
        if top_item.get("command") and not str(top_item["command"]).startswith("indraloom task next"):
            next_command = str(top_item["command"])
        if task.get("status") in ("repair_required", "blocked"):
            why = top_item.get("blocker") or why

    if task.get("stale_checkpoints"):
        missing_evidence.extend(f"stale_stage:{s}" for s in task["stale_checkpoints"])
        gates.append(
            "Stale checkpoints invalidated and must be recomputed: " + ", ".join(task["stale_checkpoints"])
        )

    optional_sections: list[tuple[str, object]] = []
    if work_items:
        optional_sections.append(("work_items", work_items))
        optional_sections.append(("next_work_item", work_items[0]))
        optional_sections.append(("repair_budget", repair_budget))
    if guide and chosen_level != "native":
        optional_sections.append(("inputs", list(guide.get("inputs", []))))
        optional_sections.append(("guidance", list(guide.get("steps", []))))
        if guide.get("pitfalls"):
            optional_sections.append(("pitfalls", list(guide.get("pitfalls", []))))
    if guide and chosen_level == "guided" and guide.get("adapters"):
        optional_sections.append(("adapters", list(guide.get("adapters", []))))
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

    mandatory_base = {
        "schema": "indraloom.task_handoff/v1",
        "task_id": tid,
        "status": task["status"],
        "attempt": int(task["attempt"]),
        "revision": int(task["revision"]),
        "workflow": route.get("workflows", []),
        "deliverable": route.get("deliverable"),
        "risk": task.get("risk"),
        "level": chosen_level,
        "ready": ready_ids,
        "blocked": readiness["blocked"],
        "next_stage": next_id,
        "why": why,
        "required_artifacts": required_artifacts,
        "acceptance": acceptance,
        "authority": authority,
        "gates": gates,
        "missing_evidence": missing_evidence,
        "open_questions": [
            {
                "question_id": q["question_id"],
                "problem": q.get("problem") or q.get("unknown", ""),
                "unknown": q.get("unknown", ""),
                "severity": q["severity"],
                "blocked_nodes": q.get("blocked_nodes", []),
                "remaining_unknowns": q.get("remaining_unknowns", []),
            }
            for q in open_qs
        ],
        "delegations": [
            {k: d[k] for k in ("delegation_id", "statement", "scope", "stages", "exclude_stages")}
            for d in list_delegations(task, active_only=True)
        ],
        "skill_refs": skill_refs,
        "next_command": next_command,
        "incomplete": False,
        "page": page,
        "total_pages": 1,
    }

    full_candidate = dict(mandatory_base)
    for k, v in optional_sections:
        full_candidate[k] = v

    encoded = len(json.dumps(full_candidate, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
    if encoded <= budget:
        return full_candidate

    # Bound optional guidance sections across pages, NEVER trimming blockers, questions, gates, or authority.
    mandatory_size = len(
        json.dumps(mandatory_base, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    )
    if mandatory_size > budget:
        raise ValueError(
            f"Mandatory blockers/gates require {mandatory_size} UTF-8 bytes; increase budget (got {budget})"
        )

    pages: list[dict[str, object]] = []
    cur_chunk: dict[str, object] = {}
    for k, v in optional_sections:
        trial = {**mandatory_base, **cur_chunk, k: v, "incomplete": True, "page": 1, "total_pages": 99}
        if len(json.dumps(trial, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) <= budget:
            cur_chunk[k] = v
        else:
            if cur_chunk:
                pages.append(cur_chunk)
                cur_chunk = {}
            single_trial = {**mandatory_base, k: v, "incomplete": True, "page": 1, "total_pages": 99}
            if (
                len(json.dumps(single_trial, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
                <= budget
            ):
                cur_chunk[k] = v
            else:
                if k == "work_items" and isinstance(v, list) and v:
                    fitted: list[object] = []
                    for item in v:
                        cand_item = item
                        cand_fit = fitted + [cand_item]
                        fit_trial = {
                            **mandatory_base,
                            "work_items": cand_fit,
                            "work_items_total": len(v),
                            "incomplete": True,
                            "page": 1,
                            "total_pages": 99,
                        }
                        if (
                            len(
                                json.dumps(fit_trial, ensure_ascii=False, separators=(",", ":")).encode(
                                    "utf-8"
                                )
                            )
                            <= budget
                        ):
                            fitted = cand_fit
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
                            cand_fit = fitted + [compact_item]
                            fit_trial["work_items"] = cand_fit
                            if (
                                len(
                                    json.dumps(fit_trial, ensure_ascii=False, separators=(",", ":")).encode(
                                        "utf-8"
                                    )
                                )
                                <= budget
                            ):
                                fitted = cand_fit
                                continue
                        break
                    if fitted:
                        pages.append({"work_items": fitted, "work_items_total": len(v)})
                    else:
                        pages.append({f"{k}_truncated": True})
                else:
                    pages.append({f"{k}_truncated": True})
    if cur_chunk or not pages:
        pages.append(cur_chunk)

    total_pages = len(pages)
    if page > total_pages:
        raise ValueError(f"Page {page} out of range (total_pages={total_pages})")
    out = {
        **mandatory_base,
        **pages[page - 1],
        "incomplete": True,
        "page": page,
        "total_pages": total_pages,
        "budget": budget,
    }
    return out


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
