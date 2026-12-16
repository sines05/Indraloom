"""S02 Adaptive SDLC Router: deterministic risk floor, multi-workflow DAG composition, and route/v1."""

from __future__ import annotations

from graphlib import CycleError, TopologicalSorter
from pathlib import Path
import re
from typing import Any

from .assurance.assess import (
    _DOC_POLICY_MARKERS,
    _UI_EXTS,
    _VERIFIER_PATHS,
    assess_risk,
    evaluate_semantic_risk,
    redact_prompt_text,
)
from .assurance.compiler import compile_assurance_plan
from .config import load as load_config
from .contracts import canon_digest, normalize_review_policy
from .core import changes
from .detect import detect_stack
from .impact import JS_EXTENSIONS, impact
from .storage import active_enforcement_mode, external_config_file
from .workflow import _load as load_workflow_steps, list_workflows

ROUTE_SCHEMA = "indraloom.route/v1"

RISK_ORDER = {
    "read_only": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}
DELIVERABLE_ORDER = {
    "answer_only": 0,
    "research_note": 1,
    "patch_ready": 2,
    "release_ready": 3,
}
VALID_AUTHORITIES = ("user", "domain_owner", "maintainer", "release_owner", "security_owner")
OVERRIDE_AUTHORITIES = ("maintainer", "domain_owner", "release_owner", "security_owner")
TRUSTED_OVERRIDE_LEVELS = ("interactive_user", "signed_external", "trusted_ci")

_READONLY_RE = re.compile(
    r"\b(?:explain|what\s+is|what\s+are|how\s+does|how\s+do|why\s+does|why\s+do|"
    r"summarize|summarise|research|investigate|compare|describe|list|explore|"
    r"understand|trace|walk\s+through|overview|audit|analyze|analyse)\b",
    re.IGNORECASE,
)
_EDIT_ACTION_RE = re.compile(
    r"\b(?:fix|implement|add|adding|create|creating|build|building|write|writing|refactor|"
    r"extract|rename|migrate|migrating|deploy|release|update|updating|change|changing|"
    r"modify|modifying|delete|deleting|remove|removing|patch|edit|bump|upgrade|"
    r"rollout|hotfix|mitigate|resolve|cutover|publish|ship)\b(?!\s*\()",
    re.IGNORECASE,
)
_HIGH_RISK_DOMAIN_RE = re.compile(
    r"\b(?:budget|budgets|ledger|payment|payments|billing|invoice|"
    r"settlement|refund|overdraft|auth|authn|authz|oauth|jwt|rbac|permission|"
    r"permissions|privilege|security|crypto|encryption|secret|secrets|recovery|"
    r"reconcile|reconciliation|rollback|failover|concurrency|concurrent|race|"
    r"deadlock|lock|locking|lease|leases|idempotency|idempotent|transaction|"
    r"transactions|migration|migrations|schema|sql|sqlite|postgres|mysql|alembic|ddl)\b",
    re.IGNORECASE,
)
_SQL_MIGRATION_RE = re.compile(
    r"\b(?:migration|migrations|schema|sql|sqlite|postgres|mysql|alembic|ddl|alter\s+table|backfill)\b",
    re.IGNORECASE,
)
_FINANCIAL_DOC_RULE_RE = re.compile(
    r"\b(?:budget|ledger|payment|currency|balance|limit|overdraft|settlement|"
    r"refund|auth|permission|invariant|compliance|policy|cutoff|timezone)\b",
    re.IGNORECASE,
)
_RELEASE_RE = re.compile(
    r"\b(?:release|cutover|publish|ship\s+to\s+prod|production\s+rollout|tag\s+release)\b",
    re.IGNORECASE,
)
_INCIDENT_RE = re.compile(
    r"\b(?:incident|outage|sev0|sev1|sev2|emergency|hotfix|postmortem|production\s+down)\b",
    re.IGNORECASE,
)
_UI_RE = re.compile(
    r"\b(?:ui|ux|design|layout|responsive|accessibility|a11y|css|html|"
    r"component|screen|page|modal|button|form|tokens|figma|prototype|viewport|keyboard)\b",
    re.IGNORECASE,
)
_DESIGN_SPRINT_RE = re.compile(
    r"\b(?:design\s+sprint|tokens|prototype|wireframe|mockup|visual\s+system)\b",
    re.IGNORECASE,
)
_REFACTOR_RE = re.compile(
    r"\b(?:refactor|extract|rename|restructure|cleanup|clean\s+up|simplify|decouple|reorganize)\b",
    re.IGNORECASE,
)
_BUGFIX_RE = re.compile(
    r"\b(?:bug|fix|broken|crash|error|exception|regression|failing|fails|failed|issue|defect|incorrect|wrong)\b",
    re.IGNORECASE,
)
_FEATURE_RE = re.compile(
    r"\b(?:add|implement|build|create|feature|support|enable|introduce|endpoint|api|cli|webhook|command)\b",
    re.IGNORECASE,
)
_LARGE_SCOPE_RE = re.compile(
    r"\b(?:architecture|system|cross-service|end-to-end|platform|multi-module|framework|engine)\b",
    re.IGNORECASE,
)
_TRIVIAL_DOCS_RE = re.compile(
    r"\b(?:typo|typos|spelling|misspelling|grammar|readme|docs|documentation|"
    r"docstring|docstrings|comment|comments|whitespace|formatting|changelog)\b",
    re.IGNORECASE,
)
_RESEARCH_NOTE_RE = re.compile(
    r"\b(?:research\s+note|write\s+(?:a\s+)?(?:memo|report|note|summary)|deliverable\s+note)\b",
    re.IGNORECASE,
)


def _has_git(root: Path) -> bool:
    return (root / ".git").exists()


def _resolve_actual_changed(
    root: Path,
    *,
    base: str | None,
    changed_override: list[str] | None,
) -> list[str]:
    if changed_override is not None:
        return sorted({str(p) for p in changed_override if str(p).strip()})
    if base is not None and _has_git(root):
        return [p for p in changes(root, base) if not p.startswith(".indraloom/")]
    if _has_git(root):
        try:
            return [p for p in changes(root, "HEAD") if not p.startswith(".indraloom/")]
        except ValueError:
            return []
    return []


def _doc_has_policy_or_financial_rules(root: Path, rel: str) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    if rel.startswith(("assurance/", "schemas/", "policies/")):
        reasons.append(f"Policy/schema path modified: {rel}")
        return True, reasons
    p = root / rel
    if p.is_symlink() or not p.is_file():
        return False, reasons
    text = p.read_text(encoding="utf-8", errors="ignore")[:32_768]
    if _DOC_POLICY_MARKERS.search(text):
        reasons.append(f"Policy/invariant markers detected in {rel}")
    if _FINANCIAL_DOC_RULE_RE.search(text) and re.search(
        r"\b(?:must|shall|never|limit|daily|rule|invariant|require|prohibit)\b",
        text,
        re.IGNORECASE,
    ):
        reasons.append(f"Financial/business rule language detected in {rel}")
    return bool(reasons), reasons


def _is_sql_or_migration_path(rel: str) -> bool:
    low = rel.lower()
    return (
        low.endswith(".sql")
        or "/migrations/" in f"/{low}"
        or low.startswith("migrations/")
        or low.startswith("alembic/")
        or "schema" in Path(low).stem
    )


def _is_code_path(rel: str) -> bool:
    return rel.endswith(".py") or rel.endswith(JS_EXTENSIONS) or rel.endswith((".go", ".rs", ".java", ".sql"))


def _is_ui_path(rel: str) -> bool:
    return rel.endswith(_UI_EXTS) or rel.endswith("tokens.json")


def _is_plain_doc_path(rel: str) -> bool:
    return rel.lower().endswith((".md", ".rst", ".txt", ".adoc"))


def _is_verifier_path(rel: str) -> bool:
    return any(rel.endswith(vp) or rel.startswith(vp) for vp in _VERIFIER_PATHS)


def compose_workflows(
    root: Path,
    workflow_names: list[str],
    *,
    extra_edges: list[tuple[str, str]] | None = None,
) -> dict[str, Any]:
    """Compose one or more workflow DAGs using namespaced stage IDs (wf:stage) and validate acyclicity."""
    root_res = Path(root).resolve()
    ordered_wfs = list(dict.fromkeys(workflow_names))
    if not ordered_wfs:
        raise ValueError("At least one workflow name is required for composition")

    available = {w["name"] for w in list_workflows(root_res)}
    for wf_name in ordered_wfs:
        if wf_name not in available:
            raise ValueError(f"Unknown workflow for composition: {wf_name!r}")

    stage_map: dict[str, dict[str, Any]] = {}
    for wf_name in ordered_wfs:
        steps = load_workflow_steps(root_res, wf_name)
        for step_id, spec in steps.items():
            ns_id = f"{wf_name}:{step_id}"
            if ns_id in stage_map:
                raise ValueError(f"Conflicting namespaced stage ID during composition: {ns_id!r}")
            stage_map[ns_id] = {
                "id": ns_id,
                "workflow": wf_name,
                "step": step_id,
                "capability": spec["capability"],
                "needs": [f"{wf_name}:{dep}" for dep in spec["needs"]],
                "approval": bool(spec["approval"]),
                "verified": bool(spec["verified"]),
            }

    def add_edge(src_stage: str, dep_stage: str) -> None:
        if src_stage in stage_map and dep_stage in stage_map:
            needs = stage_map[src_stage]["needs"]
            if dep_stage not in needs:
                needs.append(dep_stage)

    wf_set = set(ordered_wfs)
    if "lifecycle" in wf_set and "assurance" in wf_set:
        add_edge("assurance:discover", "lifecycle:discover")
        add_edge("lifecycle:scope", "assurance:review")
        add_edge("assurance:author", "lifecycle:plan")
        add_edge("lifecycle:implement", "assurance:author")
        add_edge("assurance:verify", "lifecycle:implement")
        add_edge("lifecycle:verify", "assurance:verify")

    if "migration" in wf_set:
        if "lifecycle" in wf_set:
            add_edge("migration:schema_spec", "lifecycle:scope")
            add_edge("migration:rollback_plan", "lifecycle:plan")
            add_edge("migration:migrate", "lifecycle:implement")
            add_edge("lifecycle:verify", "migration:verify")
            add_edge("lifecycle:release", "migration:review")
        elif "bugfix" in wf_set:
            add_edge("migration:schema_spec", "bugfix:reproduce")
            add_edge("migration:migrate", "bugfix:fix")
            add_edge("bugfix:verify", "migration:verify")
        elif "incident" in wf_set:
            add_edge("migration:schema_spec", "incident:triage")
            add_edge("migration:migrate", "incident:mitigate")
            add_edge("incident:verify", "migration:verify")
        elif "feature" in wf_set:
            add_edge("migration:schema_spec", "feature:plan")
            add_edge("migration:migrate", "feature:implement")
            add_edge("feature:verify", "migration:verify")

    d_wf = "design-sprint" if "design-sprint" in wf_set else ("design" if "design" in wf_set else None)
    if d_wf is not None:
        if "feature" in wf_set:
            add_edge("feature:plan", f"{d_wf}:brief")
            if d_wf == "design":
                add_edge("design:review", "feature:implement")
                add_edge("design:accessibility", "feature:implement")
                add_edge("design:signoff", "feature:verify")
            else:
                add_edge("design-sprint:audit", "feature:implement")
                add_edge("design-sprint:signoff", "feature:verify")
        if "lifecycle" in wf_set:
            add_edge("lifecycle:scope", f"{d_wf}:brief")
            if d_wf == "design":
                add_edge("design:review", "lifecycle:implement")
                add_edge("design:accessibility", "lifecycle:implement")
                add_edge("design:signoff", "lifecycle:verify")
                add_edge("lifecycle:release", "design:signoff")
            else:
                add_edge("design-sprint:audit", "lifecycle:implement")
                add_edge("design-sprint:signoff", "lifecycle:verify")
                add_edge("lifecycle:release", "design-sprint:signoff")

    if "release" in wf_set:
        predecessors: list[str] = []
        for wf_name in ordered_wfs:
            if wf_name == "release":
                continue
            for st_id, st in stage_map.items():
                if st["workflow"] == wf_name and st["step"] in ("verify", "review", "signoff", "regression"):
                    predecessors.append(st_id)
        for pred in predecessors:
            add_edge("release:readiness", pred)
        if "lifecycle" in wf_set:
            add_edge("lifecycle:release", "release:post_verify")

    for src_stage, dep_stage in extra_edges or []:
        if src_stage not in stage_map or dep_stage not in stage_map:
            raise ValueError(f"Unknown stage in composition edge: {src_stage!r} -> {dep_stage!r}")
        add_edge(src_stage, dep_stage)

    graph = {k: list(v["needs"]) for k, v in stage_map.items()}
    for k, deps in graph.items():
        unknown = set(deps) - graph.keys()
        if unknown:
            raise ValueError(f"{k}: unknown dependencies {sorted(unknown)}")

    try:
        topo_order = list(TopologicalSorter(graph).static_order())
    except CycleError as exc:
        raise ValueError(f"Cycle detected in composed workflow DAG: {exc}") from exc

    # Compute parallel execution waves (groups with >=2 concurrently ready stages)
    remaining = set(topo_order)
    done: set[str] = set()
    parallel_groups: list[list[str]] = []
    while remaining:
        wave = sorted(s for s in remaining if all(d in done for d in graph[s]))
        if not wave:
            raise ValueError("Cycle detected while computing parallel groups")
        if len(wave) >= 2:
            parallel_groups.append(wave)
        done.update(wave)
        remaining -= set(wave)

    stages = [stage_map[sid] for sid in topo_order]
    return {
        "workflows": ordered_wfs,
        "stages": stages,
        "parallel_groups": parallel_groups,
    }


def _load_optional_config(root: Path, policy: dict | None) -> dict | None:
    if isinstance(policy, dict) and "version" in policy:
        return policy
    if (root / "indraloom.toml").is_file() or external_config_file(root).is_file():
        try:
            return load_config(root)
        except ValueError:
            return None
    return None


def _compute_route_digest(route_obj: dict[str, Any]) -> str:
    body = {k: v for k, v in route_obj.items() if k != "route_digest"}
    return canon_digest("indraloom.route.v1", body)


def route_task(
    root: Path,
    *,
    intent: str,
    raw_user_prompt: str | None = None,
    agent_summary: str | None = None,
    risk_declaration: dict[str, Any] | None = None,
    base: str | None = None,
    deliverable: str | None = None,
    agent_hints: dict[str, Any] | None = None,
    policy: dict[str, Any] | None = None,
    changed_override: list[str] | None = None,
    task_id: str | None = None,
) -> dict[str, Any]:
    """Compute a deterministic indraloom.route/v1 plan with monotone risk floors."""
    if not isinstance(intent, str) or not intent.strip():
        raise ValueError("intent must be a nonblank string")
    if deliverable is not None and deliverable not in DELIVERABLE_ORDER:
        raise ValueError(f"Unsupported deliverable: {deliverable!r}")

    eff_risk_decl = risk_declaration
    if (
        eff_risk_decl is None
        and isinstance(agent_hints, dict)
        and isinstance(agent_hints.get("risk_declaration"), dict)
    ):
        eff_risk_decl = agent_hints["risk_declaration"]

    root_res = Path(root).resolve()
    stack = detect_stack(root_res)
    cfg = _load_optional_config(root_res, policy)

    actual_changed = _resolve_actual_changed(root_res, base=base, changed_override=changed_override)
    code_changes = [p for p in actual_changed if p.endswith(".py") or p.endswith(JS_EXTENSIONS)]
    affected_files = list(actual_changed)
    uncertain_graph = False
    if code_changes:
        imp = impact(root_res, code_changes)
        affected_files = sorted(set(actual_changed) | set(imp["affected"]))
        uncertain_graph = bool(imp["uncertain"])

    compiled = compile_assurance_plan(
        root_res,
        base=base,
        changed=changed_override,
        task=intent,
        config=cfg,
    )
    diff_risk = assess_risk(
        root_res,
        changed=affected_files,
        base=None,
        task=intent,
        raw_user_prompt=raw_user_prompt,
        agent_summary=agent_summary,
        risk_declaration=eff_risk_decl,
        stack=stack,
        baseline_obligations=cfg.get("assurance", {}).get("obligations", [])
        if isinstance(cfg, dict) and isinstance(cfg.get("assurance"), dict)
        else None,
    )

    reasons: list[str] = []
    replan_conditions: list[str] = [
        "Diff touches new files, SQL/migrations, auth/payment/budget paths, or verifier/policy config",
        "Task intent or deliverable scope changes",
        "Blocking human decision changes requirements, invariants, or acceptance criteria",
        "Unresolved call graph or missing verification evidence escalates uncertainty",
    ]

    # Inspect changed files & intent signals
    sql_files = [p for p in affected_files if _is_sql_or_migration_path(p)]
    ui_files = [p for p in affected_files if _is_ui_path(p)]
    code_files = [p for p in affected_files if _is_code_path(p)]
    doc_files = [p for p in affected_files if _is_plain_doc_path(p)]
    verifier_files = [p for p in affected_files if _is_verifier_path(p)]
    formal_files = [p for p in affected_files if p.endswith((".lean", ".tla", ".smt2"))]

    doc_rule_hits: list[str] = []
    for df in doc_files:
        is_rule_doc, doc_reasons = _doc_has_policy_or_financial_rules(root_res, df)
        if is_rule_doc:
            doc_rule_hits.extend(doc_reasons)

    semantic = evaluate_semantic_risk(
        root_res,
        intent=intent,
        raw_user_prompt=raw_user_prompt,
        agent_summary=agent_summary,
        changed=actual_changed,
        affected=affected_files,
        stack=stack,
        doc_rule_hits=doc_rule_hits,
        risk_declaration=eff_risk_decl,
        uncertain_graph=uncertain_graph,
    )
    # Merge any AST-derived signals from diff_risk without duplicating
    seen_sig_keys = {(s.get("category"), s.get("signal"), s.get("source")) for s in semantic["risk_signals"]}
    for s in diff_risk.get("risk_signals") or []:
        key = (s.get("category"), s.get("signal"), s.get("source"))
        if key not in seen_sig_keys:
            semantic["risk_signals"].append(s)
            seen_sig_keys.add(key)
            if s.get("detail") and s["detail"] not in semantic["risk_reasons"]:
                semantic["risk_reasons"].append(s["detail"])

    combined_prompt_text = " ".join(
        part
        for part in (
            semantic["raw_user_prompt_redacted"] or "",
            redact_prompt_text(intent),
            semantic["agent_summary_redacted"] or "",
        )
        if part
    )
    doc_example_suppressed = bool(semantic["doc_example_suppressed"])

    high_risk_domain = bool(
        not doc_example_suppressed
        and (
            semantic["high_risk_domain"]
            or _HIGH_RISK_DOMAIN_RE.search(combined_prompt_text)
            or sql_files
            or verifier_files
            or formal_files
            or doc_rule_hits
            or any(
                o.get("domain")
                in ("external_effects", "reliability", "concurrency", "verifier_policy", "formal")
                for o in diff_risk["obligations"]
                if o.get("required", True)
            )
        )
    )
    needs_migration = bool(
        not doc_example_suppressed and (sql_files or _SQL_MIGRATION_RE.search(combined_prompt_text))
    )
    is_release_intent = bool(_RELEASE_RE.search(combined_prompt_text) or deliverable == "release_ready")
    is_incident_intent = bool(_INCIDENT_RE.search(combined_prompt_text))
    has_ui_signal = bool(ui_files or _UI_RE.search(combined_prompt_text))
    has_code_signal = bool(
        code_files
        or _FEATURE_RE.search(combined_prompt_text)
        or _BUGFIX_RE.search(combined_prompt_text)
        or _REFACTOR_RE.search(combined_prompt_text)
    )

    has_edit_verb = bool(_EDIT_ACTION_RE.search(combined_prompt_text))
    starts_readonly = bool(_READONLY_RE.match(intent.strip()))
    is_readonly_intent = bool(
        (starts_readonly or _READONLY_RE.search(intent) or intent.strip().endswith("?"))
        and not actual_changed
        and deliverable not in ("patch_ready", "release_ready")
        and (starts_readonly or not has_edit_verb or bool(_RESEARCH_NOTE_RE.search(intent)))
        and not (needs_migration and not starts_readonly)
        and not is_release_intent
        and not is_incident_intent
        and (starts_readonly or not semantic["high_risk_domain"])
    )

    is_trivial_docs_candidate = bool(
        (_TRIVIAL_DOCS_RE.search(combined_prompt_text) or doc_example_suppressed)
        and not high_risk_domain
        and not is_release_intent
        and not is_incident_intent
        and not code_files
        and not ui_files
        and not verifier_files
        and not formal_files
        and not sql_files
        and not doc_rule_hits
        and deliverable != "release_ready"
        and (not actual_changed or all(_is_plain_doc_path(p) for p in actual_changed))
    )

    # Deterministic workflow & risk floor selection
    workflows: list[str] = []
    det_risk = "medium"
    det_deliverable = deliverable or "patch_ready"
    ver_app = "required"
    ver_reasons: list[str] = []

    if is_readonly_intent:
        workflows = ["research"]
        det_risk = "read_only"
        det_deliverable = (
            "research_note"
            if (deliverable == "research_note" or _RESEARCH_NOTE_RE.search(intent))
            else "answer_only"
        )
        ver_app = "not_applicable"
        ver_reasons.append("Read-only research/explanation request without code or policy changes")
        reasons.append("Routed to research workflow (read-only inquiry; cite sources and uncertainty)")
    elif is_trivial_docs_candidate:
        workflows = ["trivial-docs"]
        det_risk = "low"
        det_deliverable = deliverable or "patch_ready"
        has_mandatory_manifest = any(
            o.get("source") == "manifest" and o.get("required", True) for o in compiled["obligations"]
        )
        if has_mandatory_manifest:
            ver_app = "required"
            ver_reasons.append("Manifest policy imposes mandatory obligations")
        else:
            ver_app = "not_applicable"
            ver_reasons.append(
                "Low-risk documentation/typo change without policy/financial rules, SQL, or code edits"
            )
        reasons.append("Routed to trivial-docs workflow (inspect -> change -> validate)")
    elif is_incident_intent:
        workflows = ["incident"]
        if high_risk_domain:
            workflows.append("assurance")
        if needs_migration:
            workflows.append("migration")
        det_risk = "critical" if (high_risk_domain or needs_migration) else "high"
        det_deliverable = deliverable or "patch_ready"
        ver_reasons.append("Incident mitigation requires verification and regression capture")
        reasons.append("Routed to incident workflow (triage, mitigation, operator decision, regression)")
    elif high_risk_domain:
        workflows = ["lifecycle", "assurance"]
        if needs_migration:
            workflows.append("migration")
        if has_ui_signal:
            workflows.append("design")
        if is_release_intent:
            workflows.append("release")
        det_risk = (
            "critical"
            if (
                is_release_intent
                or verifier_files
                or (needs_migration and bool(_HIGH_RISK_DOMAIN_RE.search(intent)))
            )
            else "high"
        )
        det_deliverable = "release_ready" if is_release_intent else (deliverable or "patch_ready")
        ver_reasons.append(
            "High-risk domain (budget/auth/recovery/migration/concurrency/policy) requires full assurance"
        )
        reasons.extend(doc_rule_hits)
        if sql_files:
            reasons.append(f"SQL/schema migration files touched: {', '.join(sql_files)}")
        if verifier_files:
            reasons.append(f"Verifier/policy files touched: {', '.join(verifier_files)}")
        reasons.append(
            "Routed to lifecycle + assurance for invariant challenge, rollback, and M0-M4 verification"
        )
    elif is_release_intent:
        workflows = ["release"]
        if code_files:
            workflows = ["lifecycle", "release"]
        det_risk = "high"
        det_deliverable = "release_ready"
        ver_reasons.append(
            "Release deliverable requires readiness verification, rollback check, and operator approval"
        )
        reasons.append("Routed to release workflow (cannot self-deploy or bypass release_ready)")
    elif has_ui_signal:
        design_wf = "design-sprint" if _DESIGN_SPRINT_RE.search(intent) else "design"
        workflows = [design_wf]
        if has_code_signal or code_files or _EDIT_ACTION_RE.search(intent):
            workflows.append("feature")
            reasons.append(f"Routed to {design_wf} + feature for UI/UX design with code implementation")
        else:
            reasons.append(f"Routed to {design_wf} for UI/UX design and accessibility verification")
        det_risk = "medium"
        det_deliverable = deliverable or "patch_ready"
        ver_reasons.append("UI/UX tasks require responsive, accessibility, and visual evidence")
    elif _REFACTOR_RE.search(intent) and not _BUGFIX_RE.search(intent) and not _FEATURE_RE.search(intent):
        workflows = ["refactor"]
        det_risk = "medium"
        det_deliverable = deliverable or "patch_ready"
        ver_reasons.append("Refactor requires baseline behavior capture and differential parity verification")
        reasons.append("Routed to refactor workflow (baseline -> change -> parity verify -> review)")
    elif _BUGFIX_RE.search(intent):
        workflows = ["bugfix"]
        det_risk = "medium"
        det_deliverable = deliverable or "patch_ready"
        ver_reasons.append("Bugfix requires failure reproduction and regression verification")
        reasons.append("Routed to bugfix workflow (reproduce -> fix -> verify)")
    elif _FEATURE_RE.search(intent) or code_files:
        if _LARGE_SCOPE_RE.search(intent) or len(affected_files) >= 5 or uncertain_graph:
            workflows = ["lifecycle"]
            det_risk = "high" if uncertain_graph else "medium"
            reasons.append("Large or uncertain scope escalated to full lifecycle workflow")
        else:
            workflows = ["feature"]
            det_risk = "medium"
            reasons.append("Routed to feature workflow (plan -> implement -> verify -> review)")
        det_deliverable = deliverable or "patch_ready"
        ver_reasons.append("Code feature changes require verification and diff review")
    else:
        # Unclear / ambiguous intent defaults conservative (never trivial)
        workflows = ["lifecycle"]
        det_risk = "high" if uncertain_graph else "medium"
        det_deliverable = deliverable or "patch_ready"
        ver_reasons.append(
            "Ambiguous or unclear scope defaults conservatively to full lifecycle verification"
        )
        reasons.append("Intent unclear; selected conservative lifecycle route instead of trivial route")

    # Apply explicit deliverable constraint (never silently weaken release_ready)
    if deliverable == "release_ready":
        if "release" not in workflows and "lifecycle" not in workflows:
            workflows.append("release")
        det_deliverable = "release_ready"
        if RISK_ORDER[det_risk] < RISK_ORDER["high"]:
            det_risk = "high"
        ver_app = "required"
        ver_reasons.append("Explicit release_ready deliverable requires verification and release gate")
    elif deliverable in ("patch_ready", "research_note") and is_release_intent:
        # Prevent silently stripping release stages when intent itself demands release
        det_deliverable = "release_ready"
        if "release" not in workflows and "lifecycle" not in workflows:
            workflows.append("release")
        reasons.append("Release intent cannot be downgraded to patch_ready without authorized override")

    # Enforce monotone semantic risk floor (never lower below computed semantic floor)
    sem_floor = semantic["risk_floor"]
    if not is_readonly_intent and sem_floor in RISK_ORDER and RISK_ORDER[sem_floor] > RISK_ORDER[det_risk]:
        det_risk = sem_floor
        if sem_floor in ("high", "critical") and "assurance" not in workflows:
            if "lifecycle" not in workflows:
                workflows = ["lifecycle", *workflows]
            workflows.append("assurance")
            ver_app = "required"
            ver_reasons.append(
                f"Semantic/structural risk floor ({sem_floor}) requires assurance verification"
            )

    # Apply monotone agent_hints (agents may escalate workflows/stages/risk/deliverable, NEVER weaken)
    hints_applied: dict[str, Any] = {
        "accepted": [],
        "rejected": list(semantic.get("downgrade_rejected") or []),
    }
    if isinstance(agent_hints, dict):
        hint_wfs = agent_hints.get("workflows")
        if isinstance(hint_wfs, list):
            for wf in hint_wfs:
                if isinstance(wf, str) and wf not in workflows:
                    workflows.append(wf)
                    hints_applied["accepted"].append(f"added_workflow:{wf}")
        hint_risk = agent_hints.get("risk")
        if isinstance(hint_risk, str) and hint_risk in RISK_ORDER:
            if RISK_ORDER[hint_risk] > RISK_ORDER[det_risk]:
                det_risk = hint_risk
                hints_applied["accepted"].append(f"escalated_risk:{hint_risk}")
            elif RISK_ORDER[hint_risk] < RISK_ORDER[det_risk]:
                hints_applied["rejected"].append(f"blocked_risk_downgrade:{hint_risk}<{det_risk}")
        hint_deliv = agent_hints.get("deliverable")
        if isinstance(hint_deliv, str) and hint_deliv in DELIVERABLE_ORDER:
            if DELIVERABLE_ORDER[hint_deliv] > DELIVERABLE_ORDER[det_deliverable]:
                det_deliverable = hint_deliv
                hints_applied["accepted"].append(f"escalated_deliverable:{hint_deliv}")
            elif DELIVERABLE_ORDER[hint_deliv] < DELIVERABLE_ORDER[det_deliverable]:
                hints_applied["rejected"].append(
                    f"blocked_deliverable_downgrade:{hint_deliv}<{det_deliverable}"
                )
        hint_ver = agent_hints.get("verification_applicability")
        if hint_ver == "required" and ver_app == "not_applicable":
            ver_app = "required"
            ver_reasons.append("Agent escalated verification applicability to required")
            hints_applied["accepted"].append("escalated_verification:required")
        elif hint_ver == "not_applicable" and ver_app == "required":
            hints_applied["rejected"].append("blocked_verification_downgrade")

    composed = compose_workflows(root_res, workflows)
    stages = composed["stages"]

    required_stages: list[str] = []
    optional_stages: list[str] = []
    skipped_stages: list[dict[str, str]] = []

    for st in stages:
        sid = st["id"]
        is_release_stage = st["step"] == "release" or st["workflow"] == "release"
        if is_release_stage and det_deliverable != "release_ready":
            skipped_stages.append(
                {
                    "id": sid,
                    "reason": f"Deliverable is {det_deliverable!r}; release stage deferred until release_ready",
                }
            )
        else:
            required_stages.append(sid)

    if isinstance(agent_hints, dict):
        for req_st in agent_hints.get("required_stages") or []:
            if isinstance(req_st, str) and req_st in {s["id"] for s in stages}:
                if req_st not in required_stages:
                    required_stages.append(req_st)
                    skipped_stages = [s for s in skipped_stages if s["id"] != req_st]
                    optional_stages = [s for s in optional_stages if s != req_st]
                    hints_applied["accepted"].append(f"added_required_stage:{req_st}")
        for skip_st in agent_hints.get("skip_stages") or []:
            if isinstance(skip_st, str) and skip_st in required_stages:
                hints_applied["rejected"].append(f"blocked_skip_stage:{skip_st}")

    # Re-annotate stage dicts with required flag
    req_set = set(required_stages)
    for st in stages:
        st["required"] = st["id"] in req_set

    # Review policy & required evidence
    needs_review = det_risk in ("medium", "high", "critical") or any(
        "review" in st["capability"] or st["approval"] for st in stages if st["required"]
    )
    independent_review = det_risk in ("high", "critical") or det_deliverable == "release_ready"
    human_approval_required = any(st["approval"] and st["required"] for st in stages)
    review_policy = normalize_review_policy(
        {
            "required": bool(needs_review),
            "independent_required": bool(independent_review),
            "human_approval_required": bool(human_approval_required),
            "min_reviewers": 1 if needs_review else 0,
            "reasons": [
                (
                    "Independent diff review and human approval required for high-risk or approval-gated stages"
                    if independent_review
                    else (
                        "Diff review required before completion"
                        if needs_review
                        else "Lightweight validation; no independent business review required"
                    )
                )
            ],
        }
    )

    required_evidence: list[str] = []
    if det_risk == "read_only":
        required_evidence.extend(["source_citations", "uncertainty_disclosure"])
        if det_deliverable == "research_note":
            required_evidence.append("research_scope_and_sources")
    elif "trivial-docs" in composed["workflows"] and len(composed["workflows"]) == 1:
        required_evidence.extend(["docs_inspection", "links_and_format_validation"])
    else:
        if "bugfix" in composed["workflows"]:
            required_evidence.extend(["failure_fingerprint_repro", "regression_test"])
        if "refactor" in composed["workflows"]:
            required_evidence.extend(["behavior_baseline", "differential_parity"])
        if has_ui_signal:
            required_evidence.extend(["responsive_layout_check", "accessibility_audit", "visual_evidence"])
        if high_risk_domain:
            required_evidence.extend(
                [
                    "requirements_acceptance",
                    "alternatives_and_invariants",
                    "failure_and_rollback_plan",
                    "independent_diff_review",
                ]
            )
        if needs_migration:
            required_evidence.append("migration_rollback_drill")
        if ver_app == "required":
            required_evidence.append("verification_report")
        if det_deliverable == "release_ready":
            required_evidence.extend(["release_readiness", "operator_approval"])

    for ob in diff_risk["obligations"]:
        if ob.get("required", True) and ob["id"] not in required_evidence:
            required_evidence.append(ob["id"])
    for ob in compiled["obligations"]:
        if ob.get("source") == "manifest" and ob.get("required", True) and ob["id"] not in required_evidence:
            required_evidence.append(ob["id"])

    enf_mode = active_enforcement_mode(root_res)
    if isinstance(policy, dict) and policy.get("enforcement") in (
        "advisory",
        "local-enforce",
        "team-enforce",
    ):
        enf_rank = {"advisory": 0, "local-enforce": 1, "team-enforce": 2}
        if enf_rank[policy["enforcement"]] > enf_rank[enf_mode]:
            enf_mode = policy["enforcement"]

    risk_reasons = list(dict.fromkeys(list(semantic["risk_reasons"]) + reasons))
    route_obj: dict[str, Any] = {
        "schema": ROUTE_SCHEMA,
        "workflows": composed["workflows"],
        "stages": stages,
        "risk": det_risk,
        "risk_floor": det_risk,
        "risk_reasons": risk_reasons,
        "risk_signals": list(semantic["risk_signals"]),
        "raw_user_prompt_redacted": semantic["raw_user_prompt_redacted"],
        "raw_user_prompt_digest": semantic["raw_user_prompt_digest"],
        "doc_example_suppressed": doc_example_suppressed,
        "deliverable": det_deliverable,
        "verification_applicability": ver_app,
        "verification_applicability_reasons": ver_reasons,
        "required_stages": required_stages,
        "optional_stages": optional_stages,
        "skipped_stages": skipped_stages,
        "parallel_groups": composed["parallel_groups"],
        "review_policy": review_policy,
        "required_evidence": list(dict.fromkeys(required_evidence)),
        "replan_conditions": replan_conditions,
        "reasons": list(dict.fromkeys(reasons)),
        "context_digest": compiled["context_digest"],
        "changed": actual_changed,
        "affected": affected_files,
        "stack": stack,
        "policy_mode": enf_mode,
        "obligation_digest": compiled["digest"],
        "agent_hints_applied": hints_applied,
        "task_id": task_id,
    }
    if semantic["agent_summary_redacted"] is not None:
        route_obj["agent_summary"] = semantic["agent_summary_redacted"]
    route_obj["route_digest"] = _compute_route_digest(route_obj)
    return route_obj


def _extract_scope_discharges(
    root: Path,
    task_snapshot: dict[str, Any],
    *,
    route: dict[str, Any],
    checkpoint_event: dict[str, Any] | None = None,
) -> tuple[set[str], list[dict[str, Any]]]:
    """Collect authorized scope_discharge decisions with rationale, input_refs, and verified revert evidence."""
    candidates: list[dict[str, Any]] = []
    task_id = task_snapshot.get("task_id")
    if isinstance(task_id, str) and task_id.strip():
        try:
            from .decisions import list_decisions

            candidates.extend(list_decisions(root, task_id))
        except ValueError:
            pass
    for extra in task_snapshot.get("scope_discharges") or []:
        if isinstance(extra, dict):
            candidates.append(extra)
    if isinstance(checkpoint_event, dict) and isinstance(checkpoint_event.get("scope_discharge"), dict):
        candidates.append(checkpoint_event["scope_discharge"])

    discharged: set[str] = set()
    records: list[dict[str, Any]] = []
    deliv = route.get("deliverable", "patch_ready")
    for dec in candidates:
        if dec.get("validity") != "valid":
            continue
        if dec.get("trust_level") not in TRUSTED_OVERRIDE_LEVELS:
            continue
        role = str(dec.get("role") or dec.get("authority") or "")
        if role not in OVERRIDE_AUTHORITIES:
            continue
        ans = dec.get("normalized_answer") if isinstance(dec.get("normalized_answer"), dict) else {}
        is_discharge = (
            dec.get("scope") == "scope_discharge"
            or dec.get("kind") == "scope_discharge"
            or dec.get("decision_key") == "scope_discharge"
            or ans.get("kind") == "scope_discharge"
            or ans.get("action") == "scope_discharge"
        )
        if not is_discharge:
            continue
        rationale = str(ans.get("rationale") or dec.get("rationale") or dec.get("reason") or "").strip()
        input_refs = ans.get("input_refs") if ans.get("input_refs") is not None else dec.get("input_refs")
        revert_ev = (
            ans.get("revert_evidence")
            if ans.get("revert_evidence") is not None
            else (
                ans.get("verified_revert_evidence")
                or dec.get("revert_evidence")
                or dec.get("verified_revert_evidence")
            )
        )
        raw_stages = (
            ans.get("discharged_stages")
            if ans.get("discharged_stages") is not None
            else (ans.get("stages") or dec.get("discharged_stages") or dec.get("stages") or [])
        )
        if len(rationale) < 10:
            continue
        if (
            not isinstance(input_refs, list)
            or not input_refs
            or not all(isinstance(r, str) and r.strip() for r in input_refs)
        ):
            continue
        if not revert_ev:
            continue
        if isinstance(revert_ev, dict) and revert_ev.get("verified") is False:
            continue
        if isinstance(revert_ev, dict) and "verified" in revert_ev and revert_ev.get("verified") is not True:
            continue
        if not isinstance(raw_stages, list) or not raw_stages:
            continue
        accepted_stages: list[str] = []
        for sid in raw_stages:
            if not isinstance(sid, str) or not sid.strip():
                continue
            if deliv == "release_ready" and (sid.endswith(":release") or sid.startswith("release:")):
                if role not in ("release_owner", "security_owner"):
                    continue
            discharged.add(sid)
            accepted_stages.append(sid)
        if accepted_stages:
            records.append(
                {
                    "decision_id": dec.get("decision_id"),
                    "authority": role,
                    "rationale": rationale,
                    "input_refs": list(input_refs),
                    "discharged_stages": accepted_stages,
                }
            )
    return discharged, records


def _merge_stage_dags(
    root: Path,
    workflows: list[str],
    old_stages: list[dict[str, Any]],
    cand_stages: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[list[str]]]:
    """Monotonically union composed + prior stages, verify acyclicity, and compute waves."""
    stage_map: dict[str, dict[str, Any]] = {}
    try:
        composed = compose_workflows(root, workflows)
        for st in composed["stages"]:
            stage_map[st["id"]] = {
                "id": st["id"],
                "workflow": st["workflow"],
                "step": st["step"],
                "capability": st["capability"],
                "needs": list(st.get("needs", [])),
                "approval": bool(st.get("approval")),
                "verified": bool(st.get("verified")),
            }
    except ValueError:
        pass

    for src_list in (old_stages, cand_stages):
        for st in src_list:
            if not isinstance(st, dict) or not st.get("id"):
                continue
            sid = str(st["id"])
            if sid not in stage_map:
                stage_map[sid] = {
                    "id": sid,
                    "workflow": str(st.get("workflow") or sid.split(":", 1)[0]),
                    "step": str(st.get("step") or (sid.split(":", 1)[1] if ":" in sid else sid)),
                    "capability": str(st.get("capability") or "review.diff"),
                    "needs": list(st.get("needs", [])),
                    "approval": bool(st.get("approval")),
                    "verified": bool(st.get("verified")),
                }
            else:
                cur = stage_map[sid]
                cur["needs"] = list(dict.fromkeys(list(cur["needs"]) + list(st.get("needs", []))))
                cur["approval"] = bool(cur["approval"] or st.get("approval"))
                cur["verified"] = bool(cur["verified"] or st.get("verified"))

    graph = {k: list(v["needs"]) for k, v in stage_map.items()}
    for k, deps in graph.items():
        unknown = set(deps) - graph.keys()
        if unknown:
            raise ValueError(f"{k}: unknown dependencies {sorted(unknown)}")
    try:
        topo_order = list(TopologicalSorter(graph).static_order())
    except CycleError as exc:
        raise ValueError(f"Cycle detected in reclassified workflow DAG: {exc}") from exc

    remaining = set(topo_order)
    done: set[str] = set()
    parallel_groups: list[list[str]] = []
    while remaining:
        wave = sorted(s for s in remaining if all(d in done for d in graph[s]))
        if not wave:
            raise ValueError("Cycle detected while computing parallel groups")
        if len(wave) >= 2:
            parallel_groups.append(wave)
        done.update(wave)
        remaining -= set(wave)
    return [stage_map[sid] for sid in topo_order], parallel_groups


def reclassify_task(
    root: Path,
    task_snapshot: dict[str, Any],
    *,
    intent: str | None = None,
    raw_user_prompt: str | None = None,
    risk_declaration: dict[str, Any] | None = None,
    new_evidence: dict[str, Any] | None = None,
    base: str | None = None,
    changed_override: list[str] | None = None,
    checkpoint_event: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Re-evaluate routing mid-flight without dropping prior mandatory obligations."""
    root_res = Path(root).resolve()
    old_route = task_snapshot.get("route") if isinstance(task_snapshot.get("route"), dict) else {}
    eff_intent = intent if intent is not None else str(task_snapshot.get("intent", ""))
    eff_raw_prompt = (
        raw_user_prompt
        if raw_user_prompt is not None
        else (task_snapshot.get("raw_user_prompt_redacted") or old_route.get("raw_user_prompt_redacted"))
    )
    eff_base = base if base is not None else task_snapshot.get("base")
    eff_deliverable = old_route.get("deliverable")
    eff_risk_decl = risk_declaration
    if (
        eff_risk_decl is None
        and isinstance(new_evidence, dict)
        and isinstance(new_evidence.get("risk_declaration"), dict)
    ):
        eff_risk_decl = new_evidence["risk_declaration"]

    merged_changed: list[str] | None = list(changed_override) if changed_override is not None else None
    for ev_src in (checkpoint_event, new_evidence):
        if isinstance(ev_src, dict):
            ev_files = ev_src.get("changed") or ev_src.get("files") or []
            if ev_files:
                base_list = (
                    merged_changed if merged_changed is not None else list(old_route.get("changed", []))
                )
                merged_changed = sorted(set(base_list) | {str(f) for f in ev_files})

    new_route = route_task(
        root_res,
        intent=eff_intent,
        raw_user_prompt=eff_raw_prompt,
        risk_declaration=eff_risk_decl,
        base=eff_base,
        deliverable=eff_deliverable,
        changed_override=merged_changed,
        task_id=task_snapshot.get("task_id"),
    )

    old_workflows = [str(w) for w in old_route.get("workflows", []) if isinstance(w, str)]
    cand_workflows = [str(w) for w in new_route.get("workflows", []) if isinstance(w, str)]
    merged_workflows = list(dict.fromkeys(old_workflows + cand_workflows))
    new_route["workflows"] = merged_workflows

    # Monotonically preserve prior risk floor, deliverable, and verification applicability
    old_risk = old_route.get("risk", "read_only")
    if old_risk in RISK_ORDER and RISK_ORDER[old_risk] > RISK_ORDER[new_route["risk"]]:
        new_route["risk"] = old_risk
        new_route["risk_floor"] = old_risk
        new_route["reasons"].append(f"Preserved prior risk floor {old_risk!r} across reclassification")

    old_deliv = old_route.get("deliverable")
    if (
        old_deliv in DELIVERABLE_ORDER
        and DELIVERABLE_ORDER[old_deliv] > DELIVERABLE_ORDER[new_route["deliverable"]]
    ):
        new_route["deliverable"] = old_deliv

    if (
        old_route.get("verification_applicability") == "required"
        and new_route["verification_applicability"] != "required"
    ):
        new_route["verification_applicability"] = "required"
        new_route["verification_applicability_reasons"].append(
            "Preserved prior required verification obligation"
        )

    # Monotone union of stages & DAG acyclicity verification
    merged_stages, merged_parallel = _merge_stage_dags(
        root_res,
        merged_workflows,
        list(old_route.get("stages", [])),
        list(new_route.get("stages", [])),
    )

    old_req = [str(s) for s in old_route.get("required_stages", []) if isinstance(s, str)]
    cand_req = [str(s) for s in new_route.get("required_stages", []) if isinstance(s, str)]
    merged_req = list(dict.fromkeys(old_req + cand_req))
    if new_route["deliverable"] == "release_ready":
        for st in merged_stages:
            if (st["step"] == "release" or st["workflow"] == "release") and st["id"] not in merged_req:
                merged_req.append(st["id"])

    discharged_ids, discharge_records = _extract_scope_discharges(
        root_res, task_snapshot, route=new_route, checkpoint_event=checkpoint_event
    )
    if discharged_ids:
        merged_req = [sid for sid in merged_req if sid not in discharged_ids]

    req_set = set(merged_req)
    for st in merged_stages:
        st["required"] = st["id"] in req_set

    skipped_map: dict[str, dict[str, str]] = {}
    for sk in list(old_route.get("skipped_stages", [])) + list(new_route.get("skipped_stages", [])):
        if isinstance(sk, dict) and sk.get("id") and sk["id"] not in req_set:
            skipped_map[str(sk["id"])] = dict(sk)
    for rec in discharge_records:
        for sid in rec["discharged_stages"]:
            skipped_map[sid] = {
                "id": sid,
                "reason": f"Authorized scope_discharge ({rec['authority']}): {rec['rationale']}",
            }

    new_route["stages"] = merged_stages
    new_route["parallel_groups"] = merged_parallel
    new_route["required_stages"] = merged_req
    new_route["skipped_stages"] = list(skipped_map.values())
    if discharge_records:
        new_route["scope_discharges"] = discharge_records

    # Preserve previously required evidence & obligations monotonically
    old_evidence = list(old_route.get("required_evidence", []))
    new_route["required_evidence"] = list(dict.fromkeys(old_evidence + new_route["required_evidence"]))
    new_route["preserved_obligations"] = list(old_route.get("required_stages", []))

    # Monotone union of ReviewPolicy using canonical contracts.normalize_review_policy
    old_rp = (
        normalize_review_policy(old_route.get("review_policy"))
        if isinstance(old_route.get("review_policy"), dict)
        else normalize_review_policy({})
    )
    cand_rp = normalize_review_policy(new_route.get("review_policy"))
    new_route["review_policy"] = normalize_review_policy(
        {
            "required": old_rp["required"] or cand_rp["required"],
            "independent_required": old_rp["independent_required"] or cand_rp["independent_required"],
            "human_approval_required": old_rp["human_approval_required"]
            or cand_rp["human_approval_required"],
            "require_diff_binding": old_rp["require_diff_binding"] or cand_rp["require_diff_binding"],
            "require_findings_disposition": (
                old_rp["require_findings_disposition"] or cand_rp["require_findings_disposition"]
            ),
            "require_no_change_rationale": (
                old_rp["require_no_change_rationale"] or cand_rp["require_no_change_rationale"]
            ),
            "min_reviewers": max(old_rp["min_reviewers"], cand_rp["min_reviewers"]),
            "reasons": list(dict.fromkeys(old_rp["reasons"] + cand_rp["reasons"])),
        }
    )

    # Preserve inspectable risk reasons & signals monotonically
    old_risk_reasons = list(old_route.get("risk_reasons") or [])
    new_route["risk_reasons"] = list(
        dict.fromkeys(old_risk_reasons + list(new_route.get("risk_reasons") or []))
    )
    seen_rs = {
        (s.get("category"), s.get("signal"), s.get("source"), s.get("detail"))
        for s in (new_route.get("risk_signals") or [])
        if isinstance(s, dict)
    }
    merged_rs = list(new_route.get("risk_signals") or [])
    for s in old_route.get("risk_signals") or []:
        if isinstance(s, dict):
            k = (s.get("category"), s.get("signal"), s.get("source"), s.get("detail"))
            if k not in seen_rs:
                merged_rs.append(s)
                seen_rs.add(k)
    new_route["risk_signals"] = merged_rs

    escalated = (
        RISK_ORDER[new_route["risk"]] > RISK_ORDER.get(old_risk, 0)
        or set(new_route["workflows"]) - set(old_route.get("workflows", [])) != set()
        or set(new_route["required_stages"]) - set(old_req) != set()
        or (
            new_route["verification_applicability"] == "required"
            and old_route.get("verification_applicability") != "required"
        )
        or (new_route["review_policy"]["independent_required"] and not old_rp["independent_required"])
        or (new_route["review_policy"]["min_reviewers"] > old_rp["min_reviewers"])
    )
    new_route["reclassified"] = True
    new_route["escalated"] = escalated
    new_route["replan_required"] = escalated
    new_route["reclassified_from_digest"] = old_route.get("route_digest")
    if escalated:
        new_route["stop_sensitive_changes"] = True
        new_route["reasons"].append(
            f"Mid-flight escalation from workflows={old_route.get('workflows')} risk={old_risk} "
            f"to workflows={new_route['workflows']} risk={new_route['risk']}"
        )
        stage_states = (
            task_snapshot.get("stage_states") if isinstance(task_snapshot.get("stage_states"), dict) else {}
        )
        inv_stages: list[str] = []
        inv_evidence: list[dict[str, Any]] = []
        for sid, st_state in sorted(stage_states.items()):
            if not isinstance(st_state, dict) or st_state.get("status") != "completed":
                continue
            step_name = sid.split(":", 1)[-1]
            if RISK_ORDER[new_route["risk"]] > RISK_ORDER.get(old_risk, 0) or step_name in (
                "scope",
                "plan",
                "author",
                "implement",
                "fix",
                "change",
                "verify",
                "review",
                "validate",
                "signoff",
                "release",
                "readiness",
                "post_verify",
            ):
                inv_stages.append(sid)
                inv_evidence.append(
                    {
                        "stage": sid,
                        "checkpoint_id": st_state.get("checkpoint_id"),
                        "artifact_sha256": st_state.get("sha256"),
                        "validity": "stale",
                        "reason": (
                            f"Invalidated by mid-flight risk/scope elevation ({old_risk} -> {new_route['risk']}); "
                            "replan and re-verification required"
                        ),
                    }
                )
        if task_snapshot.get("completion_receipt_id"):
            inv_evidence.append(
                {
                    "receipt_ref": task_snapshot["completion_receipt_id"],
                    "validity": "stale",
                    "reason": f"Invalidated by mid-flight risk/scope elevation ({old_risk} -> {new_route['risk']})",
                }
            )
        new_route["invalidated_stages"] = inv_stages
        new_route["invalidated_evidence"] = inv_evidence
    else:
        new_route["invalidated_stages"] = []
        new_route["invalidated_evidence"] = []
    new_route["route_digest"] = _compute_route_digest(new_route)
    return new_route


def override_route(
    root: Path,
    task_snapshot: dict[str, Any],
    *,
    add_stages: list[str] | None = None,
    skip_stages: list[str] | None = None,
    rationale: str = "",
    authority: str = "maintainer",
    trust_level: str = "interactive_user",
    channel_verified: bool | None = None,
    require_verified_channel: bool = False,
    signature: dict[str, Any] | None = None,
    key_env: str | None = None,
) -> dict[str, Any]:
    """Apply an authorized route override; blocks weak, unverified, or downgrading overrides."""
    _ = Path(root).resolve()
    old_route = task_snapshot.get("route") if isinstance(task_snapshot.get("route"), dict) else None
    if old_route is None:
        raise ValueError("task_snapshot does not contain a valid route")

    route = json_clone(old_route)
    stage_ids = {st["id"] for st in route.get("stages", [])}
    adds = list(dict.fromkeys(add_stages or []))
    skips = list(dict.fromkeys(skip_stages or []))

    for sid in adds + skips:
        if sid not in stage_ids:
            raise ValueError(f"Unknown stage in route override: {sid!r}")

    sig_verified = False
    if skips:
        if authority not in OVERRIDE_AUTHORITIES:
            raise ValueError(
                f"Override authority {authority!r} cannot skip required stages; requires one of {OVERRIDE_AUTHORITIES}"
            )
        if trust_level not in TRUSTED_OVERRIDE_LEVELS:
            raise ValueError(
                f"Untrusted override channel {trust_level!r} cannot skip stages; requires one of {TRUSTED_OVERRIDE_LEVELS}"
            )
        if trust_level == "signed_external" or signature is not None:
            from .governance import verify_record_signature

            eff_key = (
                key_env
                or (signature.get("key_env") if isinstance(signature, dict) else None)
                or "INDRALOOM_DECISION_SIGNING_KEY"
            )
            sig_payload = {
                "task_id": task_snapshot.get("task_id"),
                "add_stages": adds,
                "skip_stages": skips,
                "authority": authority,
                "rationale": rationale.strip(),
            }
            verify_record_signature(sig_payload, signature, key_env=eff_key)
            sig_verified = True
        if (
            channel_verified is False or (require_verified_channel and channel_verified is not True)
        ) and not sig_verified:
            raise ValueError("Unverified override channel cannot skip required stages")
        if not isinstance(rationale, str) or len(rationale.strip()) < 10:
            raise ValueError("Skipping required stages requires a substantive rationale (>= 10 characters)")

        for sid in skips:
            if route.get("deliverable") == "release_ready" and (
                sid.endswith(":release") or sid.startswith("release:")
            ):
                raise ValueError(f"Cannot skip mandatory release stage {sid!r} for release_ready deliverable")
            if (
                route.get("risk") in ("high", "critical")
                and (sid.startswith("assurance:") or sid.endswith(":verify"))
                and authority not in ("release_owner", "security_owner", "maintainer")
            ):
                raise ValueError(f"Insufficient authority {authority!r} to skip high-risk stage {sid!r}")

    req = list(route.get("required_stages", []))
    skipped_objs = list(route.get("skipped_stages", []))
    opt = list(route.get("optional_stages", []))

    for sid in adds:
        if sid not in req:
            req.append(sid)
        skipped_objs = [s for s in skipped_objs if s.get("id") != sid]
        opt = [s for s in opt if s != sid]

    for sid in skips:
        if sid in req:
            req.remove(sid)
        if not any(s.get("id") == sid for s in skipped_objs):
            skipped_objs.append(
                {"id": sid, "reason": f"Authorized override ({authority}): {rationale.strip()}"}
            )

    req_set = set(req)
    for st in route.get("stages", []):
        st["required"] = st["id"] in req_set

    route["required_stages"] = req
    route["optional_stages"] = opt
    route["skipped_stages"] = skipped_objs
    if "review_policy" in route:
        route["review_policy"] = normalize_review_policy(route["review_policy"])
    override_basis = (
        "interactive_user_verified"
        if (sig_verified or channel_verified is True)
        else "agent_relay_unverified"
    )
    overrides = list(route.get("overrides", []))
    overrides.append(
        {
            "authority": authority,
            "trust_level": trust_level,
            "approval_basis": override_basis,
            "rationale": rationale.strip(),
            "added": adds,
            "skipped": skips,
        }
    )
    route["overrides"] = overrides
    route["route_digest"] = _compute_route_digest(route)
    return route


def json_clone(obj: dict[str, Any]) -> dict[str, Any]:
    import json

    return json.loads(json.dumps(obj, allow_nan=False))
