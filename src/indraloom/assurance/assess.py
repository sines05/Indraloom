"""Monotone, versioned, read-only risk assessment and verification method routing."""

from __future__ import annotations

import hashlib
from pathlib import Path
import re

from ..core import changes
from ..impact import JS_EXTENSIONS, impact
from .analyze import AnalysisLimits, analyze_project
from .evidence_types import canonical_obligation_id, merge_method_strings

POLICY_RULES_VERSION = "2.0.0"

_DOC_POLICY_MARKERS = re.compile(
    r"(?:\[\[checks\]\]|indraloom\.assurance/v2|version\s*=\s*2\b|\bREQ-[A-Z0-9_-]+|\bINV-[A-Z0-9_-]+|policy_pin)"
)
_UI_EXTS = (".html", ".htm", ".css", ".scss", ".tsx", ".jsx", ".vue")
_VERIFIER_PATHS = (
    "indraloom.toml",
    "assurance/manifest.json",
    "schemas/",
    "mutants.py",
    "calibration.py",
    "eval_bench.py",
    "governance.py",
    "core.py",
    "config.py",
)


def _file_sha256(root: Path, rel: str) -> str | None:
    try:
        p = root / rel
        if p.is_symlink() or not p.is_file() or not p.resolve().is_relative_to(root.resolve()):
            return None
        return hashlib.sha256(p.read_bytes()).hexdigest()
    except OSError:
        return None


def _make_source_ref(
    root: Path,
    rel: str | None = None,
    *,
    loc: dict | None = None,
    symbol: str = "<module>",
    expression: str | None = None,
    kind: str | None = None,
) -> dict | None:
    loc_d = loc if isinstance(loc, dict) else {}
    path = loc_d.get("path") or rel
    if not isinstance(path, str) or not path.strip():
        return None
    start_line = int(loc_d.get("start_line") or 1)
    end_line = max(start_line, int(loc_d.get("end_line") or start_line))
    sym = str(loc_d.get("symbol") or symbol or "<module>")
    blob_sha = loc_d.get("blob_sha256") or _file_sha256(root, path)
    ref_obj: dict = {
        "path": path,
        "blob_sha256": blob_sha,
        "symbol": sym,
        "start_line": start_line,
        "end_line": end_line,
        "ref": f"{path}:{start_line}:{sym}",
    }
    if expression:
        ref_obj["expression"] = str(expression)[:160]
    if kind:
        ref_obj["kind"] = str(kind)
    return ref_obj


def _merge_source_refs(existing: list[dict], new_refs: list[dict] | None) -> list[dict]:
    out = list(existing)
    seen = {
        (
            r.get("path"),
            int(r.get("start_line") or 1),
            int(r.get("end_line") or 1),
            str(r.get("symbol") or "<module>"),
        )
        for r in out
        if isinstance(r, dict)
    }
    for r in new_refs or []:
        if not isinstance(r, dict) or not isinstance(r.get("path"), str):
            continue
        sl = int(r.get("start_line") or 1)
        el = max(sl, int(r.get("end_line") or sl))
        sym = str(r.get("symbol") or "<module>")
        key = (r["path"], sl, el, sym)
        if key in seen:
            continue
        seen.add(key)
        item = dict(r)
        if "ref" not in item:
            item["ref"] = f"{r['path']}:{sl}:{sym}"
        out.append(item)
    return out


def _add_obligation(
    bucket: dict[str, dict],
    *,
    oid: str,
    domain: str,
    method: str,
    rule_id: str,
    reason: str,
    required: bool = True,
    source_refs: list[dict] | None = None,
) -> None:
    canon_oid = canonical_obligation_id(oid)
    if canon_oid in bucket:
        entry = bucket[canon_oid]
        entry["method"] = merge_method_strings(entry.get("method", ""), method)
        entry["required"] = bool(entry["required"] or required)
        if reason not in entry["reasons"]:
            entry["reasons"].append(reason)
        if rule_id not in entry["rules"]:
            entry["rules"].append(rule_id)
        entry["source_refs"] = _merge_source_refs(entry.get("source_refs", []), source_refs)
        return
    bucket[canon_oid] = {
        "id": canon_oid,
        "domain": domain,
        "method": merge_method_strings(method),
        "required": bool(required),
        "rule_version": POLICY_RULES_VERSION,
        "rules": [rule_id],
        "reasons": [reason],
        "source_refs": _merge_source_refs([], source_refs),
    }


def _md_contains_policy(root: Path, rel: str) -> bool:
    if rel.startswith(("assurance/", "schemas/", "policies/")):
        return True
    p = root / rel
    if p.is_symlink() or not p.is_file():
        return False
    text = p.read_text(encoding="utf-8", errors="ignore")[:32_768]
    return bool(_DOC_POLICY_MARKERS.search(text))


def assess_risk(
    root: Path,
    *,
    changed: list[str] | None = None,
    base: str | None = None,
    task: str = "",
    analysis: dict | None = None,
    baseline_obligations: list[dict] | None = None,
    agent_requests: list[dict] | None = None,
    history_obligations: list[dict] | None = None,
    unresolved_escalation_threshold: int = 3,
) -> dict:
    """Compute monotone union of verification obligations from baseline, diff/impact, AST facts, history, and agent."""
    root_res = root.resolve()
    if changed is not None:
        changed_files = sorted(set(changed))
    elif base is not None and (root_res / ".git").exists():
        changed_files = changes(root_res, base)
    elif (root_res / ".git").exists():
        try:
            changed_files = changes(root_res, "HEAD")
        except ValueError:
            changed_files = []
    else:
        changed_files = []

    affected_files = list(changed_files)
    impact_warnings: list[str] = []
    uncertain_graph = False
    code_changes = [p for p in changed_files if p.endswith(".py") or p.endswith(JS_EXTENSIONS)]
    if code_changes:
        imp = impact(root_res, code_changes)
        affected_files = sorted(set(changed_files) | set(imp["affected"]))
        uncertain_graph = imp["uncertain"]
        impact_warnings = imp["warnings"]

    py_targets = [p for p in affected_files if p.endswith(".py")]
    if analysis is None and py_targets:
        analysis = analyze_project(root_res, files=py_targets, limits=AnalysisLimits())
    elif analysis is None:
        analysis = {
            "facts": [],
            "unresolved": [],
            "coverage": {"files_analyzed": 0, "truncated": False},
            "diagnostics": {"warnings": []},
        }

    bucket: dict[str, dict] = {}
    scope = "selected" if changed_files else "full"

    # 1. Monotone union starts with baseline + history
    for src_name, items in (("baseline", baseline_obligations or []), ("history", history_obligations or [])):
        for ob in items:
            _add_obligation(
                bucket,
                oid=str(ob["id"]),
                domain=str(ob.get("domain", src_name)),
                method=str(ob.get("method", "command")),
                rule_id=f"UNION-{src_name.upper()}",
                reason=str(ob.get("reason", f"Required by {src_name} policy")),
                required=bool(ob.get("required", True)),
                source_refs=ob.get("source_refs"),
            )

    # 2. Classify changed & affected paths
    for rel in affected_files:
        file_ref = _make_source_ref(root_res, rel)
        file_refs = [file_ref] if file_ref else None
        if rel.endswith((".md", ".rst", ".txt")):
            if _md_contains_policy(root_res, rel):
                _add_obligation(
                    bucket,
                    oid="OBL-POLICY-DOC",
                    domain="policy_assurance",
                    method="calibration+schema",
                    rule_id="RULE-DOC-POLICY",
                    reason=f"Policy/spec markers found in documentation file {rel}",
                    source_refs=file_refs,
                )
            else:
                _add_obligation(
                    bucket,
                    oid="OBL-DOCS-ONLY",
                    domain="documentation",
                    method="links_schema",
                    rule_id="RULE-DOC-PLAIN",
                    reason=f"Plain documentation edit {rel} (does not trigger formal solvers)",
                    required=False,
                    source_refs=file_refs,
                )
        if any(rel.endswith(vp) or rel.startswith(vp) for vp in _VERIFIER_PATHS):
            _add_obligation(
                bucket,
                oid="OBL-VERIFIER-CHALLENGE",
                domain="verifier_policy",
                method="calibration+mutation_matrix",
                rule_id="RULE-VERIFIER-INTEGRITY",
                reason=f"Verifier/policy change in {rel}",
                source_refs=file_refs,
            )
            scope = "full"
        if rel.endswith(_UI_EXTS) or rel.endswith("tokens.json"):
            _add_obligation(
                bucket,
                oid="OBL-UI-JOURNEY",
                domain="ui_ux",
                method="browser+journey",
                rule_id="RULE-UI-AUDIT",
                reason=f"UI/design file affected: {rel}",
                source_refs=file_refs,
            )
        if rel.endswith(".lean"):
            _add_obligation(
                bucket,
                oid="OBL-LEAN-PROOF",
                domain="formal",
                method="lean",
                rule_id="RULE-FORMAL-LEAN",
                reason=f"Lean specification modified: {rel}",
                source_refs=file_refs,
            )
        if rel.endswith(".tla"):
            _add_obligation(
                bucket,
                oid="OBL-TLC-MODEL",
                domain="formal",
                method="tlc",
                rule_id="RULE-FORMAL-TLC",
                reason=f"TLA+ specification modified: {rel}",
                source_refs=file_refs,
            )
        if rel.endswith(".smt2"):
            _add_obligation(
                bucket,
                oid="OBL-Z3-SMT",
                domain="formal",
                method="z3",
                rule_id="RULE-FORMAL-Z3",
                reason=f"SMT specification modified: {rel}",
                source_refs=file_refs,
            )
        if rel.endswith(".py") or rel.endswith(JS_EXTENSIONS):
            _add_obligation(
                bucket,
                oid="OBL-LOGIC-CORE",
                domain="logic",
                method="examples+property+mutation",
                rule_id="RULE-CODE-LOGIC",
                reason=f"Code logic affected: {rel}",
                source_refs=file_refs,
            )

    # 3. Classify AST facts, effects, retry/persistence, concurrency, unresolved
    facts = analysis.get("facts", [])
    unresolved = analysis.get("unresolved", [])
    effect_facts = [f for f in facts if f.get("effect_hint") in ("network_write", "db_write")]
    retry_facts = [
        f for f in facts if f.get("kind") in ("retry_loop", "exception_handler", "finally_cleanup")
    ]
    effect_refs = [
        r
        for r in (
            _make_source_ref(
                root_res,
                loc=f.get("location"),
                expression=f.get("expression"),
                kind=f.get("effect_hint") or f.get("kind"),
            )
            for f in effect_facts
        )
        if r is not None
    ]
    retry_refs = [
        r
        for r in (
            _make_source_ref(
                root_res,
                loc=f.get("location"),
                expression=f.get("expression"),
                kind=f.get("kind"),
            )
            for f in [*effect_facts, *retry_facts]
        )
        if r is not None
    ]
    if effect_facts:
        _add_obligation(
            bucket,
            oid="OBL-EFFECT-SAFETY",
            domain="external_effects",
            method="fault+stateful+calibration",
            rule_id="RULE-EXTERNAL-EFFECT",
            reason="Observed network_write or db_write side-effect call site",
            source_refs=effect_refs,
        )
    if effect_facts and retry_facts:
        _add_obligation(
            bucket,
            oid="OBL-IDEMPOTENCY-FAULT",
            domain="reliability",
            method="fault+idempotency+trace",
            rule_id="RULE-RETRY-PERSIST",
            reason="External write combined with retry loop or exception/cleanup seam",
            source_refs=retry_refs,
        )

    unresolved_refs: list[dict] = []
    for u in unresolved:
        expr = u.get("expression", "")
        u_ref = _make_source_ref(
            root_res,
            loc=u.get("location"),
            expression=expr,
            kind=u.get("resolution") or u.get("kind") or "unresolved",
        )
        if u_ref is not None:
            unresolved_refs.append(u_ref)
        loc_tag = f" at {u_ref['ref']}" if u_ref else ""
        _add_obligation(
            bucket,
            oid="OBL-RESOLVE-UNRESOLVED",
            domain="resolution",
            method="review",
            rule_id="RULE-UNRESOLVED-CALL",
            reason=f"Unresolved call/dispatch `{expr}`{loc_tag} cannot confirm absence or presence of external HTTP/DB effects",
            source_refs=[u_ref] if u_ref else None,
        )

    if (
        len(unresolved) >= unresolved_escalation_threshold
        or analysis.get("coverage", {}).get("truncated")
        or uncertain_graph
    ):
        scope = "full"
        _add_obligation(
            bucket,
            oid="OBL-ESCALATE-FULL-REVIEW",
            domain="uncertainty",
            method="full_verify+review",
            rule_id="RULE-HEAVY-UNRESOLVED",
            reason=(
                f"Escalated to full verification due to uncertainty/truncation "
                f"(unresolved={len(unresolved)}, truncated={analysis.get('coverage', {}).get('truncated')})"
            ),
            source_refs=unresolved_refs,
        )

    task_lower = task.lower()
    if any(
        k in task_lower for k in ("worker", "concurrent", "race", "lock", "lease", "reconcile", "recovery")
    ):
        _add_obligation(
            bucket,
            oid="OBL-CONCURRENCY",
            domain="concurrency",
            method="schedule+stateful+fault",
            rule_id="RULE-TASK-CONCURRENCY",
            reason=f"Task description indicates concurrency/recovery risk: {task[:80]}",
        )

    # 4. Monotone addition of agent-requested extra obligations (agents can only add, never drop)
    for req in agent_requests or []:
        _add_obligation(
            bucket,
            oid=str(req["id"]),
            domain=str(req.get("domain", "agent_requested")),
            method=str(req.get("method", "command")),
            rule_id="RULE-AGENT-ADD",
            reason=str(req.get("reason", "Additional obligation requested by agent")),
            required=True,
            source_refs=req.get("source_refs"),
        )

    obligations = sorted(bucket.values(), key=lambda o: o["id"])
    return {
        "policy_rules_version": POLICY_RULES_VERSION,
        "read_only": True,
        "scope": scope,
        "task": task,
        "changed": changed_files,
        "affected": affected_files,
        "uncertain_graph": uncertain_graph,
        "impact_warnings": impact_warnings,
        "analysis_summary": {
            "files_analyzed": analysis.get("coverage", {}).get("files_analyzed", 0),
            "facts_count": len(facts),
            "unresolved_count": len(unresolved),
            "truncated": bool(analysis.get("coverage", {}).get("truncated")),
        },
        "obligations": obligations,
    }
