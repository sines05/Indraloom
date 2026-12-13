"""Unified Obligation Compiler merging manifest obligations with monotone risk assessment."""

from __future__ import annotations

from pathlib import Path

from ..config import load as load_config
from .assess import assess_risk
from .records import normalize_rel_path
from .store import safe_load_record

COMPILED_PLAN_SCHEMA = "indraloom.assurance.plan/v2"


def compile_assurance_plan(
    root: Path,
    *,
    base: str | None = None,
    changed: list[str] | None = None,
    task: str = "",
    config: dict | None = None,
    analysis: dict | None = None,
    history_obligations: list[dict] | None = None,
    agent_requests: list[dict] | None = None,
) -> dict:
    """Compile a deterministic, read-only monotone union of manifest and assessed obligations."""
    from ..core import digest

    root_res = Path(root).resolve()
    cfg = config
    if cfg is None and (root_res / "indraloom.toml").is_file():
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
    else:
        mode = "advisory"
        manifest = None
        manifest_digest = None
        manifest_obligations = []
        approvals_dir = None
        approvals_dir_exists = False

    risk = assess_risk(
        root_res,
        changed=changed,
        base=base,
        task=task,
        analysis=analysis,
        baseline_obligations=manifest_obligations,
        agent_requests=agent_requests,
        history_obligations=history_obligations,
    )

    compiled_obligations: list[dict] = []
    seen_ids: set[str] = set()
    covered_assessed: set[str] = set()
    for mo in manifest_obligations:
        oid = str(mo["id"])
        seen_ids.add(oid)
        covered_assessed.update(str(cid) for cid in mo.get("covers", []))
        entry = {
            k: mo[k]
            for k in (
                "id",
                "invariant_id",
                "requirement_id",
                "method",
                "scope",
                "checks",
                "witnesses",
                "negative_controls",
                "covers",
                "min_count",
                "critical",
            )
            if k in mo
        }
        entry["source"] = "manifest"
        entry["required"] = bool(mo.get("critical", True))
        compiled_obligations.append(entry)

    for ao in risk["obligations"]:
        oid = str(ao["id"])
        if oid in seen_ids or oid in covered_assessed:
            continue
        seen_ids.add(oid)
        rules = list(ao.get("rules", []))
        reasons = list(ao.get("reasons", []))
        compiled_obligations.append(
            {
                "id": oid,
                "domain": ao.get("domain", ""),
                "method": ao.get("method", ""),
                "rule_version": ao.get("rule_version", ""),
                "rules": rules,
                "reasons": reasons,
                "rule_id": rules[0] if rules else str(ao.get("rule_id", "")),
                "reason": "; ".join(reasons) if reasons else str(ao.get("reason", "")),
                "required": bool(ao.get("required", True)),
                "checks": [],
                "source": "assessed",
            }
        )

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
        if risk["scope"] == "full"
        or any(o.get("scope") == "full" for o in compiled_obligations if o.get("source") == "manifest")
        else "selected"
    )
    manifest_obligation_ids = [o["id"] for o in compiled_obligations if o["source"] == "manifest"]
    assessed_obligation_ids = [o["id"] for o in compiled_obligations if o["source"] == "assessed"]
    unbound_required_obligations = sorted(
        o["id"] for o in compiled_obligations if o.get("required", True) and not o.get("checks")
    )

    payload = {
        "schema": COMPILED_PLAN_SCHEMA,
        "read_only": True,
        "mode": mode,
        "source": "manifest" if has_manifest else "assessed",
        "scope": scope,
        "task": risk["task"],
        "changed": risk["changed"],
        "affected": risk["affected"],
        "uncertain_graph": risk["uncertain_graph"],
        "analysis_summary": risk["analysis_summary"],
        "manifest": manifest,
        "manifest_digest": manifest_digest,
        "obligations": compiled_obligations,
        "manifest_obligation_ids": manifest_obligation_ids,
        "assessed_obligation_ids": assessed_obligation_ids,
        "unbound_required_obligations": unbound_required_obligations,
        "approvals_dir": approvals_dir,
        "approvals_dir_exists": approvals_dir_exists,
        "approval_files_count": approval_files_count,
        "invalid_approval_files": invalid_approval_files,
    }
    return {**payload, "digest": digest(payload)}
