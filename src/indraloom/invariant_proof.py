"""Bind registered task invariants to project-owned verification obligations."""

from __future__ import annotations

from pathlib import Path

from .assurance.evidence_types import compile_requirements, is_toy_command_check
from .assurance.obligations import evaluate_obligations
from .verification_plan import METHOD_CATALOG, _canonical_method


def resolve_task_proof(root: Path, task: str, task_id: str | None) -> tuple[str, dict | None]:
    if task_id is None:
        return task, None

    from .checkpoints import load_discovered_invariants
    from .tasks import load_task, task_exists

    if not task_exists(root, task_id):
        # Reports historically also support opaque task tags without a task ledger.
        return task, None
    state = load_discovered_invariants(root, task_id)
    if state is None:
        return task, None
    intent = load_task(root, task_id)["intent"]
    if task and task.strip() != intent.strip():
        raise ValueError(f"Task intent does not match pinned intent for {task_id!r}")
    return intent, state


def task_proof_state_digest(state: dict | None) -> str | None:
    if state is None:
        return None
    from .checkpoints import _discovered_invariants_digest

    return _discovered_invariants_digest(state)


def _guaranteed_methods(node: dict) -> set[str]:
    if node["kind"] == "leaf":
        return {_canonical_method(node["method"])}
    branches = [_guaranteed_methods(child) for child in node.get("children", [])]
    if node["kind"] == "any_of":
        return set.intersection(*branches)
    return set().union(*branches)


def bind_task_proof(state: dict, obligations: list[dict], config: dict | None) -> dict:
    """Report binding gaps without approving, altering, or inventing manifest policy."""
    manifest = {ob["id"]: ob for ob in obligations if ob.get("source") == "manifest"}
    ass = (config or {}).get("assurance", {})
    checks = (config or {}).get("checks", {})
    entries: dict[str, list[dict]] = {}
    for entry in state["verification_plan"]["entries"]:
        entries.setdefault(entry["invariant_id"], []).append(entry)
    bindings = []
    issues: list[str] = []
    for invariant in sorted(state["invariants"], key=lambda row: row["id"]):
        inv_id = invariant["id"]
        inv_entries = entries.get(inv_id, [])
        required = sorted({_canonical_method(m) for e in inv_entries for m in e.get("required_methods", [])})
        ids = sorted({oid for e in inv_entries for oid in e.get("obligation_ids", [])})
        bindings.append({"invariant_id": inv_id, "required_methods": required, "obligation_ids": ids})
        if not required or not ids:
            issues.append(f"{inv_id}: registered invariant needs required methods and obligation IDs")
        if inv_id not in ass.get("invariants", []):
            issues.append(f"{inv_id}: missing manifest invariant")
        matched = {}
        for oid in ids:
            ob = manifest.get(oid)
            if ob is None or ob.get("invariant_id") != inv_id:
                issues.append(f"{inv_id}: missing matching manifest obligation {oid}")
                continue
            if ob.get("waiver") is not None:
                issues.append(f"{inv_id}: obligation {oid} is waived")
            if not ob.get("checks") or any(
                cid not in checks or is_toy_command_check(checks[cid]) for cid in ob["checks"]
            ):
                issues.append(f"{inv_id}: obligation {oid} needs valid non-toy checks")
            matched[oid] = _guaranteed_methods(compile_requirements(ob)["tree"])
        for entry in inv_entries:
            covered = set().union(*(matched.get(oid, set()) for oid in entry.get("obligation_ids", [])))
            if any(
                str(risk).lower() in ("high", "critical")
                for risk in (entry.get("risk"), invariant.get("risk"), invariant.get("severity"))
            ) and not any(
                method.startswith("custom:")
                or (
                    METHOD_CATALOG.get(method, {}).get("strong_proof")
                    and METHOD_CATALOG[method]["category"] not in ("review", "verifier_strength")
                )
                for method in covered
            ):
                issues.append(
                    f"{inv_id}: high-risk claim needs a strong check of behavior or a formal model; examples, review and calibration alone are insufficient"
                )
            for method in sorted({_canonical_method(m) for m in entry.get("required_methods", [])} - covered):
                issues.append(f"{inv_id}: no matching obligation requires method {method}")
    return {
        "task_id": state["task_id"],
        "plan_digest": state["plan_digest"],
        "state_digest": task_proof_state_digest(state),
        "bindings": bindings,
        "issues": sorted(set(issues)),
    }


def evaluate_task_proof(plan: dict, evidence: dict[str, dict], root: Path | None) -> dict:
    binding = plan["discovered_invariants"]
    ids = {oid for row in binding["bindings"] for oid in row["obligation_ids"]}
    ass = plan.get("assurance", {})
    # Observe mode may leave unrelated policy gaps advisory, but never a registered claim.
    cfg = {
        **ass,
        "mode": "enforce",
        "obligations": [ob for ob in ass.get("obligations", []) if ob["id"] in ids],
        "merge_conflicts": [row for row in ass.get("merge_conflicts", []) if row["id"] in ids],
        "unbound_required_obligations": [],
    }
    # A portable omission is not positive evidence for a registered invariant.
    profile = "project" if plan["profile"] == "portable" else plan["profile"]
    native_evidence = {
        cid: ev
        for cid, ev in evidence.items()
        if ev.get("source_mode") != "native_import"
        and (ev.get("details") or {}).get("source_mode") != "native_import"
        and not (ev.get("details") or {}).get("cache_hit")
    }
    result = evaluate_obligations(
        cfg,
        native_evidence,
        plan_digest=plan["digest"],
        scope=plan["scope"],
        root=root,
        profile=profile,
        context={
            "subject_digest": plan["subject"],
            "policy_digest": plan["policy"],
            "subject": plan["subject"],
        },
    )
    issues = [*binding["issues"], *result["unmet_messages"]]
    rows = {row["id"]: row for row in result["obligations"]}
    if not ids:
        issues.append("Registered invariant proof has no obligation IDs")
    for oid in sorted(ids):
        if rows.get(oid, {}).get("status") not in ("pass", "fail") and not any(
            message.startswith(f"{oid}:") for message in issues
        ):
            issues.append(f"{oid}: no conclusive native obligation evidence")
    return {
        "status": "fail" if result["failed_obligations"] else "inconclusive" if issues else "pass",
        "failed_obligations": result["failed_obligations"],
        "issues": issues,
        "obligations": result["obligations"],
    }
