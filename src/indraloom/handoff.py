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
) -> dict:
    """Build a bounded assurance packet that never trims obligations or gates when over budget."""
    if type(budget) is not int or budget <= 0:
        raise ValueError("Expected a positive integer budget")
    from .assurance.assess import assess_risk
    from .config import load as load_config

    baseline_obligations: list[dict] = []
    if (root / "indraloom.toml").is_file():
        try:
            cfg = load_config(root)
            if "assurance" in cfg:
                baseline_obligations = list(cfg["assurance"].get("obligations", []))
        except Exception:
            pass

    assessment = assess_risk(root, base=base, task=task, baseline_obligations=baseline_obligations)
    obligations = assessment["obligations"]
    unresolved = assessment["analysis_summary"]["unresolved_count"]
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
            loaded_guides.append(g)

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
        "scope": assessment["scope"],
        "changed": assessment["changed"],
        "analysis_summary": assessment["analysis_summary"],
        "obligation_ids": obligation_ids,
        "obligations": obligations,
        "prohibited_shortcuts": prohibited_shortcuts,
        "guides_loaded": loaded_guides,
        "previous_failure": previous_failure,
        "next_action": "Review obligations, run minimal distinguishing lab checks, then `indraloom verify`.",
    }
    encoded_size = len(json.dumps(packet, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
    if encoded_size > budget:
        # Never cut obligations or gates to fit budget; return bounded pointers & incomplete=True
        return {
            "incomplete": True,
            "budget": budget,
            "required_budget": encoded_size,
            "level": chosen_level,
            "obligation_ids": obligation_ids,
            "obligations_count": len(obligation_ids),
            "prohibited_shortcuts": prohibited_shortcuts,
            "paged_pointers": [
                "indraloom --json assess --task ...",
                "indraloom --json plan",
            ],
            "next_action": f"Increase --budget to at least {encoded_size} bytes; gates cannot be trimmed.",
        }
    return packet


def scaffold(root: Path, capability: str, path: Path) -> dict:
    """Create a draft without overwriting an existing artifact or workflow state."""
    guide = _guide(root, capability)
    root = root.resolve()
    target = root / path
    if ".." in path.parts or not target.is_relative_to(root) or target.suffix.lower() != ".md":
        raise ValueError("Expected a Markdown (.md) path inside the project")
    relative = target.relative_to(root)
    if relative.parts[0] in (".git", ".indraloom") or target.parent.resolve() != target.parent:
        raise ValueError("Choose a project document outside metadata and symlink directories")

    lines = [f"# {guide['title']}", "", guide["summary"], "", f"Draft · `{capability}`", ""]
    lines.extend(["## Inputs and sources", ""])
    lines.extend(f"- {item}:" for item in guide["inputs"])
    lines.extend(["", "## Work plan", ""])
    lines.extend(f"{i}. {item}" for i, item in enumerate(guide["steps"], 1))
    if guide.get("pitfalls"):
        lines.extend(["", "## Common pitfalls", ""])
        lines.extend(f"- {item}" for item in guide["pitfalls"])
    for output in guide["outputs"]:
        lines.extend(["", f"## {output}", "", "Decision or result:", "", "Evidence or file reference:"])
    lines.extend(["", "## Acceptance checks", ""])
    lines.extend(f"- [ ] {item}" for item in guide["checks"])
    lines.extend(["", "## Open risks and follow-up owners", ""])
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("x", encoding="utf-8") as stream:
        stream.write("\n".join(lines))
    return dict(capability=capability, path=relative.as_posix(), status="draft")
