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
