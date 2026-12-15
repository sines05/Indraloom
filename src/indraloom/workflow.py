"""Local project workflows with artifact-backed checkpoints."""

import hashlib
import json
import os
import re
import tempfile
import tomllib
from contextlib import contextmanager, nullcontext
from graphlib import TopologicalSorter
from pathlib import Path

from .core import require_pass


BUILTINS = {
    "lifecycle": {
        "steps": [
            {"id": "discover", "capability": "discovery.problem"},
            {"id": "scope", "capability": "product.scope", "needs": ["discover"], "approval": True},
            {"id": "plan", "capability": "planning.slices", "needs": ["scope"]},
            {"id": "implement", "capability": "implementation.change", "needs": ["plan"]},
            {"id": "review", "capability": "review.diff", "needs": ["implement"]},
            {"id": "verify", "capability": "verification.evidence", "needs": ["implement"], "verified": True},
            {
                "id": "release",
                "capability": "delivery.release",
                "needs": ["review", "verify"],
                "approval": True,
            },
        ]
    },
    "design": {
        "steps": [
            {"id": "brief", "capability": "requirements.acceptance"},
            {"id": "review", "capability": "design.review", "needs": ["brief"]},
            {"id": "accessibility", "capability": "accessibility.audit", "needs": ["brief"]},
            {
                "id": "signoff",
                "capability": "verification.evidence",
                "needs": ["review", "accessibility"],
                "approval": True,
            },
        ]
    },
    "bugfix": {
        "steps": [
            {"id": "reproduce", "capability": "debugging.systematic"},
            {"id": "fix", "capability": "implementation.change", "needs": ["reproduce"]},
            {"id": "verify", "capability": "verification.evidence", "needs": ["fix"], "verified": True},
        ]
    },
    "refactor": {
        "steps": [
            {"id": "baseline", "capability": "refactoring.differential"},
            {"id": "change", "capability": "implementation.change", "needs": ["baseline"]},
            {"id": "verify", "capability": "verification.evidence", "needs": ["change"], "verified": True},
            {"id": "review", "capability": "review.diff", "needs": ["verify"]},
        ]
    },
    "feature": {
        "steps": [
            {"id": "plan", "capability": "planning.slices"},
            {"id": "implement", "capability": "implementation.change", "needs": ["plan"]},
            {"id": "verify", "capability": "verification.evidence", "needs": ["implement"], "verified": True},
            {"id": "review", "capability": "review.diff", "needs": ["verify"]},
        ]
    },
    "design-sprint": {
        "steps": [
            {"id": "brief", "capability": "design.create"},
            {"id": "tokens", "capability": "design.tokens", "needs": ["brief"]},
            {"id": "prototype", "capability": "design.prototype", "needs": ["tokens"]},
            {
                "id": "audit",
                "capability": "design.layout-responsive",
                "needs": ["prototype"],
                "verified": True,
            },
            {"id": "signoff", "capability": "design.review", "needs": ["audit"], "approval": True},
        ]
    },
    "assurance": {
        "steps": [
            {"id": "discover", "capability": "requirements.acceptance"},
            {"id": "challenge", "capability": "review.diff", "needs": ["discover"]},
            {"id": "review", "capability": "governance.policy", "needs": ["challenge"], "approval": True},
            {"id": "author", "capability": "implementation.change", "needs": ["review"]},
            {"id": "verify", "capability": "verification.evidence", "needs": ["author"], "verified": True},
        ]
    },
    "research": {
        "steps": [
            {"id": "gather", "capability": "research.sources"},
            {"id": "synthesize", "capability": "discovery.problem", "needs": ["gather"]},
            {"id": "check_sources", "capability": "review.diff", "needs": ["synthesize"]},
        ]
    },
    "trivial-docs": {
        "steps": [
            {"id": "inspect", "capability": "docs.guide"},
            {"id": "change", "capability": "implementation.change", "needs": ["inspect"]},
            {"id": "validate", "capability": "review.diff", "needs": ["change"]},
        ]
    },
    "migration": {
        "steps": [
            {"id": "schema_spec", "capability": "requirements.acceptance"},
            {
                "id": "rollback_plan",
                "capability": "architecture.decision",
                "needs": ["schema_spec"],
                "approval": True,
            },
            {"id": "migrate", "capability": "implementation.change", "needs": ["rollback_plan"]},
            {"id": "drill_rollback", "capability": "testing.strategy", "needs": ["migrate"]},
            {
                "id": "verify",
                "capability": "verification.evidence",
                "needs": ["drill_rollback"],
                "verified": True,
            },
            {"id": "review", "capability": "review.diff", "needs": ["verify"]},
        ]
    },
    "release": {
        "steps": [
            {"id": "readiness", "capability": "verification.evidence", "verified": True},
            {"id": "rollback_check", "capability": "architecture.decision", "needs": ["readiness"]},
            {
                "id": "operator_approval",
                "capability": "delivery.release",
                "needs": ["rollback_check"],
                "approval": True,
            },
            {"id": "post_verify", "capability": "review.diff", "needs": ["operator_approval"]},
        ]
    },
    "incident": {
        "steps": [
            {"id": "triage", "capability": "operations.incident"},
            {"id": "mitigate", "capability": "debugging.systematic", "needs": ["triage"]},
            {
                "id": "operator_decision",
                "capability": "governance.policy",
                "needs": ["mitigate"],
                "approval": True,
            },
            {
                "id": "verify",
                "capability": "verification.evidence",
                "needs": ["operator_decision"],
                "verified": True,
            },
            {"id": "postmortem", "capability": "learning.retrospective", "needs": ["verify"]},
            {"id": "regression", "capability": "learning.regression", "needs": ["postmortem"]},
        ]
    },
}


def _identifier(value: str) -> bool:
    return isinstance(value, str) and bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,99}", value))


def _read_workflow_config(root: Path) -> dict:
    from .storage import external_config_file, is_external_runtime, merge_configs_monotone

    path = root / "indraloom.toml"
    repo_data = tomllib.loads(path.read_text(encoding="utf-8")) if path.is_file() else None
    ext_path = external_config_file(root)
    ext_data = None
    if ext_path.is_file() and (is_external_runtime(root) or repo_data is None):
        if ext_path.is_symlink():
            raise ValueError(f"Refusing symlink external config: {ext_path}")
        ext_data = tomllib.loads(ext_path.read_text(encoding="utf-8"))
    if repo_data is None and ext_data is None:
        return {}
    return merge_configs_monotone(repo_data, ext_data)


def _load(root: Path, name: str) -> dict:
    config = _read_workflow_config(root)
    workflows = config.get("workflows", {})
    if not isinstance(workflows, dict):
        raise ValueError("workflows must be a table")
    spec = workflows.get(name, BUILTINS.get(name))
    if spec is None:
        raise ValueError(f"Unknown workflow: {name}")
    steps = spec.get("steps") if isinstance(spec, dict) else None
    if not isinstance(steps, list) or not steps:
        raise ValueError(f"{name}: expected a nonempty steps array")

    by_id = {}
    for item in steps:
        if not isinstance(item, dict) or item.keys() - {"id", "capability", "needs", "approval", "verified"}:
            raise ValueError(f"{name}: invalid step fields")
        key = item.get("id")
        if not _identifier(key) or key in by_id:
            raise ValueError(f"{name}: invalid or duplicate step id {key!r}")
        cap = item.get("capability")
        needs = item.get("needs", [])
        approval = item.get("approval", False)
        if not isinstance(cap, str) or not cap.strip() or not isinstance(approval, bool):
            raise ValueError(f"{key}: expected a capability string and boolean approval")
        if not isinstance(needs, list) or not all(map(_identifier, needs)) or len(set(needs)) != len(needs):
            raise ValueError(f"{key}: needs must list distinct step IDs")
        verified = item.get("verified", False)
        if type(verified) is not bool:
            raise ValueError("verified must be boolean")
        by_id[key] = dict(id=key, capability=cap, needs=needs, approval=approval, verified=verified)

    graph = {key: step["needs"] for key, step in by_id.items()}
    for key, needs in graph.items():
        unknown = set(needs) - graph.keys()
        if unknown:
            raise ValueError(f"{key}: unknown dependencies {sorted(unknown)}")
    return {key: by_id[key] for key in TopologicalSorter(graph).static_order()}


@contextmanager
def _locked(directory: Path):
    for folder in (directory.parent.parent, directory.parent, directory):
        if folder.is_symlink():
            raise ValueError(f"Workflow state directory cannot be a symlink: {folder}")
        folder.mkdir(exist_ok=True)
    lock = directory / ".lock"
    if lock.is_symlink():
        raise ValueError("Invalid workflow lock")
    with lock.open("a+b") as stream:
        if os.name == "nt":
            import msvcrt

            stream.seek(0)
            msvcrt.locking(stream.fileno(), msvcrt.LK_LOCK, 1)
        else:
            import fcntl

            fcntl.flock(stream.fileno(), fcntl.LOCK_EX)
        yield


def _save(path: Path, data: dict) -> None:
    stream = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
    tmp = Path(stream.name)
    try:
        with stream:
            stream.write(json.dumps(data, indent=2).encode())
            stream.flush()
            os.fsync(stream.fileno())
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)


def _digest(root: Path, artifact: str, *, task_id: str | None = None) -> str:
    from .storage import ExternalArtifactStore, is_store_ref

    if is_store_ref(artifact):
        _, meta = ExternalArtifactStore(root).resolve(artifact, expected_task_id=task_id)
        return str(meta["sha256"])
    if not isinstance(artifact, str) or not artifact or Path(artifact).anchor or ".." in Path(artifact).parts:
        raise ValueError("Expected a project-relative artifact file")
    path = (root / artifact).resolve(strict=True)
    if not path.is_relative_to(root) or path.is_relative_to(root / ".indraloom/state") or not path.is_file():
        raise ValueError("Artifact must be a project file outside .indraloom/state")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _restore(root: Path, path: Path, steps: dict, *, task_id: str | None = None) -> tuple[dict, list]:
    state = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(state, dict) or state.get("steps") != steps:
        raise ValueError("Workflow definition changed or state invalid; reset to start over")
    records = state.get("completed")
    if not isinstance(records, dict) or records.keys() - steps.keys():
        raise ValueError("Invalid workflow checkpoints; reset to start over")
    valid = {}
    stale = []
    for key, item in steps.items():
        if key not in records:
            continue
        record = records[key]
        if not isinstance(record, dict) or record.get("approved") is not item["approval"]:
            raise ValueError(f"Invalid checkpoint for {key}; reset to start over")
        if all(dep in valid for dep in item["needs"]):
            try:
                if item["verified"]:
                    require_pass(root, record["artifact"], task_id=task_id)
                if _digest(root, record.get("artifact"), task_id=task_id) == record.get("sha256"):
                    valid[key] = record
                    continue
            except (ValueError, OSError, RuntimeError, KeyError, TypeError):
                # Missing, inaccessible or unsafe artifacts invalidate their checkpoints.
                pass
        stale.append(key)
    return valid, stale


def workflow(
    root: Path,
    action: str,
    name: str,
    step: str = "",
    artifact: str = "",
    approve: bool = False,
    *,
    task_id: str | None = None,
) -> dict:
    """Apply a single transition and report current work in topological order."""
    return _run(root, action, name, step, artifact, approve, preview=False, task_id=task_id)


def workflow_preview(root: Path, name: str, *, task_id: str | None = None) -> dict:
    """Read a snapshot without taking a lock or persisting invalidations."""
    return _run(root, "status", name, "", "", False, preview=True, task_id=task_id)


def list_workflows(root: Path) -> list[dict]:
    """List built-in and custom workflow definitions without mutating state."""
    root = root.resolve()
    config = _read_workflow_config(root)
    custom = config.get("workflows", {})
    if not isinstance(custom, dict):
        raise ValueError("workflows must be a table")
    names = sorted(set(BUILTINS) | set(custom))
    rows = []
    for name in names:
        steps = _load(root, name)
        rows.append(
            {
                "name": name,
                "source": "custom" if name in custom else "builtin",
                "steps": list(steps),
            }
        )
    return rows


def _run(root, action, name, step, artifact, approve, *, preview, task_id: str | None = None):
    from .storage import resolve_write_target, runtime_subdir

    if action not in ("start", "status", "complete", "next", "reset") or not _identifier(name):
        raise ValueError("Invalid workflow action or name")
    if not isinstance(approve, bool) or (action != "complete" and (step or artifact or approve)):
        raise ValueError("Step, artifact and boolean approval apply only to complete")
    root = root.resolve()
    read_only = bool(preview or action in ("status", "next"))
    if task_id is not None:
        if not _identifier(task_id):
            raise ValueError(f"Invalid task_id: {task_id!r}")
        rel_state = f"task_workflows/{task_id}__{name}.json"
    else:
        rel_state = f"workflows/{name}.json"
    if read_only:
        state_dir = runtime_subdir(root, "state", create=False)
        path = state_dir / rel_state
    else:
        path = resolve_write_target(root, category="state", rel_path=rel_state, write_class="internal")
        runtime_subdir(root, "state", create=True)
    try:
        with nullcontext() if read_only else _locked(path.parent):
            if read_only and path.parent.exists() and path.parent.resolve() != path.parent:
                raise ValueError("Invalid workflow state directory")
            steps = _load(root, name)
            if path.is_symlink():
                raise ValueError("Workflow state cannot be a symlink")
            if action == "reset":
                path.unlink(missing_ok=True)
            started = path.exists()
            done, stale = _restore(root, path, steps, task_id=task_id) if started else ({}, [])
            if not read_only and (stale or (action == "start" and not started)):
                _save(path, {"steps": steps, "completed": done})
            started = started or action == "start"

            def ready(key):
                return key not in done and all(dep in done for dep in steps[key]["needs"])

            if action == "complete":
                if not started:
                    raise ValueError("Start the workflow before completing steps")
                if not _identifier(step) or step not in steps or not ready(step):
                    raise ValueError(f"Unknown or unavailable workflow step: {step}")
                if approve != steps[step]["approval"]:
                    raise ValueError(f"{step}: approval {'required' if not approve else 'not requested'}")
                sha = _digest(root, artifact, task_id=task_id)
                if steps[step]["verified"]:
                    require_pass(root, artifact, task_id=task_id)
                done[step] = dict(artifact=artifact, sha256=sha, approved=approve)
                _save(path, {"steps": steps, "completed": done})
            available = [key for key in steps if ready(key)]
            status = "not_started" if not started else "active" if available else "complete"
            return dict(
                name=name,
                status=status,
                steps=list(steps.values()),
                completed=done,
                stale=stale,
                ready=available,
                next=available[0] if available else None,
            )
    except (OSError, RuntimeError) as exc:
        raise ValueError(f"Workflow {name}: {exc}") from exc
