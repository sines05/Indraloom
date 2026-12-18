"""Immutable VerificationContext and diff-scope resolution for a single decision path."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess

from ..config import load as load_config
from .analyze import Analyzer, PythonASTAnalyzer

CONTEXT_SCHEMA = "indraloom.assurance.context/v1"
PROFILES = ("portable", "project", "release")
VALID_DIFF_STATUSES = ("known", "empty", "unknown")
VALID_DIFF_SOURCES = (
    "git_base",
    "git_working_tree",
    "git_index",
    "git_push_range",
    "explicit_override",
    "non_git_snapshot",
    "unknown",
)


def _canon_digest(obj: object) -> str:
    return hashlib.sha256(
        json.dumps(obj, sort_keys=True, allow_nan=False, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _git_head_sha(root: Path) -> str | None:
    if not (root / ".git").exists():
        return None
    try:
        res = subprocess.run(
            ["git", "rev-parse", "--verify", "HEAD"],
            cwd=root,
            capture_output=True,
            timeout=10,
        )
        if res.returncode == 0:
            out = res.stdout.decode(errors="replace").strip()
            return out or None
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def _is_ignored_runtime_rel(rel: str) -> bool:
    parts = Path(rel).parts
    if any(
        p
        in {
            "__pycache__",
            ".ruff_cache",
            ".pytest_cache",
            ".mypy_cache",
            ".hypothesis",
            ".lake",
            ".git",
        }
        for p in parts
    ):
        return True
    if len(parts) > 1 and parts[0] in {
        ".venv",
        "node_modules",
        "dist",
        "build",
        ".tox",
        ".nox",
        ".cache",
    }:
        return True
    name = parts[-1] if parts else rel
    if name in (".lifecycle.lock", ".coverage") or name.endswith((".pyc", ".pyo")):
        return True
    if (
        len(parts) >= 2
        and parts[0] == ".indraloom"
        and parts[1]
        in {
            "runs",
            "bench",
            "state",
            "lab",
            "attestations",
            "formal_lean_build",
        }
    ):
        return True
    return parts == (".indraloom",)


def _snapshot_project_files(inputs_map: dict[str, str]) -> list[str]:
    return sorted(rel for rel in inputs_map if not _is_ignored_runtime_rel(rel))


def extract_tool_requirements(config: dict) -> list[str]:
    """Collect explicit external tool / optional extra requirements from config checks."""
    reqs: set[str] = set()
    for check in config.get("checks", {}).values():
        for req in check.get("requires", []):
            reqs.add(str(req))
        kind = str(check.get("kind", ""))
        if kind in ("lean", "tlc", "z3", "browser", "journey", "python_mutation", "hypothesis"):
            reqs.add(kind)
    return sorted(reqs)


def resolve_diff_and_risk_scope(
    root: Path,
    *,
    base: str | None = None,
    changed_override: list[str] | None = None,
    diff_source: str | None = None,
    inputs_map: dict[str, str] | None = None,
) -> dict:
    """Resolve check-selection changes separately from risk-assessment file scope.

    Crucially, missing `--base` NEVER masquerades as "no changes":
    check selection stays `"full"`, while risk assessment inspects the full project snapshot
    (plus any uncommitted/untracked working-tree changes) so full scope is monotonically >= selected.
    """
    from ..core import _inputs, changes

    root_res = Path(root).resolve()
    if inputs_map is None:
        inputs_map = dict(_inputs(root_res))
    has_git = (root_res / ".git").exists()
    head_sha = _git_head_sha(root_res)
    fallback_reasons: list[str] = []

    if diff_source is not None and diff_source not in VALID_DIFF_SOURCES:
        raise ValueError(f"Unsupported diff_source: {diff_source!r}")

    if changed_override is not None:
        selection_changed = sorted(set(changed_override))
        risk_files = list(selection_changed)
        diff_status = "known" if selection_changed else "empty"
        resolved_source = diff_source or "explicit_override"
    elif base is not None:
        selection_changed = [p for p in changes(root_res, base) if not _is_ignored_runtime_rel(p)]
        risk_files = list(selection_changed)
        diff_status = "known" if selection_changed else "empty"
        resolved_source = diff_source or "git_base"
    else:
        selection_changed = []
        snapshot_files = _snapshot_project_files(inputs_map)
        uncommitted: list[str] = []
        if has_git and head_sha is not None:
            try:
                uncommitted = [p for p in changes(root_res, "HEAD") if not _is_ignored_runtime_rel(p)]
            except ValueError:
                uncommitted = []
        risk_files = sorted(set(snapshot_files) | set(uncommitted))
        diff_status = "unknown"
        if has_git:
            resolved_source = diff_source or "unknown"
            fallback_reasons.append("missing_base_full_snapshot_assessment")
        else:
            resolved_source = diff_source or "non_git_snapshot"
            fallback_reasons.append("non_git_full_snapshot_assessment")

    return {
        "has_git": has_git,
        "head_sha": head_sha,
        "selection_changed": selection_changed,
        "risk_files": risk_files,
        "diff_status": diff_status,
        "diff_source": resolved_source,
        "fallback_reasons": fallback_reasons,
    }


def build_verification_context(
    root: Path,
    *,
    base: str | None = None,
    target: str | None = None,
    changed_override: list[str] | None = None,
    task: str = "",
    profile: str = "project",
    diff_source: str | None = None,
    config: dict | None = None,
    inputs_map: dict[str, str] | None = None,
    bounds: dict | None = None,
    seed_policy: dict | None = None,
    analyzer: Analyzer | None = None,
    affected: list[str] | None = None,
    uncertain_graph: bool | None = None,
) -> dict:
    """Build deterministic, path-independent VerificationContext pinning subject, policy, and scope."""
    from ..core import _inputs
    from ..storage import external_config_file
    from .assess import POLICY_RULES_VERSION

    if profile not in PROFILES:
        raise ValueError(f"Expected profile in {PROFILES}, got {profile!r}")
    if not isinstance(task, str):
        raise ValueError("task must be a string")

    root_res = Path(root).resolve()
    if inputs_map is None:
        inputs_map = dict(_inputs(root_res))
    subject_digest = _canon_digest(inputs_map)

    if config is None and (
        (root_res / "indraloom.toml").is_file() or external_config_file(root_res).is_file()
    ):
        config = load_config(root_res)
    policy_digest = _canon_digest(config) if config is not None else None
    ass_cfg = config.get("assurance") if isinstance(config, dict) else None
    approvals_digest = ass_cfg.get("approvals_digest") if isinstance(ass_cfg, dict) else None

    scope_info = resolve_diff_and_risk_scope(
        root_res,
        base=base,
        changed_override=changed_override,
        diff_source=diff_source,
        inputs_map=inputs_map,
    )

    if affected is None:
        affected_list = list(scope_info["risk_files"])
    else:
        affected_list = sorted(set(affected))

    active_analyzer = analyzer or PythonASTAnalyzer()
    analyzer_version = str(getattr(active_analyzer, "version", "2.0.0"))
    tool_requirements = extract_tool_requirements(config) if isinstance(config, dict) else []
    target_ref = (
        target
        if target is not None
        else (scope_info["head_sha"] or f"snapshot:{subject_digest[:16]}")
        if (base is not None or changed_override is not None)
        else f"snapshot:{subject_digest[:16]}"
    )

    context_core = {
        "schema": CONTEXT_SCHEMA,
        "subject": subject_digest,
        "policy": policy_digest,
        "base": base,
        "target": target_ref,
        "diff_source": scope_info["diff_source"],
        "diff_status": scope_info["diff_status"],
        "selection_changed": scope_info["selection_changed"],
        "risk_files": scope_info["risk_files"],
        "affected": affected_list,
        "uncertain_graph": bool(uncertain_graph) if uncertain_graph is not None else False,
        "task": task,
        "profile": profile,
        "approvals_digest": approvals_digest,
        "rule_version": POLICY_RULES_VERSION,
        "analyzer_version": analyzer_version,
        "tool_requirements": tool_requirements,
        "bounds": dict(bounds or {}),
        "seed_policy": dict(seed_policy or {}),
        "fallback_reasons": list(scope_info["fallback_reasons"]),
    }
    context_digest = _canon_digest(context_core)
    return {
        **context_core,
        "context_digest": context_digest,
    }


def verify_compiled_plan(
    root: Path,
    compiled_plan: dict,
    *,
    base: str | None = None,
    changed_override: list[str] | None = None,
    task: str | None = None,
    profile: str | None = None,
    task_id: str | None = None,
) -> dict:
    """Recompute trusted compiled assurance plan from source and reject stale/tampered plans."""
    from .compiler import compile_assurance_plan

    if not isinstance(compiled_plan, dict):
        raise ValueError("compiled_plan must be a JSON object")
    expected_task = compiled_plan.get("task", "") if task is None else task
    expected_profile = compiled_plan.get("profile", "project") if profile is None else profile
    fresh = compile_assurance_plan(
        root,
        base=base,
        changed=changed_override,
        task=str(expected_task),
        task_id=task_id,
        profile=str(expected_profile),
        # Ad-hoc models may add actions. Exclusions must come from the pinned manifest.
        action_model=(compiled_plan.get("interaction_inputs") or {}).get("action_model"),
    )
    if compiled_plan.get("digest") != fresh["digest"]:
        raise ValueError("Compiled plan digest mismatch against recomputed context")
    if compiled_plan.get("context_digest") != fresh.get("context_digest"):
        raise ValueError("Compiled plan context_digest mismatch against current repo snapshot/policy")
    if compiled_plan.get("scope") != fresh.get("scope"):
        raise ValueError("Compiled plan scope mismatch")
    if compiled_plan.get("obligations") != fresh.get("obligations"):
        raise ValueError("Compiled plan obligations differ from trusted policy")
    if compiled_plan.get("discovered_invariants") != fresh.get("discovered_invariants"):
        raise ValueError("Compiled plan discovered invariants differ from trusted task state")
    return fresh
