"""Anti-laziness hook runner and universal Coding Agent integration generator."""

from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
from typing import Any

from .core import _runs, git_repo_state, plan, require_pass, run


_HOSTS = (
    "claude-code",
    "cursor",
    "codex",
    "gemini-cli",
    "opencode",
    "prime-agent",
    "antigravity",
    "git-hooks",
    "github-actions",
)


def _exe_parts() -> tuple[str, list[str]]:
    local_exe = Path(sys.executable).parent / "indraloom"
    if local_exe.is_file():
        return str(local_exe), []
    found = shutil.which("indraloom")
    if found:
        return found, []
    return sys.executable, ["-m", "indraloom"]


def _cli_cmd(root: Path, *args: str) -> str:
    cmd, prefix = _exe_parts()
    return " ".join(shlex.quote(p) for p in [cmd, *prefix, "--root", str(root), *args])


def _has_git_head(root: Path) -> bool:
    if not (root / ".git").exists():
        return False
    try:
        res = subprocess.run(
            ["git", "rev-parse", "--verify", "HEAD"], cwd=root, capture_output=True, timeout=10
        )
        return res.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _extract_git_tree(root: Path, treeish: str, dest: Path) -> None:
    proc = subprocess.run(
        ["git", "archive", "--format=tar", treeish],
        cwd=root,
        capture_output=True,
        timeout=30,
    )
    if proc.returncode != 0:
        raise ValueError(proc.stderr.decode(errors="replace").strip() or f"git archive failed for {treeish}")
    dest_root = dest.resolve()
    extract_kw = {"filter": "data"} if sys.version_info >= (3, 12) else {}
    with tarfile.open(fileobj=io.BytesIO(proc.stdout), mode="r:*") as tf:
        for member in tf.getmembers():
            rel = Path(member.name)
            if rel.is_absolute() or ".." in rel.parts:
                raise ValueError(f"Unsafe archive member path: {member.name}")
            if member.isdev():
                raise ValueError(f"Unsupported device member in git archive: {member.name}")
            if member.islnk() or member.issym():
                link_target = (
                    (dest_root / rel.parent / member.linkname).resolve()
                    if member.issym()
                    else (dest_root / member.linkname).resolve()
                )
                if not link_target.is_relative_to(dest_root):
                    raise ValueError(f"Escaping symlink in git archive: {member.name}")
            target = (dest_root / rel).resolve()
            if not target.is_relative_to(dest_root) and target != dest_root:
                raise ValueError(f"Escaping archive path: {member.name}")
            tf.extract(member, dest_root, set_attrs=False, **extract_kw)


def _staged_changes(root: Path) -> list[str] | None:
    st = git_repo_state(root)
    if st["state"] == "has_head":
        base_tree = "HEAD"
    elif st["state"] == "unborn" and isinstance(st.get("empty_tree"), str):
        base_tree = str(st["empty_tree"])
    else:
        return None
    res = subprocess.run(
        [
            "git",
            "--no-optional-locks",
            "diff",
            "--cached",
            "--no-renames",
            "--name-only",
            "-z",
            base_tree,
            "--",
        ],
        cwd=root,
        capture_output=True,
        timeout=30,
    )
    if res.returncode != 0:
        raise ValueError(res.stderr.decode(errors="replace").strip() or "git diff --cached failed")
    return sorted({os.fsdecode(p) for p in res.stdout.split(b"\0") if p})


def _skill_text(fallback: str) -> str:
    packaged = Path(__file__).resolve().parent / "assets" / "skills" / "indraloom" / "SKILL.md"
    if packaged.is_file():
        return packaged.read_text(encoding="utf-8")
    repo_skill = Path(__file__).resolve().parents[2] / "integrations/skills/indraloom/SKILL.md"
    if repo_skill.is_file():
        return repo_skill.read_text(encoding="utf-8")
    return fallback


def _result_from_report(
    event: str, report: dict, *, reused: bool = False, verified_target: str | None = None
) -> dict:
    decision = report["decision"]
    status = decision["status"]
    out = {
        "event": event,
        "status": status,
        "action": "allow" if status == "pass" else "block",
        "completion_allowed": status == "pass",
        "reused": reused,
        "run": report["run"],
        "scope": report["plan"]["scope"],
        "failed": decision["failed"],
        "issues": decision["issues"],
        "summary": (
            f"{status.upper()} [{report['plan']['scope']}]"
            + (f"; failed: {', '.join(decision['failed'])}" if decision["failed"] else "")
            + (f"; issues: {decision['issues'][0]}" if decision["issues"] and not decision["failed"] else "")
        ),
    }
    if verified_target is not None:
        out["verified_target"] = verified_target
    if "assurance" in decision:
        out["assurance"] = decision["assurance"]
        out["unmet_obligations"] = decision["assurance"].get("unmet_obligations", [])
    return out


def _apply_external_cfg_if_needed(source_root: Path, snap: Path) -> bool:
    """If snap lacks indraloom.toml and source_root has an external config overlay, mirror it to snap."""
    if (snap / "indraloom.toml").is_file():
        return False
    from .storage import external_config_file

    src_ext = external_config_file(source_root)
    if not src_ext.is_file() or src_ext.is_symlink():
        return False
    dst_ext = external_config_file(snap)
    dst_ext.parent.mkdir(parents=True, exist_ok=True)
    dst_ext.write_bytes(src_ext.read_bytes())
    return True


def _cleanup_snap_storage(snap: Path) -> None:
    from .storage import worktree_storage_root

    shutil.rmtree(worktree_storage_root(snap), ignore_errors=True)


def _export_git_index_readonly(root: Path, snap: Path) -> str:
    """Export staged Git index cleanly to snap without running git write-tree on .git/objects."""
    stage_proc = subprocess.run(
        ["git", "--no-optional-locks", "ls-files", "--stage", "-z"],
        cwd=root,
        capture_output=True,
        timeout=15,
    )
    if stage_proc.returncode != 0:
        raise ValueError(stage_proc.stderr.decode(errors="replace").strip() or "git ls-files --stage failed")
    index_digest = hashlib.sha256(stage_proc.stdout).hexdigest()

    snap_resolved = snap.resolve()
    prefix = f"{snap_resolved}{os.sep}"
    co_proc = subprocess.run(
        ["git", "--no-optional-locks", "checkout-index", "--all", "--force", f"--prefix={prefix}"],
        cwd=root,
        capture_output=True,
        timeout=30,
    )
    if co_proc.returncode != 0:
        raise ValueError(co_proc.stderr.decode(errors="replace").strip() or "git checkout-index failed")
    # Verify no symlink in exported snapshot escapes snap_resolved
    for dirpath, dirnames, filenames in os.walk(snap_resolved):
        here = Path(dirpath)
        for name in [*dirnames, *filenames]:
            item = here / name
            if item.is_symlink():
                target = item.resolve()
                if not target.is_relative_to(snap_resolved):
                    raise ValueError(f"Escaping symlink in staged index: {item.relative_to(snap_resolved)}")
    return index_digest


def _classify_push_ref(ref_name: str | None) -> str:
    """Classify a Git target ref into 'wip', 'release', or 'branch' without forcing release gate on WIP."""
    if not ref_name:
        return "branch"
    low = ref_name.strip().lower()
    if low.startswith("refs/tags/") or low.startswith("refs/heads/release/") or low == "release":
        return "release"
    if any(
        low.startswith(pref)
        for pref in (
            "refs/heads/wip/",
            "refs/heads/feat/",
            "refs/heads/feature/",
            "refs/heads/dev/",
            "refs/heads/topic/",
            "wip/",
        )
    ):
        return "wip"
    return "branch"


def _parse_push_targets(
    root: Path,
    refs: list[Any] | None,
    target_refs: list[Any] | None,
) -> list[tuple[str, str | None]]:
    """Resolve pushed ref specs/tuples into deduplicated (commit_oid, remote_ref_name) pairs."""
    pairs: list[tuple[str, str | None]] = []
    raw_items: list[Any] = []
    if target_refs:
        raw_items.extend(target_refs)
    if refs:
        if (
            target_refs
            and len(refs) == len(target_refs)
            and all(isinstance(r, str) for r in refs)
            and all(isinstance(t, str) for t in target_refs)
        ):
            raw_items = list(zip(refs, target_refs))
        elif not target_refs:
            raw_items.extend(refs)
    if not raw_items:
        raw_items = ["HEAD"]

    seen: set[tuple[str, str | None]] = set()
    for item in raw_items:
        remote_ref: str | None = None
        if isinstance(item, (tuple, list)):
            if len(item) == 4:
                # Git pre-push tuple: (local_ref, local_oid, remote_ref, remote_oid)
                ref_spec = str(item[1])
                remote_ref = str(item[2])
            elif len(item) == 2:
                a, b = str(item[0]), str(item[1])
                if a.startswith("refs/"):
                    remote_ref, ref_spec = a, b
                else:
                    ref_spec, remote_ref = a, b
            else:
                raise ValueError(f"Unsupported pre-push ref tuple: {item!r}")
        elif isinstance(item, dict):
            ref_spec = str(item.get("local_oid") or item.get("ref") or item.get("oid") or "").strip()
            remote_raw = item.get("remote_ref")
            remote_ref = str(remote_raw) if remote_raw else None
            if not ref_spec:
                raise ValueError(f"Unsupported pre-push ref object: {item!r}")
        else:
            ref_spec = str(item)
        if set(ref_spec) == {"0"}:
            continue
        res = subprocess.run(
            [
                "git",
                "--no-optional-locks",
                "rev-parse",
                "--verify",
                "--end-of-options",
                f"{ref_spec}^{{commit}}",
            ],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=15,
        )
        if res.returncode != 0:
            raise ValueError(res.stderr.strip() or f"Invalid commit ref: {ref_spec}")
        oid = res.stdout.strip()
        key = (oid, remote_ref)
        if key not in seen:
            seen.add(key)
            pairs.append(key)
    return pairs


def hook_run(
    root: Path,
    event: str,
    *,
    refs: list[Any] | None = None,
    target_refs: list[Any] | None = None,
    task_id: str | None = None,
    actor: str | None = None,
) -> dict:
    """Execute unified SDLC completion & verification gate for stop, pre-commit, or pre-push hooks."""
    if event not in ("stop", "pre-commit", "pre-push"):
        raise ValueError(f"Unsupported hook event: {event!r}")
    root = root.resolve()

    if event == "pre-commit" and (root / ".git").exists():
        cached = subprocess.run(
            ["git", "--no-optional-locks", "ls-files", "--cached", "-z"],
            cwd=root,
            capture_output=True,
            timeout=15,
        )
        if cached.returncode != 0 or not [p for p in cached.stdout.split(b"\0") if p]:
            return {
                "event": event,
                "status": "inconclusive",
                "action": "block",
                "completion_allowed": False,
                "reused": False,
                "failed": [],
                "issues": ["Empty Git index"],
                "summary": "Empty Git index; cannot verify staged snapshot",
            }
        staged_diff = _staged_changes(root)
        with TemporaryDirectory(prefix="indraloom-staged-") as tmp:
            snap = Path(tmp)
            index_digest = _export_git_index_readonly(root, snap)
            mirrored = _apply_external_cfg_if_needed(root, snap)
            try:
                if not (snap / "indraloom.toml").is_file() and not mirrored:
                    return {
                        "event": event,
                        "status": "inconclusive",
                        "action": "block",
                        "completion_allowed": False,
                        "reused": False,
                        "verified_target": f"index:{index_digest[:12]}",
                        "failed": [],
                        "issues": ["Missing indraloom.toml in staged index"],
                        "summary": "Missing indraloom.toml in staged index",
                    }
                report = run(
                    snap,
                    base="HEAD" if (_has_git_head(root) and staged_diff is not None) else None,
                    changed_override=staged_diff,
                )
                return _result_from_report(event, report, verified_target=f"index:{index_digest[:12]}")
            finally:
                if mirrored:
                    _cleanup_snap_storage(snap)

    if event == "pre-push" and (root / ".git").exists() and _has_git_head(root):
        push_targets = _parse_push_targets(root, refs, target_refs)
        if not push_targets:
            return {
                "event": event,
                "status": "pass",
                "action": "allow",
                "completion_allowed": True,
                "reused": False,
                "failed": [],
                "issues": [],
                "ref_results": [],
                "summary": "Deletion push; no commit contents to verify",
            }
        last_verdict = None
        ref_results: list[dict[str, Any]] = []
        for oid, remote_ref in push_targets:
            ref_kind = _classify_push_ref(remote_ref)
            with TemporaryDirectory(prefix="indraloom-push-") as tmp:
                snap = Path(tmp)
                _extract_git_tree(root, oid, snap)
                mirrored = _apply_external_cfg_if_needed(root, snap)
                try:
                    if not (snap / "indraloom.toml").is_file() and not mirrored:
                        return {
                            "event": event,
                            "status": "inconclusive",
                            "action": "block",
                            "completion_allowed": False,
                            "reused": False,
                            "verified_target": f"commit:{oid[:12]}",
                            "failed": [],
                            "issues": [f"Missing indraloom.toml in commit {oid[:12]}"],
                            "summary": f"Missing indraloom.toml in commit {oid[:12]}",
                        }
                    # Evaluate pushed ref against policy; never force release profile on WIP/branch pushes
                    report = run(snap, profile="project")
                    verdict = _result_from_report(event, report, verified_target=f"commit:{oid[:12]}")
                    verdict["ref"] = remote_ref
                    verdict["ref_policy"] = ref_kind
                    ref_results.append(
                        {
                            "ref": remote_ref,
                            "oid": oid,
                            "ref_policy": ref_kind,
                            "status": verdict["status"],
                        }
                    )
                    last_verdict = verdict
                    if verdict["status"] != "pass":
                        verdict["ref_results"] = ref_results
                        return verdict
                finally:
                    if mirrored:
                        _cleanup_snap_storage(snap)
        assert last_verdict is not None
        last_verdict["ref_results"] = ref_results
        return last_verdict

    if event == "stop":
        from .completion import evaluate_completion
        from .storage import active_enforcement_mode
        from .tasks import list_tasks, load_task

        enf_mode = active_enforcement_mode(root)
        existing_tasks = list_tasks(root)
        active_tasks = list_tasks(root, active_only=True)

        if task_id is None and enf_mode in ("local-enforce", "team-enforce"):
            if not active_tasks:
                return {
                    "event": event,
                    "status": "inconclusive",
                    "action": "block",
                    "awaiting_user": False,
                    "completion_allowed": False,
                    "exit_code": 2,
                    "can_end_turn": False,
                    "reused": False,
                    "failed": [],
                    "issues": ["No active SDLC task exists for current worktree/session"],
                    "missing": ["active_task"],
                    "next": ['indraloom task start --intent "..."'],
                    "summary": "No active task in enforce mode; start a task before claiming completion",
                }
            if len(active_tasks) == 1 and actor is not None and active_tasks[0].get("actor") != actor:
                return {
                    "event": event,
                    "status": "inconclusive",
                    "action": "block",
                    "awaiting_user": False,
                    "completion_allowed": False,
                    "exit_code": 2,
                    "can_end_turn": False,
                    "reused": False,
                    "failed": [],
                    "issues": [f"Active task {active_tasks[0]['task_id']!r} belongs to another actor"],
                    "missing": ["active_task"],
                    "next": ['indraloom task start --intent "..."'],
                    "summary": "Will not auto-bind task owned by another actor",
                }

        if task_id is not None or active_tasks or existing_tasks:
            ev = evaluate_completion(root, task_id=task_id)
            task_obj = None
            if ev.get("task_id"):
                try:
                    task_obj = load_task(root, str(ev["task_id"]))
                except ValueError:
                    task_obj = None

            if ev["completion"] == "pending_user":
                return {
                    "event": event,
                    "status": "inconclusive",
                    "action": "allow",
                    "awaiting_user": True,
                    "completion_allowed": False,
                    "can_end_turn": True,
                    "exit_code": 2,
                    "completion": "pending_user",
                    "workflow_status": ev["workflow_status"],
                    "task_id": ev.get("task_id"),
                    "reused": False,
                    "failed": [],
                    "issues": ev["reasons"],
                    "missing": ev["missing"],
                    "next": ev["next"],
                    "summary": "Awaiting user decision; turn may end to ask user, task is NOT complete",
                }
            if ev["completion"] == "granted":
                return {
                    "event": event,
                    "status": "pass",
                    "action": "allow",
                    "awaiting_user": False,
                    "completion_allowed": True,
                    "can_end_turn": True,
                    "exit_code": 0,
                    "completion": "granted",
                    "workflow_status": ev["workflow_status"],
                    "task_id": ev.get("task_id"),
                    "reused": bool(ev.get("receipt_ref")),
                    "failed": [],
                    "issues": [],
                    "missing": [],
                    "next": [],
                    "summary": f"Task {ev.get('task_id')} completion granted",
                }

            # Allow clean turn end (completion_allowed=False, can_end_turn=True) for blocked-on-human, handoff, cancelled, read_only
            is_clean_non_complete = bool(
                (task_obj and task_obj.get("status") in ("awaiting_user", "blocked", "cancelled", "paused"))
                or (
                    task_obj
                    and task_obj.get("risk") == "read_only"
                    and task_obj.get("route", {}).get("deliverable") == "answer_only"
                )
                or ev.get("workflow_status") in ("awaiting_user", "cancelled", "handoff", "read_only")
            )
            if is_clean_non_complete:
                return {
                    "event": event,
                    "status": ev["status"],
                    "action": "allow",
                    "awaiting_user": ev.get("workflow_status") == "awaiting_user",
                    "completion_allowed": False,
                    "can_end_turn": True,
                    "exit_code": ev["exit_code"],
                    "completion": ev["completion"],
                    "workflow_status": ev["workflow_status"],
                    "task_id": ev.get("task_id"),
                    "reused": False,
                    "failed": [],
                    "issues": ev["reasons"],
                    "missing": ev["missing"],
                    "next": ev["next"],
                    "summary": f"Turn may end cleanly ({ev['workflow_status']}); task is NOT complete",
                }

            return {
                "event": event,
                "status": ev["status"],
                "action": "block",
                "awaiting_user": False,
                "completion_allowed": False,
                "can_end_turn": False,
                "exit_code": ev["exit_code"],
                "completion": ev["completion"],
                "workflow_status": ev["workflow_status"],
                "task_id": ev.get("task_id"),
                "reused": False,
                "failed": [
                    r.removeprefix("failed_checks:") for r in ev["reasons"] if r.startswith("failed_checks:")
                ],
                "issues": ev["reasons"],
                "missing": ev["missing"],
                "next": ev["next"],
                "summary": f"Completion blocked ({ev['workflow_status']}); "
                + ("; ".join(ev["reasons"][:2]) or "incomplete stages"),
            }

    from .storage import external_config_file

    if not (root / "indraloom.toml").is_file() and not external_config_file(root).is_file():
        return {
            "event": event,
            "status": "inconclusive",
            "action": "block",
            "completion_allowed": False,
            "reused": False,
            "failed": [],
            "issues": ["Missing indraloom.toml"],
            "summary": "Missing indraloom.toml; cannot verify completion",
        }

    if event == "stop":
        runs_dir = _runs(root)
        if runs_dir.is_dir():
            dirs = sorted(d for d in runs_dir.iterdir() if d.is_dir() and not d.is_symlink())
            if dirs:
                latest = dirs[-1]
                rel = f".indraloom/runs/{latest.name}/report.json"
                try:
                    require_pass(root, rel)
                    return {
                        "event": event,
                        "status": "pass",
                        "action": "allow",
                        "completion_allowed": True,
                        "reused": True,
                        "run": latest.name,
                        "scope": "full",
                        "failed": [],
                        "issues": [],
                        "summary": "Fresh full verification already passed",
                    }
                except (ValueError, OSError):
                    pass

    base = "HEAD" if event in ("stop", "pre-commit") and _has_git_head(root) else None
    report = run(root, base=base)
    return _result_from_report(event, report)


_ANTIGRAVITY_TERMINAL_REASONS = frozenset(
    {
        "USER_CANCELED",
        "ERROR",
        "MAX_INVOCATIONS",
        "MAX_FORCED_INVOCATIONS",
        "MAX_TOKEN_BUDGET_EXCEEDED",
        "TERMINAL_CUSTOM_HOOK",
    }
)


def hook_stop_antigravity(
    root: Path,
    payload: dict | None = None,
    *,
    max_continuations: int = 2,
    task_id: str | None = None,
) -> dict:
    """Evaluate Stop gate and format response for Antigravity hooks.json."""
    data = payload if isinstance(payload, dict) else {}
    termination_reason = str(data.get("terminationReason") or "")
    if termination_reason in _ANTIGRAVITY_TERMINAL_REASONS:
        return {"decision": "allow"}

    try:
        execution_num = int(data.get("executionNum", 0))
    except (TypeError, ValueError):
        execution_num = 0
    if max_continuations < 1 or execution_num >= max_continuations:
        return {"decision": "allow", "completion_allowed": False, "max_continuations_reached": True}

    try:
        res = hook_run(root, "stop", task_id=task_id)
    except (ValueError, OSError) as exc:
        return {
            "decision": "continue",
            "reason": (
                f"Indraloom verification gate failed to load policy/manifest ({exc}). "
                "Keep indraloom.toml at version = 2 with mode = 'enforce', define real [[checks]], "
                "bind all required obligations in assurance/manifest.json, and run `indraloom verify`."
            ),
        }
    if res.get("awaiting_user") and res.get("action") == "allow":
        return {"decision": "allow", "completion_allowed": False, "awaiting_user": True}
    if res.get("action") == "allow" and not res.get("completion_allowed", True):
        return {"decision": "allow", "completion_allowed": False}
    if res["status"] == "pass" or res.get("action") == "allow":
        return {"decision": "allow"}

    parts = [f"Indraloom verification gate did not pass ({res['summary']})."]
    if res.get("failed"):
        parts.append("Failed checks: " + ", ".join(str(x) for x in res["failed"]) + ".")
    if res.get("issues"):
        parts.append("Issues: " + "; ".join(str(x) for x in res["issues"][:3]) + ".")
    if res.get("unmet_obligations"):
        parts.append("Unmet obligations: " + ", ".join(str(x) for x in res["unmet_obligations"]) + ".")
    parts.append(
        "Fix the underlying defects, configure concrete checks in indraloom.toml if needed, satisfy obligations, and re-run `indraloom verify` (or stop and report items requiring independent human approval)."
    )
    return {"decision": "continue", "reason": " ".join(parts)}


def _mcp_server_entry(root: Path) -> dict:
    cmd, prefix = _exe_parts()
    return {"command": cmd, "args": [*prefix, "--root", str(root), "mcp"]}


def _host_files(root: Path, host: str) -> list[dict]:
    mcp_entry = _mcp_server_entry(root)
    stop_cmd = _cli_cmd(root, "--json", "hook", "stop")

    if host == "claude-code":
        return [
            {
                "path": ".mcp.json",
                "kind": "json_merge",
                "data": {"mcpServers": {"indraloom": mcp_entry}},
            },
            {
                "path": ".claude/settings.json",
                "kind": "claude_hook",
                "data": {
                    "hooks": {
                        "Stop": [
                            {
                                "hooks": [
                                    {
                                        "type": "command",
                                        "command": stop_cmd,
                                    }
                                ]
                            }
                        ]
                    }
                },
            },
        ]
    if host == "cursor":
        return [
            {
                "path": ".cursor/mcp.json",
                "kind": "json_merge",
                "data": {"mcpServers": {"indraloom": mcp_entry}},
            },
            {
                "path": ".cursor/rules/indraloom.mdc",
                "kind": "text",
                "content": (
                    "---\ndescription: Indraloom dynamic lab and verification boundary\nalwaysApply: true\n---\n\n"
                    "Use Indraloom MCP (`inspect`, `doctor`, `suggest`, `plan`, `explain`) or CLI:\n"
                    "- Run `indraloom doctor` (or `indraloom setup --for-project --apply`) if optional libraries/browsers are missing.\n"
                    "- Run `indraloom suggest` to see relevant capabilities and checks.\n"
                    "- Use `indraloom lab ...` for fast dynamic checks while iterating.\n"
                    "- Never claim completion without a fresh passing `indraloom verify` report.\n"
                ),
            },
        ]
    if host == "codex":
        cmd, prefix = _exe_parts()
        args = [*prefix, "--root", str(root), "mcp"]
        return [
            {
                "path": ".codex/indraloom.toml",
                "kind": "text",
                "content": (
                    "# Merge into ~/.codex/config.toml\n"
                    "[mcp_servers.indraloom]\n"
                    f"command = {json.dumps(cmd)}\n"
                    f"args = {json.dumps(args)}\n"
                ),
            }
        ]
    if host == "gemini-cli":
        return [
            {
                "path": ".gemini/settings.json",
                "kind": "json_merge",
                "data": {"mcpServers": {"indraloom": mcp_entry}},
            }
        ]
    if host == "opencode":
        cmd, prefix = _exe_parts()
        return [
            {
                "path": "opencode.json",
                "kind": "json_merge",
                "data": {
                    "mcp": {
                        "indraloom": {
                            "type": "local",
                            "command": [cmd, *prefix, "--root", str(root), "mcp"],
                        }
                    }
                },
            }
        ]
    if host == "prime-agent":
        skill_text = _skill_text(
            "# Indraloom\nUse `indraloom suggest`, `indraloom lab`, and `indraloom verify`.\n"
        )
        return [
            {"path": ".agents/skills/indraloom/SKILL.md", "kind": "text", "content": skill_text},
            {
                "path": ".prime/indraloom-mcp.json",
                "kind": "json_merge",
                "data": {"mcpServers": {"indraloom": mcp_entry}},
            },
        ]
    if host == "antigravity":
        skill_text = _skill_text(
            "# Indraloom\nUse `indraloom doctor --deep`, `indraloom assess`, `indraloom lab`, and `indraloom verify`.\n"
        )
        antigravity_stop_cmd = _cli_cmd(root, "hook", "stop", "--format", "antigravity")
        exe, prefix = _exe_parts()
        cli_cmd = " ".join(shlex.quote(p) for p in [exe, *prefix])
        in_venv = sys.prefix != sys.base_prefix
        venv_bin = Path(sys.executable).parent
        path_note = (
            f'- Prepend `{venv_bin}` to `PATH` when running CLI checks so project-local `indraloom`, `lean`, `lake`, and `z3` resolve reliably (e.g. `PATH="{venv_bin}:$PATH" {cli_cmd} ...`).\n'
            if in_venv
            else ""
        )
        rule_text = (
            "---\n"
            "trigger: always_on\n"
            "description: Indraloom assurance, invariant engineering, dynamic lab, and fail-closed verification boundary.\n"
            "---\n\n"
            "# Indraloom Workspace Assurance Rule\n\n"
            "For any non-trivial engineering, financial/ledger, state-machine, concurrency, crash-recovery, idempotency, or UI task in this workspace:\n"
            + path_note
            + f'- Before designing or editing behavior, run `{cli_cmd} doctor --deep`, `{cli_cmd} assess --task "..."`, and `{cli_cmd} inspect` (and `{cli_cmd} assess --compile --task "..."` once `assurance/manifest.json` defines obligations).\n'
            "- State explicit invariants, assumptions, and threat boundaries; never stop at happy-path unit tests.\n"
            f"- During implementation, iterate with `{cli_cmd} lab` (`fuzz`, `mutate`, `diff`, `ui`, `check`), `{cli_cmd} invariants` (`discover`, `challenge`), and persist counterexamples with `{cli_cmd} crystallize`.\n"
            '- For high-integrity or concurrent systems, keep `indraloom.toml` at `version = 2` with `mode = "enforce"` and `assurance/manifest.json`; never downgrade to `version = 1` or `mode = "observe"`.\n'
            "- Do not satisfy distinct risk obligations (`OBL-LOGIC-CORE`, `OBL-EFFECT-SAFETY`, `OBL-CONCURRENCY`, `OBL-UI-JOURNEY`, formal/property/calibration) by collapsing everything into a single generic `command` check; bind concrete checks matching each obligation's risk class (`hypothesis`/`property`, `calibration` with positive + negative controls, `python_mutation`, `fault`/`stateful`, `browser`/`journey`, and `lean`/`tlc`/`z3` when installed).\n"
            f"- Before claiming completion, run `{cli_cmd} verify` and report observed results, counterexamples, unproved bounds/assumptions, and any required human approvals. Never weaken invariants, oracles, or tests, and never self-approve.\n"
        )
        return [
            {"path": ".agents/skills/indraloom/SKILL.md", "kind": "text", "content": skill_text},
            {"path": ".agents/rules/indraloom.md", "kind": "text", "content": rule_text},
            {
                "path": ".agents/hooks.json",
                "kind": "json_merge",
                "data": {
                    "indraloom-verify-gate": {
                        "Stop": [
                            {
                                "type": "command",
                                "command": antigravity_stop_cmd,
                                "timeout": 180,
                            }
                        ]
                    }
                },
            },
        ]
    if host == "git-hooks":
        pre_commit = (
            "#!/usr/bin/env sh\n# managed-by: indraloom\nset -eu\n"
            + _cli_cmd(root, "hook", "pre-commit")
            + "\n"
        )
        pre_push = (
            "#!/usr/bin/env sh\n# managed-by: indraloom\nset -eu\n"
            + _cli_cmd(root, "hook", "pre-push", "--from-stdin")
            + "\n"
        )
        return [
            {"path": ".git/hooks/pre-commit", "kind": "executable", "content": pre_commit},
            {"path": ".git/hooks/pre-push", "kind": "executable", "content": pre_push},
        ]
    if host == "github-actions":
        policy_pin = "<POLICY_SHA256>"
        if (root / "indraloom.toml").is_file():
            try:
                policy_pin = plan(root)["policy"]
            except ValueError:
                policy_pin = "<POLICY_SHA256>"
        yml = (
            "name: indraloom-verify\n"
            "on: [push, pull_request]\n"
            "permissions:\n  contents: read\n"
            "jobs:\n  verify:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - uses: actions/checkout@v4\n"
            "      - uses: actions/setup-python@v5\n        with:\n          python-version: '3.12'\n"
            "      - run: python -m pip install indraloom\n"
            f"      - run: indraloom verify -j 2 --policy-pin {policy_pin}\n"
        )
        return [{"path": ".github/workflows/indraloom.yml", "kind": "text", "content": yml}]
    raise ValueError(f"Unsupported host: {host!r}")


def _deep_merge(existing: dict, incoming: dict) -> dict:
    merged = dict(existing)
    for k, v in incoming.items():
        if isinstance(v, dict) and isinstance(merged.get(k), dict):
            merged[k] = _deep_merge(merged[k], v)
        else:
            merged[k] = v
    return merged


def _write_spec(root: Path, item: dict) -> str:
    rel = item["path"]
    target = root / rel
    if target.is_symlink() or (target.parent.exists() and target.parent.resolve() != target.parent):
        raise ValueError(f"Refusing symlink target: {rel}")
    target.parent.mkdir(parents=True, exist_ok=True)
    kind = item["kind"]
    if kind in ("json_merge", "claude_hook"):
        existing = {}
        if target.exists():
            existing = json.loads(target.read_text(encoding="utf-8"))
            if not isinstance(existing, dict):
                raise ValueError(f"Expected JSON object in existing {rel}")
        if kind == "claude_hook":
            hooks = dict(existing.get("hooks", {}))
            stop_list = list(hooks.get("Stop", []))
            cmd_str = item["data"]["hooks"]["Stop"][0]["hooks"][0]["command"]
            already = any(
                "indraloom" in str(h.get("command", ""))
                for entry in stop_list
                for h in (entry.get("hooks", []) if isinstance(entry, dict) else [])
            )
            if not already:
                stop_list.append({"hooks": [{"type": "command", "command": cmd_str}]})
            hooks["Stop"] = stop_list
            merged = {**existing, "hooks": hooks}
        else:
            merged = _deep_merge(existing, item["data"])
        target.write_text(json.dumps(merged, indent=2) + "\n", encoding="utf-8")
    elif kind == "executable":
        if target.exists() and "# managed-by: indraloom" not in target.read_text(
            encoding="utf-8", errors="ignore"
        ):
            raise ValueError(f"Refusing to overwrite existing unmanaged hook: {rel}")
        target.write_text(item["content"], encoding="utf-8")
        target.chmod(0o755)
    else:
        target.write_text(item["content"], encoding="utf-8")
    return rel


def integrate(
    root: Path,
    host: str,
    write: bool = False,
    *,
    scope: str | None = None,
    plan_digest: str | None = None,
    enforcement: str = "local-enforce",
    confirm_local_files: bool = False,
) -> dict:
    """Preview or apply host-native MCP, hook, rule, and CI configurations."""
    root = root.resolve()
    if scope is not None:
        from .installer import apply_integration, preview_integration

        if not write:
            return preview_integration(root, host, scope=scope, enforcement=enforcement)
        return apply_integration(
            root,
            host,
            scope=scope,
            plan_digest=plan_digest,
            enforcement=enforcement,
            confirm_local_files=confirm_local_files,
        )

    hosts = list(_HOSTS) if host == "all" else [host]
    if any(h not in _HOSTS for h in hosts):
        raise ValueError(f"Unsupported host {host!r}; choose from {', '.join(_HOSTS)}, all")
    if "git-hooks" in hosts and write and not (root / ".git").is_dir():
        raise ValueError("Cannot write git-hooks outside a Git repository")

    planned = []
    for h in hosts:
        for item in _host_files(root, h):
            entry = {"host": h, "path": item["path"], "kind": item["kind"]}
            if "data" in item:
                entry["content"] = json.dumps(item["data"], indent=2) + "\n"
            else:
                entry["content"] = item["content"]
            if write:
                _write_spec(root, item)
            planned.append(entry)

    return {"host": host, "written": write, "files": planned}
