"""Anti-laziness hook runner and universal Coding Agent integration generator."""

from __future__ import annotations

import json
from pathlib import Path
import shlex
import shutil
import subprocess
import sys

from .core import _runs, plan, require_pass, run


_HOSTS = (
    "claude-code",
    "cursor",
    "codex",
    "gemini-cli",
    "opencode",
    "prime-agent",
    "git-hooks",
    "github-actions",
)


def _exe_parts() -> tuple[str, list[str]]:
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


def hook_run(root: Path, event: str) -> dict:
    """Execute anti-laziness verification gate for stop, pre-commit, or pre-push hooks."""
    if event not in ("stop", "pre-commit", "pre-push"):
        raise ValueError(f"Unsupported hook event: {event!r}")
    root = root.resolve()
    if not (root / "indraloom.toml").is_file():
        return {
            "event": event,
            "status": "inconclusive",
            "action": "block",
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
    decision = report["decision"]
    status = decision["status"]
    return {
        "event": event,
        "status": status,
        "action": "allow" if status == "pass" else "block",
        "reused": False,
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


def _mcp_server_entry(root: Path) -> dict:
    cmd, prefix = _exe_parts()
    return {"command": cmd, "args": [*prefix, "--root", str(root), "mcp"]}


def _host_files(root: Path, host: str) -> list[dict]:
    mcp_entry = _mcp_server_entry(root)
    stop_cmd = _cli_cmd(root, "--json", "hook", "stop")
    policy_pin = plan(root)["policy"] if (root / "indraloom.toml").is_file() else "<POLICY_SHA256>"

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
        skill_src = Path(__file__).resolve().parents[2] / "integrations/skills/indraloom/SKILL.md"
        skill_text = (
            skill_src.read_text(encoding="utf-8")
            if skill_src.is_file()
            else "# Indraloom\nUse `indraloom suggest`, `indraloom lab`, and `indraloom verify`.\n"
        )
        return [
            {"path": ".agents/skills/indraloom/SKILL.md", "kind": "text", "content": skill_text},
            {
                "path": ".prime/indraloom-mcp.json",
                "kind": "json_merge",
                "data": {"mcpServers": {"indraloom": mcp_entry}},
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
            + _cli_cmd(root, "hook", "pre-push")
            + "\n"
        )
        return [
            {"path": ".git/hooks/pre-commit", "kind": "executable", "content": pre_commit},
            {"path": ".git/hooks/pre-push", "kind": "executable", "content": pre_push},
        ]
    if host == "github-actions":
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


def integrate(root: Path, host: str, write: bool = False) -> dict:
    """Preview or write host-native MCP, hook, rule, and CI configurations."""
    root = root.resolve()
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
