"""Transactional host capability discovery, external/local/shared installer, audit, and uninstall."""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import tempfile
from typing import Any, Callable
import uuid

from . import __version__
from .integrate import _cli_cmd, _host_files, _mcp_server_entry, _write_spec
from .storage import (
    _canon_digest,
    _ensure_private_dir,
    _read_registry,
    atomic_write_json,
    external_registry_path,
    external_roots,
    locked_dir,
    resolve_repo_identity,
    worktree_storage_root,
)

CAPABILITY_LEVELS = (
    "generated",
    "installed",
    "loaded",
    "workflow_started",
    "enforced",
    "manual_required",
    "unsupported",
)
VALID_SCOPES = ("external", "local-files", "shared")
VALID_ENFORCEMENTS = ("advisory", "local-enforce", "team-enforce")
TEAM_ONLY_HOSTS = frozenset({"git-hooks", "github-actions"})
ALL_HOSTS = (
    "claude-code",
    "gemini-cli",
    "prime-agent",
    "codex",
    "opencode",
    "cursor",
    "antigravity",
    "git-hooks",
    "github-actions",
)

_HOST_BINARY_CANDIDATES: dict[str, tuple[str, ...]] = {
    "claude-code": ("claude",),
    "gemini-cli": ("gemini",),
    "prime-agent": ("prime-agent",),
    "codex": ("codex",),
    "opencode": ("opencode",),
    "cursor": ("cursor",),
    "antigravity": ("antigravity", "agy"),
    "git-hooks": ("git",),
    "github-actions": (),
}

_MANAGED_BLOCK_START_RE = re.compile(
    r"<!--\s*indraloom:start\s+v=(?P<version>[A-Za-z0-9._-]+)\s+sha256=(?P<sha256>[0-9a-f]{64})\s*-->"
)
_MANAGED_BLOCK_END_RE = re.compile(r"<!--\s*indraloom:end\s*-->")
_EXCLUDE_BLOCK_START = "# indraloom:start v=1"
_EXCLUDE_BLOCK_END = "# indraloom:end"
_VERSION_RE = re.compile(r"\b\d+\.\d+(?:\.\d+)?(?:[-+][A-Za-z0-9._-]+)?\b")
_MAX_JOURNAL_BACKUP_BYTES = 1024 * 1024


class IntegrationError(ValueError):
    """Raised when an integration precondition, safety check, or digest fails."""


def _now_utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_text_norm(text: str) -> str:
    return _sha256_bytes(text.replace("\r\n", "\n").encode("utf-8"))


def _load_packaged_skill() -> str:
    packaged = Path(__file__).resolve().parent / "assets" / "skills" / "indraloom" / "SKILL.md"
    if packaged.is_file():
        return packaged.read_text(encoding="utf-8")
    repo_fallback = Path(__file__).resolve().parents[2] / "integrations" / "skills" / "indraloom" / "SKILL.md"
    if repo_fallback.is_file():
        return repo_fallback.read_text(encoding="utf-8")
    raise FileNotFoundError("Missing packaged Indraloom SKILL.md asset")


def check_skill_sync(root: Path | None = None) -> dict[str, Any]:
    """Verify packaged SKILL.md, repo SKILL.md, and host-installed skill/AGENTS.md blocks stay in sync."""
    pkg_path = Path(__file__).resolve().parent / "assets" / "skills" / "indraloom" / "SKILL.md"
    repo_path = Path(__file__).resolve().parents[2] / "integrations" / "skills" / "indraloom" / "SKILL.md"
    packaged_text = _load_packaged_skill()
    packaged_sha = _sha256_text_norm(packaged_text)
    drifts: list[dict[str, Any]] = []

    repo_sha: str | None = None
    if repo_path.is_file():
        repo_text = repo_path.read_text(encoding="utf-8")
        repo_sha = _sha256_text_norm(repo_text)
        if repo_sha != packaged_sha:
            drifts.append(
                {
                    "kind": "repo_skill_drift",
                    "path": str(repo_path),
                    "expected_sha256": packaged_sha,
                    "actual_sha256": repo_sha,
                }
            )

    host_checks: list[dict[str, Any]] = []
    if root is not None:
        root_p = Path(root).resolve()
        host_skill = root_p / ".agents" / "skills" / "indraloom" / "SKILL.md"
        if host_skill.is_file() and not host_skill.is_symlink():
            h_sha = _sha256_text_norm(host_skill.read_text(encoding="utf-8"))
            synced = h_sha == packaged_sha
            host_checks.append({"path": str(host_skill), "sha256": h_sha, "in_sync": synced})
            if not synced:
                drifts.append(
                    {
                        "kind": "host_skill_drift",
                        "path": str(host_skill),
                        "expected_sha256": packaged_sha,
                        "actual_sha256": h_sha,
                    }
                )
        agents_md = root_p / "AGENTS.md"
        if agents_md.is_file() and not agents_md.is_symlink():
            parsed = _parse_managed_block(agents_md.read_text(encoding="utf-8"))
            if parsed is not None:
                if parsed.get("malformed"):
                    drifts.append({"kind": "malformed_managed_block", "path": str(agents_md)})
                else:
                    contains_skill = packaged_text.strip() in parsed.get("body", "")
                    host_checks.append(
                        {
                            "path": str(agents_md),
                            "block_sha256": parsed.get("body_digest"),
                            "in_sync": contains_skill,
                        }
                    )
                    if not contains_skill:
                        drifts.append(
                            {
                                "kind": "agents_md_skill_drift",
                                "path": str(agents_md),
                                "expected_skill_sha256": packaged_sha,
                            }
                        )

    return {
        "in_sync": not drifts,
        "packaged_path": str(pkg_path),
        "packaged_sha256": packaged_sha,
        "repo_path": str(repo_path) if repo_path.is_file() else None,
        "repo_sha256": repo_sha,
        "host_checks": host_checks,
        "drifts": drifts,
    }


def _default_probe_runner(argv: list[str]) -> tuple[int, str, str]:
    """Run read-only --version/--help in an isolated temp HOME; never invoke paid models."""
    with tempfile.TemporaryDirectory(prefix="indraloom-probe-") as tmp_home:
        home_path = Path(tmp_home)
        env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(home_path),
            "XDG_CONFIG_HOME": str(home_path / ".config"),
            "XDG_DATA_HOME": str(home_path / ".local" / "share"),
            "XDG_STATE_HOME": str(home_path / ".local" / "state"),
            "XDG_CACHE_HOME": str(home_path / ".cache"),
            "NO_COLOR": "1",
            "TERM": "dumb",
            "CI": "1",
        }
        try:
            proc = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                timeout=8,
                env=env,
                stdin=subprocess.DEVNULL,
            )
            return proc.returncode, proc.stdout or "", proc.stderr or ""
        except (OSError, subprocess.SubprocessError) as exc:
            return 127, "", str(exc)


def _extract_version(text: str) -> str | None:
    for line in text.splitlines():
        if "WARNING:" in line:
            continue
        m = _VERSION_RE.search(line)
        if m:
            return m.group(0)
    m = _VERSION_RE.search(text)
    return m.group(0) if m else None


def _axis(value: str, evidence: str) -> dict[str, str]:
    return {"value": value, "evidence": evidence}


def _probe_one_host(
    host: str,
    *,
    runner: Callable[[list[str]], tuple[int, str, str]],
    which_fn: Callable[[str], str | None],
) -> dict[str, Any]:
    if host not in ALL_HOSTS:
        raise ValueError(f"Unsupported host: {host!r}")

    candidates = _HOST_BINARY_CANDIDATES[host]
    if host == "github-actions":
        axes = {
            "detected": _axis("unsupported", "No local CLI binary; CI workflow template only."),
            "compatible": _axis("unsupported", "GitHub Actions requires remote CI shared scope."),
            "installed": _axis("unsupported", "Requires shared .github/workflows/indraloom.yml commit."),
            "loaded": _axis("unsupported", "Executes only inside GitHub Actions CI runners."),
            "activated": _axis("unsupported", "Executes only on push or pull_request CI triggers."),
            "enforced": _axis("unsupported", "Requires remote GitHub branch protection rules."),
        }
        return {
            "host": host,
            "binary": None,
            "binary_path": None,
            "installed": True,
            "version": None,
            "flags": [],
            "supports_external_autoload": False,
            "supports_local_files": False,
            "supports_shared": True,
            "supports_hooks": True,
            "supports_mcp": False,
            "capability_level": "unsupported",
            "capability_axes": axes,
            "supported_levels": ["generated", "enforced", "unsupported"],
            "notes": ["Team CI workflow requires shared scope."],
            "probe_error": None,
        }

    found_bin: str | None = None
    found_path: str | None = None
    for cand in candidates:
        resolved = which_fn(cand)
        if resolved:
            found_bin = cand
            found_path = resolved
            break

    if not found_path or not found_bin:
        missing_bin = candidates[0] if candidates else host
        axes = {
            "detected": _axis("unverified", f"Binary {missing_bin!r} not found on PATH."),
            "compatible": _axis("unknown", "Cannot verify compatibility without host binary on PATH."),
            "installed": _axis("unverified", f"Binary {missing_bin!r} is not installed on PATH."),
            "loaded": _axis("unverified", "Host binary not detected on PATH."),
            "activated": _axis("unverified", "Host binary not detected on PATH."),
            "enforced": _axis("unsupported", "Enforcement unavailable without installed host binary."),
        }
        return {
            "host": host,
            "binary": candidates[0] if candidates else None,
            "binary_path": None,
            "installed": False,
            "version": None,
            "flags": [],
            "supports_external_autoload": False,
            "supports_local_files": host not in TEAM_ONLY_HOSTS,
            "supports_shared": True,
            "supports_hooks": host in ("claude-code", "antigravity", "git-hooks"),
            "supports_mcp": host
            in ("claude-code", "gemini-cli", "codex", "opencode", "cursor", "prime-agent"),
            "capability_level": "unsupported" if host in TEAM_ONLY_HOSTS else "manual_required",
            "capability_axes": axes,
            "supported_levels": ["generated", "manual_required", "unsupported"],
            "notes": [f"Binary {candidates[0] if candidates else host!r} not found on PATH."],
            "probe_error": None,
        }

    rc_v, out_v, err_v = runner([found_path, "--version"])
    rc_h, out_h, err_h = runner([found_path, "--help"])
    version_text = f"{out_v}\n{err_v}".strip()
    help_text = f"{out_h}\n{err_h}".strip()
    version = _extract_version(version_text) if rc_v == 0 else None

    probe_errors: list[str] = []
    if rc_v != 0:
        detail_v = (err_v or out_v or f"exit {rc_v}").strip()
        probe_errors.append(f"--version failed (exit {rc_v}): {detail_v}")
    if rc_h != 0:
        detail_h = (err_h or out_h or f"exit {rc_h}").strip()
        probe_errors.append(f"--help failed (exit {rc_h}): {detail_h}")
    probe_error = "; ".join(probe_errors) if probe_errors else None
    probe_ok = rc_v == 0 and rc_h == 0

    flags: list[str] = []
    notes: list[str] = []
    supports_external_autoload = False
    supports_hooks = False
    supports_mcp = False

    if host == "claude-code":
        if rc_h == 0:
            if "--append-system-prompt-file" in help_text or "--append-system-prompt[-file]" in help_text:
                flags.append("--append-system-prompt-file")
            if "--append-system-prompt" in help_text:
                flags.append("--append-system-prompt")
            if "--mcp-config" in help_text:
                flags.append("--mcp-config")
                supports_mcp = True
            if "--settings" in help_text:
                flags.append("--settings")
                supports_hooks = True
            if "--strict-mcp-config" in help_text:
                flags.append("--strict-mcp-config")
        supports_external_autoload = (
            probe_ok and "--append-system-prompt-file" in flags and "--mcp-config" in flags
        )
        level = "installed" if supports_external_autoload else "manual_required"
        if not probe_ok:
            notes.append(f"claude probe failed: {probe_error}")
        elif not supports_external_autoload:
            notes.append("Installed claude binary lacks --append-system-prompt-file or --mcp-config.")
    elif host == "prime-agent":
        if rc_h == 0:
            if "--skill" in help_text:
                flags.append("--skill")
            if "--cwd" in help_text:
                flags.append("--cwd")
            if "--append-system-prompt" in help_text:
                flags.append("--append-system-prompt")
            if "--no-context-files" in help_text:
                flags.append("--no-context-files")
        supports_external_autoload = probe_ok and "--skill" in flags and "--cwd" in flags
        supports_mcp = probe_ok
        level = "installed" if supports_external_autoload else "manual_required"
        if not probe_ok:
            notes.append(f"prime-agent probe failed: {probe_error}")
        elif not supports_external_autoload:
            notes.append("Installed prime-agent binary lacks --skill or --cwd.")
    elif host == "gemini-cli":
        if rc_h == 0:
            for tok in ("--policy", "--include-directories", "--allowed-mcp-server-names"):
                if tok in help_text:
                    flags.append(tok)
            for sub in ("mcp", "skills", "hooks"):
                if re.search(rf"\bgemini\s+{sub}\b", help_text):
                    flags.append(sub)
        supports_mcp = "mcp" in flags
        supports_hooks = "hooks" in flags
        supports_external_autoload = False
        level = "manual_required"
        if not probe_ok:
            notes.append(f"gemini-cli probe failed: {probe_error}")
        else:
            notes.append(
                "gemini-cli has no external per-session prompt-file auto-load flag without repo/global edits."
            )
    elif host == "codex":
        if rc_h == 0:
            for tok in ("--cd", "--config", "--add-dir"):
                if tok in help_text:
                    flags.append(tok)
            if re.search(r"\bmcp\b", help_text):
                flags.append("mcp")
                supports_mcp = True
        supports_external_autoload = False
        level = "manual_required"
        notes.append(
            f"codex probe failed: {probe_error}"
            if not probe_ok
            else "codex uses AGENTS.md or user ~/.codex/config.toml; external scope yields manual packet."
        )
    elif host == "opencode":
        if rc_h == 0:
            for tok in ("--prompt", "--session", "--continue"):
                if tok in help_text:
                    flags.append(tok)
            if re.search(r"\bmcp\b", help_text):
                flags.append("mcp")
                supports_mcp = True
        supports_external_autoload = False
        level = "manual_required"
        notes.append(
            f"opencode probe failed: {probe_error}"
            if not probe_ok
            else "opencode uses opencode.json / AGENTS.md; external scope yields manual packet."
        )
    elif host == "cursor":
        supports_mcp = probe_ok
        supports_external_autoload = False
        level = "manual_required"
        notes.append(
            f"cursor probe failed: {probe_error}"
            if not probe_ok
            else "cursor requires workspace .cursor/rules or manual instruction packet."
        )
    elif host == "antigravity":
        supports_hooks = probe_ok
        supports_external_autoload = False
        level = "manual_required"
        notes.append(
            f"antigravity probe failed: {probe_error}"
            if not probe_ok
            else "antigravity uses workspace .agents/ or manual instruction packet."
        )
    elif host == "git-hooks":
        supports_hooks = probe_ok
        supports_external_autoload = False
        level = "unsupported"
        notes.append("git-hooks is supported only in shared team opt-in scope.")
    else:
        level = "manual_required"

    if not probe_ok:
        axes = {
            "detected": _axis("verified", f"Found {found_bin} at {found_path}."),
            "compatible": _axis("unknown", f"Host probe failed: {probe_error}"),
            "installed": _axis("unknown", f"Probe failure prevents verifying install: {probe_error}"),
            "loaded": _axis("unknown", "Cannot verify load capability while host probe fails."),
            "activated": _axis("unknown", "Cannot verify activation while host probe fails."),
            "enforced": _axis("unknown", "Cannot verify enforcement while host probe fails."),
        }
    elif host == "claude-code":
        if supports_external_autoload:
            axes = {
                "detected": _axis("verified", f"Found {found_bin} at {found_path}."),
                "compatible": _axis(
                    "verified", "Verified --append-system-prompt-file and --mcp-config flags."
                ),
                "installed": _axis(
                    "verified", f"{found_bin} responded to --version ({version or 'ok'}) and --help."
                ),
                "loaded": _axis(
                    "unverified", "External prompt/MCP flags supported; session load not yet observed."
                ),
                "activated": _axis("unverified", "No active workflow session observed."),
                "enforced": _axis(
                    "unverified" if "--settings" in flags else "unsupported",
                    "Stop hook --settings flag available; runtime enforcement not yet observed."
                    if "--settings" in flags
                    else "Stop hook --settings flag absent in --help.",
                ),
            }
        else:
            axes = {
                "detected": _axis("verified", f"Found {found_bin} at {found_path}."),
                "compatible": _axis(
                    "unsupported", "Missing --append-system-prompt-file or --mcp-config in --help."
                ),
                "installed": _axis(
                    "verified", f"{found_bin} responded to --version ({version or 'ok'}) and --help."
                ),
                "loaded": _axis("unsupported", "Required external auto-load flags missing."),
                "activated": _axis("unverified", "No active workflow session observed."),
                "enforced": _axis("unsupported", "External enforcement unavailable without required flags."),
            }
    elif host == "prime-agent":
        if supports_external_autoload:
            axes = {
                "detected": _axis("verified", f"Found {found_bin} at {found_path}."),
                "compatible": _axis("verified", "Verified --cwd and --skill flags."),
                "installed": _axis(
                    "verified", f"{found_bin} responded to --version ({version or 'ok'}) and --help."
                ),
                "loaded": _axis(
                    "unverified", "External --skill flag supported; session load not yet observed."
                ),
                "activated": _axis("unverified", "No active workflow session observed."),
                "enforced": _axis(
                    "unsupported",
                    "prime-agent only exposes --cwd and --skill without Stop hook or supervisor wrapper.",
                ),
            }
        else:
            axes = {
                "detected": _axis("verified", f"Found {found_bin} at {found_path}."),
                "compatible": _axis("unsupported", "Missing --cwd or --skill in --help."),
                "installed": _axis(
                    "verified", f"{found_bin} responded to --version ({version or 'ok'}) and --help."
                ),
                "loaded": _axis("unsupported", "Required external auto-load flags missing."),
                "activated": _axis("unverified", "No active workflow session observed."),
                "enforced": _axis("unsupported", "No Stop hook or supervisor wrapper."),
            }
    elif host == "git-hooks":
        axes = {
            "detected": _axis("verified", f"Found {found_bin} at {found_path}."),
            "compatible": _axis("verified", f"{found_bin} --version and --help succeeded."),
            "installed": _axis(
                "verified", f"{found_bin} responded to --version ({version or 'ok'}) and --help."
            ),
            "loaded": _axis("unsupported", "git-hooks requires shared .git/hooks opt-in scope."),
            "activated": _axis("unverified", "No git hook execution observed."),
            "enforced": _axis("unsupported", "git-hooks unsupported outside shared team opt-in scope."),
        }
    else:
        axes = {
            "detected": _axis("verified", f"Found {found_bin} at {found_path}."),
            "compatible": _axis("verified", f"{found_bin} --version and --help succeeded."),
            "installed": _axis(
                "verified", f"{found_bin} responded to --version ({version or 'ok'}) and --help."
            ),
            "loaded": _axis("unsupported", f"{host} has no external per-session prompt auto-load flag."),
            "activated": _axis("unverified", "No active workflow session observed."),
            "enforced": _axis("unsupported", f"{host} cannot enforce verification gates externally."),
        }

    return {
        "host": host,
        "binary": found_bin,
        "binary_path": found_path,
        "installed": probe_ok,
        "version": version,
        "flags": flags,
        "supports_external_autoload": supports_external_autoload,
        "supports_local_files": host not in TEAM_ONLY_HOSTS,
        "supports_shared": True,
        "supports_hooks": supports_hooks,
        "supports_mcp": supports_mcp,
        "capability_level": level,
        "capability_axes": axes,
        "supported_levels": list(CAPABILITY_LEVELS),
        "notes": notes,
        "probe_error": probe_error,
    }


def probe_host_capabilities(
    host: str | None = None,
    *,
    runner: Callable[[list[str]], tuple[int, str, str]] | None = None,
    which_fn: Callable[[str], str | None] | None = None,
) -> dict[str, Any]:
    """Read-only capability discovery across installed host CLIs via --version/--help."""
    run_fn = runner or _default_probe_runner
    which_cb = which_fn or shutil.which
    if host is not None:
        return _probe_one_host(host, runner=run_fn, which_fn=which_cb)
    return {
        "schema": "indraloom.host_capabilities/v1",
        "levels": list(CAPABILITY_LEVELS),
        "hosts": {h: _probe_one_host(h, runner=run_fn, which_fn=which_cb) for h in ALL_HOSTS},
    }


# ---------------------------------------------------------------------------
# Read-only Git inspection helpers
# ---------------------------------------------------------------------------


def _git_ro(cwd: Path, *args: str, input_bytes: bytes | None = None) -> tuple[int, bytes, bytes]:
    try:
        proc = subprocess.run(
            ["git", "--no-optional-locks", "-c", "core.quotePath=false", *args],
            cwd=cwd,
            input=input_bytes,
            capture_output=True,
            timeout=15,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except (OSError, subprocess.SubprocessError) as exc:
        return 127, b"", str(exc).encode("utf-8", errors="replace")


def _split_nul(raw: bytes) -> list[str]:
    if not raw:
        return []
    return [os.fsdecode(part) for part in raw.split(b"\0") if part]


def _list_worktrees(toplevel: Path) -> dict[str, Any]:
    rc, out, err = _git_ro(toplevel, "worktree", "list", "--porcelain")
    if rc != 0:
        err_msg = err.decode("utf-8", errors="replace").strip() or f"git worktree list exited {rc}"
        return {"status": "unknown", "worktrees": [], "probe_error": err_msg}
    entries: list[dict[str, str]] = []
    cur: dict[str, str] = {}
    for line in out.decode("utf-8", errors="replace").splitlines():
        if not line.strip():
            if cur:
                entries.append(cur)
                cur = {}
            continue
        key, _, val = line.partition(" ")
        cur[key] = val
    if cur:
        entries.append(cur)
    return {"status": "ok", "worktrees": entries, "probe_error": None}


def _git_exclude_path(toplevel: Path) -> dict[str, Any]:
    rc, out, err = _git_ro(toplevel, "rev-parse", "--git-path", "info/exclude")
    if rc != 0:
        err_msg = (
            err.decode("utf-8", errors="replace").strip()
            or f"git rev-parse --git-path info/exclude exited {rc}"
        )
        return {"status": "unknown", "path": None, "probe_error": err_msg}
    raw = out.decode("utf-8", errors="replace").strip()
    if not raw:
        return {
            "status": "unknown",
            "path": None,
            "probe_error": "empty info/exclude path from git rev-parse",
        }
    p = Path(raw)
    resolved = p if p.is_absolute() else (toplevel / p)
    return {"status": "ok", "path": resolved, "probe_error": None}


def _has_symlink_component(base: Path, target: Path) -> bool:
    """Return True if any path component below base (or target itself) is a symlink or escapes base."""
    try:
        rel = Path(os.path.abspath(target)).relative_to(Path(os.path.abspath(base)))
    except ValueError:
        try:
            rel = target.relative_to(base)
        except ValueError:
            return True
    if ".." in rel.parts:
        return True
    cur = base
    if cur.is_symlink():
        return True
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            return True
    return False


class _ManagedPathHazard(IntegrationError):
    """Fail-closed error carrying structured conflict details for confined path hazards."""

    def __init__(
        self,
        kind: str,
        path: str,
        reason: str,
        *,
        recovery_guidance: str | None = None,
    ) -> None:
        super().__init__(reason)
        self.kind = kind
        self.path = path
        self.reason = reason
        self.recovery_guidance = recovery_guidance or f"Inspect {path!r} manually before retrying."


def _confined_rel_path(base: Path, target: Path) -> Path:
    """Compute relative path from base to target without following symlinks; reject escapes."""
    base_abs = Path(os.path.abspath(base))
    target_abs = Path(os.path.abspath(target))
    rel: Path | None = None
    try:
        rel = target_abs.relative_to(base_abs)
    except ValueError:
        if not base_abs.is_symlink():
            try:
                base_real = base_abs.resolve(strict=True)
                rel = target_abs.relative_to(base_real)
            except (OSError, ValueError):
                rel = None
    if rel is None or not rel.parts or any(p in ("", ".", "..") for p in rel.parts):
        raise _ManagedPathHazard(
            "containment_violation",
            str(target),
            f"Path {str(target)!r} is outside managed directory {str(base)!r}.",
            recovery_guidance=f"Refused operation outside managed root {str(base)!r}; inspect {str(target)!r}.",
        )
    return rel


def _managed_root_for(
    path: Path,
    *,
    location: str,
    toplevel: Path | None = None,
    exclude_path: Path | None = None,
    ident: dict[str, Any] | None = None,
) -> Path:
    """Resolve the authoritative containment root for a managed path by location class."""
    if location == "repo":
        if toplevel is None:
            raise _ManagedPathHazard(
                "containment_violation",
                str(path),
                f"Missing repository containment root for {str(path)!r}.",
            )
        _confined_rel_path(toplevel, path)
        return toplevel

    if location == "exclude":
        candidates: list[Path] = []
        if ident:
            for key in ("git_common_dir", "git_dir"):
                raw = ident.get(key)
                if raw:
                    candidates.append(Path(str(raw)))
        if toplevel is not None:
            candidates.append(toplevel)
        if exclude_path is not None:
            ep = Path(exclude_path)
            if ep.name == "exclude" and ep.parent.name == "info":
                candidates.append(ep.parent.parent)
        for cand in candidates:
            try:
                _confined_rel_path(cand, path)
                return cand
            except _ManagedPathHazard:
                continue
        raise _ManagedPathHazard(
            "containment_violation",
            str(path),
            f"Git exclude path {str(path)!r} is outside repository/git metadata root.",
        )

    roots = external_roots()
    ordered_roots = sorted(
        {Path(os.path.abspath(r)) for r in roots.values()},
        key=lambda p: len(p.parts),
        reverse=True,
    )
    for root_cand in ordered_roots:
        try:
            _confined_rel_path(root_cand, path)
            return root_cand
        except _ManagedPathHazard:
            continue
    raise _ManagedPathHazard(
        "containment_violation",
        str(path),
        f"Path {str(path)!r} is outside Indraloom external storage roots.",
    )


def _check_uid_ownership(st: os.stat_result, base_st: os.stat_result, path_label: str) -> None:
    """Verify POSIX component ownership matches the current user or confined root owner."""
    if os.name != "posix" or not hasattr(os, "geteuid"):
        return
    euid = os.geteuid()
    if euid != 0 and st.st_uid != euid and st.st_uid != base_st.st_uid:
        raise _ManagedPathHazard(
            "ownership_mismatch",
            path_label,
            f"Refusing path component {path_label!r}: owner uid {st.st_uid} does not match expected uid {euid}.",
            recovery_guidance=f"Inspect ownership of {path_label!r} manually before retrying.",
        )


def _open_confined_dirfd(
    base: Path,
    rel_parts: tuple[str, ...],
    *,
    create: bool = False,
    dir_mode: int = 0o755,
) -> tuple[int, list[Path]]:
    """Walk rel_parts from base using O_NOFOLLOW + dir_fd; reject symlinks, escapes, and foreign owners."""
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_directory = getattr(os, "O_DIRECTORY", 0)
    base_abs = Path(os.path.abspath(base))
    if base_abs.is_symlink():
        raise _ManagedPathHazard(
            "symlink_hazard",
            str(base),
            f"Managed containment root {str(base)!r} is a symlink.",
        )
    if create and not base_abs.exists():
        ext_root_set = {Path(os.path.abspath(r)) for r in external_roots().values()}
        if base_abs in ext_root_set:
            try:
                _ensure_private_dir(base_abs, stop_at=Path(os.path.abspath(external_roots()["home"])))
            except ValueError as exc:
                raise _ManagedPathHazard("symlink_hazard", str(base), str(exc)) from exc
    try:
        base_real = base_abs.resolve(strict=True)
    except OSError as exc:
        raise FileNotFoundError(str(base)) from exc

    cur_fd = os.open(str(base_real), os.O_RDONLY | o_directory | o_nofollow)
    created_dirs: list[Path] = []
    cur_path = base_real
    try:
        base_st = os.fstat(cur_fd)
        if not stat.S_ISDIR(base_st.st_mode):
            raise _ManagedPathHazard(
                "non_regular_file",
                str(base),
                f"Managed containment root {str(base)!r} is not a directory.",
            )
        _check_uid_ownership(base_st, base_st, str(base))

        for part in rel_parts:
            if not part or part in (".", "..") or "/" in part or "\\" in part:
                raise _ManagedPathHazard(
                    "containment_violation",
                    str(cur_path / part),
                    f"Invalid path component {part!r} inside managed directory.",
                )
            comp_path = cur_path / part
            try:
                st = os.lstat(part, dir_fd=cur_fd)
            except FileNotFoundError:
                if not create:
                    raise
                os.mkdir(part, dir_mode, dir_fd=cur_fd)
                created_dirs.append(comp_path)
                st = os.lstat(part, dir_fd=cur_fd)
            if stat.S_ISLNK(st.st_mode):
                raise _ManagedPathHazard(
                    "symlink_hazard",
                    str(comp_path),
                    f"Refusing ancestor symlink component {part!r} at {str(comp_path)!r}.",
                    recovery_guidance=f"Remove or replace ancestor symlink {str(comp_path)!r} manually.",
                )
            if not stat.S_ISDIR(st.st_mode):
                raise _ManagedPathHazard(
                    "non_regular_file",
                    str(comp_path),
                    f"Expected directory component at {str(comp_path)!r}, found non-directory.",
                )
            _check_uid_ownership(st, base_st, str(comp_path))
            try:
                next_fd = os.open(part, os.O_RDONLY | o_directory | o_nofollow, dir_fd=cur_fd)
            except OSError as exc:
                raise _ManagedPathHazard(
                    "symlink_hazard",
                    str(comp_path),
                    f"Cannot traverse confined directory {str(comp_path)!r}: {exc}",
                ) from exc
            try:
                next_st = os.fstat(next_fd)
                if (next_st.st_dev, next_st.st_ino) != (st.st_dev, st.st_ino) or not stat.S_ISDIR(
                    next_st.st_mode
                ):
                    raise _ManagedPathHazard(
                        "symlink_hazard",
                        str(comp_path),
                        f"Directory race detected while traversing {str(comp_path)!r}.",
                    )
            except Exception:
                os.close(next_fd)
                raise
            os.close(cur_fd)
            cur_fd = next_fd
            cur_path = comp_path
        return cur_fd, created_dirs
    except Exception:
        os.close(cur_fd)
        raise


def _safe_inspect_confined_file(
    base: Path,
    target: Path,
    *,
    max_bytes: int = _MAX_JOURNAL_BACKUP_BYTES,
) -> dict[str, Any]:
    """Read and verify a file strictly within base using dir_fd + O_NOFOLLOW without following any symlinks."""
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    try:
        rel = _confined_rel_path(base, target)
    except _ManagedPathHazard as exc:
        return {
            "status": "hazard",
            "kind": exc.kind,
            "reason": exc.reason,
            "recovery_guidance": exc.recovery_guidance,
        }

    parent_fd: int | None = None
    leaf_fd: int | None = None
    try:
        try:
            parent_fd, _ = _open_confined_dirfd(base, rel.parts[:-1], create=False)
        except FileNotFoundError:
            return {"status": "missing"}
        leaf = rel.parts[-1]
        try:
            st_leaf = os.lstat(leaf, dir_fd=parent_fd)
        except FileNotFoundError:
            return {"status": "missing"}

        if stat.S_ISLNK(st_leaf.st_mode):
            return {
                "status": "hazard",
                "kind": "symlink_hazard",
                "reason": f"Refusing leaf symlink at {str(target)!r}.",
                "recovery_guidance": f"Inspect symlink {str(target)!r} manually before retrying.",
            }
        if not stat.S_ISREG(st_leaf.st_mode):
            return {
                "status": "hazard",
                "kind": "non_regular_file",
                "reason": f"Target {str(target)!r} is not a regular file.",
                "recovery_guidance": f"Inspect {str(target)!r} manually before retrying.",
            }
        parent_st = os.fstat(parent_fd)
        _check_uid_ownership(st_leaf, parent_st, str(target))
        if st_leaf.st_size > max_bytes:
            return {
                "status": "hazard",
                "kind": "oversized_file",
                "reason": f"Target file {str(target)!r} exceeds {max_bytes} byte limit.",
                "recovery_guidance": f"Inspect oversized file {str(target)!r} manually.",
            }

        try:
            leaf_fd = os.open(leaf, os.O_RDONLY | o_nofollow, dir_fd=parent_fd)
        except OSError as exc:
            return {
                "status": "hazard",
                "kind": "symlink_hazard",
                "reason": f"Cannot safely open {str(target)!r} with O_NOFOLLOW: {exc}",
                "recovery_guidance": f"Inspect {str(target)!r} manually before retrying.",
            }
        st_open = os.fstat(leaf_fd)
        if not stat.S_ISREG(st_open.st_mode) or (st_open.st_dev, st_open.st_ino) != (
            st_leaf.st_dev,
            st_leaf.st_ino,
        ):
            return {
                "status": "hazard",
                "kind": "symlink_hazard",
                "reason": f"File identity race detected on {str(target)!r}.",
                "recovery_guidance": f"Inspect {str(target)!r} manually before retrying.",
            }
        with os.fdopen(leaf_fd, "rb", closefd=False) as stream:
            raw = stream.read(max_bytes + 1)
        if len(raw) > max_bytes:
            return {
                "status": "hazard",
                "kind": "oversized_file",
                "reason": f"Target file {str(target)!r} exceeds {max_bytes} byte limit.",
                "recovery_guidance": f"Inspect oversized file {str(target)!r} manually.",
            }
        return {
            "status": "ok",
            "bytes": raw,
            "sha256": _sha256_bytes(raw),
            "mode": stat.S_IMODE(st_open.st_mode),
            "stat": st_open,
        }
    except _ManagedPathHazard as exc:
        return {
            "status": "hazard",
            "kind": exc.kind,
            "reason": exc.reason,
            "recovery_guidance": exc.recovery_guidance,
        }
    except OSError as exc:
        return {
            "status": "hazard",
            "kind": "unreadable_file_preserved",
            "reason": f"Cannot read confined file {str(target)!r}: {exc}",
            "recovery_guidance": f"Inspect permissions on {str(target)!r} manually.",
        }
    finally:
        if leaf_fd is not None:
            os.close(leaf_fd)
        if parent_fd is not None:
            os.close(parent_fd)


def _safe_unlink_confined_file(
    base: Path,
    target: Path,
    *,
    expected_sha256: str | None = None,
    pre_unlink_hook: Callable[[], None] | None = None,
) -> tuple[str, int] | None:
    """TOCTOU-safe confined unlink using dir_fd re-validation immediately before os.unlink(..., dir_fd=...)."""
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    rel = _confined_rel_path(base, target)
    leaf = rel.parts[-1]

    parent_fd: int | None = None
    leaf_fd: int | None = None
    parent_fd2: int | None = None
    try:
        try:
            parent_fd, _ = _open_confined_dirfd(base, rel.parts[:-1], create=False)
        except FileNotFoundError:
            return None
        try:
            st_leaf = os.lstat(leaf, dir_fd=parent_fd)
        except FileNotFoundError:
            return None

        if stat.S_ISLNK(st_leaf.st_mode):
            raise _ManagedPathHazard(
                "symlink_hazard",
                str(target),
                f"Refusing leaf symlink at {str(target)!r}.",
            )
        if not stat.S_ISREG(st_leaf.st_mode):
            raise _ManagedPathHazard(
                "non_regular_file",
                str(target),
                f"Target {str(target)!r} is not a regular file.",
            )
        parent_st = os.fstat(parent_fd)
        _check_uid_ownership(st_leaf, parent_st, str(target))

        try:
            leaf_fd = os.open(leaf, os.O_RDONLY | o_nofollow, dir_fd=parent_fd)
        except OSError as exc:
            raise _ManagedPathHazard(
                "symlink_hazard",
                str(target),
                f"Refusing unsafe target {str(target)!r}: {exc}",
            ) from exc
        st_open = os.fstat(leaf_fd)
        if not stat.S_ISREG(st_open.st_mode) or (st_open.st_dev, st_open.st_ino) != (
            st_leaf.st_dev,
            st_leaf.st_ino,
        ):
            raise _ManagedPathHazard(
                "symlink_hazard",
                str(target),
                f"Target inode race detected before reading {str(target)!r}.",
            )
        with os.fdopen(leaf_fd, "rb", closefd=False) as stream:
            raw = stream.read(_MAX_JOURNAL_BACKUP_BYTES + 1)
        if len(raw) > _MAX_JOURNAL_BACKUP_BYTES:
            raise _ManagedPathHazard(
                "oversized_file",
                str(target),
                f"Target {str(target)!r} exceeds 1MB safety limit.",
            )
        cur_sha = _sha256_bytes(raw)
        if expected_sha256 is not None and cur_sha != expected_sha256:
            raise _ManagedPathHazard(
                "user_edited_managed_file",
                str(target),
                f"Refusing to delete modified target {str(target)!r} (SHA-256 mismatch).",
                recovery_guidance=f"Inspect local edits in {str(target)!r} manually.",
            )

        if pre_unlink_hook is not None:
            pre_unlink_hook()

        # Final TOCTOU re-validation immediately before os.unlink(..., dir_fd=parent_fd2)
        try:
            parent_fd2, _ = _open_confined_dirfd(base, rel.parts[:-1], create=False)
        except FileNotFoundError as exc:
            raise _ManagedPathHazard(
                "precondition_drift",
                str(target),
                f"Parent directory vanished or moved before unlink of {str(target)!r}.",
            ) from exc
        parent_st2 = os.fstat(parent_fd2)
        if (parent_st2.st_dev, parent_st2.st_ino) != (parent_st.st_dev, parent_st.st_ino):
            raise _ManagedPathHazard(
                "symlink_hazard",
                str(target),
                f"Parent directory replaced between validation and unlink for {str(target)!r}.",
            )
        try:
            st_leaf2 = os.lstat(leaf, dir_fd=parent_fd2)
        except FileNotFoundError:
            return None
        if stat.S_ISLNK(st_leaf2.st_mode) or (st_leaf2.st_dev, st_leaf2.st_ino) != (
            st_open.st_dev,
            st_open.st_ino,
        ):
            raise _ManagedPathHazard(
                "symlink_hazard",
                str(target),
                f"Target replaced between validation and unlink for {str(target)!r}.",
            )
        os.unlink(leaf, dir_fd=parent_fd2)
        return cur_sha, stat.S_IMODE(st_open.st_mode)
    finally:
        if parent_fd2 is not None:
            os.close(parent_fd2)
        if leaf_fd is not None:
            os.close(leaf_fd)
        if parent_fd is not None:
            os.close(parent_fd)


def _safe_write_confined_file(
    base: Path,
    target: Path,
    data: bytes,
    *,
    mode: int = 0o600,
    exclusive: bool = False,
    expected_preimage_sha256: str | None = None,
    create_parents: bool = False,
    pre_commit_hook: Callable[[], None] | None = None,
) -> list[Path]:
    """TOCTOU-safe exclusive create or atomic replace inside base using dir_fd + O_NOFOLLOW."""
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    rel = _confined_rel_path(base, target)
    leaf = rel.parts[-1]

    parent_fd: int | None = None
    parent_fd2: int | None = None
    tmp_name: str | None = None
    try:
        parent_fd, created_dirs = _open_confined_dirfd(
            base, rel.parts[:-1], create=create_parents, dir_mode=0o755
        )
        parent_st = os.fstat(parent_fd)

        if exclusive:
            try:
                st_ex = os.lstat(leaf, dir_fd=parent_fd)
                if stat.S_ISLNK(st_ex.st_mode):
                    raise _ManagedPathHazard(
                        "symlink_hazard", str(target), f"Refusing symlink target: {target}"
                    )
                raise _ManagedPathHazard(
                    "precondition_drift",
                    str(target),
                    f"Precondition drift: target file already exists at create time: {target}",
                )
            except FileNotFoundError:
                pass
            if pre_commit_hook is not None:
                pre_commit_hook()
            parent_fd2, _ = _open_confined_dirfd(base, rel.parts[:-1], create=False)
            parent_st2 = os.fstat(parent_fd2)
            if (parent_st2.st_dev, parent_st2.st_ino) != (parent_st.st_dev, parent_st.st_ino):
                raise _ManagedPathHazard(
                    "symlink_hazard",
                    str(target),
                    f"Parent directory replaced before exclusive create of {str(target)!r}.",
                )
            flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | o_nofollow
            try:
                fd = os.open(leaf, flags, mode, dir_fd=parent_fd2)
            except FileExistsError as exc:
                raise _ManagedPathHazard(
                    "precondition_drift",
                    str(target),
                    f"Precondition drift: target file already exists at create time: {target}",
                ) from exc
            try:
                with os.fdopen(fd, "wb", closefd=False) as stream:
                    stream.write(data)
                    stream.flush()
                    os.fsync(stream.fileno())
                if os.name == "posix":
                    os.fchmod(fd, mode)
            finally:
                os.close(fd)
            return created_dirs

        st_orig: os.stat_result | None = None
        try:
            st_leaf = os.lstat(leaf, dir_fd=parent_fd)
        except FileNotFoundError:
            st_leaf = None
        if st_leaf is not None:
            if stat.S_ISLNK(st_leaf.st_mode):
                raise _ManagedPathHazard("symlink_hazard", str(target), f"Refusing symlink target: {target}")
            if not stat.S_ISREG(st_leaf.st_mode):
                raise _ManagedPathHazard(
                    "non_regular_file", str(target), f"Target {str(target)!r} is not a regular file."
                )
            _check_uid_ownership(st_leaf, parent_st, str(target))
            rfd = os.open(leaf, os.O_RDONLY | o_nofollow, dir_fd=parent_fd)
            try:
                st_orig = os.fstat(rfd)
                if not stat.S_ISREG(st_orig.st_mode) or (st_orig.st_dev, st_orig.st_ino) != (
                    st_leaf.st_dev,
                    st_leaf.st_ino,
                ):
                    raise _ManagedPathHazard("symlink_hazard", str(target), f"Target race on {target}")
                if expected_preimage_sha256 is not None:
                    with os.fdopen(rfd, "rb", closefd=False) as stream:
                        cur_raw = stream.read(_MAX_JOURNAL_BACKUP_BYTES + 1)
                    if _sha256_bytes(cur_raw) != expected_preimage_sha256:
                        raise _ManagedPathHazard(
                            "precondition_drift",
                            str(target),
                            f"Precondition drift: preimage SHA-256 changed for {str(target)!r}",
                        )
            finally:
                os.close(rfd)
        elif expected_preimage_sha256 is not None:
            raise _ManagedPathHazard(
                "precondition_drift",
                str(target),
                f"Precondition drift: expected existing file missing at {str(target)!r}",
            )

        tmp_name = f".tmp-indraloom-{uuid.uuid4().hex[:12]}.part"
        tflags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | o_nofollow
        tfd = os.open(tmp_name, tflags, mode, dir_fd=parent_fd)
        try:
            with os.fdopen(tfd, "wb", closefd=False) as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            if os.name == "posix":
                os.fchmod(tfd, mode)
        finally:
            os.close(tfd)

        if pre_commit_hook is not None:
            pre_commit_hook()

        parent_fd2, _ = _open_confined_dirfd(base, rel.parts[:-1], create=False)
        parent_st2 = os.fstat(parent_fd2)
        if (parent_st2.st_dev, parent_st2.st_ino) != (parent_st.st_dev, parent_st.st_ino):
            raise _ManagedPathHazard(
                "symlink_hazard",
                str(target),
                f"Parent directory replaced before atomic commit of {str(target)!r}.",
            )
        if st_orig is not None:
            st_leaf2 = os.lstat(leaf, dir_fd=parent_fd2)
            if stat.S_ISLNK(st_leaf2.st_mode) or (st_leaf2.st_dev, st_leaf2.st_ino) != (
                st_orig.st_dev,
                st_orig.st_ino,
            ):
                raise _ManagedPathHazard(
                    "symlink_hazard",
                    str(target),
                    f"Target replaced before atomic commit of {str(target)!r}.",
                )
        os.replace(tmp_name, leaf, src_dir_fd=parent_fd2, dst_dir_fd=parent_fd2)
        tmp_name = None
        return created_dirs
    finally:
        if tmp_name is not None and parent_fd is not None:
            try:
                os.unlink(tmp_name, dir_fd=parent_fd)
            except OSError:
                pass
        if parent_fd2 is not None:
            os.close(parent_fd2)
        if parent_fd is not None:
            os.close(parent_fd)


def _safe_rmdir_confined(base: Path, target_dir: Path) -> bool:
    """Safely remove an empty confined directory without following ancestor or leaf symlinks."""
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_directory = getattr(os, "O_DIRECTORY", 0)
    try:
        rel = _confined_rel_path(base, target_dir)
    except _ManagedPathHazard:
        return False
    leaf = rel.parts[-1]
    parent_fd: int | None = None
    child_fd: int | None = None
    parent_fd2: int | None = None
    try:
        try:
            parent_fd, _ = _open_confined_dirfd(base, rel.parts[:-1], create=False)
        except FileNotFoundError:
            return False
        parent_st = os.fstat(parent_fd)
        try:
            st_child = os.lstat(leaf, dir_fd=parent_fd)
        except FileNotFoundError:
            return False
        if stat.S_ISLNK(st_child.st_mode) or not stat.S_ISDIR(st_child.st_mode):
            return False
        child_fd = os.open(leaf, os.O_RDONLY | o_directory | o_nofollow, dir_fd=parent_fd)
        child_st = os.fstat(child_fd)
        if (child_st.st_dev, child_st.st_ino) != (st_child.st_dev, st_child.st_ino):
            return False
        if os.listdir(child_fd):
            return False
        parent_fd2, _ = _open_confined_dirfd(base, rel.parts[:-1], create=False)
        parent_st2 = os.fstat(parent_fd2)
        if (parent_st2.st_dev, parent_st2.st_ino) != (parent_st.st_dev, parent_st.st_ino):
            return False
        os.rmdir(leaf, dir_fd=parent_fd2)
        return True
    except (OSError, _ManagedPathHazard):
        return False
    finally:
        if parent_fd2 is not None:
            os.close(parent_fd2)
        if child_fd is not None:
            os.close(child_fd)
        if parent_fd is not None:
            os.close(parent_fd)


def _safe_rmtree_confined(base: Path, target_dir: Path) -> None:
    """Safely remove a confined storage directory tree without traversing any symlinks."""
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_directory = getattr(os, "O_DIRECTORY", 0)
    rel = _confined_rel_path(base, target_dir)
    parent_fd: int | None = None
    try:
        try:
            parent_fd, _ = _open_confined_dirfd(base, rel.parts[:-1], create=False)
        except FileNotFoundError:
            return
        leaf = rel.parts[-1]
        try:
            st = os.lstat(leaf, dir_fd=parent_fd)
        except FileNotFoundError:
            return
        if stat.S_ISLNK(st.st_mode):
            raise _ManagedPathHazard(
                "symlink_hazard", str(target_dir), f"Refusing symlink directory: {target_dir}"
            )
        if not stat.S_ISDIR(st.st_mode):
            raise _ManagedPathHazard("non_regular_file", str(target_dir), f"Not a directory: {target_dir}")

        def _clear_dir(p_fd: int, d_name: str, expected_st: os.stat_result, label: str) -> None:
            dfd = os.open(d_name, os.O_RDONLY | o_directory | o_nofollow, dir_fd=p_fd)
            try:
                dst = os.fstat(dfd)
                if (dst.st_dev, dst.st_ino) != (expected_st.st_dev, expected_st.st_ino):
                    raise _ManagedPathHazard("symlink_hazard", label, f"Directory swap race at {label}")
                for entry in os.listdir(dfd):
                    est = os.lstat(entry, dir_fd=dfd)
                    epath = f"{label}/{entry}"
                    if stat.S_ISLNK(est.st_mode):
                        raise _ManagedPathHazard(
                            "symlink_hazard", epath, f"Refusing symlink inside purged tree: {epath}"
                        )
                    if stat.S_ISDIR(est.st_mode):
                        _clear_dir(dfd, entry, est, epath)
                    else:
                        os.unlink(entry, dir_fd=dfd)
            finally:
                os.close(dfd)
            os.rmdir(d_name, dir_fd=p_fd)

        _clear_dir(parent_fd, leaf, st, str(target_dir))
    finally:
        if parent_fd is not None:
            os.close(parent_fd)


def _git_index_and_tree_state(ident: dict[str, Any]) -> dict[str, Any] | None:
    if ident["is_bare"]:
        return None
    if not ident["is_git"]:
        root_p = Path(ident["canonical_root"])
        has_dot_git = any(
            (cur / ".git").exists() or (cur / ".git").is_symlink() for cur in (root_p, *root_p.parents)
        )
        if not has_dot_git:
            return None
        rc_b, _, err_b = _git_ro(root_p, "rev-parse", "--is-bare-repository")
        err_msg = (
            err_b.decode("utf-8", errors="replace").strip() or f"git repository probe failed (exit {rc_b})"
        )
        return {
            "status": "unknown",
            "probe_error": err_msg,
            "probe_errors": [err_msg],
            "toplevel": root_p,
            "worktrees": [],
            "exclude_path": None,
            "index_entries": {},
            "index_flags": {},
            "head_paths": set(),
            "staged_status": {},
            "porcelain_entries": [],
            "untracked_paths": set(),
            "ignored_paths": set(),
            "unmerged_paths": set(),
            "intent_to_add_paths": set(),
            "all_known_paths": set(),
        }

    toplevel = Path(ident["toplevel"])
    probe_errors: list[str] = []

    # 1. Stage entries (mode, oid, stage, path)
    rc_st, out_st, err_st = _git_ro(toplevel, "ls-files", "--stage", "-z")
    index_entries: dict[str, list[tuple[str, str, int]]] = {}
    if rc_st != 0:
        probe_errors.append(
            err_st.decode("utf-8", errors="replace").strip() or f"git ls-files --stage exited {rc_st}"
        )
    else:
        for rec in _split_nul(out_st):
            meta, _, path_str = rec.partition("\t")
            parts = meta.split()
            if len(parts) == 3 and path_str:
                mode, oid, stage_str = parts
                index_entries.setdefault(path_str, []).append((mode, oid, int(stage_str)))

    # 2. Index flags (-v catches 'S' skip-worktree, 'h' assume-unchanged)
    rc_v, out_v, err_v = _git_ro(toplevel, "ls-files", "-v", "-z")
    index_flags: dict[str, str] = {}
    if rc_v != 0:
        probe_errors.append(
            err_v.decode("utf-8", errors="replace").strip() or f"git ls-files -v exited {rc_v}"
        )
    else:
        for rec in _split_nul(out_v):
            if len(rec) >= 3 and rec[1] == " ":
                index_flags[rec[2:]] = rec[0]

    # 3. HEAD tree paths & HEAD integrity check
    head_paths: set[str] = set()
    staged_status: dict[str, str] = {}
    if ident.get("head"):
        rc_ht, out_ht, err_ht = _git_ro(toplevel, "ls-tree", "-r", "--name-only", "-z", "HEAD")
        if rc_ht != 0:
            probe_errors.append(
                err_ht.decode("utf-8", errors="replace").strip() or f"git ls-tree HEAD exited {rc_ht}"
            )
        else:
            head_paths = set(_split_nul(out_ht))

        rc_sd, out_sd, err_sd = _git_ro(toplevel, "diff", "--cached", "--name-status", "-z", "HEAD")
        if rc_sd != 0:
            probe_errors.append(
                err_sd.decode("utf-8", errors="replace").strip() or f"git diff --cached exited {rc_sd}"
            )
        else:
            tokens = _split_nul(out_sd)
            idx = 0
            while idx < len(tokens):
                code = tokens[idx]
                if code.startswith(("R", "C")) and idx + 2 < len(tokens):
                    staged_status[tokens[idx + 1]] = code
                    staged_status[tokens[idx + 2]] = code
                    idx += 3
                elif idx + 1 < len(tokens):
                    staged_status[tokens[idx + 1]] = code
                    idx += 2
                else:
                    break
    else:
        rc_sym, _, err_sym = _git_ro(toplevel, "symbolic-ref", "-q", "HEAD")
        rc_refs, out_refs, err_refs = _git_ro(toplevel, "for-each-ref", "--count=1")
        if rc_sym != 0:
            probe_errors.append(
                err_sym.decode("utf-8", errors="replace").strip() or "missing or corrupt HEAD"
            )
        elif rc_refs != 0:
            probe_errors.append(
                err_refs.decode("utf-8", errors="replace").strip() or f"git for-each-ref exited {rc_refs}"
            )
        elif index_entries or out_refs.strip():
            probe_errors.append("missing or corrupt HEAD in repository with non-empty index or refs")

    # 4. Porcelain v2 status
    rc_p2, out_p2, err_p2 = _git_ro(
        toplevel, "status", "--porcelain=v2", "-z", "--ignored=matching", "--untracked-files=all"
    )
    porcelain_entries: list[str] = []
    untracked_paths: set[str] = set()
    ignored_paths: set[str] = set()
    unmerged_paths: set[str] = set()
    intent_to_add_paths: set[str] = set()
    if rc_p2 != 0:
        probe_errors.append(
            err_p2.decode("utf-8", errors="replace").strip() or f"git status --porcelain=v2 exited {rc_p2}"
        )
    else:
        tokens = _split_nul(out_p2)
        idx = 0
        while idx < len(tokens):
            tok = tokens[idx]
            porcelain_entries.append(tok)
            if tok.startswith("? "):
                untracked_paths.add(tok[2:])
            elif tok.startswith("! "):
                ignored_paths.add(tok[2:])
            elif tok.startswith("u "):
                parts = tok.split(" ", 10)
                if len(parts) >= 11:
                    unmerged_paths.add(parts[10])
            elif tok.startswith("1 "):
                parts = tok.split(" ", 8)
                if len(parts) >= 9:
                    xy, p_str = parts[1], parts[8]
                    if xy == ".A":
                        intent_to_add_paths.add(p_str)
            elif tok.startswith("2 "):
                # Rename/copy in porcelain v2 has an extra NUL-terminated origPath token
                idx += 1
            idx += 1

    wt_probe = _list_worktrees(toplevel)
    if wt_probe["status"] != "ok" and wt_probe["probe_error"]:
        probe_errors.append(wt_probe["probe_error"])
    excl_probe = _git_exclude_path(toplevel)
    if excl_probe["status"] != "ok" and excl_probe["probe_error"]:
        probe_errors.append(excl_probe["probe_error"])

    worktrees = wt_probe["worktrees"]
    exclude_path = excl_probe["path"]
    all_known = set(index_entries) | head_paths | untracked_paths | ignored_paths | unmerged_paths
    status = "unknown" if probe_errors else "ok"
    return {
        "status": status,
        "probe_error": probe_errors[0] if probe_errors else None,
        "probe_errors": probe_errors,
        "toplevel": toplevel,
        "worktrees": worktrees,
        "exclude_path": exclude_path,
        "index_entries": index_entries,
        "index_flags": index_flags,
        "head_paths": head_paths,
        "staged_status": staged_status,
        "porcelain_entries": porcelain_entries,
        "untracked_paths": untracked_paths,
        "ignored_paths": ignored_paths,
        "unmerged_paths": unmerged_paths,
        "intent_to_add_paths": intent_to_add_paths,
        "all_known_paths": all_known,
    }


def _check_git_ignore(toplevel: Path, rel_paths: list[str]) -> dict[str, Any]:
    """Run git check-ignore -v -z --no-index --stdin for candidate relative paths."""
    if not rel_paths:
        return {"status": "ok", "probe_error": None, "paths": {}}
    stdin_bytes = b"".join(p.encode("utf-8") + b"\0" for p in rel_paths)
    rc, out, err = _git_ro(
        toplevel, "check-ignore", "-v", "-z", "--no-index", "--stdin", input_bytes=stdin_bytes
    )
    if rc not in (0, 1):
        err_msg = err.decode("utf-8", errors="replace").strip() or f"git check-ignore exited {rc}"
        return {
            "status": "unknown",
            "probe_error": err_msg,
            "paths": {
                p: {
                    "status": "unknown",
                    "probe_error": err_msg,
                    "matched": False,
                    "ignored": False,
                    "negated": False,
                    "source": None,
                    "pattern": None,
                }
                for p in rel_paths
            },
        }
    results: dict[str, dict[str, Any]] = {
        p: {
            "status": "ok",
            "probe_error": None,
            "matched": False,
            "ignored": False,
            "negated": False,
            "source": None,
            "pattern": None,
        }
        for p in rel_paths
    }
    if not out:
        return {"status": "ok", "probe_error": None, "paths": results}
    fields = out.split(b"\0")
    if fields and fields[-1] == b"":
        fields = fields[:-1]
    for idx in range(0, len(fields) - 3, 4):
        src = os.fsdecode(fields[idx])
        linenum = os.fsdecode(fields[idx + 1])
        pattern = os.fsdecode(fields[idx + 2])
        pathname = os.fsdecode(fields[idx + 3])
        negated = pattern.startswith("!")
        results[pathname] = {
            "status": "ok",
            "probe_error": None,
            "matched": bool(pattern),
            "ignored": bool(pattern) and not negated,
            "negated": negated,
            "source": src or None,
            "linenum": linenum or None,
            "pattern": pattern or None,
        }
    return {"status": "ok", "probe_error": None, "paths": results}


def _find_disk_case_collision(toplevel: Path, rel_posix: str) -> str | None:
    parts = Path(rel_posix).parts
    cur = toplevel
    matched_parts: list[str] = []
    for part in parts:
        if not cur.is_dir() or cur.is_symlink():
            return None
        exact = cur / part
        if exact.exists() or exact.is_symlink():
            matched_parts.append(part)
            cur = exact
            continue
        try:
            entries = list(cur.iterdir())
        except OSError:
            return None
        collided = next((e.name for e in entries if e.name.lower() == part.lower() and e.name != part), None)
        if collided is not None:
            matched_parts.append(collided)
            return Path(*matched_parts).as_posix()
        return None
    return None


def _inspect_candidate_path(
    toplevel: Path, rel_posix: str, git_state: dict[str, Any] | None
) -> dict[str, Any]:
    """Classify a candidate repo-relative path against index, HEAD, sparse, symlinks, case, and disk."""
    target = toplevel / rel_posix
    if _has_symlink_component(toplevel, target):
        return {
            "path": rel_posix,
            "status": "symlink_hazard",
            "git_state": "unknown" if (git_state is None or git_state.get("status") != "ok") else "untracked",
            "safe_to_create": False,
            "safe_to_append_managed_block": False,
            "safe_to_overwrite_whole_file": False,
            "reason": "Path or parent directory is a symlink",
        }

    if git_state is not None and git_state.get("status") != "ok":
        return {
            "path": rel_posix,
            "status": "unknown",
            "git_state": "unknown",
            "safe_to_create": False,
            "safe_to_append_managed_block": False,
            "safe_to_overwrite_whole_file": False,
            "probe_error": git_state.get("probe_error"),
            "reason": f"Git state is unknown ({git_state.get('probe_error')})",
        }

    if git_state is not None:
        # Case collision in index/HEAD/status
        lower_rel = rel_posix.lower()
        for known in git_state["all_known_paths"]:
            if known.lower() == lower_rel and known != rel_posix:
                return {
                    "path": rel_posix,
                    "status": "case_collision",
                    "git_state": "tracked" if known in git_state["index_entries"] else "untracked",
                    "safe_to_create": False,
                    "safe_to_append_managed_block": False,
                    "safe_to_overwrite_whole_file": False,
                    "reason": f"Case-insensitive collision with Git path {known!r}",
                }

        entries = git_state["index_entries"].get(rel_posix, [])
        if entries:
            if any(stage != 0 for _, _, stage in entries) or rel_posix in git_state["unmerged_paths"]:
                return {
                    "path": rel_posix,
                    "status": "unmerged_conflict",
                    "git_state": "tracked",
                    "safe_to_create": False,
                    "safe_to_append_managed_block": False,
                    "safe_to_overwrite_whole_file": False,
                    "reason": "Path has unmerged Git index conflict",
                }
            if any(mode == "160000" for mode, _, _ in entries):
                return {
                    "path": rel_posix,
                    "status": "submodule_gitlink",
                    "git_state": "tracked",
                    "safe_to_create": False,
                    "safe_to_append_managed_block": False,
                    "safe_to_overwrite_whole_file": False,
                    "reason": "Path is a Git submodule gitlink",
                }
            if rel_posix in git_state["intent_to_add_paths"] or any(oid == "0" * 40 for _, oid, _ in entries):
                return {
                    "path": rel_posix,
                    "status": "intent_to_add",
                    "git_state": "tracked",
                    "safe_to_create": False,
                    "safe_to_append_managed_block": False,
                    "safe_to_overwrite_whole_file": False,
                    "reason": "Path is staged as intent-to-add (git add -N)",
                }
            flag = git_state["index_flags"].get(rel_posix, "")
            if flag == "S":
                return {
                    "path": rel_posix,
                    "status": "sparse_skip_worktree",
                    "git_state": "tracked",
                    "safe_to_create": False,
                    "safe_to_append_managed_block": False,
                    "safe_to_overwrite_whole_file": False,
                    "reason": "Path is tracked under sparse/skip-worktree",
                }
            if flag == "h":
                return {
                    "path": rel_posix,
                    "status": "assume_unchanged",
                    "git_state": "tracked",
                    "safe_to_create": False,
                    "safe_to_append_managed_block": False,
                    "safe_to_overwrite_whole_file": False,
                    "reason": "Path is tracked with assume-unchanged",
                }
            return {
                "path": rel_posix,
                "status": "tracked",
                "git_state": "tracked",
                "safe_to_create": False,
                "safe_to_append_managed_block": False,
                "safe_to_overwrite_whole_file": False,
                "reason": "Path is tracked in Git index",
            }

        if rel_posix in git_state["head_paths"]:
            return {
                "path": rel_posix,
                "status": "staged_delete",
                "git_state": "tracked",
                "safe_to_create": False,
                "safe_to_append_managed_block": False,
                "safe_to_overwrite_whole_file": False,
                "reason": "Path exists in HEAD (staged deletion or sparse exclusion)",
            }

    disk_coll = _find_disk_case_collision(toplevel, rel_posix)
    if disk_coll is not None:
        return {
            "path": rel_posix,
            "status": "case_collision",
            "git_state": "untracked",
            "safe_to_create": False,
            "safe_to_append_managed_block": False,
            "safe_to_overwrite_whole_file": False,
            "reason": f"Case-insensitive collision on disk with {disk_coll!r}",
        }

    if target.exists():
        if target.is_dir():
            return {
                "path": rel_posix,
                "status": "directory_collision",
                "git_state": "untracked",
                "safe_to_create": False,
                "safe_to_append_managed_block": False,
                "safe_to_overwrite_whole_file": False,
                "reason": "Target path already exists as a directory",
            }
        is_ignored = False
        if git_state is not None:
            is_ignored = rel_posix in git_state["ignored_paths"] or any(
                rel_posix.startswith(ig.rstrip("/") + "/") for ig in git_state["ignored_paths"]
            )
            if not is_ignored:
                ig_probe = _check_git_ignore(toplevel, [rel_posix])
                if ig_probe.get("status") != "ok":
                    return {
                        "path": rel_posix,
                        "status": "unknown",
                        "git_state": "unknown",
                        "safe_to_create": False,
                        "safe_to_append_managed_block": False,
                        "safe_to_overwrite_whole_file": False,
                        "probe_error": ig_probe.get("probe_error"),
                        "reason": f"Git check-ignore failed ({ig_probe.get('probe_error')})",
                    }
                is_ignored = bool(ig_probe["paths"].get(rel_posix, {}).get("ignored"))
        if is_ignored:
            insp = _safe_inspect_confined_file(toplevel, target)
            if insp["status"] != "ok":
                kind_map = {
                    "oversized_file": ("oversized_file", "untracked"),
                    "symlink_hazard": ("symlink_hazard", "untracked"),
                    "containment_violation": ("symlink_hazard", "untracked"),
                    "ownership_mismatch": ("unreadable_file", "unknown"),
                }
                st_out, gs_out = kind_map.get(str(insp.get("kind")), ("unreadable_file", "unknown"))
                return {
                    "path": rel_posix,
                    "status": st_out,
                    "git_state": gs_out,
                    "safe_to_create": False,
                    "safe_to_append_managed_block": False,
                    "safe_to_overwrite_whole_file": False,
                    "reason": str(insp.get("reason") or "Cannot inspect existing ignored file"),
                }
            raw = insp["bytes"]
            payload = raw[3:] if raw.startswith(b"\xef\xbb\xbf") else raw
            try:
                text = payload.decode("utf-8")
            except UnicodeDecodeError:
                return {
                    "path": rel_posix,
                    "status": "non_utf8_file",
                    "git_state": "untracked",
                    "safe_to_create": False,
                    "safe_to_append_managed_block": False,
                    "safe_to_overwrite_whole_file": False,
                    "reason": "Existing ignored file is not valid UTF-8",
                }
            parsed = _parse_managed_block(text)
            if parsed is not None:
                if parsed.get("malformed"):
                    return {
                        "path": rel_posix,
                        "status": "malformed_managed_block",
                        "git_state": "untracked",
                        "safe_to_create": False,
                        "safe_to_append_managed_block": False,
                        "safe_to_overwrite_whole_file": False,
                        "reason": "Existing ignored file has malformed Indraloom markers",
                    }
                if parsed["body_digest"] != parsed["header_digest"]:
                    return {
                        "path": rel_posix,
                        "status": "user_edited_managed_block",
                        "git_state": "untracked",
                        "safe_to_create": False,
                        "safe_to_append_managed_block": False,
                        "safe_to_overwrite_whole_file": False,
                        "reason": "Existing ignored file has user-modified managed block",
                    }
                return {
                    "path": rel_posix,
                    "status": "ignored_managed",
                    "git_state": "untracked",
                    "safe_to_create": False,
                    "safe_to_append_managed_block": True,
                    "safe_to_overwrite_whole_file": False,
                    "reason": "Existing ignored file with verified Indraloom managed block",
                }
            return {
                "path": rel_posix,
                "status": "ignored_unowned",
                "git_state": "untracked",
                "safe_to_create": False,
                "safe_to_append_managed_block": True,
                "safe_to_overwrite_whole_file": False,
                "reason": "Existing ignored file without verified Indraloom markers (unowned)",
            }
        return {
            "path": rel_posix,
            "status": "untracked_user_file",
            "git_state": "untracked",
            "safe_to_create": False,
            "safe_to_append_managed_block": False,
            "safe_to_overwrite_whole_file": False,
            "reason": "Existing untracked non-ignored user file",
        }

    return {
        "path": rel_posix,
        "status": "absent_safe",
        "git_state": "untracked",
        "safe_to_create": True,
        "safe_to_append_managed_block": False,
        "safe_to_overwrite_whole_file": False,
        "reason": "Absent in working tree, index, and HEAD",
    }


def _escape_gitignore_literal(rel_posix: str) -> str:
    """Return a repo-root-anchored literal gitignore rule for rel_posix."""
    out: list[str] = []
    for idx, ch in enumerate(rel_posix):
        if ch in ("\\", "[", "]", "*", "?"):
            out.append("\\" + ch)
        elif idx == 0 and ch in ("#", "!"):
            out.append("\\" + ch)
        else:
            out.append(ch)
    res = "".join(out)
    if res.endswith(" "):
        res = res[:-1] + "\\ "
    return "/" + res


# ---------------------------------------------------------------------------
# Managed blocks & info/exclude helpers
# ---------------------------------------------------------------------------


def _render_managed_block(body: str, *, version: str = "1", newline: str = "\n") -> tuple[str, str]:
    norm_body = body.replace("\r\n", "\n").strip("\n")
    digest = _sha256_text_norm(norm_body)
    lines = [
        f"<!-- indraloom:start v={version} sha256={digest} -->",
        *norm_body.split("\n"),
        "<!-- indraloom:end -->",
    ]
    return newline.join(lines) + newline, digest


def _parse_managed_block(text: str) -> dict[str, Any] | None:
    norm = text.replace("\r\n", "\n")
    m_start = _MANAGED_BLOCK_START_RE.search(norm)
    m_end = _MANAGED_BLOCK_END_RE.search(norm)
    if m_start is None and m_end is None:
        return None
    if m_start is None or m_end is None or m_end.start() < m_start.end():
        return {"malformed": True, "header_digest": None, "body_digest": None}
    body_raw = norm[m_start.end() : m_end.start()]
    body_clean = body_raw.strip("\n")
    return {
        "malformed": False,
        "start": m_start.start(),
        "end": m_end.end(),
        "version": m_start.group("version"),
        "header_digest": m_start.group("sha256"),
        "body": body_clean,
        "body_digest": _sha256_text_norm(body_clean),
    }


def _apply_managed_block_to_bytes(
    raw: bytes | None,
    body: str,
    *,
    expected_digest: str | None = None,
) -> tuple[bytes, dict[str, Any]]:
    if raw is None:
        rendered, digest = _render_managed_block(body, newline="\n")
        return rendered.encode("utf-8"), {
            "digest": digest,
            "version": "1",
            "newline": "\n",
            "has_bom": False,
        }

    has_bom = raw.startswith(b"\xef\xbb\xbf")
    payload = raw[3:] if has_bom else raw
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise IntegrationError(f"Cannot safely update non-UTF-8 file: {exc}") from exc

    newline = "\r\n" if "\r\n" in text else "\n"
    norm = text.replace("\r\n", "\n")
    parsed = _parse_managed_block(norm)
    rendered, new_digest = _render_managed_block(body, newline="\n")

    if parsed is not None:
        if parsed.get("malformed"):
            raise IntegrationError("Existing managed block markers are malformed; refusing to overwrite")
        if parsed["body_digest"] != parsed["header_digest"] or (
            expected_digest is not None and parsed["body_digest"] != expected_digest
        ):
            raise IntegrationError("Managed block was edited by user; refusing to overwrite user edits")
        before = norm[: parsed["start"]]
        after = norm[parsed["end"] :]
        if after.startswith("\n"):
            after = after[1:]
        new_norm = before + rendered + after
    else:
        if norm and not norm.endswith("\n"):
            norm += "\n"
        if norm and not norm.endswith("\n\n"):
            norm += "\n"
        new_norm = norm + rendered

    out_text = new_norm.replace("\n", newline)
    out_bytes = (b"\xef\xbb\xbf" if has_bom else b"") + out_text.encode("utf-8")
    return out_bytes, {
        "digest": new_digest,
        "version": "1",
        "newline": newline,
        "has_bom": has_bom,
    }


def _remove_managed_block_from_bytes(raw: bytes, *, expected_digest: str) -> tuple[bytes, bool, str | None]:
    has_bom = raw.startswith(b"\xef\xbb\xbf")
    payload = raw[3:] if has_bom else raw
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError:
        return raw, False, "non_utf8_file"

    newline = "\r\n" if "\r\n" in text else "\n"
    norm = text.replace("\r\n", "\n")
    parsed = _parse_managed_block(norm)
    if parsed is None:
        return raw, False, "managed_block_missing"
    if parsed.get("malformed"):
        return raw, False, "malformed_managed_block"
    if parsed["body_digest"] != parsed["header_digest"] or parsed["body_digest"] != expected_digest:
        return raw, False, "user_edited_managed_block"

    before = norm[: parsed["start"]]
    after = norm[parsed["end"] :]
    if after.startswith("\n"):
        after = after[1:]
    if before.endswith("\n\n") and not after:
        before = before[:-1]
    new_norm = (before + after).lstrip("\n") if not before else (before + after)
    out_text = new_norm.replace("\n", newline)
    out_bytes = (b"\xef\xbb\xbf" if has_bom else b"") + out_text.encode("utf-8")
    return out_bytes, True, None


def _split_exclude_text(text: str) -> tuple[list[str], list[str], list[str], str]:
    if text.startswith("\ufeff"):
        text = text[1:]
    newline = "\r\n" if "\r\n" in text else "\n"
    lines = text.replace("\r\n", "\n").splitlines()
    before_lines: list[str] = []
    managed_lines: list[str] = []
    after_lines: list[str] = []
    state = "before"
    for line in lines:
        if state == "before" and line.strip() == _EXCLUDE_BLOCK_START:
            state = "inside"
            continue
        if state == "inside" and line.strip() == _EXCLUDE_BLOCK_END:
            state = "after"
            continue
        if state == "before":
            before_lines.append(line)
        elif state == "inside":
            managed_lines.append(line)
        else:
            after_lines.append(line)
    if state == "inside":
        raise IntegrationError("Malformed unclosed Indraloom block in info/exclude")
    return before_lines, managed_lines, after_lines, newline


def _update_exclude_bytes(
    raw: bytes | None, add_patterns: list[str], remove_patterns: list[str]
) -> tuple[bytes, list[str], list[str]]:
    has_bom = raw is not None and raw.startswith(b"\xef\xbb\xbf")
    payload = raw[3:] if has_bom else raw
    try:
        text = payload.decode("utf-8") if payload is not None else ""
    except UnicodeDecodeError as exc:
        raise IntegrationError(f"Cannot safely update non-UTF-8 info/exclude: {exc}") from exc
    before_lines, managed_lines, after_lines, newline = _split_exclude_text(text)
    outside_set = {ln for ln in (before_lines + after_lines) if ln and not ln.lstrip().startswith("#")}
    pre_existing = [pat for pat in add_patterns if pat in outside_set]

    current_managed = list(managed_lines)
    remove_set = set(remove_patterns)
    current_managed = [ln for ln in current_managed if ln not in remove_set]
    owned_added: list[str] = []
    for pat in add_patterns:
        if pat in outside_set:
            continue
        owned_added.append(pat)
        if pat not in current_managed:
            current_managed.append(pat)

    out_lines: list[str] = [*before_lines]
    if current_managed:
        if out_lines and out_lines[-1] != "":
            out_lines.append("")
        out_lines.append(_EXCLUDE_BLOCK_START)
        out_lines.extend(current_managed)
        out_lines.append(_EXCLUDE_BLOCK_END)
    out_lines.extend(after_lines)
    while out_lines and out_lines[-1] == "":
        out_lines.pop()
    rendered = (newline.join(out_lines) + newline) if out_lines else ""
    out_bytes = (b"\xef\xbb\xbf" if has_bom else b"") + rendered.encode("utf-8")
    return out_bytes, owned_added, pre_existing


# ---------------------------------------------------------------------------
# Instruction packets & host integration planning
# ---------------------------------------------------------------------------


def _build_instruction_packet(
    ident: dict[str, Any],
    host: str,
    scope: str,
    enforcement: str,
    skill_text: str,
) -> str:
    cli_base = _cli_cmd(Path(ident["canonical_root"]))
    return (
        f"# Indraloom Host Integration ({host})\n\n"
        f"- Project root: `{ident['canonical_root']}`\n"
        f"- Repo ID: `{ident['repo_id']}` | Worktree ID: `{ident['worktree_id']}`\n"
        f"- Scope: `{scope}` | Enforcement: `{enforcement}`\n"
        f"- CLI base: `{cli_base}`\n\n"
        f"{skill_text.strip()}\n"
    )


def _validate_rel_path(rel_path: str) -> str:
    norm = rel_path.strip().replace("\\", "/")
    p = Path(norm)
    if not norm or p.is_absolute() or ".." in p.parts or norm.startswith("/") or "\x00" in norm:
        raise IntegrationError(f"Unsafe relative path: {rel_path!r}")
    return p.as_posix()


def _detect_local_files_fallback(ident: dict[str, Any], git_state: dict[str, Any] | None) -> str | None:
    if ident["is_bare"]:
        return "bare_repo_fallback"
    if git_state is not None and git_state.get("status") != "ok":
        return "git_state_unknown_fallback"
    if not ident["is_git"]:
        return "non_git_fallback"
    if ident["is_submodule"]:
        return "submodule_fallback"
    if ident["is_subdir"]:
        return "subdir_exclude_fallback"
    toplevel = Path(ident["toplevel"])
    if ident["is_linked_worktree"] or (toplevel / ".git").is_file():
        return "shared_exclude_worktree_fallback"
    assert git_state is not None
    if len(git_state["worktrees"]) > 1:
        return "shared_exclude_worktree_fallback"
    excl = git_state["exclude_path"]
    if excl is None:
        return "exclude_not_writable_fallback"
    git_dir = Path(ident["git_dir"]) if ident.get("git_dir") else None
    if git_dir is not None:
        try:
            excl_dir_res = excl.parent.resolve() if excl.parent.exists() else excl.parent
            if not excl_dir_res.is_relative_to(git_dir.resolve()):
                return "shared_exclude_worktree_fallback"
        except OSError:
            return "shared_exclude_worktree_fallback"
    try:
        excl_root = _managed_root_for(
            excl, location="exclude", toplevel=toplevel, exclude_path=excl, ident=ident
        )
    except _ManagedPathHazard:
        return "symlink_exclude_fallback"
    if _has_symlink_component(excl_root, excl):
        return "symlink_exclude_fallback"
    # Check writability without mutating repo
    if excl.exists():
        if not excl.is_file() or not os.access(excl, os.R_OK | os.W_OK):
            return "exclude_not_writable_fallback"
    else:
        probe_dir = excl.parent
        while not probe_dir.exists() and probe_dir != probe_dir.parent:
            probe_dir = probe_dir.parent
        if not os.access(probe_dir, os.W_OK):
            return "exclude_not_writable_fallback"
    return None


def _read_gemini_context_files(toplevel: Path) -> set[str]:
    cfg = toplevel / ".gemini" / "settings.json"
    if not cfg.is_file() or cfg.is_symlink():
        return set()
    try:
        data = json.loads(cfg.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return set()
    ctx = data.get("context") if isinstance(data, dict) else None
    if not isinstance(ctx, dict):
        return set()
    fn = ctx.get("fileName")
    if isinstance(fn, str):
        return {fn}
    if isinstance(fn, list):
        return {str(x) for x in fn if isinstance(x, str)}
    return set()


def _plan_local_files_targets(
    ident: dict[str, Any],
    host: str,
    git_state: dict[str, Any],
    skill_text: str,
    packet_text: str,
    cap: dict[str, Any],
    sidecar_path: str | None,
    *,
    _owned_update_files: dict[str, str] | None = None,
) -> dict[str, Any]:
    toplevel = Path(ident["toplevel"])
    standard_files = [
        "CLAUDE.md",
        "CLAUDE.local.md",
        "GEMINI.md",
        "GEMINI.local.md",
        "AGENTS.md",
        ".claude/settings.json",
        ".gemini/settings.json",
        ".mcp.json",
    ]
    inspected: dict[str, dict[str, Any]] = {
        p: _inspect_candidate_path(toplevel, p, git_state) for p in standard_files
    }
    conflicts: list[dict[str, Any]] = []
    risks: list[str] = []
    targets: list[dict[str, Any]] = []
    manual_reasons: list[str] = []

    for std_path, info in inspected.items():
        if info["status"] in (
            "tracked",
            "untracked_user_file",
            "staged_delete",
            "intent_to_add",
            "sparse_skip_worktree",
            "assume_unchanged",
            "case_collision",
            "symlink_hazard",
            "unmerged_conflict",
            "non_utf8_file",
            "malformed_managed_block",
            "user_edited_managed_block",
        ):
            conflicts.append({"kind": "preserved_existing_path", "path": std_path, **info})

    def _is_target_admissible(chosen: str, p_info: dict[str, Any], *, use_managed_block: bool) -> bool:
        if p_info["safe_to_create"]:
            return True
        if use_managed_block:
            if p_info["status"] == "ignored_managed":
                return True
            if (
                (
                    host in ("claude-code", "gemini-cli")
                    or (host in ("codex", "opencode") and chosen == "AGENTS.md")
                )
                and p_info["status"] == "ignored_unowned"
                and p_info["safe_to_append_managed_block"]
            ):
                return True
            return False
        # Whole-file targets (cursor/prime-agent/antigravity) NEVER overwrite existing unowned files;
        # only verified unmodified files owned by an active installation during update_integration are allowed.
        if _owned_update_files and chosen in _owned_update_files and p_info["status"] == "ignored_unowned":
            target_p = toplevel / chosen
            if target_p.is_file() and not target_p.is_symlink():
                try:
                    return _sha256_bytes(target_p.read_bytes()) == _owned_update_files[chosen]
                except OSError:
                    return False
        return False

    def _choose_target(primary: str, sidecar: str, *, body: str, is_skill_only: bool = False) -> None:
        use_managed_block = not is_skill_only
        chosen = _validate_rel_path(sidecar_path) if sidecar_path else primary
        p_info = inspected.get(chosen) or _inspect_candidate_path(toplevel, chosen, git_state)
        if not _is_target_admissible(chosen, p_info, use_managed_block=use_managed_block):
            if sidecar_path or primary == sidecar:
                conflicts.append({"kind": "unsafe_target_path", "path": chosen, **p_info})
                manual_reasons.append(
                    f"Requested local path {chosen!r} cannot be touched ({p_info['status']})."
                )
                return
            chosen = sidecar
            p_info = _inspect_candidate_path(toplevel, chosen, git_state)
            if not _is_target_admissible(chosen, p_info, use_managed_block=use_managed_block):
                conflicts.append({"kind": "unsafe_target_path", "path": chosen, **p_info})
                manual_reasons.append(f"Sidecar {chosen!r} cannot be created safely ({p_info['status']}).")
                return
            primary_status = inspected[primary]["status"] if primary in inspected else p_info["status"]
            manual_reasons.append(
                f"Primary path {primary!r} preserved ({primary_status}); using sidecar {chosen!r}."
            )
        targets.append(
            {
                "rel_path": chosen,
                "inspection": p_info,
                "content": body,
                "use_managed_block": use_managed_block,
                "mode": 0o644,
            }
        )
        if chosen in ("GEMINI.md", "AGENTS.md") and p_info["status"] == "absent_safe":
            risks.append(
                f"Created excluded standard filename {chosen!r}; if upstream later tracks {chosen!r}, audit will flag collision."
            )

    if host == "claude-code":
        _choose_target("CLAUDE.local.md", "INDRALOOM.claude.local.md", body=packet_text)
    elif host == "gemini-cli":
        gemini_cfg_files = _read_gemini_context_files(toplevel)
        if sidecar_path:
            _choose_target(sidecar_path, sidecar_path, body=packet_text)
        elif inspected["GEMINI.md"]["status"] == "absent_safe":
            _choose_target("GEMINI.md", "INDRALOOM.gemini.md", body=packet_text)
        else:
            _choose_target("INDRALOOM.gemini.md", "INDRALOOM.gemini.md", body=packet_text)
            if "INDRALOOM.gemini.md" not in gemini_cfg_files:
                manual_reasons.append(
                    "gemini-cli does not auto-load INDRALOOM.gemini.md without @./INDRALOOM.gemini.md import or .gemini/settings.json context.fileName."
                )
    elif host == "prime-agent":
        _choose_target(
            ".agents/skills/indraloom/SKILL.md",
            ".agents/skills/indraloom/SKILL.md",
            body=skill_text,
            is_skill_only=True,
        )
    elif host in ("codex", "opencode"):
        _choose_target("AGENTS.md", "INDRALOOM.agents.local.md", body=packet_text)
        if targets and targets[0]["rel_path"] != "AGENTS.md":
            manual_reasons.append(
                f"{host} does not auto-load {targets[0]['rel_path']} without manual attach."
            )
    elif host == "cursor":
        rule_text = (
            "---\ndescription: Indraloom SDLC & M0-M5 assurance bootstrap\nalwaysApply: true\n---\n\n"
            + packet_text
        )
        _choose_target(
            ".cursor/rules/indraloom.mdc", ".cursor/rules/indraloom.mdc", body=rule_text, is_skill_only=True
        )
    elif host == "antigravity":
        _choose_target(
            ".agents/skills/indraloom/SKILL.md",
            ".agents/skills/indraloom/SKILL.md",
            body=skill_text,
            is_skill_only=True,
        )

    # Check gitignore negations & pre-existing exclude patterns
    exclude_patterns: list[str] = []
    pre_existing_excludes: list[str] = []
    excl_path = git_state["exclude_path"]
    if excl_path and excl_path.is_file():
        raw_excl = excl_path.read_bytes()
        excl_payload = raw_excl[3:] if raw_excl.startswith(b"\xef\xbb\xbf") else raw_excl
        try:
            excl_text = excl_payload.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise IntegrationError(f"Cannot safely read non-UTF-8 info/exclude: {exc}") from exc
        before_lines, managed_lines, after_lines, _ = _split_exclude_text(excl_text)
        outside_set = {ln for ln in (before_lines + after_lines) if ln and not ln.lstrip().startswith("#")}
        managed_set = set(managed_lines)
    else:
        outside_set = set()
        managed_set = set()

    target_rel_paths = [t["rel_path"] for t in targets]
    ignore_probe = _check_git_ignore(toplevel, target_rel_paths)
    admitted_targets: list[dict[str, Any]] = []
    if ignore_probe.get("status") != "ok":
        for t in targets:
            conflicts.append(
                {
                    "kind": "git_ignore_probe_unknown",
                    "path": t["rel_path"],
                    "reason": ignore_probe.get("probe_error") or "git check-ignore failed",
                }
            )
        manual_reasons.append(
            f"Git check-ignore probe failed ({ignore_probe.get('probe_error')}); local-files target blocked."
        )
    else:
        ig_paths = ignore_probe.get("paths", {})
        for t in targets:
            rel_p = t["rel_path"]
            pat = _escape_gitignore_literal(rel_p)
            t["exclude_pattern"] = pat
            ig = ig_paths.get(rel_p, {})
            if ig.get("negated"):
                conflicts.append(
                    {
                        "kind": "gitignore_negation",
                        "path": rel_p,
                        "source": ig.get("source"),
                        "pattern": ig.get("pattern"),
                        "reason": f"Negation rule {ig.get('pattern')!r} in {ig.get('source')} overrides info/exclude",
                    }
                )
                risks.append(
                    f"Git ignore negation {ig.get('pattern')!r} in {ig.get('source')} prevents safely ignoring {rel_p!r}."
                )
                continue
            admitted_targets.append(t)
            if pat in outside_set:
                pre_existing_excludes.append(pat)
            elif (
                t["inspection"]["status"] in ("ignored_unowned", "ignored_managed")
                and ig.get("ignored")
                and pat not in managed_set
            ):
                # Already ignored by another existing rule (e.g., *.local.md in .gitignore); no info/exclude entry needed
                pass
            else:
                exclude_patterns.append(pat)

    targets = admitted_targets

    if manual_reasons or not targets or not cap["installed"]:
        effective_cap = "manual_required"
    else:
        effective_cap = (
            cap["capability_level"] if cap["capability_level"] != "manual_required" else "installed"
        )

    return {
        "inspected_paths": inspected,
        "targets": targets,
        "exclude_patterns": exclude_patterns,
        "pre_existing_excludes": pre_existing_excludes,
        "conflicts": conflicts,
        "risks": risks,
        "manual_reasons": manual_reasons,
        "host_capability": effective_cap,
    }


def _plan_external_artifacts(
    ident: dict[str, Any],
    host: str,
    enforcement: str,
    skill_text: str,
    packet_text: str,
    cap: dict[str, Any],
) -> dict[str, Any]:
    wt_root = worktree_storage_root(Path(ident["canonical_root"]), create=False)
    launchers_dir = wt_root / "launchers"
    canonical_root = Path(ident["canonical_root"])
    files: list[dict[str, Any]] = []
    manual_packet: str | None = None
    launcher_path: str | None = None

    if host == "claude-code":
        prompt_path = launchers_dir / "claude-append-prompt.md"
        mcp_path = launchers_dir / "claude-mcp.json"
        sh_path = launchers_dir / "claude-code.sh"
        mcp_payload = (
            json.dumps({"mcpServers": {"indraloom": _mcp_server_entry(canonical_root)}}, indent=2) + "\n"
        )
        bin_path = cap.get("binary_path") or "claude"
        extra_settings = ""
        if enforcement == "local-enforce" and "--settings" in cap.get("flags", []):
            settings_path = launchers_dir / "claude-settings.json"
            stop_cmd = _cli_cmd(canonical_root, "--json", "hook", "stop")
            settings_payload = (
                json.dumps(
                    {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": stop_cmd}]}]}},
                    indent=2,
                )
                + "\n"
            )
            files.append(
                {
                    "path": str(settings_path),
                    "kind": "external_json",
                    "content": settings_payload,
                    "mode": 0o600,
                }
            )
            extra_settings = f" --settings {shlex.quote(str(settings_path))}"

        sh_content = (
            "#!/usr/bin/env sh\n"
            "set -eu\n"
            f"cd {shlex.quote(str(canonical_root))}\n"
            f"exec {shlex.quote(bin_path)} "
            f"--append-system-prompt-file {shlex.quote(str(prompt_path))} "
            f"--mcp-config {shlex.quote(str(mcp_path))}"
            f'{extra_settings} "$@"\n'
        )
        files.extend(
            [
                {"path": str(prompt_path), "kind": "external_prompt", "content": packet_text, "mode": 0o600},
                {"path": str(mcp_path), "kind": "external_mcp", "content": mcp_payload, "mode": 0o600},
                {"path": str(sh_path), "kind": "external_launcher", "content": sh_content, "mode": 0o700},
            ]
        )
        launcher_path = str(sh_path)
        if not cap["installed"] or not cap["supports_external_autoload"]:
            manual_packet = packet_text
            host_cap = "manual_required"
        else:
            host_cap = "enforced" if enforcement == "local-enforce" and extra_settings else "installed"
    elif host == "prime-agent":
        skill_path = launchers_dir / "prime-agent-skill" / "SKILL.md"
        sh_path = launchers_dir / "prime-agent.sh"
        bin_path = cap.get("binary_path") or "prime-agent"
        sh_content = (
            "#!/usr/bin/env sh\n"
            "set -eu\n"
            f"exec {shlex.quote(bin_path)} "
            f"--cwd {shlex.quote(str(canonical_root))} "
            f'--skill {shlex.quote(str(skill_path))} "$@"\n'
        )
        files.extend(
            [
                {"path": str(skill_path), "kind": "external_skill", "content": skill_text, "mode": 0o600},
                {"path": str(sh_path), "kind": "external_launcher", "content": sh_content, "mode": 0o700},
            ]
        )
        launcher_path = str(sh_path)
        if not cap["installed"] or not cap["supports_external_autoload"]:
            manual_packet = packet_text
            host_cap = "manual_required"
        else:
            host_cap = "installed"
    else:
        packet_path = launchers_dir / f"{host}-instructions.md"
        files.append(
            {"path": str(packet_path), "kind": "external_packet", "content": packet_text, "mode": 0o600}
        )
        manual_packet = packet_text
        host_cap = "manual_required"

    return {
        "files": files,
        "launcher_path": launcher_path,
        "manual_packet": manual_packet,
        "host_capability": host_cap,
    }


def _compute_diffs(items: list[dict[str, Any]], *, is_repo: bool, root: Path) -> list[dict[str, Any]]:
    diffs: list[dict[str, Any]] = []
    for item in items:
        p = Path(item["path"]) if not is_repo else (root / item["rel_path"])
        before_bytes: bytes | None = None
        try:
            base = root if is_repo else _managed_root_for(p, location="external")
            insp = _safe_inspect_confined_file(base, p)
            if insp["status"] == "ok":
                before_bytes = insp["bytes"]
        except _ManagedPathHazard:
            before_bytes = None
        if item.get("use_managed_block"):
            after_bytes, block_meta = _apply_managed_block_to_bytes(before_bytes, item["content"])
        else:
            after_bytes = item["content"].encode("utf-8")
            block_meta = None
        diffs.append(
            {
                "path": item.get("rel_path", item.get("path")),
                "abs_path": str(p),
                "kind": item.get("kind", "repo_file"),
                "existed_before": before_bytes is not None,
                "before_sha256": _sha256_bytes(before_bytes) if before_bytes is not None else None,
                "after_sha256": _sha256_bytes(after_bytes),
                "block_meta": block_meta,
            }
        )
    return diffs


def preview_integration(
    root: Path,
    host: str,
    *,
    scope: str = "external",
    enforcement: str = "local-enforce",
    confirm_local_files: bool = False,
    sidecar_path: str | None = None,
    probe_fn: Callable[[str], dict[str, Any]] | None = None,
    _owned_update_files: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Strictly read-only transactional preview of a host integration plan."""
    if host not in ALL_HOSTS:
        raise IntegrationError(f"Unsupported host: {host!r}")
    if scope not in VALID_SCOPES:
        raise IntegrationError(f"Unsupported scope: {scope!r}")
    if enforcement not in VALID_ENFORCEMENTS:
        raise IntegrationError(f"Unsupported enforcement mode: {enforcement!r}")
    if host in TEAM_ONLY_HOSTS and scope != "shared":
        raise IntegrationError(
            f"Host {host!r} is strictly forbidden in {scope!r} scope; use scope='shared' for team opt-in."
        )

    ident = resolve_repo_identity(Path(root))
    canonical_root = Path(ident["canonical_root"])
    cap = probe_fn(host) if probe_fn is not None else probe_host_capabilities(host)
    skill_text = _load_packaged_skill()
    git_state = _git_index_and_tree_state(ident)

    effective_scope = scope
    fallback_reason: str | None = None
    risks: list[str] = []
    conflicts: list[dict[str, Any]] = []
    exclude_patterns: list[str] = []
    pre_existing_excludes: list[str] = []
    inspected_paths: dict[str, Any] = {}
    repo_targets: list[dict[str, Any]] = []

    if scope == "local-files":
        fallback_reason = _detect_local_files_fallback(ident, git_state)
        if fallback_reason is not None:
            effective_scope = "external"
            risks.append(f"Automatic fallback from local-files to external: {fallback_reason}.")
            if fallback_reason == "git_state_unknown_fallback" and git_state is not None:
                conflicts.append(
                    {
                        "kind": "git_probe_unknown",
                        "path": None,
                        "reason": git_state.get("probe_error") or "Git repository state is unknown",
                        "probe_errors": git_state.get("probe_errors", []),
                    }
                )

    packet_text = _build_instruction_packet(ident, host, effective_scope, enforcement, skill_text)

    if effective_scope == "external":
        ext_plan = _plan_external_artifacts(ident, host, enforcement, skill_text, packet_text, cap)
        ext_files = ext_plan["files"]
        launcher_path = ext_plan["launcher_path"]
        manual_packet = ext_plan["manual_packet"]
        host_capability = ext_plan["host_capability"]
        if host_capability == "manual_required":
            risks.append(
                f"Host {host!r} requires manual instruction attachment in external mode (cannot guarantee auto-load)."
            )
    elif effective_scope == "local-files":
        assert git_state is not None
        lf = _plan_local_files_targets(
            ident,
            host,
            git_state,
            skill_text,
            packet_text,
            cap,
            sidecar_path,
            _owned_update_files=_owned_update_files,
        )
        inspected_paths = lf["inspected_paths"]
        repo_targets = lf["targets"]
        exclude_patterns = lf["exclude_patterns"]
        pre_existing_excludes = lf["pre_existing_excludes"]
        conflicts.extend(lf["conflicts"])
        risks.extend(lf["risks"])
        host_capability = lf["host_capability"]
        ext_plan = _plan_external_artifacts(ident, host, enforcement, skill_text, packet_text, cap)
        ext_files = ext_plan["files"]
        launcher_path = ext_plan["launcher_path"]
        manual_packet = ext_plan["manual_packet"] if host_capability == "manual_required" else None
        risks.append(
            "Git info/exclude does not prevent explicit `git add -f` or upstream tracking of the same filename."
        )
    else:  # shared
        if host == "git-hooks" and (not ident["is_git"] or ident["is_bare"]):
            raise IntegrationError("Cannot integrate git-hooks outside a non-bare Git repository")
        specs = _host_files(canonical_root, host)
        for item in specs:
            rel_p = item["path"]
            target_p = canonical_root / rel_p
            if _has_symlink_component(canonical_root, target_p):
                conflicts.append({"kind": "symlink_hazard", "path": rel_p, "reason": "Symlink target"})
            content = json.dumps(item["data"], indent=2) + "\n" if "data" in item else str(item["content"])
            if item["kind"] == "executable" and target_p.exists():
                existing_txt = target_p.read_text(encoding="utf-8", errors="ignore")
                if "# managed-by: indraloom" not in existing_txt:
                    conflicts.append(
                        {
                            "kind": "unmanaged_hook",
                            "path": rel_p,
                            "reason": "Existing unmanaged executable hook will be preserved and not overwritten",
                        }
                    )
            repo_targets.append(
                {
                    "rel_path": rel_p,
                    "kind": item["kind"],
                    "spec": item,
                    "content": content,
                    "use_managed_block": False,
                }
            )
        ext_files = []
        launcher_path = None
        manual_packet = None
        host_capability = (
            "enforced" if host in TEAM_ONLY_HOSTS else ("installed" if cap["installed"] else "generated")
        )

    if enforcement == "team-enforce" and effective_scope != "shared":
        risks.append(
            "team-enforce cannot enforce CI/branch protection from personal external/local-files installs."
        )

    repo_diffs = (
        _compute_diffs(repo_targets, is_repo=True, root=Path(ident["toplevel"])) if repo_targets else []
    )
    ext_diffs = _compute_diffs(ext_files, is_repo=False, root=canonical_root) if ext_files else []
    managed_diffs = [*repo_diffs, *ext_diffs]

    actions = [
        *[
            {"kind": "write_external", "path": d["abs_path"], "existed_before": d["existed_before"]}
            for d in ext_diffs
        ],
        *(
            [
                {
                    "kind": "update_git_exclude",
                    "path": str(git_state["exclude_path"]),
                    "patterns": exclude_patterns,
                }
            ]
            if effective_scope == "local-files"
            and exclude_patterns
            and git_state
            and git_state["exclude_path"]
            else []
        ),
        *[
            {
                "kind": "update_managed_block"
                if t.get("use_managed_block")
                and t.get("inspection", {}).get("status") in ("ignored_unowned", "ignored_managed")
                else "write_repo_file",
                "path": t["rel_path"],
                "existed_before": d["existed_before"],
            }
            for t, d in zip(repo_targets, repo_diffs)
        ],
    ]

    uninstall_instructions = [
        f"Run `uninstall_integration({str(canonical_root)!r}, preview_only=True)` then `preview_only=False`.",
        "Only owned files/blocks with matching digests are removed; user edits and pre-existing excludes are preserved.",
    ]

    digest_basis = {
        "repo_id": ident["repo_id"],
        "worktree_id": ident["worktree_id"],
        "canonical_root": ident["canonical_root"],
        "git_kind": ident["git_kind"],
        "head": ident["head"],
        "git_state_status": git_state.get("status") if git_state else None,
        "git_probe_error": git_state.get("probe_error") if git_state else None,
        "host": host,
        "requested_scope": scope,
        "scope": effective_scope,
        "fallback_reason": fallback_reason,
        "enforcement": enforcement,
        "host_capability": host_capability,
        "probed_capability": {
            "installed": cap.get("installed"),
            "version": cap.get("version"),
            "binary_path": cap.get("binary_path"),
            "flags": cap.get("flags"),
        },
        "actions": actions,
        "managed_diffs": managed_diffs,
        "exclude_patterns": exclude_patterns,
        "pre_existing_excludes": pre_existing_excludes,
        "conflicts": conflicts,
        "risks": risks,
        "uninstall_instructions": uninstall_instructions,
        "sidecar_path": sidecar_path,
        "owned_update_files": sorted(_owned_update_files.items()) if _owned_update_files else [],
    }
    plan_digest = _canon_digest("indraloom.install_plan/v1", digest_basis)

    return {
        "schema": "indraloom.install_preview/v1",
        "read_only": True,
        "plan_digest": plan_digest,
        "repo_identity": ident,
        "host": host,
        "requested_scope": scope,
        "scope": effective_scope,
        "fallback_reason": fallback_reason,
        "enforcement": enforcement,
        "requires_confirm_local_files": effective_scope == "local-files",
        "confirm_local_files": confirm_local_files,
        "git_state_status": git_state.get("status") if git_state else None,
        "probe_error": git_state.get("probe_error") if git_state else None,
        "probe_errors": git_state.get("probe_errors", []) if git_state else [],
        "host_capabilities": cap,
        "capability_axes": cap.get("capability_axes"),
        "host_capability": host_capability,
        "launcher_path": launcher_path,
        "manual_packet": manual_packet,
        "inspected_paths": inspected_paths,
        "actions": actions,
        "managed_diffs": managed_diffs,
        "exclude_patterns": exclude_patterns,
        "pre_existing_excludes": pre_existing_excludes,
        "conflicts": conflicts,
        "risks": risks,
        "uninstall_instructions": uninstall_instructions,
        "_internal": {
            "repo_targets": repo_targets,
            "ext_files": ext_files,
            "exclude_path": str(git_state["exclude_path"])
            if git_state and git_state.get("exclude_path")
            else None,
        },
    }


# ---------------------------------------------------------------------------
# Transactional Journal, Recovery & Apply
# ---------------------------------------------------------------------------


def _installations_dir() -> Path:
    return external_roots()["data"] / "installations"


def _journal_dir() -> Path:
    return _installations_dir() / "journal"


def _snapshot_for_journal(path: Path, *, base: Path | None = None) -> dict[str, Any]:
    if base is None:
        base = _managed_root_for(path, location="external")
    insp = _safe_inspect_confined_file(base, path)
    if insp["status"] == "hazard":
        raise _ManagedPathHazard(
            str(insp["kind"]),
            str(path),
            str(insp["reason"]),
            recovery_guidance=insp.get("recovery_guidance"),
        )
    if insp["status"] == "missing":
        return {"path": str(path), "existed": False, "mode": None, "content_b64": None, "sha256": None}
    raw = insp["bytes"]
    return {
        "path": str(path),
        "existed": True,
        "mode": insp["mode"],
        "content_b64": base64.b64encode(raw).decode("ascii"),
        "sha256": insp["sha256"],
    }


def _write_exclusive_new_file(
    path: Path, data: bytes, *, mode: int = 0o600, base: Path | None = None
) -> None:
    """Create a brand-new file exclusively (O_CREAT|O_EXCL|O_WRONLY) without following symlinks."""
    eff_base = base if base is not None else path.parent
    _safe_write_confined_file(eff_base, path, data, mode=mode, exclusive=True, create_parents=False)


def _restore_from_backups(
    backups: list[dict[str, Any]],
    *,
    steps: list[dict[str, Any]] | None = None,
    strict_steps: bool = False,
    planned_repo_paths: list[str] | None = None,
    toplevel: Path | None = None,
    exclude_path: str | None = None,
    _mid_rollback_hook: Callable[[str], None] | None = None,
) -> list[dict[str, Any]]:
    """Roll back journal backups safely within confined roots; refuse symlinks, escapes, and unproved writes."""

    def _entry_base(target: Path, step: dict[str, Any] | None, *, force_location: str | None = None) -> Path:
        loc = force_location or (str(step.get("location")) if step and step.get("location") else "")
        if not loc:
            if exclude_path and str(target) == exclude_path:
                loc = "exclude"
            elif toplevel is not None:
                try:
                    _confined_rel_path(toplevel, target)
                    loc = "repo"
                except _ManagedPathHazard:
                    loc = "external"
            else:
                loc = "external"
        return _managed_root_for(
            target,
            location=loc,
            toplevel=toplevel,
            exclude_path=Path(exclude_path) if exclude_path else None,
        )

    if not strict_steps:
        conflicts_legacy: list[dict[str, Any]] = []
        for entry in reversed(backups):
            target = Path(entry["path"])
            try:
                base = _entry_base(target, None)
                insp = _safe_inspect_confined_file(base, target)
                if insp["status"] == "hazard":
                    conflicts_legacy.append(
                        {
                            "kind": insp["kind"],
                            "path": entry["path"],
                            "reason": insp["reason"],
                            "recovery_guidance": insp.get("recovery_guidance", f"Inspect {entry['path']!r}."),
                        }
                    )
                    continue
                if not entry["existed"]:
                    if insp["status"] == "ok":
                        _safe_unlink_confined_file(
                            base,
                            target,
                            expected_sha256=insp["sha256"],
                            pre_unlink_hook=_mid_rollback_hook,
                        )
                else:
                    raw = base64.b64decode(entry["content_b64"])
                    _safe_write_confined_file(
                        base,
                        target,
                        raw,
                        mode=entry["mode"] or 0o600,
                        exclusive=(insp["status"] == "missing"),
                        expected_preimage_sha256=insp["sha256"] if insp["status"] == "ok" else None,
                        create_parents=False,
                        pre_commit_hook=_mid_rollback_hook,
                    )
            except _ManagedPathHazard as exc:
                conflicts_legacy.append(
                    {
                        "kind": exc.kind,
                        "path": entry["path"],
                        "reason": exc.reason,
                        "recovery_guidance": exc.recovery_guidance,
                    }
                )
        return conflicts_legacy

    step_list = list(steps or [])
    latest_step_by_path: dict[str, dict[str, Any]] = {}
    for st in step_list:
        if isinstance(st, dict) and st.get("path"):
            latest_step_by_path[str(st["path"])] = st

    conflicts: list[dict[str, Any]] = []
    preserved_repo_rel_paths: set[str] = set()

    # 1. Roll back non-exclude entries in reverse order first
    exclude_entries: list[dict[str, Any]] = []
    for entry in reversed(backups):
        p_str = entry["path"]
        step = latest_step_by_path.get(p_str)
        if (exclude_path and p_str == exclude_path) or (step and step.get("location") == "exclude"):
            exclude_entries.append(entry)
            continue

        target = Path(p_str)
        rel_p = step.get("rel_path") if step else None
        is_repo = bool(
            (step and step.get("location") == "repo") or (toplevel and target.is_relative_to(toplevel))
        )
        if is_repo and rel_p is None and toplevel is not None:
            try:
                rel_p = target.relative_to(toplevel).as_posix()
            except ValueError:
                rel_p = None

        try:
            base = _entry_base(target, step)
        except _ManagedPathHazard as exc:
            conflicts.append(
                {
                    "kind": exc.kind,
                    "path": p_str,
                    "reason": exc.reason,
                    "recovery_guidance": exc.recovery_guidance,
                }
            )
            if is_repo and rel_p:
                preserved_repo_rel_paths.add(rel_p)
            continue

        insp = _safe_inspect_confined_file(base, target)
        if insp["status"] == "hazard":
            conflicts.append(
                {
                    "kind": insp["kind"],
                    "path": p_str,
                    "reason": insp["reason"],
                    "recovery_guidance": insp.get("recovery_guidance", f"Inspect {p_str!r} manually."),
                }
            )
            if is_repo and rel_p:
                preserved_repo_rel_paths.add(rel_p)
            continue

        committed = bool(
            step
            and step.get("status") == "committed"
            and step.get("actual_action") in ("created", "updated", "deleted")
        )
        if not committed:
            # No committed proof that installer created/modified target.
            # NEVER unlink/revert an unowned or externally-created file!
            if insp["status"] != "missing":
                conflicts.append(
                    {
                        "kind": "uncommitted_or_external_file_preserved",
                        "path": p_str,
                        "reason": (
                            f"Preserved {p_str!r}: no committed installer write proof "
                            f"(step status={step.get('status') if step else 'none'}). "
                            "Another actor may have created or modified it."
                        ),
                        "recovery_guidance": (
                            f"Inspect {p_str!r} manually; keep its ignore rule in .git/info/exclude "
                            "or remove/relocate the file before resolving."
                        ),
                    }
                )
                if is_repo and rel_p:
                    preserved_repo_rel_paths.add(rel_p)
            continue

        action = step.get("actual_action")
        if action == "deleted":
            if insp["status"] != "missing":
                conflicts.append(
                    {
                        "kind": "external_file_created_after_delete",
                        "path": p_str,
                        "reason": f"Preserved {p_str!r}: file exists on disk after delete step.",
                        "recovery_guidance": f"Inspect {p_str!r} manually.",
                    }
                )
                if is_repo and rel_p:
                    preserved_repo_rel_paths.add(rel_p)
            elif entry.get("existed") and entry.get("content_b64") is not None:
                raw = base64.b64decode(entry["content_b64"])
                try:
                    _safe_write_confined_file(
                        base,
                        target,
                        raw,
                        mode=entry["mode"] or 0o600,
                        exclusive=True,
                        create_parents=True,
                        pre_commit_hook=_mid_rollback_hook,
                    )
                except _ManagedPathHazard as exc:
                    conflicts.append(
                        {
                            "kind": exc.kind,
                            "path": p_str,
                            "reason": exc.reason,
                            "recovery_guidance": exc.recovery_guidance,
                        }
                    )
                    if is_repo and rel_p:
                        preserved_repo_rel_paths.add(rel_p)
            continue

        # action in ("created", "updated")
        expected_post = step.get("expected_postimage_sha256")
        if insp["status"] == "missing":
            continue
        cur_sha = insp["sha256"]
        if not expected_post or cur_sha != expected_post:
            conflicts.append(
                {
                    "kind": "postimage_sha256_mismatch",
                    "path": p_str,
                    "reason": (
                        f"Preserved {p_str!r}: current SHA-256 ({cur_sha}) does not match "
                        f"expected committed postimage ({expected_post})."
                    ),
                    "recovery_guidance": (
                        f"Inspect external modifications in {p_str!r} manually before removing or reverting."
                    ),
                }
            )
            if is_repo and rel_p:
                preserved_repo_rel_paths.add(rel_p)
            continue

        try:
            if not entry["existed"]:
                _safe_unlink_confined_file(
                    base,
                    target,
                    expected_sha256=expected_post,
                    pre_unlink_hook=_mid_rollback_hook,
                )
            else:
                raw = base64.b64decode(entry["content_b64"])
                _safe_write_confined_file(
                    base,
                    target,
                    raw,
                    mode=entry["mode"] or 0o600,
                    expected_preimage_sha256=expected_post,
                    create_parents=False,
                    pre_commit_hook=_mid_rollback_hook,
                )
        except _ManagedPathHazard as exc:
            conflicts.append(
                {
                    "kind": exc.kind,
                    "path": p_str,
                    "reason": exc.reason,
                    "recovery_guidance": exc.recovery_guidance,
                }
            )
            if is_repo and rel_p:
                preserved_repo_rel_paths.add(rel_p)

    # Also check any planned repo sidecar paths that didn't even get a step yet (e.g. created by another actor)
    if toplevel is not None and planned_repo_paths:
        for rel_p in planned_repo_paths:
            insp_rel = _safe_inspect_confined_file(toplevel, toplevel / rel_p)
            if insp_rel["status"] != "missing":
                preserved_repo_rel_paths.add(rel_p)

    # 2. Now handle info/exclude entries: NEVER remove ignore patterns for preserved repo sidecars!
    for entry in exclude_entries:
        p_str = entry["path"]
        target = Path(p_str)
        step = latest_step_by_path.get(p_str)
        try:
            excl_base = _entry_base(target, step, force_location="exclude")
        except _ManagedPathHazard as exc:
            conflicts.append(
                {
                    "kind": exc.kind,
                    "path": p_str,
                    "reason": exc.reason,
                    "recovery_guidance": exc.recovery_guidance,
                }
            )
            continue

        insp_excl = _safe_inspect_confined_file(excl_base, target)
        if insp_excl["status"] == "hazard":
            conflicts.append(
                {
                    "kind": insp_excl["kind"],
                    "path": p_str,
                    "reason": insp_excl["reason"],
                    "recovery_guidance": insp_excl.get("recovery_guidance", f"Inspect {p_str!r} manually."),
                }
            )
            continue

        committed = bool(
            step and step.get("status") == "committed" and step.get("actual_action") in ("created", "updated")
        )
        if not committed:
            pre_sha = step.get("preimage_sha256") if step else entry.get("sha256")
            if insp_excl["status"] == "ok" and insp_excl["sha256"] != pre_sha:
                conflicts.append(
                    {
                        "kind": "uncommitted_exclude_preserved",
                        "path": p_str,
                        "reason": f"Preserved {p_str!r}: modified without committed journal proof.",
                        "recovery_guidance": f"Inspect {p_str!r} manually.",
                    }
                )
            continue

        expected_post = step.get("expected_postimage_sha256")
        if insp_excl["status"] == "missing":
            continue
        cur_sha = insp_excl["sha256"]
        if not expected_post or cur_sha != expected_post:
            conflicts.append(
                {
                    "kind": "exclude_postimage_mismatch",
                    "path": p_str,
                    "reason": f"Preserved {p_str!r}: modified externally since journal commit.",
                    "recovery_guidance": f"Inspect {p_str!r} manually.",
                }
            )
            continue

        try:
            if preserved_repo_rel_paths:
                keep_pats = [_escape_gitignore_literal(rp) for rp in sorted(preserved_repo_rel_paths)]
                orig_bytes = base64.b64decode(entry["content_b64"]) if entry["existed"] else None
                # Restore original info/exclude PLUS keep_pats for surviving sidecar files so they remain ignored!
                retained_bytes, _, _ = _update_exclude_bytes(orig_bytes, keep_pats, [])
                _safe_write_confined_file(
                    excl_base,
                    target,
                    retained_bytes,
                    mode=entry["mode"] or 0o644,
                    expected_preimage_sha256=cur_sha,
                    create_parents=False,
                )
                conflicts.append(
                    {
                        "kind": "exclude_retained_sidecar_conflict",
                        "path": p_str,
                        "retained_patterns": keep_pats,
                        "reason": (
                            "Retained info/exclude ignore rule(s) because sidecar file(s) remain preserved on disk."
                        ),
                        "recovery_guidance": (
                            f"Resolve preserved sidecar conflict ({', '.join(sorted(preserved_repo_rel_paths))}) "
                            f"before removing {', '.join(keep_pats)} from {p_str!r}."
                        ),
                    }
                )
            else:
                if not entry["existed"]:
                    _safe_unlink_confined_file(
                        excl_base,
                        target,
                        expected_sha256=cur_sha,
                        pre_unlink_hook=_mid_rollback_hook,
                    )
                else:
                    raw = base64.b64decode(entry["content_b64"])
                    _safe_write_confined_file(
                        excl_base,
                        target,
                        raw,
                        mode=entry["mode"] or 0o644,
                        expected_preimage_sha256=cur_sha,
                        create_parents=False,
                        pre_commit_hook=_mid_rollback_hook,
                    )
        except _ManagedPathHazard as exc:
            conflicts.append(
                {
                    "kind": exc.kind,
                    "path": p_str,
                    "reason": exc.reason,
                    "recovery_guidance": exc.recovery_guidance,
                }
            )

    return conflicts


def recover_pending_transactions(root: Path | None = None) -> list[dict[str, Any]]:
    """Recover and roll back any incomplete installation journal entries left by a crash."""
    inst_dir = _installations_dir()
    j_dir = _journal_dir()
    if not j_dir.is_dir():
        return []
    recovered: list[dict[str, Any]] = []
    root_canon = str(resolve_repo_identity(root)["canonical_root"]) if root is not None else None
    data_root = external_roots()["data"]
    with locked_dir(inst_dir):
        for j_file in sorted(j_dir.glob("*.json")):
            insp_j = _safe_inspect_confined_file(data_root, j_file)
            if insp_j["status"] != "ok":
                continue
            try:
                j_data = json.loads(insp_j["bytes"].decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                continue
            if not isinstance(j_data, dict):
                continue
            if j_data.get("state") not in ("pending", "in_progress"):
                continue
            if root_canon is not None and j_data.get("root_path") != root_canon:
                continue
            strict_steps = ("steps" in j_data) or (j_data.get("schema") == "indraloom.install_journal/v1")
            toplevel_p = (
                Path(j_data["toplevel"])
                if j_data.get("toplevel")
                else (Path(j_data["root_path"]) if j_data.get("root_path") else None)
            )
            conflicts = _restore_from_backups(
                list(j_data.get("backups", [])),
                steps=j_data.get("steps"),
                strict_steps=strict_steps,
                planned_repo_paths=j_data.get("planned_repo_paths"),
                toplevel=toplevel_p,
                exclude_path=j_data.get("exclude_path"),
            )
            j_data["state"] = "conflict" if conflicts else "rolled_back"
            if conflicts:
                j_data["conflicts"] = conflicts
                j_data["recovery_guidance"] = [
                    c["recovery_guidance"] for c in conflicts if "recovery_guidance" in c
                ]
            j_data["recovered_at"] = _now_utc_iso()
            atomic_write_json(j_file, j_data)
            recovered.append(
                {
                    "op_id": j_data.get("op_id"),
                    "root_path": j_data.get("root_path"),
                    "state": j_data["state"],
                    "conflicts": conflicts,
                    "recovery_guidance": j_data.get("recovery_guidance", []),
                }
            )
    return recovered


def _validate_installation_record(rec: dict[str, Any]) -> None:
    required = (
        "schema",
        "install_id",
        "version",
        "host",
        "scope",
        "repo_id",
        "worktree_id",
        "root_path",
        "host_capability",
        "managed_files",
        "managed_blocks",
        "exclude_entries",
        "plan_digest",
        "installed_at",
        "status",
    )
    for k in required:
        if k not in rec:
            raise IntegrationError(f"Installation record missing required field {k!r}")
    if rec["schema"] != "indraloom.installation/v1":
        raise IntegrationError("Invalid installation record schema")
    if rec["scope"] not in VALID_SCOPES:
        raise IntegrationError("Invalid installation record scope")
    if rec["status"] not in ("active", "uninstalled", "drifted", "manual_required"):
        raise IntegrationError("Invalid installation record status")
    if not re.fullmatch(r"[0-9a-f]{64}", str(rec["plan_digest"])):
        raise IntegrationError("Invalid installation plan_digest")


def _record_and_execute_step(
    *,
    j_path: Path,
    journal: dict[str, Any],
    path: Path,
    rel_path: str | None,
    location: str,
    intent: str,
    preimage_sha256: str | None,
    out_bytes: bytes,
    mode: int,
    existed: bool,
    write_fn: Callable[[], None],
) -> None:
    expected_post = _sha256_bytes(out_bytes)
    step: dict[str, Any] = {
        "step_index": len(journal["steps"]),
        "path": str(path),
        "rel_path": rel_path,
        "location": location,
        "intent": intent,
        "status": "intent",
        "preimage_sha256": preimage_sha256,
        "expected_postimage_sha256": expected_post,
        "postimage_sha256": None,
        "actual_action": None,
        "existed_before": existed,
        "mode": mode,
    }
    journal["steps"].append(step)
    atomic_write_json(j_path, journal)
    write_fn()
    step["status"] = "committed"
    step["postimage_sha256"] = expected_post
    step["actual_action"] = "created" if intent == "create" else "updated"
    atomic_write_json(j_path, journal)


def apply_integration(
    root: Path,
    host: str,
    *,
    scope: str = "external",
    enforcement: str = "local-enforce",
    plan_digest: str,
    confirm_local_files: bool = False,
    sidecar_path: str | None = None,
    probe_fn: Callable[[str], dict[str, Any]] | None = None,
    _mid_apply_hook: Callable[[str], None] | None = None,
    _owned_update_files: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Transactionally verify plan_digest preconditions and apply host integration."""
    if not plan_digest or not isinstance(plan_digest, str):
        raise IntegrationError("plan_digest from preview_integration is required")

    root_path = Path(root)
    inst_dir = _installations_dir()
    recover_pending_transactions(root_path)

    with locked_dir(inst_dir):
        preview = preview_integration(
            root_path,
            host,
            scope=scope,
            enforcement=enforcement,
            confirm_local_files=confirm_local_files,
            sidecar_path=sidecar_path,
            probe_fn=probe_fn,
            _owned_update_files=_owned_update_files,
        )
        if preview["plan_digest"] != plan_digest:
            raise IntegrationError(
                f"Precondition drift: plan_digest mismatch (expected {plan_digest}, current {preview['plan_digest']})"
            )

        effective_scope = preview["scope"]
        if effective_scope == "local-files" and not confirm_local_files:
            raise IntegrationError("local-files scope requires confirm_local_files=True")

        ident = preview["repo_identity"]
        toplevel = Path(ident["toplevel"])
        internal = preview["_internal"]
        repo_targets: list[dict[str, Any]] = internal["repo_targets"]
        ext_files: list[dict[str, Any]] = internal["ext_files"]
        exclude_path_str: str | None = internal["exclude_path"]
        repo_diffs_map = {d["path"]: d for d in preview.get("managed_diffs", []) if d.get("path")}

        if effective_scope == "shared":
            for c in preview["conflicts"]:
                if c.get("kind") in ("unmanaged_hook", "symlink_hazard"):
                    raise IntegrationError(f"Shared integration conflict on {c['path']}: {c['reason']}")

        if effective_scope == "local-files" and not repo_targets:
            reasons = [c.get("reason", c.get("kind", "unsafe")) for c in preview["conflicts"]]
            raise IntegrationError(
                "No safe local-files target available" + (f": {'; '.join(reasons)}" if reasons else "")
            )

        # Build rollback journal backups BEFORE touching any file
        backups: list[dict[str, Any]] = []
        backup_seen: set[str] = set()

        def _add_backup(p: Path, *, base: Path) -> None:
            s = str(p)
            if s not in backup_seen:
                backup_seen.add(s)
                backups.append(_snapshot_for_journal(p, base=base))

        if effective_scope == "local-files" and exclude_path_str and preview["exclude_patterns"]:
            ep_p = Path(exclude_path_str)
            ep_base = _managed_root_for(
                ep_p, location="exclude", toplevel=toplevel, exclude_path=ep_p, ident=ident
            )
            _add_backup(ep_p, base=ep_base)
        for t in repo_targets:
            _add_backup(toplevel / t["rel_path"], base=toplevel)
        for ef in ext_files:
            ef_p = Path(ef["path"])
            _add_backup(ef_p, base=_managed_root_for(ef_p, location="external"))

        reg_path = external_registry_path()
        _add_backup(reg_path, base=_managed_root_for(reg_path, location="registry"))

        op_id = f"op-{uuid.uuid4().hex[:16]}"
        j_dir = _ensure_private_dir(_journal_dir(), stop_at=external_roots()["data"])
        j_path = j_dir / f"{op_id}.json"
        journal: dict[str, Any] = {
            "schema": "indraloom.install_journal/v1",
            "op_id": op_id,
            "operation": "apply",
            "state": "in_progress",
            "root_path": ident["canonical_root"],
            "toplevel": str(toplevel),
            "exclude_path": exclude_path_str,
            "planned_repo_paths": [t["rel_path"] for t in repo_targets]
            if effective_scope == "local-files"
            else [],
            "host": host,
            "scope": effective_scope,
            "plan_digest": plan_digest,
            "started_at": _now_utc_iso(),
            "backups": backups,
            "steps": [],
        }
        atomic_write_json(j_path, journal)

        created_dirs: list[Path] = []
        managed_files_rec: list[dict[str, Any]] = []
        managed_blocks_rec: list[dict[str, Any]] = []
        owned_excludes: list[str] = []

        # Lookup prior installation metadata for idempotent updates so existed_before is preserved
        prior_reg = _read_registry()
        prior_installs = prior_reg.get("installs", {})
        existing_id = None
        for iid, old_rec in prior_installs.items():
            if (
                isinstance(old_rec, dict)
                and old_rec.get("status") != "uninstalled"
                and old_rec.get("worktree_id") == ident["worktree_id"]
                and old_rec.get("root_path") == ident["canonical_root"]
                and old_rec.get("host") == host
            ):
                existing_id = iid
                break
        prev_rec = prior_installs.get(existing_id, {}) if existing_id else {}
        prev_existed_map = {
            mf["abs_path"]: bool(mf.get("existed_before", False))
            for mf in prev_rec.get("managed_files", [])
            if isinstance(mf, dict) and "abs_path" in mf
        }
        prev_owned_excludes = set(prev_rec.get("owned_exclude_entries", []))
        prev_created_dirs = list(prev_rec.get("created_dirs", []))

        try:
            # 1. Local-files: update info/exclude FIRST and run git check-ignore -v BEFORE writing any repo file!
            if effective_scope == "local-files":
                if not exclude_path_str:
                    raise IntegrationError("Missing Git info/exclude path in local-files mode")
                excl_p = Path(exclude_path_str)
                excl_base = _managed_root_for(
                    excl_p, location="exclude", toplevel=toplevel, exclude_path=excl_p, ident=ident
                )
                excl_insp = _safe_inspect_confined_file(excl_base, excl_p)
                if excl_insp["status"] == "hazard":
                    raise IntegrationError(
                        f"Refusing symlink/unsafe info/exclude path: {excl_insp['reason']}"
                    )
                if preview["exclude_patterns"]:
                    excl_existed = excl_insp["status"] == "ok"
                    orig_excl_bytes = excl_insp["bytes"] if excl_existed else None
                    orig_excl_sha = excl_insp["sha256"] if excl_existed else None
                    orig_excl_mode = excl_insp["mode"] if excl_existed else 0o644
                    new_excl_bytes, owned_added, _ = _update_exclude_bytes(
                        orig_excl_bytes, preview["exclude_patterns"], []
                    )
                    owned_excludes = owned_added

                    def _write_excl() -> None:
                        _safe_write_confined_file(
                            excl_base,
                            excl_p,
                            new_excl_bytes,
                            mode=orig_excl_mode,
                            exclusive=not excl_existed,
                            expected_preimage_sha256=orig_excl_sha if excl_existed else None,
                            create_parents=True,
                        )

                    _record_and_execute_step(
                        j_path=j_path,
                        journal=journal,
                        path=excl_p,
                        rel_path=None,
                        location="exclude",
                        intent="update" if excl_existed else "create",
                        preimage_sha256=orig_excl_sha,
                        out_bytes=new_excl_bytes,
                        mode=orig_excl_mode,
                        existed=excl_existed,
                        write_fn=_write_excl,
                    )

                # Verify git check-ignore -v BEFORE creating any sidecar in repo!
                rel_list = [t["rel_path"] for t in repo_targets]
                ig_check = _check_git_ignore(toplevel, rel_list)
                if ig_check.get("status") != "ok":
                    raise IntegrationError(
                        f"Git check-ignore probe failed: {ig_check.get('probe_error')}; aborting."
                    )
                ig_paths = ig_check.get("paths", {})
                for rel_p in rel_list:
                    res = ig_paths.get(rel_p, {})
                    if not res.get("ignored") or res.get("negated"):
                        raise IntegrationError(
                            f"Git check-ignore failed for {rel_p!r}: source={res.get('source')!r} "
                            f"pattern={res.get('pattern')!r}; aborting and rolling back exclude."
                        )

            if _mid_apply_hook is not None:
                _mid_apply_hook("after_exclude")

            # 2. Write repo files (local-files or shared)
            for t in repo_targets:
                rel_p = t["rel_path"]
                target = toplevel / rel_p
                target_insp = _safe_inspect_confined_file(toplevel, target)
                if target_insp["status"] == "hazard":
                    raise IntegrationError(f"Refusing symlink/unsafe target during apply: {rel_p}")
                if effective_scope == "shared":
                    spec = t["spec"]
                    existed = target_insp["status"] == "ok"
                    before_bytes = target_insp["bytes"] if existed else None
                    pre_sha = target_insp["sha256"] if existed else None
                    _write_spec(toplevel, spec)
                    after_insp = _safe_inspect_confined_file(toplevel, target)
                    if after_insp["status"] != "ok":
                        raise IntegrationError(f"Confined post-write check failed for {rel_p}")
                    written_mode = after_insp["mode"]
                    journal["steps"].append(
                        {
                            "step_index": len(journal["steps"]),
                            "path": str(target),
                            "rel_path": rel_p,
                            "location": "repo",
                            "intent": "update" if existed else "create",
                            "status": "committed",
                            "preimage_sha256": pre_sha,
                            "expected_postimage_sha256": after_insp["sha256"],
                            "postimage_sha256": after_insp["sha256"],
                            "actual_action": "updated" if existed else "created",
                            "existed_before": existed,
                            "mode": written_mode,
                        }
                    )
                    atomic_write_json(j_path, journal)
                    managed_files_rec.append(
                        {
                            "path": rel_p,
                            "abs_path": str(target),
                            "kind": t["kind"],
                            "location": "repo",
                            "existed_before": prev_existed_map.get(str(target), existed),
                            "sha256": after_insp["sha256"],
                            "mode": written_mode,
                        }
                    )
                else:
                    # Re-verify live Git state immediately before writing repo file
                    live_git = _git_index_and_tree_state(ident)
                    if live_git is None or live_git.get("status") != "ok":
                        raise IntegrationError(
                            f"Precondition drift: live Git probe unknown before writing {rel_p!r}"
                        )
                    live_ig = _check_git_ignore(toplevel, [rel_p])
                    live_ig_res = live_ig.get("paths", {}).get(rel_p, {})
                    if (
                        live_ig.get("status") != "ok"
                        or not live_ig_res.get("ignored")
                        or live_ig_res.get("negated")
                    ):
                        raise IntegrationError(
                            f"Precondition drift: {rel_p!r} is no longer safely ignored before write"
                        )

                    diff_info = repo_diffs_map.get(rel_p, {})
                    expected_existed = bool(diff_info.get("existed_before", False))
                    expected_pre_sha = diff_info.get("before_sha256")

                    cur_insp = _safe_inspect_confined_file(toplevel, target)
                    if cur_insp["status"] == "hazard":
                        raise IntegrationError(f"Refusing symlink/unsafe target during apply: {rel_p}")
                    cur_existed = cur_insp["status"] == "ok"
                    if cur_existed != expected_existed:
                        raise IntegrationError(
                            f"Precondition drift: existence changed for {rel_p!r} "
                            f"(expected existed={expected_existed}, current={cur_existed})"
                        )
                    before_bytes = cur_insp["bytes"] if cur_existed else None
                    cur_pre_sha = cur_insp["sha256"] if cur_existed else None
                    if cur_pre_sha != expected_pre_sha:
                        raise IntegrationError(f"Precondition drift: preimage SHA-256 changed for {rel_p!r}")

                    orig_mode = cur_insp["mode"] if cur_existed else t.get("mode", 0o644)

                    if t.get("use_managed_block"):
                        prev_digest = None
                        if before_bytes is not None:
                            parsed = _parse_managed_block(
                                (
                                    before_bytes[3:]
                                    if before_bytes.startswith(b"\xef\xbb\xbf")
                                    else before_bytes
                                ).decode("utf-8")
                            )
                            if parsed and not parsed.get("malformed"):
                                prev_digest = parsed["body_digest"]
                        out_bytes, bmeta = _apply_managed_block_to_bytes(
                            before_bytes, t["content"], expected_digest=prev_digest
                        )
                        managed_blocks_rec.append(
                            {
                                "path": rel_p,
                                "abs_path": str(target),
                                "version": bmeta["version"],
                                "digest": bmeta["digest"],
                                "newline": bmeta["newline"],
                                "has_bom": bmeta["has_bom"],
                                "existed_before": prev_existed_map.get(str(target), cur_existed),
                            }
                        )
                    else:
                        out_bytes = t["content"].encode("utf-8")

                    def _write_repo_target(
                        _t: Path = target,
                        _ex: bool = cur_existed,
                        _pre: str | None = cur_pre_sha,
                        _out: bytes = out_bytes,
                        _mode: int = orig_mode,
                    ) -> None:
                        new_dirs = _safe_write_confined_file(
                            toplevel,
                            _t,
                            _out,
                            mode=_mode,
                            exclusive=not _ex,
                            expected_preimage_sha256=_pre if _ex else None,
                            create_parents=True,
                        )
                        created_dirs.extend(new_dirs)

                    _record_and_execute_step(
                        j_path=j_path,
                        journal=journal,
                        path=target,
                        rel_path=rel_p,
                        location="repo",
                        intent="update" if cur_existed else "create",
                        preimage_sha256=cur_pre_sha,
                        out_bytes=out_bytes,
                        mode=orig_mode,
                        existed=cur_existed,
                        write_fn=_write_repo_target,
                    )
                    managed_files_rec.append(
                        {
                            "path": rel_p,
                            "abs_path": str(target),
                            "kind": "repo_sidecar",
                            "location": "repo",
                            "existed_before": prev_existed_map.get(str(target), cur_existed),
                            "sha256": _sha256_bytes(out_bytes),
                            "mode": orig_mode,
                        }
                    )

            if _mid_apply_hook is not None:
                _mid_apply_hook("after_repo")

            # 3. Write external launcher/config/packet files
            for ef in ext_files:
                ep = Path(ef["path"])
                ep_base = _managed_root_for(ep, location="external")
                ep_insp = _safe_inspect_confined_file(ep_base, ep)
                if ep_insp["status"] == "hazard":
                    raise IntegrationError(f"Refusing symlink/unsafe external file {ep}: {ep_insp['reason']}")
                existed = ep_insp["status"] == "ok"
                pre_sha = ep_insp["sha256"] if existed else None
                out_bytes = ef["content"].encode("utf-8")
                mode = int(ef.get("mode", 0o600))

                def _write_ext(
                    _ep_base: Path = ep_base,
                    _ep: Path = ep,
                    _ex: bool = existed,
                    _pre: str | None = pre_sha,
                    _out: bytes = out_bytes,
                    _mode: int = mode,
                ) -> None:
                    _safe_write_confined_file(
                        _ep_base,
                        _ep,
                        _out,
                        mode=_mode,
                        exclusive=not _ex,
                        expected_preimage_sha256=_pre if _ex else None,
                        create_parents=True,
                    )

                _record_and_execute_step(
                    j_path=j_path,
                    journal=journal,
                    path=ep,
                    rel_path=None,
                    location="external",
                    intent="update" if existed else "create",
                    preimage_sha256=pre_sha,
                    out_bytes=out_bytes,
                    mode=mode,
                    existed=existed,
                    write_fn=_write_ext,
                )
                managed_files_rec.append(
                    {
                        "path": str(ep),
                        "abs_path": str(ep),
                        "kind": ef["kind"],
                        "location": "external",
                        "existed_before": prev_existed_map.get(str(ep), existed),
                        "sha256": _sha256_bytes(out_bytes),
                        "mode": mode,
                    }
                )

            # 4. Persist registry record idempotently
            reg_base = _managed_root_for(reg_path, location="registry")
            reg_insp = _safe_inspect_confined_file(reg_base, reg_path)
            if reg_insp["status"] == "hazard":
                raise IntegrationError(
                    f"Refusing symlink/unsafe registry file {reg_path}: {reg_insp['reason']}"
                )
            reg_existed = reg_insp["status"] == "ok"
            reg_pre_sha = reg_insp["sha256"] if reg_existed else None
            reg = _read_registry()
            installs = reg.setdefault("installs", {})
            install_id = existing_id or (
                "inst-" + _canon_digest("indraloom.install_id/v1", [ident["worktree_id"], host])[:16]
            )
            now_iso = _now_utc_iso()
            merged_owned_excludes = sorted(prev_owned_excludes | set(owned_excludes))
            all_excludes = sorted(set(merged_owned_excludes) | set(preview["pre_existing_excludes"]))
            merged_created_dirs = list(dict.fromkeys([*prev_created_dirs, *(str(d) for d in created_dirs)]))
            status_val = "manual_required" if preview["host_capability"] == "manual_required" else "active"
            record = {
                "schema": "indraloom.installation/v1",
                "install_id": install_id,
                "version": __version__,
                "host": host,
                "scope": effective_scope,
                "requested_scope": scope,
                "fallback_reason": preview["fallback_reason"],
                "enforcement": enforcement,
                "sidecar_path": sidecar_path,
                "repo_id": ident["repo_id"],
                "worktree_id": ident["worktree_id"],
                "root_path": ident["canonical_root"],
                "host_capability": preview["host_capability"],
                "host_version": preview["host_capabilities"].get("version"),
                "capability_axes": preview["host_capabilities"].get("capability_axes"),
                "launcher_path": preview["launcher_path"],
                "managed_files": managed_files_rec,
                "managed_blocks": managed_blocks_rec,
                "exclude_entries": all_excludes if effective_scope == "local-files" else [],
                "owned_exclude_entries": merged_owned_excludes if effective_scope == "local-files" else [],
                "pre_existing_excludes": sorted(
                    set(prev_rec.get("pre_existing_excludes", [])) | set(preview["pre_existing_excludes"])
                ),
                "created_dirs": merged_created_dirs,
                "plan_digest": plan_digest,
                "installed_at": prev_rec.get("installed_at", now_iso),
                "updated_at": now_iso,
                "status": status_val,
            }
            _validate_installation_record(record)
            installs[install_id] = record
            reg_bytes = (json.dumps(reg, indent=2, sort_keys=False, allow_nan=False) + "\n").encode("utf-8")

            def _write_reg() -> None:
                _safe_write_confined_file(
                    reg_base,
                    reg_path,
                    reg_bytes,
                    mode=0o600,
                    exclusive=not reg_existed,
                    expected_preimage_sha256=reg_pre_sha if reg_existed else None,
                    create_parents=True,
                )

            _record_and_execute_step(
                j_path=j_path,
                journal=journal,
                path=reg_path,
                rel_path=None,
                location="registry",
                intent="update" if reg_existed else "create",
                preimage_sha256=reg_pre_sha,
                out_bytes=reg_bytes,
                mode=0o600,
                existed=reg_existed,
                write_fn=_write_reg,
            )

            journal["state"] = "committed"
            journal["committed_at"] = _now_utc_iso()
            journal["install_id"] = install_id
            atomic_write_json(j_path, journal)
        except Exception as exc:
            conflicts = _restore_from_backups(
                backups,
                steps=journal.get("steps"),
                strict_steps=True,
                planned_repo_paths=journal.get("planned_repo_paths"),
                toplevel=toplevel,
                exclude_path=exclude_path_str,
            )
            for d in reversed(created_dirs):
                _safe_rmdir_confined(toplevel, d)
            journal["state"] = "conflict" if conflicts else "rolled_back"
            if conflicts:
                journal["conflicts"] = conflicts
                journal["recovery_guidance"] = [
                    c["recovery_guidance"] for c in conflicts if "recovery_guidance" in c
                ]
            journal["rolled_back_at"] = _now_utc_iso()
            atomic_write_json(j_path, journal)
            if conflicts:
                guidance = "; ".join(journal.get("recovery_guidance", []))
                raise IntegrationError(f"{exc}; rollback conflicts preserved: {guidance}") from exc
            raise

    return {
        "schema": "indraloom.install_result/v1",
        "applied": True,
        "install_id": install_id,
        "installation": record,
        "launcher_path": preview["launcher_path"],
        "manual_packet": preview["manual_packet"],
        "fallback_reason": preview["fallback_reason"],
        "risks": preview["risks"],
    }


# ---------------------------------------------------------------------------
# Status, Audit, Update, Uninstall, Purge
# ---------------------------------------------------------------------------


def _load_worktree_records(root: Path, *, include_uninstalled: bool = False) -> list[dict[str, Any]]:
    ident = resolve_repo_identity(root)
    reg = _read_registry()
    out: list[dict[str, Any]] = []
    for rec in reg.get("installs", {}).values():
        if not isinstance(rec, dict):
            continue
        if not include_uninstalled and rec.get("status") == "uninstalled":
            continue
        if rec.get("worktree_id") == ident["worktree_id"] and rec.get("root_path") == ident["canonical_root"]:
            out.append(rec)
    out.sort(key=lambda r: (r.get("installed_at", ""), r.get("install_id", "")))
    return out


def _compute_runtime_axes_for_status(
    rec: dict[str, Any], cap: dict[str, Any], audit: dict[str, Any]
) -> dict[str, dict[str, str]]:
    base_axes = dict(cap.get("capability_axes") or {})
    iid = rec["install_id"]
    drift_kinds = {d.get("kind") for d in audit.get("drifts", []) if d.get("install_id") == iid}

    axes = {k: dict(v) for k, v in base_axes.items()}
    if "host_binary_missing" in drift_kinds:
        axes["detected"] = _axis("unverified", "Host CLI binary no longer detected on PATH.")
        axes["installed"] = _axis("unverified", "Host CLI missing.")
    elif "missing_managed_file" in drift_kinds:
        axes["installed"] = _axis("unverified", "One or more managed installation files are missing.")
    elif cap.get("probe_error"):
        axes["compatible"] = _axis("unknown", f"Host probe failed: {cap['probe_error']}")
        axes["installed"] = _axis(
            "unknown", f"Probe failure prevents verifying install: {cap['probe_error']}"
        )
    elif rec.get("host_capability") == "manual_required":
        axes["installed"] = _axis("verified", "Manual instruction packet written; user attachment required.")
        axes["loaded"] = _axis("unsupported", "Manual attachment required; auto-load unsupported.")
    else:
        axes["installed"] = _axis("verified", f"Managed files verified for {rec['host']} ({rec['scope']}).")
        axes["loaded"] = _axis("unverified", "Integration files installed; live session load not observed.")

    axes.setdefault("activated", _axis("unverified", "No active host workflow execution observed."))
    if rec.get("host") == "prime-agent":
        axes["enforced"] = _axis(
            "unsupported",
            "prime-agent only supports --cwd and --skill without Stop hook or supervisor wrapper.",
        )
    elif rec.get("host_capability") == "enforced":
        axes["enforced"] = _axis(
            "unverified",
            "Stop hook configured; enforcement remains unverified until a live hook run completes.",
        )
    return axes


def integration_status(
    root: Path,
    *,
    probe_fn: Callable[[str], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Report storage mode, enforcement, Git cleanliness, host capability, and active installations."""
    from .storage import active_enforcement_mode, active_storage_mode

    ident = resolve_repo_identity(Path(root))
    records = _load_worktree_records(Path(root))
    git_state = _git_index_and_tree_state(ident)
    porcelain = git_state["porcelain_entries"] if git_state else []
    non_ignored = [ln for ln in porcelain if not ln.startswith("! ")]
    host_caps: dict[str, Any] = {}
    for rec in records:
        h = rec["host"]
        if h not in host_caps:
            host_caps[h] = probe_fn(h) if probe_fn is not None else probe_host_capabilities(h)

    audit = integration_audit(Path(root), git=ident["is_git"], probe_fn=probe_fn)
    capability_axes = {
        rec["host"]: _compute_runtime_axes_for_status(rec, host_caps[rec["host"]], audit) for rec in records
    }

    limitations: list[str] = []
    if any(r.get("scope") == "external" for r in records):
        limitations.append(
            "external scope leaves zero repo files; hosts without CLI auto-load require manual packet."
        )
    if any(r.get("scope") == "local-files" for r in records):
        limitations.append(
            "local-files ignore cannot block `git add -f` or upstream tracking of the same filename."
        )
    if any(r.get("enforcement") != "team-enforce" for r in records):
        limitations.append("Personal installs do not enforce remote CI or branch protection.")

    return {
        "schema": "indraloom.integration_status/v1",
        "repo_id": ident["repo_id"],
        "worktree_id": ident["worktree_id"],
        "root_path": ident["canonical_root"],
        "git_kind": ident["git_kind"],
        "git_state_status": git_state.get("status") if git_state else None,
        "storage_mode": active_storage_mode(Path(root)),
        "enforcement": active_enforcement_mode(Path(root)),
        "git_clean": (len(non_ignored) == 0)
        if (git_state is not None and git_state.get("status") == "ok")
        else None,
        "porcelain_v2": porcelain,
        "installations": records,
        "host_capabilities": host_caps,
        "capability_axes": capability_axes,
        "drifts": audit["drifts"],
        "limitations": limitations,
    }


_LEAKED_RUNTIME_MARKERS = (
    b"<!-- indraloom:start ",
    b'"indraloom.store.meta/v1"',
    b'"indraloom.installation/v1"',
    b'"indraloom.install_journal/v1"',
    b'"indraloom.task/v',
    b'"indraloom.checkpoint/v',
    b'"indraloom.completion_receipt/v',
    b"store://art-",
)


def _scan_git_privacy_leaks(
    toplevel: Path,
    git_state: dict[str, Any],
    records: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Scan Git index and working tree for leaked .indraloom/ paths, store meta, or runtime markers."""
    leaks: list[dict[str, Any]] = []
    seen_paths: set[str] = set()

    owned_local_repo_paths = {
        mf["path"]
        for rec in records
        if rec.get("scope") == "local-files"
        for mf in rec.get("managed_files", [])
        if mf.get("location") == "repo"
    }
    owned_shared_repo_paths = {
        mf["path"]
        for rec in records
        if rec.get("scope") == "shared"
        for mf in rec.get("managed_files", [])
        if mf.get("location") == "repo"
    }

    def _is_internal_artifact_path(rel_p: str) -> bool:
        parts = Path(rel_p).parts
        if ".indraloom" in parts or rel_p == ".indraloom" or rel_p.startswith(".indraloom/"):
            return True
        if Path(rel_p).name == ".indraloom_ext_manifest.json":
            return True
        if Path(rel_p).name.startswith("INDRALOOM.") and rel_p not in owned_local_repo_paths:
            return True
        return False

    def _add_leak(rel_p: str, kind: str, detail: str, guidance: str) -> None:
        if rel_p in seen_paths:
            return
        seen_paths.add(rel_p)
        leaks.append(
            {
                "kind": kind,
                "path": rel_p,
                "detail": detail,
                "recovery_guidance": guidance,
            }
        )

    # 1. Check all Git index, HEAD, untracked, ignored, and unmerged paths for internal artifact paths
    candidate_index_and_tree = (
        set(git_state["index_entries"])
        | set(git_state["head_paths"])
        | set(git_state["untracked_paths"])
        | set(git_state["ignored_paths"])
        | set(git_state["unmerged_paths"])
    )
    for rel_p in sorted(candidate_index_and_tree):
        if _is_internal_artifact_path(rel_p):
            in_index = rel_p in git_state["index_entries"]
            _add_leak(
                rel_p,
                "leaked_internal_artifact",
                f"Indraloom internal artifact path {rel_p!r} present in "
                f"{'Git index' if in_index else 'repository working tree'}.",
                (
                    f"Unstage manually (`git rm --cached -- {shlex.quote(rel_p)}`) and move/remove {rel_p!r} from checkout."
                    if in_index
                    else f"Remove or relocate internal artifact {rel_p!r} out of repository checkout."
                ),
            )

    # 2. Direct check of toplevel/.indraloom and .indraloom_ext_manifest.json on disk (even if empty/ignored)
    dot_indraloom = toplevel / ".indraloom"
    if dot_indraloom.exists() and not dot_indraloom.is_symlink():
        if dot_indraloom.is_dir():
            found_child = False
            for cur_root, dirs, files in os.walk(dot_indraloom, followlinks=False):
                dirs[:] = [d for d in dirs if not (Path(cur_root) / d).is_symlink()]
                for fn in files:
                    found_child = True
                    rel_child = (Path(cur_root) / fn).relative_to(toplevel).as_posix()
                    _add_leak(
                        rel_child,
                        "leaked_internal_artifact",
                        f"Indraloom internal directory artifact present in working tree: {rel_child!r}",
                        f"Move or remove {rel_child!r} from checkout; external runtime storage should be used.",
                    )
            if not found_child:
                _add_leak(
                    ".indraloom",
                    "leaked_internal_artifact",
                    "Indraloom internal directory '.indraloom/' present in repository checkout.",
                    "Remove '.indraloom/' from repository checkout.",
                )
        else:
            _add_leak(
                ".indraloom",
                "leaked_internal_artifact",
                "Indraloom internal entry '.indraloom' present in repository checkout.",
                "Remove '.indraloom' from repository checkout.",
            )

    ext_manifest = toplevel / ".indraloom_ext_manifest.json"
    if ext_manifest.exists():
        _add_leak(
            ".indraloom_ext_manifest.json",
            "leaked_internal_artifact",
            "Indraloom external manifest marker '.indraloom_ext_manifest.json' leaked into repository checkout.",
            "Remove '.indraloom_ext_manifest.json' from repository checkout.",
        )

    # 3. Scan staged, untracked, and dirty working-tree files for leaked runtime markers / store meta
    dirty_tracked: set[str] = set()
    for tok in git_state.get("porcelain_entries", []):
        if tok.startswith("1 "):
            parts = tok.split(" ", 8)
            if len(parts) >= 9:
                dirty_tracked.add(parts[8])
        elif tok.startswith("2 "):
            parts = tok.split(" ", 9)
            if len(parts) >= 10:
                dirty_tracked.add(parts[9])

    content_scan_paths = set(git_state["staged_status"]) | set(git_state["untracked_paths"]) | dirty_tracked
    for rel_p in sorted(content_scan_paths):
        if rel_p in seen_paths or rel_p in owned_shared_repo_paths:
            continue
        if rel_p in owned_local_repo_paths and rel_p not in git_state["index_entries"]:
            continue
        in_index = rel_p in git_state["index_entries"]
        blob_bytes: bytes | None = None
        disk_p = toplevel / rel_p
        if disk_p.is_file() and not disk_p.is_symlink():
            try:
                if disk_p.stat().st_size <= _MAX_JOURNAL_BACKUP_BYTES:
                    blob_bytes = disk_p.read_bytes()
            except OSError:
                blob_bytes = None
        if blob_bytes is None and in_index:
            rc_cat, out_cat, _ = _git_ro(toplevel, "cat-file", "-p", f":{rel_p}")
            if rc_cat == 0 and len(out_cat) <= _MAX_JOURNAL_BACKUP_BYTES:
                blob_bytes = out_cat
        if blob_bytes is None:
            continue
        if any(marker in blob_bytes for marker in _LEAKED_RUNTIME_MARKERS):
            _add_leak(
                rel_p,
                "leaked_runtime_marker",
                f"Indraloom runtime marker or store metadata leaked in {rel_p!r}"
                + (" (staged in Git index)" if in_index else " (working tree)"),
                (
                    f"Unstage manually (`git rm --cached -- {shlex.quote(rel_p)}`) and strip leaked runtime metadata."
                    if in_index
                    else f"Remove leaked Indraloom runtime metadata from {rel_p!r}."
                ),
            )

    return leaks


def integration_audit(
    root: Path,
    *,
    git: bool = True,
    probe_fn: Callable[[str], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Strictly read-only audit of installation integrity, Git index/exclude drift, and recovery guidance."""
    ident = resolve_repo_identity(Path(root))
    toplevel = Path(ident["toplevel"])
    records = _load_worktree_records(Path(root))
    git_state = _git_index_and_tree_state(ident) if (git and not ident["is_bare"]) else None
    porcelain = git_state["porcelain_entries"] if git_state else []
    non_ignored = [ln for ln in porcelain if not ln.startswith("! ")]
    git_clean = (
        (len(non_ignored) == 0) if (git_state is not None and git_state.get("status") == "ok") else None
    )

    drifts: list[dict[str, Any]] = []
    leaked_paths: set[str] = set()

    if git and git_state is not None and git_state.get("status") != "ok":
        drifts.append(
            {
                "kind": "git_probe_unknown",
                "path": None,
                "detail": git_state.get("probe_error") or "Git repository probe failed",
                "recovery_guidance": "Inspect repository .git/index and HEAD state before continuing.",
            }
        )

    if git and git_state is not None and git_state.get("status") == "ok":
        for leak in _scan_git_privacy_leaks(toplevel, git_state, records):
            drifts.append(leak)
            leaked_paths.add(leak["path"])

    for rec in records:
        iid = rec["install_id"]
        host = rec["host"]
        scope = rec["scope"]

        # 1. Host capability drift
        cap = probe_fn(host) if probe_fn is not None else probe_host_capabilities(host)
        if rec.get("host_capability") not in ("manual_required", "unsupported") and not cap.get("installed"):
            drifts.append(
                {
                    "install_id": iid,
                    "host": host,
                    "kind": "host_binary_missing",
                    "path": cap.get("binary"),
                    "detail": f"Host CLI {host!r} is no longer installed on PATH.",
                    "recovery_guidance": f"Reinstall {host!r} or switch to manual packet / uninstall.",
                }
            )

        # 2. Managed files check
        for mf in rec.get("managed_files", []):
            abs_p = Path(mf["abs_path"])
            loc = str(
                mf.get("location") or ("repo" if mf["path"] and not os.path.isabs(mf["path"]) else "external")
            )
            try:
                base_p = _managed_root_for(abs_p, location=loc, toplevel=toplevel, ident=ident)
                insp_mf = _safe_inspect_confined_file(base_p, abs_p)
            except _ManagedPathHazard as exc:
                insp_mf = {
                    "status": "hazard",
                    "kind": exc.kind,
                    "reason": exc.reason,
                    "recovery_guidance": exc.recovery_guidance,
                }
            if insp_mf["status"] == "missing":
                drifts.append(
                    {
                        "install_id": iid,
                        "host": host,
                        "kind": "missing_managed_file",
                        "path": mf["path"],
                        "detail": f"Managed file missing: {mf['path']}",
                        "recovery_guidance": "Run update_integration or uninstall_integration to reconcile.",
                    }
                )
            elif insp_mf["status"] == "hazard":
                drifts.append(
                    {
                        "install_id": iid,
                        "host": host,
                        "kind": str(insp_mf["kind"]),
                        "path": mf["path"],
                        "detail": str(insp_mf["reason"]),
                        "recovery_guidance": str(
                            insp_mf.get("recovery_guidance") or f"Inspect {mf['path']!r} manually."
                        ),
                    }
                )
            elif insp_mf["sha256"] != mf.get("sha256"):
                drifts.append(
                    {
                        "install_id": iid,
                        "host": host,
                        "kind": "user_edited_managed_file",
                        "path": mf["path"],
                        "detail": f"Managed file modified since install: {mf['path']}",
                        "recovery_guidance": "Review local changes; uninstall preserves user edits.",
                    }
                )

        # 3. Managed blocks check
        for mb in rec.get("managed_blocks", []):
            abs_p = Path(mb["abs_path"])
            try:
                base_b = _managed_root_for(abs_p, location="repo", toplevel=toplevel, ident=ident)
                insp_mb = _safe_inspect_confined_file(base_b, abs_p)
            except _ManagedPathHazard:
                continue
            if insp_mb["status"] != "ok":
                continue
            raw = insp_mb["bytes"]
            payload = raw[3:] if raw.startswith(b"\xef\xbb\xbf") else raw
            try:
                parsed = _parse_managed_block(payload.decode("utf-8"))
            except UnicodeDecodeError:
                parsed = {"malformed": True}
            if parsed is None or parsed.get("malformed"):
                drifts.append(
                    {
                        "install_id": iid,
                        "host": host,
                        "kind": "managed_block_missing_or_malformed",
                        "path": mb["path"],
                        "detail": f"Managed block markers missing or malformed in {mb['path']}",
                        "recovery_guidance": "Inspect file manually before updating or uninstalling.",
                    }
                )
            elif parsed["body_digest"] != parsed["header_digest"] or parsed["body_digest"] != mb.get(
                "digest"
            ):
                drifts.append(
                    {
                        "install_id": iid,
                        "host": host,
                        "kind": "user_edited_managed_block",
                        "path": mb["path"],
                        "detail": f"Managed block content modified in {mb['path']}",
                        "recovery_guidance": "User edits preserved; review before update or uninstall.",
                    }
                )

        # 4. Local-files Git checks (NEVER mutates index/history!)
        if scope == "local-files" and git_state is not None and git_state.get("status") == "ok":
            if len(git_state["worktrees"]) > 1:
                drifts.append(
                    {
                        "install_id": iid,
                        "host": host,
                        "kind": "shared_exclude_worktree_detected",
                        "path": str(git_state["exclude_path"]),
                        "detail": "Linked worktree shares info/exclude with this local-files installation.",
                        "recovery_guidance": "Uninstall local-files and reinstall with scope='external'.",
                    }
                )

            excl_p = git_state["exclude_path"]
            excl_rules: set[str] = set()
            if excl_p and excl_p.is_file():
                raw_excl = excl_p.read_bytes()
                excl_payload = raw_excl[3:] if raw_excl.startswith(b"\xef\xbb\xbf") else raw_excl
                b_lines, m_lines, a_lines, _ = _split_exclude_text(excl_payload.decode("utf-8"))
                excl_rules = {
                    ln for ln in (b_lines + m_lines + a_lines) if ln and not ln.lstrip().startswith("#")
                }
            for pat in rec.get("exclude_entries", []):
                if pat not in excl_rules:
                    drifts.append(
                        {
                            "install_id": iid,
                            "host": host,
                            "kind": "missing_exclude_rule",
                            "path": pat,
                            "detail": f"Expected ignore rule {pat!r} missing from {excl_p}",
                            "recovery_guidance": (
                                f"Restore {pat!r} in {excl_p} or run update_integration; do not run git add -A until ignored."
                            ),
                        }
                    )

            repo_files = [mf["path"] for mf in rec.get("managed_files", []) if mf.get("location") == "repo"]
            ig_probe = _check_git_ignore(toplevel, repo_files)
            ig_map = ig_probe.get("paths", {})
            for rel_p in repo_files:
                if rel_p in git_state["head_paths"]:
                    leaked_paths.add(rel_p)
                    drifts.append(
                        {
                            "install_id": iid,
                            "host": host,
                            "kind": "upstream_tracking_sidecar",
                            "path": rel_p,
                            "detail": f"Upstream HEAD now tracks sidecar filename {rel_p!r}",
                            "recovery_guidance": (
                                f"Sidecar {rel_p!r} is tracked in HEAD. Migrate to scope='external' and reconcile {rel_p!r} manually; never force-reset history."
                            ),
                        }
                    )
                if rel_p in git_state["index_entries"]:
                    leaked_paths.add(rel_p)
                    drifts.append(
                        {
                            "install_id": iid,
                            "host": host,
                            "kind": "sidecar_force_staged",
                            "path": rel_p,
                            "detail": f"Indraloom sidecar {rel_p!r} is staged in Git index (e.g. via git add -f)!",
                            "recovery_guidance": (
                                f"Unstage manually without history loss: `git rm --cached -- {shlex.quote(rel_p)}` "
                                "(or `git restore --staged -- "
                                f"{shlex.quote(rel_p)}` if previously tracked), then verify `git status`."
                            ),
                        }
                    )
                ig = ig_map.get(rel_p, {})
                if ig_probe.get("status") != "ok" or not ig.get("ignored") or ig.get("negated"):
                    leaked_paths.add(rel_p)
                    drifts.append(
                        {
                            "install_id": iid,
                            "host": host,
                            "kind": "sidecar_not_ignored",
                            "path": rel_p,
                            "detail": f"Sidecar {rel_p!r} is NOT effectively ignored (source={ig.get('source')!r}, pattern={ig.get('pattern')!r}).",
                            "recovery_guidance": (
                                f"Do not run `git add`; remove or move {rel_p!r} out of checkout or restore ignore rule."
                            ),
                        }
                    )

    if not records and not drifts:
        return {
            "schema": "indraloom.integration_audit/v1",
            "status": "not_installed",
            "clean": True,
            "privacy_clean": True,
            "leaked_paths": [],
            "exit_code": 0,
            "git_clean": git_clean,
            "porcelain_v2": porcelain,
            "drifts": [],
            "limitations": [],
            "installations": [],
        }

    clean = len(drifts) == 0
    return {
        "schema": "indraloom.integration_audit/v1",
        "status": "drifted" if drifts else "ok",
        "clean": clean,
        "privacy_clean": len(leaked_paths) == 0,
        "leaked_paths": sorted(leaked_paths),
        "exit_code": 0 if clean else 1,
        "git_clean": git_clean,
        "porcelain_v2": porcelain,
        "drifts": drifts,
        "limitations": ["Audit is read-only and never modifies Git index, commits, or working tree files."],
        "installations": records,
    }


def update_integration(
    root: Path,
    install_id: str,
    *,
    plan_digest: str | None = None,
    confirm_local_files: bool | None = None,
    probe_fn: Callable[[str], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Preview or apply an idempotent update to an existing installation."""
    root_path = Path(root)
    ident = resolve_repo_identity(root_path)
    toplevel = Path(ident["toplevel"])
    records = _load_worktree_records(root_path)
    target = next((r for r in records if r["install_id"] == install_id), None)
    if target is None:
        raise IntegrationError(f"Installation not found for this worktree: {install_id!r}")

    req_scope = target.get("requested_scope", target["scope"])
    enf = target.get("enforcement", "local-enforce")
    saved_sidecar = target.get("sidecar_path")
    confirm_lf = (target["scope"] == "local-files") if confirm_local_files is None else confirm_local_files

    block_abs_paths = {mb["abs_path"] for mb in target.get("managed_blocks", []) if isinstance(mb, dict)}
    owned_update_files: dict[str, str] = {}
    for mf in target.get("managed_files", []):
        if mf.get("location") == "repo" and mf.get("abs_path") not in block_abs_paths:
            if not mf.get("existed_before", False) and mf.get("sha256"):
                owned_update_files[mf["path"]] = str(mf["sha256"])

    # Always check confined path/ancestor symlink/ownership safety before BOTH preview and apply!
    inspected_blocks: dict[str, dict[str, Any]] = {}
    for mb in target.get("managed_blocks", []):
        abs_p = Path(mb["abs_path"])
        base_b = _managed_root_for(abs_p, location="repo", toplevel=toplevel, ident=ident)
        insp_b = _safe_inspect_confined_file(base_b, abs_p)
        if insp_b["status"] == "hazard":
            raise IntegrationError(f"Cannot update {mb['path']}: {insp_b['reason']}")
        inspected_blocks[mb["abs_path"]] = insp_b

    inspected_files: dict[str, dict[str, Any]] = {}
    for mf in target.get("managed_files", []):
        if mf.get("abs_path") in block_abs_paths:
            continue
        abs_p = Path(mf["abs_path"])
        loc = str(mf.get("location") or "external")
        base_f = _managed_root_for(abs_p, location=loc, toplevel=toplevel, ident=ident)
        insp_f = _safe_inspect_confined_file(base_f, abs_p)
        if insp_f["status"] == "hazard":
            raise IntegrationError(f"Cannot update {mf['path']}: {insp_f['reason']}")
        inspected_files[mf["abs_path"]] = insp_f

    # Check user edits on managed blocks AND whole-file managed_files before apply
    sibling_block_digests: dict[str, set[str]] = {}
    for rec in records:
        for rmb in rec.get("managed_blocks", []):
            if isinstance(rmb, dict) and rmb.get("abs_path") and rmb.get("digest"):
                sibling_block_digests.setdefault(str(rmb["abs_path"]), set()).add(str(rmb["digest"]))

    if plan_digest is not None:
        for mb in target.get("managed_blocks", []):
            insp_b = inspected_blocks.get(mb["abs_path"], {"status": "missing"})
            if insp_b["status"] == "ok":
                raw = insp_b["bytes"]
                payload = raw[3:] if raw.startswith(b"\xef\xbb\xbf") else raw
                try:
                    parsed = _parse_managed_block(payload.decode("utf-8"))
                except UnicodeDecodeError as exc:
                    raise IntegrationError(f"Cannot update non-UTF-8 file {mb['path']}: {exc}") from exc
                known_digests = sibling_block_digests.get(str(mb["abs_path"]), set())
                if mb.get("digest"):
                    known_digests = known_digests | {str(mb["digest"])}
                if parsed and (
                    parsed.get("malformed")
                    or parsed["body_digest"] != parsed["header_digest"]
                    or parsed["body_digest"] not in known_digests
                ):
                    raise IntegrationError(
                        f"Cannot update {mb['path']}: managed block was edited by user; resolve manually."
                    )

        for mf in target.get("managed_files", []):
            if mf.get("abs_path") in block_abs_paths:
                continue
            insp_f = inspected_files.get(mf["abs_path"], {"status": "missing"})
            if insp_f["status"] == "ok":
                cur_sha = insp_f["sha256"]
                if cur_sha != mf.get("sha256"):
                    raise IntegrationError(
                        f"Cannot update {mf['path']}: managed file was edited by user; resolve manually."
                    )

    preview = preview_integration(
        root_path,
        target["host"],
        scope=req_scope,
        enforcement=enf,
        confirm_local_files=confirm_lf,
        sidecar_path=saved_sidecar,
        probe_fn=probe_fn,
        _owned_update_files=owned_update_files or None,
    )
    if plan_digest is None:
        return {
            "schema": "indraloom.update_preview/v1",
            "install_id": install_id,
            "applied": False,
            "preview": preview,
        }

    res = apply_integration(
        root_path,
        target["host"],
        scope=req_scope,
        enforcement=enf,
        plan_digest=plan_digest,
        confirm_local_files=confirm_lf,
        sidecar_path=saved_sidecar,
        probe_fn=probe_fn,
        _owned_update_files=owned_update_files or None,
    )
    return {
        "schema": "indraloom.update_result/v1",
        "install_id": res["install_id"],
        "applied": True,
        "installation": res["installation"],
    }


def _plan_uninstall(
    root_path: Path,
    ident: dict[str, Any],
    install_id: str | None,
) -> dict[str, Any]:
    toplevel = Path(ident["toplevel"])
    records = _load_worktree_records(root_path)
    if install_id is not None:
        targets = [r for r in records if r["install_id"] == install_id]
        if not targets:
            raise IntegrationError(f"Active installation {install_id!r} not found for this worktree")
    else:
        targets = list(records)

    if not targets:
        return {
            "targets": [],
            "target_ids": set(),
            "planned_file_deletes": [],
            "planned_block_removals": [],
            "removable_excludes": [],
            "preserved_excludes": [],
            "conflicts": [],
            "conflict_install_ids": set(),
            "excl_path": None,
        }

    target_ids = {r["install_id"] for r in targets}
    remaining_active = [r for r in records if r["install_id"] not in target_ids]
    needed_by_others: set[str] = {pat for r in remaining_active for pat in r.get("owned_exclude_entries", [])}

    planned_file_deletes: list[dict[str, Any]] = []
    planned_block_removals: list[dict[str, Any]] = []
    conflicts: list[dict[str, Any]] = []
    conflict_install_ids: set[str] = set()
    surviving_repo_paths: set[str] = set()
    surviving_repo_iids: dict[str, set[str]] = {}

    for rec in targets:
        iid = rec["install_id"]
        block_paths = {mb["abs_path"]: mb for mb in rec.get("managed_blocks", [])}
        for mf in rec.get("managed_files", []):
            abs_p = Path(mf["abs_path"])
            loc = str(mf.get("location") or "external")
            try:
                base = _managed_root_for(abs_p, location=loc, toplevel=toplevel, ident=ident)
                insp = _safe_inspect_confined_file(base, abs_p)
            except _ManagedPathHazard as exc:
                insp = {
                    "status": "hazard",
                    "kind": exc.kind,
                    "reason": exc.reason,
                    "recovery_guidance": exc.recovery_guidance,
                }
                base = toplevel if loc == "repo" else external_roots()["state"]
            if insp["status"] == "missing":
                continue
            if insp["status"] == "hazard":
                conflicts.append(
                    {
                        "kind": str(insp["kind"]),
                        "path": mf["path"],
                        "install_id": iid,
                        "reason": str(insp["reason"]),
                        "recovery_guidance": str(
                            insp.get("recovery_guidance") or f"Inspect {mf['path']!r} manually."
                        ),
                    }
                )
                conflict_install_ids.add(iid)
                if loc == "repo":
                    surviving_repo_paths.add(mf["path"])
                    surviving_repo_iids.setdefault(mf["path"], set()).add(iid)
                continue
            raw_bytes = insp["bytes"]
            cur_sha = insp["sha256"]
            existed_before = bool(mf.get("existed_before", False))
            if not existed_before and cur_sha == mf.get("sha256"):
                planned_file_deletes.append(
                    {
                        **mf,
                        "_install_id": iid,
                        "_preimage_sha256": cur_sha,
                        "_containment_root": str(base),
                    }
                )
            elif mf["abs_path"] in block_paths:
                mb = block_paths[mf["abs_path"]]
                _, would_remove, reason = _remove_managed_block_from_bytes(
                    raw_bytes, expected_digest=mb["digest"]
                )
                if would_remove:
                    planned_block_removals.append(
                        {
                            **mb,
                            "_install_id": iid,
                            "_preimage_sha256": cur_sha,
                            "_containment_root": str(base),
                        }
                    )
                    if loc == "repo":
                        surviving_repo_paths.add(mf["path"])
                        surviving_repo_iids.setdefault(mf["path"], set()).add(iid)
                else:
                    conflicts.append(
                        {"kind": reason or "user_edited_managed_block", "path": mf["path"], "install_id": iid}
                    )
                    conflict_install_ids.add(iid)
                    if loc == "repo":
                        surviving_repo_paths.add(mf["path"])
                        surviving_repo_iids.setdefault(mf["path"], set()).add(iid)
            else:
                conflicts.append({"kind": "user_edited_managed_file", "path": mf["path"], "install_id": iid})
                conflict_install_ids.add(iid)
                if loc == "repo":
                    surviving_repo_paths.add(mf["path"])
                    surviving_repo_iids.setdefault(mf["path"], set()).add(iid)

    git_state = _git_index_and_tree_state(ident)
    excl_path = git_state["exclude_path"] if git_state else None
    pre_existing_all = {pat for r in targets for pat in r.get("pre_existing_excludes", [])}
    outside_live_excludes: set[str] = set()
    excl_base: Path | None = None
    if excl_path is not None:
        try:
            excl_base = _managed_root_for(
                excl_path, location="exclude", toplevel=toplevel, exclude_path=excl_path, ident=ident
            )
            excl_insp = _safe_inspect_confined_file(excl_base, excl_path)
            if excl_insp["status"] == "ok":
                raw_excl = excl_insp["bytes"]
                excl_payload = raw_excl[3:] if raw_excl.startswith(b"\xef\xbb\xbf") else raw_excl
                b_lines, _, a_lines, _ = _split_exclude_text(excl_payload.decode("utf-8"))
                outside_live_excludes = {
                    ln for ln in (b_lines + a_lines) if ln and not ln.lstrip().startswith("#")
                }
        except (OSError, UnicodeDecodeError, IntegrationError):
            outside_live_excludes = set()

    owned_all = [pat for r in targets for pat in r.get("owned_exclude_entries", [])]
    pat_to_surviving: dict[str, list[str]] = {}
    for rec in targets:
        for mf in rec.get("managed_files", []):
            if mf.get("location") == "repo":
                pat = _escape_gitignore_literal(mf["path"])
                if mf["path"] in surviving_repo_paths:
                    pat_to_surviving.setdefault(pat, []).append(mf["path"])

    removable_excludes: list[str] = []
    preserved_excludes: list[dict[str, Any]] = []
    seen_pats: set[str] = set()
    for pat in owned_all:
        if pat in seen_pats:
            continue
        seen_pats.add(pat)
        if pat in pre_existing_all or pat in outside_live_excludes:
            preserved_excludes.append({"pattern": pat, "reason": "pre_existing_user_exclude"})
        elif pat in needed_by_others:
            preserved_excludes.append({"pattern": pat, "reason": "used_by_other_installation"})
        elif pat in pat_to_surviving:
            preserved_excludes.append(
                {
                    "pattern": pat,
                    "reason": "sidecar_remains_in_repo_prevent_git_add_leak",
                    "paths": pat_to_surviving[pat],
                }
            )
            for rp in pat_to_surviving[pat]:
                conflict_install_ids.update(surviving_repo_iids.get(rp, set()))
            conflicts.append(
                {
                    "kind": "exclude_retained_sidecar_present",
                    "path": pat,
                    "reason": "Refusing to remove ignore rule while Indraloom sidecar remains in working tree.",
                }
            )
        else:
            removable_excludes.append(pat)

    return {
        "targets": targets,
        "target_ids": target_ids,
        "planned_file_deletes": planned_file_deletes,
        "planned_block_removals": planned_block_removals,
        "removable_excludes": removable_excludes,
        "preserved_excludes": preserved_excludes,
        "conflicts": conflicts,
        "conflict_install_ids": conflict_install_ids,
        "excl_path": excl_path,
        "excl_base": excl_base,
    }


def uninstall_integration(
    root: Path,
    *,
    install_id: str | None = None,
    preview_only: bool = True,
    _mid_uninstall_hook: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Preview or safely uninstall owned files/blocks/excludes without erasing user edits or evidence."""
    root_path = Path(root)
    ident = resolve_repo_identity(root_path)
    toplevel = Path(ident["toplevel"])

    if preview_only:
        plan = _plan_uninstall(root_path, ident, install_id)
        return {
            "schema": "indraloom.uninstall/v1",
            "preview": True,
            "install_ids": sorted(plan["target_ids"]),
            "removed_files": [mf["path"] for mf in plan["planned_file_deletes"]],
            "removed_blocks": [mb["path"] for mb in plan["planned_block_removals"]],
            "removed_excludes": plan["removable_excludes"],
            "preserved_excludes": plan["preserved_excludes"],
            "conflicts": plan["conflicts"],
            "evidence_preserved": True,
        }

    inst_dir = _installations_dir()
    recover_pending_transactions(root_path)
    removed_files: list[str] = []
    removed_blocks: list[str] = []
    removed_excludes_done: list[str] = []

    with locked_dir(inst_dir):
        plan = _plan_uninstall(root_path, ident, install_id)
        targets = plan["targets"]
        target_ids = plan["target_ids"]
        if not targets:
            return {
                "schema": "indraloom.uninstall/v1",
                "preview": False,
                "install_ids": [],
                "removed_files": [],
                "removed_blocks": [],
                "removed_excludes": [],
                "preserved_excludes": [],
                "conflicts": [],
                "evidence_preserved": True,
            }

        planned_file_deletes = plan["planned_file_deletes"]
        planned_block_removals = plan["planned_block_removals"]
        removable_excludes = plan["removable_excludes"]
        preserved_excludes = list(plan["preserved_excludes"])
        conflicts = list(plan["conflicts"])
        conflict_install_ids = set(plan["conflict_install_ids"])
        excl_path: Path | None = plan["excl_path"]
        excl_base: Path | None = plan.get("excl_base")

        backups: list[dict[str, Any]] = []
        backup_seen: set[str] = set()

        def _add_backup(p: Path, *, base: Path) -> None:
            s = str(p)
            if s not in backup_seen:
                backup_seen.add(s)
                backups.append(_snapshot_for_journal(p, base=base))

        for mf in planned_file_deletes:
            mf_p = Path(mf["abs_path"])
            mf_base = (
                Path(mf["_containment_root"])
                if mf.get("_containment_root")
                else _managed_root_for(
                    mf_p, location=str(mf.get("location") or "external"), toplevel=toplevel, ident=ident
                )
            )
            _add_backup(mf_p, base=mf_base)
        for mb in planned_block_removals:
            mb_p = Path(mb["abs_path"])
            mb_base = (
                Path(mb["_containment_root"])
                if mb.get("_containment_root")
                else _managed_root_for(mb_p, location="repo", toplevel=toplevel, ident=ident)
            )
            _add_backup(mb_p, base=mb_base)
        if removable_excludes and excl_path is not None and excl_base is not None:
            excl_snap_insp = _safe_inspect_confined_file(excl_base, excl_path)
            if excl_snap_insp["status"] == "ok":
                _add_backup(excl_path, base=excl_base)
        reg_path = external_registry_path()
        reg_base = _managed_root_for(reg_path, location="registry")
        _add_backup(reg_path, base=reg_base)

        if _mid_uninstall_hook is not None:
            _mid_uninstall_hook("after_plan")

        op_id = f"op-{uuid.uuid4().hex[:16]}"
        j_dir = _ensure_private_dir(_journal_dir(), stop_at=external_roots()["data"])
        j_path = j_dir / f"{op_id}.json"
        journal: dict[str, Any] = {
            "schema": "indraloom.install_journal/v1",
            "op_id": op_id,
            "operation": "uninstall",
            "state": "in_progress",
            "root_path": ident["canonical_root"],
            "toplevel": str(toplevel),
            "exclude_path": str(excl_path) if excl_path else None,
            "started_at": _now_utc_iso(),
            "backups": backups,
            "steps": [],
        }
        atomic_write_json(j_path, journal)

        try:
            pre_unlink_cb = (lambda: _mid_uninstall_hook("before_unlink")) if _mid_uninstall_hook else None
            for mf in planned_file_deletes:
                p = Path(mf["abs_path"])
                loc = str(mf.get("location") or "external")
                try:
                    base = _managed_root_for(p, location=loc, toplevel=toplevel, ident=ident)
                    insp = _safe_inspect_confined_file(base, p)
                except _ManagedPathHazard as exc:
                    conflicts.append(
                        {
                            "kind": exc.kind,
                            "path": mf["path"],
                            "reason": exc.reason,
                            "recovery_guidance": exc.recovery_guidance,
                        }
                    )
                    conflict_install_ids.add(mf["_install_id"])
                    continue

                if insp["status"] == "missing":
                    continue
                if insp["status"] == "hazard":
                    conflicts.append(
                        {
                            "kind": str(insp["kind"]),
                            "path": mf["path"],
                            "reason": str(insp["reason"]),
                            "recovery_guidance": str(
                                insp.get("recovery_guidance") or f"Inspect {mf['path']!r} manually."
                            ),
                        }
                    )
                    conflict_install_ids.add(mf["_install_id"])
                    continue
                cur_sha = insp["sha256"]
                if cur_sha != mf.get("sha256"):
                    conflicts.append({"kind": "user_edited_managed_file", "path": mf["path"]})
                    conflict_install_ids.add(mf["_install_id"])
                    continue
                step: dict[str, Any] = {
                    "step_index": len(journal["steps"]),
                    "path": str(p),
                    "rel_path": mf["path"] if loc == "repo" else None,
                    "location": loc,
                    "intent": "delete",
                    "status": "intent",
                    "preimage_sha256": cur_sha,
                    "expected_postimage_sha256": None,
                    "postimage_sha256": None,
                    "actual_action": None,
                    "existed_before": True,
                    "mode": insp["mode"],
                }
                journal["steps"].append(step)
                atomic_write_json(j_path, journal)
                try:
                    unlink_res = _safe_unlink_confined_file(
                        base,
                        p,
                        expected_sha256=cur_sha,
                        pre_unlink_hook=pre_unlink_cb,
                    )
                except _ManagedPathHazard as exc:
                    step["status"] = "aborted"
                    step["actual_action"] = "conflict"
                    atomic_write_json(j_path, journal)
                    conflicts.append(
                        {
                            "kind": exc.kind,
                            "path": mf["path"],
                            "reason": exc.reason,
                            "recovery_guidance": exc.recovery_guidance,
                        }
                    )
                    conflict_install_ids.add(mf["_install_id"])
                    continue
                if unlink_res is None:
                    step["status"] = "aborted"
                    step["actual_action"] = "missing"
                    atomic_write_json(j_path, journal)
                    continue
                step["status"] = "committed"
                step["actual_action"] = "deleted"
                atomic_write_json(j_path, journal)
                removed_files.append(mf["path"])

            for rec in targets:
                for d_str in reversed(rec.get("created_dirs", [])):
                    _safe_rmdir_confined(toplevel, Path(d_str))

            for mb in planned_block_removals:
                p = Path(mb["abs_path"])
                try:
                    base_b = _managed_root_for(p, location="repo", toplevel=toplevel, ident=ident)
                    insp_b = _safe_inspect_confined_file(base_b, p)
                except _ManagedPathHazard as exc:
                    conflicts.append(
                        {
                            "kind": exc.kind,
                            "path": mb["path"],
                            "reason": exc.reason,
                            "recovery_guidance": exc.recovery_guidance,
                        }
                    )
                    conflict_install_ids.add(mb["_install_id"])
                    continue
                if insp_b["status"] == "missing":
                    continue
                if insp_b["status"] == "hazard":
                    conflicts.append(
                        {
                            "kind": str(insp_b["kind"]),
                            "path": mb["path"],
                            "reason": str(insp_b["reason"]),
                            "recovery_guidance": str(
                                insp_b.get("recovery_guidance") or f"Inspect {mb['path']!r} manually."
                            ),
                        }
                    )
                    conflict_install_ids.add(mb["_install_id"])
                    continue
                raw_bytes = insp_b["bytes"]
                cur_sha = insp_b["sha256"]
                orig_mode = insp_b["mode"]
                new_bytes, removed, reason = _remove_managed_block_from_bytes(
                    raw_bytes, expected_digest=mb["digest"]
                )
                if not removed:
                    conflicts.append({"kind": reason or "user_edited_managed_block", "path": mb["path"]})
                    conflict_install_ids.add(mb["_install_id"])
                    continue
                try:
                    _record_and_execute_step(
                        j_path=j_path,
                        journal=journal,
                        path=p,
                        rel_path=mb["path"],
                        location="repo",
                        intent="update",
                        preimage_sha256=cur_sha,
                        out_bytes=new_bytes,
                        mode=orig_mode,
                        existed=True,
                        write_fn=lambda _base=base_b, _p=p, _b=new_bytes, _m=orig_mode, _pre=cur_sha: (
                            _safe_write_confined_file(
                                _base,
                                _p,
                                _b,
                                mode=_m,
                                expected_preimage_sha256=_pre,
                                create_parents=False,
                            )
                        ),
                    )
                except _ManagedPathHazard as exc:
                    conflicts.append(
                        {
                            "kind": exc.kind,
                            "path": mb["path"],
                            "reason": exc.reason,
                            "recovery_guidance": exc.recovery_guidance,
                        }
                    )
                    conflict_install_ids.add(mb["_install_id"])
                    continue
                removed_blocks.append(mb["path"])

            # Re-verify no surviving sidecar OR symlink hazard exists before removing exclude rule
            safe_remove_excludes: list[str] = []
            for pat in removable_excludes:
                still_present = any(
                    _safe_inspect_confined_file(toplevel, toplevel / mf["path"])["status"] != "missing"
                    for rec in targets
                    for mf in rec.get("managed_files", [])
                    if mf.get("location") == "repo" and _escape_gitignore_literal(mf["path"]) == pat
                )
                if still_present:
                    preserved_excludes.append(
                        {"pattern": pat, "reason": "sidecar_remains_in_repo_prevent_git_add_leak"}
                    )
                    conflicts.append(
                        {
                            "kind": "exclude_retained_sidecar_present",
                            "path": pat,
                            "reason": "Refusing to remove ignore rule while Indraloom sidecar remains in working tree.",
                        }
                    )
                else:
                    safe_remove_excludes.append(pat)

            if safe_remove_excludes and excl_path is not None and excl_base is not None:
                excl_insp_now = _safe_inspect_confined_file(excl_base, excl_path)
                if excl_insp_now["status"] == "hazard":
                    conflicts.append(
                        {
                            "kind": str(excl_insp_now["kind"]),
                            "path": str(excl_path),
                            "reason": str(excl_insp_now["reason"]),
                        }
                    )
                elif excl_insp_now["status"] == "ok":
                    raw_excl = excl_insp_now["bytes"]
                    excl_sha = excl_insp_now["sha256"]
                    orig_mode = excl_insp_now["mode"]
                    new_excl, _, _ = _update_exclude_bytes(raw_excl, [], safe_remove_excludes)
                    try:
                        _record_and_execute_step(
                            j_path=j_path,
                            journal=journal,
                            path=excl_path,
                            rel_path=None,
                            location="exclude",
                            intent="update",
                            preimage_sha256=excl_sha,
                            out_bytes=new_excl,
                            mode=orig_mode,
                            existed=True,
                            write_fn=lambda _eb=excl_base, _ep=excl_path, _b=new_excl, _m=orig_mode, _pre=excl_sha: (
                                _safe_write_confined_file(
                                    _eb,
                                    _ep,
                                    _b,
                                    mode=_m,
                                    expected_preimage_sha256=_pre,
                                    create_parents=False,
                                )
                            ),
                        )
                        removed_excludes_done = safe_remove_excludes
                    except _ManagedPathHazard as exc:
                        conflicts.append(
                            {
                                "kind": exc.kind,
                                "path": str(excl_path),
                                "reason": exc.reason,
                                "recovery_guidance": exc.recovery_guidance,
                            }
                        )

            reg_insp = _safe_inspect_confined_file(reg_base, reg_path)
            if reg_insp["status"] == "hazard":
                raise IntegrationError(f"Refusing unsafe registry file {reg_path}: {reg_insp['reason']}")
            reg_existed = reg_insp["status"] == "ok"
            reg_pre_sha = reg_insp["sha256"] if reg_existed else None
            reg = _read_registry()
            installs = reg.get("installs", {})
            now_iso = _now_utc_iso()
            for iid in target_ids:
                if iid in installs and isinstance(installs[iid], dict):
                    if iid in conflict_install_ids or (conflicts and len(target_ids) == 1):
                        installs[iid]["status"] = "drifted"
                        installs[iid]["updated_at"] = now_iso
                    else:
                        installs[iid]["status"] = "uninstalled"
                        installs[iid]["uninstalled_at"] = now_iso
            reg_bytes = (json.dumps(reg, indent=2, sort_keys=False, allow_nan=False) + "\n").encode("utf-8")
            _record_and_execute_step(
                j_path=j_path,
                journal=journal,
                path=reg_path,
                rel_path=None,
                location="registry",
                intent="update" if reg_existed else "create",
                preimage_sha256=reg_pre_sha,
                out_bytes=reg_bytes,
                mode=0o600,
                existed=reg_existed,
                write_fn=lambda: _safe_write_confined_file(
                    reg_base,
                    reg_path,
                    reg_bytes,
                    mode=0o600,
                    exclusive=not reg_existed,
                    expected_preimage_sha256=reg_pre_sha if reg_existed else None,
                    create_parents=True,
                ),
            )

            journal["state"] = "committed"
            journal["committed_at"] = _now_utc_iso()
            atomic_write_json(j_path, journal)
        except Exception:
            rb_conflicts = _restore_from_backups(
                backups,
                steps=journal.get("steps"),
                strict_steps=True,
                toplevel=toplevel,
                exclude_path=str(excl_path) if excl_path else None,
            )
            journal["state"] = "conflict" if rb_conflicts else "rolled_back"
            if rb_conflicts:
                journal["conflicts"] = rb_conflicts
                journal["recovery_guidance"] = [
                    c["recovery_guidance"] for c in rb_conflicts if "recovery_guidance" in c
                ]
            journal["rolled_back_at"] = _now_utc_iso()
            atomic_write_json(j_path, journal)
            raise

    return {
        "schema": "indraloom.uninstall/v1",
        "preview": False,
        "install_ids": sorted(target_ids),
        "removed_files": removed_files,
        "removed_blocks": removed_blocks,
        "removed_excludes": removed_excludes_done,
        "preserved_excludes": preserved_excludes,
        "conflicts": conflicts,
        "evidence_preserved": True,
    }


def purge_integration(root: Path, *, confirm: bool = False) -> dict[str, Any]:
    """Explicitly purge external runtime state, evidence, and registry entries for this worktree."""
    root_path = Path(root)
    ident = resolve_repo_identity(root_path)
    wt_root = worktree_storage_root(root_path, create=False)
    all_records = _load_worktree_records(root_path, include_uninstalled=True)

    if not confirm:
        return {
            "schema": "indraloom.purge/v1",
            "preview": True,
            "purged": False,
            "worktree_id": ident["worktree_id"],
            "external_storage_root": str(wt_root),
            "install_ids": [r["install_id"] for r in all_records],
        }

    # Uninstall any active/drifted local-files/external records safely first; abort purge if conflicts remain!
    active = [r for r in all_records if r.get("status") != "uninstalled"]
    if active:
        un_res = uninstall_integration(root_path, preview_only=False)
        if un_res.get("conflicts"):
            return {
                "schema": "indraloom.purge/v1",
                "preview": False,
                "purged": False,
                "aborted": True,
                "status": "fail",
                "reason": "uninstall_conflicts",
                "conflicts": un_res["conflicts"],
                "worktree_id": ident["worktree_id"],
                "external_storage_root": str(wt_root),
                "removed_install_ids": [],
            }

    inst_dir = _installations_dir()
    wt_state_parent = external_roots()["state"] / "worktrees"
    with locked_dir(inst_dir):
        try:
            _safe_rmtree_confined(wt_state_parent, wt_root)
        except _ManagedPathHazard as exc:
            return {
                "schema": "indraloom.purge/v1",
                "preview": False,
                "purged": False,
                "aborted": True,
                "status": "fail",
                "reason": exc.kind,
                "conflicts": [
                    {
                        "kind": exc.kind,
                        "path": exc.path,
                        "reason": exc.reason,
                        "recovery_guidance": exc.recovery_guidance,
                    }
                ],
                "worktree_id": ident["worktree_id"],
                "external_storage_root": str(wt_root),
                "removed_install_ids": [],
            }
        reg = _read_registry()
        installs = reg.get("installs", {})
        removed_ids = []
        for iid in list(installs):
            rec = installs[iid]
            if (
                isinstance(rec, dict)
                and rec.get("worktree_id") == ident["worktree_id"]
                and rec.get("root_path") == ident["canonical_root"]
            ):
                del installs[iid]
                removed_ids.append(iid)
        if external_registry_path().exists() or removed_ids:
            atomic_write_json(external_registry_path(), reg)

    return {
        "schema": "indraloom.purge/v1",
        "preview": False,
        "purged": True,
        "worktree_id": ident["worktree_id"],
        "external_storage_root": str(wt_root),
        "removed_install_ids": removed_ids,
    }
