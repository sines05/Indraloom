"""Run trusted project commands and keep bounded evidence for every invocation."""

from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import subprocess
import tempfile
import threading
import time


LOG_LIMIT = 1024 * 1024
_WITNESS_LIMIT = 2000
_SENSITIVE_FLAG_RE = re.compile(
    r"^(--?(?:token|secret|password|passwd|api[-_]?key|auth|bearer|credential|private[-_]?key))=(.+)$",
    re.IGNORECASE,
)
_SENSITIVE_FLAG_NAMES = frozenset(
    {
        "--token",
        "--secret",
        "--password",
        "--passwd",
        "--api-key",
        "--api_key",
        "--auth",
        "--bearer",
        "--credential",
        "--private-key",
    }
)
_URL_USERINFO_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]{0,15}://)([^\s/@]{1,128}:[^\s/@]{1,128})@")
_EXC_LINE_RE = re.compile(
    r"(?:^|\s|E\s+)([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*(?:Error|Exception))\s*:"
)
_LOCKFILE_NAMES = (
    "uv.lock",
    "poetry.lock",
    "Pipfile.lock",
    "requirements.txt",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
    "Cargo.lock",
    "go.sum",
)
_NODE_LOCKFILES = (
    ("pnpm-lock.yaml", "pnpm"),
    ("yarn.lock", "yarn"),
    ("bun.lock", "bun"),
    ("bun.lockb", "bun"),
    ("package-lock.json", "npm"),
    ("npm-shrinkwrap.json", "npm"),
)
_SUPPORTED_NODE_MANAGERS = frozenset({"npm", "pnpm", "yarn", "bun"})
_DEP_PROVISION_LOCK = threading.Lock()
_PY_PROBE_CODE = (
    "import json,sqlite3,sys;"
    "print(json.dumps({'executable':sys.executable,'python':sys.version.split()[0],'sqlite':sqlite3.sqlite_version}))"
)


def _redact_string(text: str, *, redact_sentinels: list[str] | None = None) -> str:
    from .assurance.trace import redact_text

    out = redact_text(text, sentinels=redact_sentinels)
    out = re.sub(r"(?i)Authorization\s*:\s*(?:Bearer|Basic|Token)\s+\S+", "[REDACTED]", out)
    out = re.sub(
        r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
        "[REDACTED]",
        out,
    )
    out = re.sub(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        "[REDACTED]",
        out,
    )
    if "://" in out and "@" in out:
        out = _URL_USERINFO_RE.sub(r"\1[REDACTED]@", out)
    return out


def sanitize_command(argv: list[str], *, redact_sentinels: list[str] | None = None) -> list[str]:
    """Redact secret tokens, credentials, and explicit sentinels from command arguments."""
    cleaned: list[str] = []
    redact_next = False
    for arg in argv:
        if redact_next:
            cleaned.append("[REDACTED]")
            redact_next = False
            continue
        low = arg.lower()
        if low in _SENSITIVE_FLAG_NAMES:
            cleaned.append(arg)
            redact_next = True
            continue
        m_flag = _SENSITIVE_FLAG_RE.match(arg)
        if m_flag:
            cleaned.append(f"{m_flag.group(1)}=[REDACTED]")
            continue
        cleaned.append(_redact_string(arg, redact_sentinels=redact_sentinels))
    return cleaned


def _compute_lockfile_digest(root: Path) -> str | None:
    found: dict[str, str] = {}
    for name in _LOCKFILE_NAMES:
        cand = root / name
        if cand.is_file() and not cand.is_symlink():
            try:
                with cand.open("rb") as fh:
                    found[name] = hashlib.file_digest(fh, "sha256").hexdigest()
            except OSError:
                continue
    if not found:
        return None
    if len(found) == 1:
        return next(iter(found.values()))
    from .contracts import canon_digest

    return canon_digest("indraloom.lockfiles/v1", found)


def _file_sha256(path: Path) -> str:
    with path.open("rb") as fh:
        return hashlib.file_digest(fh, "sha256").hexdigest()


def _parse_pnpm_workspace_globs(ws_file: Path) -> list[str]:
    globs: list[str] = []
    try:
        lines = ws_file.read_text(encoding="utf-8").splitlines()
    except OSError:
        return globs
    in_packages = False
    for raw in lines:
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("packages:"):
            in_packages = True
            continue
        if in_packages:
            if raw[0].isspace() or stripped.startswith("-"):
                if stripped.startswith("-"):
                    item = stripped[1:].strip().strip("'\"")
                    if item and not item.startswith("!"):
                        globs.append(item)
            else:
                in_packages = False
    return globs


def _resolve_workspace_dirs(root_res: Path, patterns: list[str]) -> list[str]:
    found: set[str] = set()
    excluded: set[str] = set()
    for pat in patterns:
        if not isinstance(pat, str) or not pat.strip():
            continue
        negative = pat.strip().startswith("!")
        clean = pat.strip().removeprefix("!").rstrip("/")
        if not clean or Path(clean).is_absolute() or ".." in Path(clean).parts:
            continue
        try:
            for cand in root_res.glob(clean):
                if cand.is_dir() and not cand.is_symlink():
                    resolved = cand.resolve(strict=False)
                    if resolved != cand or not resolved.is_relative_to(root_res):
                        continue
                    rel = resolved.relative_to(root_res)
                    manifest = resolved / "package.json"
                    if (
                        rel.parts
                        and "node_modules" not in rel.parts
                        and not manifest.is_symlink()
                        and manifest.is_file()
                    ):
                        (excluded if negative else found).add(rel.as_posix())
        except (OSError, ValueError):
            continue
    return sorted(found - excluded)


def detect_package_manager(root: Path, *, path_env: str | None = None) -> dict:
    """Detect JS/TS package manager, lockfile, workspace members, and deterministic environment digest."""
    root_res = Path(root).resolve()
    pkg_path = root_res / "package.json"
    pkg_data: dict = {}
    if pkg_path.is_file() and not pkg_path.is_symlink():
        try:
            loaded = json.loads(pkg_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                pkg_data = loaded
        except (OSError, ValueError):
            pkg_data = {}

    manager: str | None = None
    pm_field = pkg_data.get("packageManager")
    if isinstance(pm_field, str) and pm_field.strip():
        cand_mgr = pm_field.strip().split("@", 1)[0].strip().lower()
        if cand_mgr in _SUPPORTED_NODE_MANAGERS:
            manager = cand_mgr

    lockfile: str | None = None
    lockfile_sha256: str | None = None
    for lf_name, lf_mgr in _NODE_LOCKFILES:
        lf_path = root_res / lf_name
        if lf_path.is_file() and not lf_path.is_symlink():
            lockfile = lf_name
            lockfile_sha256 = _file_sha256(lf_path)
            if manager is None:
                manager = lf_mgr
            break

    if manager is None and pkg_path.is_file():
        manager = "npm"

    ws_patterns: list[str] = []
    raw_ws = pkg_data.get("workspaces")
    if isinstance(raw_ws, list):
        ws_patterns.extend(p for p in raw_ws if isinstance(p, str))
    elif isinstance(raw_ws, dict) and isinstance(raw_ws.get("packages"), list):
        ws_patterns.extend(p for p in raw_ws["packages"] if isinstance(p, str))
    pnpm_ws = root_res / "pnpm-workspace.yaml"
    if manager != "npm" and pnpm_ws.is_file() and not pnpm_ws.is_symlink():
        ws_patterns.extend(_parse_pnpm_workspace_globs(pnpm_ws))
    workspaces = _resolve_workspace_dirs(root_res, ws_patterns)

    manifests: dict[str, str] = {}
    if pkg_path.is_file() and not pkg_path.is_symlink():
        manifests["package.json"] = _file_sha256(pkg_path)
    if pnpm_ws.is_file() and not pnpm_ws.is_symlink():
        manifests["pnpm-workspace.yaml"] = _file_sha256(pnpm_ws)
    for ws_rel in workspaces:
        ws_pkg = root_res / ws_rel / "package.json"
        if ws_pkg.is_file() and not ws_pkg.is_symlink():
            manifests[f"{ws_rel}/package.json"] = _file_sha256(ws_pkg)

    env_digest: str | None = None
    if manager and lockfile and lockfile_sha256:
        from .contracts import canon_digest

        env_digest = canon_digest(
            "indraloom.node_env/v1",
            {
                "manager": manager,
                "lockfile": lockfile,
                "lockfile_sha256": lockfile_sha256,
                "manifests": manifests,
            },
        )

    eff_path = path_env if path_env is not None else os.environ.get("PATH", "")
    executable = shutil.which(manager, path=eff_path) if manager else None
    return {
        "manager": manager,
        "lockfile": lockfile,
        "lockfile_sha256": lockfile_sha256,
        "manifests": manifests,
        "workspaces": workspaces,
        "env_digest": env_digest,
        "executable": executable,
    }


def collect_local_bin_dirs(root: Path, *, workspaces: list[str] | None = None) -> list[Path]:
    """Collect existing local node_modules/.bin and Python .venv/bin directories strictly inside root."""
    root_res = Path(root).resolve()
    candidates: list[Path] = [
        root_res / "node_modules" / ".bin",
        root_res / ".venv" / ("Scripts" if os.name == "nt" else "bin"),
        root_res / "venv" / ("Scripts" if os.name == "nt" else "bin"),
    ]
    ws_list = workspaces
    if ws_list is None and (root_res / "package.json").is_file():
        ws_list = detect_package_manager(root_res).get("workspaces") or []
    for ws_rel in ws_list or []:
        candidates.append(root_res / ws_rel / "node_modules" / ".bin")

    bins: list[Path] = []
    seen: set[str] = set()
    for cand in candidates:
        try:
            if not cand.is_dir():
                continue
            resolved = cand.resolve(strict=True)
            if not resolved.is_relative_to(root_res):
                continue
            key = str(resolved)
            if key not in seen:
                seen.add(key)
                bins.append(resolved)
        except OSError:
            continue
    return bins


def build_snapshot_exec_env(
    root: Path,
    base_env: dict[str, str],
    *,
    extra_bin_dirs: list[Path] | None = None,
) -> dict[str, str]:
    """Return a copy of base_env with local node_modules/.bin and .venv/bin prepended safely to PATH."""
    out = dict(base_env)
    prepend: list[str] = []
    for d in [*(extra_bin_dirs or []), *collect_local_bin_dirs(root)]:
        s = str(d)
        if s and s not in prepend:
            prepend.append(s)
    if prepend:
        existing = out.get("PATH", "")
        existing_parts = [p for p in existing.split(os.pathsep) if p] if existing else []
        merged = [*prepend, *[p for p in existing_parts if p not in prepend]]
        out["PATH"] = os.pathsep.join(merged)
    return out


def _npm_workspace_links(root: Path, info: dict) -> dict[str, str]:
    """Only permit npm's direct relative link from a package name to its declared member."""
    links = {}
    if info["manager"] == "npm":
        for member in info["workspaces"]:
            manifest = json.loads((root / member / "package.json").read_text(encoding="utf-8"))
            name = manifest.get("name") if isinstance(manifest, dict) else None
            if not isinstance(name, str) or not re.fullmatch(r"(?:@[^/\\.][^/\\]*/)?[^./\\][^/\\]*", name):
                continue
            parent = (root / "node_modules" / name).parent
            links[name] = os.path.relpath(root / member, parent)
    return links


def _node_modules_integrity_digest(nm_dir: Path, workspace_links: dict[str, str]) -> str:
    """Compute a deterministic integrity digest of node_modules while rejecting escaping symlinks."""
    if nm_dir.is_symlink():
        raise ValueError("Expected a real node_modules directory")
    nm_res = nm_dir.resolve(strict=True)
    entries: dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(nm_res):
        here = Path(dirpath)
        dirnames[:] = sorted(d for d in dirnames if d != ".cache")
        for name in sorted(filenames + [d for d in dirnames if (here / d).is_symlink()]):
            item = here / name
            rel = item.relative_to(nm_res).as_posix()
            if item.is_symlink():
                raw_target = os.readlink(item)
                if workspace_links.get(rel) == raw_target:
                    entries[rel] = f"workspace:{raw_target}"
                    continue
                if (
                    os.path.isabs(raw_target)
                    or not Path(os.path.abspath(here / raw_target)).is_relative_to(nm_res)
                    or not item.resolve(strict=False).is_relative_to(nm_res)
                ):
                    raise ValueError(f"Escaping symlink in node_modules: {rel} -> {raw_target}")
                entries[rel] = f"link:{raw_target}"
            elif item.is_file():
                entries[rel] = f"file:{_file_sha256(item)}"
    from .contracts import canon_digest

    return canon_digest("indraloom.node_modules_integrity/v1", entries)


def _copy_node_modules_isolated(
    src_nm: Path, dst_nm: Path, workspace_links: dict[str, str], expected_digest: str
) -> None:
    """Materialize cached node_modules into snapshot without writable symlinks back to cache or project."""
    if dst_nm.is_symlink() or dst_nm.is_file():
        dst_nm.unlink()
    elif dst_nm.exists():
        shutil.rmtree(dst_nm)

    def ignore_cache(directory: str, names: list[str]) -> list[str]:
        return [".cache"] if ".cache" in names and (Path(directory) / ".cache").is_dir() else []

    # Keep validated relative links verbatim, even when dangling in the manifest-only cache.
    try:
        shutil.copytree(src_nm, dst_nm, symlinks=True, ignore=ignore_cache)
        if _node_modules_integrity_digest(dst_nm, workspace_links) != expected_digest:
            raise ValueError("Dependency integrity changed during materialization")
    except (OSError, ValueError):
        shutil.rmtree(dst_nm, ignore_errors=True)
        raise


def _dep_cache_root(cache_dir: Path | None = None) -> Path:
    if cache_dir is not None:
        return Path(cache_dir).resolve()
    env_dir = os.environ.get("INDRALOOM_DEP_CACHE_DIR", "").strip()
    if env_dir:
        return Path(env_dir).resolve()
    xdg = os.environ.get("XDG_CACHE_HOME", "").strip()
    base = Path(xdg) if xdg else (Path.home() / ".cache")
    return (base / "indraloom" / "dep_cache").resolve()


def _install_argv_for_manager(manager: str, *, offline: bool, allow_scripts: bool) -> list[str]:
    if manager == "npm":
        cmd = ["npm", "ci", "--no-audit", "--no-fund"]
        if not allow_scripts:
            cmd.append("--ignore-scripts")
        if offline:
            cmd.append("--offline")
        return cmd
    if manager == "pnpm":
        cmd = ["pnpm", "install", "--frozen-lockfile"]
        if not allow_scripts:
            cmd.append("--ignore-scripts")
        if offline:
            cmd.append("--offline")
        return cmd
    if manager == "yarn":
        cmd = ["yarn", "install", "--frozen-lockfile"]
        if not allow_scripts:
            cmd.append("--ignore-scripts")
        if offline:
            cmd.append("--offline")
        return cmd
    if manager == "bun":
        cmd = ["bun", "install", "--frozen-lockfile"]
        if not allow_scripts:
            cmd.append("--ignore-scripts")
        return cmd
    raise ValueError(f"Unsupported package manager: {manager!r}")


def provision_node_dependencies(
    root: Path,
    *,
    env: dict[str, str] | None = None,
    cache_dir: Path | None = None,
    offline: bool | None = None,
    allow_scripts: bool | None = None,
    timeout: float = 180.0,
) -> dict:
    """Provision JS/TS dependencies strictly from the snapshot's lockfile into an integrity-checked cache."""
    root_res = Path(root).resolve()
    launch_env = {**os.environ, **(env or {})}
    info = detect_package_manager(root_res, path_env=launch_env.get("PATH", ""))
    mgr = info["manager"]
    lockfile = info["lockfile"]
    env_digest = info["env_digest"]
    if not mgr or not lockfile or not env_digest:
        return {"ok": False, "provisioned": False, "reason": "no_lockfile"}

    eff_offline = offline if offline is not None else (os.environ.get("INDRALOOM_OFFLINE") == "1")
    eff_allow_scripts = (
        allow_scripts
        if allow_scripts is not None
        else (os.environ.get("INDRALOOM_ALLOW_INSTALL_SCRIPTS") == "1")
    )

    cache_root = _dep_cache_root(cache_dir)
    cache_root.mkdir(parents=True, exist_ok=True)
    entry_dir = cache_root / f"node-{env_digest[:24]}-{'scripts' if eff_allow_scripts else 'noscripts'}"
    meta_path = entry_dir / ".integrity.json"
    cached_nm = entry_dir / "node_modules"

    from .storage import locked_dir

    try:
        workspace_links = _npm_workspace_links(root_res, info)
    except (OSError, ValueError) as exc:
        return {"ok": False, "provisioned": False, "reason": "dependency_provision_error", "error": str(exc)}

    with _DEP_PROVISION_LOCK, locked_dir(cache_root):
        if entry_dir.is_symlink():
            return {"ok": False, "provisioned": False, "reason": "cache_integrity_mismatch"}
        if meta_path.is_file() and cached_nm.is_dir() and not cached_nm.is_symlink():
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
                if (
                    isinstance(meta, dict)
                    and meta.get("env_digest") == env_digest
                    and meta.get("lockfile_sha256") == info["lockfile_sha256"]
                    and bool(meta.get("allow_scripts")) == eff_allow_scripts
                    and _node_modules_integrity_digest(cached_nm, workspace_links)
                    == meta.get("node_modules_digest")
                ):
                    _copy_node_modules_isolated(
                        cached_nm, root_res / "node_modules", workspace_links, meta["node_modules_digest"]
                    )
                    return {
                        "ok": True,
                        "provisioned": True,
                        "cache_hit": True,
                        "manager": mgr,
                        "lockfile": lockfile,
                        "lockfile_sha256": info["lockfile_sha256"],
                        "env_digest": env_digest,
                        "allow_scripts": eff_allow_scripts,
                    }
            except (OSError, ValueError):
                pass
            if eff_offline:
                return {
                    "ok": False,
                    "provisioned": False,
                    "reason": "cache_integrity_mismatch",
                    "env_digest": env_digest,
                }
            shutil.rmtree(entry_dir, ignore_errors=True)

        if not info.get("executable"):
            return {
                "ok": False,
                "provisioned": False,
                "reason": f"package_manager_not_found:{mgr}",
                "manager": mgr,
            }

        install_argv = _install_argv_for_manager(mgr, offline=eff_offline, allow_scripts=eff_allow_scripts)
        stage_dir = Path(tempfile.mkdtemp(prefix="indraloom-depstage-", dir=cache_root))
        try:
            # Copy ONLY manifest and lockfile inputs from the snapshot (never unstaged code/deps).
            for rel_manifest in sorted(info["manifests"].keys()):
                src = root_res / rel_manifest
                dst = stage_dir / rel_manifest
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)
            shutil.copy2(root_res / lockfile, stage_dir / lockfile)
            npmrc = root_res / ".npmrc"
            if npmrc.is_file() and not npmrc.is_symlink():
                shutil.copy2(npmrc, stage_dir / ".npmrc")

            proc = subprocess.run(
                install_argv,
                cwd=stage_dir,
                env=launch_env,
                capture_output=True,
                text=True,
                timeout=max(10.0, float(timeout)),
            )
            if proc.returncode != 0 or not (stage_dir / "node_modules").is_dir():
                return {
                    "ok": False,
                    "provisioned": False,
                    "reason": (
                        "offline_dependency_provision_failed"
                        if eff_offline
                        else "dependency_provision_failed"
                    ),
                    "manager": mgr,
                    "exit_code": proc.returncode,
                    "stderr": (proc.stderr or proc.stdout or "")[-1000:],
                }

            nm_digest = _node_modules_integrity_digest(stage_dir / "node_modules", workspace_links)
            if entry_dir.exists():
                shutil.rmtree(entry_dir, ignore_errors=True)
            entry_dir.mkdir(parents=True, exist_ok=True)
            shutil.move(str(stage_dir / "node_modules"), str(cached_nm))
            meta_obj = {
                "schema": "indraloom.dep_cache/v1",
                "manager": mgr,
                "lockfile": lockfile,
                "lockfile_sha256": info["lockfile_sha256"],
                "env_digest": env_digest,
                "allow_scripts": eff_allow_scripts,
                "node_modules_digest": nm_digest,
            }
            meta_path.write_text(json.dumps(meta_obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            _copy_node_modules_isolated(cached_nm, root_res / "node_modules", workspace_links, nm_digest)
            return {
                "ok": True,
                "provisioned": True,
                "cache_hit": False,
                "manager": mgr,
                "lockfile": lockfile,
                "lockfile_sha256": info["lockfile_sha256"],
                "env_digest": env_digest,
                "allow_scripts": eff_allow_scripts,
                "node_modules_digest": nm_digest,
            }
        except (OSError, subprocess.SubprocessError, ValueError) as exc:
            return {
                "ok": False,
                "provisioned": False,
                "reason": "dependency_provision_error",
                "error": str(exc),
            }
        finally:
            shutil.rmtree(stage_dir, ignore_errors=True)


def _resolve_executable(cmd: str, root: Path, launch_env: dict[str, str]) -> str | None:
    if not cmd:
        return None
    if "/" in cmd or "\\" in cmd:
        cand = Path(cmd) if Path(cmd).is_absolute() else (root / cmd)
        if cand.is_file() and os.access(cand, os.X_OK):
            return os.path.abspath(cand)
        return None
    return shutil.which(cmd, path=launch_env.get("PATH", ""))


def _shebang_python(script_path: str, launch_env: dict[str, str]) -> str | None:
    try:
        with open(script_path, "rb") as fh:
            head = fh.read(256)
    except OSError:
        return None
    if not head.startswith(b"#!"):
        return None
    first_line = head.splitlines()[0][2:].decode("utf-8", errors="replace").strip()
    if not first_line:
        return None
    parts = shlex.split(first_line)
    if not parts:
        return None
    interp = parts[0]
    if Path(interp).name == "env" and len(parts) >= 2:
        cand = parts[1]
        if Path(cand).name.lower().startswith("python"):
            return shutil.which(cand, path=launch_env.get("PATH", ""))
        return None
    if Path(interp).name.lower().startswith("python"):
        return interp
    return None


def _run_python_probe(
    probe_argv: list[str],
    root: Path,
    launch_env: dict[str, str],
    sandbox: str | None,
    timeout: float,
) -> tuple[str | None, dict[str, str]] | None:
    try:
        full_argv = [*_sandbox_prefix(sandbox, root), *probe_argv]
        proc = subprocess.run(
            full_argv,
            cwd=root,
            env=launch_env,
            capture_output=True,
            text=True,
            timeout=min(5.0, max(0.5, float(timeout))),
        )
        if proc.returncode == 0 and proc.stdout.strip():
            data = json.loads(proc.stdout.strip().splitlines()[-1])
            if isinstance(data, dict) and data.get("python"):
                versions = {"python": str(data["python"])}
                if data.get("sqlite"):
                    versions["sqlite"] = str(data["sqlite"])
                exe = str(data.get("executable") or "") or None
                return exe, versions
    except (OSError, subprocess.SubprocessError, ValueError, TypeError):
        pass
    return None


def _probe_target_runtime(
    argv: list[str],
    root: Path,
    launch_env: dict[str, str],
    sandbox: str | None,
    timeout: float,
) -> tuple[str | None, dict[str, str]]:
    """Observe effective_interpreter and runtime_versions from the actual target command/interpreter."""
    resolved = _resolve_executable(argv[0], root, launch_env)
    if resolved is None:
        return None, {}
    base_name = Path(resolved).name.lower()

    if base_name.startswith("python"):
        probed = _run_python_probe([resolved, "-c", _PY_PROBE_CODE], root, launch_env, sandbox, timeout)
        if probed is not None:
            exe, versions = probed
            return exe or resolved, versions
        return resolved, {}

    if base_name == "uv" and "run" in argv[1:]:
        run_idx = argv.index("run", 1)
        # Preserve uv run flags up to the target command (or python invocation)
        tail = argv[run_idx + 1 :]
        uv_flags: list[str] = []
        idx = 0
        flags_with_arg = {
            "--extra",
            "--with",
            "--with-editable",
            "--with-requirements",
            "--python",
            "-p",
            "--directory",
            "--project",
            "--group",
            "--only-group",
            "--package",
            "--env-file",
        }
        while idx < len(tail):
            tok = tail[idx]
            if tok == "--":
                idx += 1
                break
            if tok.startswith("-"):
                uv_flags.append(tok)
                if tok in flags_with_arg and idx + 1 < len(tail):
                    uv_flags.append(tail[idx + 1])
                    idx += 2
                    continue
                idx += 1
                continue
            break
        probe_cmd = [*argv[: run_idx + 1], *uv_flags, "python", "-c", _PY_PROBE_CODE]
        probed = _run_python_probe(probe_cmd, root, launch_env, sandbox, timeout)
        if probed is not None:
            exe, versions = probed
            return exe or resolved, versions
        return resolved, {}

    shebang_py = _shebang_python(resolved, launch_env)
    if shebang_py:
        probed = _run_python_probe([shebang_py, "-c", _PY_PROBE_CODE], root, launch_env, sandbox, timeout)
        if probed is not None:
            exe, versions = probed
            return exe or shebang_py, versions
        return shebang_py, {}

    return resolved, {}


def _detect_error_type(
    code: int | None, error: str | None, timed_out: bool, stdout: str, stderr: str
) -> str | None:
    if timed_out:
        return "TimeoutExpired"
    if error:
        if "No such file or directory" in error or "FileNotFoundError" in error:
            return "FileNotFoundError"
        return "ExecutionError"
    if code is None or code == 0:
        return None
    combined = f"{stderr}\n{stdout}"
    found: list[str] = []
    for line in combined.splitlines():
        m = _EXC_LINE_RE.search(line)
        if m:
            found.append(m.group(1))
    if found:
        # Prefer AssertionError / specific collection errors if present
        return found[-1]
    if code == 127 or "command not found" in combined.lower():
        return "FileNotFoundError"
    return "NonZeroExit"


def _build_witness(
    code: int | None,
    error: str | None,
    timed_out: bool,
    stdout: str,
    stderr: str,
    *,
    redact_sentinels: list[str] | None = None,
) -> dict:
    err_type = _detect_error_type(code, error, timed_out, stdout[-16384:], stderr[-16384:])
    if code == 0 and not error and not timed_out:
        return {"exit_code": 0, "error_type": None, "traceback_tail": ""}
    tb_source = ""
    err_tail = stderr[-16384:] if stderr else ""
    out_tail = stdout[-16384:] if stdout else ""
    if err_tail and any(tok in err_tail for tok in ("Traceback", "Error", "Exception", "FAILED", "ERROR")):
        tb_source = err_tail
    elif out_tail and any(
        tok in out_tail for tok in ("Traceback", "Error", "Exception", "FAILED", "FAILURES", "ERROR")
    ):
        tb_source = out_tail
    else:
        tb_source = err_tail or out_tail or (error or "")
    tb_tail = (
        _redact_string(tb_source[-_WITNESS_LIMIT:], redact_sentinels=redact_sentinels) if tb_source else ""
    )
    return {
        "exit_code": code,
        "timed_out": timed_out,
        "error": error,
        "error_type": err_type,
        "traceback_tail": tb_tail,
        "stderr_tail": _redact_string(err_tail[-1000:], redact_sentinels=redact_sentinels)
        if err_tail
        else "",
        "stdout_tail": _redact_string(out_tail[-1000:], redact_sentinels=redact_sentinels)
        if out_tail
        else "",
    }


def _stop(proc):
    if os.name == "posix":
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    elif os.name == "nt":
        try:
            subprocess.run(
                ["taskkill.exe", "/F", "/T", "/PID", str(proc.pid)], capture_output=True, timeout=5
            )
        except (OSError, subprocess.TimeoutExpired):
            pass
    if proc.poll() is None:
        proc.kill()
    proc.wait()


def _drain(stream, buf):
    # Keep one extra byte to distinguish exact fits from truncated streams.
    with stream:
        while chunk := stream.read1(65536):
            buf.extend(chunk[: LOG_LIMIT + 1 - len(buf)])


def _sandbox_prefix(sandbox: str | None, root: Path) -> list[str]:
    if sandbox is None:
        return []
    if sandbox == "bwrap":
        bwrap = shutil.which("bwrap")
        if not bwrap:
            raise ValueError("Requested sandbox 'bwrap' is unavailable")
        return [
            bwrap,
            "--ro-bind",
            "/",
            "/",
            "--bind",
            str(root),
            str(root),
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--unshare-net",
            "--",
        ]
    if sandbox == "env":
        cmd = os.environ.get("INDRALOOM_SANDBOX_CMD", "").strip()
        if not cmd:
            raise ValueError("Requested sandbox 'env' requires INDRALOOM_SANDBOX_CMD")
        return shlex.split(cmd)
    raise ValueError(f"Requested sandbox {sandbox!r} is unsupported or unavailable")


def execute(
    argv: list[str],
    root: Path,
    out: Path,
    timeout: float = 60,
    env: dict | None = None,
    stdin: str | None = None,
    sandbox: str | None = None,
    redact_sentinels: list[str] | None = None,
    *,
    exact_env: bool = False,
) -> dict:
    """Run a bounded process; exact_env disables env inheritance, PATH rewriting and runtime setup."""
    started = time.monotonic()
    executed_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    sanitized_cmd = (
        sanitize_command(argv, redact_sentinels=redact_sentinels)
        if isinstance(argv, list) and all(isinstance(a, str) for a in argv)
        else []
    )
    result: dict = {
        "code": None,
        "stdout": "",
        "stderr": "",
        "timed_out": False,
        "error": None,
        "truncated": False,
        "sanitized_command": sanitized_cmd,
        "log_digests": {},
        "duration_seconds": 0.0,
        "witness": {},
        "effective_interpreter": None,
        "runtime_versions": {},
        "lockfile_digest": None,
        "executed_at": executed_at,
    }
    buffers = {"stdout": bytearray(), "stderr": bytearray()}
    try:
        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
            raise ValueError("argv must be a nonempty list of strings")
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("timeout must be finite and positive")
        root_path = Path(root)
        if exact_env:
            launch_env = dict(env or {})
        else:
            launch_env = build_snapshot_exec_env(root_path, {**os.environ, **(env or {})})
            resolved_exe = _resolve_executable(argv[0], root_path, launch_env)
            cmd_base = Path(argv[0]).name.lower()
            needs_node_prov = False
            if (root_path / "package.json").is_file() and not (root_path / "node_modules").exists():
                if resolved_exe is None:
                    needs_node_prov = True
                elif cmd_base in (_SUPPORTED_NODE_MANAGERS | {"npx"}):
                    try:
                        _pkg = json.loads((root_path / "package.json").read_text(encoding="utf-8"))
                        needs_node_prov = isinstance(_pkg, dict) and bool(
                            _pkg.get("dependencies") or _pkg.get("devDependencies") or _pkg.get("workspaces")
                        )
                    except (OSError, ValueError):
                        needs_node_prov = False
            if needs_node_prov:
                prov = provision_node_dependencies(
                    root_path,
                    env=launch_env,
                    timeout=min(180.0, max(30.0, float(timeout))),
                )
                if not prov.get("ok"):
                    raise ValueError(f"Node dependency provisioning failed: {prov['reason']}")
                launch_env = build_snapshot_exec_env(root_path, launch_env)
            result["lockfile_digest"] = _compute_lockfile_digest(root_path)
            eff_interp, rt_versions = _probe_target_runtime(argv, root_path, launch_env, sandbox, timeout)
            result["effective_interpreter"] = eff_interp
            result["runtime_versions"] = rt_versions

        launch_argv = [*_sandbox_prefix(sandbox, root), *argv]
        logs = Path(tempfile.mkdtemp(prefix="process-", dir=out))
        with tempfile.TemporaryFile() as data:
            if stdin is not None:
                data.write(stdin.encode("utf-8"))
                data.seek(0)
            try:
                proc = subprocess.Popen(
                    launch_argv,
                    cwd=root,
                    env=launch_env,
                    stdin=data,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    start_new_session=os.name == "posix",
                )
            except (OSError, ValueError, TypeError) as exc:
                result["error"] = str(exc)
            else:
                readers = []
                deadline = time.monotonic() + timeout
                try:
                    for name, buf in buffers.items():
                        reader = threading.Thread(target=_drain, daemon=True, args=(getattr(proc, name), buf))
                        reader.start()
                        readers.append(reader)
                    proc.wait(timeout=timeout)
                    for reader in readers:
                        reader.join(max(0, deadline - time.monotonic()))
                        if reader.is_alive():
                            raise subprocess.TimeoutExpired(argv, timeout)
                except subprocess.TimeoutExpired:
                    result["timed_out"] = True
                    _stop(proc)
                    for reader in readers:
                        reader.join(0.5)
                except BaseException:
                    _stop(proc)
                    raise
                result["code"] = proc.returncode
        log_digests: dict[str, str] = {}
        for name, buf in buffers.items():
            result["truncated"] |= len(buf) > LOG_LIMIT
            raw = buf[:LOG_LIMIT]
            text = raw.decode("utf-8", errors="replace")
            if redact_sentinels:
                from .assurance.trace import redact_text

                text = redact_text(text, sentinels=redact_sentinels)
                raw = text.encode("utf-8")
            (logs / f"{name}.log").write_bytes(raw)
            log_digests[f"{name}_sha256"] = hashlib.sha256(raw).hexdigest()
            result[name] = text
        result["log_digests"] = log_digests
    except (OSError, TypeError, ValueError, OverflowError) as exc:
        result["error"] = str(exc)
    result["duration_seconds"] = round(time.monotonic() - started, 4)
    red_err = _redact_string(result["error"], redact_sentinels=redact_sentinels) if result["error"] else None
    result["error"] = red_err
    result["witness"] = _build_witness(
        result["code"],
        red_err,
        result["timed_out"],
        result["stdout"],
        result["stderr"],
        redact_sentinels=redact_sentinels,
    )
    return result
