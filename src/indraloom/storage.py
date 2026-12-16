"""Unified repository identity, external storage resolution, config overlay, and isolated execution."""

from __future__ import annotations

from contextlib import contextmanager
import contextvars
import fcntl
import hashlib
import inspect
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import threading
import tomllib
from typing import Any, Callable

STORE_PREFIX = "store://"
_OPAQUE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{5,127}$")
VALID_STORAGE_MODES = ("external", "local-files", "shared")
_RUN_SUBDIRS = frozenset(
    {
        "runs",
        "state",
        "lab",
        "bench",
        "attestations",
        "challenges",
        "drt",
        "regressions",
        "packs",
        "store",
        "formal_lean_build",
        "tmp",
        "config",
        "launchers",
        "logs",
    }
)


def _canon_digest(domain: str, obj: object) -> str:
    payload = {"domain": domain, "data": obj}
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, allow_nan=False, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _ensure_private_dir(path: Path, *, stop_at: Path | None = None) -> Path:
    """Create directory hierarchy without following symlinks and enforce 0o700 permissions on leaf."""
    if path.is_symlink():
        raise ValueError(f"Refusing symlink storage directory: {path}")
    # Check existing ancestors down to stop_at (or filesystem root)
    probe = path
    ancestors: list[Path] = []
    while True:
        ancestors.append(probe)
        if stop_at is not None and probe == stop_at:
            break
        if probe.parent == probe:
            break
        probe = probe.parent
    for anc in reversed(ancestors):
        if anc.exists() and anc.is_symlink():
            if anc in (Path("/tmp"), Path("/var/run")) or anc == stop_at:
                continue
            # Never walk through symlinks inside Indraloom storage subtree
            if stop_at is not None and anc.is_relative_to(stop_at):
                raise ValueError(f"Refusing symlink inside Indraloom storage tree: {anc}")
    path.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass
    return path.resolve()


@contextmanager
def locked_dir(directory: Path):
    """Advisory file lock on a storage directory."""
    safe_dir = _ensure_private_dir(directory)
    lock_file = safe_dir / ".lock"
    if lock_file.is_symlink():
        raise ValueError(f"Refusing symlink lock file: {lock_file}")
    with lock_file.open("a+b") as handle:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        try:
            yield safe_dir
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def atomic_write_bytes(path: Path, data: bytes, *, mode: int = 0o600) -> None:
    """Atomically write bytes with fsync and private file mode."""
    if path.is_symlink():
        raise ValueError(f"Refusing symlink target: {path}")
    _ensure_private_dir(path.parent)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp-", suffix=".part", dir=path.parent)
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if os.name == "posix":
            os.chmod(tmp, mode)
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)


def atomic_write_json(path: Path, obj: object, *, mode: int = 0o600) -> None:
    text = json.dumps(obj, indent=2, sort_keys=False, allow_nan=False) + "\n"
    atomic_write_bytes(path, text.encode("utf-8"), mode=mode)


def _xdg_base(env_var: str, fallback_rel: tuple[str, ...]) -> Path:
    val = os.environ.get(env_var, "").strip()
    if val:
        p = Path(val).expanduser()
        if p.is_absolute():
            return p
    return Path.home().joinpath(*fallback_rel)


def external_roots() -> dict[str, Path]:
    """Return user-scoped Indraloom external config/state/data/cache roots."""
    override = os.environ.get("INDRALOOM_HOME", "").strip()
    if override:
        base = Path(override).expanduser()
        if not base.is_absolute():
            raise ValueError("INDRALOOM_HOME must be an absolute path")
        return {
            "home": base,
            "config": base / "config",
            "state": base / "state",
            "data": base / "data",
            "cache": base / "cache",
        }
    return {
        "home": _xdg_base("XDG_DATA_HOME", (".local", "share")) / "indraloom",
        "config": _xdg_base("XDG_CONFIG_HOME", (".config",)) / "indraloom",
        "state": _xdg_base("XDG_STATE_HOME", (".local", "state")) / "indraloom",
        "data": _xdg_base("XDG_DATA_HOME", (".local", "share")) / "indraloom",
        "cache": _xdg_base("XDG_CACHE_HOME", (".cache",)) / "indraloom",
    }


def external_registry_path() -> Path:
    return external_roots()["data"] / "installations" / "registry.json"


def _run_git(cwd: Path, *args: str) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            ["git", "--no-optional-locks", *args],
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=15,
        )
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except (OSError, subprocess.SubprocessError) as exc:
        return 127, "", str(exc)


def _looks_like_git_location(resolved: Path) -> bool:
    if os.environ.get("GIT_DIR") or os.environ.get("GIT_COMMON_DIR"):
        return True
    if (resolved / "HEAD").is_file() and (resolved / "objects").is_dir():
        return True
    for cur in (resolved, *resolved.parents):
        if (cur / ".git").exists():
            return True
    return False


def _stat_sig(path: Path) -> tuple[int, int, int, int] | None:
    try:
        st = path.lstat()
        return (st.st_mode, st.st_ino, st.st_mtime_ns, st.st_size)
    except OSError:
        return None


def _read_git_head_fast(git_dir: Path, git_common_dir: Path | None) -> tuple[str | None, bool, bool]:
    """Read HEAD commit hash and detached state directly from git_dir without spawning git.

    Returns (head_hash_or_none, is_detached_head, ok). If ok is False, caller falls back to git.
    """
    head_file = git_dir / "HEAD"
    try:
        raw = head_file.read_text(encoding="utf-8").strip()
    except OSError:
        return None, False, False
    if not raw:
        return None, False, False
    if raw.startswith("ref:"):
        ref_name = raw[4:].strip()
        if not ref_name:
            return None, False, False
        candidates = [git_dir / ref_name]
        if git_common_dir is not None and git_common_dir != git_dir:
            candidates.append(git_common_dir / ref_name)
        for cand in candidates:
            try:
                if cand.is_file():
                    val = cand.read_text(encoding="utf-8").strip()
                    if val and not val.startswith("ref:"):
                        return val, False, True
                    return None, False, False
            except OSError:
                continue
        packed = (git_common_dir or git_dir) / "packed-refs"
        try:
            if packed.is_file():
                target_suffix = f" {ref_name}"
                for line in packed.read_text(encoding="utf-8", errors="replace").splitlines():
                    if not line or line.startswith("#") or line.startswith("^"):
                        continue
                    if line.endswith(target_suffix):
                        sha = line.split(" ", 1)[0].strip()
                        if sha:
                            return sha, False, True
        except OSError:
            return None, False, False
        # Symbolic ref with no loose or packed target -> unborn branch
        return None, False, True
    if len(raw) in (40, 64) and all(c in "0123456789abcdefABCDEF" for c in raw):
        return raw, True, True
    return None, False, False


_REPO_IDENTITY_CACHE: dict[tuple[str, str, str, str, str], dict[str, Any]] = {}
_REPO_IDENTITY_CACHE_MAX = 512


def clear_repo_identity_cache() -> None:
    """Clear the in-process repo identity cache."""
    _REPO_IDENTITY_CACHE.clear()


def resolve_repo_identity(root: Path) -> dict[str, Any]:
    """Resolve canonical repo/worktree/git identity cleanly without modifying any Git state."""
    raw_root = Path(root)
    if not raw_root.exists():
        raise ValueError(f"Project root does not exist: {root}")
    requested_abs = Path(os.path.abspath(raw_root))
    resolved = raw_root.resolve(strict=True)
    if not resolved.is_dir():
        raise ValueError(f"Project root is not a directory: {root}")

    env_git_dir = os.environ.get("GIT_DIR", "")
    env_git_common = os.environ.get("GIT_COMMON_DIR", "")
    env_git_wt = os.environ.get("GIT_WORK_TREE", "")
    cache_key = (str(requested_abs), str(resolved), env_git_dir, env_git_common, env_git_wt)

    cached = _REPO_IDENTITY_CACHE.get(cache_key)
    if cached is not None:
        base = cached["identity"]
        if not base["is_git"]:
            if not _looks_like_git_location(resolved):
                return dict(base)
        else:
            dot_git_path = cached["dot_git_path"]
            if _stat_sig(dot_git_path) == cached["dot_git_sig"]:
                gd = Path(base["git_dir"]) if base["git_dir"] else None
                gcd = Path(base["git_common_dir"]) if base["git_common_dir"] else None
                if gd is not None:
                    head_val, is_det, ok = _read_git_head_fast(gd, gcd)
                    if ok:
                        out = dict(base)
                        out["head"] = head_val
                        out["is_detached_head"] = is_det
                        return out

    is_symlink_root = requested_abs != resolved

    if not _looks_like_git_location(resolved):
        rc_bare, bare_out = 128, ""
        gd_out = ""
        gcd_out = ""
    else:
        rc_bare, rev_out, _ = _run_git(
            resolved, "rev-parse", "--is-bare-repository", "--git-dir", "--git-common-dir"
        )
        lines = rev_out.splitlines() if rc_bare == 0 else []
        if len(lines) >= 3:
            bare_out, gd_out, gcd_out = lines[0].strip(), lines[1].strip(), lines[2].strip()
        else:
            rc_bare, bare_out, _ = _run_git(resolved, "rev-parse", "--is-bare-repository")
            gd_out = ""
            gcd_out = ""

    if rc_bare != 0:
        repo_id = "repo-" + _canon_digest("indraloom.repo.nongit.v1", str(resolved))[:20]
        worktree_id = "wt-" + _canon_digest("indraloom.worktree.nongit.v1", str(resolved))[:20]
        ident = {
            "is_git": False,
            "git_kind": "non_git",
            "is_bare": False,
            "is_linked_worktree": False,
            "is_submodule": False,
            "is_detached_head": False,
            "is_subdir": False,
            "is_symlink_root": is_symlink_root,
            "requested_root": str(requested_abs),
            "canonical_root": str(resolved),
            "toplevel": str(resolved),
            "git_dir": None,
            "git_common_dir": None,
            "head": None,
            "repo_id": repo_id,
            "worktree_id": worktree_id,
        }
        if len(_REPO_IDENTITY_CACHE) >= _REPO_IDENTITY_CACHE_MAX:
            _REPO_IDENTITY_CACHE.clear()
        _REPO_IDENTITY_CACHE[cache_key] = {"identity": ident, "dot_git_path": resolved, "dot_git_sig": None}
        return dict(ident)

    is_bare = bare_out.lower() == "true"
    if not gd_out:
        rc_gd, gd_out, _ = _run_git(resolved, "rev-parse", "--git-dir")
    else:
        rc_gd = 0
    if not gcd_out:
        rc_gcd, gcd_out, _ = _run_git(resolved, "rev-parse", "--git-common-dir")
    else:
        rc_gcd = 0

    if is_bare:
        rc_top, top_out = 1, ""
        rc_sup, sup_out = 1, ""
    else:
        rc_wt, wt_out, _ = _run_git(
            resolved, "rev-parse", "--show-toplevel", "--show-superproject-working-tree"
        )
        wt_lines = wt_out.splitlines() if rc_wt == 0 else []
        if wt_lines:
            rc_top, top_out = 0, wt_lines[0].strip()
            rc_sup, sup_out = (0, wt_lines[1].strip()) if len(wt_lines) > 1 else (0, "")
        else:
            rc_top, top_out, _ = _run_git(resolved, "rev-parse", "--show-toplevel")
            rc_sup, sup_out, _ = _run_git(resolved, "rev-parse", "--show-superproject-working-tree")

    toplevel = Path(top_out).resolve() if rc_top == 0 and top_out else resolved
    is_subdir = (not is_bare) and (resolved != toplevel)

    git_dir_path = (
        (Path(gd_out) if Path(gd_out).is_absolute() else (resolved / gd_out)).resolve()
        if rc_gd == 0 and gd_out
        else None
    )
    git_common_path = (
        (Path(gcd_out) if Path(gcd_out).is_absolute() else (resolved / gcd_out)).resolve()
        if rc_gcd == 0 and gcd_out
        else None
    )

    head_val: str | None = None
    is_detached = False
    fast_ok = False
    if git_dir_path is not None:
        head_val, is_detached, fast_ok = _read_git_head_fast(git_dir_path, git_common_path)
    if not fast_ok:
        rc_head, head_out, _ = _run_git(resolved, "rev-parse", "--verify", "HEAD")
        rc_sym, _, _ = _run_git(resolved, "symbolic-ref", "-q", "HEAD")
        head_val = head_out if rc_head == 0 and head_out else None
        is_detached = bool(rc_head == 0 and rc_sym != 0)

    dot_git = toplevel / ".git"
    is_git_file = dot_git.is_file()
    is_submodule = bool(rc_sup == 0 and sup_out) or (
        is_git_file and git_dir_path is not None and "modules" in git_dir_path.parts
    )
    is_linked_worktree = bool(
        git_dir_path is not None
        and git_common_path is not None
        and git_dir_path != git_common_path
        and not is_submodule
    )
    if is_bare:
        git_kind = "bare"
    elif is_submodule:
        git_kind = "submodule"
    elif is_linked_worktree:
        git_kind = "linked_worktree"
    else:
        git_kind = "main"

    # Distinct repo clones get distinct repo_id via canonical git_common_dir (never remote URL/branch).
    # Linked worktrees share git_common_dir -> shared repo_id, distinct worktree_id!
    # Requesting a subdir keeps worktree scope distinct so parent repo isn't falsely treated as activated.
    repo_basis = str(git_common_path or toplevel)
    if is_subdir:
        wt_basis = f"subdir:{resolved}|{git_dir_path or ''}"
    else:
        wt_basis = f"wt:{toplevel}|{git_dir_path or ''}"
    repo_id = "repo-" + _canon_digest("indraloom.repo.v1", repo_basis)[:20]
    worktree_id = "wt-" + _canon_digest("indraloom.worktree.v1", wt_basis)[:20]

    ident = {
        "is_git": True,
        "git_kind": git_kind,
        "is_bare": is_bare,
        "is_linked_worktree": is_linked_worktree,
        "is_submodule": is_submodule,
        "is_detached_head": is_detached,
        "is_subdir": is_subdir,
        "is_symlink_root": is_symlink_root,
        "requested_root": str(requested_abs),
        "canonical_root": str(resolved),
        "toplevel": str(toplevel),
        "git_dir": str(git_dir_path) if git_dir_path else None,
        "git_common_dir": str(git_common_path) if git_common_path else None,
        "head": head_val,
        "repo_id": repo_id,
        "worktree_id": worktree_id,
    }
    if len(_REPO_IDENTITY_CACHE) >= _REPO_IDENTITY_CACHE_MAX:
        _REPO_IDENTITY_CACHE.clear()
    sig_target = dot_git if dot_git.exists() else (git_dir_path or resolved)
    _REPO_IDENTITY_CACHE[cache_key] = {
        "identity": ident,
        "dot_git_path": sig_target,
        "dot_git_sig": _stat_sig(sig_target),
    }
    return dict(ident)


def repo_storage_root(root: Path, *, create: bool = False) -> Path:
    ident = resolve_repo_identity(root)
    base = external_roots()["state"] / "repos" / ident["repo_id"]
    if create:
        return _ensure_private_dir(base, stop_at=external_roots()["state"])
    return base


def worktree_storage_root(root: Path, *, create: bool = False) -> Path:
    ident = resolve_repo_identity(root)
    base = external_roots()["state"] / "worktrees" / ident["worktree_id"]
    if create:
        return _ensure_private_dir(base, stop_at=external_roots()["state"])
    return base


def _read_registry() -> dict[str, Any]:
    reg_path = external_registry_path()
    if not reg_path.is_file():
        return {"schema": "indraloom.install_registry/v1", "installs": {}}
    if reg_path.is_symlink():
        raise ValueError("Refusing symlink external installation registry")
    data = json.loads(reg_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("installs"), dict):
        return {"schema": "indraloom.install_registry/v1", "installs": {}}
    return data


def get_worktree_installations(root: Path) -> list[dict[str, Any]]:
    """Return active external/local-files/shared installations matching exact canonical worktree_id."""
    ident = resolve_repo_identity(root)
    reg = _read_registry()
    matches: list[dict[str, Any]] = []
    for rec in reg["installs"].values():
        if not isinstance(rec, dict):
            continue
        if rec.get("status") == "uninstalled":
            continue
        if rec.get("worktree_id") == ident["worktree_id"] and rec.get("root_path") == ident["canonical_root"]:
            matches.append(rec)
    matches.sort(key=lambda r: (r.get("installed_at", ""), r.get("install_id", "")))
    return matches


def active_storage_mode(root: Path) -> str | None:
    """Return 'external', 'local-files', 'shared', or None (legacy in-tree default)."""
    env_mode = os.environ.get("INDRALOOM_STORAGE_MODE", "").strip().lower()
    if env_mode:
        if env_mode not in VALID_STORAGE_MODES:
            raise ValueError(f"Unsupported INDRALOOM_STORAGE_MODE: {env_mode!r}")
        return env_mode
    installs = get_worktree_installations(root)
    if not installs:
        if external_config_file(root).is_file():
            return "external"
        return None
    scopes = {rec.get("scope") for rec in installs if rec.get("scope") in VALID_STORAGE_MODES}
    if "external" in scopes:
        return "external"
    if "local-files" in scopes:
        return "local-files"
    if "shared" in scopes:
        return "shared"
    return None


def is_external_runtime(root: Path) -> bool:
    """True when runtime state/runs/artifacts must stay outside checkout (external or local-files)."""
    return active_storage_mode(root) in ("external", "local-files")


def active_enforcement_mode(root: Path) -> str:
    """Return active completion enforcement mode ('advisory' | 'local-enforce' | 'team-enforce')."""
    env_enf = os.environ.get("INDRALOOM_ENFORCEMENT", "").strip().lower()
    cfg_enf: str | None = None
    ext_cfg_path = worktree_storage_root(root) / "config" / "policy.json"
    if ext_cfg_path.is_file() and not ext_cfg_path.is_symlink():
        try:
            pol = json.loads(ext_cfg_path.read_text(encoding="utf-8"))
            if isinstance(pol, dict) and pol.get("enforcement") in (
                "advisory",
                "local-enforce",
                "team-enforce",
            ):
                cfg_enf = str(pol["enforcement"])
        except ValueError:
            pass
    repo_toml = Path(root).resolve() / "indraloom.toml"
    repo_enf: str | None = None
    if repo_toml.is_file() and not repo_toml.is_symlink():
        try:
            raw = tomllib.loads(repo_toml.read_text(encoding="utf-8"))
            ass = raw.get("assurance") if isinstance(raw.get("assurance"), dict) else {}
            if ass.get("enforcement") in ("advisory", "local-enforce", "team-enforce"):
                repo_enf = str(ass["enforcement"])
        except (OSError, tomllib.TOMLDecodeError):
            pass

    rank = {"advisory": 0, "local-enforce": 1, "team-enforce": 2}
    # Repo team/local floor can NEVER be downgraded by env or external config (S05 anti-downgrade).
    candidates = [x for x in (repo_enf, cfg_enf) if x in rank]
    if env_enf in rank:
        candidates.append(env_enf)
    installs = get_worktree_installations(root)
    for rec in installs:
        enf = rec.get("enforcement")
        if enf in rank:
            candidates.append(enf)
    if not candidates:
        return "advisory"
    chosen = max(candidates, key=lambda c: rank[c])
    if repo_enf and rank[chosen] < rank[repo_enf]:
        return repo_enf
    return chosen


def runtime_subdir(root: Path, subdir: str, *, create: bool = False) -> Path:
    """Return runtime subdirectory inside external storage (external/local-files) or .indraloom/."""
    if subdir not in _RUN_SUBDIRS:
        raise ValueError(f"Unsupported runtime subdirectory: {subdir!r}")
    root_res = Path(root).resolve()
    if is_external_runtime(root_res):
        target = worktree_storage_root(root_res, create=create) / subdir
        if target.exists() and target.is_symlink():
            raise ValueError(f"Refusing symlink in external {subdir} directory: {target}")
        if create:
            _ensure_private_dir(target, stop_at=external_roots()["state"])
        return target
    target = root_res / ".indraloom" / subdir
    if target.exists() and target.is_symlink():
        raise ValueError(f"Refusing symlink in {subdir} directory: {target}")
    if target.parent.exists() and target.parent.is_symlink():
        raise ValueError(f"Refusing symlink .indraloom directory: {target.parent}")
    if create:
        target.mkdir(parents=True, exist_ok=True)
    return target


def external_config_file(root: Path) -> Path:
    return worktree_storage_root(root) / "config" / "indraloom.toml"


def external_manifest_file(root: Path) -> Path:
    return worktree_storage_root(root) / "config" / "manifest.json"


def set_external_enforcement(root: Path, enforcement: str) -> Path:
    if enforcement not in ("advisory", "local-enforce", "team-enforce"):
        raise ValueError(f"Invalid enforcement mode: {enforcement!r}")
    pol_path = worktree_storage_root(root, create=True) / "config" / "policy.json"
    atomic_write_json(pol_path, {"schema": "indraloom.external_policy/v1", "enforcement": enforcement})
    return pol_path


def write_external_config(root: Path, toml_text: str, manifest_obj: dict | None = None) -> dict[str, Path]:
    """Write external repo policy/manifest strictly outside project checkout."""
    tomllib.loads(toml_text)  # validate TOML syntax before persisting
    cfg_dir = worktree_storage_root(root, create=True) / "config"
    _ensure_private_dir(cfg_dir, stop_at=external_roots()["state"])
    cfg_path = cfg_dir / "indraloom.toml"
    atomic_write_bytes(cfg_path, toml_text.encode("utf-8"))
    out = {"config": cfg_path}
    if manifest_obj is not None:
        m_path = cfg_dir / "manifest.json"
        atomic_write_json(m_path, manifest_obj)
        out["manifest"] = m_path
    return out


def merge_configs_monotone(repo_data: dict | None, ext_data: dict | None) -> dict:
    """Monotone union of repo config and optional external config; never weaken repo policy."""
    if repo_data is None and ext_data is None:
        raise ValueError("Missing indraloom.toml. Run indraloom init or select a project with --root.")
    if repo_data is None:
        return dict(ext_data or {})
    if ext_data is None:
        return dict(repo_data)

    merged = {
        "version": max(int(repo_data.get("version", 1)), int(ext_data.get("version", 1))),
    }
    for section in ("checks", "contracts"):
        repo_rows = list(repo_data.get(section, []) or [])
        ext_rows = list(ext_data.get(section, []) or [])
        repo_ids = {r.get("id") for r in repo_rows if isinstance(r, dict)}
        for r in ext_rows:
            if isinstance(r, dict) and r.get("id") in repo_ids:
                existing = next((x for x in repo_rows if x.get("id") == r.get("id")), None)
                if existing != r:
                    raise ValueError(
                        f"External {section} overlay conflicts with repo {section} ID {r.get('id')!r}; cannot override repo checks"
                    )
        combined = repo_rows + [r for r in ext_rows if isinstance(r, dict) and r.get("id") not in repo_ids]
        if combined:
            merged[section] = combined

    repo_wfs = dict(repo_data.get("workflows", {}) or {})
    ext_wfs = dict(ext_data.get("workflows", {}) or {})
    for wf_name, wf_spec in ext_wfs.items():
        if wf_name in repo_wfs and repo_wfs[wf_name] != wf_spec:
            raise ValueError(f"External workflow {wf_name!r} conflicts with repo workflow definition")
    all_wfs = {**repo_wfs, **ext_wfs}
    if all_wfs:
        merged["workflows"] = all_wfs

    repo_rev = repo_data.get("review")
    ext_rev = ext_data.get("review")
    if isinstance(repo_rev, dict) or isinstance(ext_rev, dict):
        # Monotone: the stricter review mode wins (human > auto > off).
        rank = {"off": 0, "auto": 1, "human": 2}
        cands = [r for r in (repo_rev, ext_rev) if isinstance(r, dict)]
        merged["review"] = max(cands, key=lambda r: rank.get(r.get("mode", "auto"), 1))

    repo_ass = repo_data.get("assurance")
    ext_ass = ext_data.get("assurance")
    if isinstance(repo_ass, dict) or isinstance(ext_ass, dict):
        r_a = dict(repo_ass or {})
        e_a = dict(ext_ass or {})
        if r_a.get("mode") == "enforce" and e_a.get("mode") == "observe":
            raise ValueError("External config cannot downgrade repo [assurance].mode from enforce to observe")
        merged_ass = {**e_a, **r_a}
        if e_a.get("mode") == "enforce" or r_a.get("mode") == "enforce":
            merged_ass["mode"] = "enforce"
        merged["assurance"] = merged_ass
    return merged


def is_store_ref(ref: object) -> bool:
    return isinstance(ref, str) and ref.startswith(STORE_PREFIX)


def parse_store_ref(ref: str) -> str:
    if not is_store_ref(ref):
        raise ValueError(f"Expected store://<opaque-id>, got {ref!r}")
    oid = ref[len(STORE_PREFIX) :]
    if not _OPAQUE_ID_RE.fullmatch(oid):
        raise ValueError(f"Malformed store artifact ID: {ref!r}")
    return oid


class ExternalArtifactStore:
    """Content-addressed external artifact store bound to (repo_id, worktree_id, task_id, sha256)."""

    def __init__(self, root: Path):
        self.root = Path(root).resolve()
        self.identity = resolve_repo_identity(self.root)
        self.base = worktree_storage_root(self.root, create=False) / "store"
        self.blobs_dir = self.base / "blobs"
        self.meta_dir = self.base / "meta"

    def put(
        self,
        *,
        task_id: str,
        kind: str,
        name: str,
        data: bytes | str,
    ) -> dict[str, Any]:
        if not task_id or not isinstance(task_id, str):
            raise ValueError("task_id is required to bind external artifact")
        if not name or "/" in name or "\\" in name or ".." in name:
            raise ValueError(f"Invalid external artifact name: {name!r}")
        raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
        sha256 = hashlib.sha256(raw).hexdigest()
        id_seed = {
            "repo_id": self.identity["repo_id"],
            "worktree_id": self.identity["worktree_id"],
            "task_id": task_id,
            "kind": kind,
            "name": name,
            "sha256": sha256,
        }
        opaque_id = "art-" + _canon_digest("indraloom.store.v1", id_seed)[:24]
        with locked_dir(self.base):
            blob_path = self.blobs_dir / sha256
            if blob_path.exists():
                if blob_path.is_symlink():
                    raise ValueError(f"Symlink blob prohibited: {blob_path}")
                if hashlib.sha256(blob_path.read_bytes()).hexdigest() != sha256:
                    raise ValueError(f"Corrupt existing blob in external store: {sha256}")
            else:
                atomic_write_bytes(blob_path, raw)
            meta = {
                "schema": "indraloom.store.meta/v1",
                "id": opaque_id,
                "ref": f"{STORE_PREFIX}{opaque_id}",
                "repo_id": self.identity["repo_id"],
                "worktree_id": self.identity["worktree_id"],
                "task_id": task_id,
                "kind": kind,
                "name": name,
                "sha256": sha256,
                "bytes": len(raw),
            }
            meta_path = self.meta_dir / f"{opaque_id}.json"
            atomic_write_json(meta_path, meta)
        return meta

    def resolve(
        self,
        ref: str,
        *,
        expected_task_id: str | None = None,
        expected_sha256: str | None = None,
        expected_kind: str | None = None,
    ) -> tuple[Path, dict[str, Any]]:
        oid = parse_store_ref(ref)
        meta_path = self.meta_dir / f"{oid}.json"
        if meta_path.is_symlink() or not meta_path.is_file():
            raise ValueError(f"Missing external store artifact: {ref}")
        resolved_meta = meta_path.resolve(strict=True)
        if not resolved_meta.is_relative_to(self.meta_dir.resolve()):
            raise ValueError(f"Store metadata escapes store root: {ref}")
        meta = json.loads(resolved_meta.read_text(encoding="utf-8"))
        if not isinstance(meta, dict) or meta.get("id") != oid:
            raise ValueError(f"Malformed store metadata: {ref}")
        if (
            meta.get("repo_id") != self.identity["repo_id"]
            or meta.get("worktree_id") != self.identity["worktree_id"]
        ):
            raise ValueError(f"Store artifact bound to different repo/worktree: {ref}")
        if expected_task_id is not None and meta.get("task_id") != expected_task_id:
            raise ValueError(
                f"Store artifact {ref} belongs to task {meta.get('task_id')!r}, not {expected_task_id!r}"
            )
        if expected_kind is not None and meta.get("kind") != expected_kind:
            raise ValueError(
                f"Store artifact {ref} has kind {meta.get('kind')!r}, expected {expected_kind!r}"
            )
        sha = str(meta.get("sha256") or "")
        if not re.fullmatch(r"[0-9a-f]{64}", sha):
            raise ValueError(f"Invalid digest in store metadata: {ref}")
        if expected_sha256 is not None and sha != expected_sha256:
            raise ValueError(f"Store artifact digest mismatch for {ref}")
        blob_path = self.blobs_dir / sha
        if blob_path.is_symlink() or not blob_path.is_file():
            raise ValueError(f"Missing blob for store artifact: {ref}")
        resolved_blob = blob_path.resolve(strict=True)
        if not resolved_blob.is_relative_to(self.blobs_dir.resolve()):
            raise ValueError(f"Blob path escapes store root: {ref}")
        actual_sha = hashlib.sha256(resolved_blob.read_bytes()).hexdigest()
        if actual_sha != sha:
            raise ValueError(f"Corrupt blob digest for {ref}")
        recomputed_seed = {
            "repo_id": self.identity["repo_id"],
            "worktree_id": self.identity["worktree_id"],
            "task_id": meta.get("task_id"),
            "kind": meta.get("kind"),
            "name": meta.get("name"),
            "sha256": actual_sha,
        }
        recomputed_id = "art-" + _canon_digest("indraloom.store.v1", recomputed_seed)[:24]
        if recomputed_id != oid:
            raise ValueError("opaque_id_binding_mismatch")
        return resolved_blob, meta


_WRITE_CLASSES = frozenset({"internal", "scratch", "explicit_deliverable"})
_CATEGORY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$")


def _assert_no_symlink_in_tree(base: Path, target: Path) -> None:
    base_res = base.resolve()
    cur = base_res
    rel = target.relative_to(base) if target.is_relative_to(base) else target.relative_to(base_res)
    for part in rel.parts:
        cur = cur / part
        if cur.exists() and cur.is_symlink():
            raise ValueError(f"Refusing symlink in write target path: {cur}")


def resolve_write_target(
    root: Path,
    *,
    category: str,
    rel_path: str | Path,
    write_class: str,
    export_consent: bool = False,
    task_id: str | None = None,
) -> Path:
    """Resolve a validated write target outside checkout for internal/scratch writes in external mode."""
    if write_class not in _WRITE_CLASSES:
        raise ValueError(f"Unsupported write_class: {write_class!r}")
    if not isinstance(category, str) or not _CATEGORY_RE.fullmatch(category):
        raise ValueError(f"Invalid write category: {category!r}")
    raw_rel = str(rel_path) if isinstance(rel_path, Path) else rel_path
    if not isinstance(raw_rel, str) or not raw_rel.strip():
        raise ValueError("rel_path must be a nonblank relative path")
    rel = Path(raw_rel)
    if rel.is_absolute() or rel.anchor or ".." in rel.parts or not rel.parts:
        raise ValueError(f"Expected safe relative write path: {raw_rel!r}")
    if ".git" in rel.parts:
        raise ValueError(f"Refusing write inside .git: {raw_rel!r}")
    if task_id is not None and (not isinstance(task_id, str) or not _TASK_ID_RE.fullmatch(task_id)):
        raise ValueError(f"Invalid task_id: {task_id!r}")

    root_res = Path(root).resolve()
    external = is_external_runtime(root_res)

    if write_class == "explicit_deliverable":
        if external and not export_consent:
            raise ValueError(
                "Writing explicit_deliverable inside checkout in external mode requires export_consent=True"
            )
        if ".indraloom" in rel.parts:
            raise ValueError(f"Refusing explicit_deliverable inside .indraloom: {raw_rel!r}")
        target = root_res / rel
        if target.exists() and target.is_symlink():
            raise ValueError(f"Refusing symlink write target: {raw_rel!r}")
        cur = root_res
        for part in rel.parts[:-1]:
            cur = cur / part
            if cur.exists() and cur.is_symlink():
                raise ValueError(f"Refusing symlink parent in write target: {cur}")
        resolved = target.resolve()
        if not resolved.is_relative_to(root_res):
            raise ValueError(f"Write target escapes project root: {raw_rel!r}")
        return target

    # internal or scratch
    eff_category = category
    eff_rel = rel
    if rel.parts[0] == ".indraloom":
        if len(rel.parts) < 3:
            raise ValueError(f"Expected .indraloom/<category>/<path>, got {raw_rel!r}")
        eff_category = rel.parts[1]
        if not _CATEGORY_RE.fullmatch(eff_category):
            raise ValueError(f"Invalid .indraloom write category: {eff_category!r}")
        eff_rel = Path(*rel.parts[2:])
    if eff_rel.parts[0] in (".git", ".indraloom") or ".indraloom" in eff_rel.parts:
        raise ValueError(f"Invalid internal/scratch relative path: {raw_rel!r}")

    if external:
        if eff_category in _RUN_SUBDIRS:
            base_dir = runtime_subdir(root_res, eff_category, create=False)
        else:
            base_dir = worktree_storage_root(root_res, create=False) / eff_category
        if task_id is not None:
            base_dir = base_dir / "tasks" / task_id
        target = base_dir / eff_rel
        ext_state = external_roots()["state"]
        _assert_no_symlink_in_tree(ext_state, target)
        ident = resolve_repo_identity(root_res)
        forbidden = [root_res]
        for gk in ("toplevel", "git_dir", "git_common_dir"):
            gv = ident.get(gk)
            if gv:
                forbidden.append(Path(gv).resolve())
        resolved_target = target.resolve()
        for fb in forbidden:
            if resolved_target == fb or resolved_target.is_relative_to(fb):
                raise ValueError(
                    f"External write target must not resolve inside repo or .git: {resolved_target}"
                )
        return target

    if eff_category in _RUN_SUBDIRS:
        base_dir = runtime_subdir(root_res, eff_category, create=False)
    else:
        base_dir = root_res / ".indraloom" / eff_category
    if task_id is not None:
        base_dir = base_dir / "tasks" / task_id
    target = base_dir / eff_rel
    _assert_no_symlink_in_tree(root_res, target)
    if not target.resolve().is_relative_to(base_dir.resolve()):
        raise ValueError(f"Write target escapes runtime directory: {raw_rel!r}")
    return target


def export_artifact_to_project(
    root: Path,
    ref: str,
    dest_rel: str,
    *,
    preview_only: bool = True,
    confirm: bool = False,
    task_id: str | None = None,
) -> dict[str, Any]:
    """Safely export an external artifact to a project-relative path outside .git/.indraloom."""
    root_res = Path(root).resolve()
    rel = Path(dest_rel)
    if rel.is_absolute() or ".." in rel.parts or not dest_rel.strip():
        raise ValueError(f"Expected safe project-relative destination path: {dest_rel!r}")
    if rel.parts[0] in (".git", ".indraloom"):
        raise ValueError("Cannot export artifact inside .git or .indraloom")
    dest = root_res / rel
    if dest.exists() and dest.is_symlink():
        raise ValueError(f"Refusing symlink destination: {dest_rel}")
    store = ExternalArtifactStore(root_res)
    blob_path, meta = store.resolve(ref, expected_task_id=task_id)
    out = {
        "action": "export_artifact",
        "preview": preview_only or not confirm,
        "ref": ref,
        "sha256": meta["sha256"],
        "destination": rel.as_posix(),
        "written": False,
    }
    if preview_only or not confirm:
        return out
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.parent.resolve() != dest.parent:
        raise ValueError("Refusing symlink parent in export destination")
    shutil.copyfile(blob_path, dest)
    out["written"] = True
    return out


_ISOLATED_ENV: contextvars.ContextVar[dict[str, str] | None] = contextvars.ContextVar(
    "indraloom_isolated_env", default=None
)
_POPEN_LOCK = threading.Lock()
_POPEN_DEPTH = 0
_ORIG_POPEN: Any = None


def current_isolated_env() -> dict[str, str] | None:
    cur = _ISOLATED_ENV.get()
    return dict(cur) if cur is not None else None


def strong_isolation_available() -> bool:
    """Return True only if bubblewrap (`bwrap`) is installed and functional on this host."""
    bwrap = shutil.which("bwrap")
    if not bwrap:
        return False
    try:
        proc = subprocess.run(
            [
                bwrap,
                "--ro-bind",
                "/",
                "/",
                "--dev",
                "/dev",
                "--proc",
                "/proc",
                "--unshare-net",
                "--",
                "true",
            ],
            capture_output=True,
            timeout=5,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def isolated_subprocess_env(base_dir: Path, *, extra: dict[str, str] | None = None) -> dict[str, str]:
    """Create isolated HOME/XDG/TMPDIR directories under base_dir and return env dict."""
    base_res = _ensure_private_dir(Path(base_dir))
    home = _ensure_private_dir(base_res / "home", stop_at=base_res)
    cache = _ensure_private_dir(base_res / "cache", stop_at=base_res)
    config = _ensure_private_dir(base_res / "config", stop_at=base_res)
    tmp = _ensure_private_dir(base_res / "tmp", stop_at=base_res)
    env: dict[str, str] = {
        "HOME": str(home),
        "XDG_CACHE_HOME": str(cache),
        "XDG_CONFIG_HOME": str(config),
        "TMPDIR": str(tmp),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    if "ELAN_HOME" not in os.environ:
        elan_dir = Path.home() / ".elan"
        if elan_dir.is_dir():
            env["ELAN_HOME"] = str(elan_dir)
    if "INDRALOOM_TLC_JAR" not in os.environ:
        tlc_jar = Path.home() / ".local" / "share" / "indraloom" / "tools" / "tla2tools.jar"
        if tlc_jar.is_file():
            env["INDRALOOM_TLC_JAR"] = str(tlc_jar)
    if extra:
        env.update(extra)
    return env


@contextmanager
def isolated_env_context(iso_env: dict[str, str]):
    """Propagate per-run isolated env to subprocesses via ContextVar without mutating os.environ."""
    global _POPEN_DEPTH, _ORIG_POPEN
    merged_ctx = dict(iso_env)
    token = _ISOLATED_ENV.set(merged_ctx)

    def _wrapped_popen(*args, **kwargs):
        active = _ISOLATED_ENV.get()
        if active is not None:
            passed_env = kwargs.get("env")
            if passed_env is None:
                kwargs["env"] = {**os.environ, **active}
            else:
                env_copy = dict(passed_env)
                for k, v in active.items():
                    if k not in env_copy or env_copy[k] == os.environ.get(k):
                        env_copy[k] = v
                kwargs["env"] = env_copy
        return _ORIG_POPEN(*args, **kwargs)

    with _POPEN_LOCK:
        if _POPEN_DEPTH == 0:
            _ORIG_POPEN = subprocess.Popen
            subprocess.Popen = _wrapped_popen  # type: ignore[misc]
        _POPEN_DEPTH += 1
    try:
        yield merged_ctx
    finally:
        with _POPEN_LOCK:
            _POPEN_DEPTH -= 1
            if _POPEN_DEPTH == 0 and _ORIG_POPEN is not None:
                subprocess.Popen = _ORIG_POPEN  # type: ignore[misc]
                _ORIG_POPEN = None
        _ISOLATED_ENV.reset(token)


def copy_clean_inputs_to_snapshot(root: Path, dest: Path) -> None:
    """Materialize clean tracked + untracked project files (excluding .git and caches) into dest."""
    from .core import _inputs

    root_res = Path(root).resolve()
    dest_res = dest.resolve()
    for rel_str, _ in sorted(_inputs(root_res)):
        rel = Path(rel_str)
        if rel.is_absolute() or ".." in rel.parts:
            raise ValueError(f"Invalid snapshot input path: {rel_str!r}")
        src = root_res / rel
        dst = dest_res / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        if not dst.parent.resolve().is_relative_to(dest_res):
            raise ValueError(f"Snapshot destination escapes workspace: {rel_str!r}")
        if src.is_symlink():
            raw_target = os.readlink(src)
            target_path = Path(raw_target)
            if target_path.is_absolute():
                raise ValueError(f"Refusing absolute symlink in snapshot: {rel_str!r} -> {raw_target!r}")
            if ".." in target_path.parts:
                raise ValueError(
                    f"Refusing symlink with '..' traversal in snapshot: {rel_str!r} -> {raw_target!r}"
                )
            resolved_target = src.resolve(strict=False)
            if not resolved_target.is_relative_to(root_res):
                raise ValueError(f"Refusing symlink escaping project root: {rel_str!r} -> {raw_target!r}")
            os.symlink(raw_target, dst)
        elif src.is_file():
            shutil.copy2(src, dst)
            st_mode = src.stat().st_mode
            if st_mode & stat.S_IXUSR:
                os.chmod(dst, st_mode)
    # Also ensure an existing external config/manifest snapshot is materialized if root lacked indraloom.toml
    ext_cfg = external_config_file(root_res)
    if ext_cfg.is_file() and not (dest_res / "indraloom.toml").exists():
        if ext_cfg.is_symlink():
            raise ValueError(f"Refusing symlink external config: {ext_cfg}")
        shutil.copyfile(ext_cfg, dest_res / "indraloom.toml")
    ext_man = external_manifest_file(root_res)
    if ext_man.is_file():
        if ext_man.is_symlink():
            raise ValueError(f"Refusing symlink external manifest: {ext_man}")
        (dest_res / ".indraloom_ext_manifest.json").write_bytes(ext_man.read_bytes())


def run_in_isolated_workspace(
    root: Path,
    fn: Callable[..., Any],
    *,
    require_strong_isolation: bool = False,
) -> Any:
    """Execute fn inside a disposable workspace snapshot with isolated env via context/kwargs."""
    if require_strong_isolation and not strong_isolation_available():
        raise ValueError("inconclusive: strong_isolation_unavailable")
    root_res = Path(root).resolve()
    with tempfile.TemporaryDirectory(prefix="indraloom-iso-") as tmp:
        td = Path(tmp).resolve()
        ws = td / "ws"
        env_dir = td / "env"
        ws.mkdir(parents=True, exist_ok=True)
        copy_clean_inputs_to_snapshot(root_res, ws)
        iso_env = isolated_subprocess_env(env_dir)
        sig = inspect.signature(fn)
        params = list(sig.parameters.values())
        accepts_varargs = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in params)
        pos_params = [
            p
            for p in params
            if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        ]
        accepts_env_kw = "env" in sig.parameters or any(
            p.kind == inspect.Parameter.VAR_KEYWORD for p in params
        )
        with isolated_env_context(iso_env):
            if accepts_varargs or len(pos_params) >= 2:
                return fn(ws, iso_env)
            if accepts_env_kw and any(
                p.name == "env" and p.kind == inspect.Parameter.KEYWORD_ONLY for p in params
            ):
                return fn(ws, env=iso_env)
            return fn(ws)


def run_in_isolated_snapshot(root: Path, fn: Callable[[Path], Any]) -> Any:
    """Execute fn inside a disposable workspace snapshot with isolated HOME/XDG/TMPDIR/PYTHONDONTWRITEBYTECODE."""
    return run_in_isolated_workspace(root, fn)
