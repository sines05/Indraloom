"""M3 Trusted Build Provenance: isolated build attestation, verification, and TOCTOU-safe staging."""

from __future__ import annotations

import ast
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from typing import Any

from ..core import digest
from ..formal import hash_file_closure
from ..governance import sign_record_payload, verify_record_signature

BUILD_PROVENANCE_SCHEMA = "indraloom.assurance.build_provenance/v1"
INTOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
INDRALOOM_PREDICATE_TYPE = "https://indraloom.dev/assurance/build-provenance/v1"

LOCAL_HMAC_TRUST_MODEL = "local_hmac"
UNSIGNED_DEV_TRUST_MODEL = "unsigned_dev_only"
LOCAL_HMAC_ASSUMPTIONS = (
    "Local symmetric HMAC-SHA256 attestation; assumes signing secret in trust_root "
    "is isolated from build subprocesses and verifier holds shared secret. "
    "Does NOT claim SLSA L2/L3 hardware or OIDC provenance."
)

_CACHE_DIR_NAMES = frozenset(
    {
        ".lake",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".cache",
        "node_modules",
        ".tox",
        ".nox",
        ".venv",
        "dist",
        "build",
    }
)
_CACHE_SUFFIXES = frozenset({".pyc", ".pyo"})
_SENSITIVE_ENV_SUBSTRINGS = (
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PASSWD",
    "CREDENTIAL",
    "PRIVATE",
    "API_KEY",
    "AUTH",
    "SIGNING",
    "HMAC",
    "AWS_",
    "GITHUB_",
    "NPM_",
    "PYPI_",
)
_SAFE_BASE_ENV_KEYS = (
    "PATH",
    "HOME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TMPDIR",
    "TEMP",
    "TMP",
    "ELAN_HOME",
    "LEAN_PATH",
    "LAKE_HOME",
    "USER",
    "LOGNAME",
)
_STD_LEAN_ROOTS = frozenset({"Init", "Std", "Lean", "Lake", "Mathlib", "Batteries", "Aesop", "Qq"})


def canonical_digest(value: Any) -> str:
    """Compute canonical SHA-256 digest of a JSON-serializable object."""
    return digest(value)


def digest_proof_receipt(receipt: dict | None) -> str | None:
    """Compute canonical SHA-256 digest for a Lean proof receipt."""
    if receipt is None:
        return None
    if not isinstance(receipt, dict):
        raise ValueError("proof_receipt must be a dict")
    return digest(receipt)


def _sha256_file(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _validate_rel_path(rel: str) -> PurePosixPath:
    if not isinstance(rel, str) or not rel.strip():
        raise ValueError(f"Expected nonblank relative path, got {rel!r}")
    if "\\" in rel or rel.startswith("/") or ":" in rel.split("/")[0]:
        raise ValueError(f"Path traversal or absolute path not allowed: {rel!r}")
    pure = PurePosixPath(rel)
    if pure.is_absolute() or ".." in pure.parts or "." in pure.parts:
        raise ValueError(f"Path traversal or unnormalized segment not allowed: {rel!r}")
    return pure


def _is_cache_path(pure: PurePosixPath) -> bool:
    if any(part in _CACHE_DIR_NAMES for part in pure.parts[:-1]):
        return True
    if pure.name in _CACHE_DIR_NAMES:
        return True
    return pure.suffix in _CACHE_SUFFIXES


def _validate_snapshot_file(
    root: Path,
    rel: str,
    *,
    pinned_cache: dict[str, str] | None = None,
) -> tuple[str, Path]:
    pure = _validate_rel_path(rel)
    posix_rel = pure.as_posix()
    for parent in pure.parents:
        if parent.parts and (root / parent).is_symlink():
            raise ValueError(f"Symlink in path not allowed: {posix_rel!r}")
    candidate = root / pure
    if candidate.is_symlink():
        raise ValueError(f"Symlink file not allowed in closure: {posix_rel!r}")
    resolved = candidate.resolve(strict=True)
    if not resolved.is_relative_to(root) or not resolved.is_file():
        raise ValueError(f"Missing or unsafe file outside snapshot root: {posix_rel!r}")
    if _is_cache_path(pure):
        if not pinned_cache or posix_rel not in pinned_cache:
            raise ValueError(f"Unknown or unpinned cache entry rejected: {posix_rel!r}")
        actual = _sha256_file(resolved)
        if actual != pinned_cache[posix_rel]:
            raise ValueError(f"Pinned cache entry digest mismatch for {posix_rel!r}")
    return posix_rel, resolved


def _strip_lean_comments(text: str) -> str:
    text = re.sub(r"/-.*?-/", " ", text, flags=re.S)
    return re.sub(r"--[^\n]*", "", text)


def _discover_lean_imports(root: Path, rel_path: str, file_path: Path, extra_roots: list[Path]) -> list[str]:
    text = _strip_lean_comments(file_path.read_text(encoding="utf-8"))
    found: list[str] = []
    search_dirs = [file_path.parent, *extra_roots, root]
    for match in re.finditer(r"(?m)^\s*(?:private\s+|public\s+)?import\s+([A-Za-z_][\w'.]*)", text):
        mod = match.group(1)
        top = mod.split(".", 1)[0]
        rel_candidate = Path(*mod.split(".")).with_suffix(".lean")
        matched_local = False
        for base in search_dirs:
            cand = base / rel_candidate
            if cand.exists() or cand.is_symlink():
                if cand.is_symlink():
                    raise ValueError(f"Symlink transitive Lean import not allowed: {cand}")
                resolved = cand.resolve()
                if not resolved.is_relative_to(root):
                    raise ValueError(f"Transitive Lean import escapes snapshot root: {mod!r}")
                if resolved.is_file():
                    found.append(resolved.relative_to(root).as_posix())
                    matched_local = True
                    break
        if not matched_local and top not in _STD_LEAN_ROOTS:
            # Check if a parent package directory exists locally (e.g., partial module import)
            pkg_dir = file_path.parent / top
            if pkg_dir.is_symlink():
                raise ValueError(f"Symlink Lean package directory not allowed: {pkg_dir}")
    return found


def _discover_python_imports(root: Path, rel_path: str, file_path: Path) -> list[str]:
    try:
        tree = ast.parse(file_path.read_text(encoding="utf-8"), filename=rel_path)
    except SyntaxError:
        return []
    found: list[str] = []
    search_bases = [file_path.parent, root]

    def _try_mod_parts(parts: list[str], bases: list[Path]) -> None:
        if not parts:
            return
        for base in bases:
            py_file = base.joinpath(*parts).with_suffix(".py")
            pkg_init = base.joinpath(*parts, "__init__.py")
            for cand in (py_file, pkg_init):
                if cand.exists() or cand.is_symlink():
                    if cand.is_symlink():
                        raise ValueError(f"Symlink transitive Python import not allowed: {cand}")
                    resolved = cand.resolve()
                    if not resolved.is_relative_to(root):
                        raise ValueError(f"Transitive Python import escapes snapshot root: {'.'.join(parts)}")
                    if resolved.is_file():
                        found.append(resolved.relative_to(root).as_posix())
                        return

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                _try_mod_parts(alias.name.split("."), search_bases)
        elif isinstance(node, ast.ImportFrom):
            level = node.level or 0
            mod_parts = node.module.split(".") if node.module else []
            if level > 0:
                base = file_path.parent
                for _ in range(level - 1):
                    base = base.parent
                if not base.resolve().is_relative_to(root):
                    raise ValueError(f"Relative Python import escapes snapshot root in {rel_path!r}")
                if not mod_parts:
                    pkg_init = base / "__init__.py"
                    if pkg_init.is_symlink():
                        raise ValueError(f"Symlink transitive Python import not allowed: {pkg_init}")
                    if pkg_init.is_file():
                        found.append(pkg_init.resolve().relative_to(root).as_posix())
                else:
                    _try_mod_parts(mod_parts, [base])
                for alias in node.names:
                    if alias.name != "*":
                        _try_mod_parts([*mod_parts, alias.name], [base])
            else:
                _try_mod_parts(mod_parts, search_bases)
                for alias in node.names:
                    if alias.name != "*":
                        _try_mod_parts([*mod_parts, alias.name], search_bases)
    return found


def _lake_src_roots(root: Path, explicit_paths: list[str]) -> list[Path]:
    roots: list[Path] = []
    for rel in explicit_paths:
        p = Path(rel)
        if p.name in ("lakefile.lean", "lakefile.toml"):
            lf_dir = (root / p).parent
            roots.append(lf_dir)
            lf_text = (root / p).read_text(encoding="utf-8")
            m = re.search(r'srcDir\s*:=\s*"([^"]+)"|srcDir\s*=\s*"([^"]+)"', lf_text)
            if m:
                sd = m.group(1) or m.group(2)
                if sd and sd != ".":
                    sd_path = (lf_dir / sd).resolve()
                    if not sd_path.is_relative_to(root):
                        raise ValueError(f"Lake srcDir escapes snapshot root: {sd!r}")
                    roots.append(sd_path)
    return roots


def resolve_source_closure(
    snapshot: Path | str | dict,
    recipe: dict | None = None,
    *,
    resolve_transitive: bool = True,
) -> tuple[Path, dict[str, Any]]:
    """Resolve allowed source closure, transitive local imports, and reject traversal/symlinks/unpinned cache."""
    rec = dict(recipe or {})
    if isinstance(snapshot, (Path, str)):
        snap_dict: dict[str, Any] = {"root": snapshot}
    elif isinstance(snapshot, dict):
        snap_dict = dict(snapshot)
    else:
        raise ValueError("snapshot must be a Path, str, or dict")

    raw_root = snap_dict.get("root")
    if not raw_root:
        raise ValueError("snapshot.root is required")
    root_candidate = Path(raw_root)
    if root_candidate.is_symlink():
        raise ValueError("snapshot.root must not be a symlink")
    root = root_candidate.resolve(strict=True)
    if not root.is_dir():
        raise ValueError(f"snapshot.root is not a directory: {root}")

    pinned_cache = snap_dict.get("pinned_cache_entries") or rec.get("pinned_cache_entries") or {}
    if not isinstance(pinned_cache, dict):
        raise ValueError("pinned_cache_entries must be a dict of relpath -> sha256")

    explicit: list[str] = []
    for key in (
        "sources",
        "imports",
        "generated_sources",
        "lockfiles",
        "toolchain_files",
        "build_configs",
        "extra_materials",
        "materials",
    ):
        vals = snap_dict.get(key)
        if vals is not None:
            if not isinstance(vals, list):
                raise ValueError(f"snapshot.{key} must be a list of relative paths")
            explicit.extend(vals)
        rec_vals = rec.get(key)
        if rec_vals is not None:
            if not isinstance(rec_vals, list):
                raise ValueError(f"recipe.{key} must be a list of relative paths")
            explicit.extend(rec_vals)

    for single_key in ("toolchain_file", "build_config", "adapter_rel"):
        for src in (snap_dict, rec):
            val = src.get(single_key)
            if val is not None:
                if not isinstance(val, str):
                    raise ValueError(f"{single_key} must be a string path")
                explicit.append(val)

    if not explicit:
        raise ValueError("No source materials specified in snapshot or recipe")

    files: dict[str, str] = {}
    queue: list[str] = list(dict.fromkeys(explicit))
    lake_roots = _lake_src_roots(
        root, [p for p in queue if not Path(p).is_absolute() and ".." not in Path(p).parts]
    )

    while queue:
        rel = queue.pop(0)
        posix_rel, resolved = _validate_snapshot_file(root, rel, pinned_cache=pinned_cache)
        if posix_rel in files:
            continue
        files[posix_rel] = _sha256_file(resolved)
        if resolve_transitive:
            if resolved.suffix == ".lean":
                for imp in _discover_lean_imports(root, posix_rel, resolved, lake_roots):
                    if imp not in files:
                        queue.append(imp)
            elif resolved.suffix == ".py":
                for imp in _discover_python_imports(root, posix_rel, resolved):
                    if imp not in files:
                        queue.append(imp)

    pairs = [[k, files[k]] for k in sorted(files)]
    closure_sha256 = digest(pairs)
    return root, {"files": files, "closure_sha256": closure_sha256}


def _build_subprocess_env(
    recipe_env: dict[str, str] | None,
    *,
    key_env: str | None,
    allowed_env_keys: list[str] | None = None,
) -> dict[str, str]:
    env: dict[str, str] = {}
    for k in _SAFE_BASE_ENV_KEYS:
        if k in os.environ:
            env[k] = os.environ[k]
    for k in allowed_env_keys or []:
        if not isinstance(k, str) or not k.strip():
            raise ValueError(f"Invalid allowed_env_keys entry: {k!r}")
        if key_env and k == key_env:
            raise ValueError("Signing key_env must never be passed into build workspace environment")
        if any(tok in k.upper() for tok in _SENSITIVE_ENV_SUBSTRINGS):
            raise ValueError(f"Sensitive env key {k!r} cannot be passed into build workspace")
        if k in os.environ:
            env[k] = os.environ[k]

    for k, v in (recipe_env or {}).items():
        if not isinstance(k, str) or not isinstance(v, str) or not k.strip():
            raise ValueError(f"Invalid recipe env entry: {k!r}")
        if key_env and k == key_env:
            raise ValueError("Signing key_env must never be passed into build workspace environment")
        if any(tok in k.upper() for tok in _SENSITIVE_ENV_SUBSTRINGS):
            raise ValueError(f"Sensitive env key {k!r} cannot be passed into build workspace")
        env[k] = v

    env.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    env.setdefault("PYTHONNOUSERSITE", "1")
    if key_env:
        env.pop(key_env, None)
    return env


def _resolve_tool(tool: str) -> str | None:
    if not isinstance(tool, str) or not tool.strip():
        return None
    p = Path(tool)
    if "/" in tool or os.sep in tool:
        return str(p.resolve()) if p.is_file() else None
    return shutil.which(tool)


def _version_matches(expected: str, actual_output: str) -> bool:
    exp = expected.strip()
    if not exp:
        return True
    m_exp = re.search(r"v?(\d+\.\d+\.\d+)", exp)
    if m_exp:
        return m_exp.group(1) in actual_output
    return exp in actual_output


def _run_isolated_subprocess(
    argv: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    timeout: float,
) -> dict[str, Any]:
    """Execute a build/probe command with an exact sanitized environment (never inheriting os.environ)."""
    try:
        proc = subprocess.run(
            argv,
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return {
            "code": proc.returncode,
            "stdout": proc.stdout or "",
            "stderr": proc.stderr or "",
            "timed_out": False,
            "error": None,
        }
    except subprocess.TimeoutExpired:
        return {"code": None, "stdout": "", "stderr": "", "timed_out": True, "error": "timeout"}
    except (OSError, ValueError) as exc:
        return {"code": None, "stdout": "", "stderr": "", "timed_out": False, "error": str(exc)}


def _probe_tool_version(
    tool: str,
    *,
    version_args: list[str] | None,
    expected_version: str | None,
    cwd: Path,
    log_dir: Path,
    env: dict[str, str],
) -> tuple[bool, dict[str, Any], str | None]:
    resolved = _resolve_tool(tool)
    if not resolved:
        return False, {}, f"builder_tool_unavailable:{tool}"
    args = list(version_args or ["--version"])
    proc = _run_isolated_subprocess([resolved, *args], cwd=cwd, env=env, timeout=15.0)
    if proc["timed_out"] or proc["error"] or proc["code"] != 0:
        return False, {}, f"builder_version_check_failed:{tool}"
    ver_out = (proc.get("stdout") or proc.get("stderr") or "").strip()
    if expected_version and not _version_matches(expected_version, ver_out):
        return False, {"executable": resolved, "version": ver_out}, "builder_version_mismatch"
    return (
        True,
        {
            "tool": Path(resolved).name,
            "executable": resolved,
            "version": ver_out,
            "os": platform.system().lower(),
            "arch": platform.machine().lower(),
        },
        None,
    )


def _resolve_interpreter_path(arg: str) -> Path | None:
    if not isinstance(arg, str) or not arg.strip():
        return None
    cand = Path(arg) if ("/" in arg or os.sep in arg) else None
    found = str(cand) if cand is not None else shutil.which(arg)
    if not found:
        return None
    try:
        return Path(found).resolve(strict=True)
    except OSError:
        return None


def _is_trusted_interpreter(arg: str, trust_root: dict | None = None) -> bool:
    resolved = _resolve_interpreter_path(arg)
    if resolved is None:
        return False
    allowed: list[Path] = []
    if trust_root and trust_root.get("expected_interpreter"):
        p = _resolve_interpreter_path(str(trust_root["expected_interpreter"]))
        if p is not None:
            allowed.append(p)
    elif trust_root and trust_root.get("allowed_interpreters"):
        for item in trust_root["allowed_interpreters"]:
            p = _resolve_interpreter_path(str(item))
            if p is not None:
                allowed.append(p)
    else:
        allowed.append(Path(sys.executable).resolve())
    for ref in allowed:
        try:
            if os.path.samefile(resolved, ref):
                return True
        except OSError:
            continue
    return False


def build_and_attest(
    snapshot: Path | str | dict,
    recipe: dict,
    trust_policy: dict,
    *,
    output_dir: Path | str | None = None,
) -> dict:
    """Resolve closure, build in isolated TemporaryDirectory, check stability, and sign provenance."""
    if not isinstance(recipe, dict):
        return {
            "status": "inconclusive",
            "reason": "invalid_recipe",
            "summary": "recipe must be a dict",
            "statement": None,
        }
    if not isinstance(trust_policy, dict):
        return {
            "status": "inconclusive",
            "reason": "invalid_trust_policy",
            "summary": "trust_policy must be a dict",
            "statement": None,
        }

    issuer = str(trust_policy.get("issuer") or "").strip()
    if not issuer:
        return {
            "status": "inconclusive",
            "reason": "missing_issuer",
            "summary": "trust_policy.issuer must be nonblank",
            "statement": None,
        }
    key_env = trust_policy.get("key_env")
    allow_unsigned = bool(trust_policy.get("allow_unsigned", False))
    if key_env is not None and (not isinstance(key_env, str) or not key_env.strip()):
        return {
            "status": "inconclusive",
            "reason": "invalid_key_env",
            "summary": "trust_policy.key_env must be nonblank",
            "statement": None,
        }
    if not key_env and not allow_unsigned:
        return {
            "status": "inconclusive",
            "reason": "missing_signing_key_policy",
            "summary": "trust_policy requires key_env unless allow_unsigned=True",
            "statement": None,
        }
    if key_env and not os.environ.get(key_env, ""):
        return {
            "status": "inconclusive",
            "reason": "missing_signing_secret",
            "summary": f"Signing secret missing in env {key_env!r}",
            "statement": None,
        }

    try:
        root, closure = resolve_source_closure(
            snapshot,
            recipe,
            resolve_transitive=bool(recipe.get("resolve_transitive", True)),
        )
    except (OSError, ValueError) as exc:
        return {
            "status": "fail",
            "reason": "invalid_source_closure",
            "summary": str(exc),
            "statement": None,
        }

    try:
        build_env = _build_subprocess_env(
            recipe.get("env"),
            key_env=key_env,
            allowed_env_keys=trust_policy.get("allowed_env_keys"),
        )
    except ValueError as exc:
        return {
            "status": "fail",
            "reason": "unsafe_build_env",
            "summary": str(exc),
            "statement": None,
        }

    kind = str(recipe.get("kind") or "command")
    workdir_rel = str(recipe.get("workdir") or ".")
    if workdir_rel != ".":
        try:
            _validate_rel_path(workdir_rel)
        except ValueError as exc:
            return {"status": "fail", "reason": "invalid_workdir", "summary": str(exc), "statement": None}

    raw_products = recipe.get("products")
    if not isinstance(raw_products, list) or not raw_products:
        return {
            "status": "inconclusive",
            "reason": "missing_recipe_products",
            "summary": "recipe.products must be a nonempty list",
            "statement": None,
        }

    product_specs: list[dict[str, Any]] = []
    for item in raw_products:
        if isinstance(item, str):
            pure = _validate_rel_path(item)
            product_specs.append({"path": pure.as_posix(), "role": "artifact"})
        elif isinstance(item, dict) and isinstance(item.get("path"), str):
            pure = _validate_rel_path(item["path"])
            product_specs.append({"path": pure.as_posix(), "role": str(item.get("role") or "artifact")})
        else:
            return {
                "status": "inconclusive",
                "reason": "invalid_recipe_product",
                "summary": f"Invalid product specification: {item!r}",
                "statement": None,
            }

    command = list(recipe.get("command") or [])
    if command and not all(isinstance(x, str) and x for x in command):
        return {
            "status": "inconclusive",
            "reason": "invalid_build_command",
            "summary": "recipe.command must contain nonempty strings",
            "statement": None,
        }
    tool = str(
        recipe.get("tool")
        or (command[0] if command else (sys.executable if kind.startswith("python") else ""))
    )
    if not tool:
        return {
            "status": "inconclusive",
            "reason": "missing_builder_tool",
            "summary": "recipe.tool or recipe.command is required",
            "statement": None,
        }

    expected_tool_version = recipe.get("expected_tool_version") or trust_policy.get("expected_tool_version")
    material_rel_paths = sorted(closure["files"].keys())
    timeout = float(recipe.get("timeout", 120.0))

    # Optional proof receipt binding check before building
    proof_receipt = recipe.get("proof_receipt")
    proof_receipt_digest = recipe.get("proof_receipt_digest")
    if proof_receipt is not None:
        if not isinstance(proof_receipt, dict) or proof_receipt.get("status") != "pass":
            return {
                "status": "fail",
                "reason": "invalid_proof_receipt",
                "summary": "proof_receipt must have status='pass'",
                "statement": None,
            }
        proof_receipt_digest = digest_proof_receipt(proof_receipt)

    if trust_policy.get("require_proof_receipt") and not proof_receipt_digest:
        return {
            "status": "inconclusive",
            "reason": "missing_proof_receipt",
            "summary": "trust_policy requires proof_receipt binding",
            "statement": None,
        }

    adapter_digest = recipe.get("adapter_digest")
    adapter_rel = recipe.get("adapter_rel")
    if adapter_rel and not adapter_digest:
        norm_adapter = _validate_rel_path(adapter_rel).as_posix()
        adapter_digest = closure["files"].get(norm_adapter)

    with tempfile.TemporaryDirectory(prefix="indraloom-build-ws-") as tmp_ws:
        ws = Path(tmp_ws).resolve()
        log_dir = ws / ".indraloom_build_logs"
        log_dir.mkdir(parents=True, exist_ok=True)

        # Materialize ONLY allowed source closure into isolated workspace
        for rel_path in material_rel_paths:
            src_file = root / rel_path
            dst_file = ws / rel_path
            dst_file.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_file, dst_file)

        pre_ws_closure = hash_file_closure(ws, material_rel_paths)
        if pre_ws_closure["closure_sha256"] != closure["closure_sha256"]:
            return {
                "status": "fail",
                "reason": "source_closure_changed_during_copy",
                "summary": "Snapshot changed while staging build workspace",
                "statement": None,
            }

        # Verify builder tool identity & version
        ok_tool, builder_info, tool_err = _probe_tool_version(
            tool,
            version_args=recipe.get("version_args"),
            expected_version=expected_tool_version,
            cwd=ws,
            log_dir=log_dir,
            env=build_env,
        )
        if not ok_tool:
            status = "fail" if tool_err == "builder_version_mismatch" else "inconclusive"
            return {
                "status": status,
                "reason": tool_err or "builder_tool_check_failed",
                "summary": f"Builder tool verification failed for {tool!r}: {tool_err}",
                "builder": builder_info,
                "statement": None,
            }

        # For Lean/Lake builds, also verify `lean --version` directly
        if kind == "lean_lake" or Path(tool).name == "lake":
            ok_lean, lean_info, lean_err = _probe_tool_version(
                str(recipe.get("lean_executable") or "lean"),
                version_args=["--version"],
                expected_version=expected_tool_version,
                cwd=ws,
                log_dir=log_dir,
                env=build_env,
            )
            if not ok_lean:
                status = "fail" if lean_err == "builder_version_mismatch" else "inconclusive"
                return {
                    "status": status,
                    "reason": lean_err or "lean_version_check_failed",
                    "summary": f"Lean compiler verification failed: {lean_err}",
                    "builder": lean_info,
                    "statement": None,
                }
            builder_info["lean_version"] = lean_info["version"]
            builder_info["lean_executable"] = lean_info["executable"]

        build_cwd = (ws / workdir_rel).resolve()
        if not build_cwd.is_relative_to(ws) or not build_cwd.is_dir():
            return {
                "status": "fail",
                "reason": "invalid_workdir",
                "summary": f"Build workdir missing or escapes workspace: {workdir_rel!r}",
                "statement": None,
            }

        if command:
            resolved_cmd_exe = _resolve_tool(command[0])
            if not resolved_cmd_exe:
                return {
                    "status": "inconclusive",
                    "reason": f"builder_tool_unavailable:{command[0]}",
                    "summary": f"Build command executable not found: {command[0]!r}",
                    "statement": None,
                }
            exec_cmd = [resolved_cmd_exe, *command[1:], *list(recipe.get("args") or [])]
            proc = _run_isolated_subprocess(exec_cmd, cwd=build_cwd, env=build_env, timeout=timeout)
            if proc["timed_out"] or proc["error"] or proc["code"] != 0:
                return {
                    "status": "fail" if proc["code"] not in (None, 0) else "inconclusive",
                    "reason": proc["error"] or "build_command_failed",
                    "summary": f"Isolated build command failed (code={proc['code']})",
                    "diagnostics": (proc.get("stderr") or proc.get("stdout") or "")[-2000:],
                    "statement": None,
                }

        # Verify source closure stability after build
        post_ws_closure = hash_file_closure(ws, material_rel_paths)
        if post_ws_closure["closure_sha256"] != pre_ws_closure["closure_sha256"]:
            return {
                "status": "fail",
                "reason": "source_closure_mutated_during_build",
                "summary": "Build process mutated source closure materials",
                "statement": None,
            }

        # Collect and materialize products outside disposable build workspace
        dest_base = output_dir if output_dir is not None else recipe.get("output_dir")
        if dest_base is not None:
            products_dir = Path(dest_base).resolve()
            products_dir.mkdir(parents=True, exist_ok=True)
        else:
            products_dir = Path(tempfile.mkdtemp(prefix="indraloom-products-")).resolve()

        products_meta: dict[str, dict[str, Any]] = {}
        product_paths: dict[str, str] = {}
        for spec in product_specs:
            rel_prod = spec["path"]
            built_file = ws / rel_prod
            if built_file.is_symlink():
                return {
                    "status": "fail",
                    "reason": "symlink_product_rejected",
                    "summary": f"Build product must not be a symlink: {rel_prod!r}",
                    "statement": None,
                }
            resolved_prod = built_file.resolve()
            if not resolved_prod.is_relative_to(ws) or not resolved_prod.is_file():
                return {
                    "status": "fail",
                    "reason": "missing_build_product",
                    "summary": f"Expected build product not found: {rel_prod!r}",
                    "statement": None,
                }
            prod_sha = _sha256_file(resolved_prod)
            prod_mode = resolved_prod.stat().st_mode
            is_exec = bool(prod_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))
            out_file = products_dir / Path(rel_prod).name
            if out_file.exists():
                out_file = products_dir / rel_prod
                out_file.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(resolved_prod, out_file)
            if _sha256_file(out_file) != prod_sha:
                return {
                    "status": "fail",
                    "reason": "product_copy_integrity_error",
                    "summary": f"Copied product hash mismatch for {rel_prod!r}",
                    "statement": None,
                }
            products_meta[rel_prod] = {
                "sha256": prod_sha,
                "size": resolved_prod.stat().st_size,
                "role": spec["role"],
                "executable": is_exec,
                "filename": out_file.name,
            }
            product_paths[rel_prod] = str(out_file)

    now_str = str(
        trust_policy.get("execution_time_utc") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    )
    stmt_seed = {
        "closure": closure["closure_sha256"],
        "products": products_meta,
        "time": now_str,
        "nonce": os.urandom(8).hex(),
    }
    body: dict[str, Any] = {
        "schema": BUILD_PROVENANCE_SCHEMA,
        "statement_id": f"prov-{digest(stmt_seed)[:24]}",
        "trust_model": LOCAL_HMAC_TRUST_MODEL if key_env else UNSIGNED_DEV_TRUST_MODEL,
        "trust_assumptions": LOCAL_HMAC_ASSUMPTIONS,
        "slsa_claimed": False,
        "issuer": issuer,
        "execution_time_utc": now_str,
        "materials": closure,
        "builder": builder_info,
        "recipe": {
            "kind": kind,
            "workdir": workdir_rel,
            "command": list(command),
            "args": list(recipe.get("args") or []),
            "env_keys": sorted(build_env.keys()),
            "runtime_entrypoint": list(recipe.get("runtime_entrypoint") or []),
        },
        "products": products_meta,
        "proof_receipt_digest": proof_receipt_digest,
        "adapter_digest": adapter_digest,
        "oracle_digest": recipe.get("oracle_digest"),
        "projection_digest": recipe.get("projection_digest"),
        "taxonomy_digest": recipe.get("taxonomy_digest"),
        "generator_digest": recipe.get("generator_digest"),
        "context_digest": recipe.get("context_digest"),
        "commit": recipe.get("commit"),
    }
    statement_digest = digest(body)
    signature = sign_record_payload(body, key_env) if key_env else None
    statement = {**body, "statement_digest": statement_digest, "signature": signature}
    return {
        "status": "pass",
        "reason": "build_attested",
        "summary": f"Built and attested {len(products_meta)} product(s) in isolated workspace",
        "statement": statement,
        "statement_digest": statement_digest,
        "products_dir": str(products_dir),
        "product_paths": product_paths,
        "closure": closure,
    }


def _parse_utc(ts: object) -> datetime:
    if not isinstance(ts, str) or not ts.strip():
        raise ValueError("Missing execution_time_utc")
    return datetime.strptime(ts.strip(), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def _extract_expected_expectations(expected_materials: dict | None) -> tuple[dict[str, str], dict[str, Any]]:
    if not isinstance(expected_materials, dict) or not expected_materials:
        raise ValueError("expected_materials must be a nonempty dict")
    if isinstance(expected_materials.get("files"), dict):
        files = dict(expected_materials["files"])
        bindings = {k: v for k, v in expected_materials.items() if k not in ("files",)}
        return files, bindings
    if isinstance(expected_materials.get("materials"), dict):
        files = dict(expected_materials["materials"])
        bindings = {k: v for k, v in expected_materials.items() if k not in ("materials",)}
        return files, bindings
    # Flat mapping of rel_path -> sha256
    if all(isinstance(k, str) and isinstance(v, str) for k, v in expected_materials.items()):
        return dict(expected_materials), {}
    raise ValueError("Malformed expected_materials structure")


def _resolve_product_target(
    requested_product: Path | str | dict,
    products: dict[str, dict],
) -> tuple[Path, str, dict[str, Any], list[str]]:
    extra_args: list[str] = []
    if isinstance(requested_product, dict):
        raw_path = requested_product.get("path")
        product_key = requested_product.get("product_key")
        extra_args = list(requested_product.get("extra_args") or [])
    else:
        raw_path = requested_product
        product_key = None

    if not raw_path:
        raise ValueError("requested_product path is required")
    prod_path = Path(raw_path)
    if prod_path.is_symlink():
        raise ValueError("Refusing symlink as requested_product")
    resolved = prod_path.resolve(strict=True)
    if not resolved.is_file():
        raise ValueError(f"requested_product is not a regular file: {prod_path}")

    if product_key is not None:
        if product_key not in products:
            raise ValueError(f"Requested product key {product_key!r} not in statement.products")
        return resolved, product_key, products[product_key], extra_args

    # Match exact key, suffix match, or unique filename match
    req_posix = prod_path.as_posix()
    if req_posix in products:
        return resolved, req_posix, products[req_posix], extra_args
    suffix_matches = [k for k in products if req_posix.endswith("/" + k) or req_posix == k]
    if len(suffix_matches) == 1:
        k = suffix_matches[0]
        return resolved, k, products[k], extra_args
    name_matches = [
        k for k, v in products.items() if Path(k).name == resolved.name or v.get("filename") == resolved.name
    ]
    if len(name_matches) == 1:
        k = name_matches[0]
        return resolved, k, products[k], extra_args
    if len(products) == 1:
        only_k = next(iter(products))
        return resolved, only_k, products[only_k], extra_args
    raise ValueError(f"Could not uniquely match requested_product {resolved.name!r} to statement products")


def verify_build(
    statement: dict | Path | str,
    expected_materials: dict | None,
    requested_product: Path | str | dict,
    trust_root: dict | None,
    *,
    staging_dir: Path | str | None = None,
    materials_root: Path | str | None = None,
) -> dict:
    """Verify build statement signature, trust_root policy, materials, bindings, product hash, and stage read-only."""

    def reject(status: str, reason: str, summary: str) -> dict:
        return {
            "valid": False,
            "status": status,
            "reason": reason,
            "summary": summary,
            "invocation": None,
        }

    if isinstance(statement, (Path, str)):
        try:
            stmt_path = Path(statement)
            if stmt_path.is_symlink():
                return reject("fail", "symlink_statement", "Refusing symlink statement path")
            import json

            statement = json.loads(stmt_path.resolve(strict=True).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            return reject("fail", "malformed_statement", str(exc))

    if not isinstance(statement, dict):
        return reject("fail", "malformed_statement", "statement must be a dict")
    if not isinstance(trust_root, dict):
        return reject("inconclusive", "missing_trust_root", "trust_root policy dict is required")

    if statement.get("schema") != BUILD_PROVENANCE_SCHEMA:
        return reject(
            "fail",
            "schema_mismatch",
            f"Unsupported build provenance schema: {statement.get('schema')!r}",
        )

    for req_field in (
        "statement_id",
        "issuer",
        "execution_time_utc",
        "materials",
        "builder",
        "recipe",
        "products",
    ):
        if req_field not in statement:
            return reject("fail", "malformed_statement", f"Missing required statement field: {req_field!r}")

    body = {k: v for k, v in statement.items() if k not in ("signature", "statement_digest")}
    expected_stmt_digest = digest(body)
    if statement.get("statement_digest") != expected_stmt_digest:
        return reject("fail", "statement_digest_mismatch", "Statement canonical digest mismatch")

    # Independent trust_root signature verification (never rely on untrusted statement.signature.key_env!)
    allow_unsigned = bool(trust_root.get("allow_unsigned", False))
    sig = statement.get("signature")
    if sig is None:
        if not allow_unsigned:
            return reject("fail", "unsigned_downgrade", "Unsigned build statement rejected by trust_root")
    else:
        key_env = trust_root.get("key_env")
        if not isinstance(key_env, str) or not key_env.strip():
            return reject("inconclusive", "missing_trust_root_key_env", "trust_root.key_env is required")
        try:
            verify_record_signature(body, sig, key_env=key_env)
        except ValueError as exc:
            msg = str(exc)
            if "secret missing" in msg.lower():
                return reject("inconclusive", "missing_verification_secret", msg)
            return reject("fail", "untrusted_signature", msg)

    # Issuer policy
    issuer = statement.get("issuer")
    allowed_issuers = trust_root.get("allowed_issuers")
    if allowed_issuers is None and trust_root.get("allowed_issuer") is not None:
        allowed_issuers = [trust_root["allowed_issuer"]]
    if allowed_issuers is not None:
        if issuer not in set(allowed_issuers):
            return reject("fail", "untrusted_issuer", f"Issuer {issuer!r} is not in allowed_issuers")
    elif not isinstance(issuer, str) or not issuer.strip():
        return reject("fail", "untrusted_issuer", "Statement issuer must be nonblank")

    # Expiry / timestamp freshness
    try:
        issued_at = _parse_utc(statement.get("execution_time_utc"))
    except ValueError as exc:
        return reject("fail", "invalid_execution_time", str(exc))

    now_raw = trust_root.get("now_utc")
    if now_raw is None:
        now_dt = datetime.now(timezone.utc)
    elif isinstance(now_raw, datetime):
        now_dt = now_raw if now_raw.tzinfo is not None else now_raw.replace(tzinfo=timezone.utc)
    else:
        try:
            now_dt = _parse_utc(now_raw)
        except ValueError as exc:
            return reject("inconclusive", "invalid_now_utc", str(exc))

    age_seconds = (now_dt - issued_at).total_seconds()
    if age_seconds < -60:
        return reject("fail", "future_execution_time", "Statement execution_time_utc is in the future")
    max_age = trust_root.get("max_age_seconds", 86400)
    if max_age is not None and age_seconds > float(max_age):
        return reject(
            "fail",
            "provenance_expired",
            f"Build statement age {age_seconds:.1f}s exceeds max_age_seconds={max_age}",
        )

    # Replay protection (optional nonce set)
    stmt_id = str(statement.get("statement_id") or "")
    seen_nonces = trust_root.get("seen_nonces")
    if seen_nonces is not None and stmt_id in seen_nonces:
        return reject("fail", "provenance_replay", f"Replayed provenance statement_id {stmt_id!r}")

    # Revocation checks
    revoked_ids = set(trust_root.get("revoked_ids") or ())
    if stmt_id in revoked_ids or issuer in revoked_ids:
        return reject("fail", "revoked_provenance", f"Statement or issuer revoked: {stmt_id!r}")

    revoked_digests = set(trust_root.get("revoked_digests") or ())

    # Materials & closure verification
    mats = statement.get("materials")
    if not isinstance(mats, dict) or not isinstance(mats.get("files"), dict) or not mats["files"]:
        return reject("fail", "malformed_materials", "Statement materials.files must be a nonempty dict")

    recomputed_stmt_closure = digest([[k, mats["files"][k]] for k in sorted(mats["files"])])
    if mats.get("closure_sha256") != recomputed_stmt_closure:
        return reject(
            "fail", "materials_closure_tampered", "Statement internal materials closure digest mismatch"
        )

    try:
        exp_files, exp_bindings = _extract_expected_expectations(expected_materials)
    except ValueError as exc:
        return reject("fail", "invalid_expected_materials", str(exc))

    if set(mats["files"]) != set(exp_files):
        return reject(
            "fail",
            "materials_mismatch",
            f"Material file set mismatch: expected {sorted(exp_files)}, got {sorted(mats['files'])}",
        )
    for rel_k, exp_sha in exp_files.items():
        if mats["files"].get(rel_k) != exp_sha:
            return reject(
                "fail",
                "materials_mismatch",
                f"Material digest mismatch for {rel_k!r}",
            )
    if "closure_sha256" in exp_bindings and exp_bindings["closure_sha256"] != mats.get("closure_sha256"):
        return reject("fail", "materials_closure_mismatch", "Materials closure_sha256 mismatch")

    # Check pinned metadata bindings (proof_receipt_digest, adapter, oracle, projection, taxonomy, generator, context, commit)
    for binding_key in (
        "proof_receipt_digest",
        "adapter_digest",
        "oracle_digest",
        "projection_digest",
        "taxonomy_digest",
        "generator_digest",
        "context_digest",
        "commit",
    ):
        if binding_key in exp_bindings and exp_bindings[binding_key] is not None:
            if statement.get(binding_key) != exp_bindings[binding_key]:
                return reject(
                    "fail",
                    f"{binding_key}_mismatch",
                    f"{binding_key} mismatch: expected {exp_bindings[binding_key]!r}, got {statement.get(binding_key)!r}",
                )

    builder = statement.get("builder")
    if not isinstance(builder, dict):
        return reject("fail", "malformed_builder", "Statement builder must be a dict")
    if "builder_tool" in exp_bindings and exp_bindings["builder_tool"] is not None:
        if builder.get("tool") != exp_bindings["builder_tool"]:
            return reject("fail", "builder_tool_mismatch", "Builder tool mismatch")
    if "builder_version" in exp_bindings and exp_bindings["builder_version"] is not None:
        if not _version_matches(str(exp_bindings["builder_version"]), str(builder.get("version") or "")):
            return reject("fail", "builder_version_mismatch", "Builder version mismatch")

    # Product hash verification
    products = statement.get("products")
    if not isinstance(products, dict) or not products:
        return reject("fail", "malformed_products", "Statement products must be a nonempty dict")
    try:
        prod_path, prod_key, prod_entry, extra_args = _resolve_product_target(requested_product, products)
    except (OSError, ValueError) as exc:
        return reject("fail", "invalid_requested_product", str(exc))

    actual_prod_sha = _sha256_file(prod_path)
    if actual_prod_sha != prod_entry.get("sha256"):
        return reject(
            "fail",
            "product_digest_mismatch",
            f"Requested product {prod_path.name!r} digest does not match attested product {prod_key!r}",
        )

    # Check all digests against revocation list
    candidate_digests = {
        expected_stmt_digest,
        mats.get("closure_sha256"),
        actual_prod_sha,
        statement.get("proof_receipt_digest"),
        statement.get("adapter_digest"),
        statement.get("oracle_digest"),
        statement.get("projection_digest"),
        *mats["files"].values(),
    } - {None}
    if candidate_digests & revoked_digests:
        return reject("fail", "revoked_provenance", "Artifact, material, or statement digest is revoked")

    # Interpreter pinning check for script / wheel runtime
    recipe = statement.get("recipe")
    if not isinstance(recipe, dict):
        return reject("fail", "malformed_recipe", "Statement recipe must be a dict")
    runtime_entry = list(recipe.get("runtime_entrypoint") or [])
    is_python_product = (
        prod_path.suffix in (".py", ".whl")
        or str(recipe.get("kind") or "").startswith("python")
        or bool(runtime_entry)
    )
    pinned_interpreter: str | None = None
    if is_python_product:
        interp_candidate = (
            (runtime_entry[0] if runtime_entry else None)
            or trust_root.get("expected_interpreter")
            or sys.executable
        )
        if not _is_trusted_interpreter(str(interp_candidate), trust_root):
            return reject(
                "fail",
                "untrusted_interpreter",
                f"Interpreter {interp_candidate!r} does not match trusted interpreter policy",
            )
        pinned_interp_path = _resolve_interpreter_path(str(interp_candidate))
        assert pinned_interp_path is not None
        pinned_interpreter = str(pinned_interp_path)

    # TOCTOU-safe staging into read-only temporary directory
    if staging_dir is not None:
        base_stage = Path(staging_dir).resolve()
        base_stage.mkdir(parents=True, exist_ok=True)
        stage_root = Path(tempfile.mkdtemp(prefix="staged-", dir=base_stage)).resolve()
    else:
        stage_root = Path(tempfile.mkdtemp(prefix="indraloom-staged-")).resolve()

    # If materials_root is provided (or sibling verified materials exist alongside Python script), stage them read-only too
    if materials_root is not None:
        m_root = Path(materials_root).resolve()
        for rel_k, exp_sha in mats["files"].items():
            src_m = m_root / rel_k
            if src_m.is_symlink():
                return reject(
                    "fail",
                    "symlink_material_rejected",
                    f"Symlink material rejected during staging: {rel_k!r}",
                )
            if not src_m.is_file():
                return reject(
                    "fail", "missing_material_for_staging", f"Missing material for staging: {rel_k!r}"
                )
            if _sha256_file(src_m) != exp_sha:
                return reject(
                    "fail", "material_toctou_mismatch", f"Material changed before staging: {rel_k!r}"
                )
            dst_m = stage_root / rel_k
            dst_m.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_m, dst_m)
            os.chmod(dst_m, 0o444)
            if _sha256_file(dst_m) != exp_sha:
                return reject(
                    "fail", "staging_integrity_error", f"Staged material digest mismatch: {rel_k!r}"
                )

    if materials_root is not None and prod_key in mats["files"] and (stage_root / prod_key).is_file():
        staged_prod = stage_root / prod_key
    else:
        staged_prod = stage_root / prod_path.name
        shutil.copy2(prod_path, staged_prod)

    is_exec = (
        bool(prod_entry.get("executable"))
        or prod_path.suffix == ".py"
        or (not is_python_product and prod_path.suffix == "")
    )
    os.chmod(staged_prod, 0o555 if is_exec else 0o444)
    if _sha256_file(staged_prod) != actual_prod_sha:
        return reject("fail", "staging_integrity_error", "Staged product digest verification failed")

    # Build pinned invocation descriptor strictly from verified statement + staged path
    staged_cwd = str(staged_prod.parent if materials_root is not None else stage_root)
    pinned_env: dict[str, str] = {"PYTHONNOUSERSITE": "1"} if is_python_product else {}
    if prod_path.suffix == ".whl":
        if len(runtime_entry) >= 3 and runtime_entry[1] == "-m":
            pinned_argv = [pinned_interpreter, "-m", runtime_entry[2], *runtime_entry[3:], *extra_args]
        elif len(runtime_entry) >= 2:
            pinned_argv = [pinned_interpreter, *runtime_entry[1:], *extra_args]
        else:
            pinned_argv = [pinned_interpreter, *extra_args]
        pinned_env["PYTHONPATH"] = str(staged_prod)
    elif is_python_product:
        tail_args = list(runtime_entry[2:]) if len(runtime_entry) > 2 else []
        pinned_argv = [pinned_interpreter, str(staged_prod), *tail_args, *extra_args]
    else:
        pinned_argv = [str(staged_prod), *extra_args]

    if seen_nonces is not None:
        seen_nonces.add(stmt_id)

    return {
        "valid": True,
        "status": "pass",
        "reason": "build_verified",
        "summary": f"Verified provenance and staged {prod_path.name!r} read-only",
        "statement_digest": expected_stmt_digest,
        "artifact_digest": actual_prod_sha,
        "trust_model": statement.get("trust_model"),
        "invocation": {
            "argv": pinned_argv,
            "cwd": staged_cwd,
            "env": pinned_env,
            "staged_product_path": str(staged_prod),
            "staging_dir": str(stage_root),
            "artifact_digest": actual_prod_sha,
            "interpreter": pinned_interpreter,
        },
    }


def export_intoto_statement(statement: dict) -> dict:
    """Export a build_provenance/v1 statement as an in-toto v1 Statement noting local HMAC assumptions."""
    if not isinstance(statement, dict) or statement.get("schema") != BUILD_PROVENANCE_SCHEMA:
        raise ValueError("Expected a valid indraloom.assurance.build_provenance/v1 statement")
    products = statement.get("products")
    if not isinstance(products, dict) or not products:
        raise ValueError("Statement products must be nonempty to export in-toto subjects")

    subjects = [
        {
            "name": prod_name,
            "digest": {"sha256": str(prod_info["sha256"])},
        }
        for prod_name, prod_info in sorted(products.items())
    ]
    predicate = {k: v for k, v in statement.items() if k not in ("signature",)}
    predicate.setdefault("trust_model", statement.get("trust_model", LOCAL_HMAC_TRUST_MODEL))
    predicate.setdefault("trust_assumptions", LOCAL_HMAC_ASSUMPTIONS)
    predicate["slsa_claimed"] = False
    return {
        "_type": INTOTO_STATEMENT_TYPE,
        "subject": subjects,
        "predicateType": INDRALOOM_PREDICATE_TYPE,
        "predicate": predicate,
    }
