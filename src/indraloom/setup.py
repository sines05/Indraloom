"""Idempotent, resumable, user-scoped environment setup and self-healing repair.

Separates Python package installation (`indraloom[full]` vs explicit `minimal`)
from external binary bootstrapping (Playwright Chromium, SHA-256 verified
`tla2tools.jar`, user-scoped Lean 4.16.0 via `elan`, and on-demand stack tools).

Safety invariants:
- `plan_setup` / `run_setup(..., apply=False)` is strictly read-only (zero writes).
- Never invokes `sudo`, `su`, `doas`, or `pkexec`.
- Never reads, stores, or logs secrets or proxy credentials.
- Never modifies system configs (`/etc`, `/usr`) or project production dependencies.
- Never silently downgrades `profile="full"` to `"minimal"` or marks missing tools N/A.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
from typing import Callable
import urllib.request

from .detect import detect_stack
from .doctor import (
    PINNED_TOOL_VERSIONS,
    _format_cmd,
    _has_chromium,
    _CAPABILITIES,
    clear_probe_cache,
    doctor,
)
from .formal import TLA2TOOLS_SHA256, resolve_java, resolve_tlc_command, resolve_z3_executable

DEFAULT_PROFILE = "full"
VALID_PROFILES = frozenset({"full", "minimal"})
_FORBIDDEN_ELEVATION = frozenset({"sudo", "su", "doas", "pkexec"})

PINNED_ARTIFACTS: dict[str, dict[str, str]] = {
    "tla2tools": {
        "version": "2026.12.16.022133",
        "filename": "tla2tools.jar",
        "url": "https://github.com/tlaplus/tlaplus/releases/download/v1.8.0/tla2tools.jar",
        "sha256": TLA2TOOLS_SHA256,
        "source": "official GitHub release (tlaplus/tlaplus)",
    },
    "java": {
        "version": "jdk-21.0.13.1+2",
        "filename": "OpenJDK21U-jre_x64_linux_hotspot_21.0.13.1_2.tar.gz",
        "url": "https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.13.1%2B2/OpenJDK21U-jre_x64_linux_hotspot_21.0.13.1_2.tar.gz",
        "sha256": "18f44fab9065217f3ba61d0eef8a7b5f3c3713aa7293001b0d4ac10ede3850f0",
    },
    "elan": {
        "version": "v4.5.0",
        "filename": "elan-x86_64-unknown-linux-gnu.tar.gz",
        "url": "https://github.com/leanprover/elan/releases/download/v4.5.0/elan-x86_64-unknown-linux-gnu.tar.gz",
        "sha256": "797beeb1244d07a6887942f85b32b5c03339c5a69adbb24ffa6ca747eb6bd5e4",
    },
    "lean": {
        "version": PINNED_TOOL_VERSIONS["formal-lean"],
        "toolchain": f"leanprover/lean4:v{PINNED_TOOL_VERSIONS['formal-lean']}",
        "source": "official leanprover/elan release",
    },
}

STANDARD_INSTALL_COMMANDS: dict[str, dict[str, str]] = {
    "full": {
        "pip": "pip install 'indraloom[full]' && indraloom setup --full --apply",
        "uv_tool": "uv tool install 'indraloom[full]' && indraloom setup --full --apply",
        "source": "uv pip install -e '.[full]' && indraloom setup --full --apply",
        "bootstrap": "indraloom setup --full --apply",
    },
    "minimal": {
        "pip": "pip install indraloom",
        "uv_tool": "uv tool install indraloom",
        "source": "uv pip install -e .",
        "bootstrap": "indraloom setup --minimal",
    },
}


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _normalize_os(os_name: str | None = None) -> str:
    raw = (os_name or platform.system()).strip().lower()
    if raw in ("darwin", "macos", "osx"):
        return "macos"
    if raw.startswith("win"):
        return "windows"
    return "linux"


def _default_tools_dir() -> Path:
    return Path.home() / ".local" / "share" / "indraloom" / "tools"


def _default_cache_dir() -> Path | None:
    env_dir = os.environ.get("INDRALOOM_CACHE_DIR", "").strip()
    if env_dir:
        return Path(env_dir)
    return None


def _is_offline(offline: bool | None) -> bool:
    if offline is not None:
        return bool(offline)
    return os.environ.get("INDRALOOM_OFFLINE", "").strip().lower() in ("1", "true", "yes")


def _proxy_configured() -> bool:
    return any(
        bool(os.environ.get(var, "").strip())
        for var in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy")
    )


def verify_sha256(path: Path, expected_sha256: str) -> tuple[bool, str]:
    """Compute SHA-256 of `path` and compare against `expected_sha256`."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    actual = h.hexdigest().lower()
    return actual == expected_sha256.strip().lower(), actual


def _assert_safe_argv(argv: list[str]) -> None:
    if not argv:
        raise ValueError("Empty command argv is forbidden")
    head = Path(argv[0]).name.lower()
    if head in _FORBIDDEN_ELEVATION:
        raise PermissionError(f"Refusing privilege-escalating command: {head}")
    for token in argv[1:]:
        if token in _FORBIDDEN_ELEVATION:
            raise PermissionError(f"Refusing privilege-escalating token in argv: {token}")


def manual_remediation(capability_id: str, os_name: str | None = None) -> dict[str, str | list[str]]:
    """Return exact OS-specific manual remediation commands for blocked capabilities."""
    os_key = _normalize_os(os_name)
    guides: dict[str, dict[str, list[str]]] = {
        "browser": {
            "linux": [
                f"{sys.executable} -m playwright install chromium",
                "If OS shared libraries are missing (requires admin): sudo playwright install-deps chromium",
            ],
            "macos": [
                f"{sys.executable} -m playwright install chromium",
            ],
            "windows": [
                f"{sys.executable} -m playwright install chromium",
            ],
        },
        "formal-tlc": {
            "linux": [
                "Ensure Java 11+ is installed (e.g. `apt install default-jre-headless` or user SDKMAN/Temurin).",
                f"Download {PINNED_ARTIFACTS['tla2tools']['url']} and verify SHA-256 {PINNED_ARTIFACTS['tla2tools']['sha256']}.",
                "Place verified jar at `~/.local/share/indraloom/tools/tla2tools.jar` or set `INDRALOOM_TLC_JAR`.",
            ],
            "macos": [
                "Ensure Java 11+ is installed (`brew install openjdk`).",
                f"Download {PINNED_ARTIFACTS['tla2tools']['url']} and verify SHA-256 {PINNED_ARTIFACTS['tla2tools']['sha256']}.",
                "Place verified jar at `~/.local/share/indraloom/tools/tla2tools.jar` or set `INDRALOOM_TLC_JAR`.",
            ],
            "windows": [
                "Ensure Java 11+ is installed (`winget install EclipseAdoptium.Temurin.21.JRE`).",
                f"Download {PINNED_ARTIFACTS['tla2tools']['url']} and verify SHA-256 {PINNED_ARTIFACTS['tla2tools']['sha256']}.",
                "Set `INDRALOOM_TLC_JAR` to the verified jar path.",
            ],
        },
        "formal-lean": {
            "linux": [
                f"Install elan (user-scoped, no sudo) and toolchain `{PINNED_ARTIFACTS['lean']['toolchain']}`: https://lean-lang.org/install/",
                f"elan toolchain install {PINNED_ARTIFACTS['lean']['toolchain']} && elan default {PINNED_ARTIFACTS['lean']['toolchain']}",
            ],
            "macos": [
                "Install elan (`brew install elan-init` or https://lean-lang.org/install/).",
                f"elan toolchain install {PINNED_ARTIFACTS['lean']['toolchain']} && elan default {PINNED_ARTIFACTS['lean']['toolchain']}",
            ],
            "windows": [
                "Install elan from https://lean-lang.org/install/.",
                f"elan toolchain install {PINNED_ARTIFACTS['lean']['toolchain']} && elan default {PINNED_ARTIFACTS['lean']['toolchain']}",
            ],
        },
        "formal-z3": {
            "linux": [
                "Python binding: `pip install 'z3-solver>=4.13'` (included in `indraloom[full]`).",
                "CLI binary (for `kind = 'z3'`): `apt install z3` or place official z3 binary on PATH / `INDRALOOM_Z3`.",
            ],
            "macos": [
                "Python binding: `pip install 'z3-solver>=4.13'` (included in `indraloom[full]`).",
                "CLI binary: `brew install z3`.",
            ],
            "windows": [
                "Python binding: `pip install 'z3-solver>=4.13'` (included in `indraloom[full]`).",
                "CLI binary: `winget install Microsoft.Z3` or set `INDRALOOM_Z3`.",
            ],
        },
        "parity": {
            "linux": ["Install Node.js 20+ via nvm (user-scoped) or system package manager."],
            "macos": ["Install Node.js 20+ via `brew install node` or nvm."],
            "windows": ["Install Node.js 20+ via `winget install OpenJS.NodeJS.LTS`."],
        },
        "sandbox": {
            "linux": ["Install bubblewrap for `sandbox = 'bwrap'` (admin): `sudo apt install bubblewrap`."],
            "macos": ["Use `sandbox = 'env'` on macOS (bubblewrap is Linux-only)."],
            "windows": ["Use `sandbox = 'env'` on Windows (bubblewrap is Linux-only)."],
        },
    }
    commands = guides.get(capability_id, {}).get(
        os_key, [f"Install capability `{capability_id}` from its official user-scoped distribution."]
    )
    return {"capability": capability_id, "os": os_key, "commands": commands}


def detect_stack_tools(root: Path) -> list[dict]:
    """Return on-demand verification tool guidance ONLY for stacks detected in `root`."""
    try:
        stack_info = detect_stack(root)
    except Exception:
        stack_info = {}
    langs = {str(x).lower() for x in stack_info.get("languages", [])}
    recs: list[dict] = []
    if (
        (langs & {"typescript", "javascript"})
        or (root / "package.json").is_file()
        or (root / "tsconfig.json").is_file()
    ):
        recs.append(
            {
                "stack": "typescript/javascript",
                "tools": ["vitest", "fast-check", "@stryker-mutator/core", "@playwright/test"],
                "scope": "project-dev-only (never edits production dependencies automatically)",
                "guidance": "Use project lockfile (`npm ci` / `pnpm install --frozen-lockfile`) for existing devDependencies.",
            }
        )
    if "python" in langs or (root / "pyproject.toml").is_file() or (root / "requirements.txt").is_file():
        recs.append(
            {
                "stack": "python",
                "tools": ["pytest", "hypothesis"],
                "scope": "venv-scoped",
                "guidance": "Hypothesis is included in `indraloom[full]`; `python_mutation` uses Python stdlib.",
            }
        )
    if "rust" in langs or (root / "Cargo.toml").is_file():
        recs.append(
            {
                "stack": "rust",
                "tools": ["cargo", "cargo-mutants", "proptest"],
                "scope": "user-cargo-home",
                "guidance": "Install `cargo-mutants` user-scoped via `cargo install cargo-mutants` when Rust mutation is required.",
            }
        )
    if "go" in langs or (root / "go.mod").is_file():
        recs.append(
            {
                "stack": "go",
                "tools": ["go (test -race, fuzz)"],
                "scope": "user-scoped",
                "guidance": "Standard Go toolchain provides `go test -race` and native fuzzing.",
            }
        )
    if "java" in langs or (root / "pom.xml").is_file() or (root / "build.gradle").is_file():
        recs.append(
            {
                "stack": "java",
                "tools": ["mvn/gradle", "jqwik", "pitest"],
                "scope": "project-build",
                "guidance": "Use existing Maven/Gradle wrapper (`./mvnw` or `./gradlew`) in the project.",
            }
        )
    return recs


def _load_state(path: Path) -> dict:
    if not path.is_file():
        return {"version": 1, "steps": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("steps"), dict):
            return data
    except (OSError, ValueError):
        pass
    return {"version": 1, "steps": {}}


def _save_state_atomic(path: Path, state: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".setup-state-", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(state, fh, indent=2, sort_keys=True)
            fh.write("\n")
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _install_artifact(
    name: str,
    tools_dir: Path,
    *,
    offline: bool,
    cache_dir: Path | None,
    downloader: Callable[[str, Path], None] | None = None,
) -> dict:
    spec = PINNED_ARTIFACTS[name]
    cached = cache_dir / spec["filename"] if cache_dir else None
    from_cache = bool(cached and cached.is_file())
    rec = {"step_id": f"binary:{name}", "phase": "external_binaries", "status": "fail", "ok": False}
    if offline and not from_cache:
        return {**rec, "status": "blocked", "error_kind": "offline_cache_miss"}
    try:
        tools_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=tools_dir) as tmp:
            artifact = Path(tmp) / spec["filename"]
            if from_cache:
                shutil.copyfile(cached, artifact)
            elif downloader:
                downloader(spec["url"], artifact)
            else:
                with urllib.request.urlopen(spec["url"], timeout=60) as resp, artifact.open("wb") as out:
                    shutil.copyfileobj(resp, out)
            ok, digest = verify_sha256(artifact, spec["sha256"])
            if not ok:
                return {**rec, "error_kind": "checksum_mismatch", "sha256": digest}
            dest = tools_dir / spec["filename"]
            if name == "tla2tools":
                os.replace(artifact, dest)
            else:
                with tarfile.open(artifact, "r:gz") as archive:
                    archive.extractall(tmp, filter="data")
                if name == "java":
                    (java,) = Path(tmp).glob("jdk-*/bin/java")
                    dest = tools_dir / "java"
                    java.parents[1].rename(dest)
                else:
                    # elan uses argv[0] for dispatch. Do not run the installer or edit shell profiles.
                    dest = tools_dir / "elan"
                    os.replace(Path(tmp) / "elan-init", dest)
            return {
                **rec,
                "ok": True,
                "status": "completed",
                "source": "cache" if from_cache else "official_url",
                "sha256": digest,
                "path": str(dest),
            }
    except (OSError, tarfile.TarError, ValueError, TypeError) as exc:
        return {**rec, "error_kind": "artifact_install_failed", "error": type(exc).__name__}


def plan_setup(
    root: Path,
    *,
    profile: str = DEFAULT_PROFILE,
    offline: bool | None = None,
    cache_dir: Path | None = None,
    tools_dir: Path | None = None,
    force_chromium: bool = False,
) -> dict:
    """Build a strictly read-only installation plan for `full` (default) or `minimal` profile."""
    if profile not in VALID_PROFILES:
        raise ValueError(f"Unsupported setup profile {profile!r}; expected one of {sorted(VALID_PROFILES)}")

    root = root.resolve()
    eff_offline = _is_offline(offline)
    eff_cache = cache_dir if cache_dir is not None else _default_cache_dir()
    eff_tools = (tools_dir if tools_dir is not None else _default_tools_dir()).resolve()
    before = doctor(root)
    installer = before["installer"]
    stack_tools = detect_stack_tools(root)

    if profile == "minimal":
        return {
            "applied": False,
            "dry_run": True,
            "profile": "minimal",
            "downgraded": False,
            "status": "pass",
            "offline": eff_offline,
            "proxy_configured": _proxy_configured(),
            "cache_dir": str(eff_cache) if eff_cache else None,
            "tools_dir": str(eff_tools),
            "standard_commands": STANDARD_INSTALL_COMMANDS["minimal"],
            "planned_steps": [],
            "manual_required": [],
            "stack_tools": stack_tools,
            "doctor": before,
        }

    cap_map = {c["id"]: c for c in before["capabilities"]}
    steps: list[dict] = []
    manual_required: list[dict] = []

    # Phase 1: Python full extra (hypothesis, Pillow, playwright, z3-solver)
    py_missing = [
        cid
        for cid in ("property", "visual", "browser")
        if any(m.startswith("python:") for m in cap_map[cid]["missing"])
    ]
    z3_py_missing = not _has_python_module("z3")
    if py_missing or z3_py_missing:
        # Install the dependencies, not a new build of Indraloom or the user's checkout.
        packages = [spec["package"] for spec in _CAPABILITIES if spec["id"] in py_missing]
        if z3_py_missing:
            packages.append("z3-solver>=4.13")
        if installer == "uv":
            argv = ["uv", "pip", "install", "--python", sys.executable]
        else:
            argv = [sys.executable, "-I", "-m", "pip", "install"]
        argv.append("--only-binary=:all:")
        have_cache = bool(eff_cache and eff_cache.is_dir())
        if eff_offline:
            argv.append("--no-index")
            if installer == "uv":
                argv.append("--offline")
            if have_cache:
                argv.extend(["--find-links", str(eff_cache.resolve())])
        argv.extend(packages)
        steps.append(
            {
                "step_id": "python:full",
                "phase": "python_packages",
                "action": "pip_install",
                "argv": argv,
                "command": _format_cmd(argv),
                "requires_network": not eff_offline,
                "blocked_if_offline": eff_offline and not have_cache,
            }
        )

    # Phase 2: External binaries (Chromium, tla2tools.jar, Lean 4.16.0 via elan, Z3 CLI guidance)
    has_chrome, _ = _has_chromium()
    if not has_chrome or force_chromium:
        argv = [sys.executable, "-I", "-m", "playwright", "install", "chromium"]
        if force_chromium:
            argv.append("--force")
        steps.append(
            {
                "step_id": "binary:chromium",
                "phase": "external_binaries",
                "action": "subprocess",
                "argv": argv,
                "command": _format_cmd(argv),
                "requires_network": True,
                "blocked_if_offline": eff_offline,
            }
        )

    tla_dest = eff_tools / PINNED_ARTIFACTS["tla2tools"]["filename"]
    cmd = resolve_tlc_command()
    jar = Path(cmd[2]) if cmd and len(cmd) >= 3 and cmd[1] == "-cp" else tla_dest
    tla_ready = (cmd and len(cmd) == 1) or (
        jar.is_file() and verify_sha256(jar, PINNED_ARTIFACTS["tla2tools"]["sha256"])[0]
    )

    def add_artifact(name: str) -> None:
        spec = PINNED_ARTIFACTS[name]
        cached = bool(eff_cache and (eff_cache / spec["filename"]).is_file())
        dest = tla_dest if name == "tla2tools" else eff_tools / name
        steps.append(
            {
                "step_id": f"binary:{name}",
                "phase": "external_binaries",
                "action": "artifact_download",
                "artifact": name,
                "version": spec["version"],
                "sha256": spec["sha256"],
                "dest": str(dest),
                "command": f"download+verify {spec['url']} -> {dest}",
                "requires_network": not cached,
                "blocked_if_offline": eff_offline and not cached,
            }
        )

    if not tla_ready:
        add_artifact("tla2tools")
    bootstrap = platform.system() == "Linux" and platform.machine() == "x86_64"
    if not resolve_java() and not shutil.which("tlc"):
        if bootstrap:
            add_artifact("java")
        else:
            manual_required.append(manual_remediation("formal-tlc"))

    if not cap_map["formal-lean"]["available"]:
        # Prefer an existing tool manager; never change its default toolchain.
        home = Path(os.environ.get("ELAN_HOME") or Path.home() / ".elan")
        elan_bin = shutil.which("elan") or shutil.which(str(home / "bin" / "elan"))
        if not elan_bin and bootstrap:
            add_artifact("elan")
            elan_bin = str(eff_tools / "elan")
        toolchain = PINNED_ARTIFACTS["lean"]["toolchain"]
        if elan_bin:
            argv = [elan_bin, "toolchain", "install", toolchain]
            steps.append(
                {
                    "step_id": "binary:lean",
                    "phase": "external_binaries",
                    "action": "subprocess",
                    "argv": argv,
                    "command": _format_cmd(argv),
                    "requires_network": True,
                    "blocked_if_offline": eff_offline,
                }
            )
        else:
            manual_required.append(manual_remediation("formal-lean"))

    if not resolve_z3_executable() and not z3_py_missing:
        manual_required.append(manual_remediation("formal-z3"))

    blocked_offline = any(s.get("blocked_if_offline") for s in steps)
    if blocked_offline:
        status = "blocked"
    elif not steps and manual_required:
        status = "inconclusive"
    else:
        status = "planned"  # Only an applied deep probe establishes full readiness.

    return {
        "applied": False,
        "dry_run": True,
        "profile": "full",
        "downgraded": False,
        "status": status,
        "offline": eff_offline,
        "proxy_configured": _proxy_configured(),
        "cache_dir": str(eff_cache) if eff_cache else None,
        "tools_dir": str(eff_tools),
        "standard_commands": STANDARD_INSTALL_COMMANDS["full"],
        "planned_steps": steps,
        "manual_required": manual_required,
        "stack_tools": stack_tools,
        "doctor": before,
    }


def _has_python_module(mod_name: str) -> bool:
    import importlib.util

    return importlib.util.find_spec(mod_name) is not None


def run_setup(
    root: Path,
    *,
    profile: str = DEFAULT_PROFILE,
    apply: bool = False,
    offline: bool | None = None,
    cache_dir: Path | None = None,
    resume: bool = True,
    tools_dir: Path | None = None,
    state_path: Path | None = None,
    force_chromium: bool = False,
    timeout: float = 300.0,
    runner: Callable[[list[str], Path, float], subprocess.CompletedProcess] | None = None,
    downloader: Callable[[str, Path], None] | None = None,
) -> dict:
    """Plan or execute idempotent, resumable, user-scoped Indraloom setup."""
    plan = plan_setup(
        root,
        profile=profile,
        offline=offline,
        cache_dir=cache_dir,
        tools_dir=tools_dir,
        force_chromium=force_chromium,
    )
    if not apply or profile == "minimal":
        if apply and profile == "minimal":
            return {**plan, "applied": True, "dry_run": False, "executed": []}
        return plan

    root = root.resolve()
    eff_offline = bool(plan["offline"])
    eff_cache = Path(plan["cache_dir"]) if plan["cache_dir"] else None
    eff_tools = Path(plan["tools_dir"])
    eff_state_path = state_path if state_path is not None else (eff_tools / "setup-state.json")
    state = _load_state(eff_state_path) if resume else {"version": 1, "steps": {}}

    executed: list[dict] = []
    failed = False
    blocked = False

    def _exec_argv(argv: list[str]) -> subprocess.CompletedProcess:
        _assert_safe_argv(argv)
        if runner is not None:
            return runner(argv, root, timeout)
        with tempfile.TemporaryDirectory(prefix="indraloom-install-") as cwd:
            return subprocess.run(argv, cwd=cwd, capture_output=True, text=True, timeout=timeout)

    for step in plan["planned_steps"]:
        sid = step["step_id"]
        # The newly computed plan already excludes installed components. A previous
        # process exit code cannot override missing tools in the current environment.
        if step["action"] == "pip_install" and not plan["doctor"]["in_virtualenv"]:
            executed.append(
                {
                    "step_id": sid,
                    "status": "blocked",
                    "ok": False,
                    "error_kind": "virtualenv_required",
                    "error": "Install Indraloom in a virtualenv or with uv tool first.",
                }
            )
            blocked = True
            break
        if step.get("blocked_if_offline"):
            rec = {
                "step_id": sid,
                "phase": step["phase"],
                "status": "blocked",
                "ok": False,
                "error_kind": "offline_cache_miss",
                "error": f"Step `{sid}` requires network access and no verified offline cache was found.",
            }
            executed.append(rec)
            state["steps"][sid] = {**rec, "updated_at": _now_iso()}
            _save_state_atomic(eff_state_path, state)
            blocked = True
            break

        if step["action"] == "artifact_download":
            rec = _install_artifact(
                step["artifact"],
                eff_tools,
                offline=eff_offline,
                cache_dir=eff_cache,
                downloader=downloader,
            )
            executed.append(rec)
            state["steps"][sid] = {**rec, "updated_at": _now_iso()}
            _save_state_atomic(eff_state_path, state)
            if not rec["ok"]:
                if rec.get("status") == "blocked":
                    blocked = True
                else:
                    failed = True
                break
        else:
            argv = list(step["argv"])
            try:
                proc = _exec_argv(argv)
                ok = proc.returncode == 0
                rec = {
                    "step_id": sid,
                    "phase": step["phase"],
                    "status": "completed" if ok else "fail",
                    "ok": ok,
                    "argv": argv,
                    "command": _format_cmd(argv),
                    "code": proc.returncode,
                }
            except PermissionError as exc:
                rec = {
                    "step_id": sid,
                    "phase": step["phase"],
                    "status": "blocked",
                    "ok": False,
                    "error_kind": "permission_denied",
                    "error": str(exc),
                }
                blocked = True
            except (OSError, subprocess.SubprocessError) as exc:
                rec = {
                    "step_id": sid,
                    "phase": step["phase"],
                    "status": "fail",
                    "ok": False,
                    "error_kind": "execution_error",
                    "error": str(exc)[:240],
                }
            executed.append(rec)
            state["steps"][sid] = {**rec, "updated_at": _now_iso()}
            _save_state_atomic(eff_state_path, state)
            if not rec["ok"]:
                if not blocked:
                    failed = True
                break

    if not blocked and not failed:
        import importlib

        importlib.invalidate_caches()
        clear_probe_cache()
        after = doctor(root, deep=True)
        browser = after.get("probes", {}).get("browser", {})
        if (
            browser.get("error_kind") == "missing_browser_binary"
            and not force_chromium
            and not any(step["step_id"] == "binary:chromium" for step in executed)
        ):
            # A stale Playwright cache may contain a different Chromium revision.
            retry = run_setup(
                root,
                apply=True,
                offline=eff_offline,
                cache_dir=eff_cache,
                tools_dir=eff_tools,
                state_path=eff_state_path,
                force_chromium=True,
                timeout=timeout,
                runner=runner,
                downloader=downloader,
            )
            retry["executed"] = executed + retry["executed"]
            return retry
    else:
        after = doctor(root)
    required = {"property", "visual", "browser", "formal-tlc", "formal-lean", "formal-z3", "mutation"}
    unverified = {cid for cid in required if after.get("probes", {}).get(cid, {}).get("ok") is not True}
    unverified.update(after["missing_for_project"])
    for row in after["capabilities"]:
        if row["id"] in required and not row["available"]:
            unverified.add(row["id"])
        if row["id"] == "formal-lean" and row["version_matches"] is not True:
            unverified.add(row["id"])
    if not _has_python_module("z3"):
        unverified.add("formal-z3")
    manual_required = (
        plan["manual_required"]
        if failed or blocked
        else [manual_remediation(cid) for cid in sorted(unverified)]
    )
    if blocked:
        status = "blocked"
    elif failed:
        status = "fail"
    elif unverified or not after["ready_for_project"]:
        status = "inconclusive"
    else:
        status = "pass"

    return {
        "applied": True,
        "dry_run": False,
        "profile": "full",
        "downgraded": False,
        "status": status,
        "offline": eff_offline,
        "proxy_configured": plan["proxy_configured"],
        "cache_dir": plan["cache_dir"],
        "tools_dir": str(eff_tools),
        "state_path": str(eff_state_path),
        "standard_commands": plan["standard_commands"],
        "executed": executed,
        "manual_required": manual_required,
        "unverified": sorted(unverified),
        "stack_tools": plan["stack_tools"],
        "doctor": after,
    }
