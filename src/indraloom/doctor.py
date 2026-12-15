"""Agent-aware environment discovery and guided dependency setup."""

from __future__ import annotations

import importlib.metadata
import importlib.util
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import subprocess
import sys
import tempfile

from .config import load

PINNED_TOOL_VERSIONS: dict[str, str] = {
    "formal-lean": "4.16.0",
    "parity": "22.23.2",
}


def _probe_binary_version(argv: list[str], *, timeout: float = 5.0) -> tuple[bool, str | None]:
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        out = (proc.stdout or proc.stderr or "").strip()
        if proc.returncode != 0 or not out:
            return False, None
        first = out.splitlines()[0].strip()
        m = re.search(r"(\d+\.\d+(?:\.\d+)?)", first)
        return True, (m.group(1) if m else first[:80])
    except (OSError, subprocess.SubprocessError):
        return False, None


_CAPABILITIES = (
    {
        "id": "property",
        "adapters": ["hypothesis"],
        "kind": "python",
        "module": "hypothesis",
        "extra": "property",
        "package": "hypothesis>=6.100",
        "auto_installable": True,
        "summary": "Hypothesis property-based test shrinking and generation.",
    },
    {
        "id": "visual",
        "adapters": ["visual"],
        "kind": "python",
        "module": "PIL",
        "extra": "visual",
        "package": "Pillow>=10.4",
        "auto_installable": True,
        "summary": "PNG image comparison via Pillow (PPM images work with stdlib only).",
    },
    {
        "id": "browser",
        "adapters": ["browser", "journey"],
        "kind": "python+browser",
        "module": "playwright",
        "extra": "browser",
        "package": "playwright>=1.49",
        "auto_installable": True,
        "summary": "Playwright and headless Chromium/Chrome for layout, a11y, and journey checks.",
    },
    {
        "id": "parity",
        "adapters": ["json_parity"],
        "kind": "binary",
        "binary": "node",
        "auto_installable": False,
        "manual_hint": "Install Node.js 20+ (e.g. via system package manager, nvm, or nodejs.org).",
        "summary": "Node.js runtime for gstack JSON parity verification.",
    },
    {
        "id": "formal-lean",
        "adapters": ["lean"],
        "kind": "binary",
        "binary": "lean",
        "auto_installable": False,
        "manual_hint": "Install Lean 4 via elan (https://lean-lang.org/install/).",
        "summary": "Lean 4 theorem prover and axiom checker.",
    },
    {
        "id": "formal-z3",
        "adapters": ["z3"],
        "kind": "binary",
        "binary": "z3",
        "auto_installable": False,
        "manual_hint": "Install Z3 SMT solver (e.g. `apt install z3` or `brew install z3`).",
        "summary": "Z3 SMT-LIB solver.",
    },
    {
        "id": "formal-tlc",
        "adapters": ["tlc"],
        "kind": "binary",
        "binary": "tlc",
        "alt_binary": "java",
        "auto_installable": False,
        "manual_hint": "Install TLA+ tools (`tlc` on PATH or Java + tla2tools.jar).",
        "summary": "TLA+ TLC model checker.",
    },
    {
        "id": "sandbox",
        "adapters": ["command", "junit"],
        "kind": "binary",
        "binary": "bwrap",
        "auto_installable": False,
        "manual_hint": "Install bubblewrap (`apt install bubblewrap`) for sandbox = 'bwrap'.",
        "summary": "Bubblewrap filesystem/network isolation for command and JUnit checks.",
    },
    {
        "id": "git",
        "adapters": ["delegates"],
        "kind": "binary",
        "binary": "git",
        "auto_installable": False,
        "manual_hint": "Install Git (`apt install git` or `brew install git`).",
        "summary": "Git binary for --base diff selection and worktree delegation.",
    },
)

_ALIASES = {
    "property": "property",
    "hypothesis": "property",
    "visual": "visual",
    "pillow": "visual",
    "pil": "visual",
    "browser": "browser",
    "journey": "browser",
    "playwright": "browser",
    "parity": "parity",
    "json_parity": "parity",
    "node": "parity",
    "js": "parity",
    "mjs": "parity",
    "formal-lean": "formal-lean",
    "lean": "formal-lean",
    "formal-z3": "formal-z3",
    "z3": "formal-z3",
    "formal-tlc": "formal-tlc",
    "tlc": "formal-tlc",
    "sandbox": "sandbox",
    "bwrap": "sandbox",
    "git": "git",
}


def resolve_requirement(name: str) -> str:
    """Resolve a capability or adapter alias to a canonical doctor capability ID."""
    if not isinstance(name, str) or not name.strip():
        raise ValueError(f"Invalid requirement name: {name!r}")
    key = _ALIASES.get(name.strip().lower())
    if not key:
        raise ValueError(f"Unknown capability or adapter target: {name!r}")
    return key


def _checkout_root() -> Path | None:
    repo = Path(__file__).resolve().parents[2]
    if (repo / "pyproject.toml").is_file() and (repo / "src" / "indraloom").is_dir():
        return repo
    return None


def _has_chromium() -> tuple[bool, str | None]:
    env_bin = os.environ.get("INDRALOOM_CHROMIUM")
    if env_bin and Path(env_bin).is_file():
        return True, env_bin
    for name in ("google-chrome", "chromium", "chromium-browser"):
        found = shutil.which(name)
        if found:
            return True, found
    cache = Path.home() / ".cache" / "ms-playwright"
    if cache.is_dir():
        for entry in sorted(cache.iterdir()):
            if entry.name.startswith("chromium") and entry.is_dir():
                for candidate in (
                    entry / "chrome-linux" / "chrome",
                    entry / "chrome-linux64" / "chrome",
                    entry / "chrome-headless-shell-linux64" / "chrome-headless-shell",
                ):
                    if candidate.is_file():
                        return True, str(candidate)
    return False, None


def _probe_browser_operational(timeout: float = 20) -> tuple[bool, str | None]:
    """Launch Chromium via Playwright, render HTML, and verify screenshot PNG output."""
    browser_mod = Path(__file__).resolve().with_name("_browser.py")
    script = (
        "import importlib.util, sys\n"
        "from pathlib import Path\n"
        "from playwright.sync_api import sync_playwright\n"
        "spec = importlib.util.spec_from_file_location('pw_launch', sys.argv[1])\n"
        "mod = importlib.util.module_from_spec(spec)\n"
        "spec.loader.exec_module(mod)\n"
        "shot = Path(sys.argv[2])\n"
        "with sync_playwright() as pw:\n"
        "    b = mod._launch_browser(pw)\n"
        "    page = b.new_page(viewport={'width': 320, 'height': 200}, reduced_motion='reduce')\n"
        "    page.set_content('<!doctype html><html lang=\"en\"><title>Probe</title><h1>OK</h1></html>')\n"
        "    page.screenshot(path=shot, animations='disabled')\n"
        "    page.close()\n"
        "    b.close()\n"
    )
    with tempfile.TemporaryDirectory(prefix="indraloom-probe-") as tmp:
        shot = Path(tmp) / "probe.png"
        try:
            proc = subprocess.run(
                [sys.executable, "-I", "-c", script, str(browser_mod), str(shot)],
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return False, str(exc)
        if proc.returncode != 0:
            msg = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip().splitlines()[-1]
            return False, msg[:240]
        if not shot.is_file() or shot.read_bytes()[:8] != b"\x89PNG\r\n\x1a\n":
            return False, "Browser did not produce a valid PNG screenshot"
    return True, None


def _project_requirements(root: Path) -> set[str]:
    required: set[str] = set()
    if not (root / "indraloom.toml").is_file():
        return required
    try:
        checks = load(root)["checks"]
    except (OSError, ValueError):
        return required
    for c in checks.values():
        for req in c.get("requires", []):
            required.add(resolve_requirement(req))
        kind = c["kind"]
        if kind == "hypothesis":
            required.add("property")
        elif kind in ("browser", "journey"):
            required.add("browser")
            if kind == "browser" and "baseline_dir" in c:
                required.add("visual")
        elif kind == "visual":
            for field in ("expected", "candidate"):
                if str(c.get(field, "")).lower().endswith(".png"):
                    required.add("visual")
        elif kind == "json_parity":
            required.add("parity")
        elif kind == "lean":
            required.add("formal-lean")
        elif kind == "z3":
            required.add("formal-z3")
        elif kind == "tlc":
            required.add("formal-tlc")
        elif kind in ("command", "junit") and c.get("sandbox") == "bwrap":
            required.add("sandbox")
        elif kind == "delegates" and c.get("mode") == "worktree":
            required.add("git")
    return required


def _pip_install_argv(installer: str, extras: list[str]) -> list[str]:
    checkout = _checkout_root()
    spec = f"{checkout}[{','.join(extras)}]" if checkout else f"indraloom[{','.join(extras)}]"
    if installer == "uv":
        return ["uv", "pip", "install", "--python", sys.executable, spec]
    return [sys.executable, "-m", "pip", "install", spec]


def _format_cmd(argv: list[str]) -> str:
    return " ".join(shlex.quote(part) for part in argv)


def doctor(root: Path, *, deep: bool = False, probe_versions: bool | None = None) -> dict:
    """Inspect Python optional extras and external binaries; optionally probe browser/binary health."""
    root = root.resolve()
    probe = deep if probe_versions is None else probe_versions
    installer = "uv" if shutil.which("uv") else "pip"
    required = _project_requirements(root)
    in_venv = sys.prefix != sys.base_prefix

    rows = []
    missing_for_project = []
    missing_optional = []
    auto_missing_for_project = False

    for spec in _CAPABILITIES:
        cid = spec["id"]
        req = cid in required
        missing_parts: list[str] = []
        install_cmds: list[str] = []
        location: str | None = None
        detected_version: str | None = None
        pinned_version: str | None = PINNED_TOOL_VERSIONS.get(cid)
        version_matches: bool | None = None
        state = "NOT_INSTALLED"

        if spec["kind"] in ("python", "python+browser"):
            mod_ok = importlib.util.find_spec(spec["module"]) is not None
            if mod_ok:
                pkg_name = spec["package"].split(">=")[0].split("==")[0]
                try:
                    detected_version = importlib.metadata.version(pkg_name)
                except importlib.metadata.PackageNotFoundError:
                    detected_version = None
            else:
                missing_parts.append(f"python:{spec['package']}")
                install_cmds.append(_format_cmd(_pip_install_argv(installer, [spec["extra"]])))
            if spec["kind"] == "python+browser":
                browser_ok, browser_loc = _has_chromium()
                location = browser_loc
                if not browser_ok:
                    missing_parts.append("binary:chromium")
                    install_cmds.append(
                        _format_cmd([sys.executable, "-m", "playwright", "install", "chromium"])
                    )
                if mod_ok and browser_ok:
                    if deep:
                        op_ok, op_err = _probe_browser_operational()
                        if op_ok:
                            state = "OPERATIONAL"
                        else:
                            state = "BROKEN"
                            missing_parts.append(f"probe:{op_err}")
                            install_cmds.append("indraloom setup browser --force-chromium --apply")
                    else:
                        state = "EXECUTABLE"
                elif mod_ok or browser_ok:
                    state = "INSTALLED"
            elif mod_ok:
                state = "OPERATIONAL"
            available = not missing_parts
        else:
            if cid == "formal-tlc":
                from .formal import resolve_tlc_command

                tlc_cmd = resolve_tlc_command()
                found = tlc_cmd[0] if tlc_cmd else None
                location = " ".join(tlc_cmd) if tlc_cmd else None
                available = tlc_cmd is not None
                if available:
                    if probe:
                        _, detected_version = _probe_binary_version([found, "-version"])
                    state = "EXECUTABLE"
                else:
                    missing_parts.append("binary:tlc_or_tla2tools.jar")
                    install_cmds.append(spec["manual_hint"])
            else:
                found = shutil.which(spec["binary"])
                if not found and "alt_binary" in spec:
                    found = shutil.which(spec["alt_binary"])
                location = found
                available = found is not None
                if available and found is not None:
                    if cid == "formal-lean":
                        lake_bin = shutil.which("lake")
                        if not lake_bin:
                            available = False
                            state = "BROKEN"
                            missing_parts.append("binary:lake")
                            install_cmds.append(spec["manual_hint"])
                        elif probe:
                            v_ok, detected_version = _probe_binary_version([found, "--version"])
                            lake_ok, lake_ver = _probe_binary_version([lake_bin, "--version"])
                            if not v_ok or not lake_ok:
                                available = False
                                state = "BROKEN"
                                missing_parts.append("probe:lean/lake --version failed")
                                install_cmds.append(spec["manual_hint"])
                            else:
                                detected_version = f"lean={detected_version},lake={lake_ver}"
                                state = "EXECUTABLE"
                        else:
                            state = "EXECUTABLE"
                    elif probe:
                        v_ok, detected_version = _probe_binary_version([found, "--version"])
                        if v_ok:
                            state = "EXECUTABLE"
                        else:
                            state = "BROKEN"
                            available = False
                            missing_parts.append(f"probe:{spec['binary']} --version failed")
                            install_cmds.append(spec["manual_hint"])
                    else:
                        state = "EXECUTABLE"
                else:
                    missing_parts.append(f"binary:{spec['binary']}")
                    install_cmds.append(spec["manual_hint"])

        if available and pinned_version is not None and detected_version is not None:
            if cid == "formal-lean":
                version_matches = f"lean={pinned_version}" in detected_version
            else:
                version_matches = detected_version == pinned_version

        if not available:
            if req:
                missing_for_project.append(cid)
                if spec["auto_installable"]:
                    auto_missing_for_project = True
            else:
                missing_optional.append(cid)

        rows.append(
            {
                "id": cid,
                "adapters": spec["adapters"],
                "available": available,
                "state": state,
                "version": detected_version,
                "pinned_version": pinned_version,
                "version_matches": version_matches,
                "required_by_project": req,
                "auto_installable": spec["auto_installable"],
                "missing": missing_parts,
                "location": location,
                "install_commands": install_cmds,
                "summary": spec["summary"],
            }
        )

    recommended = "indraloom setup --for-project --apply" if auto_missing_for_project else None
    return {
        "python": platform.python_version(),
        "executable": sys.executable,
        "installer": installer,
        "in_virtualenv": in_venv,
        "deep": deep,
        "ready_for_project": not missing_for_project,
        "missing_for_project": missing_for_project,
        "missing_optional": missing_optional,
        "recommended_command": recommended,
        "capabilities": rows,
    }


def _resolve_targets(
    targets: list[str] | None, report: dict, *, for_project: bool, all_python: bool
) -> list[str]:
    if targets:
        resolved = []
        for raw in targets:
            key = resolve_requirement(raw)
            if key not in resolved:
                resolved.append(key)
        return resolved
    if for_project:
        return list(report["missing_for_project"])
    if all_python:
        return [c["id"] for c in report["capabilities"] if c["auto_installable"] and not c["available"]]
    if report["missing_for_project"]:
        return list(report["missing_for_project"])
    return [c["id"] for c in report["capabilities"] if c["auto_installable"] and not c["available"]]


def setup_env(
    root: Path,
    targets: list[str] | None = None,
    *,
    for_project: bool = False,
    all_python: bool = False,
    apply: bool = False,
    force_chromium: bool = False,
    timeout: float = 300,
) -> dict:
    """Plan or execute installation of missing Indraloom optional Python/Playwright dependencies."""
    root = root.resolve()
    before = doctor(root)
    selected = _resolve_targets(targets, before, for_project=for_project, all_python=all_python)
    cap_map = {c["id"]: c for c in before["capabilities"]}
    spec_map = {s["id"]: s for s in _CAPABILITIES}

    extras_needed: list[str] = []
    need_chromium = False
    manual_required: list[dict] = []

    for cid in selected:
        info = cap_map[cid]
        spec = spec_map[cid]
        if info["available"] and not (cid == "browser" and force_chromium):
            continue
        if info["auto_installable"]:
            if any(m.startswith("python:") for m in info["missing"]):
                extras_needed.append(spec["extra"])
            if cid == "browser" and ("binary:chromium" in info["missing"] or force_chromium):
                need_chromium = True
        else:
            manual_required.append(
                {
                    "id": cid,
                    "missing": info["missing"],
                    "instructions": spec["manual_hint"],
                }
            )

    planned_steps: list[list[str]] = []
    if extras_needed:
        planned_steps.append(_pip_install_argv(before["installer"], sorted(set(extras_needed))))
    if need_chromium:
        planned_steps.append([sys.executable, "-m", "playwright", "install", "chromium"])

    if not apply:
        status = (
            "pass"
            if not planned_steps and not manual_required
            else "inconclusive"
            if manual_required and not planned_steps
            else "planned"
        )
        return {
            "applied": False,
            "status": status,
            "selected": selected,
            "planned_steps": [_format_cmd(step) for step in planned_steps],
            "planned_argv": planned_steps,
            "manual_required": manual_required,
            "doctor": before,
        }

    executed: list[dict] = []
    failed_step = False
    for argv in planned_steps:
        try:
            proc = subprocess.run(argv, cwd=root, capture_output=True, text=True, timeout=timeout)
            ok = proc.returncode == 0
            executed.append(
                {
                    "argv": argv,
                    "command": _format_cmd(argv),
                    "code": proc.returncode,
                    "ok": ok,
                    "stdout": proc.stdout[-1500:],
                    "stderr": proc.stderr[-1500:],
                }
            )
            if not ok:
                failed_step = True
                break
        except (OSError, subprocess.SubprocessError) as exc:
            executed.append(
                {"argv": argv, "command": _format_cmd(argv), "code": None, "ok": False, "error": str(exc)}
            )
            failed_step = True
            break

    after = doctor(root)
    if failed_step:
        status = "fail"
    elif manual_required or any(
        not {c["id"]: c for c in after["capabilities"]}[cid]["available"]
        for cid in selected
        if cap_map[cid]["auto_installable"]
    ):
        status = "inconclusive"
    else:
        status = "pass"

    return {
        "applied": True,
        "status": status,
        "selected": selected,
        "executed": executed,
        "manual_required": manual_required,
        "doctor": after,
    }
