"""Agent-aware environment discovery and guided dependency setup."""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import platform
import shlex
import shutil
import subprocess
import sys

from .config import load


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
                return True, str(entry)
    return False, None


def _project_requirements(root: Path) -> set[str]:
    required: set[str] = set()
    if not (root / "indraloom.toml").is_file():
        return required
    try:
        checks = load(root)["checks"]
    except (OSError, ValueError):
        return required
    for c in checks.values():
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


def doctor(root: Path) -> dict:
    """Inspect Python optional extras and external binaries without executing project code."""
    root = root.resolve()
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

        if spec["kind"] in ("python", "python+browser"):
            mod_ok = importlib.util.find_spec(spec["module"]) is not None
            if not mod_ok:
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
            available = not missing_parts
        else:
            found = shutil.which(spec["binary"])
            if not found and "alt_binary" in spec:
                found = shutil.which(spec["alt_binary"])
            location = found
            available = found is not None
            if not available:
                missing_parts.append(f"binary:{spec['binary']}")
                install_cmds.append(spec["manual_hint"])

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
            key = _ALIASES.get(raw.strip().lower())
            if not key:
                raise ValueError(f"Unknown capability or adapter target: {raw!r}")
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
