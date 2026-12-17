"""Agent-aware environment discovery, capability matrix, and executable probes.

`doctor()` is strictly read-only: it never writes to the project directory,
user HOME, or `.indraloom/`. Any probe needing scratch space uses an ephemeral
OS temporary directory that is cleaned up before returning.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import importlib.metadata
import importlib.util
import io
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import subprocess
import sys
import tempfile

from .config import KINDS, load
from .formal import LEAN_VERSION, resolve_lean_tool, resolve_z3_executable

PINNED_TOOL_VERSIONS: dict[str, str] = {
    "formal-lean": LEAN_VERSION,
    "parity": "22.23.2",
}

_PROBE_CACHE: dict[tuple, dict] = {}


def clear_probe_cache() -> None:
    """Clear the process-local in-memory executable probe cache."""
    _PROBE_CACHE.clear()


def _binary_fingerprint(path_str: str | None) -> tuple[str | None, int | None, int | None]:
    if not path_str:
        return (None, None, None)
    try:
        st = Path(path_str).stat()
        return (path_str, st.st_mtime_ns, st.st_size)
    except OSError:
        return (path_str, None, None)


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
        "manual_hint": "Install Z3 SMT solver (e.g. `apt install z3`, `brew install z3`, or `pip install z3-solver`).",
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


def capability_matrix() -> list[dict]:
    """Return the complete capability-to-tool inventory covering every adapter in `config.KINDS`."""
    matrix = [
        {
            "capability": "property",
            "adapters": ["hypothesis"],
            "tools": ["hypothesis"],
            "pinned_version": ">=6.100",
            "supported_os": ["linux", "macos", "windows"],
            "supported_stacks": ["python"],
            "install_command": "indraloom setup property --apply",
            "executable_probe": "probe_property_hypothesis",
            "evidence_format": "JSON shrunk counterexample and case count from isolated Python worker",
            "fallback_behavior": "None; missing Hypothesis marks check inconclusive (never silently N/A)",
            "common_errors": [
                "ModuleNotFoundError: hypothesis",
                "Non-deterministic driver or missing `property` callable",
            ],
        },
        {
            "capability": "exploration",
            "adapters": ["property", "stateful", "fault"],
            "tools": ["python3 (stdlib)"],
            "pinned_version": ">=3.11",
            "supported_os": ["linux", "macos", "windows"],
            "supported_stacks": ["python"],
            "install_command": "Included in core indraloom (Python >=3.11 stdlib)",
            "executable_probe": "probe_property_hypothesis",
            "evidence_format": "JSON witness and case count per fresh driver process",
            "fallback_behavior": "Core stdlib always available; non-Python stacks use command/junit/plugin adapters",
            "common_errors": [
                "Driver must be a project-relative .py file returning JSON {ok, witness}",
                "Driver timeout or truncated stdout",
            ],
        },
        {
            "capability": "mutation",
            "adapters": ["python_mutation", "mutation", "semantic_mutation"],
            "tools": ["python3 (stdlib tokenize)", "project test runner (pytest/unittest/vitest/stryker)"],
            "pinned_version": ">=3.11",
            "supported_os": ["linux", "macos", "windows"],
            "supported_stacks": ["python", "any"],
            "install_command": "Included in core indraloom (`python_mutation` for Python; `mutation` is language-agnostic CLI)",
            "executable_probe": "probe_mutation_kill",
            "evidence_format": "Baseline pass + mutant kill/survive matrix with exact diff locations",
            "fallback_behavior": "None; failing baseline or surviving mutants block pass (infrastructure crash never counts as kill)",
            "common_errors": [
                "Baseline test command fails before mutation",
                "Test runner not found in isolated worktree PATH",
            ],
        },
        {
            "capability": "visual",
            "adapters": ["visual"],
            "tools": ["Pillow"],
            "pinned_version": ">=10.4",
            "supported_os": ["linux", "macos", "windows"],
            "supported_stacks": ["web", "python", "any"],
            "install_command": "indraloom setup visual --apply",
            "executable_probe": "probe_visual_pillow",
            "evidence_format": "Pixel RMSE / diff ratio JSON against baseline image",
            "fallback_behavior": "PPM images work with stdlib only; PNG requires Pillow (never silently skipped)",
            "common_errors": [
                "ModuleNotFoundError: PIL",
                "Image dimension mismatch or pixel budget exceeded",
            ],
        },
        {
            "capability": "browser",
            "adapters": ["browser", "journey"],
            "tools": ["playwright", "chromium"],
            "pinned_version": ">=1.49",
            "supported_os": ["linux", "macos", "windows"],
            "supported_stacks": ["web", "typescript", "javascript", "python", "any"],
            "install_command": "indraloom setup browser --apply",
            "executable_probe": "probe_browser_operational",
            "evidence_format": "DOM interaction trace, layout/a11y audit JSON, and PNG screenshots (direct Playwright launch, no remote debugging port required)",
            "fallback_behavior": "Falls back from Playwright-managed Chromium to system chromium/google-chrome or INDRALOOM_CHROMIUM; never silently downgrades to HTTP GET or static DOM",
            "common_errors": [
                "missing_browser_binary: Playwright Chromium not installed",
                "sandbox_error: Linux user-namespace/SUID sandbox blocked",
                "missing_os_libs: missing libnss3/libgbm1/libasound2 shared libraries",
                "permission_error: browser binary or cache not executable",
                "debug_endpoint_error: unexpected CDP/remote-debugging refusal",
            ],
        },
        {
            "capability": "parity",
            "adapters": ["json_parity"],
            "tools": ["node", "vendored gstack/run.mjs"],
            "pinned_version": PINNED_TOOL_VERSIONS["parity"],
            "supported_os": ["linux", "macos", "windows"],
            "supported_stacks": ["any"],
            "install_command": "Install Node.js 20+ (nvm / system package manager / nodejs.org)",
            "executable_probe": "probe_node_parity",
            "evidence_format": "Lexical JSON parity diff report per case",
            "fallback_behavior": "None; missing Node.js marks json_parity inconclusive",
            "common_errors": [
                "node binary not on PATH",
                "Malformed JSON input in parity case",
            ],
        },
        {
            "capability": "formal-lean",
            "adapters": ["lean"],
            "tools": ["lean", "lake", "elan"],
            "pinned_version": PINNED_TOOL_VERSIONS["formal-lean"],
            "supported_os": ["linux", "macos", "windows"],
            "supported_stacks": ["formal", "any"],
            "install_command": "indraloom setup --full --apply (installs elan + Lean 4.16.0 user-scoped)",
            "executable_probe": "probe_lean_proof_check",
            "evidence_format": "Lean theorem declaration + `#print axioms` audit (forbids sorryAx and unapproved axioms)",
            "fallback_behavior": "None; missing lean/lake or unproved scaffold marks inconclusive/fail",
            "common_errors": [
                "lean or lake missing from PATH / ELAN_HOME",
                "Toolchain version mismatch vs pinned 4.16.0",
                "Unfinished proof (`sorry`) or unapproved axiom",
            ],
        },
        {
            "capability": "formal-z3",
            "adapters": ["z3"],
            "tools": ["z3", "z3-solver"],
            "pinned_version": ">=4.13",
            "supported_os": ["linux", "macos", "windows"],
            "supported_stacks": ["formal", "any"],
            "install_command": "indraloom setup --full --apply (installs z3-solver; CLI `z3` via apt/brew or INDRALOOM_Z3)",
            "executable_probe": "probe_z3_sat_unsat",
            "evidence_format": "Strict SMT-LIB single `check-sat` definitive `sat`/`unsat` output",
            "fallback_behavior": "Probe verifies CLI `z3` first and reports Python `z3-solver` if CLI absent; `kind = 'z3'` adapter requires executable `z3`",
            "common_errors": [
                "z3 binary not found on PATH or INDRALOOM_Z3",
                "SMT-LIB syntax error or solver returns unknown/timeout",
            ],
        },
        {
            "capability": "formal-tlc",
            "adapters": ["tlc"],
            "tools": ["tlc", "java", "tla2tools.jar"],
            "pinned_version": "2026.12.16.022133",
            "supported_os": ["linux", "macos", "windows"],
            "supported_stacks": ["formal", "any"],
            "install_command": "indraloom setup --full --apply (installs SHA-256 verified tla2tools.jar to user data dir; requires Java 11+)",
            "executable_probe": "probe_tlc_model_check",
            "evidence_format": "Exhaustive BFS TLC report with generated/distinct state counts and zero queue remaining",
            "fallback_behavior": "Resolves `tlc` on PATH, then `java -cp $INDRALOOM_TLC_JAR` or `~/.local/share/indraloom/tools/tla2tools.jar`; never accepts simulation mode",
            "common_errors": [
                "java runtime missing",
                "tla2tools.jar missing or SHA-256 mismatch",
                "Missing INVARIANT/PROPERTY or INIT/NEXT in .cfg",
            ],
        },
        {
            "capability": "sandbox",
            "adapters": ["command", "junit"],
            "tools": ["bwrap (optional)", "language-agnostic CLI runner"],
            "pinned_version": "system",
            "supported_os": ["linux", "macos", "windows"],
            "supported_stacks": ["any"],
            "install_command": "Linux bwrap: `apt install bubblewrap`; `sandbox = 'env'` works on all OSes",
            "executable_probe": "probe_binary_version:bwrap",
            "evidence_format": "Exit code + captured logs (`command`) or parsed JUnit XML test cases (`junit`)",
            "fallback_behavior": "`sandbox = 'env'` uses isolated env/tempdir on macOS/Windows/Linux without bwrap; explicit `sandbox = 'bwrap'` fails closed if bwrap missing",
            "common_errors": [
                "bwrap unavailable or user namespaces disabled in container",
                "JUnit XML missing, 0 tests, or all tests skipped",
            ],
        },
        {
            "capability": "git",
            "adapters": ["delegates"],
            "tools": ["git"],
            "pinned_version": ">=2.30",
            "supported_os": ["linux", "macos", "windows"],
            "supported_stacks": ["any"],
            "install_command": "Install Git (`apt install git` / `brew install git`)",
            "executable_probe": "probe_binary_version:git",
            "evidence_format": "Independent judge verdicts across isolated worker proposals",
            "fallback_behavior": "`mode = 'snapshot'` works without Git; `mode = 'worktree'` requires Git",
            "common_errors": [
                "git binary missing on PATH",
                "Unborn branch or non-Git directory when worktree mode requested",
            ],
        },
        {
            "capability": "core-behavior",
            "adapters": [
                "alignment",
                "differential",
                "history",
                "custom",
                "golden",
                "metamorphic",
                "calibration",
                "regression",
                "vstack-anchors",
                "plugin",
            ],
            "tools": ["python3 (stdlib)", "project CLI / external JSON-over-stdio plugins"],
            "pinned_version": ">=3.11",
            "supported_os": ["linux", "macos", "windows"],
            "supported_stacks": ["any"],
            "install_command": "Included in core indraloom (Python >=3.11 stdlib)",
            "executable_probe": "probe_mutation_kill",
            "evidence_format": "Structured JSON comparison, calibration positive/negative controls, regression replay witnesses, AST anchor table, or plugin JSON result",
            "fallback_behavior": "Core stdlib always available; plugin checks can declare explicit `requires = [...]` capabilities",
            "common_errors": [
                "Plugin transport error, non-zero exit, or mismatched check ID",
                "Calibration negative control not rejected",
            ],
        },
    ]
    covered = {adapter for row in matrix for adapter in row["adapters"]}
    missing = set(KINDS) - covered
    if missing:
        raise RuntimeError(f"capability_matrix() is missing adapters from config.KINDS: {sorted(missing)}")
    return matrix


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


def _browser_cache() -> Path:
    if sys.platform == "darwin":
        cache = Path.home() / "Library" / "Caches" / "ms-playwright"
    elif sys.platform == "win32":
        cache = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local")) / "ms-playwright"
    else:
        cache = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "ms-playwright"
    return Path(os.environ.get("PLAYWRIGHT_BROWSERS_PATH") or cache)


def _has_chromium() -> tuple[bool, str | None]:
    env_bin = os.environ.get("INDRALOOM_CHROMIUM")
    if env_bin and Path(env_bin).is_file():
        return True, env_bin
    for name in ("google-chrome", "chromium", "chromium-browser"):
        found = shutil.which(name)
        if found:
            return True, found
    cache = _browser_cache()
    if cache.is_dir():
        for entry in sorted(cache.iterdir()):
            if entry.name.startswith("chromium") and entry.is_dir():
                for candidate in (
                    entry / "chrome-win" / "chrome.exe",
                    entry / "chrome-win64" / "chrome.exe",
                    entry / "chrome-mac" / "Chromium.app" / "Contents" / "MacOS" / "Chromium",
                    entry
                    / "chrome-mac-arm64"
                    / "Google Chrome for Testing.app"
                    / "Contents"
                    / "MacOS"
                    / "Google Chrome for Testing",
                    entry
                    / "chrome-mac-x64"
                    / "Google Chrome for Testing.app"
                    / "Contents"
                    / "MacOS"
                    / "Google Chrome for Testing",
                    entry / "chrome-linux" / "chrome",
                    entry / "chrome-linux64" / "chrome",
                    entry / "chrome-headless-shell-linux64" / "chrome-headless-shell",
                ):
                    if candidate.is_file():
                        return True, str(candidate)
    return False, None


def classify_browser_error(error_text: str) -> tuple[str, str]:
    """Classify a Playwright/Chromium failure into an actionable error category and remediation."""
    low = (error_text or "").lower()
    if any(
        tok in low
        for tok in (
            "executable doesn't exist",
            "executable does not exist",
            "please run the following command to download new browsers",
            "playwright install",
            "no usable browser",
            "cannot find chromium",
        )
    ):
        return (
            "missing_browser_binary",
            f"{sys.executable} -m playwright install chromium",
        )
    if any(
        tok in low
        for tok in (
            "error while loading shared libraries",
            "cannot open shared object file",
            "host system is missing dependencies",
            "libnss3",
            "libgbm",
            "libasound",
            "libatk",
            "libxkbcommon",
            "libdbus",
        )
    ):
        return (
            "missing_os_libs",
            "Install Chromium OS shared libraries (Linux: `sudo playwright install-deps chromium` or "
            "`sudo apt-get install -y libnss3 libnspr4 libatk1.0-0 libatk-bridge2.0-0 libcups2 "
            "libdrm2 libxkbcommon0 libxcomposite1 libxdamage1 libxfixes3 libxrandr2 libgbm1 libasound2`).",
        )
    if any(
        tok in low
        for tok in (
            "no usable sandbox",
            "suid sandbox",
            "setuid_sandbox",
            "running as root without --no-sandbox",
            "zygote",
            "sandbox_host_linux",
            "seccomp",
        )
    ):
        return (
            "sandbox_error",
            "Chromium sandbox failed (unprivileged user namespaces may be restricted by the OS/container). "
            "Enable user namespaces (`sysctl kernel.unprivileged_userns_clone=1`) or configure a permitted Chromium binary.",
        )
    if any(
        tok in low
        for tok in (
            "permission denied",
            "eacces",
            "operation not permitted",
            "eperm",
        )
    ):
        return (
            "permission_error",
            "Check execute permissions on the Chromium binary and read/write permissions on `~/.cache/ms-playwright`.",
        )
    if any(
        tok in low
        for tok in (
            "connectovercdp",
            "remote-debugging",
            "devtoolsactiveport",
            "econnrefused",
            "ws://127.0.0.1",
            "ws://localhost",
        )
    ):
        return (
            "debug_endpoint_error",
            "Chromium failed to establish its DevTools/CDP pipe (Indraloom launches Chromium directly and does not require a remote debugging port; check local loopback/TMPDIR permissions).",
        )
    return (
        "unknown_browser_error",
        "Run `indraloom setup browser --force-chromium --apply` and re-run `indraloom doctor --deep`.",
    )


def probe_browser_operational(timeout: float = 20.0) -> dict:
    """Launch Chromium via Playwright, interact with local HTML DOM, and verify PNG screenshot."""
    browser_mod = Path(__file__).resolve().with_name("_browser.py")
    script = (
        "import importlib.util, json, sys\n"
        "from pathlib import Path\n"
        "from playwright.sync_api import sync_playwright\n"
        "spec = importlib.util.spec_from_file_location('pw_launch', sys.argv[1])\n"
        "mod = importlib.util.module_from_spec(spec)\n"
        "spec.loader.exec_module(mod)\n"
        "shot = Path(sys.argv[2])\n"
        "html = (\n"
        "    '<!doctype html><html lang=\"en\"><head><title>Probe</title></head><body>'\n"
        '    \'<h1>OK</h1><input id="probe-in" /><button id="probe-btn" \'\n'
        "    'onclick=\"document.getElementById(\\'probe-out\\').textContent='\n"
        "    '\\'clicked:\\'+document.getElementById(\\'probe-in\\').value\">Go</button>'\n"
        "    '<div id=\"probe-out\"></div></body></html>'\n"
        ")\n"
        "with sync_playwright() as pw:\n"
        "    b = mod._launch_browser(pw)\n"
        "    page = b.new_page(viewport={'width': 320, 'height': 200}, reduced_motion='reduce')\n"
        "    page.set_content(html)\n"
        "    page.fill('#probe-in', 'ok')\n"
        "    page.click('#probe-btn')\n"
        "    out = page.text_content('#probe-out')\n"
        "    page.screenshot(path=shot, animations='disabled')\n"
        "    page.close()\n"
        "    b.close()\n"
        "print(json.dumps({'dom_text': out}))\n"
    )
    with tempfile.TemporaryDirectory(prefix="indraloom-probe-") as tmp:
        shot = Path(tmp) / "probe.png"
        try:
            proc = subprocess.run(
                [sys.executable, "-I", "-B", "-c", script, str(browser_mod), str(shot)],
                env={
                    **os.environ,
                    "HOME": tmp,
                    "USERPROFILE": tmp,
                    "XDG_CONFIG_HOME": tmp,
                    "XDG_CACHE_HOME": tmp,
                    "XDG_DATA_HOME": tmp,
                    "PLAYWRIGHT_BROWSERS_PATH": str(_browser_cache()),
                },
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            err = str(exc)
            kind, remediation = classify_browser_error(err)
            return {
                "ok": False,
                "probe": "probe_browser_operational",
                "dom_interaction_ok": False,
                "screenshot_ok": False,
                "error": err[:240],
                "error_kind": kind,
                "remediation": remediation,
            }
        if proc.returncode != 0:
            full_err = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()
            last_line = full_err.splitlines()[-1] if full_err else f"exit {proc.returncode}"
            kind, remediation = classify_browser_error(full_err)
            return {
                "ok": False,
                "probe": "probe_browser_operational",
                "dom_interaction_ok": False,
                "screenshot_ok": False,
                "error": last_line[:240],
                "error_kind": kind,
                "remediation": remediation,
            }
        dom_ok = False
        try:
            payload = json.loads((proc.stdout or "").strip().splitlines()[-1])
            dom_ok = payload.get("dom_text") == "clicked:ok"
        except (ValueError, IndexError, TypeError):
            dom_ok = False
        png_ok = shot.is_file() and shot.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"
        if not dom_ok:
            return {
                "ok": False,
                "probe": "probe_browser_operational",
                "dom_interaction_ok": False,
                "screenshot_ok": png_ok,
                "error": "Browser DOM interaction assertion failed",
                "error_kind": "unknown_browser_error",
                "remediation": "Reinstall Chromium via `indraloom setup browser --force-chromium --apply`.",
            }
        if not png_ok:
            return {
                "ok": False,
                "probe": "probe_browser_operational",
                "dom_interaction_ok": True,
                "screenshot_ok": False,
                "error": "Browser did not produce a valid PNG screenshot",
                "error_kind": "unknown_browser_error",
                "remediation": "Reinstall Chromium via `indraloom setup browser --force-chromium --apply`.",
            }
    return {
        "ok": True,
        "probe": "probe_browser_operational",
        "dom_interaction_ok": True,
        "screenshot_ok": True,
        "error": None,
        "error_kind": None,
        "remediation": None,
    }


def probe_property_hypothesis() -> dict:
    """Execute Hypothesis with positive and negative controls (strictly read-only, database=None)."""
    try:
        from hypothesis import find, given, settings, strategies as st
    except Exception as exc:
        return {
            "ok": False,
            "probe": "probe_property_hypothesis",
            "positive_passed": False,
            "negative_caught": False,
            "counterexample": None,
            "error": str(exc)[:240],
            "error_kind": "missing_python_package",
        }
    try:
        cfg = settings(database=None, max_examples=25, derandomize=True, deadline=None)

        @cfg
        @given(st.integers(-50, 50))
        def _positive(x: int) -> None:
            assert x + 0 == x

        _positive()
        positive_passed = True

        counterexample = find(st.integers(0, 100), lambda x: x >= 10, settings=cfg)
        negative_caught = counterexample == 10
        ok = positive_passed and negative_caught
        return {
            "ok": ok,
            "probe": "probe_property_hypothesis",
            "positive_passed": positive_passed,
            "negative_caught": negative_caught,
            "counterexample": counterexample,
            "error": None if ok else f"Unexpected shrunk counterexample: {counterexample!r}",
            "error_kind": None if ok else "probe_assertion_failed",
        }
    except Exception as exc:
        return {
            "ok": False,
            "probe": "probe_property_hypothesis",
            "positive_passed": False,
            "negative_caught": False,
            "counterexample": None,
            "error": str(exc)[:240],
            "error_kind": "probe_execution_failed",
        }


def probe_visual_pillow() -> dict:
    """Execute an in-memory PNG encode/decode round-trip via Pillow (zero disk writes)."""
    try:
        from PIL import Image
    except Exception as exc:
        return {
            "ok": False,
            "probe": "probe_visual_pillow",
            "error": str(exc)[:240],
            "error_kind": "missing_python_package",
        }
    try:
        buf = io.BytesIO()
        img = Image.new("RGB", (2, 2), color=(12, 34, 56))
        img.save(buf, format="PNG")
        buf.seek(0)
        reloaded = Image.open(buf)
        px = reloaded.getpixel((0, 0))
        ok = reloaded.size == (2, 2) and px == (12, 34, 56)
        return {
            "ok": ok,
            "probe": "probe_visual_pillow",
            "error": None if ok else f"Unexpected pixel round-trip: {px!r}",
            "error_kind": None if ok else "probe_assertion_failed",
        }
    except Exception as exc:
        return {
            "ok": False,
            "probe": "probe_visual_pillow",
            "error": str(exc)[:240],
            "error_kind": "probe_execution_failed",
        }


def probe_mutation_kill() -> dict:
    """Seed a real first-order Python mutant via `indraloom.mutants._sites` and verify it is killed."""
    from .mutants import _sites

    source = "def is_positive(x):\n    return x > 0\n"
    try:
        sites = list(_sites(source))
        if not sites:
            return {
                "ok": False,
                "probe": "probe_mutation_kill",
                "baseline_passed": False,
                "mutant_killed": False,
                "error": "No mutation candidate generated",
                "error_kind": "probe_assertion_failed",
            }
        offset, site = sites[0]
        old_op = site["before"]
        new_op = site["after"]
        mutated = source[:offset] + new_op + source[offset + len(old_op) :]

        def _run_oracle(code_text: str) -> bool:
            ns: dict = {}
            exec(compile(code_text, "<mutation-probe>", "exec"), ns, ns)
            fn = ns["is_positive"]
            return fn(0) is False and fn(1) is True and fn(-1) is False

        baseline_passed = _run_oracle(source)
        mutant_killed = not _run_oracle(mutated)
        ok = baseline_passed and mutant_killed
        return {
            "ok": ok,
            "probe": "probe_mutation_kill",
            "baseline_passed": baseline_passed,
            "mutant_killed": mutant_killed,
            "mutant_operator": f"{old_op} -> {new_op}",
            "location": f"{site['line']}:{site['column']}",
            "error": None if ok else "Seeded mutant was not killed by oracle",
            "error_kind": None if ok else "probe_assertion_failed",
        }
    except Exception as exc:
        return {
            "ok": False,
            "probe": "probe_mutation_kill",
            "baseline_passed": False,
            "mutant_killed": False,
            "error": str(exc)[:240],
            "error_kind": "probe_execution_failed",
        }


def probe_z3_sat_unsat(
    executable: str | None = None,
    *,
    timeout: float = 10.0,
    use_cache: bool = True,
) -> dict:
    """Verify Z3 solves both a SAT and an UNSAT formula."""
    from .formal import resolve_z3_executable

    z3_bin = resolve_z3_executable(executable)
    cache_key = ("z3", _binary_fingerprint(z3_bin))
    if use_cache and z3_bin and cache_key in _PROBE_CACHE:
        return dict(_PROBE_CACHE[cache_key])

    sat_smt = "(declare-const x Int)\n(assert (> x 0))\n(check-sat)\n"
    unsat_smt = "(declare-const x Int)\n(assert (> x 0))\n(assert (< x 0))\n(check-sat)\n"

    if z3_bin:
        try:
            p_sat = subprocess.run(
                [z3_bin, "-smt2", "-in"],
                input=sat_smt,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            p_unsat = subprocess.run(
                [z3_bin, "-smt2", "-in"],
                input=unsat_smt,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            sat_ok = p_sat.returncode == 0 and p_sat.stdout.strip() == "sat"
            unsat_ok = p_unsat.returncode == 0 and p_unsat.stdout.strip() == "unsat"
            ok = sat_ok and unsat_ok
            res = {
                "ok": ok,
                "probe": "probe_z3_sat_unsat",
                "backend": "cli",
                "sat_ok": sat_ok,
                "unsat_ok": unsat_ok,
                "error": None
                if ok
                else f"Z3 CLI unexpected output: sat={p_sat.stdout.strip()!r}, unsat={p_unsat.stdout.strip()!r}",
                "error_kind": None if ok else "probe_assertion_failed",
            }
            if use_cache:
                _PROBE_CACHE[cache_key] = dict(res)
            return res
        except (OSError, subprocess.SubprocessError) as exc:
            return {
                "ok": False,
                "probe": "probe_z3_sat_unsat",
                "backend": "cli",
                "sat_ok": False,
                "unsat_ok": False,
                "error": str(exc)[:240],
                "error_kind": "binary_execution_failed",
            }

    # Check Python z3-solver binding if CLI binary is absent
    try:
        import z3 as z3_py  # type: ignore[import-not-found]

        s1 = z3_py.Solver()
        x = z3_py.Int("x")
        s1.add(x > 0)
        sat_ok = str(s1.check()) == "sat"

        s2 = z3_py.Solver()
        s2.add(x > 0, x < 0)
        unsat_ok = str(s2.check()) == "unsat"
        ok = sat_ok and unsat_ok
        return {
            "ok": ok,
            "probe": "probe_z3_sat_unsat",
            "backend": "python",
            "sat_ok": sat_ok,
            "unsat_ok": unsat_ok,
            "error": None if ok else "Python z3-solver failed SAT/UNSAT check",
            "error_kind": None if ok else "probe_assertion_failed",
        }
    except Exception:
        return {
            "ok": False,
            "probe": "probe_z3_sat_unsat",
            "backend": None,
            "sat_ok": False,
            "unsat_ok": False,
            "error": "Neither z3 CLI binary nor Python z3-solver is available",
            "error_kind": "missing_binary",
        }


def probe_tlc_model_check(
    tlc_cmd: list[str] | None = None,
    *,
    timeout: float = 20.0,
    use_cache: bool = True,
) -> dict:
    """Run TLC on both a valid TLA+ spec (must pass) and an invalid spec (must fail)."""
    from .formal import resolve_tlc_command

    cmd = list(tlc_cmd) if tlc_cmd is not None else resolve_tlc_command()
    if not cmd:
        return {
            "ok": False,
            "probe": "probe_tlc_model_check",
            "valid_passed": False,
            "invalid_rejected": False,
            "error": "TLC command (tlc or java + tla2tools.jar) not found",
            "error_kind": "missing_binary",
        }

    jar_arg = next((a for a in cmd if a.endswith(".jar")), None)
    cache_key = ("tlc", tuple(cmd), _binary_fingerprint(cmd[0]), _binary_fingerprint(jar_arg))
    if use_cache and cache_key in _PROBE_CACHE:
        return dict(_PROBE_CACHE[cache_key])

    valid_tla = (
        "---- MODULE ValidProbe ----\n"
        "EXTENDS Integers\n"
        "VARIABLE x\n"
        "Init == x = 0\n"
        "Next == x' = IF x < 1 THEN x + 1 ELSE 0\n"
        "Inv == x >= 0\n"
        "====\n"
    )
    valid_cfg = "INIT Init\nNEXT Next\nINVARIANT Inv\n"
    invalid_tla = (
        "---- MODULE InvalidProbe ----\n"
        "EXTENDS Integers\n"
        "VARIABLE x\n"
        "Init == x = 0\n"
        "Next == x' = IF x < 2 THEN x + 1 ELSE 2\n"
        "Inv == x < 2\n"
        "====\n"
    )
    invalid_cfg = "INIT Init\nNEXT Next\nINVARIANT Inv\n"

    with tempfile.TemporaryDirectory(prefix="indraloom-tlc-probe-") as tmp:
        td = Path(tmp)
        (td / "ValidProbe.tla").write_text(valid_tla, encoding="utf-8")
        (td / "ValidProbe.cfg").write_text(valid_cfg, encoding="utf-8")
        (td / "InvalidProbe.tla").write_text(invalid_tla, encoding="utf-8")
        (td / "InvalidProbe.cfg").write_text(invalid_cfg, encoding="utf-8")
        try:
            p_ok = subprocess.run(
                [
                    *cmd,
                    "-workers",
                    "1",
                    "-cleanup",
                    "-metadir",
                    str(td / "m_ok"),
                    "-config",
                    str(td / "ValidProbe.cfg"),
                    str(td / "ValidProbe.tla"),
                ],
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            p_bad = subprocess.run(
                [
                    *cmd,
                    "-workers",
                    "1",
                    "-cleanup",
                    "-metadir",
                    str(td / "m_bad"),
                    "-config",
                    str(td / "InvalidProbe.cfg"),
                    str(td / "InvalidProbe.tla"),
                ],
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return {
                "ok": False,
                "probe": "probe_tlc_model_check",
                "valid_passed": False,
                "invalid_rejected": False,
                "error": str(exc)[:240],
                "error_kind": "binary_execution_failed",
            }
        valid_passed = p_ok.returncode == 0 and "Model checking completed. No error has been found." in (
            p_ok.stdout or ""
        )
        bad_text = (p_bad.stdout or "") + "\n" + (p_bad.stderr or "")
        invalid_rejected = p_bad.returncode != 0 and "Invariant Inv is violated" in bad_text
        ok = valid_passed and invalid_rejected
        res = {
            "ok": ok,
            "probe": "probe_tlc_model_check",
            "valid_passed": valid_passed,
            "invalid_rejected": invalid_rejected,
            "error": None
            if ok
            else f"TLC probe failed (valid_passed={valid_passed}, invalid_rejected={invalid_rejected})",
            "error_kind": None if ok else "probe_assertion_failed",
        }
        if use_cache:
            _PROBE_CACHE[cache_key] = dict(res)
        return res


def probe_lean_proof_check(
    lean_bin: str | None = None,
    *,
    timeout: float = 20.0,
    use_cache: bool = True,
) -> dict:
    """Compile a valid Lean 4 proof (must pass) and an invalid proof (must be rejected)."""
    exe = lean_bin or shutil.which("lean")
    if not exe:
        elan_home = os.environ.get("ELAN_HOME", "").strip()
        if elan_home:
            cand = Path(elan_home) / "bin" / "lean"
            if cand.is_file():
                exe = str(cand)
    if not exe:
        return {
            "ok": False,
            "probe": "probe_lean_proof_check",
            "valid_passed": False,
            "invalid_rejected": False,
            "error": "lean binary not found",
            "error_kind": "missing_binary",
        }

    cache_key = ("lean", _binary_fingerprint(exe))
    if use_cache and cache_key in _PROBE_CACHE:
        return dict(_PROBE_CACHE[cache_key])

    valid_src = "theorem indraloom_probe_ok (n : Nat) : n + 0 = n := Nat.add_zero n\n#print axioms indraloom_probe_ok\n"
    invalid_src = "theorem indraloom_probe_bad : 1 = 2 := rfl\n"

    try:
        p_ok = subprocess.run(
            [exe, "--stdin"],
            input=valid_src,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        p_bad = subprocess.run(
            [exe, "--stdin"],
            input=invalid_src,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {
            "ok": False,
            "probe": "probe_lean_proof_check",
            "valid_passed": False,
            "invalid_rejected": False,
            "error": str(exc)[:240],
            "error_kind": "binary_execution_failed",
        }
    valid_passed = p_ok.returncode == 0 and "indraloom_probe_ok" in (p_ok.stdout or "")
    invalid_rejected = p_bad.returncode != 0 and "type mismatch" in (p_bad.stdout + p_bad.stderr)
    ok = valid_passed and invalid_rejected
    res = {
        "ok": ok,
        "probe": "probe_lean_proof_check",
        "valid_passed": valid_passed,
        "invalid_rejected": invalid_rejected,
        "error": None
        if ok
        else f"Lean probe failed (valid_passed={valid_passed}, invalid_rejected={invalid_rejected})",
        "error_kind": None if ok else "probe_assertion_failed",
    }
    if use_cache:
        _PROBE_CACHE[cache_key] = dict(res)
    return res


def probe_node_parity(node_bin: str | None = None, *, timeout: float = 5.0) -> dict:
    """Verify Node.js executes JS and emits JSON on stdout."""
    exe = node_bin or shutil.which("node")
    if not exe:
        return {
            "ok": False,
            "probe": "probe_node_parity",
            "error": "node binary not found",
            "error_kind": "missing_binary",
        }
    try:
        proc = subprocess.run(
            [exe, "-e", "process.stdout.write(JSON.stringify({ok: true}))"],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        ok = proc.returncode == 0 and json.loads(proc.stdout or "{}").get("ok") is True
        return {
            "ok": ok,
            "probe": "probe_node_parity",
            "error": None if ok else (proc.stderr or proc.stdout or f"exit {proc.returncode}")[:240],
            "error_kind": None if ok else "probe_assertion_failed",
        }
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        return {
            "ok": False,
            "probe": "probe_node_parity",
            "error": str(exc)[:240],
            "error_kind": "binary_execution_failed",
        }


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
    """Inspect Python optional extras and external binaries (strictly read-only).

    When `deep=True`, executes real behavioral probes (positive + negative controls)
    for installed capabilities and includes the complete `capability_matrix`.
    """
    root = root.resolve()
    probe = deep if probe_versions is None else probe_versions
    installer = "uv" if shutil.which("uv") else "pip"
    required = _project_requirements(root)
    in_venv = sys.prefix != sys.base_prefix

    rows = []
    missing_for_project = []
    missing_optional = []
    auto_missing_for_project = False
    deep_probes: dict[str, dict] = {}
    deferred_probes: dict[str, tuple] = {}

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
        probe_info: dict | None = None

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
                        probe_info = probe_browser_operational()
                        if probe_info["ok"]:
                            state = "OPERATIONAL"
                        else:
                            state = "BROKEN"
                            missing_parts.append(f"probe:{probe_info['error']}")
                            install_cmds.append(probe_info["remediation"])
                        deep_probes[cid] = probe_info
                    else:
                        state = "EXECUTABLE"
                elif mod_ok or browser_ok:
                    state = "INSTALLED"
            elif mod_ok:
                if deep and cid == "property":
                    deferred_probes[cid] = (probe_property_hypothesis, ())
                    state = "EXECUTABLE"
                elif deep and cid == "visual":
                    deferred_probes[cid] = (probe_visual_pillow, ())
                    state = "EXECUTABLE"
                else:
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
                    if deep:
                        deferred_probes[cid] = (probe_tlc_model_check, (tlc_cmd,))
                else:
                    missing_parts.append("binary:tlc_or_tla2tools.jar")
                    install_cmds.append(spec["manual_hint"])
            else:
                if cid == "formal-lean":
                    found = resolve_lean_tool()
                elif cid == "formal-z3":
                    found = resolve_z3_executable()
                else:
                    found = shutil.which(spec["binary"])
                if not found and "alt_binary" in spec:
                    found = shutil.which(spec["alt_binary"])
                location = found
                available = found is not None
                if available and found is not None:
                    if cid == "formal-lean":
                        lake_bin = resolve_lean_tool("lake")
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
                                if deep:
                                    deferred_probes[cid] = (probe_lean_proof_check, (found,))
                        else:
                            state = "EXECUTABLE"
                    elif probe:
                        v_ok, detected_version = _probe_binary_version([found, "--version"])
                        if v_ok:
                            state = "EXECUTABLE"
                            if deep and cid == "formal-z3":
                                deferred_probes[cid] = (probe_z3_sat_unsat, (found,))
                            elif deep and cid == "parity":
                                deferred_probes[cid] = (probe_node_parity, (found,))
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
                version_matches = detected_version.startswith(f"lean={pinned_version},")
            else:
                version_matches = detected_version == pinned_version

        row = {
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
        if probe_info is not None:
            row["probe"] = probe_info
        rows.append(row)

    # Execute deferred deep behavioral probes in parallel for fast total wall time
    if deep:
        deferred_probes["mutation"] = (probe_mutation_kill, ())
        with ThreadPoolExecutor(max_workers=min(6, max(1, len(deferred_probes)))) as pool:
            futures = {cid: pool.submit(fn, *args) for cid, (fn, args) in deferred_probes.items()}
            for cid, fut in futures.items():
                try:
                    res = fut.result()
                except Exception as exc:
                    res = {
                        "ok": False,
                        "probe": cid,
                        "error": str(exc)[:240],
                        "error_kind": "probe_exception",
                    }
                deep_probes[cid] = res

        row_map = {r["id"]: r for r in rows}
        for cid, res in deep_probes.items():
            if cid not in row_map or cid == "browser":
                continue
            r = row_map[cid]
            r["probe"] = res
            if res.get("ok"):
                r["state"] = "OPERATIONAL"
            else:
                r["state"] = "BROKEN"
                r["available"] = False
                err_msg = res.get("error") or "executable probe failed"
                if f"probe:{err_msg}" not in r["missing"]:
                    r["missing"].append(f"probe:{err_msg}")

    for r in rows:
        if not r["available"]:
            if r["required_by_project"]:
                missing_for_project.append(r["id"])
                if r["auto_installable"]:
                    auto_missing_for_project = True
            else:
                missing_optional.append(r["id"])

    recommended = "indraloom setup --for-project --apply" if auto_missing_for_project else None
    result = {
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
    if deep:
        result["probes"] = deep_probes
        result["capability_matrix"] = capability_matrix()
        result["standard_install"] = {
            "full": "indraloom setup --full --apply",
            "minimal": "indraloom setup --minimal",
        }
    return result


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
    profile: str | None = None,
    offline: bool | None = None,
    cache_dir: Path | None = None,
    resume: bool = True,
    tools_dir: Path | None = None,
    state_path: Path | None = None,
) -> dict:
    """Plan or execute installation of missing Indraloom dependencies.

    Full is the default unless a narrower target selector was provided.
    """
    from .setup import DEFAULT_PROFILE, _is_offline, run_setup

    targeted = bool(targets or for_project or all_python)
    if profile and targeted:
        raise ValueError("Use either a setup profile or a target selector, not both")
    if not targeted:
        return run_setup(
            root,
            profile=profile or DEFAULT_PROFILE,
            apply=apply,
            offline=offline,
            cache_dir=cache_dir,
            resume=resume,
            tools_dir=tools_dir,
            state_path=state_path,
            force_chromium=force_chromium,
            timeout=timeout,
        )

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
        argv = [sys.executable, "-I", "-m", "playwright", "install", "chromium"]
        if force_chromium:
            argv.append("--force")
        planned_steps.append(argv)

    blocked = (_is_offline(offline) and bool(planned_steps)) or (
        bool(extras_needed) and not before["in_virtualenv"]
    )
    if not apply or blocked:
        status = (
            "pass"
            if not planned_steps and not manual_required
            else "inconclusive"
            if manual_required and not planned_steps
            else "planned"
        )
        return {
            "applied": False,
            "status": "blocked" if blocked else status,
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
            with tempfile.TemporaryDirectory(prefix="indraloom-install-") as cwd:
                proc = subprocess.run(argv, cwd=cwd, capture_output=True, text=True, timeout=timeout)
            ok = proc.returncode == 0
            executed.append(
                {
                    "argv": argv,
                    "command": _format_cmd(argv),
                    "code": proc.returncode,
                    "ok": ok,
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

    clear_probe_cache()
    after = doctor(root, deep=not failed_step and not manual_required)
    if failed_step:
        status = "fail"
    elif manual_required or any(
        not {c["id"]: c for c in after["capabilities"]}[cid]["available"] for cid in selected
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
