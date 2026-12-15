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
    "pnpm-lock.yaml",
    "yarn.lock",
    "Cargo.lock",
    "go.sum",
)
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
) -> dict:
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
        launch_env = {**os.environ, **(env or {})}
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
