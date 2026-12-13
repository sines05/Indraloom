"""Run trusted project commands and keep bounded evidence for every invocation."""

import math
import os
from pathlib import Path
import shlex
import shutil
import signal
import subprocess
import tempfile
import threading
import time


LOG_LIMIT = 1024 * 1024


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
    result = dict(code=None, stdout="", stderr="", timed_out=False, error=None, truncated=False)
    buffers = {"stdout": bytearray(), "stderr": bytearray()}
    try:
        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
            raise ValueError("argv must be a nonempty list of strings")
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("timeout must be finite and positive")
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
                    env={**os.environ, **(env or {})},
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
        for name, buf in buffers.items():
            result["truncated"] |= len(buf) > LOG_LIMIT
            raw = buf[:LOG_LIMIT]
            text = raw.decode("utf-8", errors="replace")
            if redact_sentinels:
                from .assurance.trace import redact_text

                text = redact_text(text, sentinels=redact_sentinels)
                raw = text.encode("utf-8")
            (logs / f"{name}.log").write_bytes(raw)
            result[name] = text
    except (OSError, TypeError, ValueError, OverflowError) as exc:
        result["error"] = str(exc)
    return result
