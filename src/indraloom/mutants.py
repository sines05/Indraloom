"""First-order Python mutations in fresh, explicitly populated worktrees."""

import io
import re
import tempfile
import tokenize
from pathlib import Path

from .config import strings
from .process import execute


_REPLACE = {
    "<": "<=",
    "<=": "<",
    ">": ">=",
    ">=": ">",
    "==": "!=",
    "!=": "==",
    "True": "False",
    "False": "True",
    "and": "or",
    "or": "and",
}
_FIXTURES = {".py", ".txt", ".json", ".csv"}


def _safe(path):
    return (
        bool(path.parts)
        and not path.anchor
        and not any(
            part.startswith(".")
            or part in {"__pycache__", "venv", "node_modules"}
            or re.search(r"secret|credential|password|private[_-]?key|api[_-]?key|token", part, re.I)
            for part in path.parts
        )
    )


def validate(check):
    strings(check.get("argv"), "argv")
    include = strings(check.get("include"), "include", allow_empty=True)
    source = check.get("source")
    if not isinstance(source, str) or Path(source).suffix != ".py":
        raise ValueError("source: expected a Python .py file")
    for name in [source, *include]:
        if not _safe(Path(name)):
            raise ValueError(f"unsafe mutation input: {name}")
    if not isinstance(check.get("fingerprint"), str) or not check["fingerprint"].strip():
        raise ValueError("fingerprint: expected a nonblank literal")
    limit = check.get("limit", 20)
    if type(limit) is not int or limit < 1:
        raise ValueError("limit: expected a positive integer")


def _snapshot(root, source, include):
    files = {}

    def collect(path, explicit):
        full = root / path
        if full.is_symlink():
            raise ValueError(f"symlink not allowed: {path}")
        if full.is_dir() and path != source:
            for child in full.iterdir():
                relative = child.relative_to(root)
                if _safe(relative):
                    collect(relative, False)
        elif explicit or path.suffix == ".py":
            if not full.is_file() or path.suffix not in _FIXTURES:
                raise ValueError(f"missing or unsupported input: {path}")
            files[path] = full.read_bytes()

    for path in [source, *map(Path, include)]:
        if any((root / parent).is_symlink() for parent in path.parents if parent.parts):
            raise ValueError(f"symlink not allowed: {path}")
        collect(path, True)
    return files


def _sites(text):
    offsets = [0]
    for line in io.StringIO(text):
        offsets.append(offsets[-1] + len(line))
    for token in tokenize.generate_tokens(io.StringIO(text).readline):
        old = token.string
        new = _REPLACE.get(old) if token.type in (tokenize.NAME, tokenize.OP) else None
        if token.type == tokenize.NUMBER and old.isdecimal():
            new = str(int(old) + 1)
        if new is not None:
            line, column = token.start
            yield offsets[line - 1] + column, dict(line=line, column=column, before=old, after=new)


def _run(check, files, out):
    out.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="indraloom-") as tmp:
        work = Path(tmp)
        for path, data in files.items():
            target = work / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        result = execute(check["argv"], work, out, check.get("timeout", 60), env={"PYTHONPATH": tmp})
    streams = result.pop("stdout"), result.pop("stderr")
    matched = any(check["fingerprint"] in stream for stream in streams)
    code = result["code"]
    outcome = "error"
    if not (result["error"] or result["timed_out"] or result["truncated"]):
        if code == 0 and not matched:
            outcome = "survived"
        elif code is not None and 1 <= code <= 255 and matched:
            outcome = "killed"
    return dict(result, matched=matched, outcome=outcome)


def mutate(check: dict, root: Path, out: Path) -> dict:
    rows = []
    details = dict(mutants=rows)

    def report(status, summary):
        return dict(status=status, count=len(rows), summary=summary, details=details)

    try:
        validate(check)
        source = Path(check["source"])
        files = _snapshot(root, source, check["include"])
        raw = files[source]
        compile(raw, str(source), "exec")
        encoding, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)
        text = raw.decode(encoding)
        sites = list(_sites(text))
        details["available"] = len(sites)
        if not sites:
            return report("inconclusive", "no mutation sites")
        baseline = _run(check, files, out / "baseline")
        details["baseline"] = baseline
        if baseline.pop("outcome") != "survived":
            return report("inconclusive", "baseline failed or contained fingerprint")
        for offset, site in sites[: check.get("limit", 20)]:
            mutant = text[:offset] + site["after"] + text[offset + len(site["before"]) :]
            files[source] = mutant.encode(encoding)
            run = _run(check, files, out / f"mutant-{len(rows) + 1}")
            rows.append(dict(site, **run))
    except (ValueError, OSError, SyntaxError, tokenize.TokenError) as exc:
        return report("inconclusive", str(exc))

    outcomes = [row["outcome"] for row in rows]
    killed, survived, errors = (outcomes.count(k) for k in ("killed", "survived", "error"))
    details.update(killed=killed, survived=survived, errors=errors)
    status = "fail" if survived else "inconclusive" if errors else "pass"
    return report(status, f"{killed} killed, {survived} survived, {errors} errors")
