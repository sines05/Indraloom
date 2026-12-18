"""Bounded source hints for possible invariants, not approval or verification evidence."""

from __future__ import annotations

import ast
from bisect import bisect_right
from collections import Counter, defaultdict
from dataclasses import dataclass
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import tokenize

from .impact import JS_EXTENSIONS

_MAX_ENTRIES = 2000
_MAX_FILE_BYTES = 128 * 1024
_MAX_READ_BYTES = 4 * 1024 * 1024
_MAX_HISTORY_FILES = 24
_MAX_SIGNALS = 20
_SKIP = frozenset(
    {"build", "dist", "generated", "node_modules", "target", "vendor", "vendored", "venv", "__pycache__"}
)
_SOURCE = frozenset({".py", ".sql", ".json", *JS_EXTENSIONS})
_MARKER = re.compile(r"(?:@invariant\b|invariant\s*:)", re.IGNORECASE)
_GENERATED = re.compile(
    r"(?:\bauto[ -]?generated\b|@generated\b|\bcode generated\b|\bdo not edit\b)", re.IGNORECASE
)
_JSON_STRING = re.compile(r'"(?:\\.|[^"\\])*"')
_SCHEMA_CONSTRAINTS = frozenset(
    {
        "required",
        "enum",
        "const",
        "pattern",
        "minimum",
        "maximum",
        "exclusiveMinimum",
        "exclusiveMaximum",
        "multipleOf",
        "minLength",
        "maxLength",
        "minItems",
        "maxItems",
        "uniqueItems",
        "minProperties",
        "maxProperties",
        "additionalProperties",
        "dependentRequired",
    }
)
_SQL_TOKEN = re.compile(r"--[^\n]*|/\*[\s\S]*?\*/|'(?:''|[^'])*'|\"(?:\"\"|[^\"])*\"|\w+|[^\s]")
_SQL_CONSTRAINT = re.compile(
    r"(?:CHECK\s*\(|NOT\s+NULL\b|UNIQUE\b|PRIMARY\s+KEY\b|FOREIGN\s+KEY\b|REFERENCES\b)",
    re.IGNORECASE,
)
_JS_TOKEN = re.compile(r"//[^\n]*|/\*[\s\S]*?\*/|(['\"`])(?:\\[\s\S]|(?!\1)[^\\])*\1")
_JS_GUARD = re.compile(r"(?m)^\s*(if\s*\([^\n]+\)\s*\{?\s*throw\b)")
_JS_ASSERT = re.compile(r"(?m)^\s*((?:console\.)?assert\s*\([^\n]+)")

# Sort explicit markers and cross-action signals ahead of broader validation hints.
_GUIDANCE = {
    "marker": (("property", "boundary"), "Which input or action sequence would make this stated rule false?"),
    "shared_write": (
        ("stateful", "concurrency", "fault_injection"),
        "Which order, interleaving, or partial failure across these actions could leave shared state inconsistent?",
    ),
    "schema_constraint": (
        ("negative", "boundary", "integration"),
        "Which invalid or boundary value could enter through another writer or bypass this constraint?",
    ),
    "guard": (
        ("negative", "boundary"),
        "Which input or prior state should be rejected, and could it instead proceed or leave a side effect?",
    ),
    "assertion": (
        ("property", "boundary", "mutation"),
        "Which generated or boundary input would falsify this assertion, and would its verifier notice?",
    ),
}
_PRIORITY = {kind: i for i, kind in enumerate(_GUIDANCE)}


@dataclass(frozen=True)
class _Finding:
    kind: str
    line: int
    key: str  # Internal comparison only; source text and values never enter the result.
    related: tuple[int, ...] = ()


def _source_path(rel: str) -> bool:
    p = PurePosixPath(rel)
    return (
        len(rel) <= 240
        and rel.isprintable()
        and not any(c in rel for c in "\\:")
        and p.as_posix() == rel
        and not p.is_absolute()
        and all(
            not part.startswith(".") and not part.endswith(".egg-info") and part not in _SKIP
            for part in p.parts
        )
        and p.suffix in _SOURCE
        and not p.name.endswith((".generated.py", ".generated.ts", ".generated.js", ".min.js", ".lock.json"))
        and p.name not in {"package-lock.json", "composer.lock.json"}
    )


def _paths(root: Path) -> dict[str, Path]:
    pending = [root]
    paths = {}
    remaining = _MAX_ENTRIES
    while pending and remaining:
        directory = pending.pop()
        try:
            with os.scandir(directory) as scan:
                entries = []
                for entry in scan:
                    if remaining == 0:
                        # Do not select a filesystem-order-dependent subset of this directory.
                        return paths
                    remaining -= 1
                    if (
                        not entry.name.startswith(".")
                        and entry.name not in _SKIP
                        and not entry.name.endswith(".egg-info")
                    ):
                        entries.append(entry)
            for entry in sorted(entries, key=lambda item: item.name, reverse=True):
                path = Path(entry.path)
                if entry.is_dir(follow_symlinks=False):
                    pending.append(path)
                elif entry.is_file(follow_symlinks=False):
                    rel = path.relative_to(root).as_posix()
                    if _source_path(rel):
                        paths[rel] = path
        except OSError:
            continue
    return paths


def _git(root: Path, *args: str, data: bytes = b"") -> bytes | None:
    try:
        result = subprocess.run(
            ["git", "--no-optional-locks", "--no-replace-objects", *args],
            cwd=root,
            input=data,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=2,
            env={**os.environ, "GIT_NO_LAZY_FETCH": "1"},
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return result.stdout if result.returncode == 0 else None


def _git_revision(root: Path, ref: object) -> str | None:
    if not isinstance(ref, str) or not ref or len(ref) > 240 or not ref.isprintable():
        return None
    raw = _git(root, "rev-parse", "--verify", "--end-of-options", ref + "^{commit}")
    if raw and re.fullmatch(rb"(?:[0-9a-f]{40}|[0-9a-f]{64})\n?", raw):
        return raw.strip().decode("ascii")
    return None


def _git_sources(root: Path, rev: str, paths: list[str], budget: int) -> dict[str, bytes]:
    """Read bounded regular blob contents by object ID, without access to worktree paths."""
    if not paths or not budget:
        return {}
    queries = b"".join(os.fsencode(f"{rev}:{path}") + b"\n" for path in paths)
    sizes = _git(root, "cat-file", "--batch-check", data=queries)
    if not sizes:
        return {}
    selected = []
    for rel, row in zip(paths, sizes.splitlines()):
        match = re.fullmatch(rb"([0-9a-f]{40}|[0-9a-f]{64}) blob ([0-9]{1,10})", row)
        if match:
            oid, size_str = match.groups()
            size = int(size_str)
            if size <= min(_MAX_FILE_BYTES, budget):
                selected.append((rel, oid, size))
                budget -= size
    if not selected:
        return {}
    blobs = _git(root, "cat-file", "--batch", data=b"".join(oid + b"\n" for _, oid, _ in selected))
    if not blobs:
        return {}
    pos = 0
    out = {}
    for rel, oid, size in selected:
        header = oid + b" blob " + str(size).encode() + b"\n"
        if not blobs.startswith(header, pos):
            return {}
        start = pos + len(header)
        out[rel] = blobs[start : start + size]
        pos = start + size + 1
    return out


def _read(root: Path, path: Path, budget: int) -> tuple[bytes, int] | None:
    size_limit = min(budget, _MAX_FILE_BYTES)
    try:
        if path.resolve() != path or not path.is_relative_to(root) or path.stat().st_size > size_limit:
            return None
        # Never follow the final link or block on a substituted special file.
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > size_limit:
                return None
            data = stream.read(size_limit + 1)
        if len(data) <= size_limit:
            return data, info.st_mode & 0o777
    except (OSError, RuntimeError):
        pass
    return None


def _python(text: str) -> list[_Finding] | None:
    found = []
    try:
        for token in tokenize.generate_tokens(io.StringIO(text).readline):
            if token.type == tokenize.COMMENT and _MARKER.search(token.string):
                found.append(_Finding("marker", token.start[0], token.string))
    except (tokenize.TokenError, SyntaxError):
        pass
    try:
        tree = ast.parse(text)
    except (SyntaxError, RecursionError, ValueError):
        return None
    for node in ast.walk(tree):
        if isinstance(node, ast.Assert):
            kind = "assertion"
        elif isinstance(node, ast.If) and any(
            isinstance(stmt, ast.Raise)
            or (
                isinstance(stmt, ast.Return)
                and (
                    stmt.value is None
                    or isinstance(stmt.value, ast.Constant)
                    and (stmt.value.value is None or stmt.value.value is False)
                )
            )
            for stmt in node.body
        ):
            kind = "guard"
        else:
            if isinstance(node, ast.ClassDef):
                found.extend(_shared_writes(node))
            continue
        try:
            found.append(_Finding(kind, node.lineno, ast.dump(node.test)))
        except RecursionError:
            return None
    return found


def _shared_writes(cls: ast.ClassDef) -> list[_Finding]:
    writes: dict[tuple[bool, str], list[tuple[str, int]]] = defaultdict(list)
    for method in cls.body:
        if not isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef)) or any(
            isinstance(decorator, ast.Name) and decorator.id == "staticmethod"
            for decorator in method.decorator_list
        ):
            continue
        args = method.args.posonlyargs + method.args.args
        if not args or method.name == "__init__":
            continue
        receiver = args[0].arg
        is_class_method = any(
            isinstance(decorator, ast.Name) and decorator.id == "classmethod"
            for decorator in method.decorator_list
        )
        attrs: dict[str, int] = {}
        pending = list(reversed(method.body))
        while pending:
            node = pending.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                continue
            if (
                isinstance(node, ast.Attribute)
                and isinstance(node.ctx, (ast.Store, ast.Del))
                and (isinstance(node.value, ast.Name) and node.value.id == receiver)
            ):
                attrs.setdefault(node.attr, node.lineno)
            pending.extend(reversed(list(ast.iter_child_nodes(node))))
        for attr, line in attrs.items():
            writes[is_class_method, attr].append((method.name, line))
    out = []
    for (is_class_method, attr), sites in writes.items():
        if len({method for method, _ in sites}) >= 2:
            line, *other = sorted({line for _, line in sites})
            methods = sorted({method for method, _ in sites})
            out.append(
                _Finding(
                    "shared_write", line, repr((cls.name, is_class_method, attr, methods)), tuple(other[:4])
                )
            )
    return out


def _blank(match: re.Match[str]) -> str:
    return re.sub(r"[^\n]", " ", match.group())


def _line_starts(text: str) -> list[int]:
    return [0, *(match.end() for match in re.finditer("\n", text))]


def _javascript(text: str) -> list[_Finding]:
    starts = _line_starts(text)
    found = [
        _Finding("marker", bisect_right(starts, match.start()), match.group())
        for match in _JS_TOKEN.finditer(text)
        if match.group().startswith(("//", "/*")) and _MARKER.search(match.group())
    ]
    code = _JS_TOKEN.sub(_blank, text)
    for kind, pattern in (("guard", _JS_GUARD), ("assertion", _JS_ASSERT)):
        found.extend(
            _Finding(kind, bisect_right(starts, match.start(1)), match.group(1).strip())
            for match in pattern.finditer(code)
        )
    return found


def _sql(text: str) -> list[_Finding]:
    found = []
    heading: list[str] = []
    ddl = False
    last = 0
    line = 1
    for token in _SQL_TOKEN.finditer(text):
        raw = token.group()
        start = token.start()
        line += text.count("\n", last, start)
        last = token.end()
        if raw.startswith(("--", "/*")):
            if _MARKER.search(raw):
                found.append(_Finding("marker", line, raw))
        elif raw == ";":
            ddl = False
            heading.clear()
        elif len(heading) < 2:
            heading.append(raw.upper())
            ddl = heading in (["CREATE", "TABLE"], ["ALTER", "TABLE"])
        elif ddl:
            sample = text[start : start + 128]
            if _SQL_CONSTRAINT.match(sample):
                found.append(_Finding("schema_constraint", line, sample.splitlines()[0].strip()))
        line += raw.count("\n")
    return found


def _json_schema(text: str, path: str) -> list[_Finding] | None:
    try:
        obj = json.loads(text)
    except (RecursionError, ValueError):
        return None
    if not isinstance(obj, dict) or not (
        isinstance(obj.get("$schema"), str)
        or path.endswith(".schema.json")
        or (
            any(part in {"schema", "schemas"} for part in PurePosixPath(path).parts[:-1])
            and any(key in obj for key in ("type", "properties", "allOf", "oneOf", "anyOf", "required"))
        )
    ):
        return []
    decoder = json.JSONDecoder()
    starts = _line_starts(text)
    found = []
    for match in _JSON_STRING.finditer(text):
        key = match[0][1:-1]
        if key not in _SCHEMA_CONSTRAINTS:
            continue
        start = match.end()
        while text[start].isspace():
            start += 1
        if text[start] != ":":
            continue
        start += 1
        while text[start].isspace():
            start += 1
        try:
            value, _ = decoder.raw_decode(text, start)
        except (RecursionError, ValueError):
            continue
        found.append(_Finding("schema_constraint", bisect_right(starts, match.start()), repr((key, value))))
    return found


def _findings(path: str, raw: bytes) -> list[_Finding] | None:
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return None
    if any(ch < " " and ch not in "\r\n\t\f" for ch in text) or _GENERATED.search(
        "\n".join(text.splitlines()[:8])
    ):
        return None
    suffix = PurePosixPath(path).suffix
    if suffix == ".py":
        return _python(text)
    if suffix == ".sql":
        return _sql(text)
    if suffix == ".json":
        return _json_schema(text, path)
    return _javascript(text)


def _rows(path: str, current: list[_Finding], past: list[_Finding] | None) -> list[dict]:
    def occurrences(findings: list[_Finding]) -> Counter:
        return Counter((item.kind, item.key) for item in findings)

    out = []
    for change, items, other in (("current", current, past), ("removed", past, current)):
        if items is None:
            continue
        remaining = occurrences(other or [])
        order: Counter = Counter()
        for item in sorted(items, key=lambda item: (item.line, _PRIORITY[item.kind])):
            order[item.kind] += 1
            sig = (item.kind, item.key)
            if remaining[sig]:
                remaining[sig] -= 1
                continue
            methods, question = _GUIDANCE[item.kind]
            if change == "removed":
                methods = ("regression", *methods)
                question = (
                    "If this earlier constraint no longer applies here, what counterexample can now pass? "
                    + question
                )
            digest = hashlib.sha256(f"{path}:{change}:{item.kind}:{order[item.kind]}".encode()).hexdigest()[
                :16
            ]
            out.append(
                {
                    "id": f"inv-{digest}",
                    "kind": item.kind,
                    "change": change,
                    "path": path,
                    "line": item.line,
                    "related_locations": [{"path": path, "line": line} for line in item.related],
                    "suggested_methods": list(methods),
                    "counterexample_question": question,
                }
            )
    return out


def discovery_hint(task_id: str, candidates: list[dict]) -> dict:
    """Keep handoff and verification guidance small; scan exposes the full candidate list."""
    return {
        "candidate_count": len(candidates),
        "first_candidate": candidates[0],
        "inspect": f"indraloom invariants scan --task-id {task_id}",
        "action": "Challenge these hypotheses; passing checks do not establish unregistered rules.",
    }


def invariant_signals(root: Path, task: dict) -> list[dict]:
    """Suggest constraints from bounded current files and verifiable Git baseline content."""
    root = root.resolve()
    baseline = task.get("baseline_inputs")
    if not isinstance(baseline, dict):
        return []
    paths = _paths(root)
    budget = _MAX_READ_BYTES
    changed: dict[str, bytes] = {}
    for rel, path in sorted(paths.items()):
        if budget <= 0:
            break
        read = _read(root, path, budget)
        if read is None:
            continue
        data, mode = read
        budget -= len(data)
        if baseline.get(rel) != f"{mode}:{hashlib.sha256(data).hexdigest()}":
            changed[rel] = data
    has_git = (root / ".git").exists()
    if has_git and changed:
        ignored = _git(
            root, "check-ignore", "-z", "--stdin", data=b"".join(os.fsencode(rel) + b"\0" for rel in changed)
        )
        if ignored:
            for raw in ignored.split(b"\0"):
                changed.pop(os.fsdecode(raw), None)
    history = {}
    rev = _git_revision(root, task.get("baseline_head")) if has_git else None
    if rev:
        # A digest match is required because the task may have started with local edits.
        # Do not treat unreadable files or excluded directories as deletions.
        deleted = []
        for rel in sorted(baseline)[:_MAX_ENTRIES]:
            if not _source_path(rel) or rel in paths:
                continue
            path = root / rel
            try:
                if path.resolve() == path and not path.exists():
                    deleted.append(rel)
            except (OSError, RuntimeError):
                continue
        old_paths = [rel for rel in sorted(changed) if rel in baseline] + deleted
        history = _git_sources(root, rev, old_paths[:_MAX_HISTORY_FILES], budget)
    out = []
    for rel in sorted(changed.keys() | history.keys()):
        current = _findings(rel, changed[rel]) if rel in changed else []
        if current is None:  # Excluded or unparseable content is not evidence of removal.
            continue
        past = None
        snapshot = baseline.get(rel)
        if rel in history and isinstance(snapshot, str):
            digest = hashlib.sha256(history[rel]).hexdigest()
            if re.fullmatch(rf"[0-9]{{1,3}}:{digest}", snapshot):
                past = _findings(rel, history[rel])
        out.extend(_rows(rel, current, past))
    out.sort(key=lambda row: (_PRIORITY[row["kind"]], row["change"] != "removed", row["path"], row["line"]))
    return out[:_MAX_SIGNALS]
