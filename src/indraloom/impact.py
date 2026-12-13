"""Static, conservative impact hints for Python and JS/TS repositories."""

import ast
from collections import defaultdict, deque
import os
from pathlib import Path, PurePosixPath
import re


_SKIP = {
    "__pycache__",
    "build",
    "dist",
    "env",
    "node_modules",
    "site-packages",
    "third_party",
    "third-party",
    "vendor",
    "vendored",
    "venv",
    "__pypackages__",
}

JS_EXTENSIONS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")
_JS_IMPORT = re.compile(
    r"""(?:^|[;\n])\s*(?:import|export)\s+(?:[^'"\n;]*?\bfrom\s+)?['"]([^'"\n]+)['"]|\brequire\s*\(\s*['"]([^'"\n]+)['"]\s*\)"""
)
_JS_DYNAMIC = re.compile(r"\b(?:import\s*\(|require\s*\(\s*[^'\"`\s)])")
_JS_REGEX_PREFIX_KW = frozenset(
    {"return", "case", "throw", "typeof", "void", "delete", "in", "of", "new", "yield", "await", "else"}
)


def _strip_js_comments(text: str) -> str:
    """Strip JS/TS line & block comments while preserving strings, templates, and regex literals."""
    out: list[str] = []
    n = len(text)
    i = 0
    expect_regex = True
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch in ("'", '"', "`"):
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                c = text[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    out.append(text[i + 1])
                    i += 2
                    continue
                i += 1
                if c == quote:
                    break
            expect_regex = False
        elif ch == "/" and nxt == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            out.append(" ")
        elif ch == "/" and nxt == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i += 2 if i + 1 < n else 0
            out.append(" ")
        elif ch == "/" and expect_regex:
            out.append(ch)
            i += 1
            in_class = False
            while i < n:
                c = text[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    out.append(text[i + 1])
                    i += 2
                    continue
                if c == "[":
                    in_class = True
                elif c == "]":
                    in_class = False
                elif c == "/" and not in_class:
                    i += 1
                    while i < n and text[i].isalpha():
                        out.append(text[i])
                        i += 1
                    break
                elif c in ("\n", "\r"):
                    i += 1
                    break
                i += 1
            expect_regex = False
        elif ch.isspace():
            out.append(ch)
            i += 1
        elif ch.isalpha() or ch in ("_", "$"):
            start = i
            while i < n and (text[i].isalnum() or text[i] in ("_", "$")):
                i += 1
            word = text[start:i]
            out.append(word)
            expect_regex = word in _JS_REGEX_PREFIX_KW
        elif ch.isdigit():
            while i < n and (text[i].isalnum() or text[i] in (".", "_")):
                out.append(text[i])
                i += 1
            expect_regex = False
        else:
            out.append(ch)
            if ch in (")", "]", "}"):
                expect_regex = False
            else:
                expect_regex = True
            i += 1
    return "".join(out)


def _sources(root, warnings):
    pending = [root]
    while pending:
        directory = pending.pop()
        try:
            with os.scandir(directory) as entries:
                for entry in entries:
                    if entry.name.startswith(".") or entry.name in _SKIP or entry.is_symlink():
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        pending.append(Path(entry.path))
                    elif entry.is_file(follow_symlinks=False) and (
                        entry.name.endswith(".py") or entry.name.endswith(JS_EXTENSIONS)
                    ):
                        yield Path(entry.path).relative_to(root).as_posix()
        except OSError:
            warnings.add(f"Cannot scan {directory.relative_to(root)}")


def _names(path):
    parts = PurePosixPath(path).with_suffix("").parts
    if parts[-1] == "__init__":
        parts = parts[:-1]
    if parts and all(part.isidentifier() for part in parts):
        yield parts
        if parts[0] == "src" and len(parts) > 1:
            yield parts[1:]


def _imports(tree, package, path, warnings):
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield tuple(alias.name.split("."))
        elif isinstance(node, ast.ImportFrom):
            base = ()
            if node.level:
                if node.level > len(package):
                    warnings.add(f"Unresolved relative import: {path}:{node.lineno}")
                    continue
                base = package[: len(package) + 1 - node.level]
            if node.module:
                base += tuple(node.module.split("."))
            yield base
            for alias in node.names:
                if alias.name != "*":
                    yield base + (alias.name,)
                else:
                    warnings.add(f"Wildcard import: {path}:{node.lineno}")
        elif isinstance(node, ast.Call):
            func = node.func
            name = getattr(func, "id", None) or getattr(func, "attr", None)
            if name in {"__import__", "import_module", "exec", "eval"}:
                warnings.add(f"Possible dynamic import: {path}:{node.lineno}")


def _resolve_js(source: str, specifier: str, js_set: set[str]) -> str | None:
    if not specifier.startswith("."):
        return None
    base = (PurePosixPath(source).parent / specifier).as_posix()
    # Normalize '..' cleanly
    parts: list[str] = []
    for part in PurePosixPath(base).parts:
        if part in ("", "."):
            continue
        if part == "..":
            if not parts:
                return None
            parts.pop()
        else:
            parts.append(part)
    norm = "/".join(parts)
    if norm in js_set:
        return norm
    stem = PurePosixPath(norm)
    for ext in JS_EXTENSIONS:
        candidate = norm + ext
        if candidate in js_set:
            return candidate
        if stem.suffix in (".js", ".jsx", ".mjs", ".cjs"):
            alt = stem.with_suffix(ext).as_posix()
            if alt in js_set:
                return alt
    for ext in JS_EXTENSIONS:
        candidate = f"{norm}/index{ext}" if norm else f"index{ext}"
        if candidate in js_set:
            return candidate
    return None


def impact(root: Path, changed: list[str]) -> dict:
    """Return reverse import reachability for Python and JS/TS. Never load project modules."""
    warnings = set()
    sources = sorted(_sources(root, warnings))
    py_sources = [p for p in sources if p.endswith(".py")]
    js_sources = [p for p in sources if p.endswith(JS_EXTENSIONS)]
    js_set = set(js_sources)

    modules = defaultdict(set)
    for path in py_sources:
        for name in _names(path):
            modules[name].add(path)
            if len(modules[name]) > 1:
                warnings.add(f"Ambiguous module: {'.'.join(name)}")

    changed = sorted(set(changed))
    indexed = {path for paths in modules.values() for path in paths} | js_set
    for path in changed:
        if path not in indexed:
            warnings.add(f"Cannot map change: {path}")

    importers = defaultdict(set)
    for path in py_sources:
        try:
            tree = ast.parse((root / path).read_text(encoding="utf-8-sig"), filename=path)
        except (OSError, SyntaxError, ValueError, RecursionError):
            warnings.add(f"Cannot parse source: {path}")
            continue
        name = next(_names(path), ())
        package = name if PurePosixPath(path).name == "__init__.py" else name[:-1]
        for target in _imports(tree, package, path, warnings):
            # Importing a submodule also executes each parent package initializer.
            for depth in range(1, len(target) + 1):
                for dependency in modules.get(target[:depth], ()):
                    if dependency != path:
                        importers[dependency].add(path)

    for path in js_sources:
        try:
            raw_text = (root / path).read_text(encoding="utf-8-sig")
        except (OSError, ValueError):
            warnings.add(f"Cannot parse source: {path}")
            continue
        text = _strip_js_comments(raw_text)
        if _JS_DYNAMIC.search(text):
            warnings.add(f"Possible dynamic import: {path}")
        for match in _JS_IMPORT.finditer(text):
            spec = match.group(1) or match.group(2)
            if spec and spec.startswith("."):
                target = _resolve_js(path, spec, js_set)
                if target is None:
                    warnings.add(f"Unresolved relative import: {path} -> {spec}")
                elif target != path:
                    importers[target].add(path)

    reasons = {path: ["changed"] for path in changed}
    queue = deque(changed)
    while queue:
        dependency = queue.popleft()
        for path in sorted(importers[dependency]):
            if path not in reasons:
                reasons[path] = [f"imports {dependency}"]
                queue.append(path)
    return {
        "changed": changed,
        "affected": sorted(reasons),
        "reasons": reasons,
        "uncertain": bool(warnings),
        "warnings": sorted(warnings),
    }
