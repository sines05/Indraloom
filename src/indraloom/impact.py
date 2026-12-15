"""Static, conservative impact hints for Python and JS/TS repositories."""

import ast
from collections import defaultdict, deque
import os
from pathlib import Path, PurePosixPath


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
_JS_REGEX_PREFIX_KW = frozenset(
    {
        "return",
        "case",
        "throw",
        "typeof",
        "void",
        "delete",
        "in",
        "of",
        "instanceof",
        "new",
        "yield",
        "await",
        "else",
        "do",
        "default",
    }
)
_JS_COND_KW = frozenset({"if", "while", "for", "with"})
_JS_MULTI_PUNCT = (
    ">>>=",
    "===",
    "!==",
    ">>>",
    "<<=",
    ">>=",
    "**=",
    "&&=",
    "||=",
    "??=",
    "...",
    "++",
    "--",
    "=>",
    "?.",
    "**",
    "<<",
    ">>",
    "<=",
    ">=",
    "==",
    "!=",
    "&&",
    "||",
    "??",
    "+=",
    "-=",
    "*=",
    "%=",
    "&=",
    "|=",
    "^=",
)
_JS_SINGLE_PUNCT = frozenset("+-*%<>=&|^!~?:;,.@")


def _lex_js(text: str) -> tuple[list[tuple[str, str, bool]], bool]:
    """Zero-dependency state-machine JS/TS lexer.

    Accurately distinguishes comments, strings, template literals (including
    ``${...}`` interpolation), division (``/``, ``/=``), and regex literals
    (``/.../flags`` with ``[...]`` classes and escapes). Sets ``uncertain=True``
    conservatively on unclosed or unbalanced syntax.
    """
    tokens: list[tuple[str, str, bool]] = []
    n = len(text)
    i = 0
    uncertain = False
    expect_regex = True
    after_dot = False
    pending_nl = False
    paren_stack: list[bool] = []
    bracket_depth = 0
    brace_depth = 0
    template_brace_stack: list[int] = []

    if text.startswith("#!"):
        while i < n and text[i] != "\n":
            i += 1

    def scan_template_part(is_head: bool, start_nl: bool) -> None:
        nonlocal i, uncertain, expect_regex, after_dot
        buf: list[str] = []
        while i < n:
            c = text[i]
            if c == "\\":
                if i + 1 >= n:
                    uncertain = True
                    i += 1
                    break
                buf.append(text[i + 1])
                i += 2
                continue
            if c == "$" and i + 1 < n and text[i + 1] == "{":
                i += 2
                tokens.append(("TEMPLATE_HEAD" if is_head else "TEMPLATE_MID", "".join(buf), start_nl))
                template_brace_stack.append(0)
                expect_regex = True
                after_dot = False
                return
            if c == "`":
                i += 1
                tokens.append(("TEMPLATE" if is_head else "TEMPLATE_TAIL", "".join(buf), start_nl))
                expect_regex = False
                after_dot = False
                return
            buf.append(c)
            i += 1
        uncertain = True
        tokens.append(("TEMPLATE" if is_head else "TEMPLATE_TAIL", "".join(buf), start_nl))
        expect_regex = False
        after_dot = False

    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""

        if ch in (" ", "\t", "\v", "\f"):
            i += 1
            continue
        if ch in ("\n", "\r"):
            pending_nl = True
            i += 1
            continue

        # Comments
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            i += 2
            closed = False
            while i < n:
                if text[i] in ("\n", "\r"):
                    pending_nl = True
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    i += 2
                    closed = True
                    break
                i += 1
            if not closed:
                uncertain = True
            continue

        nl = pending_nl
        pending_nl = False

        # Strings
        if ch in ("'", '"'):
            quote = ch
            i += 1
            buf: list[str] = []
            closed = False
            while i < n:
                c = text[i]
                if c == "\\":
                    if i + 1 >= n:
                        uncertain = True
                        i += 1
                        break
                    nxt_esc = text[i + 1]
                    if nxt_esc == "\r" and i + 2 < n and text[i + 2] == "\n":
                        i += 3
                        continue
                    if nxt_esc in ("\n", "\r"):
                        i += 2
                        continue
                    buf.append(nxt_esc)
                    i += 2
                    continue
                if c in ("\n", "\r"):
                    uncertain = True
                    break
                if c == quote:
                    i += 1
                    closed = True
                    break
                buf.append(c)
                i += 1
            if not closed:
                uncertain = True
            tokens.append(("STRING", "".join(buf), nl))
            expect_regex = False
            after_dot = False
            continue

        # Template literal start
        if ch == "`":
            i += 1
            scan_template_part(is_head=True, start_nl=nl)
            continue

        # Slash: regex literal vs division operator
        if ch == "/":
            if expect_regex:
                start = i
                i += 1
                in_class = False
                closed = False
                while i < n:
                    c = text[i]
                    if c == "\\":
                        if i + 1 >= n or text[i + 1] in ("\n", "\r"):
                            uncertain = True
                            break
                        i += 2
                        continue
                    if c in ("\n", "\r"):
                        uncertain = True
                        break
                    if c == "[" and not in_class:
                        in_class = True
                    elif c == "]" and in_class:
                        in_class = False
                    elif c == "/" and not in_class:
                        i += 1
                        while i < n and text[i].isalpha():
                            i += 1
                        closed = True
                        break
                    i += 1
                if not closed:
                    uncertain = True
                tokens.append(("REGEX", text[start:i], nl))
                expect_regex = False
                after_dot = False
            else:
                if nxt == "=":
                    i += 2
                    tokens.append(("PUNCT", "/=", nl))
                else:
                    i += 1
                    tokens.append(("PUNCT", "/", nl))
                expect_regex = True
                after_dot = False
            continue

        # Delimiters & template interpolation closing
        if ch == "(":
            is_cond = False
            if tokens and not after_dot:
                prev_k, prev_v, _ = tokens[-1]
                if prev_k == "IDENT" and prev_v in _JS_COND_KW:
                    is_cond = True
                elif (
                    prev_k == "IDENT"
                    and prev_v == "await"
                    and len(tokens) >= 2
                    and tokens[-2][:2] == ("IDENT", "for")
                ):
                    is_cond = True
            paren_stack.append(is_cond)
            tokens.append(("PUNCT", "(", nl))
            expect_regex = True
            after_dot = False
            i += 1
            continue
        if ch == ")":
            if not paren_stack:
                uncertain = True
                is_cond = False
            else:
                is_cond = paren_stack.pop()
            tokens.append(("PUNCT", ")", nl))
            expect_regex = is_cond
            after_dot = False
            i += 1
            continue
        if ch == "[":
            bracket_depth += 1
            tokens.append(("PUNCT", "[", nl))
            expect_regex = True
            after_dot = False
            i += 1
            continue
        if ch == "]":
            bracket_depth -= 1
            if bracket_depth < 0:
                uncertain = True
                bracket_depth = 0
            tokens.append(("PUNCT", "]", nl))
            expect_regex = False
            after_dot = False
            i += 1
            continue
        if ch == "{":
            if template_brace_stack:
                template_brace_stack[-1] += 1
            else:
                brace_depth += 1
            tokens.append(("PUNCT", "{", nl))
            expect_regex = True
            after_dot = False
            i += 1
            continue
        if ch == "}":
            if template_brace_stack:
                if template_brace_stack[-1] == 0:
                    template_brace_stack.pop()
                    i += 1
                    scan_template_part(is_head=False, start_nl=nl)
                    continue
                template_brace_stack[-1] -= 1
            else:
                brace_depth -= 1
                if brace_depth < 0:
                    uncertain = True
                    brace_depth = 0
            tokens.append(("PUNCT", "}", nl))
            expect_regex = True
            after_dot = False
            i += 1
            continue

        # Identifiers (including ES2022 private `#ident`)
        if ch == "#" and (nxt.isalpha() or nxt in ("_", "$")):
            start = i
            i += 2
            while i < n and (text[i].isalnum() or text[i] in ("_", "$")):
                i += 1
            tokens.append(("IDENT", text[start:i], nl))
            expect_regex = False
            after_dot = False
            continue
        if ch.isalpha() or ch in ("_", "$"):
            start = i
            i += 1
            while i < n and (text[i].isalnum() or text[i] in ("_", "$")):
                i += 1
            word = text[start:i]
            tokens.append(("IDENT", word, nl))
            expect_regex = (not after_dot) and (word in _JS_REGEX_PREFIX_KW)
            after_dot = False
            continue

        # Numbers (hex/bin/oct/decimal/scientific/BigInt)
        if ch.isdigit() or (ch == "." and nxt.isdigit()):
            start = i
            if ch == "0" and nxt in ("x", "X", "b", "B", "o", "O"):
                i += 2
                while i < n and (text[i].isalnum() or text[i] == "_"):
                    i += 1
            else:
                while i < n and (text[i].isdigit() or text[i] == "_"):
                    i += 1
                if i < n and text[i] == ".":
                    i += 1
                    while i < n and (text[i].isdigit() or text[i] == "_"):
                        i += 1
                if i < n and text[i] in ("e", "E"):
                    i += 1
                    if i < n and text[i] in ("+", "-"):
                        i += 1
                    while i < n and (text[i].isdigit() or text[i] == "_"):
                        i += 1
            if i < n and text[i] == "n":
                i += 1
            tokens.append(("NUMBER", text[start:i], nl))
            expect_regex = False
            after_dot = False
            continue

        # Multi-character and single-character punctuators
        matched_op = None
        for op in _JS_MULTI_PUNCT:
            if text.startswith(op, i):
                matched_op = op
                break
        if matched_op is not None:
            i += len(matched_op)
            tokens.append(("PUNCT", matched_op, nl))
            if matched_op in ("++", "--"):
                expect_regex = False
                after_dot = False
            elif matched_op == "?.":
                expect_regex = False
                after_dot = True
            else:
                expect_regex = True
                after_dot = False
            continue
        if ch in _JS_SINGLE_PUNCT:
            i += 1
            tokens.append(("PUNCT", ch, nl))
            if ch == ".":
                expect_regex = False
                after_dot = True
            else:
                expect_regex = True
                after_dot = False
            continue

        # Unknown/ambiguous character
        uncertain = True
        i += 1
        after_dot = False

    if paren_stack or bracket_depth != 0 or brace_depth != 0 or template_brace_stack:
        uncertain = True
    return tokens, uncertain


def _extract_js_imports(tokens: list[tuple[str, str, bool]]) -> tuple[list[str], bool]:
    """Extract static JS/TS import/export/require specifiers and detect dynamic imports."""
    specs: list[str] = []
    has_dynamic = False
    m = len(tokens)
    for idx, (kind, val, nl) in enumerate(tokens):
        if kind != "IDENT":
            continue
        prev_k, prev_v, _ = tokens[idx - 1] if idx > 0 else ("", "", True)
        after_dot = prev_k == "PUNCT" and prev_v in (".", "?.")
        if after_dot:
            continue

        if val == "require":
            if idx + 1 < m and tokens[idx + 1][:2] == ("PUNCT", "("):
                if idx + 3 < m and tokens[idx + 2][0] == "STRING" and tokens[idx + 3][:2] == ("PUNCT", ")"):
                    specs.append(tokens[idx + 2][1])
                else:
                    has_dynamic = True
        elif val == "import":
            if idx + 1 < m and tokens[idx + 1][:2] == ("PUNCT", "("):
                has_dynamic = True
                continue
            if idx + 1 < m and tokens[idx + 1][0] == "PUNCT" and tokens[idx + 1][1] in (".", "?."):
                continue
            at_stmt_start = idx == 0 or nl or (prev_k == "PUNCT" and prev_v in (";", "{", "}", ")"))
            if not at_stmt_start:
                continue
            if idx + 1 < m and tokens[idx + 1][0] == "STRING":
                specs.append(tokens[idx + 1][1])
                continue
            j = idx + 1
            while j < m:
                jk, jv, jnl = tokens[j]
                if (jk, jv) == ("PUNCT", ";"):
                    break
                if (
                    j > idx + 1
                    and jnl
                    and (jk, jv)
                    in {
                        ("IDENT", "import"),
                        ("IDENT", "export"),
                        ("IDENT", "const"),
                        ("IDENT", "let"),
                        ("IDENT", "var"),
                        ("IDENT", "function"),
                        ("IDENT", "class"),
                    }
                ):
                    break
                if (jk, jv) == ("IDENT", "from") and j + 1 < m and tokens[j + 1][0] == "STRING":
                    specs.append(tokens[j + 1][1])
                    break
                j += 1
        elif val == "export":
            at_stmt_start = idx == 0 or nl or (prev_k == "PUNCT" and prev_v in (";", "{", "}", ")"))
            if not at_stmt_start:
                continue
            j = idx + 1
            while j < m:
                jk, jv, _ = tokens[j]
                if (jk, jv) in {("PUNCT", ";"), ("PUNCT", "=")}:
                    break
                if jk == "IDENT" and jv in {
                    "const",
                    "let",
                    "var",
                    "function",
                    "class",
                    "default",
                    "interface",
                    "enum",
                    "declare",
                    "abstract",
                    "async",
                }:
                    break
                if (jk, jv) == ("IDENT", "from") and j + 1 < m and tokens[j + 1][0] == "STRING":
                    specs.append(tokens[j + 1][1])
                    break
                j += 1
    return specs, has_dynamic


def _strip_js_comments(text: str) -> str:
    """Render token stream without comments for diagnostic/backward compatibility."""
    tokens, _ = _lex_js(text)
    parts: list[str] = []
    for kind, val, nl in tokens:
        if nl and parts:
            parts.append("\n")
        if kind == "STRING":
            parts.append(repr(val))
        elif kind == "TEMPLATE":
            parts.append(f"`{val}`")
        else:
            parts.append(val)
        parts.append(" ")
    return "".join(parts).strip()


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
        tokens, lex_uncertain = _lex_js(raw_text)
        if lex_uncertain:
            warnings.add(f"Ambiguous or unclosed JS/TS syntax: {path}")
        specs, has_dynamic = _extract_js_imports(tokens)
        if has_dynamic:
            warnings.add(f"Possible dynamic import: {path}")
        for spec in specs:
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
