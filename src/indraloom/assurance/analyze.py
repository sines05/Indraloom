"""Static Analyzer protocol and AST-only Python fact extractor for Indraloom 2.0."""

from __future__ import annotations

import ast
from dataclasses import dataclass
import hashlib
from pathlib import Path
import re
import subprocess
import time
from typing import Protocol, runtime_checkable

from ..impact import _sources
from .records import loads_strict, normalize_rel_path

_HTTP_MODULES = frozenset({"requests", "httpx", "aiohttp", "urllib", "urllib.request", "http.client"})
_DB_MODULES = frozenset({"sqlite3", "psycopg", "psycopg2", "pymysql", "sqlalchemy"})
_SQL_READ_RE = re.compile(r"^\s*(?:SELECT|PRAGMA|EXPLAIN|SHOW)\b", re.IGNORECASE)
_SQL_WRITE_RE = re.compile(
    r"^\s*(?:INSERT|UPDATE|DELETE|REPLACE|CREATE|DROP|ALTER|TRUNCATE|MERGE)\b",
    re.IGNORECASE,
)


def _strip_sql_literals(sql_text: str) -> str:
    out: list[str] = []
    in_str: str | None = None
    i = 0
    n = len(sql_text)
    while i < n:
        ch = sql_text[i]
        if in_str:
            if ch == in_str:
                in_str = None
            elif ch == "\\" and i + 1 < n:
                i += 1
        elif ch in ("'", '"'):
            in_str = ch
            out.append(" ")
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def _classify_sql_hint(sql_text: str) -> str:
    stripped = sql_text.strip()
    if _SQL_READ_RE.match(stripped):
        return "db_read"
    if _SQL_WRITE_RE.match(stripped):
        return "db_write"
    if re.match(r"^WITH\b", stripped, re.IGNORECASE):
        # Walk balanced parentheses across CTE definitions to inspect both CTE bodies and main statement.
        i = 4
        n = len(stripped)
        depth = 0
        in_str: str | None = None
        last_top_stmt = stripped[4:]
        cte_end_idx = n
        while i < n:
            ch = stripped[i]
            if in_str:
                if ch == in_str:
                    in_str = None
                elif ch == "\\" and i + 1 < n:
                    i += 1
            elif ch in ("'", '"'):
                in_str = ch
            elif ch == "(":
                depth += 1
            elif ch == ")" and depth > 0:
                depth -= 1
                if depth == 0:
                    rem = stripped[i + 1 :].lstrip()
                    last_top_stmt = rem
                    if not rem.startswith(","):
                        cte_end_idx = i + 1
                        break
            i += 1
        cte_body = _strip_sql_literals(stripped[4:cte_end_idx])
        if re.search(
            r"\b(?:INSERT|UPDATE|DELETE|REPLACE|CREATE|DROP|ALTER|TRUNCATE|MERGE)\b", cte_body, re.IGNORECASE
        ):
            return "db_write"
        head = last_top_stmt.lstrip(", \t\r\n")
        if _SQL_WRITE_RE.match(head):
            return "db_write"
        if _SQL_READ_RE.match(head):
            return "db_read"
        # Fall back conservatively when top-level statement after CTE is unclear or contains writes.
        if re.search(r"\b(?:INSERT|UPDATE|DELETE|REPLACE)\b", _strip_sql_literals(head), re.IGNORECASE):
            return "db_write"
        return "unknown"
    return "unknown"


@dataclass(frozen=True)
class AnalysisLimits:
    """Bounded static analysis resource limits."""

    max_files: int = 500
    max_nodes: int = 200_000
    max_depth: int = 32
    max_seconds: float = 15.0


@runtime_checkable
class Analyzer(Protocol):
    """Protocol implemented by static source analyzers."""

    name: str
    version: str

    def analyze(
        self, root: Path, files: list[str] | None = None, limits: AnalysisLimits | None = None
    ) -> dict:
        """Analyze source files without importing target modules or running untrusted code."""


def _node_span(node: ast.AST, path: str, blob_sha256: str, symbol: str) -> dict:
    start = getattr(node, "lineno", 1) or 1
    end = getattr(node, "end_lineno", start) or start
    col = getattr(node, "col_offset", 0) or 0
    end_col = getattr(node, "end_col_offset", col) or col
    return {
        "path": path,
        "blob_sha256": blob_sha256,
        "symbol": symbol,
        "start_line": start,
        "end_line": max(start, end),
        "col_offset": col,
        "end_col_offset": max(col, end_col),
    }


def _call_root_chain(node: ast.AST) -> list[str] | None:
    if isinstance(node, ast.Name):
        return [node.id]
    if isinstance(node, ast.Attribute):
        base = _call_root_chain(node.value)
        return [*base, node.attr] if base is not None else None
    if isinstance(node, ast.Call):
        return _call_root_chain(node.func)
    return None


def _handler_reraises(handler: ast.ExceptHandler) -> bool:
    return any(isinstance(n, ast.Raise) for stmt in handler.body for n in ast.walk(stmt))


def _loop_looks_like_retry(loop: ast.For | ast.While) -> bool:
    for node in ast.walk(loop):
        if isinstance(node, ast.Try):
            return True
        if isinstance(node, ast.Call):
            chain = _call_root_chain(node.func)
            if chain and chain[-1] in {"sleep", "backoff", "retry"}:
                return True
    return False


class _FileVisitor(ast.NodeVisitor):
    def __init__(self, path: str, blob_sha: str, max_nodes: int, max_depth: int):
        self.path = path
        self.blob_sha = blob_sha
        self.max_nodes = max_nodes
        self.max_depth = max_depth
        self.node_count = 0
        self.truncated = False
        self.depth = 0

        self.module_imports: dict[str, str] = {}
        self.local_defs: set[str] = set()
        self.local_classes: set[str] = set()
        self.scope_stack: list[str] = ["<module>"]
        self.var_types: list[dict[str, str]] = [{}]
        self.params: list[set[str]] = [set()]
        self.globals_set: list[set[str]] = [set()]
        self.conditions: list[str] = []

        self.facts: list[dict] = []
        self.unresolved: list[dict] = []
        self.warnings: list[str] = []

    def visit(self, node: ast.AST):
        if self.truncated:
            return
        self.node_count += 1
        self.depth += 1
        try:
            if self.node_count > self.max_nodes or self.depth > self.max_depth:
                self.truncated = True
                self.warnings.append(
                    f"Analysis limit reached in {self.path} at line {getattr(node, 'lineno', 1)}"
                )
                return
            super().visit(node)
        finally:
            self.depth -= 1

    def _current_symbol(self) -> str:
        return ".".join(self.scope_stack)

    def _lookup_var(self, name: str) -> str | None:
        for env in reversed(self.var_types):
            if name in env:
                return env[name]
        return self.module_imports.get(name)

    def _is_di_param(self, name: str) -> bool:
        return any(name in pset for pset in self.params)

    def _add_fact(
        self,
        node: ast.AST,
        *,
        kind: str,
        expression: str,
        resolved_targets: list[str],
        resolution: str,
        modality: str,
        effect_hint: str,
        extra: dict | None = None,
    ) -> None:
        loc = _node_span(node, self.path, self.blob_sha, self._current_symbol())
        fact = {
            "kind": kind,
            "location": loc,
            "expression": expression[:240],
            "resolved_targets": resolved_targets,
            "resolution": resolution,
            "modality": modality,
            "conditions": list(self.conditions),
            "effect_hint": effect_hint,
            "scope": self._current_symbol(),
            "uncertainty": []
            if resolution in ("explicit", "resolved")
            else [f"{resolution}: {expression[:80]}"],
        }
        if extra:
            fact.update(extra)
        self.facts.append(fact)
        if resolution in ("unresolved", "ambiguous"):
            self.unresolved.append(
                {"kind": kind, "location": loc, "expression": expression[:160], "resolution": resolution}
            )

    def visit_Import(self, node: ast.Import):
        for alias in node.names:
            bound = alias.asname or alias.name.split(".")[0]
            self.module_imports[bound] = alias.name
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom):
        mod = node.module or ""
        prefix = "." * node.level + mod
        for alias in node.names:
            if alias.name == "*":
                self.warnings.append(f"Wildcard import in {self.path}:{node.lineno}")
                continue
            bound = alias.asname or alias.name
            target = f"{prefix}.{alias.name}" if prefix else alias.name
            self.module_imports[bound] = target
        self.generic_visit(node)

    def visit_ClassDef(self, node: ast.ClassDef):
        self.local_classes.add(node.name)
        self.scope_stack.append(node.name)
        self.var_types.append({})
        self.params.append(set())
        self.globals_set.append(set())
        try:
            self.generic_visit(node)
        finally:
            self.globals_set.pop()
            self.params.pop()
            self.var_types.pop()
            self.scope_stack.pop()

    def _visit_func(self, node: ast.FunctionDef | ast.AsyncFunctionDef):
        self.local_defs.add(node.name)
        arg_names = {a.arg for a in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs)}
        if node.args.vararg:
            arg_names.add(node.args.vararg.arg)
        if node.args.kwarg:
            arg_names.add(node.args.kwarg.arg)

        ann_env: dict[str, str] = {}
        for a in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs):
            if a.annotation is not None:
                chain = _call_root_chain(a.annotation)
                if chain:
                    root_resolved = self.module_imports.get(chain[0], chain[0])
                    ann_env[a.arg] = ".".join([root_resolved, *chain[1:]])

        self.scope_stack.append(node.name)
        self.var_types.append(ann_env)
        self.params.append(arg_names)
        self.globals_set.append(set())
        try:
            self.generic_visit(node)
        finally:
            self.globals_set.pop()
            self.params.pop()
            self.var_types.pop()
            self.scope_stack.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef):
        self._visit_func(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef):
        self._visit_func(node)

    def visit_Global(self, node: ast.Global):
        self.globals_set[-1].update(node.names)

    def visit_Nonlocal(self, node: ast.Nonlocal):
        self.globals_set[-1].update(node.names)

    def visit_If(self, node: ast.If):
        cond = ast.unparse(node.test)[:120]
        self.visit(node.test)
        self.conditions.append(cond)
        for s in node.body:
            self.visit(s)
        self.conditions.pop()
        if node.orelse:
            self.conditions.append(f"not ({cond})")
            for s in node.orelse:
                self.visit(s)
            self.conditions.pop()

    def visit_For(self, node: ast.For):
        if _loop_looks_like_retry(node):
            bounded = isinstance(node.iter, ast.Call) and _call_root_chain(node.iter.func) in (
                ["range"],
                ["enumerate"],
            )
            self._add_fact(
                node,
                kind="retry_loop",
                expression=f"for {ast.unparse(node.target)} in {ast.unparse(node.iter)}",
                resolved_targets=[],
                resolution="explicit",
                modality="syntactic",
                effect_hint="retry_loop",
                extra={"bounded": bounded},
            )
        self.generic_visit(node)

    def visit_While(self, node: ast.While):
        if _loop_looks_like_retry(node):
            self._add_fact(
                node,
                kind="retry_loop",
                expression=f"while {ast.unparse(node.test)}",
                resolved_targets=[],
                resolution="possible",
                modality="possible",
                effect_hint="retry_loop",
                extra={"bounded": False},
            )
        self.generic_visit(node)

    def visit_Try(self, node: ast.Try):
        for h in node.handlers:
            exc_name = ast.unparse(h.type) if h.type else "BaseException"
            reraise = _handler_reraises(h)
            self._add_fact(
                h,
                kind="exception_handler",
                expression=f"except {exc_name}",
                resolved_targets=[],
                resolution="explicit",
                modality="syntactic",
                effect_hint="exception_handler",
                extra={"reraises": reraise, "swallows": not reraise},
            )
        if node.finalbody:
            self._add_fact(
                node,
                kind="finally_cleanup",
                expression="try/finally",
                resolved_targets=[],
                resolution="explicit",
                modality="syntactic",
                effect_hint="cleanup",
            )
        self.generic_visit(node)

    def _record_target_write(self, target: ast.AST, node: ast.AST) -> None:
        if isinstance(target, (ast.Attribute, ast.Subscript)):
            self._add_fact(
                node,
                kind="state_write",
                expression=ast.unparse(target),
                resolved_targets=[],
                resolution="explicit",
                modality="syntactic",
                effect_hint="state_write",
            )
        elif isinstance(target, ast.Name) and target.id in self.globals_set[-1]:
            self._add_fact(
                node,
                kind="state_write",
                expression=target.id,
                resolved_targets=[],
                resolution="explicit",
                modality="syntactic",
                effect_hint="state_write",
            )
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._record_target_write(elt, node)

    def visit_Assign(self, node: ast.Assign):
        if isinstance(node.value, ast.Call):
            chain = _call_root_chain(node.value.func)
            if chain:
                base = self._lookup_var(chain[0]) or chain[0]
                resolved_expr = ".".join([base, *chain[1:]])
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        self.var_types[-1][tgt.id] = resolved_expr
        elif isinstance(node.value, ast.Name):
            aliased = self._lookup_var(node.value.id)
            if aliased:
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        self.var_types[-1][tgt.id] = aliased
        elif isinstance(node.value, ast.Attribute):
            chain = _call_root_chain(node.value)
            if chain:
                base = self._lookup_var(chain[0]) or chain[0]
                resolved_expr = ".".join([base, *chain[1:]])
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        self.var_types[-1][tgt.id] = resolved_expr
        for tgt in node.targets:
            self._record_target_write(tgt, node)
        self.generic_visit(node)

    def visit_AugAssign(self, node: ast.AugAssign):
        self._record_target_write(node.target, node)
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute):
        if isinstance(node.ctx, ast.Load):
            self._add_fact(
                node,
                kind="state_read",
                expression=ast.unparse(node),
                resolved_targets=[],
                resolution="explicit",
                modality="syntactic",
                effect_hint="state_read",
            )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call):
        expr = ast.unparse(node)
        chain = _call_root_chain(node.func)
        if not chain:
            self._add_fact(
                node,
                kind="call",
                expression=expr,
                resolved_targets=[],
                resolution="unresolved",
                modality="possible",
                effect_hint="unknown",
            )
            self.generic_visit(node)
            return

        head = chain[0]
        resolved_head = self._lookup_var(head)
        full_chain = (resolved_head.split(".") + chain[1:]) if resolved_head else list(chain)
        full_name = ".".join(full_chain)

        # Dynamic import / eval / getattr
        if full_name in {"__import__", "importlib.import_module", "eval", "exec", "getattr"}:
            self.warnings.append(f"Dynamic call {full_name} at {self.path}:{node.lineno}")
            self._add_fact(
                node,
                kind="dynamic_call",
                expression=expr,
                resolved_targets=[full_name],
                resolution="unresolved",
                modality="possible",
                effect_hint="dynamic_import" if "import" in full_name else "unknown",
            )
            self.generic_visit(node)
            return

        # Real HTTP library calls vs injected/fake clients
        top_mod = full_chain[0]
        mod_two = ".".join(full_chain[:2])
        resolved_method = full_chain[-1]
        if (top_mod in _HTTP_MODULES or mod_two in _HTTP_MODULES) and resolved_method in {
            "get",
            "post",
            "put",
            "patch",
            "delete",
            "request",
            "urlopen",
        }:
            hint = "network_read" if resolved_method == "get" else "network_write"
            self._add_fact(
                node,
                kind="call",
                expression=expr,
                resolved_targets=[full_name],
                resolution="resolved",
                modality="possible",
                effect_hint=hint,
            )
            self.generic_visit(node)
            return

        # DB alias / connection / cursor execute
        is_db_target = any(m in _DB_MODULES for m in full_chain) or (
            resolved_method in {"execute", "executemany", "commit", "rollback"} and resolved_head is not None
        )
        if is_db_target and resolved_method in {"execute", "executemany"}:
            sql_arg = node.args[0] if node.args else None
            if isinstance(sql_arg, ast.Constant) and isinstance(sql_arg.value, str):
                sql_text = sql_arg.value
                hint = _classify_sql_hint(sql_text)
                self._add_fact(
                    node,
                    kind="call",
                    expression=expr,
                    resolved_targets=[full_name],
                    resolution="resolved",
                    modality="possible",
                    effect_hint=hint,
                    extra={"sql_preview": sql_text.strip()[:120]},
                )
            else:
                self.warnings.append(f"Dynamic SQL at {self.path}:{node.lineno}")
                self._add_fact(
                    node,
                    kind="call",
                    expression=expr,
                    resolved_targets=[full_name],
                    resolution="ambiguous",
                    modality="possible",
                    effect_hint="unknown",
                )
            self.generic_visit(node)
            return
        if is_db_target and resolved_method in {"commit", "rollback"}:
            self._add_fact(
                node,
                kind="call",
                expression=expr,
                resolved_targets=[full_name],
                resolution="resolved",
                modality="possible",
                effect_hint="db_write" if resolved_method == "commit" else "db_rollback",
            )
            self.generic_visit(node)
            return

        # Local function / class defined in this file or explicitly imported fake/local type
        if (len(chain) == 1 and head in self.local_defs) or (
            resolved_head is not None
            and (resolved_head in self.local_classes or "fake" in resolved_head.lower())
        ):
            self._add_fact(
                node,
                kind="call",
                expression=expr,
                resolved_targets=[full_name],
                resolution="explicit",
                modality="syntactic",
                effect_hint="local_call",
            )
            self.generic_visit(node)
            return

        # Dependency injection callback / injected client (direct param or aliased attribute from param)
        is_di_call = (self._is_di_param(head) and resolved_head is None) or (
            resolved_head is not None and self._is_di_param(full_chain[0])
        )
        if is_di_call:
            self.warnings.append(f"Unresolved dependency injection call {expr} at {self.path}:{node.lineno}")
            self._add_fact(
                node,
                kind="call",
                expression=expr,
                resolved_targets=[],
                resolution="unresolved",
                modality="possible",
                effect_hint="unknown",
            )
            self.generic_visit(node)
            return

        # Unresolved method call like fake.post when fake wasn't imported from an HTTP library
        if len(chain) >= 2 and resolved_head is None:
            self._add_fact(
                node,
                kind="call",
                expression=expr,
                resolved_targets=[],
                resolution="unresolved",
                modality="possible",
                effect_hint="unknown",
            )
            self.generic_visit(node)
            return

        self._add_fact(
            node,
            kind="call",
            expression=expr,
            resolved_targets=[full_name],
            resolution="resolved" if resolved_head else "explicit",
            modality="syntactic",
            effect_hint="local_call",
        )
        self.generic_visit(node)


class PythonASTAnalyzer:
    """AST-only static analyzer for Python source files."""

    name = "python-ast"
    version = "2.0.0"

    def analyze(
        self, root: Path, files: list[str] | None = None, limits: AnalysisLimits | None = None
    ) -> dict:
        root_res = root.resolve()
        lim = limits or AnalysisLimits()
        started = time.monotonic()
        scan_warnings: set[str] = set()

        if files is not None:
            targets = sorted({normalize_rel_path(f) for f in files if f.endswith(".py")})
        else:
            targets = sorted(p for p in _sources(root_res, scan_warnings) if p.endswith(".py"))

        truncated = False
        analyzed_files: list[str] = []
        facts: list[dict] = []
        unresolved: list[dict] = []
        warnings = sorted(scan_warnings)
        nodes_total = 0

        for rel in targets:
            if len(analyzed_files) >= lim.max_files:
                truncated = True
                warnings.append(f"max_files={lim.max_files} exceeded")
                break
            if time.monotonic() - started > lim.max_seconds:
                truncated = True
                warnings.append(f"max_seconds={lim.max_seconds} exceeded")
                break
            fpath = root_res / rel
            if fpath.is_symlink() or not fpath.resolve().is_relative_to(root_res) or not fpath.is_file():
                warnings.append(f"Skipped unsafe or missing file: {rel}")
                continue
            raw = fpath.read_bytes()
            blob_sha = hashlib.sha256(raw).hexdigest()
            try:
                tree = ast.parse(raw.decode("utf-8-sig"), filename=rel)
            except (UnicodeDecodeError, SyntaxError, RecursionError, ValueError) as exc:
                warnings.append(f"Parse error in {rel}: {exc}")
                continue
            remaining = max(1, lim.max_nodes - nodes_total)
            visitor = _FileVisitor(rel, blob_sha, remaining, lim.max_depth)
            visitor.visit(tree)
            nodes_total += visitor.node_count
            analyzed_files.append(rel)
            facts.extend(visitor.facts)
            unresolved.extend(visitor.unresolved)
            warnings.extend(visitor.warnings)
            if visitor.truncated:
                truncated = True
                break

        return {
            "analyzer": {"name": self.name, "version": self.version},
            "facts": facts,
            "unresolved": unresolved,
            "coverage": {
                "files_discovered": len(targets),
                "files_analyzed": len(analyzed_files),
                "nodes_visited": nodes_total,
                "truncated": truncated,
            },
            "diagnostics": {"warnings": sorted(set(warnings))},
        }


def run_external_analyzer(
    argv: list[str],
    root: Path,
    files: list[str] | None = None,
    *,
    allow_external: bool = False,
    timeout: float = 15.0,
) -> dict:
    """Invoke an opt-in external analyzer CLI over JSON stdin/stdout (never on inspect)."""
    if not allow_external:
        raise ValueError("External analyzer invocation requires explicit allow_external=True")
    if not isinstance(argv, list) or not argv or not all(isinstance(a, str) and a for a in argv):
        raise ValueError("Expected non-empty argv list for external analyzer")
    root_res = root.resolve(strict=True)
    payload = {"schema": 1, "root": str(root_res), "files": files or []}
    import json

    proc = subprocess.run(
        argv,
        cwd=root_res,
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if proc.returncode != 0:
        raise ValueError(f"External analyzer failed rc={proc.returncode}: {proc.stderr.strip()[:240]}")
    data = loads_strict(proc.stdout)
    if not isinstance(data, dict) or not isinstance(data.get("facts"), list):
        raise ValueError("External analyzer stdout must be a JSON object with a facts list")
    return data


def analyze_project(root: Path, files: list[str] | None = None, limits: AnalysisLimits | None = None) -> dict:
    """Run default read-only AST analysis on project Python files."""
    return PythonASTAnalyzer().analyze(root, files=files, limits=limits)
