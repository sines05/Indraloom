"""Check vstack source anchors against selected Python source without importing it."""

import ast
from pathlib import Path
import re

from .vendor.vstack.anchors import HEADER, SITE, attribute_writes, normalized, under_root


def _file(root, name):
    path = under_root(root, name)
    if not path.is_file():
        raise ValueError(f"not a regular file: {name}")
    return path


def _scan(check, root):
    fields = set(check["fields"])
    if not fields or not all(field.isidentifier() for field in fields):
        raise ValueError("expected Python attribute names")
    sources = {}
    writes = set()
    for name in check["paths"]:
        path = _file(root, name)
        if path.suffix != ".py":
            raise ValueError(f"expected Python file: {name}")
        text = path.read_text(encoding="utf-8-sig")
        sources[path] = text.split("\n")
        tree = ast.parse(text, filename=name)
        for field, line in attribute_writes(tree, fields):
            writes.add((path, line, field))
    return sources, writes


def _validate(row, root, sources, writes, covered):
    field, site, kind, status, operator, reason, quote = row
    if not field or kind not in {"write", "hold", "read"}:
        return "missing field or invalid kind"
    if status not in {"modeled", "assumed_env", "out_of_scope"}:
        return "invalid status"
    if status == "modeled" and not operator:
        return "modeled row requires model_operator"
    if status != "modeled" and not reason:
        return "non-modeled row requires reason"
    match = SITE.fullmatch(site)
    if not match:
        return "site must be path:line@commit"
    name, number, _ = match.groups()
    path = under_root(root, name)
    line = int(number)
    if path not in sources or line > len(sources[path]):
        return f"site outside selected source: {site}"
    if not quote or normalized(quote) not in normalized(sources[path][line - 1]):
        return f"quoted_code does not match {site}"
    if kind == "write":
        key = path, line, field
        if key not in writes:
            return f"no detected write to {field} at {site}"
        covered.add(key)
    return None


def upstream(check: dict, root: Path, out: Path) -> dict:
    root = root.resolve()
    errors = []
    covered = set()
    try:
        sources, writes = _scan(check, root)
        rows = _file(root, check["anchors"]).read_text(encoding="utf-8").splitlines()
        if not rows or rows[0].split("\t") != HEADER:
            raise ValueError("expected TSV header: " + "\t".join(HEADER))
        for number, text in enumerate(rows[1:], 2):
            if not text.strip() or text.lstrip().startswith("#"):
                continue
            row = [value.strip() for value in text.split("\t")]
            issue = "expected seven TSV columns"
            if len(row) == len(HEADER):
                issue = _validate(row, root, sources, writes, covered)
            if issue:
                errors.append(f"row {number}: {issue}")
    except (OSError, SyntaxError, ValueError, RuntimeError) as exc:
        return dict(status="inconclusive", count=0, summary=str(exc), details={})
    for path, line, field in sorted(writes - covered):
        errors.append(f"{path.relative_to(root)}:{line}: attribute {field} has no write row")
    status = "fail" if errors else "pass" if writes else "inconclusive"
    summary = f"{len(covered)}/{len(writes)} write sites anchored; {len(errors)} errors"
    return dict(
        status=status,
        count=len(writes),
        summary=summary,
        details=dict(covered=len(covered), errors=errors),
    )


def verify_model_anchors(
    root: Path,
    *,
    anchors: str,
    paths: list[str],
    fields: list[str],
    model_tla: str,
) -> dict:
    """Verify vstack source anchors and confirm modeled operators are defined in the TLA+ model."""
    root = root.resolve()
    from .storage import runtime_subdir

    base = upstream(
        {"anchors": anchors, "paths": paths, "fields": fields}, root, runtime_subdir(root, "tmp", create=True)
    )
    if base["status"] != "pass":
        return base

    try:
        tla_path = _file(root, model_tla)
        tla_text = tla_path.read_text(encoding="utf-8")
        rows = _file(root, anchors).read_text(encoding="utf-8").splitlines()
    except (OSError, ValueError) as exc:
        return dict(status="inconclusive", count=base["count"], summary=str(exc), details=base["details"])

    missing_ops: list[str] = []
    modeled_ops: list[str] = []
    for text in rows[1:]:
        if not text.strip() or text.lstrip().startswith("#"):
            continue
        cols = [c.strip() for c in text.split("\t")]
        if len(cols) == len(HEADER) and cols[3] == "modeled":
            op = cols[4]
            modeled_ops.append(op)
            if not re.search(rf"(?m)^\s*{re.escape(op)}(?:\s*\([^)]*\))?\s*==", tla_text):
                missing_ops.append(op)

    details = dict(base["details"], modeled_operators=modeled_ops, missing_model_operators=missing_ops)
    if missing_ops:
        return dict(
            status="fail",
            count=base["count"],
            summary=f"Anchors reference undefined TLA+ operators: {', '.join(missing_ops)}",
            details=details,
        )
    return dict(status="pass", count=base["count"], summary=base["summary"], details=details)
