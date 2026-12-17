"""First-order and semantic claim-targeted Python mutations in isolated temporary worktrees."""

import ast
from collections.abc import Callable
from dataclasses import dataclass
import hashlib
import io
import os
import re
import shutil
import tempfile
import tokenize
from pathlib import Path
from typing import Any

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


MUTANT_OUTCOMES = (
    "killed",
    "survived",
    "wrong_witness",
    "compile_error",
    "equivalent",
    "not_run",
    "timeout",
    "infra_error",
)
VALID_TARGET_KINDS = frozenset({"implementation", "spec", "model"})
VALID_EXPECTATIONS = frozenset({"must_kill", "known_equivalent", "exploratory"})


@dataclass(frozen=True)
class MutationSpec:
    """Descriptor for an implementation, spec, or model mutant challenged against a fixed oracle."""

    id: str
    target_kind: str
    clause_id: str
    expectation: str
    runner: Callable[[], dict]
    expected_witness: str | None = None
    justification: str | None = None
    description: str = ""


def _empty_bucket() -> dict[str, int]:
    return dict.fromkeys(MUTANT_OUTCOMES, 0)


def run_mutation_matrix(
    oracle_digest_fn: Callable[[], str],
    baseline_runner: Callable[[], dict],
    mutants: list[MutationSpec],
    *,
    neighbor_controls: list[dict] | None = None,
    max_mutants: int | None = None,
) -> dict:
    """Execute a 3-target mutation challenge against a fixed oracle and positive/neighbor baselines."""
    if max_mutants is not None and (type(max_mutants) is not int or max_mutants < 0):
        raise ValueError("max_mutants must be a non-negative integer")
    for spec in mutants:
        if spec.target_kind not in VALID_TARGET_KINDS:
            raise ValueError(f"Unsupported mutant target_kind: {spec.target_kind!r}")
        if spec.expectation not in VALID_EXPECTATIONS:
            raise ValueError(f"Unsupported mutant expectation: {spec.expectation!r}")

    initial_oracle = oracle_digest_fn()
    base_res = baseline_runner()
    if oracle_digest_fn() != initial_oracle:
        return {
            "status": "fail",
            "reason": "oracle_mutated_during_challenge",
            "oracle_digest": initial_oracle,
            "summary": "Oracle digest changed during baseline execution",
            "counts": _empty_bucket(),
            "by_target": {},
            "by_clause": {},
            "mutants": [],
            "survivors": [],
        }
    if base_res.get("status") != "pass":
        return {
            "status": "inconclusive",
            "reason": "baseline_failed",
            "oracle_digest": initial_oracle,
            "summary": f"Baseline failed: {base_res.get('status')}",
            "counts": _empty_bucket(),
            "by_target": {},
            "by_clause": {},
            "mutants": [],
            "survivors": [],
            "baseline": base_res,
        }

    neighbor_rows = []
    for ctrl in neighbor_controls or []:
        cid = str(ctrl.get("id") or "neighbor")
        nres = ctrl["runner"]()
        if oracle_digest_fn() != initial_oracle:
            return {
                "status": "fail",
                "reason": "oracle_mutated_during_challenge",
                "oracle_digest": initial_oracle,
                "summary": "Oracle digest changed during neighbor control",
                "counts": _empty_bucket(),
                "by_target": {},
                "by_clause": {},
                "mutants": [],
                "survivors": [],
            }
        neighbor_rows.append({"id": cid, "status": nres.get("status"), "details": nres.get("details", {})})
        if nres.get("status") != "pass":
            return {
                "status": "fail",
                "reason": "neighbor_control_failed",
                "oracle_digest": initial_oracle,
                "summary": f"Adjacent positive control {cid!r} failed",
                "counts": _empty_bucket(),
                "by_target": {},
                "by_clause": {},
                "mutants": [],
                "survivors": [],
                "neighbor_controls": neighbor_rows,
            }

    counts = _empty_bucket()
    by_target = {k: _empty_bucket() for k in sorted(VALID_TARGET_KINDS)}
    by_clause: dict[str, dict[str, int]] = {}
    rows: list[dict] = []
    survivors: list[dict] = []
    executed_budget = 0

    for spec in mutants:
        clause_bucket = by_clause.setdefault(spec.clause_id, _empty_bucket())
        if oracle_digest_fn() != initial_oracle:
            return {
                "status": "fail",
                "reason": "oracle_mutated_during_challenge",
                "oracle_digest": initial_oracle,
                "summary": f"Oracle digest mutated before mutant {spec.id!r}",
                "counts": counts,
                "by_target": by_target,
                "by_clause": by_clause,
                "mutants": rows,
                "survivors": survivors,
            }

        outcome: str
        witness: str | None = None
        details: dict = {}

        if spec.expectation == "known_equivalent":
            if not isinstance(spec.justification, str) or not spec.justification.strip():
                outcome = "infra_error"
                details = {"error": "known_equivalent requires nonblank independent justification"}
            else:
                outcome = "equivalent"
                details = {"justification": spec.justification.strip()}
        elif max_mutants is not None and executed_budget >= max_mutants:
            outcome = "not_run"
            details = {"reason": "max_mutants_budget_exhausted"}
        else:
            executed_budget += 1
            res = spec.runner()
            if oracle_digest_fn() != initial_oracle:
                return {
                    "status": "fail",
                    "reason": "oracle_mutated_during_challenge",
                    "oracle_digest": initial_oracle,
                    "summary": f"Oracle digest mutated while executing {spec.id!r}",
                    "counts": counts,
                    "by_target": by_target,
                    "by_clause": by_clause,
                    "mutants": rows,
                    "survivors": survivors,
                }
            r_status = res.get("status")
            witness = res.get("witness")
            details = dict(res.get("details") or {})
            if r_status == "compile_error":
                outcome = "compile_error"
            elif r_status == "timeout":
                outcome = "timeout"
            elif r_status == "infra_error":
                outcome = "infra_error"
            elif r_status == "pass":
                outcome = "survived"
            elif r_status == "fail":
                if spec.expected_witness is not None and witness != spec.expected_witness:
                    outcome = "wrong_witness"
                    details["expected_witness"] = spec.expected_witness
                else:
                    outcome = "killed"
            else:
                outcome = "infra_error"
                details["error"] = f"Unexpected mutant runner status: {r_status!r}"

        counts[outcome] += 1
        by_target[spec.target_kind][outcome] += 1
        clause_bucket[outcome] += 1
        row = {
            "id": spec.id,
            "target_kind": spec.target_kind,
            "clause_id": spec.clause_id,
            "expectation": spec.expectation,
            "outcome": outcome,
            "witness": witness,
            "details": details,
        }
        rows.append(row)
        if outcome in ("survived", "wrong_witness"):
            survivors.append(row)

    must_kill_rows = [r for r in rows if r["expectation"] == "must_kill"]
    has_bad_must_kill = any(r["outcome"] in ("survived", "wrong_witness") for r in must_kill_rows)
    has_incomplete_must_kill = any(
        r["outcome"] in ("compile_error", "not_run", "timeout", "infra_error") for r in must_kill_rows
    )
    if has_bad_must_kill:
        status = "fail"
        reason = "must_kill_survivor_or_wrong_witness"
    elif has_incomplete_must_kill:
        status = "inconclusive"
        reason = "incomplete_must_kill_execution"
    else:
        status = "pass"
        reason = "all_must_kill_mutants_killed"

    return {
        "status": status,
        "reason": reason,
        "oracle_digest": initial_oracle,
        "summary": (
            f"killed={counts['killed']}, survived={counts['survived']}, "
            f"wrong_witness={counts['wrong_witness']}, compile_error={counts['compile_error']}, "
            f"equivalent={counts['equivalent']}, not_run={counts['not_run']}"
        ),
        "counts": counts,
        "by_target": by_target,
        "by_clause": by_clause,
        "mutants": rows,
        "survivors": survivors,
        "neighbor_controls": neighbor_rows,
        "baseline": base_res,
    }


SEMANTIC_MUTANT_OPERATORS: tuple[str, ...] = (
    "omit_guard",
    "swap_comparison_boundary",
    "drop_uniqueness_or_idempotency",
    "skip_rollback_or_compensation",
    "reorder_state_updates",
    "weaken_rounding_or_precision",
    "drop_lock_or_atomicity",
    "bypass_authorization_check",
    "truncate_or_drop_side_effect_check",
)

SEMANTIC_MUTANT_OUTCOMES: tuple[str, ...] = (
    "killed",
    "survived",
    "invalid",
    "equivalent",
    "unreached",
    "infra_error",
)

_COMPILE_OR_IMPORT_ERR_RE = re.compile(
    r"(?:SyntaxError|IndentationError|TabError|ImportError|ModuleNotFoundError|NameError)\s*:"
)
_ZERO_ASSERTIONS_RE = re.compile(r"\bRan 0 tests\b|\bcollected 0 items\b|\bno tests ran\b", re.IGNORECASE)


def _apply_line_patch(
    lines: list[str], start_lineno: int, end_lineno: int, replacement_lines: list[str]
) -> str:
    patched = lines[: start_lineno - 1] + replacement_lines + lines[end_lineno:]
    return "".join(patched)


def _indent_of(line: str) -> str:
    return line[: len(line) - len(line.lstrip(" \t"))]


def _is_valid_python_source(code: str) -> bool:
    try:
        compile(code, "<mutant>", "exec")
        return True
    except SyntaxError:
        return False


def generate_claim_mutants(
    source_text: str,
    *,
    claim_id: str,
    operators: list[str] | tuple[str, ...] | None = None,
    max_mutants: int = 20,
) -> list[dict[str, Any]]:
    """Deterministically generate syntax-valid semantic mutants targeted at `claim_id`."""
    if not isinstance(claim_id, str) or not claim_id.strip():
        raise ValueError("claim_id must be a nonblank string")
    if type(max_mutants) is not int or max_mutants < 1:
        raise ValueError("max_mutants must be a positive integer")
    if operators is not None:
        selected_ops = tuple(operators)
        unknown = [op for op in selected_ops if op not in SEMANTIC_MUTANT_OPERATORS]
        if unknown:
            raise ValueError(f"Unsupported semantic mutant operators: {unknown}")
    else:
        selected_ops = SEMANTIC_MUTANT_OPERATORS

    tree = ast.parse(source_text)
    lines = source_text.splitlines(keepends=True)
    candidates: list[dict[str, Any]] = []
    seen_sources: set[str] = {source_text}

    def _emit(op: str, lineno: int, desc: str, mutated: str, *, critical: bool = True) -> None:
        if op not in selected_ops or mutated in seen_sources:
            return
        if not _is_valid_python_source(mutated):
            return
        seen_sources.add(mutated)
        digest = hashlib.sha256(f"{claim_id}:{op}:{lineno}:{mutated}".encode("utf-8")).hexdigest()[:10]
        candidates.append(
            {
                "id": f"mut-{op}-{digest}",
                "claim_id": claim_id.strip(),
                "operator": op,
                "expectation": "must_kill",
                "critical": bool(critical),
                "line": lineno,
                "description": desc,
                "mutated_source": mutated,
            }
        )

    cmp_swap_map = {
        ast.Lt: ("<", "<="),
        ast.LtE: ("<=", "<"),
        ast.Gt: (">", ">="),
        ast.GtE: (">=", ">"),
        ast.Eq: ("==", "!="),
        ast.NotEq: ("!=", "=="),
    }

    # Walk AST to synthesize operator-guided semantic mutants
    for node in ast.walk(tree):
        if isinstance(node, ast.If) and node.lineno <= len(lines):
            indent = _indent_of(lines[node.lineno - 1])
            test_seg = ast.get_source_segment(source_text, node.test) or ""
            low_seg = test_seg.lower()
            body_text = " ".join((ast.get_source_segment(source_text, st) or "") for st in node.body).lower()

            if any(
                tok in low_seg or tok in body_text
                for tok in ("auth", "role", "owner", "admin", "permit", "allow", "permission")
            ):
                end_hd = getattr(node.test, "end_lineno", node.lineno)
                _emit(
                    "bypass_authorization_check",
                    node.lineno,
                    f"Bypass authorization predicate `{test_seg.strip()}`",
                    _apply_line_patch(lines, node.lineno, end_hd, [f"{indent}if False:\n"]),
                )

            if any(
                tok in low_seg or tok in body_text
                for tok in ("seen", "idemp", "dedup", "duplicate", "already", "exists", "applied", "retry")
            ):
                end_hd = getattr(node.test, "end_lineno", node.lineno)
                _emit(
                    "drop_uniqueness_or_idempotency",
                    node.lineno,
                    f"Disable uniqueness/idempotency check `{test_seg.strip()}`",
                    _apply_line_patch(lines, node.lineno, end_hd, [f"{indent}if False:\n"]),
                )

            if node.body and any(isinstance(st, (ast.Raise, ast.Return)) for st in node.body):
                end_hd = getattr(node.test, "end_lineno", node.lineno)
                _emit(
                    "omit_guard",
                    node.lineno,
                    f"Omit guard check `{test_seg.strip()}`",
                    _apply_line_patch(lines, node.lineno, end_hd, [f"{indent}if False:\n"]),
                )

        if isinstance(node, ast.Compare) and len(node.ops) == 1 and node.lineno <= len(lines):
            op_cls = type(node.ops[0])
            if op_cls in cmp_swap_map and node.end_lineno == node.lineno:
                old_tok, new_tok = cmp_swap_map[op_cls]
                orig_line = lines[node.lineno - 1]
                start_col = getattr(node, "col_offset", 0)
                idx = orig_line.find(old_tok, start_col)
                if idx != -1:
                    mutated_line = orig_line[:idx] + new_tok + orig_line[idx + len(old_tok) :]
                    _emit(
                        "swap_comparison_boundary",
                        node.lineno,
                        f"Swap comparison `{old_tok}` -> `{new_tok}`",
                        _apply_line_patch(lines, node.lineno, node.lineno, [mutated_line]),
                    )

        if isinstance(node, ast.Try) and node.handlers:
            for h in node.handlers:
                if h.body and getattr(h, "end_lineno", None):
                    h_indent = _indent_of(lines[h.body[0].lineno - 1])
                    start_l = h.body[0].lineno
                    end_l = h.body[-1].end_lineno or start_l
                    _emit(
                        "skip_rollback_or_compensation",
                        start_l,
                        "Skip exception rollback/compensation handler",
                        _apply_line_patch(lines, start_l, end_l, [f"{h_indent}pass\n"]),
                    )

        if isinstance(node, ast.With) and node.items:
            with_seg = " ".join(
                ast.get_source_segment(source_text, getattr(it, "context_expr", it)) or ""
                for it in node.items
            )
            if any(tok in with_seg.lower() for tok in ("lock", "atomic", "transaction", "mutex")):
                w_indent = _indent_of(lines[node.lineno - 1])
                last_ctx = getattr(node.items[-1], "context_expr", node.items[-1])
                _emit(
                    "drop_lock_or_atomicity",
                    node.lineno,
                    f"Drop lock/atomicity context `{with_seg.strip()}`",
                    _apply_line_patch(
                        lines,
                        node.lineno,
                        getattr(last_ctx, "end_lineno", node.lineno),
                        [f"{w_indent}if True:\n"],
                    ),
                )

        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call) and node.lineno <= len(lines):
            call_seg = (ast.get_source_segment(source_text, node.value) or "").lower()
            s_indent = _indent_of(lines[node.lineno - 1])
            start_l = node.lineno
            end_l = getattr(node, "end_lineno", start_l)
            if "rollback" in call_seg or "compensat" in call_seg or "undo" in call_seg:
                _emit(
                    "skip_rollback_or_compensation",
                    start_l,
                    f"Skip compensation call `{call_seg.strip()}`",
                    _apply_line_patch(lines, start_l, end_l, [f"{s_indent}pass\n"]),
                )
            elif any(tok in call_seg for tok in ("begin immediate", "begin exclusive", ".acquire(")):
                _emit(
                    "drop_lock_or_atomicity",
                    start_l,
                    f"Drop SQL/lock statement `{call_seg.strip()}`",
                    _apply_line_patch(lines, start_l, end_l, [f"{s_indent}pass\n"]),
                )
            elif any(
                tok in call_seg
                for tok in ("ledger", "audit", "insert", "update", "record", "write", "append")
            ):
                _emit(
                    "truncate_or_drop_side_effect_check",
                    start_l,
                    f"Drop secondary side-effect call `{call_seg.strip()}`",
                    _apply_line_patch(lines, start_l, end_l, [f"{s_indent}pass\n"]),
                )

        if (
            isinstance(node, ast.Call)
            and node.lineno <= len(lines)
            and getattr(node, "end_lineno", node.lineno) == node.lineno
        ):
            fn_seg = ast.get_source_segment(source_text, node.func) or ""
            low_fn = fn_seg.lower()
            if low_fn in ("round", "decimal", "fraction", "quantize_rational") or low_fn.endswith(
                ".quantize"
            ):
                orig_line = lines[node.lineno - 1]
                call_seg = ast.get_source_segment(source_text, node)
                if call_seg and node.args:
                    arg0 = ast.get_source_segment(source_text, node.args[0])
                    if arg0:
                        mutated_line = orig_line.replace(call_seg, f"int(float({arg0}))", 1)
                        _emit(
                            "weaken_rounding_or_precision",
                            node.lineno,
                            f"Weaken precision/rounding `{call_seg}` to `int(float(...))`",
                            _apply_line_patch(lines, node.lineno, node.lineno, [mutated_line]),
                        )

        body_stmts = getattr(node, "body", None)
        if isinstance(body_stmts, list) and len(body_stmts) >= 2:
            for idx in range(len(body_stmts) - 1):
                s1, s2 = body_stmts[idx], body_stmts[idx + 1]
                if not isinstance(s1, (ast.Assign, ast.AugAssign)) or not isinstance(
                    s2, (ast.Assign, ast.AugAssign)
                ):
                    continue
                if (
                    getattr(s1, "end_lineno", s1.lineno) == s1.lineno
                    and getattr(s2, "end_lineno", s2.lineno) == s2.lineno
                ):
                    if s2.lineno == s1.lineno + 1 and _indent_of(lines[s1.lineno - 1]) == _indent_of(
                        lines[s2.lineno - 1]
                    ):
                        _emit(
                            "reorder_state_updates",
                            s1.lineno,
                            f"Reorder adjacent state updates at lines {s1.lineno} and {s2.lineno}",
                            _apply_line_patch(
                                lines, s1.lineno, s2.lineno, [lines[s2.lineno - 1], lines[s1.lineno - 1]]
                            ),
                        )

    return candidates[:max_mutants]


def _copy_isolated_project(root: Path, work: Path, extra_include: list[str] | None = None) -> None:
    """Copy safe text/code files into `work` (never mutating `root` in place)."""
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [
            d
            for d in dirnames
            if not d.startswith(".")
            and d not in {"__pycache__", "venv", "node_modules", "build", "dist"}
            and not (Path(dirpath) / d).is_symlink()
        ]
        rel_dir = Path(dirpath).relative_to(root)
        for fn in filenames:
            rel = rel_dir / fn if rel_dir != Path(".") else Path(fn)
            if not _safe(rel):
                continue
            src = Path(dirpath) / fn
            if src.is_symlink() or not src.is_file():
                continue
            if rel.suffix in _FIXTURES or (extra_include and rel.as_posix() in extra_include):
                dst = work / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)


def _bucket_runner_result(
    *,
    code: int | None,
    timed_out: bool,
    error: str | None,
    truncated: bool,
    stdout: str,
    stderr: str,
) -> tuple[str, dict[str, Any]]:
    combined = f"{stdout}\n{stderr}"
    if timed_out or error or truncated or code is None or code >= 126:
        return "infra_error", {"timed_out": timed_out, "error": error, "truncated": truncated, "code": code}
    if _COMPILE_OR_IMPORT_ERR_RE.search(combined):
        return "invalid", {"reason": "compile_or_import_error", "code": code, "stderr": stderr[:400]}
    if _ZERO_ASSERTIONS_RE.search(combined):
        return "unreached", {"reason": "zero_tests_executed", "code": code}
    if code == 0:
        return "survived", {"code": 0}
    # A nonzero process status alone cannot distinguish assertion failures from crashes.
    if not re.search(r"(?m)^(?:E\s+)?(?:AssertionError\b|FAIL: test|FAILED .*::test.* - assert )", combined):
        return "infra_error", {"code": code, "reason": "no_discriminating_assertion", "stderr": stderr[:400]}
    return "killed", {"code": code, "stderr": stderr[:400]}


def run_submitted_mutant_campaign(
    root: Path,
    *,
    mode: str,
    source_rel: str,
    mutants: list[dict[str, Any]],
    runner_cmd: list[str],
    oracle_digest_fn: Callable[[], str] | None = None,
    actor: str = "agent",
    author: str | None = None,
    reviewer: str | None = None,
    timeout: float = 30.0,
) -> dict[str, Any]:
    """Run semantic/submitted mutants in isolated temp copies with strict outcome buckets and `oracle_insufficient`.

    `mode` must be `"oracle_calibration"` or `"production_mutation"`. Never mutates `root` in place.
    """
    if mode not in ("oracle_calibration", "production_mutation"):
        raise ValueError(f"Unsupported mutant campaign mode: {mode!r}")
    root_res = Path(root).resolve()
    rel_path = Path(source_rel)
    if not _safe(rel_path) or not (root_res / rel_path).is_file():
        raise ValueError(f"Invalid or missing source_rel: {source_rel!r}")
    if (root_res / rel_path).is_symlink() or any(
        (root_res / p).is_symlink() for p in rel_path.parents if p.parts
    ):
        raise ValueError(f"Symlink path rejected: {source_rel!r}")
    if not isinstance(mutants, list) or not mutants:
        raise ValueError("mutants must be a non-empty list")
    strings(runner_cmd, "runner_cmd")

    initial_oracle = oracle_digest_fn() if callable(oracle_digest_fn) else None
    counts = dict.fromkeys(SEMANTIC_MUTANT_OUTCOMES, 0)
    eff_author = (author or actor or "agent").strip()
    eff_reviewer = reviewer.strip() if isinstance(reviewer, str) and reviewer.strip() else None

    with tempfile.TemporaryDirectory(prefix="indraloom-sem-mut-") as tmp_root_str:
        tmp_root = Path(tmp_root_str)
        base_work = tmp_root / "baseline"
        base_out = tmp_root / "out-baseline"
        base_work.mkdir(parents=True, exist_ok=True)
        base_out.mkdir(parents=True, exist_ok=True)
        _copy_isolated_project(root_res, base_work, extra_include=[rel_path.as_posix()])

        base_run = execute(
            runner_cmd,
            base_work,
            base_out,
            timeout,
            env={"PYTHONPATH": str(base_work), "PYTHONDONTWRITEBYTECODE": "1"},
        )
        if callable(oracle_digest_fn) and oracle_digest_fn() != initial_oracle:
            return {
                "kind": "mutation",
                "status": "fail",
                "mode": mode,
                "reason": "oracle_mutated_during_challenge",
                "oracle_insufficient": True,
                "reason_codes": ["oracle_mutated_during_challenge"],
                "counts": counts,
                "details": {"evidence_type": "mutation", "mode": mode, "oracle_insufficient": True},
            }
        base_bucket, base_info = _bucket_runner_result(
            code=base_run["code"],
            timed_out=base_run["timed_out"],
            error=base_run["error"],
            truncated=base_run["truncated"],
            stdout=base_run["stdout"],
            stderr=base_run["stderr"],
        )
        if base_run["code"] != 0 or base_bucket != "survived":
            return {
                "kind": "mutation",
                "status": "inconclusive",
                "mode": mode,
                "reason": "baseline_unreached" if base_bucket == "unreached" else "baseline_failed",
                "oracle_insufficient": False,
                "reason_codes": ["baseline_failed"],
                "counts": counts,
                "baseline": base_info,
                "details": {"evidence_type": "mutation", "mode": mode, "oracle_insufficient": False},
            }

        results: list[dict[str, Any]] = []
        survivors: list[dict[str, Any]] = []
        reason_codes: list[str] = []

        for idx, mut in enumerate(mutants):
            mid = str(mut.get("id") or f"mut-{idx + 1}")
            claim_id = str(mut.get("claim_id") or "")
            operator = str(mut.get("operator") or "custom")
            expectation = str(mut.get("expectation") or "must_kill")
            critical = bool(mut.get("critical", expectation == "must_kill"))
            justification = mut.get("justification")
            mutated_src = mut.get("mutated_source")
            mut_details: dict[str, Any] = {}

            if expectation in ("equivalent", "known_equivalent"):
                independent_rev = eff_reviewer is not None and eff_reviewer != eff_author
                has_just = isinstance(justification, str) and bool(justification.strip())
                if independent_rev and has_just:
                    outcome = "equivalent"
                    mut_details = {"reviewer": eff_reviewer, "justification": justification.strip()}
                else:
                    outcome = "survived"
                    reason_codes.append("self_equivalent_forbidden")
                    mut_details = {"error": "self_equivalent_forbidden"}
            elif isinstance(mutated_src, str) and mutated_src == (root_res / rel_path).read_text(
                encoding="utf-8"
            ):
                outcome, mut_details = "invalid", {"reason": "unchanged_mutant"}
            elif not isinstance(mutated_src, str) or not _is_valid_python_source(mutated_src):
                outcome = "invalid"
                mut_details = {"reason": "syntax_error_in_mutant"}
            else:
                m_work = tmp_root / f"m-{idx:03d}"
                m_out = tmp_root / f"out-{idx:03d}"
                m_work.mkdir(parents=True, exist_ok=True)
                m_out.mkdir(parents=True, exist_ok=True)
                shutil.copytree(
                    base_work,
                    m_work,
                    dirs_exist_ok=True,
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
                )
                target_file = m_work / rel_path
                target_file.write_text(mutated_src, encoding="utf-8")

                m_run = execute(
                    runner_cmd,
                    m_work,
                    m_out,
                    timeout,
                    env={"PYTHONPATH": str(m_work), "PYTHONDONTWRITEBYTECODE": "1"},
                )
                if callable(oracle_digest_fn) and oracle_digest_fn() != initial_oracle:
                    return {
                        "kind": "mutation",
                        "status": "fail",
                        "mode": mode,
                        "reason": "oracle_mutated_during_challenge",
                        "oracle_insufficient": True,
                        "reason_codes": ["oracle_mutated_during_challenge"],
                        "counts": counts,
                        "details": {"evidence_type": "mutation", "mode": mode, "oracle_insufficient": True},
                    }
                outcome, mut_details = _bucket_runner_result(
                    code=m_run["code"],
                    timed_out=m_run["timed_out"],
                    error=m_run["error"],
                    truncated=m_run["truncated"],
                    stdout=m_run["stdout"],
                    stderr=m_run["stderr"],
                )

            counts[outcome] += 1
            row = {
                "id": mid,
                "claim_id": claim_id,
                "operator": operator,
                "expectation": expectation,
                "critical": critical,
                "outcome": outcome,
                "details": mut_details,
            }
            results.append(row)
            if outcome == "survived":
                survivors.append(row)

    critical_survivors = [s for s in survivors if s.get("critical") or s.get("expectation") == "must_kill"]
    oracle_insufficient = bool(critical_survivors) or (counts["killed"] == 0 and counts["survived"] > 0)
    if oracle_insufficient:
        reason_codes.append("oracle_insufficient")
    has_incomplete = counts["invalid"] > 0 or counts["unreached"] > 0 or counts["infra_error"] > 0

    if oracle_insufficient:
        status = "fail"
        reason = "oracle_insufficient"
    elif has_incomplete or counts["killed"] == 0:
        status = "inconclusive"
        reason = "incomplete_mutation_execution"
    else:
        status = "pass"
        reason = "all_critical_mutants_killed"

    dedup_reasons = list(dict.fromkeys(reason_codes or [reason]))
    summary = (
        f"[{mode}] killed={counts['killed']}, survived={counts['survived']}, "
        f"invalid={counts['invalid']}, equivalent={counts['equivalent']}, "
        f"unreached={counts['unreached']}, infra_error={counts['infra_error']}"
    )
    return {
        "id": f"semantic-mutation-{mode}",
        "kind": "mutation",
        "status": status,
        "count": len(results),
        "mode": mode,
        "reason": reason,
        "reason_codes": dedup_reasons,
        "oracle_insufficient": oracle_insufficient,
        "counts": counts,
        "mutants": results,
        "survivors": survivors,
        "summary": summary,
        "details": {
            "evidence_type": "mutation",
            "mode": mode,
            "oracle_insufficient": oracle_insufficient,
            "reason_codes": dedup_reasons,
            "counts": counts,
            "killed": counts["killed"],
            "survived": counts["survived"],
            "critical_survivors": len(critical_survivors),
            "mutants_tested": len(results),
            "survivors": survivors,
            "fingerprint": critical_survivors[0]["id"]
            if critical_survivors
            else (results[0]["id"] if results else None),
        },
    }


def semantic_check(check: dict, root: Path, out: Path) -> dict:
    """Use the same isolated execution path for submitted and generated semantic mutants."""
    rel = check["source"]
    src = (root / rel).resolve(strict=True)
    if not src.is_relative_to(root.resolve()):
        raise ValueError("source escapes project")
    original = src.read_text(encoding="utf-8")
    mutants = check.get("mutants")
    if mutants is None:
        mutants = generate_claim_mutants(
            original, claim_id=check["claim_id"], operators=check.get("operators")
        )
    result = run_submitted_mutant_campaign(
        root,
        mode="production_mutation",
        source_rel=rel,
        mutants=mutants,
        runner_cmd=check["argv"],
        timeout=check.get("timeout", 60),
    )
    result.setdefault("count", 0)
    result.setdefault("summary", result["reason"])
    result["details"]["mutants"] = result.get("mutants", [])
    return result
