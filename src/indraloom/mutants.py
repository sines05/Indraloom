"""First-order Python mutations in fresh, explicitly populated worktrees."""

from collections.abc import Callable
from dataclasses import dataclass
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
