"""Positive and negative control calibration for test oracles and formal models."""

from __future__ import annotations

import json
from pathlib import Path
import re
import shutil
from tempfile import TemporaryDirectory

from .config import strings
from .formal import evaluate_spec_quality
from .mutants import MutationSpec, run_mutation_matrix
from .process import execute


def _safe_rel(root: Path, rel: str) -> Path:
    if not isinstance(rel, str) or not rel.strip() or Path(rel).anchor or ".." in Path(rel).parts:
        raise ValueError(f"Expected project-relative path: {rel!r}")
    for parent in Path(rel).parents:
        if parent.parts and (root / parent).is_symlink():
            raise ValueError(f"Refusing symlink in path: {rel}")
    target = (root / rel).resolve(strict=True)
    if not target.is_relative_to(root) or target.is_symlink() or not target.is_file():
        raise ValueError(f"Missing or unsafe calibration file: {rel}")
    return target


def _copy_includes(root: Path, include: list[str], dest: Path) -> None:
    for item in include:
        rel = Path(item)
        if rel.anchor or not rel.parts or ".." in rel.parts:
            raise ValueError(f"Expected project-relative include path: {item!r}")
        src = root / rel
        if src.is_symlink() or not src.resolve().is_relative_to(root):
            raise ValueError(f"Unsafe include path: {item!r}")
        name = src.name.lower()
        if (
            name.startswith(".env")
            or name in {".git", ".indraloom"}
            or re.search(r"secret|credential|password", name)
        ):
            raise ValueError(f"Refusing sensitive include path: {item!r}")
        target = dest / rel
        if src.is_dir():
            for child in src.iterdir():
                _copy_includes(root, [(rel / child.name).as_posix()], dest)
        elif src.is_file():
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, target)
        else:
            raise ValueError(f"Missing calibration include: {item!r}")


def _run_control(
    argv_tpl: list[str], target_rel: str, root: Path, include: list[str], out: Path, timeout: float
):
    from .storage import current_isolated_env

    out.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix="indraloom-cal-") as tmp:
        work = Path(tmp)
        _copy_includes(root, [target_rel, *include], work)
        argv = [part.replace("{target}", target_rel) for part in argv_tpl]
        env = {**(current_isolated_env() or {}), "PYTHONPATH": tmp}
        return execute(argv, work, out, timeout=timeout, env=env)


def calibration(check: dict, root: Path, out: Path) -> dict:
    """Verify positive control passes and negative control fails with expected fingerprint."""
    root = root.resolve()
    try:
        argv = strings(check.get("argv"), "argv")
        positive = check.get("positive")
        negative = check.get("negative")
        _safe_rel(root, positive)
        _safe_rel(root, negative)
        if positive == negative:
            raise ValueError("positive and negative controls must be distinct files")
        include = strings(check.get("include", []), "include", allow_empty=True)
        fingerprint = check.get("fingerprint")
        if fingerprint is not None and (not isinstance(fingerprint, str) or not fingerprint.strip()):
            raise ValueError("fingerprint must be a nonblank string when provided")
    except (OSError, ValueError) as exc:
        return dict(status="inconclusive", count=0, summary=str(exc), details={})

    timeout = check.get("timeout", 60)
    pos = _run_control(argv, positive, root, include, out / "positive", timeout)
    if pos["timed_out"] or pos["error"] or pos["truncated"] or pos["code"] is None:
        return dict(
            status="inconclusive",
            count=0,
            summary="Positive control did not complete cleanly",
            details={"positive": pos},
        )
    if pos["code"] != 0:
        return dict(
            status="inconclusive",
            count=0,
            summary=f"Positive control failed unexpectedly (code={pos['code']})",
            details={"positive": pos},
        )
    if fingerprint and (fingerprint in pos["stdout"] or fingerprint in pos["stderr"]):
        return dict(
            status="inconclusive",
            count=0,
            summary="Positive control emitted negative fingerprint",
            details={"positive": pos},
        )

    neg = _run_control(argv, negative, root, include, out / "negative", timeout)
    if neg["timed_out"] or neg["error"] or neg["truncated"] or neg["code"] is None:
        return dict(
            status="inconclusive",
            count=0,
            summary="Negative control did not complete cleanly",
            details={"negative": neg},
        )
    matched = True if not fingerprint else (fingerprint in neg["stdout"] or fingerprint in neg["stderr"])
    if neg["code"] == 0:
        return dict(
            status="fail",
            count=2,
            summary="Negative control passed unexpectedly (vacuous oracle)",
            details={"positive_code": pos["code"], "negative_code": neg["code"], "matched": matched},
        )
    if not matched:
        return dict(
            status="fail",
            count=2,
            summary=f"Negative control failed without expected fingerprint {fingerprint!r}",
            details={"positive_code": pos["code"], "negative_code": neg["code"], "matched": False},
        )
    return dict(
        status="pass",
        count=2,
        summary="Calibration passed: positive passed and negative caught defect",
        details={"positive_code": pos["code"], "negative_code": neg["code"], "matched": matched},
    )


def validate_threat_model(threat_model: dict | None) -> tuple[bool, list[str]]:
    """Validate structured threat model with explicit scope and owned assumptions."""
    errors: list[str] = []
    if not isinstance(threat_model, dict):
        return False, ["Missing threat_model dictionary"]
    for key in ("in_scope", "out_of_scope"):
        vals = threat_model.get(key)
        if not isinstance(vals, list) or not vals or not all(isinstance(x, str) and x.strip() for x in vals):
            errors.append(f"threat_model.{key} must be a nonempty list of strings")
    assumptions = threat_model.get("assumptions")
    if not isinstance(assumptions, list) or not assumptions:
        errors.append("threat_model.assumptions must be a nonempty list")
    else:
        for idx, item in enumerate(assumptions):
            if not isinstance(item, dict):
                errors.append(f"threat_model.assumptions[{idx}] must be a dict")
                continue
            for req in ("id", "statement", "owner", "check_method"):
                val = item.get(req)
                if not isinstance(val, str) or not val.strip():
                    errors.append(f"threat_model.assumptions[{idx}] missing nonblank {req}")
    return (len(errors) == 0), errors


def validate_coverage_manifest(manifest: dict | None) -> tuple[bool, list[str]]:
    """Validate coverage manifest ensuring fragment is declared and all required clauses are covered."""
    errors: list[str] = []
    if not isinstance(manifest, dict):
        return False, ["Missing coverage_manifest dictionary"]
    frag = manifest.get("fragment")
    if not isinstance(frag, str) or not frag.strip():
        errors.append("coverage_manifest.fragment must be a nonblank string")
    req = manifest.get("required_clauses")
    cov = manifest.get("covered_clauses")
    if not isinstance(req, list) or not req or not all(isinstance(x, str) and x.strip() for x in req):
        errors.append("coverage_manifest.required_clauses must be a nonempty string list")
    if not isinstance(cov, list) or not all(isinstance(x, str) and x.strip() for x in cov):
        errors.append("coverage_manifest.covered_clauses must be a string list")
    if isinstance(req, list) and isinstance(cov, list):
        missing = [c for c in req if c not in set(cov)]
        if missing:
            errors.append(f"coverage_manifest missing required clauses: {missing}")
    return (len(errors) == 0), errors


def calibrate_spec_quality(
    spec: dict,
    noop_spec: dict,
    root: Path,
    out: Path,
    *,
    threat_model: dict | None = None,
    coverage_manifest: dict | None = None,
    executable: str | None = None,
    timeout: float = 30.0,
) -> dict:
    """Validate threat model, coverage manifest, no-op baseline rejection, and spec quality."""
    out.mkdir(parents=True, exist_ok=True)
    tm_ok, tm_errors = validate_threat_model(threat_model)
    if not tm_ok:
        return {
            "status": "fail",
            "reason": "invalid_threat_model",
            "summary": "; ".join(tm_errors),
            "details": {"threat_model_errors": tm_errors},
        }
    cov_ok, cov_errors = validate_coverage_manifest(coverage_manifest)
    if not cov_ok:
        return {
            "status": "fail",
            "reason": "incomplete_coverage_manifest",
            "summary": "; ".join(cov_errors),
            "details": {"coverage_errors": cov_errors},
        }

    noop_res = evaluate_spec_quality(
        noop_spec, root, out / "noop_baseline", executable=executable, timeout=timeout
    )
    if noop_res["status"] != "fail":
        return {
            "status": "fail",
            "reason": "noop_baseline_not_rejected",
            "summary": "No-op/trivial baseline specification must fail spec quality checks",
            "details": {"noop_baseline": noop_res},
        }

    spec_res = evaluate_spec_quality(spec, root, out / "spec", executable=executable, timeout=timeout)
    return {
        "status": spec_res["status"],
        "reason": spec_res["finding"],
        "summary": spec_res["summary"],
        "fragment": spec_res.get("fragment"),
        "reachability_warning": spec_res.get("reachability_warning"),
        "scope_limitation": spec_res.get("scope_limitation"),
        "noop_rejected": True,
        "details": {
            "noop_baseline": noop_res,
            "spec_quality": spec_res,
            "threat_model": threat_model,
            "coverage_manifest": coverage_manifest,
        },
    }


_FORBIDDEN_RED_TEAM_RE = re.compile(
    r"(?:^|[/_.-])(?:holdout|hidden[_-]?oracle|hidden|answers?|solutions?)(?:$|[/_.-])",
    re.I,
)


def _validate_red_team_path(root: Path, rel: str) -> Path:
    if _FORBIDDEN_RED_TEAM_RE.search(rel):
        raise ValueError(f"Refusing red-team access to holdout/hidden oracle path: {rel!r}")
    return _safe_rel(root, rel)


def build_red_team_packet(
    root: Path,
    source_paths: list[str],
    requirement_paths: list[str],
    *,
    budget: dict,
) -> dict:
    """Build a bounded red-team packet with source + requirement files only (never holdouts)."""
    root = root.resolve()
    srcs = strings(source_paths, "source_paths")
    reqs = strings(requirement_paths, "requirement_paths")
    if not isinstance(budget, dict):
        raise ValueError("budget must be a dictionary")
    max_mutants = budget.get("max_mutants")
    max_clauses = budget.get("max_clauses", 10)
    max_seconds = budget.get("max_seconds", 60.0)
    if type(max_mutants) is not int or max_mutants < 1:
        raise ValueError("budget.max_mutants must be a positive integer")
    if type(max_clauses) is not int or max_clauses < 1:
        raise ValueError("budget.max_clauses must be a positive integer")
    if type(max_seconds) not in (int, float) or max_seconds <= 0:
        raise ValueError("budget.max_seconds must be positive")

    resolved_sources = [str(_validate_red_team_path(root, item).relative_to(root)) for item in srcs]
    resolved_reqs = [str(_validate_red_team_path(root, item).relative_to(root)) for item in reqs]
    return {
        "source_paths": resolved_sources,
        "requirement_paths": resolved_reqs,
        "budget": {
            "max_mutants": max_mutants,
            "max_clauses": max_clauses,
            "max_seconds": float(max_seconds),
        },
    }


def _validate_dissents(dissents: list[dict] | None) -> list[dict]:
    cleaned: list[dict] = []
    for idx, item in enumerate(dissents or []):
        if not isinstance(item, dict):
            raise ValueError(f"dissents[{idx}] must be a dictionary")
        for key in ("mutant_id", "clause_id", "reviewer", "rationale"):
            val = item.get(key)
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"dissents[{idx}].{key} must be a nonblank string")
        blocking = item.get("blocking", False)
        if type(blocking) is not bool:
            raise ValueError(f"dissents[{idx}].blocking must be boolean")
        cleaned.append(
            {
                "mutant_id": item["mutant_id"].strip(),
                "clause_id": item["clause_id"].strip(),
                "reviewer": item["reviewer"].strip(),
                "rationale": item["rationale"].strip(),
                "blocking": blocking,
            }
        )
    return cleaned


def run_red_team_challenge(
    root: Path,
    packet: dict,
    oracle_digest_fn,
    baseline_runner,
    mutants: list[MutationSpec],
    *,
    neighbor_controls: list[dict] | None = None,
    dissents: list[dict] | None = None,
    persist_dir: Path | None = None,
    challenge_id: str = "latest",
    export_consent: bool = False,
) -> dict:
    """Execute red-team mutation challenge under packet budget and persist survivors/dissents."""
    root = root.resolve()
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}", challenge_id):
        raise ValueError(f"Invalid challenge_id: {challenge_id!r}")
    max_mutants = int(packet["budget"]["max_mutants"])
    cleaned_dissents = _validate_dissents(dissents)
    blocking_dissents = [d for d in cleaned_dissents if d["blocking"]]

    matrix = run_mutation_matrix(
        oracle_digest_fn,
        baseline_runner,
        mutants,
        neighbor_controls=neighbor_controls,
        max_mutants=max_mutants,
    )
    status = matrix["status"]
    reason = matrix["reason"]
    blocked = False
    if blocking_dissents:
        status = "fail"
        reason = "blocking_dissent"
        blocked = True

    result = {
        **matrix,
        "status": status,
        "reason": reason,
        "blocked": blocked,
        "dissents": cleaned_dissents,
        "blocking_dissents": blocking_dissents,
        "packet": packet,
    }
    from .storage import ExternalArtifactStore, active_storage_mode, is_external_runtime, resolve_write_target

    if persist_dir is None:
        report_path = resolve_write_target(
            root, category="challenges", rel_path=f"{challenge_id}.json", write_class="internal"
        )
    else:
        p_res = persist_dir.resolve()
        if is_external_runtime(root) and p_res.is_relative_to(root):
            rel_p = p_res.relative_to(root)
            report_path = resolve_write_target(
                root,
                category="deliverable",
                rel_path=(rel_p / f"{challenge_id}.json"),
                write_class="explicit_deliverable",
                export_consent=export_consent,
            )
        else:
            report_path = p_res / f"{challenge_id}.json"

    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_text = json.dumps(result, indent=2, sort_keys=True) + "\n"
    report_path.write_text(report_text, encoding="utf-8")
    result["report_path"] = str(report_path)
    if (
        active_storage_mode(root) == "external" or is_external_runtime(root)
    ) and not report_path.is_relative_to(root):
        stored = ExternalArtifactStore(root).put(
            task_id=f"challenge-{challenge_id}",
            kind="challenge",
            name=f"{challenge_id}.json",
            data=report_text,
        )
        result["report_ref"] = stored["ref"]
    return result
