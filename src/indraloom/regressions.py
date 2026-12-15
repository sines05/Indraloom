"""Crystallize discovered failures into a replayable regression corpus."""

from __future__ import annotations

import json
from pathlib import Path
import re
import sys

from .config import identifier, load
from .core import _runs, explain
from .exploration import replay
from .journey import journey
from .process import execute


_SUPPORTED_KINDS = ("property", "stateful", "fault", "hypothesis", "journey", "alignment")


def _regressions_dir(root: Path) -> Path:
    from .storage import resolve_write_target

    return resolve_write_target(
        root, category="regressions", rel_path="case.json", write_class="internal"
    ).parent


def _safe_rel(root: Path, rel: str, suffix: str | None = None) -> Path:
    if not isinstance(rel, str) or not rel.strip() or Path(rel).anchor or ".." in Path(rel).parts:
        raise ValueError(f"Expected project-relative path: {rel!r}")
    target = (root / rel).resolve(strict=True)
    if not target.is_relative_to(root) or not target.is_file():
        raise ValueError(f"Missing or outside-project file: {rel}")
    if suffix and target.suffix != suffix:
        raise ValueError(f"Expected {suffix} file: {rel}")
    return target


def _slugify(text: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9._-]+", "-", text).strip(".-")
    return identifier(cleaned[:80] or "case")


def _extract_from_run(
    root: Path, run_id: str | None, check_id: str | None
) -> tuple[str, str, str, dict, str]:
    if not check_id:
        raise ValueError("Expected --check when crystallizing from a run")
    recorded = explain(root, check_id, run_id)
    ev = recorded["evidence"]
    kind = ev["kind"]
    if kind not in _SUPPORTED_KINDS:
        raise ValueError(f"Cannot crystallize check kind {kind!r}")
    config_checks = load(root)["checks"]
    check_cfg = config_checks.get(check_id)
    if not check_cfg or check_cfg["kind"] != kind:
        raise ValueError(f"Check {check_id!r} missing or kind changed in indraloom.toml")

    if kind in ("property", "stateful", "fault"):
        case_dir = ev.get("details", {}).get("case_dir")
        if not isinstance(case_dir, str) or not re.fullmatch(r"case-\d{4}", case_dir):
            raise ValueError(f"Check {check_id!r} has no recorded case_dir to crystallize")
        req_path = _runs(root) / recorded["run"] / check_id / case_dir / "request.json"
        request = json.loads(req_path.read_text(encoding="utf-8"))
        return kind, check_id, check_cfg["driver"], request, recorded["run"]
    if kind == "hypothesis":
        ce = ev.get("details", {}).get("counterexample")
        if not isinstance(ce, dict):
            raise ValueError(f"Check {check_id!r} has no recorded counterexample")
        return kind, check_id, check_cfg["driver"], ce, recorded["run"]
    # journey
    spec = {k: v for k, v in check_cfg.items() if k in ("path", "steps", "widths", "audit", "timeout")}
    return kind, check_id, check_cfg["path"], spec, recorded["run"]


def _extract_from_lab(root: Path, lab_id: str) -> tuple[str, str, str, dict, str]:
    from .storage import runtime_subdir

    lab_dir = runtime_subdir(root, "lab")
    if lab_dir.resolve() != lab_dir or not lab_dir.is_dir():
        raise ValueError("No lab runs available")
    if lab_id == "latest":
        dirs = sorted(d for d in lab_dir.iterdir() if d.is_dir())
        if not dirs:
            raise ValueError("No lab runs available")
        folder = dirs[-1]
    else:
        folder = lab_dir / lab_id
    lab_file = folder / "lab.json"
    if lab_file.resolve() != lab_file or not lab_file.is_file():
        raise ValueError(f"Missing lab report: {lab_id}")
    payload = json.loads(lab_file.read_text(encoding="utf-8"))
    check = payload["check"]
    ev = payload["result"]
    kind = check["kind"]
    if kind not in _SUPPORTED_KINDS:
        raise ValueError(f"Cannot crystallize lab check kind {kind!r}")
    if kind in ("property", "stateful", "fault"):
        case_dir = ev.get("details", {}).get("case_dir")
        if not isinstance(case_dir, str) or not re.fullmatch(r"case-\d{4}", case_dir):
            raise ValueError("Lab run has no recorded case_dir to crystallize")
        req_path = folder / check["id"] / case_dir / "request.json"
        return (
            kind,
            check["id"],
            check["driver"],
            json.loads(req_path.read_text(encoding="utf-8")),
            payload["run"],
        )
    if kind == "hypothesis":
        ce = ev.get("details", {}).get("counterexample")
        if not isinstance(ce, dict):
            raise ValueError("Lab run has no recorded counterexample")
        return kind, check["id"], check["driver"], ce, payload["run"]
    spec = {k: v for k, v in check.items() if k in ("path", "steps", "widths", "audit", "timeout")}
    return kind, check["id"], check["path"], spec, payload["run"]


def crystallize(
    root: Path,
    *,
    run_id: str | None = None,
    check_id: str | None = None,
    lab_id: str | None = None,
    name: str | None = None,
    manual: dict | None = None,
    note: str = "",
    overwrite: bool = False,
    task_id: str | None = None,
) -> dict:
    """Persist a failing counterexample or scenario under .indraloom/regressions/ or external storage."""
    from .storage import ExternalArtifactStore, resolve_write_target

    root = root.resolve()
    if manual is not None:
        kind = manual.get("kind")
        if kind not in _SUPPORTED_KINDS:
            raise ValueError(f"Unsupported regression kind: {kind!r}")
        driver = manual.get("driver", "")
        request = manual.get("request")
        if not isinstance(request, dict):
            raise ValueError("Expected dict request")
        source_check = manual.get("source_check") or f"manual-{kind}"
        created_from = "manual"
    elif lab_id is not None:
        kind, source_check, driver, request, created_from = _extract_from_lab(root, lab_id)
    else:
        kind, source_check, driver, request, created_from = _extract_from_run(root, run_id, check_id)

    if kind == "journey":
        _safe_rel(root, request.get("path", driver))
    else:
        _safe_rel(root, driver, ".py")

    slug = identifier(name) if name else _slugify(f"{source_check}-{created_from}")
    target = resolve_write_target(
        root, category="regressions", rel_path=f"{slug}.json", write_class="internal"
    )
    reg_dir = target.parent
    reg_dir.mkdir(parents=True, exist_ok=True)
    if target.exists() and not overwrite:
        disp = target.relative_to(root).as_posix() if target.is_relative_to(root) else str(target)
        raise ValueError(f"Regression already exists: {disp}")

    record = {
        "version": 1,
        "id": slug,
        "kind": kind,
        "source_check": source_check,
        "driver": driver,
        "request": request,
        "created_from": created_from,
    }
    if note.strip():
        record["note"] = note.strip()

    record_text = json.dumps(record, indent=2, allow_nan=False) + "\n"
    tmp = reg_dir / f"{slug}.tmp"
    tmp.write_text(record_text, encoding="utf-8")
    tmp.replace(target)
    if target.is_relative_to(root):
        return {"id": slug, "path": target.relative_to(root).as_posix(), "kind": kind}
    stored = ExternalArtifactStore(root).put(
        task_id=task_id or f"regression-{slug}",
        kind="regression",
        name=f"{slug}.json",
        data=record_text,
    )
    return {"id": slug, "path": stored["ref"], "external_path": str(target), "kind": kind}


def _replay_hypothesis(driver: Path, case: dict, root: Path, out: Path, timeout: float) -> dict:
    script = (
        "import json, runpy, sys\n"
        "from copy import deepcopy\n"
        "from pathlib import Path\n"
        "drv, data = json.load(sys.stdin)\n"
        "sys.path[:0] = [str(Path(drv).parent), str(Path.cwd())]\n"
        "fn = runpy.run_path(drv)['property']\n"
        "res = fn(deepcopy(data))\n"
        "if type(res) is not bool:\n"
        "    raise TypeError('property(data) must return bool')\n"
        "print(json.dumps({'ok': res}))\n"
    )
    from .storage import current_isolated_env

    run = execute(
        [sys.executable, "-I", "-c", script],
        root,
        out,
        timeout=timeout,
        env=current_isolated_env(),
        stdin=json.dumps([str(driver), case], allow_nan=False),
    )
    if run["timed_out"] or run["error"] or run["code"] != 0:
        return {"status": "inconclusive", "summary": run["error"] or run["stderr"].strip()[:300] or "Error"}
    payload = json.loads(run["stdout"])
    ok = payload.get("ok") is True
    return {"status": "pass" if ok else "fail", "summary": "ok" if ok else "Property returned False"}


def _validate_case(data: object, source: str) -> dict:
    if not isinstance(data, dict) or data.get("version") != 1:
        raise ValueError(f"{source}: expected regression schema version 1")
    cid = identifier(data.get("id"))
    kind = data.get("kind")
    if kind not in _SUPPORTED_KINDS:
        raise ValueError(f"{source}: unsupported kind {kind!r}")
    if not isinstance(data.get("driver"), str) or not data["driver"].strip():
        raise ValueError(f"{source}: expected nonblank driver/path")
    if not isinstance(data.get("request"), dict):
        raise ValueError(f"{source}: expected dict request")
    return {**data, "id": cid}


def regression(check: dict, root: Path, out: Path) -> dict:
    """Replay every crystallized regression case under corpus."""
    root = root.resolve()
    corpus_rel = check.get("corpus", ".indraloom/regressions")
    try:
        if not isinstance(corpus_rel, str) or not corpus_rel.strip() or ".." in Path(corpus_rel).parts:
            raise ValueError("Expected project-relative corpus path")
        if corpus_rel == ".indraloom/regressions":
            corpus_path = _regressions_dir(root).resolve()
            if not corpus_path.exists() and (root / corpus_rel).exists():
                corpus_path = (root / corpus_rel).resolve()
        else:
            corpus_path = (root / corpus_rel).resolve()
            if not corpus_path.is_relative_to(root):
                raise ValueError("Corpus path escapes project root")
        if not corpus_path.exists():
            return dict(status="inconclusive", count=0, summary="No regression corpus found", details={})
        if corpus_path.is_file():
            files = [corpus_path]
        elif corpus_path.is_dir():
            if corpus_rel != ".indraloom/regressions" and corpus_path != (root / corpus_rel):
                raise ValueError("Refusing symlink in corpus directory")
            files = sorted(p for p in corpus_path.glob("*.json") if p.is_file() and not p.is_symlink())
        else:
            raise ValueError("Invalid corpus path")
        if not files:
            return dict(status="inconclusive", count=0, summary="Regression corpus is empty", details={})
        cases = [_validate_case(json.loads(f.read_text(encoding="utf-8")), f.name) for f in files]
    except (OSError, ValueError, TypeError) as exc:
        return dict(status="inconclusive", count=0, summary=str(exc), details={})

    timeout = check.get("timeout", 60)
    results = []
    failed = []
    errored = []
    for case in cases:
        cid = case["id"]
        kind = case["kind"]
        case_out = out / cid
        case_out.mkdir(parents=True, exist_ok=True)
        try:
            if kind in ("property", "stateful", "fault"):
                _safe_rel(root, case["driver"], ".py")
                res = replay(
                    {"id": cid, "kind": kind, "driver": case["driver"], "timeout": timeout},
                    root,
                    case_out,
                    case["request"],
                )
            elif kind == "hypothesis":
                drv = _safe_rel(root, case["driver"], ".py")
                res = _replay_hypothesis(drv, case["request"], root, case_out, timeout)
            elif kind == "alignment":
                from .assurance.alignment import run_alignment_case

                req = case["request"]
                drv = _safe_rel(root, case["driver"], ".py")
                cand_argv = req.get("candidate") or [sys.executable, str(drv)]
                res = run_alignment_case(
                    req["reference"],
                    cand_argv,
                    req["case"],
                    root,
                    case_out,
                    projection=req.get("projection"),
                    normalizer=req.get("normalizer", "identity"),
                    error_taxonomy=req.get("error_taxonomy"),
                    effect_mode=req.get("effect_mode", "ordered"),
                    seed=int(req.get("seed", 0)),
                    timeout=timeout,
                )
            else:
                res = journey(
                    {"id": cid, "kind": "journey", "timeout": timeout, **case["request"]}, root, case_out
                )
        except (OSError, ValueError, RuntimeError, TypeError) as exc:
            res = {"status": "inconclusive", "summary": str(exc)}
        status = res.get("status", "inconclusive")
        results.append({"id": cid, "kind": kind, "status": status, "summary": res.get("summary", "")})
        if status == "fail":
            failed.append(cid)
        elif status != "pass":
            errored.append(cid)

    if errored:
        status = "inconclusive"
    elif failed:
        status = "fail"
    else:
        status = "pass"
    passed = sum(1 for r in results if r["status"] == "pass")
    return dict(
        status=status,
        count=len(results),
        summary=f"{passed}/{len(results)} regression cases passed"
        + (f"; failed: {', '.join(failed)}" if failed else "")
        + (f"; inconclusive: {', '.join(errored)}" if errored else ""),
        details={"cases": results, "failed": failed, "errored": errored},
    )
