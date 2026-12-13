"""Positive and negative control calibration for test oracles and formal models."""

from __future__ import annotations

from pathlib import Path
import re
import shutil
from tempfile import TemporaryDirectory

from .config import strings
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
    out.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix="indraloom-cal-") as tmp:
        work = Path(tmp)
        _copy_includes(root, [target_rel, *include], work)
        argv = [part.replace("{target}", target_rel) for part in argv_tpl]
        return execute(argv, work, out, timeout=timeout, env={"PYTHONPATH": tmp})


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
