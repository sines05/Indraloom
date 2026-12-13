"""Compare saved screenshots or capture a local page in Chromium."""

import json
from pathlib import Path
import re
import shutil
import struct
import sys

from .process import execute


_MAX_PIXELS = 16_777_216


def _local(root: Path, name: str) -> Path:
    path = (root / name).resolve(strict=True)
    if not path.is_relative_to(root.resolve()) or not path.is_file():
        raise ValueError(f"Expected a file inside the project: {name}")
    return path


def _local_dir(root: Path, name: str) -> Path:
    if not isinstance(name, str) or not name.strip() or Path(name).anchor or ".." in Path(name).parts:
        raise ValueError(f"Expected a project-relative directory: {name!r}")
    path = (root / name).resolve()
    if not path.is_relative_to(root.resolve()) or path != (root / name):
        raise ValueError(f"Invalid or symlink directory inside project: {name}")
    return path


def _size(width: int, height: int) -> tuple[int, int]:
    if min(width, height) <= 0 or width * height > _MAX_PIXELS:
        raise ValueError(f"Unsupported image dimensions: {width}x{height}")
    return width, height


def _ppm(path: Path):
    with path.open("rb") as stream:
        header = stream.read(4096)
        match = re.match(rb"P([36])\s+(\d+)\s+(\d+)\s+255(?:\r\n|\s)", header)
        if not match:
            raise ValueError("Expected P3/P6 PPM with maximum value 255 and no comments")
        size = _size(int(match[2]), int(match[3]))
        length = size[0] * size[1] * 3
        stream.seek(match.end())
        if match[1] == b"6":
            data = stream.read(length + 1)
        else:
            samples = (int(token) for line in stream for token in line.split())
            data = bytes(samples)
        if len(data) != length:
            raise ValueError("PPM raster length does not match dimensions")
        return size, data


def _load(path: Path):
    if path.suffix.lower() == ".ppm":
        return _ppm(path)
    from PIL import Image

    try:
        with Image.open(path, formats=["PNG"]) as image:
            size = _size(*image.size)
            if image.is_animated:
                raise ValueError("Expected a static screenshot")
            canvas = Image.new("RGBA", size, "white")
            canvas.alpha_composite(image.convert("RGBA"))
            return size, canvas.convert("RGB").tobytes()
    except Image.DecompressionBombError as exc:
        raise ValueError(str(exc)) from exc


def _compare_images(expected_path: Path, candidate_path: Path, out: Path, limit: float, diff_name: str):
    size, expected = _load(expected_path)
    actual_size, actual = _load(candidate_path)
    details = {"expected_size": list(size), "candidate_size": list(actual_size), "threshold": limit}
    if actual_size != size:
        return "fail", "Screenshot dimensions differ", details

    total = size[0] * size[1]
    changed = 0
    if expected != actual:
        mask = bytearray(len(actual))
        pixels = zip(struct.iter_unpack("3B", expected), struct.iter_unpack("3B", actual))
        for index, (left, right) in enumerate(pixels):
            if left != right:
                changed += 1
                mask[3 * index] = 255
        with (out / diff_name).open("wb") as diff:
            diff.write(f"P6\n{size[0]} {size[1]}\n255\n".encode())
            diff.write(mask)
        details["diff"] = diff_name
    details.update(changed=changed, pixels=total, fraction=changed / total)
    status = "pass" if changed / total <= limit else "fail"
    return status, f"{changed}/{total} pixels differ", details


def _visual(check, root, out):
    limit = check.get("threshold", 0)
    if type(limit) not in (float, int) or not 0 <= limit <= 1:
        raise ValueError("threshold must be a fraction between 0 and 1")
    status, summary, details = _compare_images(
        _local(root, check["expected"]), _local(root, check["candidate"]), out, limit, "diff.ppm"
    )
    return dict(status=status, count=1, summary=summary, details=details)


def _browser(check, root, out):
    path = _local(root, check["path"])
    widths = check.get("widths", [375, 1280])
    height = check.get("height", 800)
    if (
        not isinstance(widths, list)
        or not widths
        or not all(type(v) is int and 1 <= v <= 4096 for v in [height, *widths])
        or len(set(widths)) != len(widths)
    ):
        raise ValueError("Expected distinct widths and a height in 1..4096")

    limit = check.get("threshold", 0)
    if type(limit) not in (float, int) or not 0 <= limit <= 1:
        raise ValueError("threshold must be a fraction between 0 and 1")

    tokens_payload = None
    if "tokens" in check:
        tokens_path = _local(root, check["tokens"])
        tokens_payload = json.loads(tokens_path.read_text(encoding="utf-8"))
        if not isinstance(tokens_payload, dict):
            raise ValueError("tokens file must contain a JSON object")

    baseline_path = None
    if "baseline_dir" in check:
        baseline_path = _local_dir(root, check["baseline_dir"])

    worker = Path(__file__).resolve().with_name("_browser.py")
    command = [sys.executable, "-I", str(worker)]
    stdin = None
    if tokens_payload is not None:
        command.append("--tokens-stdin")
        stdin = json.dumps(tokens_payload, allow_nan=False)
    command.extend([path.as_uri(), str(out.resolve()), str(height), *map(str, widths)])

    result = execute(command, root, out, timeout=check.get("timeout", 60), stdin=stdin)
    if result["timed_out"] or result["error"] or result["code"] != 0:
        reason = (
            "Browser timed out"
            if result["timed_out"]
            else (result["error"] or result["stderr"].strip()[:500] or "Browser failed")
        )
        return dict(status="inconclusive", summary=reason, count=0, details={})
    views = json.loads((out / "views.json").read_text(encoding="utf-8"))
    if not isinstance(views, list) or len(views) != len(widths):
        raise ValueError("Incomplete browser report")
    for view, width in zip(views, widths):
        if (
            not isinstance(view, dict)
            or view.get("width") != width
            or not isinstance(view.get("issues"), list)
        ):
            raise ValueError(f"Invalid browser report for width {width}")
        if baseline_path is not None:
            shot = view.get("screenshot")
            if not isinstance(shot, str) or not (out / shot).is_file():
                raise ValueError(f"Missing captured screenshot for width {width}")
            expected_shot = baseline_path / shot
            if not expected_shot.is_file():
                view["issues"].append(f"Missing baseline screenshot: {shot}")
            else:
                b_status, b_summary, b_details = _compare_images(
                    expected_shot, out / shot, out, limit, f"diff-{width}.ppm"
                )
                view["baseline"] = b_details
                if b_status == "fail":
                    view["issues"].append(f"Visual baseline drift ({b_summary})")
    issues = sum(len(view["issues"]) for view in views)
    return dict(
        status="fail" if issues else "pass",
        count=len(views),
        summary=f"{issues} findings across {len(views)} viewports",
        details={"views": views},
    )


def promote_baseline(root: Path, check_id: str, to_dir: str, run_id: str | None = None) -> dict:
    """Explicitly copy screenshots from a recorded run into a project baseline directory."""
    from .core import _runs, explain

    root = root.resolve()
    dest = _local_dir(root, to_dir)
    if dest.relative_to(root).parts[0] in (".git", ".indraloom"):
        raise ValueError("Baseline directory must be outside .git and .indraloom")
    recorded = explain(root, check_id, run_id)
    src_dir = _runs(root) / recorded["run"] / check_id
    shots = sorted(p for p in src_dir.glob("*.png") if p.is_file() and not p.is_symlink())
    if not shots:
        raise ValueError(f"No PNG screenshots recorded for {check_id} in run {recorded['run']}")
    dest.mkdir(parents=True, exist_ok=True)
    copied = []
    for shot in shots:
        shutil.copy2(shot, dest / shot.name)
        copied.append(shot.name)
    return {
        "run": recorded["run"],
        "check": check_id,
        "directory": dest.relative_to(root).as_posix(),
        "files": copied,
    }


def design(check: dict, root: Path, out: Path) -> dict:
    try:
        return {"visual": _visual, "browser": _browser}[check["kind"]](check, root, out)
    except (ImportError, KeyError, TypeError, OSError, ValueError, SyntaxError) as exc:
        return dict(status="inconclusive", summary=f"Design check unavailable: {exc}", count=0, details={})
