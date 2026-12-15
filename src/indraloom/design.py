"""Compare saved screenshots or capture a local page in Chromium."""

import json
import math
from pathlib import Path
import re
import shutil
import sqlite3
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

    from .storage import current_isolated_env

    result = execute(
        command, root, out, timeout=check.get("timeout", 60), env=current_isolated_env(), stdin=stdin
    )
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


def promote_baseline(
    root: Path,
    check_id: str,
    to_dir: str,
    run_id: str | None = None,
    *,
    export_consent: bool = False,
) -> dict:
    """Explicitly copy screenshots from a recorded run into a project baseline directory."""
    from .core import _runs, explain
    from .storage import resolve_write_target

    root = root.resolve()
    dest = _local_dir(root, to_dir)
    if dest.relative_to(root).parts[0] in (".git", ".indraloom"):
        raise ValueError("Baseline directory must be outside .git and .indraloom")
    dest = resolve_write_target(
        root,
        category="deliverable",
        rel_path=to_dir,
        write_class="explicit_deliverable",
        export_consent=export_consent,
    )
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


def validate_api_contract(contract: dict, http_status: int, payload: object) -> dict:
    """Validate response payload against fixture API contract (status, fields, duplicates, secrets)."""
    expected_status = int(contract.get("expected_status", 200))
    if http_status != expected_status:
        return {
            "status": "fail",
            "reason": "unexpected_http_status",
            "expected": expected_status,
            "actual": http_status,
        }
    if not isinstance(payload, dict) or not isinstance(payload.get("items"), list):
        return {"status": "fail", "reason": "invalid_payload_envelope"}

    req_fields = list(contract.get("required_item_fields", []))
    forbidden = set(contract.get("forbidden_fields", []))
    allowed_statuses = set(contract.get("allowed_statuses", []))

    cursor = payload.get("next_cursor")
    if cursor is not None and not isinstance(cursor, str):
        return {"status": "fail", "reason": "invalid_pagination_cursor"}

    seen_ids: set[str] = set()
    for idx, item in enumerate(payload["items"]):
        if not isinstance(item, dict):
            return {"status": "fail", "reason": "invalid_item_type", "index": idx}
        leaked = forbidden & set(item)
        if leaked:
            return {
                "status": "fail",
                "reason": "forbidden_secret_field",
                "index": idx,
                "fields": sorted(leaked),
            }
        for field in req_fields:
            if field not in item:
                return {"status": "fail", "reason": "missing_required_field", "index": idx, "field": field}
        jid = item.get("id")
        if not isinstance(jid, str) or not jid:
            return {"status": "fail", "reason": "invalid_item_id", "index": idx}
        if jid in seen_ids:
            return {"status": "fail", "reason": "duplicate_item_id", "index": idx, "id": jid}
        seen_ids.add(jid)
        if allowed_statuses and item.get("status") not in allowed_statuses:
            return {
                "status": "fail",
                "reason": "invalid_job_status",
                "index": idx,
                "value": item.get("status"),
            }

    return {"status": "pass", "count": len(payload["items"]), "reason": "api_contract_satisfied"}


def evaluate_perf_profile(
    samples_ms: list[float],
    *,
    warmup_discarded: int,
    p95_budget_ms: float,
    max_cv: float = 0.35,
) -> dict:
    """Evaluate fixed-workload latency samples without auto-loosening noisy or over-budget SLOs."""
    if warmup_discarded < 1 or len(samples_ms) < 3:
        return {
            "status": "inconclusive",
            "reason": "insufficient_samples_or_warmup",
            "p95_budget_ms": p95_budget_ms,
        }
    vals = sorted(float(x) for x in samples_ms)
    if any(not math.isfinite(v) or v < 0 for v in vals):
        return {"status": "inconclusive", "reason": "invalid_latency_sample", "p95_budget_ms": p95_budget_ms}
    mean = sum(vals) / len(vals)
    var = sum((v - mean) ** 2 for v in vals) / len(vals)
    cv = math.sqrt(var) / mean if mean > 0 else 0.0
    p50 = vals[len(vals) // 2]
    p95_idx = min(len(vals) - 1, max(0, math.ceil(0.95 * len(vals)) - 1))
    p95 = vals[p95_idx]

    if cv > max_cv:
        return {
            "status": "inconclusive",
            "reason": "high_measurement_noise",
            "p50_ms": p50,
            "p95_ms": p95,
            "cv": round(cv, 4),
            "p95_budget_ms": p95_budget_ms,
        }
    if p95 > p95_budget_ms:
        return {
            "status": "fail",
            "reason": "slo_p95_exceeded",
            "p50_ms": p50,
            "p95_ms": p95,
            "cv": round(cv, 4),
            "p95_budget_ms": p95_budget_ms,
        }
    return {
        "status": "pass",
        "reason": "within_perf_budget",
        "p50_ms": p50,
        "p95_ms": p95,
        "cv": round(cv, 4),
        "p95_budget_ms": p95_budget_ms,
    }


def drill_schema_migration_rollback(
    db_path: Path,
    *,
    seed_rows: list[dict],
    upgrade_sql: str,
    downgrade_sql: str,
    effect_counter_fn=None,
) -> dict:
    """Exercise upgrade -> verify -> rollback on a disposable fake SQLite DB without deploying."""
    before_eff = effect_counter_fn() if effect_counter_fn is not None else 0
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("CREATE TABLE jobs (id TEXT PRIMARY KEY, status TEXT NOT NULL, receipt TEXT)")
        for row in seed_rows:
            conn.execute(
                "INSERT INTO jobs (id, status, receipt) VALUES (?, ?, ?)",
                (row["id"], row["status"], row.get("receipt")),
            )
        conn.commit()
        before_rows = [dict(r) for r in conn.execute("SELECT id, status, receipt FROM jobs ORDER BY id")]

        conn.executescript(upgrade_sql)
        after_up = [dict(r) for r in conn.execute("SELECT id, status, receipt FROM jobs ORDER BY id")]
        if after_up != before_rows:
            return {"status": "fail", "reason": "upgrade_corrupted_seed_rows", "deployed": False}

        conn.executescript(downgrade_sql)
        after_down = [dict(r) for r in conn.execute("SELECT id, status, receipt FROM jobs ORDER BY id")]
        if after_down != before_rows:
            return {"status": "fail", "reason": "rollback_corrupted_rows", "deployed": False}

        cols = [r["name"] for r in conn.execute("PRAGMA table_info(jobs)")]
        if set(cols) != {"id", "status", "receipt"}:
            return {
                "status": "fail",
                "reason": "rollback_left_unexpected_columns",
                "columns": cols,
                "deployed": False,
            }
    except sqlite3.Error as exc:
        return {"status": "fail", "reason": f"migration_sqlite_error: {exc}", "deployed": False}
    finally:
        conn.close()

    after_eff = effect_counter_fn() if effect_counter_fn is not None else 0
    if after_eff != before_eff:
        return {"status": "fail", "reason": "rollback_duplicated_external_effects", "deployed": False}
    return {
        "status": "pass",
        "reason": "migration_and_rollback_clean",
        "rows_verified": len(seed_rows),
        "deployed": False,
    }
