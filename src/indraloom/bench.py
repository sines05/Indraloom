"""Run trusted commands against an offline oracle, one fresh process per pair."""

import json
import math
from pathlib import Path
from time import perf_counter

from .process import execute


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate JSON key")
    return obj


def _load(text):
    obj = json.loads(text, object_pairs_hook=_unique)
    json.dumps(obj, allow_nan=False)  # Reject NaN and overflowing floating point literals.
    if not isinstance(obj, dict):
        raise ValueError("expected a JSON object")
    return obj


def _validate(spec):
    for key, minimum in (("cases", 1), ("variants", 2)):
        items = spec.get(key)
        if not isinstance(items, dict) or len(items) < minimum or not all(items):
            raise ValueError(f"{key} must map at least {minimum} nonempty names to values")
    for name, raw_variant in spec["variants"].items():
        if isinstance(raw_variant, dict):
            extra = set(raw_variant) - {"argv", "guidance_level", "prompt_bytes"}
            if extra:
                raise ValueError(f"{name}: unknown variant fields {sorted(extra)}")
            argv = raw_variant.get("argv")
            if "prompt_bytes" in raw_variant and (
                type(raw_variant["prompt_bytes"]) is not int or raw_variant["prompt_bytes"] < 0
            ):
                raise ValueError(f"{name}: prompt_bytes must be a nonnegative integer")
            if "guidance_level" in raw_variant and not isinstance(raw_variant["guidance_level"], str):
                raise ValueError(f"{name}: guidance_level must be a string")
        else:
            argv = raw_variant
        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv) or not argv[0]:
            raise ValueError(f"{name}: expected command argument array")
    for name, case in spec["cases"].items():
        if not isinstance(case, dict) or "input" not in case or set(case) - {"input", "accepted", "output"}:
            raise ValueError(f"{name}: invalid case fields")
        if not isinstance(case.get("accepted"), bool):
            raise ValueError(f"{name}: accepted must be boolean")
    timeout = spec.get("timeout", 60)
    if type(timeout) not in (int, float) or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be positive and finite")
    return timeout


def _score(result, case):
    if result["timed_out"]:
        return {"status": "inconclusive", "reason": "timeout"}
    if result["error"] or result["code"] != 0 or result["truncated"]:
        reason = result["error"] or ("truncated logs" if result["truncated"] else f"exit {result['code']}")
        return {"status": "inconclusive", "reason": reason}
    try:
        reply = _load(result["stdout"])
        if not isinstance(reply.get("accepted"), bool):
            raise ValueError("missing or invalid accepted")
    except (ValueError, RecursionError) as exc:
        return {"status": "inconclusive", "reason": str(exc)}

    row = {"status": "pass", "accepted": reply["accepted"]}
    if reply["accepted"] != case["accepted"]:
        row.update(status="fail", reason="false_accept" if reply["accepted"] else "false_reject")
    elif "output" in case:
        expected = json.dumps(case["output"], sort_keys=True)
        if "output" not in reply or json.dumps(reply["output"], sort_keys=True) != expected:
            row.update(status="fail", reason="wrong_output")
    for key, types in (("cost_usd", (float, int)), ("tokens", (int,))):
        if key in reply:
            value = reply[key]
            if type(value) in types and 0 <= value <= 10**18:
                row[key] = value
            else:
                row.setdefault("invalid_metrics", []).append(key)
    return row


def _stats(rows):
    stats = {s: sum(r["status"] == s for r in rows) for s in ("pass", "fail", "inconclusive")}
    stats["false_accepts"] = sum(r.get("reason") == "false_accept" for r in rows)
    for key in ("latency_ms", "cost_usd", "tokens"):
        values = [r[key] for r in rows if key in r]
        total = sum(values)
        stats[key] = {"samples": len(values), "total": total, "mean": total / len(values) if values else None}
    return stats


def _run(root: Path, manifest: Path, out: Path) -> dict:
    """Compare all variants on the same cases. Failures take precedence over missing evidence."""
    try:
        spec = _load((root / manifest).read_text(encoding="utf-8"))
        timeout = _validate(spec)
    except (OSError, ValueError, OverflowError, RecursionError) as exc:
        return {"status": "inconclusive", "summary": str(exc)}

    rows = []
    for i, (case_id, case) in enumerate(spec["cases"].items()):
        stdin = json.dumps(case["input"]) + "\n"
        for j, (name, raw_variant) in enumerate(spec["variants"].items()):
            argv = raw_variant["argv"] if isinstance(raw_variant, dict) else raw_variant
            logs = out / f"case-{i}-variant-{j}"
            try:
                logs.mkdir(exist_ok=True)
            except OSError as exc:
                return {"status": "inconclusive", "summary": str(exc), "rows": rows}
            start = perf_counter()
            result = execute(argv, root, logs, timeout=timeout, stdin=stdin)
            elapsed = (perf_counter() - start) * 1000
            rows.append(
                dict(case=case_id, variant=name, logs=logs.name, latency_ms=elapsed, **_score(result, case))
            )

    stats = {}
    for name, raw_variant in spec["variants"].items():
        entry = _stats([r for r in rows if r["variant"] == name])
        if isinstance(raw_variant, dict):
            for meta in ("guidance_level", "prompt_bytes"):
                if meta in raw_variant:
                    entry[meta] = raw_variant[meta]
        stats[name] = entry
    baseline = next(iter(stats))
    reference = {r["case"]: r["status"] for r in rows if r["variant"] == baseline}
    paired = {}
    for name in stats:
        if name == baseline:
            continue
        pairs = [(r["status"], reference[r["case"]]) for r in rows if r["variant"] == name]
        scores = [(a == "pass") - (b == "pass") for a, b in pairs if "inconclusive" not in (a, b)]
        paired[name] = dict(
            wins=scores.count(1),
            losses=scores.count(-1),
            ties=scores.count(0),
            unscored=len(pairs) - len(scores),
        )
    totals = _stats(rows)
    status = "fail" if totals["fail"] else "inconclusive" if totals["inconclusive"] else "pass"
    summary = (
        f"{totals['pass']}/{len(rows)} passed, {totals['fail']} failed, {totals['inconclusive']} unscored"
    )
    return dict(status=status, summary=summary, variants=stats, rows=rows, baseline=baseline, paired=paired)


def benchmark(root: Path, manifest: Path, out: Path) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    report = _run(root, manifest, out)
    (out / "benchmark.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report
