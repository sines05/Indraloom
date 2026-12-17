#!/usr/bin/env python3
"""Parallel test runner and benchmark harness for Indraloom.

Modes:
  fast     Offline core logic, P0 regressions, policy, and key CLI tests (target <=30s).
  portable CI suite excluding modules requiring formal tools.
  inventory Print reviewed full-suite inventory candidates without running tests.
  standard Default suite excluding slow formal/browser/eval-bench groups, reporting exclusions.
  full     Complete test suite across tests/ and tests/compat/ with zero silent drops.
  changed  Tests mapped from current git working-tree/HEAD diff.
  bench    Measure fast (median of 3 warm runs), full, and runtime CLI latency.
"""

from __future__ import annotations

import argparse
from collections import Counter
import concurrent.futures
import json
import os
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]

# Modules that require heavy formal toolchains (Lean/TLC/Z3), live Chromium browser,
# or multi-arm evaluation benchmarks. Included in `full`, explicitly reported as excluded in `fast`/`standard`.
HEAVY_FORMAL_MODULES = frozenset(
    {
        "tests.test_v22_verifier_proof",
        "tests.test_v221_m3_b4",
        "tests.test_v221_m2_v4_b5",
        "tests.test_v221_m4_v2",
        "tests.test_v221_milestone_d",
        "tests.test_obligations",
        "tests.test_v232_acceptance_ts_sqlite",
        "tests.test_v232_formal_marketplace",
        "tests.test_v232_hardening_install_probes",
        "tests.test_v24_w00_baseline_slice",
        "tests.test_v24_w04_replay_concurrency",
        "tests.test_v24_acceptance_av_vr",
    }
)

HEAVY_BROWSER_MODULES = frozenset(
    {
        "tests.test_browser",
        "tests.test_v231_h10_av_oracles",
    }
)

HEAVY_E2E_BENCH_MODULES = frozenset(
    {
        "tests.test_v231_h10_eval_bench",
        "tests.test_v231_t01_t16_matrix",
        "tests.test_v23_acceptance_sdlc",
        "tests.test_v23_acceptance_local_origin",
        "tests.test_v23_checkpoints_completion",
        "tests.test_v231_p0_p1_fixes",
        "tests.test_v231_delegation_spec_review",
        "tests.test_v24_acceptance_ev_cp",
        "tests.test_v24_adaptive_a01_a08",
    }
)

FAST_CORE_MODULES = frozenset(
    {
        "tests.test_core",
        "tests.test_runner",
        "tests.test_config",
        "tests.test_detect",
        "tests.test_doctor",
        "tests.test_governance",
        "tests.test_impact",
        "tests.test_invariants",
        "tests.test_calibration",
        "tests.test_analyze",
        "tests.test_assess",
        "tests.test_discover",
        "tests.test_domains",
        "tests.test_effects",
        "tests.test_flow",
        "tests.test_freshness",
        "tests.test_refinement",
        "tests.test_relations",
        "tests.test_schedule",
        "tests.test_trace",
        "tests.test_v23_storage_identity",
        "tests.test_v23_tasks_router_decisions",
        "tests.test_v231_h01_installer",
        "tests.test_v231_h02_contracts",
        "tests.test_v231_h03_binding_completion",
        "tests.test_v231_h04_decisions_events",
        "tests.test_v231_h05_freshness",
        "tests.test_v231_h06_traceability_binding",
        "tests.test_v231_h07_repair_loop",
        "tests.test_v231_h08_supervisor",
        "tests.test_v231_bootstrap_empty_manifest",
        "tests.test_v231_repo_safety",
        "tests.test_v232_hardening_bootstrap",
        "tests.test_v232_hardening_risk_authority",
        "tests.test_v232_hardening_cache_runner",
        "tests.test_v232_hardening_install_skill",
        "tests.test_v232_hardening_review_repair",
        "tests.test_v24_w01_claims_provenance",
        "tests.test_v24_w02_interactions",
        "tests.test_v24_w03_adaptive_planner",
        "tests.test_v24_w05_semantic_mutation",
        "tests.test_v24_regression_contracts",
        "tests.test_v24_w06_review_traceability",
        "tests.test_v24_w07_freshness_repair_completion",
        "tests.test_v24_w08_compat_migration",
        "tests.compat.test_v1_compat",
    }
)

# Priority ordering hints (longest-running first) for Longest-Processing-Time-First (LPT) scheduling.
LPT_HINTS: dict[str, float] = {
    "tests.test_v231_h10_eval_bench": 70.0,
    "tests.test_v22_verifier_proof": 46.0,
    "tests.test_v221_milestone_d": 40.0,
    "tests.test_v221_m3_b4": 38.0,
    "tests.test_v23_installer_hosts": 30.0,
    "tests.test_v231_t01_t16_matrix": 25.0,
    "tests.test_v23_acceptance_sdlc": 22.0,
    "tests.test_v23_checkpoints_completion": 20.0,
    "tests.test_v231_p0_p1_fixes": 20.0,
    "tests.test_v221_m4_v2": 20.0,
    "tests.test_v231_h10_av_oracles": 19.0,
    "tests.test_v231_delegation_spec_review": 18.0,
    "tests.test_v23_acceptance_local_origin": 15.0,
    "tests.test_v232_acceptance_ts_sqlite": 25.0,
    "tests.test_v232_formal_marketplace": 35.0,
}

_WORKER_CODE = r"""
import json, resource, sys, time, unittest

mod_name = sys.argv[1]
t0 = time.perf_counter()
loader = unittest.defaultTestLoader
suite = loader.loadTestsFromName(mod_name)

timings = []
class TimingResult(unittest.TestResult):
    def startTest(self, test):
        super().startTest(test)
        self._t0 = time.perf_counter()
    def stopTest(self, test):
        dt = time.perf_counter() - self._t0
        timings.append((test.id(), dt))
        super().stopTest(test)

res = TimingResult()
suite.run(res)
wall = time.perf_counter() - t0
ru = resource.getrusage(resource.RUSAGE_SELF)
rc = resource.getrusage(resource.RUSAGE_CHILDREN)
failed_details = []
for test, tb in res.failures + res.errors:
    failed_details.append({"id": test.id(), "traceback": tb[-1500:]})
for test in res.unexpectedSuccesses:
    failed_details.append({"id": test.id(), "traceback": "Unexpected success"})
print(json.dumps({
    "successful": res.wasSuccessful(),
    "unexpected_successes": len(res.unexpectedSuccesses),
    "module": mod_name,
    "tests": res.testsRun,
    "skipped": len(res.skipped),
    "skipped_ids": [t.id() for t, _ in res.skipped],
    "failures": len(res.failures),
    "errors": len(res.errors),
    "failed": failed_details,
    "wall": wall,
    "cpu": ru.ru_utime + ru.ru_stime + rc.ru_utime + rc.ru_stime,
    "maxrss_kb": max(ru.ru_maxrss, rc.ru_maxrss),
    "timings": timings,
}))
"""


def discover_all_modules() -> list[str]:
    mods: list[str] = []
    for p in sorted((ROOT / "tests").rglob("test_*.py")):
        rel = p.relative_to(ROOT).with_suffix("")
        mods.append(".".join(rel.parts))
    return mods


def collect_inventory() -> list[str]:
    """Collect candidate IDs only on request; never regenerate the baseline in CI."""
    sys.path.insert(0, str(ROOT))
    loader = unittest.TestLoader()
    ids = []

    def collect(suite):
        for test in suite:
            if isinstance(test, unittest.TestSuite):
                collect(test)
            else:
                ids.append(test.id())

    for module in discover_all_modules():
        collect(loader.loadTestsFromName(module))
    if loader.errors:
        raise ValueError("\n".join(loader.errors))
    if not ids or len(ids) != len(set(ids)):
        raise ValueError("Empty or duplicate test inventory")
    return sorted(ids)


def inventory_errors(ids: list[str]) -> list[str]:
    path = ROOT / "tests/test_inventory.txt"
    if not path.is_file():
        return [f"Missing {path}"]
    expected = path.read_text(encoding="utf-8").splitlines()
    errors = []
    if not expected or len(expected) != len(set(expected)):
        errors.append("Empty or duplicate baseline inventory")
    errors.extend(f"Missing: {tid}" for tid in sorted(set(expected) - set(ids)))
    errors.extend(f"Added: {tid}" for tid in sorted(set(ids) - set(expected)))
    errors.extend(f"Duplicate: {tid}" for tid, count in Counter(ids).items() if count > 1)
    return errors


def select_modules(mode: str, all_mods: list[str]) -> tuple[list[str], dict[str, list[str]]]:
    all_set = set(all_mods)
    if mode == "full":
        return list(all_mods), {}
    if mode == "portable":
        formal = HEAVY_FORMAL_MODULES & all_set
        return [m for m in all_mods if m not in formal], {"formal": sorted(formal)}
    if mode == "standard":
        excluded = {
            "formal": sorted(HEAVY_FORMAL_MODULES & all_set),
            "browser": sorted(HEAVY_BROWSER_MODULES & all_set),
            "e2e_bench": sorted(HEAVY_E2E_BENCH_MODULES & all_set),
        }
        excl_all = set().union(*excluded.values())
        return [m for m in all_mods if m not in excl_all], excluded
    if mode == "fast":
        selected = [m for m in all_mods if m in FAST_CORE_MODULES]
        excluded_other = [m for m in all_mods if m not in FAST_CORE_MODULES]
        return selected, {"non_fast_modules": excluded_other}
    if mode == "changed":
        selected = _select_changed_modules(all_mods)
        excluded_other = [m for m in all_mods if m not in set(selected)]
        return selected, {"unaffected_modules": excluded_other}
    raise ValueError(f"Unknown mode: {mode}")


def _select_changed_modules(all_mods: list[str]) -> list[str]:
    proc = subprocess.run(
        ["git", "status", "--porcelain"],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    changed_files: list[str] = []
    if proc.returncode == 0:
        for line in proc.stdout.splitlines():
            if len(line) > 3:
                changed_files.append(line[3:].strip().split(" -> ")[-1])
    if not changed_files:
        return [m for m in all_mods if m in FAST_CORE_MODULES]
    selected: set[str] = set()
    for f in changed_files:
        p = Path(f)
        if p.parts and p.parts[0] == "tests" and p.name.startswith("test_") and p.suffix == ".py":
            mod = ".".join(p.with_suffix("").parts)
            if mod in all_mods:
                selected.add(mod)
        elif p.parts and p.parts[0] == "src" and p.suffix == ".py":
            stem = p.stem
            for m in all_mods:
                if stem in m:
                    selected.add(m)
    if not selected:
        selected.update(m for m in all_mods if m in FAST_CORE_MODULES)
    return sorted(selected)


def _run_module(mod: str, python_exe: str, env: dict[str, str], timeout: int) -> dict:
    try:
        proc = subprocess.run(
            [python_exe, "-c", _WORKER_CODE, mod],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return {
            "module": mod,
            "tests": 0,
            "skipped": 0,
            "skipped_ids": [],
            "failures": 0,
            "errors": 1,
            "failed": [{"id": f"{mod}:TIMEOUT", "traceback": f"Module exceeded timeout={timeout}s"}],
            "wall": float(timeout),
            "cpu": 0.0,
            "maxrss_kb": 0,
            "timings": [],
        }
    if proc.returncode != 0:
        return {
            "module": mod,
            "tests": 0,
            "skipped": 0,
            "skipped_ids": [],
            "failures": 0,
            "errors": 1,
            "failed": [
                {
                    "id": f"{mod}:rc={proc.returncode}",
                    "traceback": (proc.stderr or proc.stdout)[-1500:],
                }
            ],
            "wall": 0.0,
            "cpu": 0.0,
            "maxrss_kb": 0,
            "timings": [],
        }
    lines = [ln for ln in proc.stdout.splitlines() if ln.strip().startswith("{")]
    if not lines:
        return {
            "module": mod,
            "tests": 0,
            "skipped": 0,
            "skipped_ids": [],
            "failures": 0,
            "errors": 1,
            "failed": [{"id": f"{mod}:no_json", "traceback": proc.stdout[-1000:]}],
            "wall": 0.0,
            "cpu": 0.0,
            "maxrss_kb": 0,
            "timings": [],
        }
    return json.loads(lines[-1])


def run_suite(
    mode: str,
    *,
    workers: int = 8,
    timeout: int = 300,
    no_cache: bool = True,
    reverse_order: bool = False,
    json_out: bool = False,
) -> dict:
    all_mods = discover_all_modules()
    selected, excluded = select_modules(mode, all_mods)
    # Schedule longest-running modules first (LPT) unless reverse_order is requested for order-independence checks.
    if reverse_order:
        ordered = list(reversed(selected))
    else:
        ordered = sorted(selected, key=lambda m: (-LPT_HINTS.get(m, 1.0), m))

    env = os.environ.copy()
    env.setdefault("INDRALOOM_TEST_WORKERS", "1")  # Prevent nested parallelism
    if no_cache:
        env["INDRALOOM_NO_CACHE"] = "1"

    python_exe = sys.executable
    t0 = time.perf_counter()
    results: list[dict] = []
    eff_workers = max(1, min(workers, len(ordered) or 1))
    with concurrent.futures.ThreadPoolExecutor(max_workers=eff_workers) as pool:
        futs = [pool.submit(_run_module, m, python_exe, env, timeout) for m in ordered]
        for fut in concurrent.futures.as_completed(futs):
            results.append(fut.result())
    wall_s = time.perf_counter() - t0

    all_timings = [(tid, dt, r["module"]) for r in results for tid, dt in r["timings"]]
    total_tests = sum(r["tests"] for r in results)
    total_skipped = sum(r["skipped"] for r in results)
    total_failures = sum(r["failures"] for r in results)
    total_errors = sum(r["errors"] for r in results)
    failed = [item for r in results for item in r["failed"]]
    all_test_ids = sorted(tid for tid, _, _ in all_timings)

    inventory = inventory_errors(all_test_ids) if mode == "full" else []
    unexpected = sum(r.get("unexpected_successes", 0) for r in results)
    skipped_ids = [tid for r in results for tid in r["skipped_ids"]]
    summary = {
        "mode": mode,
        "workers": eff_workers,
        "modules_discovered": len(all_mods),
        "modules_ran": len(ordered),
        "excluded": excluded,
        "tests": total_tests,
        "skipped": total_skipped,
        "failures": total_failures,
        "errors": total_errors,
        "passed": (
            all(r.get("successful", False) for r in results)
            and not inventory
            and not total_skipped
            and total_tests == len(all_test_ids) > 0
        ),
        "unexpected_successes": unexpected,
        "skipped_ids": skipped_ids,
        "inventory_errors": inventory,
        "wall_s": round(wall_s, 3),
        "sum_module_wall_s": round(sum(r["wall"] for r in results), 3),
        "sum_cpu_s": round(sum(r["cpu"] for r in results), 3),
        "peak_rss_mb": round(max((r["maxrss_kb"] for r in results), default=0) / 1024.0, 1),
        "failed": failed,
        "test_id_count": len(all_test_ids),
        "top10_modules": [
            {"module": r["module"], "wall_s": round(r["wall"], 2), "tests": r["tests"]}
            for r in sorted(results, key=lambda x: x["wall"], reverse=True)[:10]
        ],
        "top10_tests": [
            {"test": tid, "wall_s": round(dt, 2), "module": mod}
            for tid, dt, mod in sorted(all_timings, key=lambda x: x[1], reverse=True)[:10]
        ],
    }

    if not json_out:
        status_str = "PASS" if summary["passed"] else "FAIL"
        print(
            f"[{mode.upper()}] {status_str} | modules={summary['modules_ran']}/{summary['modules_discovered']} "
            f"tests={total_tests} skipped={total_skipped} fail={total_failures} err={total_errors} "
            f"unexpected_successes={unexpected} inventory_errors={len(inventory)} "
            f"wall={summary['wall_s']:.2f}s workers={eff_workers} peak_rss={summary['peak_rss_mb']}MB"
        )
        if excluded:
            for k, v in excluded.items():
                if v:
                    print(f"  excluded[{k}] ({len(v)}): {', '.join(v[:8])}{' ...' if len(v) > 8 else ''}")
        for error in inventory[:10]:
            print(f"  Inventory: {error}")
        for tid in skipped_ids:
            print(f"  SKIP {tid}")
        for fitem in failed[:10]:
            print(f"  FAIL {fitem['id']}\n{fitem['traceback']}")
    return summary


def run_runtime_bench() -> dict:
    sys.path.insert(0, str(ROOT))
    from tests.fixtures_v231 import make_v1_v2_green_repo

    env = {**os.environ, "INDRALOOM_NO_CACHE": "1"}
    commands = {
        "task_route": ["task", "route", "--intent", "Add subtract helper"],
        "task_start": ["task", "start", "--intent", "Add subtract helper"],
        "task_next": ["task", "next"],
        "task_status": ["task", "status"],
        "verify": ["verify"],
    }
    timings: dict[str, list[float]] = {name: [] for name in commands}
    # Warm up once. Start a fresh task per sample, not a resume of the previous task.
    for sample in range(4):
        with tempfile.TemporaryDirectory(prefix="indraloom-rt-bench-") as td:
            repo = make_v1_v2_green_repo(Path(td))
            for name, args in commands.items():
                start = time.perf_counter()
                proc = subprocess.run(
                    [sys.executable, "-m", "indraloom", "--json", *args],
                    cwd=repo,
                    env=env,
                    capture_output=True,
                    text=True,
                    check=True,
                )
                elapsed = time.perf_counter() - start
                result = json.loads(proc.stdout)
                if (
                    not result
                    or "error" in result
                    or (name == "verify" and result["decision"]["status"] != "pass")
                ):
                    raise ValueError(f"Invalid benchmark result: {name} sample {sample}")
                if sample:
                    timings[name].append(round(elapsed, 4))
    return {
        name: {"median_s": statistics.median(times), "runs_s": times, "rc": 0}
        for name, times in timings.items()
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Indraloom parallel test runner & benchmark")
    parser.add_argument(
        "mode", choices=("fast", "standard", "portable", "full", "changed", "bench", "inventory")
    )
    parser.add_argument("-j", "--workers", type=int, default=min(8, os.cpu_count() or 1))
    parser.add_argument("--timeout", type=int, default=300)
    parser.add_argument(
        "--reverse", action="store_true", help="Reverse module order to test order independence"
    )
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--report", type=str, default="", help="Write JSON report to path")
    args = parser.parse_args(argv)

    if args.mode == "inventory":
        print("\n".join(collect_inventory()))
        return 0

    if args.mode == "bench":
        warmup = run_suite("fast", workers=args.workers, timeout=args.timeout, json_out=True)
        fast_runs = [
            run_suite("fast", workers=args.workers, timeout=args.timeout, json_out=True) for _ in range(3)
        ]
        fast_walls = sorted(r["wall_s"] for r in fast_runs)
        full_run = run_suite("full", workers=args.workers, timeout=args.timeout, json_out=True)
        try:
            rt = run_runtime_bench()
        except (subprocess.CalledProcessError, ValueError, KeyError) as exc:
            rt = {"error": str(exc)}
        out = {
            "workers": args.workers,
            "fast_warmup_s": warmup["wall_s"],
            "fast_failed_runs": [run for run in [warmup, *fast_runs] if not run["passed"]],
            "fast_median_s": fast_walls[1],
            "fast_runs_s": [r["wall_s"] for r in fast_runs],
            "fast_tests": fast_runs[0]["tests"],
            "full": full_run,
            "runtime_bench": rt,
        }
        if args.report:
            Path(args.report).write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(out, indent=2))
        return 0 if full_run["passed"] and not out["fast_failed_runs"] and "error" not in rt else 1

    summary = run_suite(
        args.mode,
        workers=args.workers,
        timeout=args.timeout,
        reverse_order=args.reverse,
        json_out=args.json,
    )
    if args.report:
        Path(args.report).write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    if args.json:
        print(json.dumps(summary, indent=2))
    return 0 if summary["passed"] and summary["skipped"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
