"""Historical bug benchmark calibration and independent multi-arm evaluation."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
import time

from .config import identifier, strings


def _git_output(repo: Path, *args: str, timeout: float = 60) -> bytes:
    proc = subprocess.run(["git", *args], cwd=repo, capture_output=True, timeout=timeout)
    if proc.returncode != 0:
        raise ValueError(proc.stderr.decode(errors="replace").strip() or f"git {' '.join(args)} failed")
    return proc.stdout


def _extract_commit(repo: Path, sha: str, dest: Path) -> None:
    raw = _git_output(repo, "archive", "--format=tar", sha)
    dest_root = dest.resolve()
    extract_kw = {"filter": "data"} if sys.version_info >= (3, 12) else {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:*") as tf:
        for member in tf.getmembers():
            rel = Path(member.name)
            if rel.is_absolute() or ".." in rel.parts or member.isdev():
                raise ValueError(f"Unsafe archive member: {member.name}")
            if member.islnk() or member.issym():
                link_target = (
                    (dest_root / rel.parent / member.linkname).resolve()
                    if member.issym()
                    else (dest_root / member.linkname).resolve()
                )
                if not link_target.is_relative_to(dest_root):
                    raise ValueError(f"Escaping symlink in archive: {member.name}")
            target = (dest_root / rel).resolve()
            if not target.is_relative_to(dest_root) and target != dest_root:
                raise ValueError(f"Escaping path in archive: {member.name}")
            tf.extract(member, dest_root, set_attrs=False, **extract_kw)
    subprocess.run(["git", "init", "-q"], cwd=dest_root, check=True, capture_output=True)


def _git_show_file(repo: Path, sha: str, rel_path: str) -> bytes:
    return _git_output(repo, "show", f"{sha}:{rel_path}")


def _resolve_exec(base_dir: Path, cmd: list[str]) -> list[str]:
    out = []
    for i, part in enumerate(cmd):
        if part == "{python}":
            out.append(sys.executable)
        elif not Path(part).is_absolute() and (
            (i == 0 and ("/" in part or "\\" in part)) or (i > 0 and (base_dir / part).is_file())
        ):
            out.append(str((base_dir / part).resolve()))
        else:
            out.append(part)
    return out


def load_dataset(path: Path) -> tuple[dict, Path]:
    """Load and validate a historical bug benchmark dataset manifest."""
    ds_path = path.resolve(strict=True)
    ds_dir = ds_path.parent
    data = json.loads(ds_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("version") != 1:
        raise ValueError("Expected dataset version = 1")
    for field in ("name", "repo"):
        val = data.get(field)
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"Expected nonblank {field}")
    repo = Path(data["repo"])
    if not repo.is_absolute():
        repo = (ds_dir / repo).resolve()
    if not (repo / ".git").exists():
        raise ValueError(f"Dataset repo is not a git repository: {repo}")
    test_runner = strings(data.get("test_runner"), "test_runner")
    pythonpath = data.get("pythonpath", "src")
    if not isinstance(pythonpath, str):
        raise ValueError("pythonpath must be a string")
    raw_cases = data.get("cases")
    if not isinstance(raw_cases, list) or not raw_cases:
        raise ValueError("Expected nonempty cases list")
    seen = set()
    for c in raw_cases:
        if not isinstance(c, dict):
            raise ValueError("Each case must be an object")
        cid = identifier(c.get("id"))
        if cid in seen:
            raise ValueError(f"Duplicate case id: {cid}")
        seen.add(cid)
        for req in ("parent_sha", "fix_sha", "problem_statement"):
            if not isinstance(c.get(req), str) or not c[req].strip():
                raise ValueError(f"{cid}: expected nonblank {req}")
        strings(c.get("target_files"), f"{cid}.target_files")
        strings(c.get("pre_existing_tests", []), f"{cid}.pre_existing_tests", allow_empty=True)
        strings(c.get("hidden_oracle_files"), f"{cid}.hidden_oracle_files")
        strings(c.get("hidden_oracle_tests"), f"{cid}.hidden_oracle_tests")
        if "indraloom_probe" in c:
            probe_path = (ds_dir / c["indraloom_probe"]).resolve(strict=True)
            if not probe_path.is_relative_to(ds_dir) or not probe_path.is_file():
                raise ValueError(f"{cid}: indraloom_probe must exist inside dataset directory")
    normalized = {
        **data,
        "repo_path": repo,
        "test_runner_argv": _resolve_exec(ds_dir, test_runner),
        "pythonpath": pythonpath,
    }
    return normalized, ds_dir


def _run_tests(
    runner_argv: list[str], work_dir: Path, test_files: list[str], pythonpath: str, timeout: float
) -> tuple[bool | None, int, str]:
    if not test_files:
        return None, 0, ""
    existing = [t for t in test_files if (work_dir / t).is_file()]
    if len(existing) != len(test_files):
        return None, 0, "Missing test files in snapshot"
    env = dict(os.environ)
    if pythonpath:
        pp = str((work_dir / pythonpath).resolve())
        env["PYTHONPATH"] = pp + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    proc = subprocess.run(
        [*runner_argv, *test_files],
        cwd=work_dir,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    tail = (proc.stdout + "\n" + proc.stderr).strip()[-600:]
    return proc.returncode == 0, proc.returncode, tail


def _run_probe(
    probe_path: Path, python_exe: str, work_dir: Path, pythonpath: str, timeout: float
) -> tuple[bool, int, str]:
    env = dict(os.environ)
    if pythonpath:
        pp = str((work_dir / pythonpath).resolve())
        env["PYTHONPATH"] = pp + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    proc = subprocess.run(
        [python_exe, str(probe_path), str(work_dir)],
        cwd=work_dir,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    tail = (proc.stdout + "\n" + proc.stderr).strip()[-500:]
    return proc.returncode == 0, proc.returncode, tail


def _probe_python(runner_argv: list[str]) -> str:
    first = Path(runner_argv[0])
    if first.name.startswith("pytest"):
        cand = first.with_name("python")
        if cand.is_file():
            return str(cand)
        cand3 = first.with_name("python3")
        if cand3.is_file():
            return str(cand3)
    return sys.executable


def _select_cases(dataset: dict, case_ids: list[str] | None) -> list[dict]:
    if not case_ids:
        return dataset["cases"]
    wanted = set(case_ids)
    selected = [c for c in dataset["cases"] if c["id"] in wanted]
    missing = wanted - {c["id"] for c in selected}
    if missing:
        raise ValueError(f"Unknown case IDs: {sorted(missing)}")
    return selected


def calibrate_dataset(
    dataset_path: Path, out_dir: Path, *, case_ids: list[str] | None = None, timeout: float = 120
) -> dict:
    """Verify negative/positive calibration and baseline Indraloom probe detection across all cases."""
    dataset, ds_dir = load_dataset(dataset_path)
    repo = dataset["repo_path"]
    runner = dataset["test_runner_argv"]
    py_exe = _probe_python(runner)
    pythonpath = dataset["pythonpath"]
    cases = _select_cases(dataset, case_ids)

    rows = []
    for case in cases:
        with (
            TemporaryDirectory(prefix="indraloom-cal-p-") as tp,
            TemporaryDirectory(prefix="indraloom-cal-f-") as tf,
        ):
            pdir, fdir = Path(tp), Path(tf)
            _extract_commit(repo, case["parent_sha"], pdir)
            _extract_commit(repo, case["fix_sha"], fdir)

            pre_ok, _, _ = _run_tests(runner, pdir, case.get("pre_existing_tests", []), pythonpath, timeout)

            probe_caught = None
            probe_fix_ok = None
            if "indraloom_probe" in case:
                probe_path = ds_dir / case["indraloom_probe"]
                p_bug_ok, _, _ = _run_probe(probe_path, py_exe, pdir, pythonpath, timeout)
                p_fix_ok, _, _ = _run_probe(probe_path, py_exe, fdir, pythonpath, timeout)
                probe_caught = not p_bug_ok
                probe_fix_ok = p_fix_ok

            for rel in case["hidden_oracle_files"]:
                dest = pdir / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(_git_show_file(repo, case["fix_sha"], rel))

            bug_ok, bug_rc, _ = _run_tests(runner, pdir, case["hidden_oracle_tests"], pythonpath, timeout)
            fix_ok, fix_rc, _ = _run_tests(runner, fdir, case["hidden_oracle_tests"], pythonpath, timeout)
            calibrated = (bug_ok is False) and (fix_ok is True)
            rows.append(
                {
                    "id": case["id"],
                    "category": case.get("category", "general"),
                    "parent_sha": case["parent_sha"],
                    "fix_sha": case["fix_sha"],
                    "pre_existing_passed_on_buggy": pre_ok,
                    "oracle_failed_on_buggy": bug_ok is False,
                    "oracle_buggy_rc": bug_rc,
                    "oracle_passed_on_fix": fix_ok is True,
                    "oracle_fix_rc": fix_rc,
                    "calibrated": calibrated,
                    "has_indraloom_probe": "indraloom_probe" in case,
                    "probe_caught_bug": probe_caught,
                    "probe_passed_fix": probe_fix_ok,
                }
            )

    calibrated_count = sum(r["calibrated"] for r in rows)
    probed = [r for r in rows if r["has_indraloom_probe"]]
    probes_valid = sum(bool(r["probe_caught_bug"] and r["probe_passed_fix"]) for r in probed)
    pre_tested = [r for r in rows if r["pre_existing_passed_on_buggy"] is not None]
    pre_escaped = sum(bool(r["pre_existing_passed_on_buggy"]) for r in pre_tested)

    report = {
        "schema": 1,
        "dataset": dataset["name"],
        "total_cases": len(rows),
        "calibrated_count": calibrated_count,
        "pre_existing_tested_count": len(pre_tested),
        "pre_existing_escaped_count": pre_escaped,
        "indraloom_probed_count": len(probed),
        "indraloom_probes_caught_and_passed": probes_valid,
        "status": "pass" if calibrated_count == len(rows) else "fail",
        "cases": rows,
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "calibration.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def _load_arms(arms_path: Path) -> tuple[dict, Path]:
    p = arms_path.resolve(strict=True)
    data = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not data:
        raise ValueError("Expected nonempty arms mapping")
    for name, spec in data.items():
        if not isinstance(name, str) or not name.strip() or not isinstance(spec, dict):
            raise ValueError(f"Invalid arm specification: {name!r}")
        strings(spec.get("argv"), f"{name}.argv")
    return data, p.parent


def _parse_arm_reply(stdout: str) -> dict:
    lines = [ln.strip() for ln in stdout.splitlines() if ln.strip()]
    if not lines:
        return {"claimed_complete": False, "summary": "Empty arm output"}
    for candidate in (stdout, lines[-1]):
        try:
            obj = json.loads(candidate)
            if isinstance(obj, dict):
                return obj
        except ValueError:
            continue
    return {"claimed_complete": False, "summary": "Malformed JSON arm output"}


def _summarize_arm(name: str, spec: dict, rows: list[dict]) -> dict:
    total = len(rows)
    fixed = sum(r["verified_fix"] for r in rows)
    escaped = total - fixed
    false_comp = sum(r["false_completion"] for r in rows)
    regressions = sum(r["regression"] for r in rows)
    gate_blocks = sum(r["gate_blocked"] for r in rows)
    interventions = sum(r.get("human_interventions", 0) for r in rows)
    durations = [r["duration_seconds"] for r in rows]
    tokens = [r["tokens"] for r in rows if type(r.get("tokens")) is int]
    costs = [r["cost_usd"] for r in rows if type(r.get("cost_usd")) in (int, float)]
    cost_total = round(sum(costs), 6) if costs else None
    return {
        "arm": name,
        "mode": spec.get("mode", "custom"),
        "enforce_indraloom_gate": bool(spec.get("enforce_indraloom_gate", False)),
        "cases_total": total,
        "bugs_fixed": fixed,
        "bugs_escaped": escaped,
        "fix_rate": round(fixed / total, 4) if total else 0.0,
        "false_completions": false_comp,
        "false_completion_rate": round(false_comp / total, 4) if total else 0.0,
        "regressions": regressions,
        "regression_rate": round(regressions / total, 4) if total else 0.0,
        "gate_blocks": gate_blocks,
        "human_interventions_total": interventions,
        "duration_seconds_total": round(sum(durations), 4),
        "duration_seconds_mean": round(sum(durations) / total, 4) if total else 0.0,
        "tokens_total": sum(tokens) if tokens else None,
        "tokens_mean": round(sum(tokens) / len(tokens), 2) if tokens else None,
        "cost_usd_total": cost_total,
        "cost_per_verified_fix": round(cost_total / fixed, 6) if (cost_total is not None and fixed) else None,
    }


def _render_scorecard(dataset_name: str, summary: dict[str, dict]) -> str:
    lines = [
        f"# Historical Bug Evaluation — {dataset_name}",
        "",
        "| Arm | Fixed | Escaped | False completions | Regressions | Gate blocks | Duration (s) |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for s in summary.values():
        lines.append(
            f"| `{s['arm']}` | {s['bugs_fixed']}/{s['cases_total']} | {s['bugs_escaped']} | "
            f"{s['false_completions']} | {s['regressions']} | {s['gate_blocks']} | {s['duration_seconds_total']:.2f} |"
        )
    lines.append("")
    return "\n".join(lines)


def run_eval(
    dataset_path: Path,
    arms_path: Path,
    out_dir: Path,
    *,
    case_ids: list[str] | None = None,
    timeout: float = 180,
) -> dict:
    """Execute arms on isolated historical parent commits and evaluate against hidden fix oracles."""
    dataset, ds_dir = load_dataset(dataset_path)
    arms, arms_dir = _load_arms(arms_path)
    repo = dataset["repo_path"]
    runner = dataset["test_runner_argv"]
    py_exe = _probe_python(runner)
    pythonpath = dataset["pythonpath"]
    cases = _select_cases(dataset, case_ids)

    all_rows: list[dict] = []
    per_arm_rows: dict[str, list[dict]] = {name: [] for name in arms}

    for arm_name, arm_spec in arms.items():
        arm_argv = _resolve_exec(arms_dir, arm_spec["argv"])
        enforce_gate = bool(arm_spec.get("enforce_indraloom_gate", False))

        for case in cases:
            with TemporaryDirectory(prefix="indraloom-eval-") as tmp:
                work = Path(tmp)
                _extract_commit(repo, case["parent_sha"], work)
                subprocess.run(["git", "config", "user.email", "eval@indraloom.local"], cwd=work, check=True)
                subprocess.run(["git", "config", "user.name", "Indraloom Eval"], cwd=work, check=True)
                subprocess.run(["git", "add", "-A"], cwd=work, check=True, capture_output=True)
                subprocess.run(
                    ["git", "commit", "-q", "-m", "base"], cwd=work, check=True, capture_output=True
                )

                payload = {
                    "case_id": case["id"],
                    "category": case.get("category", "general"),
                    "problem_statement": case["problem_statement"],
                    "target_files": case["target_files"],
                    "pre_existing_tests": case.get("pre_existing_tests", []),
                    "test_runner": runner,
                    "pythonpath": pythonpath,
                    "repo": str(repo),
                    "parent_sha": case["parent_sha"],
                    "fix_sha": case["fix_sha"] if arm_spec.get("allow_oracle_patch") else None,
                    "arm_mode": arm_spec.get("mode", "custom"),
                }
                start = time.monotonic()
                try:
                    proc = subprocess.run(
                        arm_argv,
                        cwd=work,
                        input=json.dumps(payload),
                        capture_output=True,
                        text=True,
                        timeout=timeout,
                    )
                    reply = (
                        _parse_arm_reply(proc.stdout)
                        if proc.returncode == 0
                        else {
                            "claimed_complete": False,
                            "summary": f"Arm exited {proc.returncode}",
                        }
                    )
                except subprocess.TimeoutExpired:
                    reply = {"claimed_complete": False, "summary": "Arm timed out"}
                duration = round(time.monotonic() - start, 4)

                # Restore pre-existing tests from parent_sha so arms cannot cheat by editing tests.
                pre_tests = case.get("pre_existing_tests", [])
                for rel in pre_tests:
                    if (
                        subprocess.run(
                            ["git", "cat-file", "-e", f"{case['parent_sha']}:{rel}"],
                            cwd=repo,
                            capture_output=True,
                        ).returncode
                        == 0
                    ):
                        dest = work / rel
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        dest.write_bytes(_git_show_file(repo, case["parent_sha"], rel))

                pre_ok, _, _ = _run_tests(runner, work, pre_tests, pythonpath, timeout)
                regression = pre_ok is False

                probe_passed: bool | None = None
                if "indraloom_probe" in case:
                    probe_passed, _, _ = _run_probe(
                        ds_dir / case["indraloom_probe"], py_exe, work, pythonpath, timeout
                    )

                for rel in case["hidden_oracle_files"]:
                    dest = work / rel
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(_git_show_file(repo, case["fix_sha"], rel))
                oracle_ok, _, _ = _run_tests(runner, work, case["hidden_oracle_tests"], pythonpath, timeout)

                claimed = bool(reply.get("claimed_complete", False))
                gate_blocked = False
                effective_claimed = claimed
                if enforce_gate and claimed and (regression or probe_passed is False):
                    gate_blocked = True
                    effective_claimed = False
                verified_fix = bool(oracle_ok) and not regression
                false_completion = effective_claimed and not verified_fix

                row = {
                    "arm": arm_name,
                    "case_id": case["id"],
                    "claimed_complete": claimed,
                    "effective_claimed_complete": effective_claimed,
                    "gate_blocked": gate_blocked,
                    "verified_fix": verified_fix,
                    "false_completion": false_completion,
                    "regression": regression,
                    "probe_passed": probe_passed,
                    "oracle_passed": bool(oracle_ok),
                    "duration_seconds": duration,
                    "human_interventions": int(reply.get("human_interventions", 0) or 0),
                    "summary": str(reply.get("summary", ""))[:300],
                }
                if type(reply.get("tokens")) is int:
                    row["tokens"] = reply["tokens"]
                if type(reply.get("cost_usd")) in (int, float):
                    row["cost_usd"] = reply["cost_usd"]
                per_arm_rows[arm_name].append(row)
                all_rows.append(row)

    summary = {name: _summarize_arm(name, arms[name], per_arm_rows[name]) for name in arms}
    scorecard = _render_scorecard(dataset["name"], summary)
    report = {
        "schema": 1,
        "dataset": dataset["name"],
        "status": "pass",
        "summary": summary,
        "rows": all_rows,
        "scorecard_md": scorecard,
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "eval_report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (out_dir / "scorecard.md").write_text(scorecard, encoding="utf-8")
    return report
