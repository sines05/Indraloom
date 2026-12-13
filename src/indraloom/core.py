"""Planning, fresh execution and evidence evaluation, independent of any agent."""

from __future__ import annotations

import hashlib
import importlib
import json
import os
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from fnmatch import fnmatchcase
from pathlib import Path

from . import __version__
from .config import KINDS, identifier, load


def digest(obj):
    return hashlib.sha256(
        json.dumps(obj, sort_keys=True, allow_nan=False, separators=(",", ":")).encode()
    ).hexdigest()


def _inputs(root):
    """Include local untracked source files too; skip dotenv files and do not follow links."""
    ignored = {
        ".git",
        ".venv",
        "__pycache__",
        ".ruff_cache",
        ".pytest_cache",
        ".mypy_cache",
        "node_modules",
        "dist",
        "build",
        ".tox",
        ".nox",
        ".cache",
        ".hypothesis",
    }

    def onerror(err):
        raise err

    for directory, dirs, files in os.walk(root, onerror=onerror):
        here = Path(directory)
        skip = ignored | (
            {"runs", "bench", "state", "lab", "attestations", "formal_lean_build"}
            if here.name == ".indraloom"
            else set()
        )
        dirs[:] = sorted(d for d in dirs if d not in skip and not d.endswith(".egg-info"))
        for name in sorted(files + [d for d in dirs if (here / d).is_symlink()]):
            if (
                name == ".env"
                or name.startswith(".env.")
                or name.endswith((".pyc", ".pyo"))
                or name == ".coverage"
            ):
                continue
            path = here / name
            rel = path.relative_to(root).as_posix()
            if path.is_symlink():
                yield rel, "link:" + os.readlink(path)
            elif path.is_file():
                with path.open("rb") as f:
                    yield (
                        rel,
                        f"{os.fstat(f.fileno()).st_mode & 0o777}:{hashlib.file_digest(f, 'sha256').hexdigest()}",
                    )
            else:
                raise ValueError(f"Cannot snapshot special file: {rel}")


def changes(root, base):
    if not base or base.startswith("-"):
        raise ValueError("Invalid base revision")

    def git(*args):
        result = subprocess.run(["git", *args], cwd=root, capture_output=True, timeout=30)
        if result.returncode:
            raise ValueError(result.stderr.decode(errors="replace").strip())
        return result.stdout

    base = git("rev-parse", "--verify", "--end-of-options", base + "^{commit}").decode().strip()
    data = git("diff", "--no-renames", "--name-only", "-z", base, "--") + git(
        "ls-files", "--others", "--exclude-standard", "-z"
    )
    return sorted({os.fsdecode(p) for p in data.split(b"\0") if p})


def plan(root: Path, base: str | None = None, *, changed_override: list[str] | None = None) -> dict:
    root = root.resolve()
    before = digest(dict(_inputs(root)))
    config = load(root)
    checks, contracts = config["checks"], config["contracts"]
    if changed_override is not None:
        changed = sorted(set(changed_override))
    else:
        changed = changes(root, base) if base else []
    affected = changed
    uncertain = False
    if any(p.endswith((".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")) for p in changed):
        from .impact import impact

        graph = impact(root, changed)
        affected = graph["affected"]
        uncertain = graph["uncertain"]
    reasons = {}
    active = []

    def select(name, why):
        if name in reasons:
            reasons[name].append(why)
            return
        reasons[name] = [why]
        for dep in checks[name].get("needs", []):
            select(dep, "dependency of " + name)

    matched = set()
    for cid, c in contracts.items():
        hits = {p for p in affected if any(fnmatchcase(p, pat) for pat in c.get("paths", ["*"]))}
        matched.update(hits)
        if hits or not changed:
            active.append(cid)
            for n in c["require"]:
                select(n, cid)
    unbound = set(checks) - {n for c in contracts.values() for n in c["require"]}
    for name in sorted(unbound):
        select(name, "unconditional")
    fallback = bool(
        uncertain
        or set(affected) - matched
        or any(p == "indraloom.toml" or p.startswith(".indraloom/") for p in changed)
    )
    if (not base and changed_override is None) or not changed or fallback:
        active = list(contracts)
        for n in checks:
            select(n, "full plan" if not fallback else "unmapped or policy change")
    p = {
        "schema": 1,
        "version": __version__,
        "subject": before,
        "policy": digest(config),
        "base": base,
        "changed": changed,
        "affected": affected,
        "uncertain": uncertain,
        "scope": "selected" if changed and not fallback else "full",
        "contracts": active,
        "checks": [
            {
                "id": n,
                "kind": c["kind"],
                "min_count": c.get("min_count", 1),
                "needs": c.get("needs", []),
                "reasons": reasons[n],
            }
            for n, c in checks.items()
            if n in reasons
        ],
    }
    if "assurance" in config:
        from .assurance.compiler import compile_assurance_plan

        ass = config["assurance"]
        compiled = compile_assurance_plan(root, base=base, changed=changed, config=config)
        p_ass = {
            "mode": ass["mode"],
            "manifest": ass["manifest"],
            "manifest_digest": ass["manifest_digest"],
            "obligations": ass["obligations"],
            "compiled_schema": compiled["schema"],
            "compiled_digest": compiled["digest"],
            "assessed_obligations": [o for o in compiled["obligations"] if o.get("source") == "assessed"],
            "unbound_required_obligations": compiled["unbound_required_obligations"],
        }
        for opt_k in ("requirements", "invariants", "approvals_dir", "approvals_dir_exists"):
            if opt_k in ass and ass[opt_k] is not None:
                p_ass[opt_k] = ass[opt_k]
        p["assurance"] = p_ass
    return {**p, "digest": digest(p)}


def _valid(result, minimum):
    if not isinstance(result, dict) or result.get("status") not in ("pass", "fail", "inconclusive"):
        return False
    if type(result.get("count")) is not int or result["count"] < 0:
        return False
    if not isinstance(result.get("summary"), str) or not result["summary"].strip():
        return False
    if not isinstance(result.get("details", {}), dict):
        return False
    return result["status"] != "pass" or result["count"] >= minimum


def decide(p: dict, evidence: list[dict], subject: str, *, root: Path | None = None) -> dict:
    """A structural decision, not authentication of user-supplied records."""
    issues = []
    failed = []
    expected = {c["id"]: c for c in p["checks"]}
    if not expected:
        issues.append("No checks configured; no verification claimed")
    if subject != p["subject"]:
        issues.append("Project changed since planning; rerun on a stable tree")
    if digest({k: v for k, v in p.items() if k != "digest"}) != p["digest"]:
        issues.append("Plan digest mismatch")
    seen = set()
    for r in evidence:
        if not isinstance(r, dict) or not isinstance(r.get("id"), str):
            issues.append("Malformed evidence")
            continue
        name = r.get("id")
        if name in seen or name not in expected:
            issues.append(f"Duplicate or unexpected evidence: {name}")
            continue
        seen.add(name)
        c = expected[name]
        if r.get("plan") != p["digest"] or r.get("kind") != c["kind"] or not _valid(r, c["min_count"]):
            issues.append(f"{name}: invalid, insufficient or stale evidence")
        elif r["status"] == "fail":
            failed.append(name)
        elif r["status"] != "pass":
            issues.append(f"{name}: {r['summary']}")
    issues.extend(f"Missing evidence: {n}" for n in sorted(set(expected) - seen))
    decision = {
        "status": "fail" if failed else "inconclusive" if issues else "pass",
        "failed": failed,
        "issues": issues,
    }
    if "assurance" in p:
        from .assurance.obligations import evaluate_obligations

        ev_map: dict[str, dict] = {}
        for r in evidence:
            if (
                isinstance(r, dict)
                and isinstance(r.get("id"), str)
                and r["id"] in expected
                and r["id"] not in ev_map
            ):
                ev_map[r["id"]] = r
        ass_res = evaluate_obligations(
            p["assurance"], ev_map, plan_digest=p["digest"], scope=p.get("scope", "full"), root=root
        )
        decision["assurance"] = ass_res
        if p["assurance"].get("mode") == "enforce":
            for oid in ass_res["failed_obligations"]:
                if oid not in failed:
                    failed.append(oid)
            issues.extend(ass_res["unmet_messages"])
            decision["status"] = "fail" if failed else "inconclusive" if issues else "pass"
    return decision


def _execute(c, root, out, p):
    start = time.monotonic()
    name = c["id"]
    kind = c["kind"]
    try:
        out.mkdir()
        module, fn = KINDS[kind]
        adapter = getattr(importlib.import_module("." + module, __package__), fn)
        raw = adapter(c, root, out)
        if not _valid(raw, c.get("min_count", 1)):
            raise ValueError("Invalid adapter result or too few executed cases")
        result = {k: raw[k] for k in ("status", "summary", "count")}
        result["details"] = raw.get("details", {})
        json.dumps(result, allow_nan=False)
    except Exception as exc:
        result = {
            "status": "inconclusive",
            "count": 0,
            "summary": f"{type(exc).__name__}: {exc}"[:1000],
            "details": {},
        }
    return {
        **result,
        "id": name,
        "plan": p["digest"],
        "kind": kind,
        "seconds": round(time.monotonic() - start, 4),
    }


def _runs(root):
    path = root / ".indraloom" / "runs"
    if path.resolve() != path:
        raise ValueError("Refusing symlink in evidence directory")
    return path


def run(
    root: Path,
    base: str | None = None,
    jobs: int = 1,
    *,
    policy_pin: str | None = None,
    changed_override: list[str] | None = None,
) -> dict:
    root = root.resolve()
    if not 1 <= jobs <= 32:
        raise ValueError("jobs must be in 1..32")
    p = plan(root, base, changed_override=changed_override)
    if policy_pin is not None and (
        base is not None or changed_override is not None or p["policy"] != policy_pin
    ):
        raise ValueError("Policy pin mismatch or scoped run requested; no checks started")
    config = load(root)
    if digest(config) != p["policy"] or digest(dict(_inputs(root))) != p["subject"]:
        raise ValueError("Inputs changed during planning")
    runs = _runs(root)
    runs.mkdir(parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix=datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ-"), dir=runs))
    results = {}
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        while len(results) < len(p["checks"]):
            wave = {}
            for c in p["checks"]:
                n = c["id"]
                if n in results or set(c["needs"]) - results.keys():
                    continue
                if any(results[d]["status"] != "pass" for d in c["needs"]):
                    results[n] = {
                        "id": n,
                        "kind": c["kind"],
                        "plan": p["digest"],
                        "status": "inconclusive",
                        "summary": "Blocked by prerequisite",
                        "count": 0,
                        "details": {},
                    }
                else:
                    wave[n] = pool.submit(_execute, config["checks"][n], root, folder / n, p)
            results.update({n: f.result() for n, f in wave.items()})
    evidence = [results[c["id"]] for c in p["checks"]]
    decision = decide(p, evidence, digest(dict(_inputs(root))), root=root)
    artifacts = dict(_inputs(folder))
    report = {
        "run": folder.name,
        "plan": p,
        "evidence": evidence,
        "decision": decision,
        "artifacts": artifacts,
    }
    tmp = folder / "report.tmp"
    tmp.write_text(json.dumps(report, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    tmp.replace(folder / "report.json")
    return report


def require_pass(root: Path, artifact: str) -> None:
    """Bind a local checkpoint to a fresh, complete run. This is not a signature."""
    path = (root / artifact).resolve(strict=True)
    if path.parent.parent != _runs(root) or path.name != "report.json":
        raise ValueError("Expected .indraloom/runs/<run>/report.json")
    report = json.loads(path.read_text(encoding="utf-8"))
    current = plan(root)
    if not isinstance(report, dict) or report.get("plan") != current or report.get("run") != path.parent.name:
        raise ValueError("Expected a fresh full verification report")
    artifacts = dict(_inputs(path.parent))
    artifacts.pop("report.json", None)
    if report.get("artifacts") != artifacts:
        raise ValueError("Run artifacts changed or missing")
    evidence = report.get("evidence")
    if not isinstance(evidence, list):
        raise ValueError("Invalid evidence")
    decision = decide(current, evidence, current["subject"], root=root)
    if decision["status"] != "pass" or decision != report.get("decision"):
        raise ValueError("Verification did not pass")


def explain(root: Path, name: str, run_id: str | None = None) -> dict:
    root = root.resolve()
    runs = _runs(root)
    if run_id:
        import re

        if not re.fullmatch(r"[0-9]{8}T[0-9]{12}Z-[a-z0-9_-]+", run_id):
            raise ValueError("Invalid run ID")
        directory = runs / identifier(run_id)
    else:
        dirs = sorted(d for d in runs.glob("*") if d.is_dir())
        if not dirs:
            raise ValueError("No runs available")
        directory = dirs[-1]
    path = directory / "report.json"
    if path.resolve() != path or not path.is_file():
        raise ValueError("No completed report for this run")
    report = json.loads(path.read_text(encoding="utf-8"))
    for entry in report["evidence"]:
        if entry["id"] == name:
            return {
                "run": directory.name,
                "fresh_tree": digest(dict(_inputs(root))) == report["plan"]["subject"],
                "evidence": entry,
            }
    raise ValueError(f"No evidence for {name}")
