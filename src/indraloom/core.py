"""Planning, fresh execution and evidence evaluation, independent of any agent."""

from __future__ import annotations

import hashlib
import importlib
import json
import os
import shutil
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
import contextvars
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
    """Include local untracked source files too; skip dotenv, build outputs, DBs, caches, and do not follow links."""
    root_path = Path(root)
    always_ignored = {
        ".git",
        "__pycache__",
        ".ruff_cache",
        ".pytest_cache",
        ".mypy_cache",
        ".hypothesis",
        ".lake",
        "node_modules",
        ".next",
        ".nuxt",
        ".turbo",
        ".parcel-cache",
        ".svelte-kit",
        ".venv",
    }
    root_only_ignored = {
        "dist",
        "build",
        ".tox",
        ".nox",
        ".cache",
    }
    ignored_file_suffixes = (
        ".pyc",
        ".pyo",
        ".db",
        ".db-wal",
        ".db-shm",
        ".db-journal",
        ".sqlite",
        ".sqlite3",
        ".sqlite-wal",
        ".sqlite-shm",
        ".sqlite3-wal",
        ".sqlite3-shm",
        ".tsbuildinfo",
    )

    def onerror(err):
        raise err

    for directory, dirs, files in os.walk(root_path, onerror=onerror):
        here = Path(directory)
        skip = set(always_ignored)
        if here == root_path:
            skip |= root_only_ignored
        if here == root_path / ".indraloom":
            skip |= {"runs", "bench", "state", "lab", "attestations", "formal_lean_build"}
        dirs[:] = sorted(d for d in dirs if d not in skip and not d.endswith(".egg-info"))
        for name in sorted(files + [d for d in dirs if (here / d).is_symlink()]):
            if (
                name == ".env"
                or name.startswith(".env.")
                or name.endswith(ignored_file_suffixes)
                or name in (".coverage", ".lifecycle.lock")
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


def git_empty_tree(root: Path) -> str:
    """Compute the empty tree OID dynamically for the repository's actual object format (SHA-1 or SHA-256)."""
    proc = subprocess.run(
        ["git", "--no-optional-locks", "hash-object", "-t", "tree", "--stdin"],
        cwd=root,
        input=b"",
        capture_output=True,
        timeout=15,
    )
    if proc.returncode != 0:
        raise ValueError(proc.stderr.decode(errors="replace").strip() or "git hash-object -t tree failed")
    oid = proc.stdout.decode("utf-8", errors="replace").strip()
    if not oid:
        raise ValueError("git hash-object -t tree returned empty OID")
    return oid


def git_repo_state(root: Path) -> dict[str, object]:
    """Classify a directory as 'non_git', 'has_head', 'unborn', or 'error' without confusing errors with unborn."""
    root_path = Path(root)
    if not (root_path / ".git").exists():
        return {
            "is_git": False,
            "state": "non_git",
            "head": None,
            "branch": None,
            "empty_tree": None,
            "error": None,
        }
    try:
        head_proc = subprocess.run(
            ["git", "--no-optional-locks", "rev-parse", "--verify", "--quiet", "HEAD^{commit}"],
            cwd=root_path,
            capture_output=True,
            timeout=15,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {
            "is_git": True,
            "state": "error",
            "head": None,
            "branch": None,
            "empty_tree": None,
            "error": str(exc),
        }
    if head_proc.returncode == 0:
        head_oid = head_proc.stdout.decode("utf-8", errors="replace").strip()
        sym = subprocess.run(
            ["git", "--no-optional-locks", "symbolic-ref", "--short", "--quiet", "HEAD"],
            cwd=root_path,
            capture_output=True,
            timeout=10,
        )
        branch = sym.stdout.decode("utf-8", errors="replace").strip() if sym.returncode == 0 else None
        return {
            "is_git": True,
            "state": "has_head",
            "head": head_oid or None,
            "branch": branch or None,
            "empty_tree": None,
            "error": None,
        }
    # HEAD does not resolve to a commit. Verify it is genuinely a healthy unborn branch, not a corrupt repo.
    try:
        sym_proc = subprocess.run(
            ["git", "--no-optional-locks", "symbolic-ref", "--quiet", "HEAD"],
            cwd=root_path,
            capture_output=True,
            timeout=10,
        )
        wt_proc = subprocess.run(
            ["git", "--no-optional-locks", "rev-parse", "--is-inside-work-tree"],
            cwd=root_path,
            capture_output=True,
            timeout=10,
        )
        status_proc = subprocess.run(
            ["git", "--no-optional-locks", "status", "--porcelain"],
            cwd=root_path,
            capture_output=True,
            timeout=15,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {
            "is_git": True,
            "state": "error",
            "head": None,
            "branch": None,
            "empty_tree": None,
            "error": str(exc),
        }
    symref = sym_proc.stdout.decode("utf-8", errors="replace").strip()
    in_wt = wt_proc.stdout.decode("utf-8", errors="replace").strip() == "true"
    if (
        sym_proc.returncode == 0
        and symref.startswith("refs/heads/")
        and in_wt
        and status_proc.returncode == 0
    ):
        try:
            empty_tree = git_empty_tree(root_path)
        except ValueError as exc:
            return {
                "is_git": True,
                "state": "error",
                "head": None,
                "branch": None,
                "empty_tree": None,
                "error": str(exc),
            }
        return {
            "is_git": True,
            "state": "unborn",
            "head": None,
            "branch": symref.removeprefix("refs/heads/"),
            "empty_tree": empty_tree,
            "error": None,
        }
    err_msg = (
        head_proc.stderr.decode("utf-8", errors="replace").strip()
        or status_proc.stderr.decode("utf-8", errors="replace").strip()
        or "Git HEAD could not be resolved"
    )
    return {
        "is_git": True,
        "state": "error",
        "head": None,
        "branch": None,
        "empty_tree": None,
        "error": err_msg,
    }


def changes(root, base):
    if not base or base.startswith("-"):
        raise ValueError("Invalid base revision")

    def git(*args):
        result = subprocess.run(
            ["git", "--no-optional-locks", *args], cwd=root, capture_output=True, timeout=30
        )
        if result.returncode:
            raise ValueError(result.stderr.decode(errors="replace").strip())
        return result.stdout

    try:
        resolved_base = git("rev-parse", "--verify", "--end-of-options", base + "^{commit}").decode().strip()
    except ValueError:
        # Only fall back to dynamic empty tree when base is HEAD on a genuine unborn branch.
        # Never confuse missing refs, shallow repos, or corrupted Git state with unborn.
        if base == "HEAD":
            repo_st = git_repo_state(Path(root))
            if repo_st["state"] == "unborn" and isinstance(repo_st.get("empty_tree"), str):
                empty_tree = repo_st["empty_tree"]
                data = (
                    git("diff", "--no-renames", "--name-only", "-z", empty_tree, "--")
                    + git("diff", "--cached", "--no-renames", "--name-only", "-z", empty_tree, "--")
                    + git("ls-files", "--others", "--exclude-standard", "-z")
                )
                return sorted({os.fsdecode(p) for p in data.split(b"\0") if p})
        raise

    data = git("diff", "--no-renames", "--name-only", "-z", resolved_base, "--") + git(
        "ls-files", "--others", "--exclude-standard", "-z"
    )
    return sorted({os.fsdecode(p) for p in data.split(b"\0") if p})


def plan(
    root: Path,
    base: str | None = None,
    *,
    changed_override: list[str] | None = None,
    task: str = "",
    profile: str = "project",
    diff_source: str | None = None,
    compiled_plan: dict | None = None,
    task_id: str | None = None,
) -> dict:
    from .assurance.context import build_verification_context, verify_compiled_plan
    from .invariant_proof import bind_task_proof, resolve_task_proof

    root = root.resolve()
    task, discovered_state = resolve_task_proof(root, task, task_id)
    inputs_map = dict(_inputs(root))
    before = digest(inputs_map)
    config = load(root)
    checks, contracts = config["checks"], config["contracts"]
    ctx = build_verification_context(
        root,
        base=base,
        changed_override=changed_override,
        task=task,
        profile=profile,
        diff_source=diff_source,
        config=config,
        inputs_map=inputs_map,
    )
    changed = list(ctx["selection_changed"])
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
        "profile": ctx["profile"],
        "task": ctx["task"],
        "context_digest": ctx["context_digest"],
        "diff_source": ctx["diff_source"],
        "diff_status": ctx["diff_status"],
        "fallback_reasons": ctx["fallback_reasons"],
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
        compiled = compile_assurance_plan(
            root,
            base=base,
            changed=changed_override,
            task=ctx["task"],
            task_id=task_id,
            profile=ctx["profile"],
            diff_source=ctx["diff_source"],
            config=config,
            context=ctx,
            action_model=((compiled_plan or {}).get("interaction_inputs") or {}).get("action_model"),
        )
        if compiled.get("discovered_invariants") is not None:
            p["discovered_invariants"] = compiled["discovered_invariants"]
        if compiled_plan is not None:
            verify_compiled_plan(
                root,
                compiled_plan,
                base=base,
                changed_override=changed_override,
                task=ctx["task"],
                task_id=task_id,
                profile=ctx["profile"],
            )
            if compiled_plan.get("digest") != compiled["digest"]:
                raise ValueError("Supplied compiled_plan digest does not match trusted context")
        from .process import sanitize_command

        checks_config: dict[str, dict] = {}
        for cid in sorted(checks):
            chk = checks[cid]
            chk_entry: dict[str, object] = {"id": cid, "kind": chk["kind"]}
            if isinstance(chk.get("argv"), list):
                chk_entry["argv"] = sanitize_command([str(a) for a in chk["argv"]])
            if isinstance(chk.get("driver"), str):
                chk_entry["driver"] = chk["driver"]
            if isinstance(chk.get("replay"), str):
                chk_entry["replay"] = chk["replay"]
            if isinstance(chk.get("replay_argv"), list):
                chk_entry["replay_argv"] = sanitize_command([str(a) for a in chk["replay_argv"]])
            if isinstance(chk.get("reference"), list):
                chk_entry["reference"] = sanitize_command([str(a) for a in chk["reference"]])
            if isinstance(chk.get("candidate"), list):
                chk_entry["candidate"] = sanitize_command([str(a) for a in chk["candidate"]])
            if isinstance(chk.get("options"), dict):
                chk_entry["options"] = chk["options"]
            if chk["kind"] == "custom":
                chk_entry.update(method=chk["method"], declaration=chk["declaration"])
            checks_config[cid] = chk_entry

        manifest_obs = [o for o in compiled["obligations"] if o.get("source") == "manifest"]
        p_ass = {
            "mode": ass["mode"],
            "profile": ctx["profile"],
            "manifest": ass["manifest"],
            "manifest_digest": ass["manifest_digest"],
            "obligations": manifest_obs,
            "requirement_trees": compiled.get("requirement_trees", {}),
            "merge_conflicts": compiled.get("merge_conflicts", []),
            "compiled_schema": compiled["schema"],
            "compiled_digest": compiled["digest"],
            "assessed_obligations": [o for o in compiled["obligations"] if o.get("source") == "assessed"],
            "unbound_required_obligations": compiled["unbound_required_obligations"],
            "checks_config": checks_config,
            "formal_selection": compiled.get("formal_selection"),
            "interaction_summary": compiled.get("interaction_summary", {}),
            "binding_plan": compiled.get("binding_plan"),
        }
        for opt_k in (
            "requirements",
            "requirement_specs",
            "invariants",
            "approvals_dir",
            "approvals_dir_exists",
            "approvals_digest",
            "trust_policy",
            "discovery",
        ):
            if opt_k in ass and ass[opt_k] is not None:
                p_ass[opt_k] = ass[opt_k]
        p["assurance"] = p_ass
    else:
        if discovered_state is not None:
            p["discovered_invariants"] = bind_task_proof(discovered_state, [], config)
        if compiled_plan is not None:
            verify_compiled_plan(
                root,
                compiled_plan,
                base=base,
                changed_override=changed_override,
                task=ctx["task"],
                task_id=task_id,
                profile=ctx["profile"],
            )
    return {**p, "digest": digest(p)}


def _valid(result, minimum):
    if not isinstance(result, dict) or result.get("status") not in ("pass", "fail", "inconclusive"):
        return False
    if type(minimum) is not int or minimum < 0:
        return False
    if type(result.get("count")) is not int or result["count"] < 0:
        return False
    if not isinstance(result.get("summary"), str) or not result["summary"].strip():
        return False
    if not isinstance(result.get("details", {}), dict):
        return False
    return result["status"] != "pass" or result["count"] >= minimum


def _missing_formal_tool_for_kind(kind: str) -> str | None:
    if kind == "lean":
        return "lean" if not shutil.which("lean") else None
    if kind == "tlc":
        from .formal import resolve_tlc_command

        return "tlc" if resolve_tlc_command() is None else None
    if kind == "z3":
        from .formal import resolve_z3_executable

        return "z3" if resolve_z3_executable() is None else None
    return None


def decide(p: dict, evidence: list[dict], subject: str, *, root: Path | None = None) -> dict:
    """A structural decision, not authentication of user-supplied records."""
    profile = p.get("profile", "project")
    issues = []
    failed = []
    unverified_tools: set[str] = set()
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
        c_min = c.get("min_count", 1)
        if (
            type(c_min) is not int
            or c_min < 0
            or r.get("plan") != p["digest"]
            or r.get("kind") != c["kind"]
            or not _valid(r, c_min)
        ):
            missing_tool = _missing_formal_tool_for_kind(c["kind"]) if profile == "portable" else None
            if (
                profile == "portable"
                and missing_tool is not None
                and r.get("plan") == p["digest"]
                and r.get("kind") == c["kind"]
                and r.get("status") == "inconclusive"
            ):
                unverified_tools.add(missing_tool)
            else:
                issues.append(f"{name}: invalid, insufficient or stale evidence")
        elif r["status"] == "fail":
            failed.append(name)
        elif r["status"] != "pass":
            missing_tool = _missing_formal_tool_for_kind(c["kind"]) if profile == "portable" else None
            if profile == "portable" and missing_tool is not None:
                unverified_tools.add(missing_tool)
            else:
                issues.append(f"{name}: {r['summary']}")
    issues.extend(f"Missing evidence: {n}" for n in sorted(set(expected) - seen))
    decision = {
        "status": "fail" if failed else "inconclusive" if issues else "pass",
        "failed": failed,
        "issues": issues,
        "profile": profile,
        "unverified_tools": sorted(unverified_tools),
        "release_eligible": (not failed and not issues and not unverified_tools and profile != "portable"),
    }
    ev_map: dict[str, dict] = {}
    if "assurance" in p or "discovered_invariants" in p:
        for r in evidence:
            if (
                isinstance(r, dict)
                and isinstance(r.get("id"), str)
                and r["id"] in expected
                and r["id"] not in ev_map
            ):
                ev_map[r["id"]] = r
    if "assurance" in p:
        from .assurance.obligations import evaluate_obligations

        ass_res = evaluate_obligations(
            p["assurance"],
            ev_map,
            plan_digest=p["digest"],
            scope=p.get("scope", "full"),
            root=root,
            profile=profile,
            context={
                "subject": p.get("subject"),
                "subject_digest": p.get("subject"),
                "policy_digest": p.get("policy"),
                "plan_digest": p.get("digest"),
                "profile": profile,
                "checks_config": p["assurance"].get("checks_config"),
            },
        )
        decision["assurance"] = ass_res
        unverified_tools.update(ass_res.get("unverified_tools", []))
        decision["unverified_tools"] = sorted(unverified_tools)
        if p["assurance"].get("mode") == "enforce":
            for oid in ass_res["failed_obligations"]:
                if oid not in failed:
                    failed.append(oid)
            issues.extend(ass_res["unmet_messages"])
            if profile == "release" and decision["unverified_tools"]:
                issues.append(
                    "Release profile forbids unverified formal tools: "
                    + ", ".join(decision["unverified_tools"])
                )
            decision["status"] = "fail" if failed else "inconclusive" if issues else "pass"
        decision["release_eligible"] = (
            decision["status"] == "pass"
            and not decision["unverified_tools"]
            and not ass_res.get("waived_obligations")
            and ass_res.get("status") == "pass"
            and profile != "portable"
        )
    if "discovered_invariants" in p:
        from .invariant_proof import evaluate_task_proof

        proof = evaluate_task_proof(p, ev_map, root)
        decision["discovered_invariants"] = proof
        for oid in proof["failed_obligations"]:
            if oid not in failed:
                failed.append(oid)
        issues.extend(message for message in proof["issues"] if message not in issues)
        decision["status"] = "fail" if failed else "inconclusive" if issues else "pass"
        decision["release_eligible"] &= decision["status"] == "pass"
    return decision


def _execute(
    c,
    root,
    out,
    p,
    iso_env=None,
    *,
    use_cache: bool | None = None,
    lockfile_digest: str | None = None,
):
    from .check_cache import (
        cache_enabled,
        compute_check_cache_key,
        lookup_cached_result,
        store_cached_result,
    )
    from .storage import current_isolated_env, isolated_env_context, strong_isolation_available

    start = time.monotonic()
    name = c["id"]
    kind = c["kind"]
    cache_key: str | None = None
    try:
        if c.get("sandbox") == "bwrap" and not strong_isolation_available():
            raise ValueError("inconclusive: strong_isolation_unavailable")
        out.mkdir()
        module, fn = KINDS[kind]
        adapter = getattr(importlib.import_module("." + module, __package__), fn)
        profile = str(p.get("profile", "project"))
        if "discovered_invariants" not in p and cache_enabled(use_cache=use_cache, profile=profile):
            cache_key = compute_check_cache_key(
                subject=str(p.get("subject") or ""),
                policy=str(p.get("policy") or ""),
                scope=str(p.get("scope") or ""),
                profile=profile,
                check_cfg=c,
                lockfile_digest=lockfile_digest,
                adapter_fn=adapter,
            )
            if cache_key is not None:
                cached = lookup_cached_result(cache_key, plan_digest=p["digest"])
                if cached is not None and _valid(cached, c.get("min_count", 1)):
                    cached["seconds"] = round(time.monotonic() - start, 4)
                    return cached
        eff_env = iso_env if iso_env is not None else current_isolated_env()
        eff_check = c
        if kind == "stateful" and c.get("include_interactions"):
            campaign = p.get("assurance", {}).get("interaction_summary", {}).get("campaign", {})
            sequences = list(c.get("sequences", []))
            for row in campaign.get("action_traces", []):
                if set(row["steps"]) <= set(c["actions"]) and row["steps"] not in sequences:
                    sequences.append(row["steps"])
            eff_check = {**c, "sequences": sequences}
        if kind == "custom":
            eff_check = {**c, "trust_policy": p.get("assurance", {}).get("trust_policy", {})}
        if eff_env and kind in ("command", "junit"):
            eff_check = {**c, "env": {**eff_env, **c.get("env", {})}}
        ctx_mgr = (
            isolated_env_context(eff_env)
            if eff_env is not None and current_isolated_env() is None
            else nullcontext()
        )
        with ctx_mgr:
            raw = adapter(eff_check, root, out)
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
    evidence_out = {
        **result,
        "id": name,
        "plan": p["digest"],
        "kind": kind,
        "seconds": round(time.monotonic() - start, 4),
    }
    if cache_key is not None and evidence_out["status"] in ("pass", "fail"):
        store_cached_result(cache_key, evidence_out)
    return evidence_out


def _runs(root):
    from .storage import runtime_subdir

    return runtime_subdir(root, "runs")


def resolve_report_path(
    root: Path,
    artifact: str,
    *,
    task_id: str | None = None,
) -> tuple[Path, str]:
    """Resolve a report artifact strictly via .indraloom/runs/<run>/report.json or bound store://<id>."""
    from .storage import ExternalArtifactStore, is_store_ref

    root_res = Path(root).resolve()
    if is_store_ref(artifact):
        blob_path, meta = ExternalArtifactStore(root_res).resolve(
            artifact,
            expected_task_id=task_id,
            expected_kind="report",
        )
        if task_id is not None:
            rep_obj = json.loads(blob_path.read_text(encoding="utf-8"))
            if not isinstance(rep_obj, dict) or rep_obj.get("task_id") != task_id:
                raise ValueError(
                    f"Report task_id {rep_obj.get('task_id')!r} does not match expected task_id {task_id!r}"
                )
        return blob_path, meta["ref"]
    if (
        not isinstance(artifact, str)
        or not artifact.strip()
        or Path(artifact).anchor
        or ".." in Path(artifact).parts
    ):
        raise ValueError("Expected .indraloom/runs/<run>/report.json")
    rel = Path(artifact)
    if rel.parts[:2] != (".indraloom", "runs") or len(rel.parts) != 4 or rel.name != "report.json":
        raise ValueError("Expected .indraloom/runs/<run>/report.json")
    runs_dir = _runs(root_res).resolve(strict=True)
    path = (runs_dir / rel.parts[2] / "report.json").resolve(strict=True)
    if path.parent.parent != runs_dir or path.name != "report.json":
        raise ValueError("Expected .indraloom/runs/<run>/report.json")
    if task_id is not None:
        rep_obj = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(rep_obj, dict) or rep_obj.get("task_id") != task_id:
            raise ValueError(
                f"Report task_id {rep_obj.get('task_id')!r} does not match expected task_id {task_id!r}"
            )
    return path, rel.parts[2]


def _infer_checker_name(cfg_check: dict, kind: str) -> str:
    argv = cfg_check.get("argv")
    if isinstance(argv, list) and argv:
        if "-m" in argv:
            idx = argv.index("-m")
            if idx + 1 < len(argv) and isinstance(argv[idx + 1], str) and argv[idx + 1].strip():
                return argv[idx + 1].strip()
        first = str(argv[0]).strip()
        if first:
            return Path(first).name or kind
    return str(kind)


def _build_check_execution_receipt(
    *,
    run_id: str,
    task_id: str | None,
    plan_obj: dict,
    cfg_check: dict,
    ev: dict,
    executed_at: str,
    lockfile_digest: str | None,
) -> dict:
    from .contracts import build_execution_receipt
    from .process import sanitize_command

    details = ev.get("details") if isinstance(ev.get("details"), dict) else {}
    raw_argv = cfg_check.get("argv") if isinstance(cfg_check.get("argv"), list) else []
    sanitized_cmd = details.get("sanitized_command")
    if not isinstance(sanitized_cmd, list):
        sanitized_cmd = (
            sanitize_command([str(a) for a in raw_argv]) if raw_argv else [str(ev.get("kind") or "check")]
        )

    eff_interp = details.get("effective_interpreter")
    if eff_interp is not None:
        eff_interp = str(eff_interp)
    rt_versions = details.get("runtime_versions")
    if not isinstance(rt_versions, dict):
        rt_versions = {}
    eff_lock = details.get("lockfile_digest")
    if eff_lock is None:
        eff_lock = lockfile_digest

    obs_budget: dict | None = None
    budget_parts: dict = {}
    if cfg_check.get("timeout") is not None:
        budget_parts["timeout"] = cfg_check.get("timeout")
    if ev.get("seconds") is not None:
        budget_parts["seconds"] = ev.get("seconds")
    if budget_parts:
        obs_budget = budget_parts

    witness = details.get("witness")
    if witness is None or witness == {}:
        witness = {
            "summary": str(ev.get("summary") or ""),
            "exit_code": details.get("exit_code", details.get("code")),
            "error_type": details.get("error_type"),
            "traceback_tail": str(details.get("traceback_tail") or "")[:2000],
        }
    log_digests = details.get("log_digests") if isinstance(details.get("log_digests"), dict) else {}
    ev_executed_at = str(details.get("executed_at") or executed_at)

    return build_execution_receipt(
        execution_id=f"exec-{run_id}-{ev['id']}",
        task_id=task_id,
        check_id=str(ev["id"]),
        kind=str(ev.get("kind") or cfg_check.get("kind") or "command"),
        plan_digest=str(plan_obj["digest"]),
        effective_interpreter=eff_interp,
        runtime_versions=rt_versions,
        lockfile_digest=eff_lock,
        checker=_infer_checker_name(cfg_check, str(ev.get("kind") or "command")),
        observed_scope=str(plan_obj.get("scope") or "full"),
        observed_budget=obs_budget,
        sanitized_command=[str(a) for a in sanitized_cmd],
        result=str(ev.get("status") or "inconclusive"),
        witness=witness,
        executed_at=ev_executed_at,
        log_digests=log_digests,
    )


def run(
    root: Path,
    base: str | None = None,
    jobs: int = 1,
    *,
    policy_pin: str | None = None,
    changed_override: list[str] | None = None,
    task: str = "",
    profile: str = "project",
    diff_source: str | None = None,
    compiled_plan: dict | None = None,
    task_id: str | None = None,
    require_strong_isolation: bool = False,
    use_cache: bool | None = None,
    review_runners: dict | None = None,
) -> dict:
    from .storage import (
        is_external_runtime,
        isolated_env_context,
        isolated_subprocess_env,
        run_in_isolated_workspace,
    )

    root = root.resolve()
    if not 1 <= jobs <= 32:
        raise ValueError("jobs must be in 1..32")
    from .invariant_proof import resolve_task_proof, task_proof_state_digest

    p = plan(
        root,
        base,
        changed_override=changed_override,
        task=task,
        profile=profile,
        diff_source=diff_source,
        compiled_plan=compiled_plan,
        task_id=task_id,
    )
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

    from .process import _compute_lockfile_digest

    def _run_checks(exec_root: Path, iso_env: dict[str, str] | None = None) -> dict[str, dict]:
        exec_lockfile_digest = _compute_lockfile_digest(exec_root)
        res_map: dict[str, dict] = {}
        with ThreadPoolExecutor(max_workers=jobs) as pool:
            while len(res_map) < len(p["checks"]):
                wave = {}
                for c in p["checks"]:
                    n = c["id"]
                    if n in res_map or set(c["needs"]) - res_map.keys():
                        continue
                    if any(res_map[d]["status"] != "pass" for d in c["needs"]):
                        res_map[n] = {
                            "id": n,
                            "kind": c["kind"],
                            "plan": p["digest"],
                            "status": "inconclusive",
                            "summary": "Blocked by prerequisite",
                            "count": 0,
                            "details": {},
                        }
                    else:
                        ctx = contextvars.copy_context()
                        wave[n] = pool.submit(
                            ctx.run,
                            _execute,
                            config["checks"][n],
                            exec_root,
                            folder / n,
                            p,
                            iso_env,
                            use_cache=use_cache,
                            lockfile_digest=exec_lockfile_digest,
                        )
                res_map.update({n: f.result() for n, f in wave.items()})
        return res_map

    eff_strong = bool(require_strong_isolation or os.environ.get("INDRALOOM_REQUIRE_STRONG_ISOLATION") == "1")
    if is_external_runtime(root) or eff_strong:
        results = run_in_isolated_workspace(
            root,
            lambda ws, iso_env: _run_checks(ws, iso_env),
            require_strong_isolation=eff_strong,
        )
    else:
        with tempfile.TemporaryDirectory(prefix="indraloom-env-") as tmp_env:
            iso_env = isolated_subprocess_env(Path(tmp_env))
            with isolated_env_context(iso_env):
                results = _run_checks(root, iso_env)

    evidence = [results[c["id"]] for c in p["checks"]]
    decision = decide(p, evidence, digest(dict(_inputs(root))), root=root)
    _, latest_proof_state = resolve_task_proof(root, "", task_id)
    if task_proof_state_digest(latest_proof_state) != p.get("discovered_invariants", {}).get("state_digest"):
        decision["issues"].append("Registered invariants changed since planning; rerun verification")
        if decision["status"] == "pass":
            decision["status"] = "inconclusive"
        decision["release_eligible"] = False
    artifacts = dict(_inputs(folder))
    executed_at_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    root_lockfile_digest = _compute_lockfile_digest(root)
    execution_receipts = [
        _build_check_execution_receipt(
            run_id=folder.name,
            task_id=task_id,
            plan_obj=p,
            cfg_check=config["checks"].get(ev["id"], {}),
            ev=ev,
            executed_at=executed_at_utc,
            lockfile_digest=root_lockfile_digest,
        )
        for ev in evidence
    ]
    report = {
        "run": folder.name,
        "executed_at_utc": executed_at_utc,
        "plan": p,
        "evidence": evidence,
        "execution_receipts": execution_receipts,
        "decision": decision,
        "artifacts": artifacts,
    }
    if task_id is not None:
        report["task_id"] = task_id
    report_json = json.dumps(report, indent=2, allow_nan=False) + "\n"
    tmp = folder / "report.tmp"
    tmp.write_text(report_json, encoding="utf-8")
    tmp.replace(folder / "report.json")
    if task_id is not None:
        from .storage import ExternalArtifactStore
        from .tasks import record_verification_run, task_exists

        stored = ExternalArtifactStore(root).put(
            task_id=task_id,
            kind="report",
            name=f"verify-{folder.name}.json",
            data=report_json,
        )
        out_report = {**report, "report_ref": stored["ref"]}
        if task_exists(root, task_id):
            from .repair import reconcile_verification_with_repair, review_verified_changes

            record_verification_run(root, task_id, out_report)
            out_report = {
                **out_report,
                "repair": reconcile_verification_with_repair(root, task_id, out_report),
            }
            if (
                review_runners
                and report["decision"]["status"] == "pass"
                and report["plan"]["scope"] == "full"
            ):
                out_report["review"] = review_verified_changes(root, task_id, review_runners)
        return out_report
    return report


def require_pass(
    root: Path,
    artifact: str,
    *,
    task: str | None = None,
    profile: str | None = None,
    require_full: bool = True,
    task_id: str | None = None,
) -> None:
    """Bind a local checkpoint to a fresh, complete run. This is not a signature."""
    path, run_ref = resolve_report_path(root, artifact, task_id=task_id)
    report = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(report, dict) or not isinstance(report.get("plan"), dict):
        raise ValueError("Expected a valid verification report")
    if task_id is not None and report.get("task_id") != task_id:
        raise ValueError(
            f"Report task_id {report.get('task_id')!r} does not match expected task_id {task_id!r}"
        )
    rep_plan = report["plan"]
    if require_full and rep_plan.get("scope") != "full":
        raise ValueError("Scoped report cannot satisfy a full verification requirement")
    eff_task = rep_plan.get("task", "") if task is None else task
    eff_profile = rep_plan.get("profile", "project") if profile is None else profile
    report_task_id = report.get("task_id")
    effective_task_id = (
        task_id if task_id is not None else (report_task_id if isinstance(report_task_id, str) else None)
    )
    current = plan(root, task=str(eff_task), profile=str(eff_profile), task_id=effective_task_id)
    if not run_ref.startswith("store:") and report.get("run") != run_ref:
        raise ValueError("Expected a fresh full verification report")
    if rep_plan != current:
        raise ValueError("Expected a fresh full verification report")
    if not run_ref.startswith("store:"):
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
    fresh_tree = digest(dict(_inputs(root))) == report["plan"]["subject"]
    claim_trace = None
    if "assurance" in report.get("plan", {}):
        from .assurance.evidence_types import trace_claim_graph

        claim_trace = trace_claim_graph(report, name)
    for entry in report["evidence"]:
        if entry["id"] == name:
            out = {
                "run": directory.name,
                "fresh_tree": fresh_tree,
                "evidence": entry,
            }
            if claim_trace is not None:
                out["claim_trace"] = claim_trace
            return out
    if claim_trace is not None and (
        claim_trace["obligations"] or claim_trace["requirements"] or claim_trace["invariants"]
    ):
        return {
            "run": directory.name,
            "fresh_tree": fresh_tree,
            "claim_trace": claim_trace,
        }
    raise ValueError(f"No evidence for {name}")
