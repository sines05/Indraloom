"""Read-only Model Context Protocol tools for a fixed local project."""

import json
from pathlib import Path
import shutil
import sys

from . import __version__

_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")


def _tool_spec(name: str, description: str, required: list[str], optional: list[str] | None = None) -> dict:
    props = {field: {"type": "string", "minLength": 1} for field in [*required, *(optional or [])]}
    return {
        "name": name,
        "description": description,
        "annotations": {"readOnlyHint": True, "openWorldHint": False},
        "inputSchema": {
            "type": "object",
            "properties": props,
            "required": required,
            "additionalProperties": False,
        },
    }


_TOOLS = {
    name: _tool_spec(name, description, required, optional)
    for name, description, required, optional in [
        ("catalog", "List available engineering capabilities.", [], []),
        ("search", "Find up to five capabilities by query or exact ID.", ["query"], []),
        ("plan", "Show the full verification plan without running checks.", [], []),
        ("explain", "Explain why the full plan includes a check ID.", ["id"], []),
        ("workflow_status", "Show ready steps and progress for a named workflow.", ["name"], []),
        ("inspect", "Detect project stack, available adapters, workflows, and configured checks.", [], []),
        ("doctor", "Inspect installed optional Python extras and external tool binaries.", [], []),
        ("suggest", "Suggest capabilities, workflows, and next actions from stack and git diff.", [], []),
        ("impact", "Inspect changed files and reverse Python/JS/TS dependency graph.", ["base"], []),
        ("handoff", "Preview a bounded read-only brief for the next ready workflow step.", ["name"], []),
        (
            "assess",
            "Compute read-only monotone risk assessment and obligations for a task.",
            ["task"],
            [],
        ),
        (
            "obligations",
            "List configured v2 assurance obligations or inferred task obligations without running checks.",
            [],
            ["task_id"],
        ),
        (
            "task_route",
            "Read-only dynamic workflow classification and composition for a task intent.",
            ["intent"],
            ["base", "deliverable"],
        ),
        (
            "task_status",
            "Read-only status and completion readiness summary for a task session.",
            [],
            ["task_id"],
        ),
        (
            "task_questions",
            "Read-only open or historical business decision questions for a task session.",
            [],
            ["task_id"],
        ),
        (
            "task_next",
            "Read-only bounded next-step SDLC handoff packet for a task session.",
            [],
            ["task_id", "level", "cursor"],
        ),
        (
            "integration_status",
            "Read-only local/external installation registry and Git contamination audit status.",
            [],
            [],
        ),
    ]
}


def _readonly_host_probe(host: str) -> dict:
    """Strictly read-only host capability probe for MCP: never spawns host CLI binaries."""
    from .installer import ALL_HOSTS, CAPABILITY_LEVELS, TEAM_ONLY_HOSTS, _HOST_BINARY_CANDIDATES, _axis

    if host not in ALL_HOSTS:
        raise ValueError(f"Unsupported host: {host!r}")
    candidates = _HOST_BINARY_CANDIDATES[host]
    if host == "github-actions":
        return {
            "host": host,
            "binary": None,
            "binary_path": None,
            "installed": True,
            "version": None,
            "flags": [],
            "supports_external_autoload": False,
            "supports_local_files": False,
            "supports_shared": True,
            "supports_hooks": True,
            "supports_mcp": False,
            "capability_level": "unsupported",
            "capability_axes": {
                "detected": _axis("unsupported", "No local CLI binary; CI workflow template only."),
                "compatible": _axis("unsupported", "GitHub Actions requires remote CI shared scope."),
                "installed": _axis("unsupported", "Requires shared .github/workflows/indraloom.yml commit."),
                "loaded": _axis("unsupported", "Executes only inside GitHub Actions CI runners."),
                "activated": _axis("unsupported", "Executes only on push or pull_request CI triggers."),
                "enforced": _axis("unsupported", "Requires remote GitHub branch protection rules."),
            },
            "supported_levels": ["generated", "enforced", "unsupported"],
            "notes": ["Read-only MCP check; no host CLI subprocess spawned."],
            "probe_error": None,
        }

    found_bin = None
    found_path = None
    for cand in candidates:
        resolved = shutil.which(cand)
        if resolved:
            found_bin = cand
            found_path = resolved
            break

    if not found_path:
        return {
            "host": host,
            "binary": candidates[0] if candidates else None,
            "binary_path": None,
            "installed": False,
            "version": None,
            "flags": [],
            "supports_external_autoload": False,
            "supports_local_files": host not in TEAM_ONLY_HOSTS,
            "supports_shared": True,
            "supports_hooks": host in ("claude-code", "antigravity", "git-hooks"),
            "supports_mcp": host
            in ("claude-code", "gemini-cli", "codex", "opencode", "cursor", "prime-agent"),
            "capability_level": "unsupported" if host in TEAM_ONLY_HOSTS else "manual_required",
            "capability_axes": {
                "detected": _axis(
                    "unverified", f"Binary {candidates[0] if candidates else host!r} not found on PATH."
                ),
                "compatible": _axis("unknown", "Read-only MCP mode does not invoke host CLI binaries."),
                "installed": _axis("unverified", "Binary not found on PATH."),
                "loaded": _axis("unverified", "Host binary not detected on PATH."),
                "activated": _axis("unverified", "Host binary not detected on PATH."),
                "enforced": _axis("unsupported", "Enforcement unavailable without host binary."),
            },
            "supported_levels": ["generated", "manual_required", "unsupported"],
            "notes": ["Read-only MCP check; no host CLI subprocess spawned."],
            "probe_error": None,
        }

    return {
        "host": host,
        "binary": found_bin,
        "binary_path": found_path,
        "installed": True,
        "version": None,
        "flags": [],
        "supports_external_autoload": False,
        "supports_local_files": host not in TEAM_ONLY_HOSTS,
        "supports_shared": True,
        "supports_hooks": host in ("claude-code", "antigravity", "git-hooks"),
        "supports_mcp": host in ("claude-code", "gemini-cli", "codex", "opencode", "cursor", "prime-agent"),
        "capability_level": "unsupported" if host in TEAM_ONLY_HOSTS else "manual_required",
        "capability_axes": {
            "detected": _axis("verified", f"Found {found_bin} at {found_path} via PATH."),
            "compatible": _axis("unverified", "Read-only MCP mode does not execute host CLI binaries."),
            "installed": _axis("verified", f"Found {found_bin} on PATH."),
            "loaded": _axis("unverified", "Session load not probed in read-only MCP mode."),
            "activated": _axis("unverified", "No active workflow session observed."),
            "enforced": _axis("unverified", "Read-only MCP mode does not probe host CLI flags."),
        },
        "supported_levels": list(CAPABILITY_LEVELS),
        "notes": ["Read-only MCP check; no host CLI subprocess spawned."],
        "probe_error": None,
    }


def _latest_report_readonly(root: Path, task_id: str | None = None) -> dict | None:
    from .storage import runtime_subdir

    runs = runtime_subdir(root, "runs", create=False)
    if not runs.is_dir() or runs.is_symlink():
        return None
    dirs = sorted(d for d in runs.glob("*") if d.is_dir() and not d.is_symlink())
    for d in reversed(dirs):
        rp = d / "report.json"
        if rp.is_file() and not rp.is_symlink() and rp.resolve() == rp:
            try:
                data = json.loads(rp.read_text(encoding="utf-8"))
                if isinstance(data, dict) and (task_id is None or data.get("task_id") == task_id):
                    return data
            except (OSError, ValueError):
                continue
    return None


def _build_eval_summary_readonly(root: Path, compiled: dict, rep: dict | None) -> dict:
    if rep is None:
        return {
            "read_only": True,
            "has_report": False,
            "run": None,
            "status": "not_run",
            "fresh_tree": None,
            "binding_summary": compiled.get("binding_plan", {}).get("summary", {}),
        }
    from .core import _inputs, digest

    rep_plan = rep.get("plan", {})
    rep_dec = rep.get("decision", {})
    ass_dec = rep_dec.get("assurance", {})
    fresh_tree = digest(dict(_inputs(root))) == rep_plan.get("subject")
    return {
        "read_only": True,
        "has_report": True,
        "run": rep.get("run"),
        "executed_at_utc": rep.get("executed_at_utc"),
        "fresh_tree": fresh_tree,
        "decision_status": rep_dec.get("status"),
        "assurance_status": ass_dec.get("status"),
        "release_eligible": rep_dec.get("release_eligible"),
        "failed_obligations": ass_dec.get("failed_obligations", []),
        "unmet_obligations": ass_dec.get("unmet_obligations", []),
        "obligations": ass_dec.get("obligations", []),
        "binding_summary": compiled.get("binding_plan", {}).get("summary", {}),
    }


def _matching_binding_entries(binding_plan: dict, query: str) -> list[dict]:
    entries = binding_plan.get("entries") or []
    matched: list[dict] = []
    for e in entries:
        if not isinstance(e, dict):
            continue
        refs = [r.get("ref") for r in (e.get("source_refs") or []) if isinstance(r, dict)]
        paths = [r.get("path") for r in (e.get("source_refs") or []) if isinstance(r, dict)]
        if (
            query == e.get("obligation_id")
            or query == e.get("rule")
            or query in (e.get("candidate_checks") or [])
            or query in (e.get("positive_controls") or [])
            or query in (e.get("negative_controls") or [])
            or query in refs
            or query in paths
            or f"invariant:{query}" in (e.get("dependencies") or [])
            or f"requirement:{query}" in (e.get("dependencies") or [])
        ):
            matched.append(e)
    return matched


def _call(root: Path, name: str, args: dict):
    if name in ("catalog", "search"):
        from .catalog import catalog, search

        return catalog(root) if name == "catalog" else search(root, args["query"])
    if name == "workflow_status":
        from .workflow import workflow_preview

        return workflow_preview(root, args["name"])
    if name == "inspect":
        from .catalog import catalog
        from .config import KINDS, load
        from .detect import detect_stack
        from .doctor import doctor
        from .workflow import list_workflows

        doc = doctor(root)
        checks = []
        policy_error = None
        if (root / "indraloom.toml").exists():
            try:
                checks = list(load(root)["checks"])
            except ValueError as exc:
                policy_error = str(exc)
        out = {
            "version": __version__,
            "stack": detect_stack(root),
            "capabilities": [e["id"] for e in catalog(root)],
            "adapters": sorted(KINDS),
            "workflows": [w["name"] for w in list_workflows(root)],
            "checks": checks,
            "missing_for_project": doc["missing_for_project"],
            "missing_optional": doc["missing_optional"],
        }
        if policy_error is not None:
            out["policy_error"] = policy_error
        return out
    if name == "doctor":
        from .doctor import doctor

        return doctor(root)
    if name == "suggest":
        from .detect import suggest

        return suggest(root)
    if name == "impact":
        from .core import changes
        from .impact import impact

        return impact(root, changes(root, args["base"]))
    if name == "handoff":
        from .handoff import handoff

        return handoff(root, args["name"])
    if name == "assess":
        from .assurance.compiler import compile_assurance_plan

        return compile_assurance_plan(root, task=args["task"])
    if name == "task_route":
        from .router import route_task

        return route_task(
            root,
            intent=args["intent"],
            base=args.get("base"),
            deliverable=args.get("deliverable"),
        )
    if name == "task_status":
        from .completion import evaluate_completion
        from .repair import build_repair_work_items
        from .tasks import list_tasks, resolve_task

        tid = args.get("task_id")
        if tid is None and not list_tasks(root):
            return {"tasks": [], "status": "no_active_task"}
        task = resolve_task(root, tid)
        return {
            "task": task,
            "completion": evaluate_completion(root, task["task_id"]),
            "repair_budget": task.get("repair_budget_state") or {},
            "repair_work_items": build_repair_work_items(root, task["task_id"]),
        }
    if name == "task_questions":
        from .decisions import list_questions
        from .tasks import resolve_task

        task = resolve_task(root, args.get("task_id"))
        return {
            "task_id": task["task_id"],
            "questions": list_questions(root, task["task_id"], include_closed=True),
        }
    if name == "task_next":
        from .handoff import resolve_next_guidance

        return resolve_next_guidance(
            root,
            task_id=args.get("task_id"),
            level=args.get("level"),
            cursor=args.get("cursor"),
            require_task=True,
        )
    if name == "integration_status":
        from .installer import integration_audit, integration_status

        return {
            "read_only": True,
            "host_cli_probed": False,
            "status": integration_status(root, probe_fn=_readonly_host_probe),
            "audit": integration_audit(root, git=False, probe_fn=_readonly_host_probe),
        }
    if name == "obligations":
        from .assurance.compiler import compile_assurance_plan
        from .handoff import resolve_next_guidance

        task_id = args.get("task_id")
        compiled = compile_assurance_plan(root, task_id=task_id)
        latest_rep = _latest_report_readonly(root, task_id)
        discovery = compiled.get("discovered_invariants")
        if task_id and (latest_rep or {}).get("plan", {}).get("discovered_invariants") != discovery:
            latest_rep = None
        eval_summary = _build_eval_summary_readonly(root, compiled, latest_rep)
        out = {
            "read_only": True,
            "source": compiled["source"],
            "mode": compiled["mode"],
            "profile": compiled.get("profile", "project"),
            "manifest": compiled["manifest"],
            "manifest_digest": compiled["manifest_digest"],
            "context_digest": compiled.get("context_digest"),
            "scope": compiled["scope"],
            "obligations": compiled["obligations"],
            "requirement_trees": compiled.get("requirement_trees", {}),
            "merge_conflicts": compiled.get("merge_conflicts", []),
            "compiled_schema": compiled["schema"],
            "compiled_digest": compiled["digest"],
            "manifest_obligation_ids": compiled["manifest_obligation_ids"],
            "unbound_required_obligations": compiled["unbound_required_obligations"],
            "binding_plan": compiled["binding_plan"],
            "evaluation_summary": eval_summary,
        }
        if discovery:
            out["discovered_invariants"] = discovery
        rep_status = ((latest_rep or {}).get("decision") or {}).get("status")
        if compiled.get("unbound_required_obligations") or rep_status in ("fail", "inconclusive"):
            out["guidance"] = resolve_next_guidance(
                root, task_id=task_id, report=latest_rep, require_task=False
            )
        return out
    from .assurance.compiler import compile_assurance_plan
    from .assurance.evidence_types import trace_claim_graph
    from .core import explain as core_explain, plan

    has_config = (root / "indraloom.toml").is_file()
    if name == "plan":
        if not has_config:
            return compile_assurance_plan(root)
        return plan(root)

    q = args["id"]
    full = plan(root) if has_config else None
    matched_check = None
    if full is not None:
        for check in full["checks"]:
            if check["id"] == q:
                matched_check = check
                break

    latest_rep = _latest_report_readonly(root)
    is_v2_or_assurance = (full is None) or ("assurance" in full)
    compiled = compile_assurance_plan(root) if (is_v2_or_assurance or latest_rep is not None) else None
    binding_plan = compiled["binding_plan"] if compiled is not None else None

    if latest_rep is not None:
        try:
            exp = core_explain(root, q, run_id=latest_rep.get("run"))
        except ValueError:
            exp = None
        if binding_plan is not None:
            from .handoff import resolve_next_guidance

            tr = trace_claim_graph(latest_rep, q, binding_plan=binding_plan)
            binding_entries = _matching_binding_entries(binding_plan, q)
            rep_status = ((latest_rep or {}).get("decision") or {}).get("status")
            needs_guidance = rep_status in ("fail", "inconclusive") or (
                isinstance(exp, dict) and exp.get("status") in ("fail", "inconclusive")
            )
            if exp is not None:
                res = {
                    **exp,
                    "read_only": True,
                    "claim_trace": tr,
                    "binding_plan": binding_plan,
                    "binding_entries": binding_entries,
                }
                if needs_guidance:
                    res["guidance"] = resolve_next_guidance(root, report=latest_rep, require_task=False)
                return res
            if (
                tr["obligations"]
                or tr["requirements"]
                or tr["invariants"]
                or tr["evidence"]
                or binding_entries
            ):
                res = {
                    "id": q,
                    "read_only": True,
                    "run": latest_rep.get("run"),
                    "check": matched_check,
                    "claim_trace": tr,
                    "binding_plan": binding_plan,
                    "binding_entries": binding_entries,
                }
                if needs_guidance:
                    res["guidance"] = resolve_next_guidance(root, report=latest_rep, require_task=False)
                return res
        elif exp is not None:
            return exp

    if is_v2_or_assurance and compiled is not None:
        plan_view = (
            full
            if full is not None
            else {
                "scope": compiled["scope"],
                "task": compiled["task"],
                "changed": compiled["changed"],
                "affected": compiled["affected"],
                "context_digest": compiled["context_digest"],
                "checks": [],
                "assurance": {
                    "manifest": compiled["manifest"],
                    "manifest_digest": compiled["manifest_digest"],
                    "obligations": [o for o in compiled["obligations"] if o.get("source") == "manifest"],
                    "assessed_obligations": [
                        o for o in compiled["obligations"] if o.get("source") == "assessed"
                    ],
                    "compiled_digest": compiled["digest"],
                    "binding_plan": binding_plan,
                },
            }
        )
        synthetic_rep = {"run": None, "plan": plan_view, "evidence": [], "decision": {}}
        tr = trace_claim_graph(synthetic_rep, q, binding_plan=binding_plan)
        binding_entries = _matching_binding_entries(binding_plan or {}, q)
        if (
            matched_check is not None
            or tr["obligations"]
            or tr["requirements"]
            or tr["invariants"]
            or tr["layers"]["code"]
            or binding_entries
        ):
            return {
                "id": q,
                "read_only": True,
                "run": None,
                "check": matched_check,
                "claim_trace": tr,
                "binding_plan": binding_plan,
                "binding_entries": binding_entries,
            }

    if matched_check is not None:
        return matched_check
    raise ValueError(f"Unknown check or claim: {q}")


def _error(code: int, message: str, request_id=None) -> dict:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def _reply(root: Path, request: object) -> dict | None:
    if not isinstance(request, dict) or request.get("jsonrpc") != "2.0":
        return _error(-32600, "Invalid request")
    method = request.get("method")
    rid = request.get("id")
    if not isinstance(method, str) or type(rid) not in (str, int, type(None)):
        return _error(-32600, "Invalid request")
    if "id" not in request:  # Notifications never trigger tools or receive replies.
        return None
    params = request.get("params", {})
    if not isinstance(params, dict):
        return _error(-32602, "Expected named parameters", rid)
    if method == "initialize":
        version = params.get("protocolVersion")
        result = {
            "protocolVersion": version if version in _VERSIONS else _VERSIONS[0],
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "indraloom", "version": __version__},
        }
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": list(_TOOLS.values())}
    elif method == "tools/call":
        name = params.get("name")
        arguments = params.get("arguments", {})
        if not isinstance(name, str) or name not in _TOOLS:
            return _error(-32602, "Unknown tool", rid)
        schema = _TOOLS[name]["inputSchema"]
        required = set(schema["required"])
        allowed = set(schema["properties"])
        if (
            not isinstance(arguments, dict)
            or not required.issubset(arguments)
            or not set(arguments).issubset(allowed)
            or not all(isinstance(v, str) and v.strip() for v in arguments.values())
        ):
            return _error(-32602, f"Expected nonblank string arguments for {sorted(required)}", rid)
        try:
            text = json.dumps(_call(root, name, arguments), allow_nan=False)
            failed = False
        except (ValueError, OSError, LookupError) as exc:
            text = str(exc)
            failed = True
        result = {"content": [{"type": "text", "text": text}], "isError": failed}
    else:
        return _error(-32601, "Method not found", rid)
    return {"jsonrpc": "2.0", "id": rid, "result": result}


def serve(root: Path) -> None:
    """Serve one UTF-8 JSON-RPC message per line until EOF."""
    for line in sys.stdin:
        try:
            request = json.loads(line)
        except (ValueError, RecursionError):
            response = _error(-32700, "Parse error")
        else:
            try:
                response = _reply(root, request)
            except Exception:  # Isolate unexpected tool failures at the protocol boundary.
                response = _error(-32603, "Internal error", request.get("id"))
        if response is not None:
            print(json.dumps(response), flush=True)
