"""Read-only Model Context Protocol tools for a fixed local project."""

import json
from pathlib import Path
import sys

from . import __version__

_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
_TOOLS = {
    name: {
        "name": name,
        "description": description,
        "annotations": {"readOnlyHint": True, "openWorldHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {field: {"type": "string", "minLength": 1} for field in fields},
            "required": fields,
            "additionalProperties": False,
        },
    }
    for name, description, fields in [
        ("catalog", "List available engineering capabilities.", []),
        ("search", "Find up to five capabilities by query or exact ID.", ["query"]),
        ("plan", "Show the full verification plan without running checks.", []),
        ("explain", "Explain why the full plan includes a check ID.", ["id"]),
        ("workflow_status", "Show ready steps and progress for a named workflow.", ["name"]),
        ("inspect", "Detect project stack, available adapters, workflows, and configured checks.", []),
        ("doctor", "Inspect installed optional Python extras and external tool binaries.", []),
        ("suggest", "Suggest capabilities, workflows, and next actions from stack and git diff.", []),
        ("impact", "Inspect changed files and reverse Python/JS/TS dependency graph.", ["base"]),
        ("handoff", "Preview a bounded read-only brief for the next ready workflow step.", ["name"]),
        (
            "assess",
            "Compute read-only monotone risk assessment and obligations for a task.",
            ["task"],
        ),
        (
            "obligations",
            "List configured v2 assurance obligations or inferred task obligations without running checks.",
            [],
        ),
    ]
}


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
        return {
            "version": __version__,
            "stack": detect_stack(root),
            "capabilities": [e["id"] for e in catalog(root)],
            "adapters": sorted(KINDS),
            "workflows": [w["name"] for w in list_workflows(root)],
            "checks": list(load(root)["checks"]) if (root / "indraloom.toml").exists() else [],
            "missing_for_project": doc["missing_for_project"],
            "missing_optional": doc["missing_optional"],
        }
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
        from .assurance.assess import assess_risk

        return assess_risk(root, task=args["task"])
    if name == "obligations":
        from .assurance.assess import assess_risk
        from .config import load

        if (root / "indraloom.toml").exists():
            cfg = load(root)
            if "assurance" in cfg:
                return {
                    "source": "manifest",
                    "mode": cfg["assurance"]["mode"],
                    "manifest": cfg["assurance"]["manifest"],
                    "manifest_digest": cfg["assurance"]["manifest_digest"],
                    "obligations": cfg["assurance"]["obligations"],
                }
        risk = assess_risk(root)
        return {"source": "assessed", "scope": risk["scope"], "obligations": risk["obligations"]}
    from .core import plan

    full = plan(root)
    if name == "plan":
        return full
    for check in full["checks"]:
        if check["id"] == args["id"]:
            return check
    raise ValueError(f"Unknown check: {args['id']}")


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
        required = _TOOLS[name]["inputSchema"]["required"]
        if (
            not isinstance(arguments, dict)
            or set(arguments) != set(required)
            or not all(isinstance(v, str) and v.strip() for v in arguments.values())
        ):
            return _error(-32602, f"Expected nonblank string arguments: {required}", rid)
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
