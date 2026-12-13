"""Read-only project stack detection and diff-driven suggestions."""

from __future__ import annotations

from fnmatch import fnmatchcase
import json
import os
from pathlib import Path
import shutil

from .catalog import catalog
from .core import changes


_SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "env",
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

_EXT_LANGS = {
    ".py": "python",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".rs": "rust",
    ".go": "go",
    ".html": "html",
    ".htm": "html",
    ".css": "css",
    ".scss": "css",
    ".sql": "sql",
    ".tla": "tla",
    ".lean": "lean",
    ".smt2": "smt2",
}


def _walk_project(root: Path):
    for directory, dirs, files in os.walk(root):
        here = Path(directory)
        skip = set(_SKIP_DIRS)
        if here.name == ".indraloom":
            skip |= {"runs", "bench", "state", "lab"}
        dirs[:] = sorted(
            d for d in dirs if d not in skip and not d.endswith(".egg-info") and not (here / d).is_symlink()
        )
        for name in sorted(files):
            path = here / name
            if path.is_symlink() or not path.is_file():
                continue
            yield path


def detect_stack(root: Path) -> dict:
    """Detect languages, tools, and Indraloom layout without executing project code."""
    root = root.resolve()
    languages: set[str] = set()
    tools: set[str] = set()
    has_design_tokens = False
    regressions_count = 0

    if (root / ".git").exists():
        tools.add("git")
    for binary in ("ruff", "pytest", "playwright", "lean", "z3", "tlc", "uv"):
        if shutil.which(binary):
            tools.add(binary)

    for path in _walk_project(root):
        rel = path.relative_to(root).as_posix()
        name = path.name
        lang = _EXT_LANGS.get(path.suffix.lower())
        if lang:
            languages.add(lang)
        if name == "pyproject.toml":
            tools.add("pyproject")
            text = path.read_text(encoding="utf-8", errors="ignore")
            for kw in ("pytest", "ruff", "hypothesis", "playwright", "mypy", "pyright"):
                if kw in text:
                    tools.add(kw)
        elif name == "package.json":
            tools.add("node")
            try:
                pkg = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
                deps = {
                    **pkg.get("dependencies", {}),
                    **pkg.get("devDependencies", {}),
                }
                for kw in ("vitest", "jest", "playwright", "typescript", "react", "next", "vue"):
                    if kw in deps:
                        tools.add(kw)
            except (ValueError, AttributeError):
                pass
        elif name == "Cargo.toml":
            tools.add("cargo")
        elif name == "go.mod":
            tools.add("go")
        elif name in ("Dockerfile", "docker-compose.yml", "compose.yaml"):
            tools.add("docker")
        elif name == "tokens.json" or rel.endswith("/tokens.json"):
            has_design_tokens = True
        if rel.startswith(".indraloom/regressions/") and path.suffix == ".json":
            regressions_count += 1

    layout = {
        "has_policy": (root / "indraloom.toml").is_file(),
        "has_regressions": regressions_count > 0,
        "regressions_count": regressions_count,
        "has_design_tokens": has_design_tokens,
        "has_local_packs": (root / ".indraloom" / "packs").is_dir(),
    }
    return {
        "languages": sorted(languages),
        "tools": sorted(tools),
        "layout": layout,
    }


def _match_capability(
    entry: dict, changed: list[str], tools: set[str], langs: set[str]
) -> tuple[int, list[str]]:
    score = 0
    reasons: list[str] = []
    applies = entry.get("applies_to", {})
    patterns = applies.get("files", [])
    app_tools = applies.get("tools", [])

    if changed and patterns:
        hits = [p for p in changed if any(fnmatchcase(p, pat) for pat in patterns)]
        if hits:
            score += 6 + min(len(hits), 3)
            reasons.append(f"changed files match {', '.join(hits[:2])}")
    if app_tools:
        overlap = sorted(set(app_tools) & (tools | langs))
        if overlap:
            score += 3 * len(overlap)
            reasons.append(f"matches stack: {', '.join(overlap)}")

    tags = set(entry.get("tags", []))
    ui_ext = (".html", ".htm", ".css", ".scss", ".tsx", ".jsx", ".vue")
    if any(p.endswith(ui_ext) for p in changed) and tags & {"ui", "ux", "a11y", "responsive", "design"}:
        score += 4
        reasons.append("UI files changed")
    if any(p.endswith(".py") for p in changed) and tags & {"code", "regression", "tests", "debug"}:
        score += 2
        reasons.append("Python files changed")
    if any(p.endswith((".tla", ".lean", ".smt2")) for p in changed) and tags & {"proof", "checks", "verify"}:
        score += 4
        reasons.append("formal specification changed")
    return score, reasons


def suggest(root: Path, base: str | None = None, limit: int = 6) -> dict:
    """Suggest relevant capabilities, workflows, and next actions from stack and git diff."""
    root = root.resolve()
    stack = detect_stack(root)
    changed: list[str] = []
    effective_base = base
    if base is not None:
        changed = changes(root, base)
    elif (root / ".git").exists():
        try:
            changed = changes(root, "HEAD")
            effective_base = "HEAD"
        except ValueError:
            changed = []

    tools = set(stack["tools"])
    langs = set(stack["languages"])

    scored = []
    for entry in catalog(root):
        score, reasons = _match_capability(entry, changed, tools, langs)
        if score > 0:
            scored.append((-score, entry["id"], entry, reasons))
    scored.sort()

    suggested_capabilities = [
        {
            "id": entry["id"],
            "title": entry["title"],
            "execution_kind": entry.get("execution_kind", "hybrid"),
            "reasons": reasons,
        }
        for _, _, entry, reasons in scored[:limit]
    ]

    workflows = []
    ui_changed = any(p.endswith((".html", ".htm", ".css", ".scss", ".tsx", ".jsx", ".vue")) for p in changed)
    has_ui_stack = bool({"html", "css"} & langs or {"react", "vue", "next", "playwright"} & tools)
    if ui_changed or has_ui_stack:
        workflows.extend(["design-sprint", "design"])
    if changed:
        workflows.extend(["bugfix", "refactor", "feature"])
    workflows.append("lifecycle")
    # Deduplicate preserving order
    suggested_workflows = list(dict.fromkeys(workflows))

    next_actions = []
    if not stack["layout"]["has_policy"]:
        next_actions.append("indraloom init  # or run ad-hoc checks with `indraloom lab ...`")
    elif changed:
        next_actions.append(f"indraloom plan --base {effective_base or 'HEAD'}")
        next_actions.append("indraloom verify -j 2")
    else:
        next_actions.append("indraloom verify -j 2")
    if ui_changed:
        html_hit = next((p for p in changed if p.endswith((".html", ".htm"))), None)
        if html_hit:
            next_actions.append(f"indraloom lab ui {html_hit}")
    if stack["layout"]["has_regressions"]:
        next_actions.append("indraloom verify  # replays crystallized regressions")

    from .doctor import doctor

    doc = doctor(root)
    env_summary = {
        "ready_for_project": doc["ready_for_project"],
        "missing_for_project": doc["missing_for_project"],
        "recommended_command": doc["recommended_command"],
    }
    if doc["missing_for_project"] and doc["recommended_command"]:
        next_actions.insert(0, doc["recommended_command"])

    return {
        "stack": stack,
        "base": effective_base,
        "changed": changed,
        "environment": env_summary,
        "suggested_capabilities": suggested_capabilities,
        "suggested_workflows": suggested_workflows,
        "next_actions": next_actions,
    }
