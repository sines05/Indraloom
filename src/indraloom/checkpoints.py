"""S04 Stage checkpoint quality validation, bound artifact digests, and H05 role-based freshness."""

from __future__ import annotations

from datetime import datetime, timezone
from graphlib import CycleError, TopologicalSorter
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
from typing import Any

from .assurance.context import build_verification_context
from .contracts import canon_digest, normalize_review_policy
from .core import _inputs, changes, digest as core_digest, git_repo_state, require_pass
from .config import review_settings
from .decisions import (
    check_rule_provenance_gate,
    delegation_basis,
    delegation_covering,
    get_rule_provenance,
    get_task_readiness,
    list_decisions,
    list_questions,
)
from .governance import sign_record_payload, verify_record_signature
from .router import VALID_AUTHORITIES, reclassify_task
from .storage import (
    ExternalArtifactStore,
    atomic_write_json,
    is_store_ref,
    locked_dir,
)
from .tasks import (
    _append_event_unlocked,
    _read_events_unlocked,
    _task_dir,
    append_task_event,
    check_rebind,
    completed_checkpoints,
    invalidate_task_checkpoints,
    load_task,
    reclassify_task_session,
    record_task_checkpoint,
)
from .verification_plan import (
    VERIFICATION_PLAN_SCHEMA,
    diff_verification_plans,
    validate_verification_plan,
)
from .workflow import workflow as run_workflow, workflow_preview

CHECKPOINT_SCHEMA = "indraloom.checkpoint/v1"
REVIEW_APPROVAL_SCHEMA = "indraloom.review_approval/v1"
DEFAULT_REVIEW_KEY_ENV = "INDRALOOM_REVIEW_SIGNING_KEY"
RULE_VERSION = "2.3.3"

_APPROVE_DECISIONS = frozenset({"approve", "approved"})
_REJECT_DECISIONS = frozenset({"reject", "rejected", "changes_requested", "block", "blocked"})
_SELF_DECLARED_AUTHORITIES = frozenset({"", "agent", "coding-agent", "llm", "bot", "self", "auto", "unknown"})
_SPOOFED_REVIEW_SOURCES = frozenset(
    {
        "repo_file",
        "readme",
        "prompt_injection",
        "tool_output",
        "cli_approve_flag",
        "approve_flag",
        "cli_actor_spoof",
        "agent_injected",
        "agent",
        "agent_proposal",
        "artifact",
    }
)

_PLACEHOLDER_PATTERNS = (
    re.compile(r"\b(?:TODO|FIXME|TBD|XXX|PLACEHOLDER)\b"),
    re.compile(r"<(?:fill|insert|todo)[^>]*>", re.I),
    re.compile(r"\[\.\.\.\]"),
)

_GENERIC_REVIEWER_NAMES = frozenset(
    {
        "agent",
        "coding-agent",
        "coding_agent",
        "assistant",
        "ai",
        "bot",
        "llm",
        "model",
        "self",
        "unknown",
        "none",
        "n/a",
        "placeholder",
        "reviewer",
        "user",
        "system",
        "runtime",
        "auto",
        "independent-review",
        "independent_review",
        "independent review",
        "independent-reviewer",
        "independent_reviewer",
        "independent reviewer",
        "auto",
        "system",
    }
)

AGENT_REVIEW_LEVELS = ("agent_independent", "self_review")
_REVIEW_SCOPES = ("spec_review", "code_review", "no_change_implementation")
_SETTLED_QUESTION_STATES = frozenset({"answered", "default_accepted"})
_BLOCKING_SEVERITIES = frozenset({"blocking", "critical", "blocker", "high"})
_OPEN_DISPOSITIONS = frozenset({"open", "unresolved", "pending", ""})
# Reason codes that only mean "no review was supplied"; review mode 'off' waives exactly these.
_REVIEW_ABSENCE_CODES = frozenset(
    {
        "missing_structured_review_findings",
        "missing_independent_reviewer_identity",
        "missing_explicit_review_approval",
        "no_change_requires_independent_review",
    }
)

_CODE_EXTS = (".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".go", ".rs", ".java", ".sql")
_DOC_EXTS = (".md", ".rst", ".txt", ".adoc")


def _canon_digest(domain: str, obj: object) -> str:
    return canon_digest(domain, obj)


def _safe_stage_filename(stage: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "__", stage)


def _try_parse_json(raw: bytes) -> dict[str, Any] | None:
    try:
        obj = json.loads(raw.decode("utf-8"))
        return obj if isinstance(obj, dict) else None
    except (UnicodeDecodeError, ValueError):
        return None


def _resolve_artifact_content(
    root: Path,
    task_id: str,
    ref: str,
) -> tuple[Path, str, bytes, dict[str, Any] | None]:
    root_res = Path(root).resolve()
    if is_store_ref(ref):
        blob_path, meta = ExternalArtifactStore(root_res).resolve(ref, expected_task_id=task_id)
        return blob_path, str(meta["sha256"]), blob_path.read_bytes(), meta
    if not isinstance(ref, str) or not ref.strip() or Path(ref).anchor or ".." in Path(ref).parts:
        raise ValueError(f"Expected project-relative artifact path or bound store:// ref, got {ref!r}")
    target = (root_res / ref).resolve(strict=True)
    if not target.is_relative_to(root_res) or not target.is_file():
        raise ValueError(f"Artifact must be an existing regular file inside project: {ref}")
    if target.is_relative_to(root_res / ".indraloom" / "state"):
        raise ValueError(f"Artifact cannot live under .indraloom/state: {ref}")
    raw = target.read_bytes()
    return target, hashlib.sha256(raw).hexdigest(), raw, None


def _has_substantive_prose_or_json(text: str, *, min_body_lines: int = 1) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    stripped = text.strip()
    if not stripped:
        return False, ["empty_artifact"]
    for pat in _PLACEHOLDER_PATTERNS:
        if pat.search(stripped):
            reasons.append("placeholder_or_todo_marker")
            break
    non_heading_lines = [
        ln.strip()
        for ln in stripped.splitlines()
        if ln.strip() and not ln.strip().startswith("#") and not re.fullmatch(r"[-*_`]{2,}", ln.strip())
    ]
    meaningful = [ln for ln in non_heading_lines if not re.fullmatch(r"[A-Za-z0-9 _/-]{1,40}:\s*", ln)]
    if len(meaningful) < min_body_lines:
        reasons.append("template_without_substance")
    elif _try_parse_json(stripped.encode("utf-8")) is None and len(" ".join(meaningful)) < 12:
        reasons.append("trivial_empty_summary")
    elif _try_parse_json(stripped.encode("utf-8")) == {}:
        reasons.append("empty_json_object")
    return not reasons, reasons


def _parse_markdown_sections(text: str) -> dict[str, str]:
    """Extract normalized section_key -> body content from Markdown headings and Key: value fields."""
    sections: dict[str, list[str]] = {}
    current_key: str | None = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or re.fullmatch(r"[-*_`]{2,}", line):
            continue
        m_head = re.match(r"^#{1,6}\s+(.+?)\s*$", line)
        if m_head:
            current_key = re.sub(r"[^a-z0-9]+", "_", m_head.group(1).strip().lower()).strip("_")
            sections.setdefault(current_key, [])
            continue
        m_field = re.match(r"^(?:[-*]\s+)?([A-Za-z][A-Za-z0-9 _/-]{1,48})\s*:\s*(.*)$", line)
        if m_field:
            k = re.sub(r"[^a-z0-9]+", "_", m_field.group(1).strip().lower()).strip("_")
            val = m_field.group(2).strip()
            current_key = k
            sections.setdefault(k, [])
            if val:
                sections[k].append(val)
            continue
        if current_key is not None:
            sections[current_key].append(line)
    return {k: "\n".join(v).strip() for k, v in sections.items() if "\n".join(v).strip()}


def _non_empty_field(obj: dict[str, Any], keys: tuple[str, ...]) -> bool:
    for k in keys:
        if k in obj:
            val = obj[k]
            if isinstance(val, str) and len(val.strip()) >= 3:
                return True
            if isinstance(val, (list, dict)) and len(val) > 0:
                return True
            if isinstance(val, bool) or isinstance(val, (int, float)):
                return True
    return False


def _stage_role(stage_spec: dict[str, Any]) -> str:
    """Classify a stage specification into its canonical H05 stage_role."""
    wf = str(stage_spec.get("workflow") or "")
    step = str(stage_spec.get("step") or stage_spec.get("id") or "")
    if ":" in step and not wf:
        wf, step = step.split(":", 1)
    cap = str(stage_spec.get("capability") or "")
    verified = bool(stage_spec.get("verified"))

    if verified or cap == "verification.evidence" or step in ("verify", "readiness"):
        return "verify"
    if step == "challenge":
        return "spec_challenge"
    if step in ("release", "operator_approval") or cap == "delivery.release":
        return "delivery"
    if (
        (wf == "assurance" and step == "review")
        or cap in ("design.review", "governance.policy")
        or (wf == "research" and step == "check_sources")
    ):
        return "spec_review"
    if cap == "review.diff" or step in ("review", "post_verify", "validate", "signoff"):
        return "code_review"
    if step in ("implement", "fix", "change", "author", "migrate", "mitigate", "drill_rollback") or (
        cap == "implementation.change"
    ):
        return "implementation"
    if step in (
        "discover",
        "reproduce",
        "baseline",
        "gather",
        "synthesize",
        "inspect",
        "triage",
    ) or cap in (
        "discovery.problem",
        "research.sources",
        "refactoring.differential",
        "operations.incident",
        "docs.guide",
        "design.create",
    ):
        return "discovery"
    return "scope_plan"


_VERIFICATION_PLAN_EXAMPLE = {
    "schema": VERIFICATION_PLAN_SCHEMA,
    "stage": "pre_code",
    "entries": [
        {
            "requirement_id": "REQ-1",
            "invariant_id": "INV-1",
            "risk": "high",
            "required_methods": ["unit", "property"],
            "supplemental_methods": ["boundary"],
            "independent_oracle": "Compare balances to a spreadsheet of approved examples",
            "tool_spec": {
                "tool": "Hypothesis",
                "fixture": "isolated ledger",
                "data": "integer amounts and duplicate requests",
                "bounds": [0, 1000],
            },
            "positive_controls": ["exact balance withdrawal succeeds once"],
            "negative_controls": ["mutant allowing overdraft fails"],
            "artifact_kind": "property test report",
            "exit_criteria": "All examples match and overdraft mutant detected",
            "obligation_ids": ["verification_report"],
        }
    ],
}

ARCHITECTURE_PLAN_REQUIRED_SECTIONS: tuple[dict[str, Any], ...] = (
    {
        "id": "alternatives",
        "heading": "Alternatives and tradeoffs",
        "json_keys": ("alternatives", "options", "tradeoffs"),
        "md_keywords": ("alternative", "option", "tradeoff"),
        "placeholder": "<fill: compare at least two alternatives and why the chosen option fits constraints>",
        "example_md": (
            "## Alternatives and tradeoffs\n"
            "- Option A (chosen): SQLite ledger with explicit row locks.\n"
            "- Option B (rejected): In-memory state (not durable across restarts)."
        ),
        "example_json": ["Option A (chosen): SQLite ledger", "Option B (rejected): In-memory state"],
    },
    {
        "id": "assumptions",
        "heading": "Assumptions and constraints",
        "json_keys": ("assumptions", "constraints", "preconditions"),
        "md_keywords": ("assumption", "constraint", "precondition"),
        "placeholder": "<fill: state explicit assumptions, preconditions, and system constraints>",
        "example_md": (
            "## Assumptions and constraints\n"
            "- All monetary amounts are stored as integer minor units in a single currency per ledger."
        ),
        "example_json": ["Integer minor units", "Single-writer SQLite WAL mode"],
    },
    {
        "id": "invariants",
        "heading": "Invariants and failure modes",
        "json_keys": ("invariants", "failure_modes", "risks", "edge_cases"),
        "md_keywords": ("invariant", "failure", "risk", "edge_case"),
        "placeholder": "<fill: list domain invariants, failure modes, risks, and edge cases>",
        "example_md": (
            "## Invariants and failure modes\n"
            "- INV-1: Escrow balance is never negative; duplicate retries are idempotent."
        ),
        "example_json": ["INV-1: Escrow balance never negative", "Duplicate retries are idempotent"],
    },
    {
        "id": "verification_plan",
        "heading": "Verification Plan",
        "json_keys": ("verification_plan",),
        "md_keywords": ("verification_plan",),
        "placeholder": (
            "<fill: replace with a JSON object following the minimal example; map all route.required_evidence "
            "IDs to entries[].obligation_ids before coding>"
        ),
        "example_md": "## Verification Plan\n```json\n"
        + json.dumps(_VERIFICATION_PLAN_EXAMPLE, indent=2)
        + "\n```",
        "example_json": _VERIFICATION_PLAN_EXAMPLE,
    },
    {
        "id": "rollback_plan",
        "heading": "Rollback plan",
        "json_keys": ("rollback_plan", "rollback"),
        "md_keywords": ("rollback",),
        "placeholder": "<fill: list concrete steps to undo the change and restore data>",
        "example_md": "## Rollback plan\nRevert migration and restore prior snapshot.",
        "example_json": "Revert migration and restore prior snapshot.",
    },
)

_ARCH_PLAN_CAPABILITIES = frozenset(
    {
        "architecture.decision",
        "planning.slices",
        "database.migration",
        "operations.rollback",
    }
)


def stage_scaffold_sections(capability: str) -> tuple[dict[str, Any], ...]:
    """Return canonical required scaffold sections for a capability so scaffold and validator share one schema."""
    if capability in _ARCH_PLAN_CAPABILITIES:
        return ARCHITECTURE_PLAN_REQUIRED_SECTIONS
    return ()


def _requires_verification_plan(stage: dict[str, Any]) -> bool:
    step = str(stage.get("step") or stage.get("id") or "").split(":")[-1]
    return step in ("plan", "rollback_plan", "rollback_check", "schema_spec")


def _read_verification_plan(primary_text: str, primary_json: dict[str, Any] | None) -> dict[str, Any] | None:
    if primary_json is not None:
        value = primary_json.get("verification_plan")
        return value if isinstance(value, dict) else None
    lines = _markdown_heading_sections(primary_text).get("verification_plan", [])
    if lines and lines[0].lower() in ("```json", "```") and lines[-1] == "```":
        lines = lines[1:-1]
    return _try_parse_json("\n".join(lines).encode())


def _missing_architecture_plan_sections(
    primary_text: str, primary_json: dict[str, Any] | None
) -> list[dict[str, Any]]:
    missing: list[dict[str, Any]] = []
    if primary_json is not None:
        for sec in ARCHITECTURE_PLAN_REQUIRED_SECTIONS:
            if sec["id"] == "rollback_plan":
                steps = primary_json.get("rollback_plan", primary_json.get("rollback"))
                if not isinstance(steps, list):
                    steps = [steps]
                if not any(isinstance(step, str) and len(step.strip()) >= 3 for step in steps):
                    missing.append(sec)
            elif not _non_empty_field(primary_json, sec["json_keys"]):
                missing.append(sec)
    else:
        # A named invariant (e.g. "- INV-1: ...") is content, not a new heading.
        headings = _markdown_heading_sections(primary_text)
        sec_keys = {key for key, body in headings.items() if body}
        for sec in ARCHITECTURE_PLAN_REQUIRED_SECTIONS:
            if not any(k for k in sec_keys if any(w in k for w in sec["md_keywords"])):
                missing.append(sec)
    return missing


def format_checkpoint_rejection_help(
    stage: str,
    reason_codes: list[str],
    *,
    artifact: str = "",
    task_id: str | None = None,
    is_json: bool = False,
) -> str:
    """Build an actionable rejection message with exact missing sections/fields, minimal example, and next action."""
    if "verification_plan_invalid" in reason_codes:
        return (
            "\nNext action: correct verification_plan and map every route.required_evidence ID to "
            "entries[].obligation_ids, then resubmit. Valid minimal example:\n"
            + json.dumps(_VERIFICATION_PLAN_EXAMPLE, indent=2)
        )
    if "architecture_plan_missing_required_sections" not in reason_codes:
        return ""
    missing_ids = {
        code.removeprefix("missing_section:") for code in reason_codes if code.startswith("missing_section:")
    }
    missing_secs = [
        sec for sec in ARCHITECTURE_PLAN_REQUIRED_SECTIONS if not missing_ids or sec["id"] in missing_ids
    ]
    if is_json:
        missing_desc = ", ".join(
            f"{sec['id']} (any of JSON keys: {', '.join(sec['json_keys'])})" for sec in missing_secs
        )
        example_obj = {sec["json_keys"][0]: sec["example_json"] for sec in missing_secs}
        example_str = json.dumps(example_obj, indent=2)
    else:
        missing_desc = ", ".join(
            f"{sec['id']} (Markdown heading e.g. '## {sec['heading']}')" for sec in missing_secs
        )
        example_str = "\n\n".join(sec["example_md"] for sec in missing_secs)
    tid_flag = f" --task-id {task_id}" if task_id else ""
    next_action = (
        f"Next action: add non-empty content for the missing sections in {artifact or '<artifact>'} "
        f"(or generate a matching template with `indraloom scaffold architecture.decision briefs/plan.md{tid_flag}`) "
        f"and re-run checkpoint submission for {stage!r}."
    )
    return (
        f"\nMissing required sections/fields: {missing_desc}\n"
        f"Valid minimal example:\n{example_str}\n"
        f"{next_action}"
    )


def _git_filter_ignored(root_res: Path, rel_paths: list[str]) -> list[str]:
    """Filter out git-ignored untracked paths while preserving tracked and non-ignored files."""
    if not rel_paths or not (root_res / ".git").exists():
        return rel_paths
    try:
        proc = subprocess.run(
            ["git", "--no-optional-locks", "check-ignore", "-z", "--stdin"],
            cwd=root_res,
            input=("\0".join(rel_paths) + "\0").encode("utf-8"),
            capture_output=True,
            timeout=15,
        )
    except (OSError, subprocess.SubprocessError):
        return rel_paths
    if proc.returncode not in (0, 1):
        return rel_paths
    ignored = {os.fsdecode(p) for p in proc.stdout.split(b"\0") if p}
    if not ignored:
        return rel_paths
    return [p for p in rel_paths if p not in ignored]


def _changed_product_files(root_res: Path, task: dict[str, Any]) -> list[str]:
    """Compute product files changed since task baseline (supports normal Git, unborn branch, linked worktree, non-Git)."""
    baseline_inputs = task.get("baseline_inputs")
    if isinstance(baseline_inputs, dict):
        cur_inputs = {k: v for k, v in _inputs(root_res) if not k.startswith(".indraloom/")}
        all_keys = set(cur_inputs) | set(baseline_inputs)
        baseline_diff = sorted(
            k
            for k in all_keys
            if not k.startswith(".indraloom/") and cur_inputs.get(k) != baseline_inputs.get(k)
        )
        seen: set[str] = set(_git_filter_ignored(root_res, baseline_diff))
        explicit_base = task.get("base")
        if (
            isinstance(explicit_base, str)
            and explicit_base.strip()
            and explicit_base != task.get("baseline_head")
            and (root_res / ".git").exists()
        ):
            try:
                for p in changes(root_res, explicit_base):
                    if not p.startswith(".indraloom/"):
                        seen.add(p)
            except ValueError:
                pass
        return sorted(seen)

    # Legacy tasks without baseline_inputs: fall back to git diff (including unborn branch via changes())
    if not (root_res / ".git").exists():
        return []
    seen = set()
    for candidate_ref in (task.get("base"), task.get("baseline_head"), "HEAD"):
        if not candidate_ref or not isinstance(candidate_ref, str):
            continue
        try:
            for p in changes(root_res, candidate_ref):
                if not p.startswith(".indraloom/"):
                    seen.add(p)
        except ValueError:
            continue
    return sorted(seen)


def _compute_target_diff_sha256(root_res: Path, task: dict[str, Any]) -> str:
    """Deterministic digest of product changes from task base/baseline_head/unborn-empty-tree (or full subject if non-git)."""
    if not (root_res / ".git").exists():
        return core_digest(dict(_inputs(root_res)))
    base_ref = None
    for cand in (task.get("base"), task.get("baseline_head"), "HEAD"):
        if isinstance(cand, str) and cand.strip():
            proc = subprocess.run(
                [
                    "git",
                    "--no-optional-locks",
                    "rev-parse",
                    "--verify",
                    "--end-of-options",
                    f"{cand}^{{commit}}",
                ],
                cwd=root_res,
                capture_output=True,
                timeout=10,
            )
            if proc.returncode == 0:
                base_ref = proc.stdout.decode(errors="replace").strip()
                break
    if base_ref is None:
        st = git_repo_state(root_res)
        if st["state"] == "unborn" and isinstance(st.get("empty_tree"), str):
            base_ref = str(st["empty_tree"])
        else:
            return core_digest(dict(_inputs(root_res)))
    diff_proc = subprocess.run(
        ["git", "--no-optional-locks", "diff", "--no-ext-diff", "--binary", base_ref, "--"],
        cwd=root_res,
        capture_output=True,
        timeout=20,
    )
    untracked_proc = subprocess.run(
        ["git", "--no-optional-locks", "ls-files", "--others", "--exclude-standard", "-z"],
        cwd=root_res,
        capture_output=True,
        timeout=15,
    )
    untracked_hashes: dict[str, str] = {}
    for raw_p in untracked_proc.stdout.split(b"\0"):
        if not raw_p:
            continue
        rel = raw_p.decode("utf-8", errors="replace")
        if rel.startswith(".indraloom/"):
            continue
        fp = root_res / rel
        if fp.is_file() and not fp.is_symlink():
            untracked_hashes[rel] = hashlib.sha256(fp.read_bytes()).hexdigest()
    return canon_digest(
        "indraloom.target_diff.v1",
        {
            "base": base_ref,
            "diff_sha256": hashlib.sha256(diff_proc.stdout).hexdigest(),
            "untracked": untracked_hashes,
        },
    )


def _raw_git_diff_sha256(root_res: Path, task: dict[str, Any]) -> str | None:
    if not (root_res / ".git").exists():
        return None
    base_ref = task.get("base") or task.get("baseline_head")
    if not base_ref:
        st = git_repo_state(root_res)
        if st["state"] == "unborn" and isinstance(st.get("empty_tree"), str):
            base_ref = str(st["empty_tree"])
        else:
            base_ref = "HEAD"
    try:
        proc = subprocess.run(
            ["git", "--no-optional-locks", "diff", "--no-ext-diff", "--binary", str(base_ref), "--"],
            cwd=root_res,
            capture_output=True,
            timeout=20,
        )
        if proc.returncode == 0:
            return hashlib.sha256(proc.stdout).hexdigest()
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def _extract_reviewers(rev_meta: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if isinstance(rev_meta.get("reviewers"), list):
        for item in rev_meta["reviewers"]:
            if isinstance(item, dict):
                ident = str(item.get("id") or item.get("reviewer") or item.get("name") or "").strip()
                auth = str(item.get("authority") or item.get("role") or "").strip()
                if ident:
                    entry: dict[str, Any] = {"id": ident, "authority": auth}
                    for opt in (
                        "decision",
                        "signature",
                        "author",
                        "task_id",
                        "attempt",
                        "stage",
                        "review_scope",
                        "subject_digest",
                        "target_digest",
                        "diff_sha256",
                        "spec_digest",
                        "artifact_digest",
                        "policy_digest",
                    ):
                        if opt in item:
                            entry[opt] = item[opt]
                    out.append(entry)
            elif isinstance(item, str) and item.strip():
                out.append({"id": item.strip(), "authority": ""})
    single = str(rev_meta.get("reviewer") or "").strip()
    if single and not any(r["id"] == single for r in out):
        entry = {
            "id": single,
            "authority": str(rev_meta.get("authority") or rev_meta.get("role") or "").strip(),
        }
        if "signature" in rev_meta:
            entry["signature"] = rev_meta["signature"]
        out.append(entry)
    return out


def _is_generic_reviewer(ident: str, authority: str) -> bool:
    low = ident.strip().lower()
    if not low:
        return True
    if low in _GENERIC_REVIEWER_NAMES:
        return True
    if re.fullmatch(r"(?:independent[-_ ]?review(?:er)?|agent|bot|llm|reviewer|auto)(?:[-_ ]?\d+)?", low):
        return authority not in VALID_AUTHORITIES
    return False


def _resolve_trusted_authors(
    root_res: Path,
    task: dict[str, Any],
    stage_id: str,
    *,
    submitting_actor: str | None = None,
    review_scope: str | None = None,
) -> tuple[str, set[str]]:
    """Derive canonical author + trusted contributor set strictly from task & committed event provenance."""
    stage_role_by_id = {st["id"]: _stage_role(st) for st in (task.get("route") or {}).get("stages", [])}
    contributors: list[str] = []
    seen_low: set[str] = set()

    def _add(raw: object) -> None:
        if not isinstance(raw, str):
            return
        clean = raw.strip()
        low = clean.lower()
        if not clean or low in ("runtime", "system"):
            return
        if low not in seen_low:
            seen_low.add(low)
            contributors.append(clean)

    _add(task.get("actor"))
    tdir = _task_dir(root_res, str(task["task_id"]), create=False)
    if (tdir / "events.jsonl").is_file():
        for ev in _read_events_unlocked(tdir):
            et = ev.get("event_type")
            if et in (
                "task_created",
                "task_started",
                "rule_provenance_recorded",
                "repair_attempt_recorded",
                "task_resumed",
            ):
                _add(ev.get("actor"))
            elif et == "checkpoint_recorded":
                ev_stage = str((ev.get("payload") or {}).get("stage") or "")
                if ev_stage == stage_id:
                    continue
                ev_role = stage_role_by_id.get(ev_stage, "")
                if ev_role not in ("spec_review", "code_review"):
                    _add(ev.get("actor"))

    if review_scope == "no_change_implementation" and submitting_actor:
        _add(submitting_actor)

    primary_author = str(task.get("actor") or "").strip()
    if not primary_author and contributors:
        primary_author = contributors[0]
    return primary_author, seen_low


def _spec_review_targets(
    root_res: Path,
    task: dict[str, Any],
    stage_spec: dict[str, Any],
    *,
    dependency_checkpoints: dict[str, Any] | None = None,
    rev_meta: dict[str, Any] | None = None,
) -> tuple[str, set[str]]:
    """Compute spec_review subject_digest (isolated from later code edits) and allowed target digests."""
    task_id = str(task["task_id"])
    needs = list(stage_spec.get("needs", []))
    raw_dep_cps = dependency_checkpoints or {}
    dep_cps: dict[str, Any] = {dep: raw_dep_cps[dep] for dep in needs if dep in raw_dep_cps}
    done_cps = completed_checkpoints(task)
    for dep in needs:
        if dep not in dep_cps:
            loaded = load_stage_checkpoint(root_res, task_id, dep)
            if loaded is not None:
                dep_cps[dep] = loaded
            elif dep in done_cps:
                dep_cps[dep] = done_cps[dep]

    allowed_spec_digests: set[str] = set()
    dep_dig_map: dict[str, str] = {}
    for dep, dep_cp in sorted(dep_cps.items()):
        if not isinstance(dep_cp, dict):
            continue
        for s in (dep_cp.get("sha256"), dep_cp.get("checkpoint_digest")):
            if isinstance(s, str) and s:
                allowed_spec_digests.add(s)
        for s in (dep_cp.get("artifact_digests") or {}).values():
            if isinstance(s, str) and s:
                allowed_spec_digests.add(s)
        dig = dep_cp.get("checkpoint_digest") or dep_cp.get("sha256")
        if dig:
            dep_dig_map[dep] = str(dig)

    spec_ref_sha: str | None = None
    spec_ref = (rev_meta or {}).get("spec_ref")
    if isinstance(spec_ref, str) and spec_ref.strip():
        try:
            _, s_sha, _, _ = _resolve_artifact_content(root_res, task_id, spec_ref)
            allowed_spec_digests.add(s_sha)
            spec_ref_sha = s_sha
        except (OSError, ValueError):
            spec_ref_sha = "missing"

    if not allowed_spec_digests:
        allowed_spec_digests.add(core_digest(dict(_inputs(root_res))))

    active_decisions: list[dict[str, Any]] = []
    try:
        active_decisions = [
            {"id": d["decision_id"], "digest": d["decision_digest"], "validity": d["validity"]}
            for d in list_decisions(root_res, task_id)
            if d.get("validity") in ("valid", "partial")
        ]
    except ValueError:
        pass
    prov_digest: str | None = None
    try:
        prov = get_rule_provenance(root_res, task_id)
        if prov is not None:
            prov_digest = str(prov["table_digest"])
    except ValueError:
        pass

    spec_subject = canon_digest(
        "indraloom.spec_review_subject.v1",
        {
            "task_id": task_id,
            "stage": str(stage_spec.get("id") or stage_spec.get("step") or ""),
            "dep_digests": dep_dig_map,
            "spec_ref_sha": spec_ref_sha,
            "decisions": active_decisions,
            "rule_provenance": prov_digest,
        },
    )
    return spec_subject, allowed_spec_digests


def _compute_review_targets(
    root_res: Path,
    task: dict[str, Any],
    stage_spec: dict[str, Any],
    review_scope: str,
    *,
    dependency_checkpoints: dict[str, Any] | None = None,
    rev_meta: dict[str, Any] | None = None,
) -> tuple[str, str, set[str]]:
    """Return (expected_subject_digest, canonical_target_digest, allowed_target_digests)."""
    if review_scope == "spec_review":
        spec_subj, allowed_spec = _spec_review_targets(
            root_res,
            task,
            stage_spec,
            dependency_checkpoints=dependency_checkpoints,
            rev_meta=rev_meta,
        )
        canonical_target = next(iter(sorted(allowed_spec)))
        if dependency_checkpoints:
            for dep in stage_spec.get("needs", []):
                cp = dependency_checkpoints.get(dep)
                if isinstance(cp, dict):
                    cand = cp.get("sha256") or cp.get("checkpoint_digest")
                    if isinstance(cand, str) and cand:
                        canonical_target = cand
                        break
        return spec_subj, canonical_target, allowed_spec

    cur_sub = core_digest(dict(_inputs(root_res)))
    cur_diff = _compute_target_diff_sha256(root_res, task)
    raw_diff = _raw_git_diff_sha256(root_res, task)
    allowed = {cur_diff, cur_sub}
    if raw_diff:
        allowed.add(raw_diff)
    return cur_sub, cur_diff, allowed


def _review_binding_payload(
    *,
    task: dict[str, Any],
    stage_id: str,
    review_scope: str,
    author: str,
    reviewer: str,
    authority: str,
    decision: str,
    subject_digest: str,
    target_digest: str,
    artifact_digest: str,
    policy_digest: str,
) -> dict[str, Any]:
    return {
        "schema": REVIEW_APPROVAL_SCHEMA,
        "task_id": str(task["task_id"]),
        "attempt": int(task.get("attempt", 1)),
        "stage": str(stage_id),
        "review_scope": str(review_scope),
        "author": str(author),
        "reviewer": str(reviewer),
        "authority": str(authority),
        "decision": str(decision),
        "subject_digest": str(subject_digest),
        "target_digest": str(target_digest),
        "artifact_digest": str(artifact_digest),
        "policy_digest": str(policy_digest),
    }


def sign_review_approval(
    root: Path,
    task_id: str,
    *,
    stage: str,
    artifact: str,
    reviewer: str,
    authority: str = "maintainer",
    decision: str = "approve",
    review_scope: str | None = None,
    key_env: str = DEFAULT_REVIEW_KEY_ENV,
    target_digest: str | None = None,
    spec_ref: str | None = None,
    findings: list[dict[str, Any]] | None = None,
    author: str | None = None,
    workflow_name: str | None = None,
) -> dict[str, Any]:
    """Create a cryptographically bound indraloom.review_approval/v1 record for independent review."""
    root_res = Path(root).resolve()
    task = load_task(root_res, task_id)
    stage_id, stage_spec = _resolve_stage_spec(task, stage, workflow=workflow_name)
    role = _stage_role(stage_spec)
    eff_scope = review_scope or ("no_change_implementation" if role == "implementation" else role)
    if eff_scope not in ("spec_review", "code_review", "no_change_implementation"):
        raise ValueError(f"Unsupported review_scope {eff_scope!r}")

    reviewer_clean = str(reviewer or "").strip()
    if not reviewer_clean or _is_generic_reviewer(reviewer_clean, authority):
        raise ValueError("Reviewer must be a non-generic named identity")
    if authority not in VALID_AUTHORITIES:
        raise ValueError(f"Invalid reviewer authority {authority!r}; expected {VALID_AUTHORITIES}")
    dec_clean = str(decision or "").strip().lower()
    if dec_clean not in _APPROVE_DECISIONS and dec_clean not in _REJECT_DECISIONS:
        raise ValueError(f"Invalid explicit review decision {decision!r}")

    trusted_author, trusted_low = _resolve_trusted_authors(root_res, task, stage_id)
    if reviewer_clean.lower() in trusted_low:
        raise ValueError("Self-review forbidden: reviewer is a contributor/author on this task")
    if author is not None and author.strip().lower() not in trusted_low:
        raise ValueError(f"Spoofed author {author!r} does not match task contributor provenance")
    eff_author = author.strip() if isinstance(author, str) and author.strip() else trusted_author

    _, art_sha, _, _ = _resolve_artifact_content(root_res, task_id, artifact)
    rev_hint = {"spec_ref": spec_ref} if spec_ref else None
    exp_subj, default_tgt, allowed_tgts = _compute_review_targets(
        root_res, task, stage_spec, eff_scope, rev_meta=rev_hint
    )
    eff_tgt = target_digest if target_digest is not None else default_tgt
    if eff_tgt not in allowed_tgts:
        raise ValueError(f"target_digest {eff_tgt!r} does not match current live stage target")

    body = _review_binding_payload(
        task=task,
        stage_id=stage_id,
        review_scope=eff_scope,
        author=eff_author,
        reviewer=reviewer_clean,
        authority=authority,
        decision=dec_clean,
        subject_digest=exp_subj,
        target_digest=eff_tgt,
        artifact_digest=art_sha,
        policy_digest=str(task["policy_digest"]),
    )
    sig = sign_record_payload(body, key_env)
    rec: dict[str, Any] = {
        **body,
        "findings": list(findings or []),
        "source": "signed_external",
        "trust_level": "signed_external",
        "signature": sig,
    }
    if eff_scope == "spec_review":
        rec["spec_digest"] = eff_tgt
        if spec_ref:
            rec["spec_ref"] = spec_ref
    else:
        rec["diff_sha256"] = eff_tgt
    return rec


def validate_independent_review(
    root_res: Path,
    task: dict[str, Any],
    stage_spec: dict[str, Any],
    *,
    primary_sha: str,
    primary_json: dict[str, Any] | None,
    review_identity: dict[str, Any] | None,
    review_scope: str,
    dependency_checkpoints: dict[str, Any] | None = None,
    submitting_actor: str | None = None,
) -> tuple[str, list[str], dict[str, Any] | None]:
    """Single canonical fail-closed contract for independent review, no-change, freshness, and audit.

    NEVER grants identity, authority, or approval from untrusted artifact JSON.
    """
    policy = normalize_review_policy(task.get("route", {}).get("review_policy"))
    stage_id = str(stage_spec.get("id") or stage_spec.get("step") or "")
    trusted_author, trusted_low = _resolve_trusted_authors(
        root_res,
        task,
        stage_id,
        submitting_actor=submitting_actor,
        review_scope=review_scope,
    )

    fail_reasons: list[str] = []

    def _add_fail(code: str) -> None:
        if code not in fail_reasons:
            fail_reasons.append(code)

    # 1. Inspect untrusted artifact metadata ONLY to detect spoofed authors, self-review, rejections, and open findings.
    art_sources: list[dict[str, Any]] = []
    if isinstance(primary_json, dict):
        art_sources.append(primary_json)
        if isinstance(primary_json.get("independent_review"), dict):
            art_sources.append(primary_json["independent_review"])

    for src in art_sources:
        decl_auth = src.get("author")
        if isinstance(decl_auth, str) and decl_auth.strip():
            if decl_auth.strip().lower() not in trusted_low:
                _add_fail("spoofed_author_forbidden")
        for rev in _extract_reviewers(src):
            rid = rev["id"]
            if rid.lower() in trusted_low:
                _add_fail("self_review_forbidden")
            if _is_generic_reviewer(rid, rev["authority"]):
                _add_fail("generic_placeholder_reviewer_forbidden")
        raw_dec = src.get("decision")
        if isinstance(raw_dec, str) and raw_dec.strip().lower() in _REJECT_DECISIONS:
            _add_fail("review_requested_changes")

    # Structured findings check for review stages
    if review_scope in ("spec_review", "code_review"):
        findings_obj = None
        if isinstance(review_identity, dict) and "findings" in review_identity:
            findings_obj = review_identity.get("findings")
        elif isinstance(primary_json, dict) and "findings" in primary_json:
            findings_obj = primary_json.get("findings")
        if not isinstance(findings_obj, list):
            _add_fail("missing_structured_review_findings")
        else:
            for f in findings_obj:
                if not isinstance(f, dict):
                    _add_fail("malformed_review_finding")
                    continue
                sev = str(f.get("severity") or "").lower()
                disp = str(f.get("disposition") or f.get("status") or "").lower()
                if not disp:
                    _add_fail("unaddressed_review_finding")
                elif sev in _BLOCKING_SEVERITIES and disp in _OPEN_DISPOSITIONS:
                    _add_fail("open_blocking_review_finding")

    # Also check declared author / decision / generic reviewer in caller-supplied review_identity
    if isinstance(review_identity, dict):
        ri_author = review_identity.get("author")
        if isinstance(ri_author, str) and ri_author.strip():
            if ri_author.strip().lower() not in trusted_low:
                _add_fail("spoofed_author_forbidden")
        for rev in _extract_reviewers(review_identity):
            rid = rev["id"]
            if rid.lower() in trusted_low:
                _add_fail("self_review_forbidden")
            if _is_generic_reviewer(rid, rev["authority"]):
                _add_fail("generic_placeholder_reviewer_forbidden")
        raw_ri_dec = review_identity.get("decision")
        if raw_ri_dec is None or (isinstance(raw_ri_dec, str) and not raw_ri_dec.strip()):
            _add_fail("missing_explicit_review_approval")
        elif str(raw_ri_dec).strip().lower() in _REJECT_DECISIONS:
            _add_fail("review_requested_changes")
        elif str(raw_ri_dec).strip().lower() not in _APPROVE_DECISIONS:
            _add_fail("invalid_review_decision")
    elif review_scope == "no_change_implementation":
        if not art_sources:
            _add_fail("no_change_requires_independent_review")
        else:
            # Check artifact-only decision emptiness explicitly so missing decision fails rather than defaulting
            any_art_rev = any(_extract_reviewers(s) for s in art_sources)
            has_art_dec = any(
                isinstance(s.get("decision"), str) and bool(s["decision"].strip()) for s in art_sources
            )
            if not any_art_rev:
                _add_fail("no_change_requires_independent_review")
            elif not has_art_dec:
                _add_fail("missing_explicit_review_approval")
    else:
        any_art_rev = any(_extract_reviewers(s) for s in art_sources)
        if not any_art_rev:
            _add_fail("missing_independent_reviewer_identity")
        else:
            has_art_dec = any(
                isinstance(s.get("decision"), str) and bool(s["decision"].strip()) for s in art_sources
            )
            if not has_art_dec:
                _add_fail("missing_explicit_review_approval")

    review_cfg = review_settings(root_res)
    level = str((review_identity or {}).get("review_level") or "").strip()
    if level and level not in ("human_signed", "waived", *AGENT_REVIEW_LEVELS):
        _add_fail("invalid_review_level")
    if review_cfg["mode"] == "off" and (not review_identity or level == "waived"):
        # Waiver only excuses the absence of a review; spoofing, rejections and open findings still fail.
        real_fails = [c for c in fail_reasons if c not in _REVIEW_ABSENCE_CODES]
        if real_fails:
            return "fail", real_fails, None
        return (
            "pass",
            [],
            {
                "schema": REVIEW_APPROVAL_SCHEMA,
                "review_level": "waived",
                "review_scope": review_scope,
                "waiver_reason": review_cfg["reason"],
                "author": trusted_author,
                "verified_reviewers": [],
            },
        )
    if fail_reasons:
        return "fail", fail_reasons, None
    if level == "waived":
        return "fail", ["review_waiver_not_permitted"], None
    if level == "self_review" and (policy.get("independent_required") or review_cfg["mode"] == "required"):
        from .review import local_auto_review

        if not (
            review_scope in ("spec_review", "code_review")
            and local_auto_review(root_res, task, review_cfg["mode"])
            and review_identity.get("findings")
            and all(
                isinstance(f.get(k), str) and f[k].strip()
                for f in review_identity["findings"]
                for k in ("finding", "evidence", "severity", "disposition")
            )
        ):
            return "fail", ["self_review_cannot_satisfy_independent_review"], None
    if level in AGENT_REVIEW_LEVELS:
        return _validate_agent_review(
            root_res,
            task,
            stage_spec,
            review_identity=review_identity or {},
            review_scope=review_scope,
            review_mode=review_cfg["mode"],
            trusted_author=trusted_author,
            dependency_checkpoints=dependency_checkpoints,
        )

    # 2. Require trusted reviewer channel (artifact metadata alone is NEVER sufficient for approval).
    if not isinstance(review_identity, dict) or not review_identity:
        return "inconclusive", ["untrusted_reviewer_channel_required"], None

    src_low = str(review_identity.get("source") or "").strip().lower()
    decl_tl = str(review_identity.get("trust_level") or "").strip()
    if src_low in _SPOOFED_REVIEW_SOURCES or decl_tl == "proposal":
        has_sig_dict = isinstance(review_identity.get("signature"), dict)
        if not has_sig_dict:
            return "fail", ["self_declared_authority_forbidden"], None

    revs = _extract_reviewers(review_identity)
    if not revs:
        return "fail", ["missing_independent_reviewer_identity"], None

    # Check if caller attempted self-declared authority / trust escalation without a valid cryptographic signature
    for rev in revs:
        rauth = rev["authority"]
        sig_obj = rev.get("signature") or review_identity.get("signature")
        if rauth and rauth not in VALID_AUTHORITIES:
            return "fail", ["self_declared_authority_forbidden"], None
        if not isinstance(sig_obj, dict):
            if decl_tl in ("signed_external", "trusted_ci"):
                return "fail", ["self_declared_authority_forbidden"], None
            return "inconclusive", ["untrusted_reviewer_channel_required"], None
        if rauth not in VALID_AUTHORITIES:
            return "fail", ["invalid_reviewer_authority"], None

    # 3. Verify cryptographic binding of every reviewer approval against live task/stage/subject/target/artifact/policy!
    spec_ref_hint = review_identity.get("spec_ref")
    if not isinstance(spec_ref_hint, str) and isinstance(primary_json, dict):
        if isinstance(primary_json.get("spec_ref"), str):
            spec_ref_hint = primary_json["spec_ref"]
    exp_subj, _, allowed_tgts = _compute_review_targets(
        root_res,
        task,
        stage_spec,
        review_scope,
        dependency_checkpoints=dependency_checkpoints,
        rev_meta={"spec_ref": spec_ref_hint} if spec_ref_hint else None,
    )

    verified_reviewers: list[dict[str, Any]] = []
    seen_verified_low: set[str] = set()
    for rev in revs:
        rid = rev["id"]
        rauth = rev["authority"]
        sig_obj = rev.get("signature") or review_identity.get("signature")
        rec_view = rev if "signature" in rev and "task_id" in rev else review_identity

        r_tid = rec_view.get("task_id")
        r_att = rec_view.get("attempt")
        r_stage = rec_view.get("stage")
        r_scope = rec_view.get("review_scope")
        r_subj = rec_view.get("subject_digest")
        r_tgt = rec_view.get("target_digest") or rec_view.get("diff_sha256") or rec_view.get("spec_digest")
        r_art = rec_view.get("artifact_digest")
        r_pol = rec_view.get("policy_digest")
        r_auth_name = str(rec_view.get("author") or "").strip()
        r_dec = str(rev.get("decision") or rec_view.get("decision") or "").strip().lower()

        if r_dec not in _APPROVE_DECISIONS:
            return "fail", ["missing_explicit_review_approval"], None
        if (
            not all(
                isinstance(x, str) and x.strip()
                for x in (r_tid, r_stage, r_scope, r_subj, r_tgt, r_art, r_pol)
            )
            or r_att is None
        ):
            return "fail", ["missing_review_binding_fields"], None
        if str(r_tid) != str(task["task_id"]):
            return "fail", ["review_task_mismatch"], None
        if int(r_att) != int(task.get("attempt", 1)):
            return "fail", ["review_attempt_mismatch"], None
        if str(r_stage) != stage_id:
            return "fail", ["review_stage_mismatch"], None
        if str(r_scope) != review_scope:
            return "fail", ["review_scope_mismatch"], None
        if r_auth_name and r_auth_name.lower() not in trusted_low:
            return "fail", ["spoofed_author_forbidden"], None
        if str(r_pol) != str(task.get("policy_digest") or ""):
            return "stale", ["review_policy_digest_mismatch"], None
        if str(r_art) != str(primary_sha):
            return "stale", ["review_artifact_digest_mismatch"], None
        if str(r_subj) != str(exp_subj):
            return "stale", ["review_subject_digest_mismatch"], None
        if str(r_tgt) not in allowed_tgts:
            code = (
                "review_target_digest_mismatch"
                if review_scope == "spec_review"
                else "review_diff_digest_mismatch"
            )
            return "stale", [code], None

        eff_key_env = (
            str(sig_obj.get("key_env") or DEFAULT_REVIEW_KEY_ENV)
            if isinstance(sig_obj, dict)
            else DEFAULT_REVIEW_KEY_ENV
        )
        if not os.environ.get(eff_key_env):
            return "inconclusive", ["untrusted_reviewer_channel_required"], None

        bind_author = r_auth_name or trusted_author
        expected_payload = _review_binding_payload(
            task=task,
            stage_id=stage_id,
            review_scope=review_scope,
            author=bind_author,
            reviewer=rid,
            authority=rauth,
            decision=r_dec,
            subject_digest=str(r_subj),
            target_digest=str(r_tgt),
            artifact_digest=str(r_art),
            policy_digest=str(r_pol),
        )
        try:
            verify_record_signature(expected_payload, sig_obj, key_env=eff_key_env)
        except ValueError:
            return "fail", ["invalid_review_signature"], None

        if rid.lower() not in seen_verified_low:
            seen_verified_low.add(rid.lower())
            verified_reviewers.append({"id": rid, "authority": rauth})

    min_req = max(int(policy.get("min_reviewers", 0)), 1 if policy.get("independent_required") else 0)
    if review_scope == "no_change_implementation":
        min_req = max(min_req, 1)
    if len(verified_reviewers) < min_req:
        return "fail", ["insufficient_independent_reviewers"], None

    canon_rev_id = dict(review_identity)
    canon_rev_id.setdefault("schema", REVIEW_APPROVAL_SCHEMA)
    canon_rev_id["author"] = str(review_identity.get("author") or trusted_author)
    canon_rev_id["review_scope"] = review_scope
    canon_rev_id["subject_digest"] = exp_subj
    canon_rev_id["artifact_digest"] = primary_sha
    canon_rev_id["policy_digest"] = str(task.get("policy_digest") or "")
    canon_rev_id["verified_reviewers"] = verified_reviewers
    canon_rev_id["review_level"] = "human_signed"
    return "pass", [], canon_rev_id


def _validate_agent_review(
    root_res: Path,
    task: dict[str, Any],
    stage_spec: dict[str, Any],
    *,
    review_identity: dict[str, Any],
    review_scope: str,
    review_mode: str,
    trusted_author: str,
    dependency_checkpoints: dict[str, Any] | None,
) -> tuple[str, list[str], dict[str, Any] | None]:
    """Validate an unsigned agent review (agent_independent or self_review) bound to the live target digest."""
    level = str(review_identity["review_level"])
    if review_mode == "human":
        return "fail", ["agent_review_not_accepted_in_human_mode"], None
    revs = _extract_reviewers(review_identity)
    if level == "agent_independent" and not revs:
        return "fail", ["missing_independent_reviewer_identity"], None
    if level == "self_review":
        if revs:
            return "fail", ["self_review_must_not_name_independent_reviewer"], None
        reason = review_identity.get("self_review_reason")
        if task.get("risk") in ("high", "critical") and not (isinstance(reason, str) and reason.strip()):
            return "fail", ["self_review_requires_no_subagent_reason"], None
    if not isinstance(review_identity.get("findings"), list):
        return "fail", ["missing_structured_review_findings"], None

    stage_id = str(stage_spec.get("id") or stage_spec.get("step") or "")
    r_tgt = review_identity.get("target_digest")
    if not all(
        isinstance(review_identity.get(k), str) and review_identity[k].strip()
        for k in ("task_id", "stage", "review_scope", "target_digest")
    ):
        return "fail", ["missing_review_binding_fields"], None
    if review_identity["task_id"] != task["task_id"]:
        return "fail", ["review_task_mismatch"], None
    if int(review_identity.get("attempt", task.get("attempt", 1))) != int(task.get("attempt", 1)):
        return "fail", ["review_attempt_mismatch"], None
    if review_identity["stage"] != stage_id:
        return "fail", ["review_stage_mismatch"], None
    if review_identity["review_scope"] != review_scope:
        return "fail", ["review_scope_mismatch"], None
    _, _, allowed_tgts = _compute_review_targets(
        root_res,
        task,
        stage_spec,
        review_scope,
        dependency_checkpoints=dependency_checkpoints,
        rev_meta={"spec_ref": review_identity["spec_ref"]} if review_identity.get("spec_ref") else None,
    )
    if r_tgt not in allowed_tgts:
        code = (
            "review_target_digest_mismatch"
            if review_scope == "spec_review"
            else "review_diff_digest_mismatch"
        )
        return "stale", [code], None

    canon = dict(review_identity)
    if level == "agent_independent" and (
        review_mode == "required"
        or normalize_review_policy(task["route"].get("review_policy"))["independent_required"]
    ):
        from .review import (
            load_review_record,
            compute_review_binding,
            satisfies_independent_review_obligation,
            REVIEW_SCOPES,
        )

        if review_scope not in REVIEW_SCOPES:
            return "inconclusive", ["missing_review_runner_evidence"], None
        record = load_review_record(root_res, task["task_id"], review_scope)
        if not record:
            return "inconclusive", ["missing_review_runner_evidence"], None
        live = compute_review_binding(
            root_res,
            task["task_id"],
            task=task,
            review_scope=review_scope,
            spec_ref=review_identity.get("spec_ref"),
        )
        valid, reasons = satisfies_independent_review_obligation(
            record,
            expected_scope=review_scope,
            expected_subject_digest=live["subject_digest"],
            expected_diff_sha256=live["diff_sha256"],
        )
        if not valid:
            return "inconclusive", reasons, None
        if (
            record.get("attempt") != task.get("attempt")
            or record.get("review_basis") != "independent_agent_review"
            or {r["id"] for r in revs} != {record["reviewer"]}
            or len(revs) < normalize_review_policy(task["route"].get("review_policy"))["min_reviewers"]
        ):
            return "fail", ["review_runner_binding_mismatch"], None
        canon["runner_record_digest"] = record["record_digest"]
    canon.setdefault("schema", REVIEW_APPROVAL_SCHEMA)
    canon["author"] = str(review_identity.get("author") or trusted_author)
    canon["verified_reviewers"] = [{"id": r["id"], "authority": "agent_reviewer"} for r in revs]
    return "pass", [], canon


def build_agent_review(
    root: Path,
    task_id: str,
    *,
    stage: str,
    findings: list[dict[str, Any]],
    level: str = "agent_independent",
    reviewer: str | None = None,
    decision: str = "approve",
    self_review_reason: str | None = None,
    review_scope: str | None = None,
    spec_ref: str | None = None,
    workflow_name: str | None = None,
) -> dict[str, Any]:
    """Build an unsigned agent review record bound to the current review target digest."""
    if level not in AGENT_REVIEW_LEVELS:
        raise ValueError(f"Invalid agent review level {level!r}; expected {AGENT_REVIEW_LEVELS}")
    root_res = Path(root).resolve()
    task = load_task(root_res, task_id)
    stage_id, stage_spec = _resolve_stage_spec(task, stage, workflow=workflow_name)
    role = _stage_role(stage_spec)
    eff_scope = review_scope or ("no_change_implementation" if role == "implementation" else role)
    if eff_scope not in _REVIEW_SCOPES:
        raise ValueError(f"Unsupported review_scope {eff_scope!r}")
    _, target, _ = _compute_review_targets(
        root_res, task, stage_spec, eff_scope, rev_meta={"spec_ref": spec_ref} if spec_ref else None
    )
    rec: dict[str, Any] = {
        "schema": REVIEW_APPROVAL_SCHEMA,
        "review_level": level,
        "task_id": task_id,
        "attempt": int(task.get("attempt", 1)),
        "stage": stage_id,
        "review_scope": eff_scope,
        "target_digest": target,
        "decision": decision,
        "findings": list(findings),
    }
    if level == "agent_independent":
        rec["reviewer"] = str(reviewer or "").strip()
    if self_review_reason:
        rec["self_review_reason"] = self_review_reason
    if spec_ref:
        rec["spec_ref"] = spec_ref
    return rec


def _open_blocking_findings(*sources: dict[str, Any] | None) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for src in sources:
        if not isinstance(src, dict) or not isinstance(src.get("findings"), list):
            continue
        for f in src["findings"]:
            if not isinstance(f, dict):
                continue
            sev = str(f.get("severity") or "").lower()
            disp = str(f.get("disposition") or f.get("status") or "").lower()
            if sev in _BLOCKING_SEVERITIES and disp in _OPEN_DISPOSITIONS and f not in out:
                out.append(f)
    return out


def _validate_review_metadata(
    root_res: Path,
    task: dict[str, Any],
    stage_spec: dict[str, Any],
    rev_meta: dict[str, Any],
    stage_role: str,
    *,
    dependency_checkpoints: dict[str, Any] | None = None,
    primary_sha: str = "",
    primary_json: dict[str, Any] | None = None,
) -> tuple[str, list[str]]:
    verdict, reasons, _ = validate_independent_review(
        root_res,
        task,
        stage_spec,
        primary_sha=primary_sha,
        primary_json=primary_json,
        review_identity=rev_meta or None,
        review_scope=stage_role,
        dependency_checkpoints=dependency_checkpoints,
    )
    return verdict, reasons


def _validate_discovered_bindings(plan: dict[str, Any], invariant_ids: set[str]) -> None:
    for inv_id in sorted(invariant_ids):
        bindings = [e for e in plan["entries"] if e.get("invariant_id") == inv_id]
        if not bindings or any(
            entry.get("disposition", "required") != "required"
            or not entry.get("obligation_ids")
            or not entry.get("required_methods")
            for entry in bindings
        ):
            raise ValueError(f"Invariant {inv_id!r} requires executable method and obligation bindings")


def _discovered_invariants_digest(state: dict[str, Any]) -> str:
    return canon_digest(
        "indraloom.discovered_invariants.state/v1",
        {key: state[key] for key in ("plan_digest", "invariants", "stale_before_run_ids", "failed_claims")},
    )


def _load_discovered_invariants_state(root_res: Path, task_id: str) -> dict[str, Any] | None:
    tdir = _task_dir(root_res, task_id, create=False)
    task = load_task(root_res, task_id)
    p = tdir / "discovered_invariants.json"
    try:
        if not p.exists() and not p.is_symlink() and "discovered_plan_digest" not in task:
            return None
        if p.is_symlink() or not p.is_file():
            raise ValueError("expected a regular, non-symlink state file")
        data = json.loads(p.read_text(encoding="utf-8"))
        if (
            not isinstance(data, dict)
            or data.get("schema") != "indraloom.discovered_invariants/v1"
            or data.get("task_id") != task_id
            or not isinstance(data.get("invariants"), list)
            or not data["invariants"]
            or not all(
                isinstance(inv, dict)
                and isinstance(inv.get("id"), str)
                and inv["id"].strip()
                and isinstance(inv.get("claim"), str)
                and inv["claim"].strip()
                for inv in data["invariants"]
            )
            or not isinstance(data.get("stale_before_run_ids"), list)
            or not all(isinstance(run_id, str) for run_id in data["stale_before_run_ids"])
            or not isinstance(data.get("failed_claims"), list)
            or not isinstance(data.get("pending_reverification"), bool)
        ):
            raise ValueError("malformed discovered invariant state")
        plan = validate_verification_plan(data.get("verification_plan"))
        if not plan["valid"] or data.get("plan_digest") != plan["plan_digest"]:
            raise ValueError("stored verification plan digest mismatch")
        invariant_ids = {row["id"] for row in data["invariants"]}
        if len(invariant_ids) != len(data["invariants"]):
            raise ValueError("duplicate registered invariant IDs")
        _validate_discovered_bindings(data["verification_plan"], invariant_ids)
        if data["plan_digest"] != task.get("discovered_plan_digest"):
            raise ValueError("verification plan digest does not match task events")
        if (
            "discovered_state_digest" in task
            and _discovered_invariants_digest(data) != task["discovered_state_digest"]
        ):
            raise ValueError("discovered invariant state digest does not match task events")
    except (OSError, ValueError) as exc:
        raise ValueError(f"Invalid discovered invariant state for task {task_id!r}: {exc}") from exc
    return data


def compile_stage_inputs(
    root: Path,
    task: dict[str, Any],
    stage_spec: dict[str, Any],
    *,
    artifact_refs: list[str] | None = None,
    review_identity: dict[str, Any] | None = None,
    dependency_checkpoints: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compile role-specific pinned input_refs and input_digests per H05 freshness matrix."""
    root_res = Path(root).resolve()
    task_id = task["task_id"]
    stage_id = str(stage_spec.get("id") or stage_spec.get("step") or "")
    role = _stage_role(stage_spec)

    input_digests: dict[str, str] = {}
    primary_json: dict[str, Any] | None = None
    if artifact_refs:
        try:
            _, _, raw0, _ = _resolve_artifact_content(root_res, task_id, artifact_refs[0])
            primary_json = _try_parse_json(raw0)
        except (OSError, ValueError):
            primary_json = None

    def _pin_doc_ref(ref: str) -> None:
        if not isinstance(ref, str) or not ref.strip():
            return
        if is_store_ref(ref):
            try:
                _, sha, _, _ = _resolve_artifact_content(root_res, task_id, ref)
                input_digests[ref] = sha
            except (OSError, ValueError):
                input_digests[ref] = "missing"
            return
        if Path(ref).suffix.lower() in _CODE_EXTS:
            return  # Pre-code roles do not pin mutable code files
        try:
            _, sha, _, _ = _resolve_artifact_content(root_res, task_id, ref)
            input_digests[ref] = sha
        except (OSError, ValueError):
            pass

    def _pin_any_file(ref: str) -> None:
        if not isinstance(ref, str) or not ref.strip():
            return
        try:
            _, sha, _, _ = _resolve_artifact_content(root_res, task_id, ref)
            input_digests[ref] = sha
        except (OSError, ValueError):
            input_digests[ref] = "missing"

    def _pin_decisions_and_rules() -> None:
        try:
            decs = list_decisions(root_res, task_id)
            active = [
                {"id": d["decision_id"], "digest": d["decision_digest"], "validity": d["validity"]}
                for d in decs
                if d.get("validity") in ("valid", "partial")
            ]
            input_digests["decisions"] = canon_digest("indraloom.pinned_decisions.v1", active)
        except ValueError:
            pass
        try:
            prov = get_rule_provenance(root_res, task_id)
            if prov is not None:
                input_digests["rule_provenance"] = str(prov["table_digest"])
        except ValueError:
            pass

    def _pin_deps() -> None:
        for dep in stage_spec.get("needs", []):
            dep_cp = (dependency_checkpoints or {}).get(dep)
            if isinstance(dep_cp, dict):
                dig = dep_cp.get("checkpoint_digest") or dep_cp.get("sha256")
                if dig:
                    input_digests[f"dep:{dep}"] = str(dig)

    if role == "discovery":
        input_digests["baseline_head"] = str(task.get("baseline_head") or task.get("base") or "none")
        input_digests["intent"] = str(task.get("intent_digest") or "")
        if primary_json:
            for k in ("sources", "inspected_refs", "doc_refs", "evidence_refs"):
                vals = primary_json.get(k)
                if isinstance(vals, list):
                    for r in vals:
                        if isinstance(r, str):
                            _pin_doc_ref(r)
        rationale = "Discovery pins baseline + intent + non-code source docs; unaffected by later stages"

    elif role == "scope_plan":
        if _requires_verification_plan(stage_spec):
            input_digests["verification_plan"] = canon_digest(
                VERIFICATION_PLAN_SCHEMA, sorted(task["route"]["required_evidence"])
            )
        input_digests["intent"] = str(task.get("intent_digest") or "")
        _pin_decisions_and_rules()
        _pin_deps()
        if primary_json:
            for k in ("spec_refs", "acceptance_refs", "doc_refs", "sources"):
                vals = primary_json.get(k)
                if isinstance(vals, list):
                    for r in vals:
                        if isinstance(r, str):
                            _pin_doc_ref(r)
        rationale = (
            "Scope/plan pins intent + decisions + rule provenance + spec docs; unaffected by code edits"
        )

    elif role == "spec_challenge":
        _pin_decisions_and_rules()
        _pin_deps()
        if primary_json:
            for k in ("spec_refs", "assumption_refs", "predicate_refs", "invariants_files"):
                vals = primary_json.get(k)
                if isinstance(vals, list):
                    for r in vals:
                        if isinstance(r, str):
                            _pin_doc_ref(r)
            for k in ("spec_ref", "invariants_file"):
                if isinstance(primary_json.get(k), str):
                    _pin_doc_ref(primary_json[k])
        if (root_res / "assurance" / "manifest.json").is_file():
            _pin_any_file("assurance/manifest.json")
        rationale = "Spec challenge pins spec/assumption/manifest/decision inputs; unaffected by code edits"

    elif role == "implementation":
        input_digests["diff_from_base"] = _compute_target_diff_sha256(root_res, task)
        changed = _changed_product_files(root_res, task)
        for rel in changed:
            _pin_any_file(rel)
        if primary_json and isinstance(primary_json.get("modified_files"), list):
            for rel in primary_json["modified_files"]:
                if isinstance(rel, str):
                    _pin_any_file(rel)
        if isinstance(review_identity, dict) and review_identity:
            input_digests["review_identity"] = canon_digest(
                "indraloom.rev_id.v1",
                {
                    "review_scope": review_identity.get("review_scope", "no_change_implementation"),
                    "reviewers": _extract_reviewers(review_identity),
                    "subject_digest": review_identity.get("subject_digest"),
                    "target_digest": review_identity.get("target_digest")
                    or review_identity.get("diff_sha256"),
                },
            )
        _pin_decisions_and_rules()
        _pin_deps()
        rationale = "Implementation pins diff from base + changed product/test files + requirement links"

    elif role == "spec_review":
        _pin_decisions_and_rules()
        _pin_deps()
        rev_meta = dict(review_identity or {})
        spec_ref = rev_meta.get("spec_ref") or (
            primary_json.get("spec_ref") if isinstance(primary_json, dict) else None
        )
        if isinstance(spec_ref, str):
            _pin_doc_ref(spec_ref)
        spec_dig = (
            rev_meta.get("target_digest")
            or rev_meta.get("spec_digest")
            or (primary_json.get("spec_digest") if isinstance(primary_json, dict) else None)
        )
        if isinstance(spec_dig, str):
            input_digests["spec_digest"] = spec_dig
        findings_val = (
            rev_meta.get("findings")
            if "findings" in rev_meta
            else (primary_json.get("findings", []) if isinstance(primary_json, dict) else [])
        )
        input_digests["review_identity"] = canon_digest("indraloom.rev_id.v1", _extract_reviewers(rev_meta))
        input_digests["findings"] = canon_digest("indraloom.rev_findings.v1", findings_val)
        rationale = "Spec review pins spec/challenge artifacts + trusted reviewer + findings; unaffected by code edits or receipt writes"

    elif role == "code_review":
        input_digests["diff_sha256"] = _compute_target_diff_sha256(root_res, task)
        for rel in _changed_product_files(root_res, task):
            _pin_any_file(rel)
        rev_meta = dict(review_identity or {})
        findings_val = (
            rev_meta.get("findings")
            if "findings" in rev_meta
            else (primary_json.get("findings", []) if isinstance(primary_json, dict) else [])
        )
        input_digests["review_identity"] = canon_digest("indraloom.rev_id.v1", _extract_reviewers(rev_meta))
        input_digests["findings"] = canon_digest("indraloom.rev_findings.v1", findings_val)
        rationale = "Code review pins product diff + changed files + trusted reviewer + findings; unaffected by status queries or receipt writes"

    elif role == "verify":
        cur_ctx = build_verification_context(root_res, base=task.get("base"), task=task["intent"])
        input_digests["subject_digest"] = str(cur_ctx["subject"])
        input_digests["policy_digest"] = str(cur_ctx["policy"] or task.get("policy_digest") or "")
        input_digests["context_digest"] = str(cur_ctx["context_digest"])
        input_digests["tools"] = canon_digest("indraloom.tools.v1", cur_ctx.get("tool_requirements", []))
        disc_state = _load_discovered_invariants_state(root_res, task_id)
        if disc_state is not None and disc_state.get("invariants"):
            input_digests["discovered_invariants"] = canon_digest(
                "indraloom.discovered_invariants/v1",
                {
                    "invariants": disc_state.get("invariants", []),
                    "plan_digest": disc_state.get("plan_digest"),
                },
            )
        if primary_json and isinstance(primary_json.get("evidence"), list):
            ev_summary = [
                {"id": e.get("id"), "status": e.get("status"), "plan": e.get("plan")}
                for e in primary_json["evidence"]
                if isinstance(e, dict)
            ]
            input_digests["evidence_closure"] = canon_digest("indraloom.ev_closure.v1", ev_summary)
        rationale = "Verify pins full snapshot subject + policy + context + tools + evidence closure"

    else:  # delivery
        input_digests["subject_digest"] = core_digest(dict(_inputs(root_res)))
        input_digests["policy_digest"] = str(task.get("policy_digest") or "")
        _pin_decisions_and_rules()
        _pin_deps()
        rationale = "Delivery pins full snapshot + policy + decisions + verify/review closures"

    return {
        "stage_id": stage_id,
        "stage_role": role,
        "input_refs": sorted(input_digests.keys()),
        "input_digests": input_digests,
        "inputs_digest": canon_digest("indraloom.stage_inputs.v1", {"role": role, "digests": input_digests}),
        "rationale": rationale,
    }


def approval_basis(
    task: dict[str, Any],
    stage_spec: dict[str, Any],
    *,
    approve: bool,
) -> tuple[str | None, str | None]:
    """Return (approval_basis, failure_code) for an approval stage.

    The caller's actor label is metadata, never evidence of authority. A delegation
    must cover this stage and task context under the current approval policy.
    """
    if not approve:
        return None, "stage_requires_approval"
    expected_subject_digest = task.get("context_digest") or task.get("route", {}).get("route_digest")
    dlg = delegation_covering(
        task,
        stage_spec,
        expected_subject_digest=expected_subject_digest,
        require_verified=True,
        allow_conversational=True,
    )
    if dlg is None:
        raw_dlg = delegation_covering(
            task,
            stage_spec,
            expected_subject_digest=expected_subject_digest,
            require_verified=False,
        )
        if raw_dlg is not None and (
            raw_dlg.get("verified") is False or raw_dlg.get("approval_basis") == "agent_relay_unverified"
        ):
            return None, "delegation_unverified"
        return None, "stage_requires_user_approval_or_delegation"
    return delegation_basis(dlg), None


_DIMENSION_STATUS_RE = re.compile(
    r"^[-*]\s*(?P<dim>[^:]+?)\s*:\s*(?P<status>applies|not[_ -]applicable)\b\s*[-:(]*\s*(?P<detail>.*?)\)?\s*$",
    re.I,
)


def _markdown_heading_sections(text: str) -> dict[str, list[str]]:
    sections: dict[str, list[str]] = {}
    current: str | None = None
    for raw in text.splitlines():
        line = raw.strip()
        m_head = re.match(r"^#{1,6}\s+(.+?)\s*$", line)
        if m_head:
            current = re.sub(r"[^a-z0-9]+", "_", m_head.group(1).lower()).strip("_")
            sections.setdefault(current, [])
        elif line and current is not None:
            sections[current].append(line)
    return sections


def _section(sections: dict[str, list[str]], *words: str) -> list[str] | None:
    for key, body in sections.items():
        if any(w in key for w in words):
            return body
    return None


def spec_discovery_gaps(primary_text: str, primary_json: dict[str, Any] | None) -> list[str]:
    """Check the scope artifact records dynamic coverage, a gap challenge, and settled questions.

    The dimension list is chosen by the agent (see `indraloom show requirements.spec-discovery`);
    this only checks the record is complete, never business correctness.
    """
    gaps: list[str] = []
    coverage: list[dict[str, str]] = []
    challenge_by: str | None = None
    findings: list[dict[str, Any]] = []
    questions: list[dict[str, Any]] = []
    if primary_json is not None:
        for item in primary_json.get("coverage") or []:
            if isinstance(item, dict):
                coverage.append(
                    {
                        "dimension": str(item.get("dimension") or "").strip(),
                        "status": str(item.get("status") or "").strip().lower(),
                        "detail": str(
                            item.get("ref") or item.get("detail") or item.get("reason") or ""
                        ).strip(),
                    }
                )
        chal = primary_json.get("gap_challenge")
        if isinstance(chal, dict):
            challenge_by = str(chal.get("by") or "").strip().lower()
            findings = [f for f in chal.get("findings") or [] if isinstance(f, dict)]
            if not isinstance(chal.get("findings"), list):
                gaps.append("spec_gap_challenge_missing_findings")
        questions = [q for q in primary_json.get("open_questions") or [] if isinstance(q, dict)]
    else:
        sections = _markdown_heading_sections(primary_text)
        for line in _section(sections, "coverage") or []:
            m = _DIMENSION_STATUS_RE.match(line)
            if m:
                coverage.append(
                    {
                        "dimension": m["dim"].strip(),
                        "status": "applies" if m["status"].lower() == "applies" else "not_applicable",
                        "detail": m["detail"].strip(),
                    }
                )
        chal_lines = _section(sections, "gap_challenge")
        if chal_lines is not None:
            for line in chal_lines:
                m_by = re.match(r"^(?:[-*]\s*)?by\s*:\s*(\S+)", line, re.I)
                if m_by:
                    challenge_by = m_by.group(1).lower()
                elif line.startswith(("-", "*")):
                    m_disp = re.search(r"disposition\s*:\s*(\S+)", line, re.I)
                    findings.append({"finding": line, "disposition": m_disp.group(1) if m_disp else ""})
        for line in _section(sections, "open_question") or []:
            if line.startswith(("-", "*")):
                m_st = re.search(r"status\s*:\s*(\S+)", line, re.I)
                questions.append({"question": line, "status": m_st.group(1) if m_st else ""})

    if not coverage:
        gaps.append("spec_coverage_missing")
    else:
        for c in coverage:
            if not c["dimension"] or c["status"] not in ("applies", "not_applicable") or not c["detail"]:
                gaps.append(f"spec_coverage_incomplete:{c['dimension'] or '?'}")
        if not any(c["status"] == "applies" for c in coverage):
            gaps.append("spec_coverage_no_applicable_dimension")
    if challenge_by not in ("subagent", "self"):
        gaps.append("spec_gap_challenge_missing")
    for f in findings:
        if not str(f.get("disposition") or "").strip():
            gaps.append("spec_gap_finding_without_disposition")
            break
    for q in questions:
        if str(q.get("status") or "").strip().lower().rstrip(".,;") not in _SETTLED_QUESTION_STATES:
            gaps.append("spec_open_question_unresolved")
            break
    return gaps


def _has_distinct_role_binding(
    raw: bytes, primary_json: dict[str, Any] | None, stage_id: str, stage_role: str
) -> bool:
    if primary_json is not None:
        if any(k in primary_json for k in ("stage", "stage_role", "section", "witness")):
            declared_stage = primary_json.get("stage")
            declared_role = primary_json.get("stage_role")
            if declared_stage and declared_stage != stage_id:
                return False
            if declared_role and declared_role != stage_role:
                return False
            return bool(
                primary_json.get("section") or primary_json.get("witness") or declared_stage or declared_role
            )
        return False
    text = raw.decode("utf-8", errors="replace")
    secs = _parse_markdown_sections(text)
    return any(k in secs for k in (stage_role, stage_id.replace(":", "_"), "witness", "section"))


def _validate_stage_quality_with_review(
    root: Path,
    task: dict[str, Any],
    stage_spec: dict[str, Any],
    artifact_refs: list[str],
    *,
    review_identity: dict[str, Any] | None = None,
    trust_level: str = "interactive_user",
    approve: bool = False,
    actor: str | None = None,
    approval_result: tuple[str | None, str | None] | None = None,
    virtual_checkpoints: dict[str, Any] | None = None,
) -> tuple[str, list[str], str | None, dict[str, Any] | None]:
    """Internal detailed validator returning (verdict, reason_codes, review_scope, verified_review_identity)."""
    root_res = Path(root).resolve()
    task_id = task["task_id"]
    stage_id = str(stage_spec.get("id") or stage_spec.get("step") or "")
    step = str(stage_spec.get("step") or stage_spec.get("id") or "")
    role = _stage_role(stage_spec)

    resolved_items: list[tuple[str, Path, str, bytes, dict[str, Any] | None]] = []
    for ref in artifact_refs:
        path, sha, raw, meta = _resolve_artifact_content(root_res, task_id, ref)
        resolved_items.append((ref, path, sha, raw, meta))

    if not resolved_items:
        return "fail", ["missing_artifact"], None, None

    primary_ref, _, primary_sha, primary_raw, _ = resolved_items[0]
    primary_text = primary_raw.decode("utf-8", errors="replace")
    primary_json = _try_parse_json(primary_raw)
    verified_rev_scope: str | None = None
    verified_rev_id: dict[str, Any] | None = None

    # Reject cross-task artifact reuse in JSON or header lines
    if primary_json:
        if primary_json.get("task_id") and primary_json.get("task_id") != task_id:
            return "fail", ["cross_task_artifact_reuse_forbidden"], None, None
        if primary_json.get("repo_id") and primary_json.get("repo_id") != task.get("repo_id"):
            return "fail", ["cross_repo_artifact_reuse_forbidden"], None, None
        if primary_json.get("worktree_id") and primary_json.get("worktree_id") != task.get("worktree_id"):
            return "fail", ["cross_worktree_artifact_reuse_forbidden"], None, None
    m_task = re.search(r"(?im)^task_id\s*[:=]\s*([A-Za-z0-9._-]+)", primary_text)
    if m_task and m_task.group(1) != task_id:
        return "fail", ["cross_task_artifact_reuse_forbidden"], None, None

    # Verification stages: real full run report validated via require_pass + task_id & intent binding!
    if role == "verify":
        if len(artifact_refs) != 1:
            return "fail", ["verify_requires_single_report_artifact"], None, None
        if primary_json is None or "plan" not in primary_json or "evidence" not in primary_json:
            return "fail", ["verify_requires_full_report_not_summary"], None, None
        if primary_json.get("task_id") != task_id:
            return "fail", ["verify_report_task_id_mismatch"], None, None
        rep_task = str(primary_json["plan"].get("task") or "")
        task_intent = str(task.get("intent") or "")
        if rep_task.strip() and task_intent.strip() and rep_task.strip() != task_intent.strip():
            return "fail", ["verify_report_intent_mismatch"], None, None
        rep_prof = primary_json["plan"].get("profile", "project")
        try:
            require_pass(
                root_res,
                primary_ref,
                task=rep_task,
                profile=rep_prof,
                require_full=True,
                task_id=task_id,
            )
        except ValueError as exc:
            msg = str(exc)
            if "Scoped report" in msg:
                return "inconclusive", ["scoped_report_not_full"], None, None
            if "fresh full" in msg or "changed" in msg:
                return "stale", ["stale_or_mismatched_verification_report"], None, None
            return "fail", [f"verification_rejected:{msg[:120]}"], None, None
        cur_sub = core_digest(dict(_inputs(root_res)))
        if primary_json["plan"].get("subject") != cur_sub:
            return "stale", ["subject_changed_since_verification"], None, None
        disc_state = _load_discovered_invariants_state(root_res, task_id)
        if disc_state is not None:
            rep_run = primary_json.get("run")
            binding = primary_json["plan"].get("discovered_invariants") or {}
            if (
                not isinstance(binding, dict)
                or not isinstance(rep_run, str)
                or not rep_run.strip()
                or rep_run in disc_state["stale_before_run_ids"]
                or binding.get("plan_digest") != disc_state["plan_digest"]
                or binding.get("state_digest") != _discovered_invariants_digest(disc_state)
            ):
                return "stale", ["discovered_invariant_requires_fresh_verification"], None, None
        return "pass", [], None, None

    ok_sub, sub_reasons = _has_substantive_prose_or_json(primary_text, min_body_lines=1)
    if not ok_sub:
        return "fail", sub_reasons, None, None

    # Reject identical unadapted artifact across distinct stages without role/section/witness binding
    if role in ("discovery", "scope_plan", "spec_challenge", "spec_review", "code_review", "implementation"):
        done_cps = completed_checkpoints(task)
        for other_sid, other_info in done_cps.items():
            if other_sid == stage_id:
                continue
            if other_info.get("sha256") == primary_sha:
                if not _has_distinct_role_binding(primary_raw, primary_json, stage_id, role):
                    return "fail", ["identical_unadapted_artifact_across_stages"], None, None

    # Review stages (spec_review, code_review) -> unified fail-closed contract
    if role in ("spec_review", "code_review"):
        dep_cps: dict[str, Any] = {}
        for dep in stage_spec.get("needs", []):
            if virtual_checkpoints and dep in virtual_checkpoints:
                dep_cps[dep] = virtual_checkpoints[dep]
            else:
                cp = load_stage_checkpoint(root_res, task_id, dep)
                if cp is not None:
                    dep_cps[dep] = cp
                elif dep in completed_checkpoints(task):
                    dep_cps[dep] = completed_checkpoints(task)[dep]
        v_rev, r_rev, canon_rev = validate_independent_review(
            root_res,
            task,
            stage_spec,
            primary_sha=primary_sha,
            primary_json=primary_json,
            review_identity=review_identity,
            review_scope=role,
            dependency_checkpoints=dep_cps,
            submitting_actor=actor,
        )
        if v_rev != "pass":
            return v_rev, r_rev, role, None
        verified_rev_scope = role
        verified_rev_id = canon_rev

    # Spec challenge stage
    elif role == "spec_challenge":
        if primary_json is not None:
            has_pred = _non_empty_field(
                primary_json, ("predicates", "invariants", "preconditions", "threat_model")
            )
            has_chal = _non_empty_field(
                primary_json, ("assumptions", "mutants", "controls", "findings", "challenges")
            )
            if not (has_pred and has_chal):
                return "fail", ["spec_challenge_requires_predicates_and_assumptions_or_controls"], None, None
        else:
            secs = _parse_markdown_sections(primary_text)
            if len(secs) < 2:
                return "fail", ["spec_challenge_requires_structured_sections"], None, None

    # Discovery / Scope / Architecture & Plan
    elif role in ("discovery", "scope_plan"):
        if _requires_verification_plan(stage_spec):
            missing_secs = _missing_architecture_plan_sections(primary_text, primary_json)
            if missing_secs:
                codes = ["architecture_plan_missing_required_sections"] + [
                    f"missing_section:{sec['id']}" for sec in missing_secs
                ]
                return "fail", codes, None, None
            plan = _read_verification_plan(primary_text, primary_json)
            if plan is None:
                return (
                    "fail",
                    ["verification_plan_invalid", "verification_plan must be a JSON object"],
                    None,
                    None,
                )
            # Routing retains both assessed and manifest obligations across reclassification.
            result = validate_verification_plan(
                plan, mandatory_obligations=task["route"]["required_evidence"]
            )
            if not result["valid"]:
                return "fail", ["verification_plan_invalid", *result["errors"]], None, None
        else:
            # discovery or scope
            if primary_json is not None:
                has_src = _non_empty_field(
                    primary_json,
                    (
                        "sources",
                        "evidence_refs",
                        "evidence",
                        "files",
                        "inspected",
                        "repro",
                        "baseline",
                        "decisions",
                    ),
                )
                has_scope = _non_empty_field(
                    primary_json,
                    (
                        "scope",
                        "acceptance_criteria",
                        "requirements",
                        "facts",
                        "findings",
                        "constraints",
                        "in_scope",
                        "goal",
                    ),
                )
                if not (has_src and has_scope):
                    return "fail", ["discovery_scope_missing_sources_or_criteria"], None, None
            else:
                secs = _parse_markdown_sections(primary_text)
                non_heading_lines = [
                    ln.strip()
                    for ln in primary_text.splitlines()
                    if ln.strip()
                    and not ln.strip().startswith("#")
                    and not re.fullmatch(r"[-*_`]{2,}", ln.strip())
                ]
                if len(secs) < 2 or len(non_heading_lines) < 2:
                    return "fail", ["discovery_scope_requires_declared_structure"], None, None

        if step == "scope" or stage_id == "lifecycle:scope":
            ok_prov, prov_reasons = check_rule_provenance_gate(root_res, task_id)
            if not ok_prov:
                return "fail", prov_reasons, None, None
            if task.get("risk") in ("high", "critical"):
                spec_gaps = spec_discovery_gaps(primary_text, primary_json)
                if spec_gaps:
                    return "fail", spec_gaps, None, None

    # Implementation stage
    elif role == "implementation":
        changed_files = _changed_product_files(root_res, task)
        is_trivial_docs = task.get("route", {}).get("workflows") == ["trivial-docs"]
        relevant_changes = (
            [f for f in changed_files if Path(f).suffix.lower() in _DOC_EXTS]
            if is_trivial_docs
            else [
                f
                for f in changed_files
                if Path(f).suffix.lower() in _CODE_EXTS
                or f.startswith(("src/", "tests/", "assurance/", "schemas/", "migrations/"))
                or Path(f).name in ("indraloom.toml", "pyproject.toml")
            ]
        )
        if not relevant_changes and not changed_files:
            # Zero-diff path: check non-git modified_files + requirement_test_map OR explicit no_change_rationale + trusted independent review
            has_git = (root_res / ".git").exists()
            has_mod_req_map = False
            if not has_git and primary_json is not None:
                mod_files = primary_json.get("modified_files")
                req_map = primary_json.get("requirement_test_map")
                if (
                    isinstance(mod_files, list)
                    and mod_files
                    and all(isinstance(p, str) and (root_res / p).is_file() for p in mod_files)
                    and isinstance(req_map, (dict, list))
                    and len(req_map) > 0
                ):
                    has_mod_req_map = True

            if not has_mod_req_map:
                no_change_rat = None
                if primary_json and isinstance(primary_json.get("no_change_rationale"), str):
                    no_change_rat = primary_json["no_change_rationale"].strip()
                else:
                    secs = _parse_markdown_sections(primary_text)
                    no_change_rat = secs.get("no_change_rationale")
                if not no_change_rat or len(no_change_rat) < 12:
                    return "fail", ["implementation_requires_code_diff_or_no_change_rationale"], None, None
                v_nc, r_nc, canon_nc = validate_independent_review(
                    root_res,
                    task,
                    stage_spec,
                    primary_sha=primary_sha,
                    primary_json=primary_json,
                    review_identity=review_identity,
                    review_scope="no_change_implementation",
                    submitting_actor=actor,
                )
                if v_nc != "pass":
                    return v_nc, r_nc, "no_change_implementation", None
                verified_rev_scope = "no_change_implementation"
                verified_rev_id = canon_nc
        else:
            # Diff exists; if JSON, validate requirement_test_map if present; if prose, require non-trivial description (>1 line or >20 chars)
            if primary_json is None:
                non_heading_lines = [
                    ln.strip()
                    for ln in primary_text.splitlines()
                    if ln.strip() and not ln.strip().startswith("#")
                ]
                if not non_heading_lines:
                    return "fail", ["implementation_missing_summary"], None, None

    # Delivery / Approval checks
    if stage_spec.get("approval"):
        _, basis_fail = approval_result or approval_basis(task, stage_spec, approve=approve)
        if basis_fail:
            return "fail", [basis_fail], verified_rev_scope, None
        risk = task.get("risk", "low")
        deliv = task.get("route", {}).get("deliverable", "patch_ready")
        if (
            risk in ("high", "critical")
            or deliv == "release_ready"
            or step in ("release", "readiness", "operator_approval")
        ) and trust_level == "proposal":
            return "inconclusive", ["untrusted_approval_proposal_only"], verified_rev_scope, None
        if (
            deliv == "release_ready"
            and step in ("release", "operator_approval")
            and task.get("mode") in ("local-enforce", "team-enforce")
        ):
            if trust_level not in ("signed_external", "trusted_ci", "interactive_user"):
                return "inconclusive", ["insufficient_release_approval_authority"], verified_rev_scope, None

    if role == "delivery" or step in ("release", "readiness"):
        if primary_json is not None:
            if primary_json.get("project_pass_only") and not primary_json.get("release_eligible"):
                return "fail", ["project_pass_cannot_satisfy_release"], verified_rev_scope, None
        else:
            secs = _parse_markdown_sections(primary_text)
            if len(secs) < 2 and len(primary_text.splitlines()) < 2:
                return "fail", ["delivery_requires_structured_signoff"], verified_rev_scope, None

    return "pass", [], verified_rev_scope, verified_rev_id


def validate_stage_quality(
    root: Path,
    task: dict[str, Any],
    stage_spec: dict[str, Any],
    artifact_refs: list[str],
    *,
    review_identity: dict[str, Any] | None = None,
    trust_level: str = "interactive_user",
    approve: bool = False,
    actor: str | None = None,
) -> tuple[str, list[str]]:
    """Validate stage-specific quality & evidence rules per H03/H05 (returns verdict, reason_codes)."""
    verdict, reason_codes, _, _ = _validate_stage_quality_with_review(
        root,
        task,
        stage_spec,
        artifact_refs,
        review_identity=review_identity,
        trust_level=trust_level,
        approve=approve,
        actor=actor,
    )
    return verdict, reason_codes


def _resolve_stage_spec(
    task: dict[str, Any], stage: str, *, workflow: str | None = None
) -> tuple[str, dict[str, Any]]:
    stages = task["route"]["stages"]
    by_id = {st["id"]: st for st in stages}
    if stage in by_id:
        return stage, by_id[stage]
    if workflow:
        pref = f"{workflow}:{stage}"
        if pref in by_id:
            return pref, by_id[pref]
    matches = [
        st
        for st in stages
        if st.get("step") == stage and (workflow is None or st.get("workflow") == workflow)
    ]
    if len(matches) == 1:
        return matches[0]["id"], matches[0]
    raise ValueError(f"Unknown or ambiguous route stage {stage!r} for task {task['task_id']!r}")


def submit_checkpoint(
    root: Path,
    task_id: str,
    *,
    stage: str,
    artifact: str,
    artifacts: list[str] | None = None,
    workflow_name: str | None = None,
    review_identity: dict[str, Any] | None = None,
    approve: bool = False,
    trust_level: str = "interactive_user",
    actor: str = "agent",
    evidence_refs: list[str] | None = None,
    decision_refs: list[str] | None = None,
    request_id: str | None = None,
    expected_revision: int | None = None,
    lease_id: str | None = None,
) -> dict[str, Any]:
    """Validate stage quality/dependencies/decisions, pin role inputs, and persist checkpoint event-first."""
    root_res = Path(root).resolve()
    drift = check_rebind(root_res, task_id)
    if drift["rebind_required"]:
        raise ValueError(
            f"Task context drifted ({', '.join(drift['drifted_fields'])}); explicit rebind required before checkpoint"
        )

    task = load_task(root_res, task_id)
    if expected_revision is None:
        reclass = reclassify_task(root_res, task)
        if reclass["escalated"]:
            task = reclassify_task_session(root_res, task_id)
    if task["status"] in ("cancelled", "completed", "paused"):
        raise ValueError(f"Cannot submit checkpoint for task in state {task['status']!r}")

    stage, stage_spec = _resolve_stage_spec(task, stage, workflow=workflow_name)

    # Check active subagent lease if held on this stage
    active_lease = (task.get("leases") or {}).get(stage)
    if active_lease and active_lease.get("status") == "active":
        exp_dt = datetime.fromisoformat(active_lease["expires_at"])
        if datetime.now(timezone.utc) >= exp_dt:
            raise ValueError(f"Step lease for {stage!r} expired")
        holder = str(active_lease.get("holder") or "")
        if holder and actor != holder and actor not in ("runtime", "human", "user"):
            raise ValueError(f"Stage {stage!r} is leased by {holder!r}, not {actor!r}")
        if lease_id is not None and lease_id != active_lease.get("lease_id", holder):
            raise ValueError(f"Lease mismatch for {stage!r}")
        if stage_spec.get("approval") and actor == holder and trust_level != "signed_external":
            raise ValueError("Subagent lease holder cannot self-approve an approval stage")

    # Check readiness & human decision blockers
    readiness = get_task_readiness(root_res, task_id)
    blocked_ids = {b["stage"]: b for b in readiness["blocked"]}
    if stage in blocked_ids:
        raise ValueError(
            f"Stage {stage!r} is blocked ({blocked_ids[stage]['reason']}: {blocked_ids[stage]['ref']})"
        )
    done_cps = completed_checkpoints(task)
    if stage not in readiness["ready"]:
        unmet_deps = [d for d in stage_spec.get("needs", []) if d not in done_cps]
        raise ValueError(f"Stage {stage!r} is not ready; missing dependencies {unmet_deps}")

    raw_refs: list[str] = []
    if artifact is not None and artifact != "":
        if not isinstance(artifact, str) or not artifact.strip():
            raise ValueError("Empty artifact reference in --artifact is not allowed")
        raw_refs.append(artifact)
    if artifacts is not None:
        for ref in artifacts:
            if not isinstance(ref, str) or not ref.strip():
                raise ValueError("Empty artifact reference in --artifacts is not allowed")
            raw_refs.append(ref)
    if not raw_refs:
        raise ValueError("Missing artifact reference: pass non-empty --artifact or --artifacts")
    all_refs = list(dict.fromkeys(raw_refs))
    primary_artifact = all_refs[0]
    approval_result = None
    if stage_spec.get("approval"):
        approval_result = approval_basis(task, stage_spec, approve=approve)
        if expected_revision is None:
            expected_revision = task["revision"]  # Reject concurrent revocation or context rebind.
    verdict, reason_codes, eff_review_scope, canon_review_id = _validate_stage_quality_with_review(
        root_res,
        task,
        stage_spec,
        all_refs,
        review_identity=review_identity,
        trust_level=trust_level,
        approve=approve,
        actor=actor,
        approval_result=approval_result,
    )
    if verdict != "pass":
        if "open_blocking_review_finding" in reason_codes:
            _record_review_blockers(root_res, task, stage, review_identity, all_refs, actor)
        is_json_art = False
        try:
            _, _, _raw_art, _ = _resolve_artifact_content(root_res, task_id, primary_artifact)
            is_json_art = _try_parse_json(_raw_art) is not None
        except (OSError, ValueError):
            pass
        help_text = format_checkpoint_rejection_help(
            stage,
            reason_codes,
            artifact=primary_artifact,
            task_id=task_id,
            is_json=is_json_art,
        )
        raise ValueError(
            f"Checkpoint rejected for {stage!r} ({verdict}: {', '.join(reason_codes)}){help_text}"
        )
    eff_review_identity = canon_review_id if canon_review_id is not None else review_identity
    basis = approval_result[0] if approval_result else None
    advisories: list[str] = []
    if (stage_spec.get("step") == "scope" or stage == "lifecycle:scope") and task.get("risk") not in (
        "high",
        "critical",
    ):
        _, _, raw_scope, _ = _resolve_artifact_content(root_res, task_id, all_refs[0])
        advisories = [
            f"advisory:{g}"
            for g in spec_discovery_gaps(
                raw_scope.decode("utf-8", errors="replace"), _try_parse_json(raw_scope)
            )
        ]

    art_digests: dict[str, str] = {}
    for ref in all_refs:
        _, sha, _, _ = _resolve_artifact_content(root_res, task_id, ref)
        art_digests[ref] = sha

    dep_digests: dict[str, str] = {}
    dep_cp_digests: dict[str, str] = {}
    dep_cp_records: dict[str, Any] = {}
    for dep in stage_spec.get("needs", []):
        dep_cp = done_cps.get(dep)
        if not dep_cp:
            raise ValueError(f"Missing dependency checkpoint {dep!r}")
        dep_digests[dep] = str(dep_cp["sha256"])
        loaded_dep = load_stage_checkpoint(root_res, task_id, dep)
        if loaded_dep is not None:
            dep_cp_digests[dep] = str(loaded_dep["checkpoint_digest"])
            dep_cp_records[dep] = loaded_dep
        else:
            dep_cp_records[dep] = dep_cp

    compiled_inputs = compile_stage_inputs(
        root_res,
        task,
        stage_spec,
        artifact_refs=all_refs,
        review_identity=eff_review_identity,
        dependency_checkpoints=dep_cp_records,
    )

    cur_ctx = build_verification_context(root_res, base=task.get("base"), task=task["intent"])
    subject_dig = (
        cur_ctx.get("subject_digest") or cur_ctx.get("subject") or core_digest(dict(_inputs(root_res)))
    )
    cp_id = f"cp-{_canon_digest('indraloom.cp_id.v1', {'task_id': task_id, 'stage': stage, 'attempt': task['attempt'], 'sha': art_digests[primary_artifact]})[:16]}"

    dec_refs = list(
        decision_refs
        if decision_refs is not None
        else [d["decision_id"] for d in list_decisions(root_res, task_id) if d.get("validity") == "valid"]
    )
    wf_name = stage_spec["workflow"]
    step_name = stage_spec["step"]
    cp_body: dict[str, Any] = {
        "schema": CHECKPOINT_SCHEMA,
        "checkpoint_id": cp_id,
        "task_id": task_id,
        "stage": stage,
        "stage_role": compiled_inputs["stage_role"],
        "workflow": wf_name,
        "step": step_name,
        "attempt": int(task["attempt"]),
        "actor": actor,
        "submitting_actor": actor,
        "dependency_digests": dep_digests,
        "dependency_checkpoint_digests": dep_cp_digests,
        "rule_version": RULE_VERSION,
        "artifact_refs": all_refs,
        "artifact_digests": art_digests,
        "input_refs": compiled_inputs["input_refs"],
        "input_digests": compiled_inputs["input_digests"],
        "inputs_digest": compiled_inputs["inputs_digest"],
        "decision_refs": dec_refs,
        "review_identity": eff_review_identity,
        "review_scope": eff_review_scope,
        "evidence_refs": list(evidence_refs or ([primary_artifact] if stage_spec.get("verified") else [])),
        "subject_digest": subject_dig,
        "context_digest": cur_ctx["context_digest"],
        "policy_digest": task["policy_digest"],
        "verdict": verdict,
        "reason_codes": reason_codes,
    }
    if basis is not None:
        cp_body["approval_basis"] = basis
    if isinstance(eff_review_identity, dict) and eff_review_identity.get("review_level"):
        cp_body["review_level"] = eff_review_identity["review_level"]
    if advisories:
        cp_body["advisories"] = advisories
    if cp_body["stage_role"] == "verify" and task.get("discovered_state_digest"):
        cp_body["discovered_state_digest"] = task["discovered_state_digest"]
    cp_record = {**cp_body, "checkpoint_digest": _canon_digest(CHECKPOINT_SCHEMA, cp_body)}

    # Event-first persistence: commit checkpoint_recorded to events.jsonl & rebuild projections atomically
    updated = record_task_checkpoint(
        root_res,
        task_id,
        stage=stage,
        checkpoint_id=cp_id,
        artifact=primary_artifact,
        sha256=art_digests[primary_artifact],
        actor=actor,
        expected_revision=(
            task["revision"]
            if expected_revision is None and request_id is None and _stage_role(stage_spec) == "verify"
            else expected_revision
        ),
        request_id=request_id,
        checkpoint_record=cp_record,
    )

    # Sync underlying task-scoped workflow DAG step after event is safely committed
    prev = workflow_preview(root_res, wf_name, task_id=task_id)
    if prev["status"] == "not_started":
        prev = run_workflow(root_res, "start", wf_name, task_id=task_id)
    if step_name in prev["ready"]:
        step_meta = next((s for s in prev["steps"] if s["id"] == step_name), None)
        wf_approve = bool(step_meta["approval"]) if step_meta else approve
        run_workflow(
            root_res,
            "complete",
            wf_name,
            step=step_name,
            artifact=primary_artifact,
            approve=wf_approve,
            task_id=task_id,
        )

    post_reclass = reclassify_task(root_res, updated)
    if post_reclass["escalated"]:
        updated = reclassify_task_session(root_res, task_id)
    if _stage_role(stage_spec) == "verify":
        _mark_discovered_invariants_reverified(
            root_res, task_id, primary_artifact, art_digests[primary_artifact]
        )
    return {"checkpoint": cp_record, "task": updated}


def load_discovered_invariants(root: Path, task_id: str) -> dict[str, Any] | None:
    """Load task-scoped discovered invariants and merged verification plan if present."""
    return _load_discovered_invariants_state(Path(root).resolve(), task_id)


def _mark_discovered_invariants_reverified(
    root_res: Path, task_id: str, report_ref: str, expected_sha256: str
) -> None:
    tdir = _task_dir(root_res, task_id, create=False)
    try:
        _, sha256, raw, _ = _resolve_artifact_content(root_res, task_id, report_ref)
    except (OSError, ValueError):
        return
    if sha256 != expected_sha256:
        return
    report = _try_parse_json(raw) or {}
    binding = (report.get("plan") or {}).get("discovered_invariants") or {}
    run_id = report.get("run")
    if not isinstance(binding, dict) or not isinstance(run_id, str) or not run_id:
        return
    with locked_dir(tdir):
        cur = _load_discovered_invariants_state(root_res, task_id)
        if (
            cur is None
            or run_id in cur["stale_before_run_ids"]
            or binding.get("plan_digest") != cur["plan_digest"]
            or binding.get("state_digest") != _discovered_invariants_digest(cur)
        ):
            return
        cur["pending_reverification"] = False
        cur["last_verified_run_id"] = run_id
        cur["last_verified_at_utc"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        atomic_write_json(tdir / "discovered_invariants.json", cur)


def _synthesize_plan_entry_for_invariant(invariant: dict[str, Any], inv_id: str) -> dict[str, Any]:
    req_id = str(invariant.get("requirement_id") or invariant.get("derived_from") or f"REQ-{inv_id}").strip()
    risk = str(invariant.get("risk") or "high").strip().lower()
    if risk not in ("low", "medium", "high", "critical"):
        risk = "high"
    methods = invariant.get("required_methods") or invariant.get("methods") or ["property", "negative"]
    if isinstance(methods, str):
        methods = [m.strip() for m in methods.split("+") if m.strip()]
    oracle = str(
        invariant.get("independent_oracle")
        or invariant.get("oracle")
        or f"Independent assertion verifying {invariant.get('claim') or invariant.get('predicate') or inv_id}"
    ).strip()
    ob_ids = list(
        invariant.get("obligation_ids")
        or ([invariant["obligation_id"]] if invariant.get("obligation_id") else [f"OBL-INV-{inv_id}"])
    )
    return {
        "requirement_id": req_id,
        "invariant_id": inv_id,
        "risk": risk,
        "disposition": str(invariant.get("disposition") or "required"),
        "required_methods": list(methods),
        "supplemental_methods": list(invariant.get("supplemental_methods") or []),
        "independent_oracle": oracle,
        "tool_spec": dict(
            invariant.get("tool_spec")
            or {
                "tool": "pytest+hypothesis",
                "fixture": "isolated task fixture",
                "data": "generated edge and boundary inputs",
                "seed": 17,
                "bounds": {"max_steps": 12},
            }
        ),
        "positive_controls": list(
            invariant.get("positive_controls") or [f"valid execution satisfies {inv_id}"]
        ),
        "negative_controls": list(
            invariant.get("negative_controls") or [f"mutated/violating case falsifies {inv_id}"]
        ),
        "artifact_kind": str(invariant.get("artifact_kind") or "typed_runner_json"),
        "exit_criteria": str(
            invariant.get("exit_criteria")
            or f"0 violations of {inv_id} with positive/negative controls passing"
        ),
        "obligation_ids": ob_ids,
    }


def _assert_additive_discovered_plan(old_plan: dict[str, Any], new_plan: dict[str, Any], inv_id: str) -> None:
    old_entries = old_plan.get("entries") or []
    new_entries = new_plan.get("entries") or []
    by_binding = {(e.get("requirement_id"), e.get("invariant_id")): e for e in new_entries}
    append_only_fields = {
        "required_methods",
        "supplemental_methods",
        "obligation_ids",
        "positive_controls",
        "negative_controls",
        "depends_on",
        "needs",
    }
    for previous in old_entries:
        binding = (previous.get("requirement_id"), previous.get("invariant_id"))
        current = by_binding.get(binding)
        if current is None:
            raise ValueError(f"Invariant registration cannot remove plan binding {binding!r}")
        if previous.get("invariant_id") != inv_id and current != previous:
            raise ValueError(f"Invariant registration cannot change unrelated plan binding {binding!r}")
        previous_deps = previous.get("depends_on", previous.get("needs", [])) or []
        current_deps = current.get("depends_on", current.get("needs", [])) or []
        if any(dep not in current_deps for dep in previous_deps):
            raise ValueError(f"Invariant registration cannot remove dependencies from {binding!r}")
        for field in previous.keys() | current.keys():
            if current.get(field) == previous.get(field):
                continue
            if field in append_only_fields and isinstance(current.get(field), list):
                if all(item in current[field] for item in (previous.get(field) or [])):
                    continue
            if field == "disposition" and current.get(field, "required") == previous.get(field, "required"):
                continue
            raise ValueError(f"Invariant registration cannot change or remove {field!r} from {binding!r}")

    for field, value in old_plan.items():
        if field == "entries" or new_plan.get(field) == value:
            continue
        proposed = new_plan.get(field)
        if field == "custom_methods" and isinstance(value, dict) and isinstance(proposed, dict):
            if all(k in proposed and proposed[k] == method for k, method in value.items()):
                continue
        raise ValueError(f"Invariant registration cannot change or remove plan field {field!r}")


def register_discovered_invariant(
    root: Path,
    task_id: str,
    invariant: dict[str, Any],
    *,
    plan_entry: dict[str, Any] | None = None,
    verification_plan: dict[str, Any] | None = None,
    actor: str = "agent",
    reason: str = "",
    affected_stages: list[str] | None = None,
) -> dict[str, Any]:
    """Register a newly discovered invariant (including post-verify), merge plan, and invalidate affected closure.

    Preserves unaffected discovery stages while invalidating verify and downstream stages
    until re-verified, preventing premature completion.
    """
    if not isinstance(invariant, dict):
        raise ValueError("invariant must be a JSON object")
    raw_id = invariant.get("id") or invariant.get("invariant_id")
    if not isinstance(raw_id, str) or not raw_id.strip():
        raise ValueError("invariant must declare nonblank 'id' or 'invariant_id'")
    inv_id = raw_id.strip()
    alias_id = invariant.get("invariant_id", inv_id)
    if not isinstance(alias_id, str) or alias_id.strip() != inv_id:
        raise ValueError("invariant id and invariant_id must match")
    raw_claim = (
        invariant.get("claim")
        or invariant.get("predicate")
        or invariant.get("description")
        or invariant.get("rule")
    )
    if not isinstance(raw_claim, str) or not raw_claim.strip():
        raise ValueError("invariant must declare nonblank 'claim', 'predicate', 'rule', or 'description'")
    claim_text = raw_claim.strip()

    root_res = Path(root).resolve()
    tdir = _task_dir(root_res, task_id, create=False)
    with locked_dir(tdir):
        cur_task = load_task(root_res, task_id)
        if cur_task["status"] == "cancelled":
            raise ValueError(f"Cannot register discovered invariant on cancelled task {task_id!r}")
        existing = _load_discovered_invariants_state(root_res, task_id) or {
            "schema": "indraloom.discovered_invariants/v1",
            "task_id": task_id,
            "invariants": [],
            "verification_plan": None,
            "stale_before_run_ids": [],
            "pending_reverification": False,
        }

        stale_runs = list(existing.get("stale_before_run_ids") or [])
        last_ver = cur_task.get("last_verification")
        for run in cur_task.get("verification_runs", []):
            run_id = run.get("run_id")
            if isinstance(run_id, str) and run_id and run_id not in stale_runs:
                stale_runs.append(run_id)

        stages_by_id = {st["id"]: st for st in cur_task.get("route", {}).get("stages", [])}
        stage_states = cur_task.get("stage_states") or {}
        for sid, info in stage_states.items():
            if isinstance(info, dict) and info.get("status") == "completed":
                st_spec = stages_by_id.get(sid, {"id": sid})
                if _stage_role(st_spec) == "verify" and info.get("artifact"):
                    try:
                        _, _, raw_rep, _ = _resolve_artifact_content(root_res, task_id, str(info["artifact"]))
                        rep_obj = _try_parse_json(raw_rep)
                        if (
                            isinstance(rep_obj, dict)
                            and isinstance(rep_obj.get("run"), str)
                            and rep_obj["run"]
                        ):
                            if rep_obj["run"] not in stale_runs:
                                stale_runs.append(rep_obj["run"])
                    except (OSError, ValueError):
                        pass

        old_plan = existing.get("verification_plan")
        if old_plan is None:
            for sid, info in stage_states.items():
                st_spec = stages_by_id.get(sid, {"id": sid})
                if (
                    isinstance(info, dict)
                    and info.get("status") == "completed"
                    and _requires_verification_plan(st_spec)
                    and info.get("artifact")
                ):
                    try:
                        _, _, raw_p, _ = _resolve_artifact_content(root_res, task_id, str(info["artifact"]))
                        txt_p = raw_p.decode("utf-8", errors="replace")
                        old_plan = _read_verification_plan(txt_p, _try_parse_json(raw_p))
                        if old_plan is not None:
                            break
                    except (OSError, ValueError):
                        pass

        for previous in existing["invariants"]:
            if previous["id"] != inv_id:
                continue
            if previous["claim"] != claim_text:
                raise ValueError(f"Invariant {inv_id!r} is already bound to a different claim")
            for field in ("severity", "risk"):
                if field in previous and invariant.get(field, previous[field]) != previous[field]:
                    raise ValueError(f"Cannot rewrite {field} for registered invariant {inv_id!r}")
            invariant = {**previous, **invariant}

        if plan_entry is not None and not isinstance(plan_entry, dict):
            raise ValueError("plan_entry must be a JSON object")
        if verification_plan is not None and (
            not isinstance(verification_plan, dict) or not isinstance(verification_plan.get("entries"), list)
        ):
            raise ValueError("verification_plan must be a JSON object with entries")
        new_plan = json.loads(
            json.dumps(
                verification_plan
                if verification_plan is not None
                else old_plan
                or {
                    "schema": VERIFICATION_PLAN_SCHEMA,
                    "stage": "pre_code",
                    "entries": [],
                },
                allow_nan=False,
            )
        )
        entries = new_plan.get("entries")
        if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
            raise ValueError("Verification plan entries must be JSON objects")
        bindings = [e for e in entries if e.get("invariant_id") == inv_id]
        if plan_entry is None and verification_plan is None and len(bindings) == 1:
            entry = bindings[0]
            for key, aliases in (
                ("required_methods", ("required_methods", "methods")),
                ("obligation_ids", ("obligation_ids", "obligation_id")),
            ):
                values = next((invariant[alias] for alias in aliases if alias in invariant), None)
                if isinstance(values, str):
                    values = values.split("+") if key == "required_methods" else [values]
                if values is not None:
                    if not isinstance(values, list) or not all(
                        isinstance(v, str) and v.strip() for v in values
                    ):
                        raise ValueError(f"{key} must contain nonblank strings")
                    entry[key] = list(dict.fromkeys([*(entry.get(key) or []), *(v.strip() for v in values)]))
        if plan_entry is not None or not bindings:
            new_entry = (
                dict(plan_entry)
                if plan_entry is not None
                else _synthesize_plan_entry_for_invariant(invariant, inv_id)
            )
            if new_entry.setdefault("invariant_id", inv_id) != inv_id:
                raise ValueError("plan_entry invariant_id must match the registered invariant")
            for idx, previous in enumerate(entries):
                if previous.get("invariant_id") == inv_id and previous.get("requirement_id") == new_entry.get(
                    "requirement_id"
                ):
                    entries[idx] = new_entry
                    break
            else:
                entries.append(new_entry)

        failed_claims = list(existing.get("failed_claims") or [])
        if isinstance(last_ver, dict) and last_ver.get("task_id") == task_id:
            for f_obl in (last_ver.get("assurance") or {}).get("failed_obligations") or []:
                if f_obl not in failed_claims:
                    failed_claims.append(f_obl)
        plan_val = validate_verification_plan(new_plan)
        if not plan_val["valid"]:
            raise ValueError(f"Merged verification_plan invalid: {'; '.join(plan_val['errors'])}")
        if old_plan is not None:
            _assert_additive_discovered_plan(old_plan, new_plan, inv_id)
        _validate_discovered_bindings(new_plan, {inv_id, *(row["id"] for row in existing["invariants"])})
        plan_diff = diff_verification_plans(old_plan, new_plan, failed_claims=failed_claims or None)
        if not plan_diff["allowed"]:
            raise ValueError(f"Plan update rejected: {'; '.join(plan_diff['errors'])}")

        merged_invs: list[dict[str, Any]] = []
        updated_existing = False
        inv_record = {
            **invariant,
            "id": inv_id,
            "claim": claim_text,
            "discovered_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "actor": actor,
        }
        for prev in existing.get("invariants") or []:
            if isinstance(prev, dict) and (prev.get("id") == inv_id or prev.get("invariant_id") == inv_id):
                merged_invs.append(inv_record)
                updated_existing = True
            elif isinstance(prev, dict):
                merged_invs.append(prev)
        if not updated_existing:
            merged_invs.append(inv_record)

        if (
            updated_existing
            and new_plan == old_plan
            and invariant in existing["invariants"]
            and not affected_stages
            and not invariant.get("requires_code_rereview")
        ):
            return {
                "schema": "indraloom.discovered_invariant_registration/v1",
                "task_id": task_id,
                "invariant_id": inv_id,
                "invariant": next(row for row in existing["invariants"] if row["id"] == inv_id),
                "plan_merged": True,
                "verification_plan": old_plan,
                "plan_digest": existing["plan_digest"],
                "plan_diff": plan_diff,
                "invalidated_stages": [],
                "preserved_stages": list(completed_checkpoints(cur_task)),
                "discovered_invariants_count": len(merged_invs),
                "requires_reverification": existing["pending_reverification"],
                "task": cur_task,
            }

        completed_or_stale = {
            sid
            for sid, info in stage_states.items()
            if isinstance(info, dict) and info.get("status") in ("completed", "stale")
        }
        discovery_stages = {sid for sid, st in stages_by_id.items() if _stage_role(st) == "discovery"}
        seeds = {
            sid
            for sid in completed_or_stale
            if _stage_role(stages_by_id.get(sid, {"id": sid})) in ("verify", "delivery")
        }
        seeds.update(
            s for s in (affected_stages or []) if s in completed_or_stale and s not in discovery_stages
        )
        if invariant.get("requires_code_rereview") or not seeds:
            seeds.update(
                sid
                for sid in completed_or_stale
                if _stage_role(stages_by_id.get(sid, {"id": sid})) == "code_review"
            )

        affected_closure = (
            [
                s
                for s in _downstream_of(cur_task, seeds)
                if s in completed_or_stale and s not in discovery_stages
            ]
            if seeds
            else []
        )
        preserved_ids = [
            s["id"]
            for s in cur_task.get("route", {}).get("stages", [])
            if s["id"] in completed_or_stale and s["id"] not in affected_closure
        ]

        state_obj = {
            "schema": "indraloom.discovered_invariants/v1",
            "task_id": task_id,
            "invariants": merged_invs,
            "verification_plan": new_plan,
            "plan_digest": plan_val["plan_digest"],
            "stale_before_run_ids": stale_runs,
            "failed_claims": failed_claims,
            "pending_reverification": True,
            "updated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        state_path = tdir / "discovered_invariants.json"
        state_digest = _discovered_invariants_digest(state_obj)
        atomic_write_json(state_path, state_obj)
        try:
            updated_task, _, _ = _append_event_unlocked(
                tdir,
                task_id=task_id,
                event_type="invariant_discovered",
                actor=actor,
                authority="agent",
                payload={
                    "invariant_id": inv_id,
                    "claim": claim_text,
                    "plan_digest": plan_val["plan_digest"],
                    "state_digest": state_digest,
                    "invalidated_stages": affected_closure,
                    "preserved_stages": preserved_ids,
                },
                reason=reason or f"Registered discovered invariant {inv_id!r}; requires re-verification",
                expected_revision=cur_task["revision"],
            )
        except (OSError, ValueError):
            # The event append may have committed before rebuilding projections failed.
            if load_task(root_res, task_id)["revision"] == cur_task["revision"]:
                if existing["verification_plan"] is None:
                    state_path.unlink(missing_ok=True)
                else:
                    atomic_write_json(state_path, existing)
            raise

    return {
        "schema": "indraloom.discovered_invariant_registration/v1",
        "task_id": task_id,
        "invariant_id": inv_id,
        "invariant": inv_record,
        "plan_merged": True,
        "verification_plan": new_plan,
        "plan_digest": plan_val["plan_digest"],
        "plan_diff": plan_diff,
        "invalidated_stages": affected_closure,
        "preserved_stages": preserved_ids,
        "discovered_invariants_count": len(merged_invs),
        "requires_reverification": True,
        "task": updated_task,
    }


def _batch_failure_diagnostics(
    stage_id: str,
    orig_idx: int,
    reason_codes: list[str],
    *,
    artifact_ref: str = "",
) -> list[dict[str, Any]]:
    diags: list[dict[str, Any]] = []
    for rc in reason_codes:
        if rc == "verification_plan_invalid":
            diags.append(
                {
                    "reason_code": rc,
                    "field_path": f"stages[{orig_idx}].artifact.verification_plan",
                    "expected": "valid verification_plan matching VERIFICATION_PLAN_SCHEMA",
                    "observed": artifact_ref or stage_id,
                }
            )
        elif rc.startswith("missing_section:") or rc == "architecture_plan_missing_required_sections":
            sec = rc.split(":", 1)[1] if ":" in rc else "required_sections"
            diags.append(
                {
                    "reason_code": rc,
                    "field_path": f"stages[{orig_idx}].artifact.{sec}",
                    "expected": f"non-empty section {sec!r}",
                    "observed": "missing",
                }
            )
        elif rc in (
            "stage_requires_approval",
            "stage_requires_user_approval_or_delegation",
            "delegation_unverified",
        ):
            diags.append(
                {
                    "reason_code": rc,
                    "field_path": f"stages[{orig_idx}].approve",
                    "expected": "verified user approval or active delegation covering stage",
                    "observed": rc,
                }
            )
        elif "review" in rc or "reviewer" in rc or "author" in rc:
            diags.append(
                {
                    "reason_code": rc,
                    "field_path": f"stages[{orig_idx}].review_identity",
                    "expected": "valid independent review record with findings and non-author reviewer",
                    "observed": rc,
                }
            )
        elif "verify" in rc or "report" in rc or "subject_changed" in rc or "discovered_invariant" in rc:
            diags.append(
                {
                    "reason_code": rc,
                    "field_path": f"stages[{orig_idx}].artifact",
                    "expected": "fresh full-run passing report.json bound to task_id",
                    "observed": artifact_ref or rc,
                }
            )
        else:
            diags.append(
                {
                    "reason_code": rc,
                    "field_path": f"stages[{orig_idx}]",
                    "expected": "valid stage artifact and satisfied quality/authority gates",
                    "observed": rc,
                }
            )
    return diags


def submit_checkpoints_batch(
    root: Path,
    task_id: str,
    stages: list[dict[str, Any]],
    *,
    actor: str = "agent",
    review_identity: dict[str, Any] | None = None,
    trust_level: str = "interactive_user",
    allow_partial: bool = False,
    workflow_name: str | None = None,
) -> dict[str, Any]:
    """Validate and submit a batch of ready/sequential stage checkpoints atomically (unless allow_partial=True)."""
    root_res = Path(root).resolve()

    def _fail_batch(
        failing_stage: str | None,
        failing_idx: int | None,
        verdict: str,
        reasons: list[str],
        diags: list[dict[str, Any]],
        *,
        committed: list[dict[str, Any]] | None = None,
        task_snap: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        comm_list = committed or []
        return {
            "schema": "indraloom.checkpoint_batch/v1",
            "status": "partial"
            if (allow_partial and comm_list)
            else ("inconclusive" if verdict == "inconclusive" else "fail"),
            "ok": False,
            "task_id": task_id,
            "submitted_count": len(stages) if isinstance(stages, list) else 0,
            "committed_count": len(comm_list),
            "checkpoints": comm_list,
            "failed_stage": failing_stage,
            "failing_stage": failing_stage,
            "failing_index": failing_idx,
            "verdict": verdict,
            "reasons": reasons,
            "diagnostics": diags,
            "task": task_snap,
        }

    if not isinstance(stages, list) or not stages:
        return _fail_batch(
            None,
            None,
            "fail",
            ["empty_checkpoint_batch"],
            [
                {
                    "reason_code": "empty_checkpoint_batch",
                    "field_path": "stages",
                    "expected": "non-empty list of stage dicts",
                    "observed": stages,
                }
            ],
        )

    drift = check_rebind(root_res, task_id)
    if drift["rebind_required"]:
        return _fail_batch(
            None,
            None,
            "fail",
            ["rebind_required"],
            [
                {
                    "reason_code": "rebind_required",
                    "field_path": "task",
                    "expected": "rebound context",
                    "observed": drift["drifted_fields"],
                }
            ],
        )

    task = load_task(root_res, task_id)
    reclass = reclassify_task(root_res, task)
    if reclass["escalated"]:
        task = reclassify_task_session(root_res, task_id)
    if task["status"] in ("cancelled", "completed", "paused"):
        return _fail_batch(
            None,
            None,
            "fail",
            [f"invalid_task_state:{task['status']}"],
            [
                {
                    "reason_code": "invalid_task_state",
                    "field_path": "task.status",
                    "expected": "active or planned task",
                    "observed": task["status"],
                }
            ],
            task_snap=task,
        )

    resolved_items: list[tuple[int, dict[str, Any], str, dict[str, Any]]] = []
    seen_stages: set[str] = set()
    for orig_idx, item in enumerate(stages):
        if not isinstance(item, dict):
            return _fail_batch(
                None,
                orig_idx,
                "fail",
                ["invalid_batch_item"],
                [
                    {
                        "reason_code": "invalid_batch_item",
                        "field_path": f"stages[{orig_idx}]",
                        "expected": "dict",
                        "observed": type(item).__name__,
                    }
                ],
                task_snap=task,
            )
        raw_stage = str(item.get("stage") or item.get("step") or "").strip()
        item_wf = item.get("workflow_name") or item.get("workflow") or workflow_name
        if not raw_stage:
            return _fail_batch(
                None,
                orig_idx,
                "fail",
                ["missing_stage_identifier"],
                [
                    {
                        "reason_code": "missing_stage_identifier",
                        "field_path": f"stages[{orig_idx}].stage",
                        "expected": "nonblank stage ID",
                        "observed": raw_stage,
                    }
                ],
                task_snap=task,
            )
        try:
            stage_id, stage_spec = _resolve_stage_spec(task, raw_stage, workflow=item_wf)
        except ValueError as exc:
            return _fail_batch(
                raw_stage,
                orig_idx,
                "fail",
                ["unknown_or_ambiguous_stage"],
                [
                    {
                        "reason_code": "unknown_or_ambiguous_stage",
                        "field_path": f"stages[{orig_idx}].stage",
                        "expected": "valid stage in task route",
                        "observed": str(exc),
                    }
                ],
                task_snap=task,
            )
        if stage_id in seen_stages:
            return _fail_batch(
                stage_id,
                orig_idx,
                "fail",
                ["duplicate_stage_in_batch"],
                [
                    {
                        "reason_code": "duplicate_stage_in_batch",
                        "field_path": f"stages[{orig_idx}].stage",
                        "expected": "unique stage per batch",
                        "observed": stage_id,
                    }
                ],
                task_snap=task,
            )
        seen_stages.add(stage_id)
        resolved_items.append((orig_idx, item, stage_id, stage_spec))

    batch_by_sid = {sid: entry for entry in resolved_items for sid in (entry[2],)}
    batch_graph = {
        sid: [dep for dep in spec.get("needs", []) if dep in batch_by_sid]
        for _, _, sid, spec in resolved_items
    }
    try:
        ordered_sids = list(TopologicalSorter(batch_graph).static_order())
    except CycleError as exc:
        return _fail_batch(
            None,
            None,
            "fail",
            ["cyclic_batch_dependencies"],
            [
                {
                    "reason_code": "cyclic_batch_dependencies",
                    "field_path": "stages",
                    "expected": "acyclic dependency order",
                    "observed": str(exc),
                }
            ],
            task_snap=task,
        )

    ordered_items = [batch_by_sid[sid] for sid in ordered_sids]

    virtual_task = json.loads(json.dumps(task))
    virtual_cp_records: dict[str, dict[str, Any]] = {}
    prepared_commits: list[dict[str, Any]] = []
    pending_failure: tuple[str, int, str, list[str], list[dict[str, Any]]] | None = None

    for orig_idx, item, stage_id, stage_spec in ordered_items:
        item_actor = str(item.get("actor") or actor or "agent")
        item_tl = str(item.get("trust_level") or trust_level or "interactive_user")
        item_approve = bool(item.get("approve", False))
        item_req_id = item.get("request_id")

        item_rev: dict[str, Any] | None = item.get("review_identity") or item.get("review_approval")
        if item_rev is None and isinstance(review_identity, dict):
            if stage_id in review_identity and isinstance(review_identity[stage_id], dict):
                item_rev = review_identity[stage_id]
            else:
                item_rev = review_identity

        active_lease = (virtual_task.get("leases") or {}).get(stage_id)
        if active_lease and active_lease.get("status") == "active":
            exp_dt = datetime.fromisoformat(active_lease["expires_at"])
            holder = str(active_lease.get("holder") or "")
            if datetime.now(timezone.utc) >= exp_dt:
                pending_failure = (
                    stage_id,
                    orig_idx,
                    "fail",
                    ["step_lease_expired"],
                    [
                        {
                            "reason_code": "step_lease_expired",
                            "field_path": f"stages[{orig_idx}].stage",
                            "expected": "unexpired lease",
                            "observed": active_lease["expires_at"],
                        }
                    ],
                )
                break
            if holder and item_actor != holder and item_actor not in ("runtime", "human", "user"):
                pending_failure = (
                    stage_id,
                    orig_idx,
                    "fail",
                    ["step_leased_by_other_actor"],
                    [
                        {
                            "reason_code": "step_leased_by_other_actor",
                            "field_path": f"stages[{orig_idx}].actor",
                            "expected": holder,
                            "observed": item_actor,
                        }
                    ],
                )
                break
            if stage_spec.get("approval") and item_actor == holder and item_tl != "signed_external":
                pending_failure = (
                    stage_id,
                    orig_idx,
                    "fail",
                    ["lease_holder_cannot_self_approve"],
                    [
                        {
                            "reason_code": "lease_holder_cannot_self_approve",
                            "field_path": f"stages[{orig_idx}].approve",
                            "expected": "independent or signed approval",
                            "observed": item_actor,
                        }
                    ],
                )
                break

        blocked_match = next(
            (b for b in virtual_task.get("blocked_nodes", []) if b.get("stage") == stage_id),
            None,
        )
        if blocked_match is not None:
            pending_failure = (
                stage_id,
                orig_idx,
                "fail",
                ["stage_blocked_by_decision"],
                [
                    {
                        "reason_code": "stage_blocked_by_decision",
                        "field_path": f"stages[{orig_idx}].stage",
                        "expected": "unblocked stage",
                        "observed": blocked_match,
                    }
                ],
            )
            break

        v_done_cps = completed_checkpoints(virtual_task)
        v_stale = set(virtual_task.get("stale_checkpoints") or [])
        unmet_deps = [d for d in stage_spec.get("needs", []) if d not in v_done_cps or d in v_stale]
        if unmet_deps:
            pending_failure = (
                stage_id,
                orig_idx,
                "fail",
                ["missing_dependency"],
                [
                    {
                        "reason_code": "missing_dependency",
                        "field_path": f"stages[{orig_idx}].stage",
                        "expected": f"completed dependencies {stage_spec.get('needs', [])}",
                        "observed": {"missing_or_stale": unmet_deps},
                    }
                ],
            )
            break

        raw_refs: list[str] = []
        art = item.get("artifact")
        arts = item.get("artifacts")
        if art is not None and art != "":
            if not isinstance(art, str) or not art.strip():
                pending_failure = (
                    stage_id,
                    orig_idx,
                    "fail",
                    ["invalid_artifact_ref"],
                    [
                        {
                            "reason_code": "invalid_artifact_ref",
                            "field_path": f"stages[{orig_idx}].artifact",
                            "expected": "nonblank path or store:// ref",
                            "observed": art,
                        }
                    ],
                )
                break
            raw_refs.append(art)
        if arts is not None:
            if not isinstance(arts, list) or not all(isinstance(r, str) and r.strip() for r in arts):
                pending_failure = (
                    stage_id,
                    orig_idx,
                    "fail",
                    ["invalid_artifact_ref"],
                    [
                        {
                            "reason_code": "invalid_artifact_ref",
                            "field_path": f"stages[{orig_idx}].artifacts",
                            "expected": "list of nonblank refs",
                            "observed": arts,
                        }
                    ],
                )
                break
            raw_refs.extend(arts)
        if not raw_refs:
            pending_failure = (
                stage_id,
                orig_idx,
                "fail",
                ["missing_artifact"],
                [
                    {
                        "reason_code": "missing_artifact",
                        "field_path": f"stages[{orig_idx}].artifact",
                        "expected": "non-empty artifact or artifacts",
                        "observed": None,
                    }
                ],
            )
            break
        all_refs = list(dict.fromkeys(raw_refs))
        primary_artifact = all_refs[0]

        approval_result = None
        if stage_spec.get("approval"):
            approval_result = approval_basis(virtual_task, stage_spec, approve=item_approve)

        try:
            verdict, reason_codes, eff_review_scope, canon_review_id = _validate_stage_quality_with_review(
                root_res,
                virtual_task,
                stage_spec,
                all_refs,
                review_identity=item_rev,
                trust_level=item_tl,
                approve=item_approve,
                actor=item_actor,
                approval_result=approval_result,
                virtual_checkpoints=virtual_cp_records,
            )
        except (OSError, ValueError) as exc:
            pending_failure = (
                stage_id,
                orig_idx,
                "fail",
                ["artifact_resolution_error"],
                [
                    {
                        "reason_code": "artifact_resolution_error",
                        "field_path": f"stages[{orig_idx}].artifact",
                        "expected": "valid project file or bound store:// ref",
                        "observed": str(exc),
                    }
                ],
            )
            break

        if verdict != "pass":
            diags = _batch_failure_diagnostics(
                stage_id, orig_idx, reason_codes, artifact_ref=primary_artifact
            )
            pending_failure = (stage_id, orig_idx, verdict, reason_codes, diags)
            break

        eff_rev_identity = canon_review_id if canon_review_id is not None else item_rev
        basis = approval_result[0] if approval_result else None

        art_digests: dict[str, str] = {}
        for ref in all_refs:
            _, sha, _, _ = _resolve_artifact_content(root_res, task_id, ref)
            art_digests[ref] = sha

        dep_digests: dict[str, str] = {}
        dep_cp_digests: dict[str, str] = {}
        dep_cp_records: dict[str, Any] = {}
        for dep in stage_spec.get("needs", []):
            dep_cp = v_done_cps[dep]
            dep_digests[dep] = str(dep_cp["sha256"])
            loaded_dep = virtual_cp_records.get(dep) or load_stage_checkpoint(root_res, task_id, dep)
            if loaded_dep is not None:
                dep_cp_digests[dep] = str(loaded_dep["checkpoint_digest"])
                dep_cp_records[dep] = loaded_dep
            else:
                dep_cp_records[dep] = dep_cp

        compiled_inputs = compile_stage_inputs(
            root_res,
            virtual_task,
            stage_spec,
            artifact_refs=all_refs,
            review_identity=eff_rev_identity,
            dependency_checkpoints=dep_cp_records,
        )
        cur_ctx = build_verification_context(
            root_res, base=virtual_task.get("base"), task=virtual_task["intent"]
        )
        subject_dig = (
            cur_ctx.get("subject_digest") or cur_ctx.get("subject") or core_digest(dict(_inputs(root_res)))
        )
        cp_id = f"cp-{_canon_digest('indraloom.cp_id.v1', {'task_id': task_id, 'stage': stage_id, 'attempt': virtual_task['attempt'], 'sha': art_digests[primary_artifact]})[:16]}"
        dec_refs = list(
            item.get("decision_refs")
            if item.get("decision_refs") is not None
            else [d["decision_id"] for d in list_decisions(root_res, task_id) if d.get("validity") == "valid"]
        )
        wf_name = stage_spec["workflow"]
        step_name = stage_spec["step"]
        cp_body: dict[str, Any] = {
            "schema": CHECKPOINT_SCHEMA,
            "checkpoint_id": cp_id,
            "task_id": task_id,
            "stage": stage_id,
            "stage_role": compiled_inputs["stage_role"],
            "workflow": wf_name,
            "step": step_name,
            "attempt": int(virtual_task["attempt"]),
            "actor": item_actor,
            "submitting_actor": item_actor,
            "dependency_digests": dep_digests,
            "dependency_checkpoint_digests": dep_cp_digests,
            "rule_version": RULE_VERSION,
            "artifact_refs": all_refs,
            "artifact_digests": art_digests,
            "input_refs": compiled_inputs["input_refs"],
            "input_digests": compiled_inputs["input_digests"],
            "inputs_digest": compiled_inputs["inputs_digest"],
            "decision_refs": dec_refs,
            "review_identity": eff_rev_identity,
            "review_scope": eff_review_scope,
            "evidence_refs": list(
                item.get("evidence_refs") or ([primary_artifact] if stage_spec.get("verified") else [])
            ),
            "subject_digest": subject_dig,
            "context_digest": cur_ctx["context_digest"],
            "policy_digest": virtual_task["policy_digest"],
            "verdict": verdict,
            "reason_codes": reason_codes,
        }
        if basis is not None:
            cp_body["approval_basis"] = basis
        if isinstance(eff_rev_identity, dict) and eff_rev_identity.get("review_level"):
            cp_body["review_level"] = eff_rev_identity["review_level"]
        if cp_body["stage_role"] == "verify" and virtual_task.get("discovered_state_digest"):
            cp_body["discovered_state_digest"] = virtual_task["discovered_state_digest"]
        cp_record = {**cp_body, "checkpoint_digest": _canon_digest(CHECKPOINT_SCHEMA, cp_body)}

        v_states = dict(virtual_task.get("stage_states") or {})
        v_states[stage_id] = {
            "status": "completed",
            "checkpoint_id": cp_id,
            "artifact": primary_artifact,
            "sha256": art_digests[primary_artifact],
        }
        virtual_task["stage_states"] = v_states
        virtual_task["stale_checkpoints"] = [
            s for s in virtual_task.get("stale_checkpoints", []) if s != stage_id
        ]
        virtual_cp_records[stage_id] = cp_record

        prepared_commits.append(
            {
                "stage_id": stage_id,
                "stage_spec": stage_spec,
                "cp_id": cp_id,
                "cp_record": cp_record,
                "primary_artifact": primary_artifact,
                "sha256": art_digests[primary_artifact],
                "actor": item_actor,
                "approve": item_approve,
                "request_id": item_req_id,
            }
        )

    if pending_failure is not None and not allow_partial:
        f_stage, f_idx, f_verdict, f_reasons, f_diags = pending_failure
        return _fail_batch(f_stage, f_idx, f_verdict, f_reasons, f_diags, committed=[], task_snap=task)

    committed_records: list[dict[str, Any]] = []
    updated = task
    verify_in_batch = any(_stage_role(entry["stage_spec"]) == "verify" for entry in prepared_commits)
    for entry in prepared_commits:
        stage_id = entry["stage_id"]
        stage_spec = entry["stage_spec"]
        cp_record = entry["cp_record"]
        primary_artifact = entry["primary_artifact"]
        updated = record_task_checkpoint(
            root_res,
            task_id,
            stage=stage_id,
            checkpoint_id=entry["cp_id"],
            artifact=primary_artifact,
            sha256=entry["sha256"],
            actor=entry["actor"],
            expected_revision=updated["revision"]
            if verify_in_batch and entry["request_id"] is None
            else None,
            request_id=entry["request_id"],
            checkpoint_record=cp_record,
        )
        wf_name = stage_spec["workflow"]
        step_name = stage_spec["step"]
        prev = workflow_preview(root_res, wf_name, task_id=task_id)
        if prev["status"] == "not_started":
            prev = run_workflow(root_res, "start", wf_name, task_id=task_id)
        if step_name in prev["ready"]:
            step_meta = next((s for s in prev["steps"] if s["id"] == step_name), None)
            wf_approve = bool(step_meta["approval"]) if step_meta else entry["approve"]
            run_workflow(
                root_res,
                "complete",
                wf_name,
                step=step_name,
                artifact=primary_artifact,
                approve=wf_approve,
                task_id=task_id,
            )
        if _stage_role(stage_spec) == "verify":
            _mark_discovered_invariants_reverified(root_res, task_id, primary_artifact, entry["sha256"])
        committed_records.append(cp_record)

    post_reclass = reclassify_task(root_res, updated)
    if post_reclass["escalated"]:
        updated = reclassify_task_session(root_res, task_id)

    if pending_failure is not None:
        f_stage, f_idx, f_verdict, f_reasons, f_diags = pending_failure
        return _fail_batch(
            f_stage,
            f_idx,
            f_verdict,
            f_reasons,
            f_diags,
            committed=committed_records,
            task_snap=updated,
        )

    return {
        "schema": "indraloom.checkpoint_batch/v1",
        "status": "pass",
        "ok": True,
        "task_id": task_id,
        "submitted_count": len(stages),
        "committed_count": len(committed_records),
        "checkpoints": committed_records,
        "failed_stage": None,
        "failing_stage": None,
        "failing_index": None,
        "verdict": "pass",
        "reasons": [],
        "diagnostics": [],
        "task": updated,
    }


def _record_review_blockers(
    root_res: Path,
    task: dict[str, Any],
    stage: str,
    review_identity: dict[str, Any] | None,
    artifact_refs: list[str],
    actor: str,
) -> None:
    """Persist open blocking review findings so they surface as repair work items, not a human wait."""
    primary_json: dict[str, Any] | None = None
    try:
        _, _, raw, _ = _resolve_artifact_content(root_res, task["task_id"], artifact_refs[0])
        primary_json = _try_parse_json(raw)
    except (OSError, ValueError):
        pass
    findings = _open_blocking_findings(review_identity, primary_json)
    reviewers = [r["id"] for r in _extract_reviewers(review_identity or {})]
    append_task_event(
        root_res,
        task["task_id"],
        event_type="review_findings_blocked",
        actor=actor,
        authority="agent",
        payload={"stage": stage, "findings": findings, "reviewers": reviewers},
        reason=f"Review of {stage!r} has {len(findings)} open blocking finding(s)",
    )


def load_stage_checkpoint(root: Path, task_id: str, stage: str) -> dict[str, Any] | None:
    tdir = _task_dir(Path(root).resolve(), task_id, create=False)
    p = tdir / "checkpoints" / f"{_safe_stage_filename(stage)}.json"
    if not p.is_file() or p.is_symlink():
        return None
    obj = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(obj, dict) or obj.get("schema") != CHECKPOINT_SCHEMA:
        return None
    return obj


def _downstream_of(task: dict[str, Any], seeds: set[str]) -> list[str]:
    stages = task["route"]["stages"]
    bad = set(seeds)
    changed = True
    while changed:
        changed = False
        for st in stages:
            if st["id"] not in bad and any(d in bad for d in st.get("needs", [])):
                bad.add(st["id"])
                changed = True
    return [st["id"] for st in stages if st["id"] in bad]


def check_checkpoints_freshness(
    root: Path,
    task_id: str,
    *,
    persist_invalidation: bool = False,
) -> dict[str, Any]:
    """Re-verify DAG acyclicity, dependencies, decisions, and role-pinned input digests."""
    root_res = Path(root).resolve()
    task = load_task(root_res, task_id)
    stages = list(task.get("route", {}).get("stages", []))
    by_id = {st["id"]: st for st in stages}
    task_cps = completed_checkpoints(task)
    stage_states = task.get("stage_states") or {}
    prior_stale_set = {
        sid for sid, info in stage_states.items() if isinstance(info, dict) and info.get("status") == "stale"
    } | set(task.get("stale_checkpoints") or [])
    checked_cps = {
        sid: info
        for sid, info in stage_states.items()
        if isinstance(info, dict)
        and info.get("status") in ("completed", "stale")
        and info.get("checkpoint_id")
    }
    stale_reasons: dict[str, str] = {}
    valid: list[str] = []
    valid_cp_records: dict[str, Any] = {}

    # 1. Verify DAG acyclicity & detect unknown dependency refs
    graph: dict[str, list[str]] = {st["id"]: list(st.get("needs", [])) for st in stages}
    bad_def_nodes: set[str] = set()
    for sid, deps in graph.items():
        missing_defs = [d for d in deps if d not in graph]
        if missing_defs:
            bad_def_nodes.add(sid)
            if sid in checked_cps:
                stale_reasons[sid] = f"missing_dependency_definition:{','.join(missing_defs)}"

    dag_valid = True
    clean_graph = {sid: [d for d in deps if d in graph] for sid, deps in graph.items()}
    try:
        topo_order = list(TopologicalSorter(clean_graph).static_order())
    except CycleError:
        dag_valid = False
        # Compute acyclic prefix via Kahn's algorithm; remaining nodes are cyclic or blocked by cycle
        in_deg = {sid: len(deps) for sid, deps in clean_graph.items()}
        dependents: dict[str, list[str]] = {sid: [] for sid in clean_graph}
        for sid, deps in clean_graph.items():
            for d in deps:
                dependents[d].append(sid)
        ready_q = [sid for sid, deg in in_deg.items() if deg == 0]
        acyclic_prefix: list[str] = []
        while ready_q:
            node = ready_q.pop(0)
            acyclic_prefix.append(node)
            for nxt in dependents[node]:
                in_deg[nxt] -= 1
                if in_deg[nxt] == 0:
                    ready_q.append(nxt)
        cycle_or_blocked = [st["id"] for st in stages if st["id"] not in acyclic_prefix]
        for sid in cycle_or_blocked:
            if sid in checked_cps:
                stale_reasons[sid] = "dag_cycle_detected"
        topo_order = acyclic_prefix

    # Pre-load decisions & questions for decision_refs and expiry checks
    decisions_by_id = {d["decision_id"]: d for d in list_decisions(root_res, task_id)}
    questions_all = list_questions(root_res, task_id, include_closed=True)
    open_or_expired_blocking = [
        q
        for q in questions_all
        if q.get("severity") in ("blocking", "critical")
        and q.get("status") in ("open", "expired", "declined")
    ]

    for sid in topo_order:
        if sid not in checked_cps or sid in stale_reasons:
            continue
        st = by_id[sid]
        cp_rec = load_stage_checkpoint(root_res, task_id, sid)
        entry = checked_cps[sid]
        role = _stage_role(st)

        # Missing or stale upstream dependencies
        unmet = [dep for dep in st.get("needs", []) if dep not in task_cps]
        if unmet:
            stale_reasons[sid] = f"missing_dependency:{','.join(unmet)}"
            continue
        if any(dep in stale_reasons or dep not in valid for dep in st.get("needs", [])):
            stale_reasons[sid] = "upstream_dependency_invalidated"
            continue

        if _requires_verification_plan(st) and "verification_plan" not in (
            (cp_rec or {}).get("input_digests") or {}
        ):
            stale_reasons[sid] = "verification_plan_not_pinned"
            continue

        if cp_rec is None:
            if role in ("spec_review", "code_review"):
                stale_reasons[sid] = "missing_checkpoint_record_for_review"
                continue
            try:
                _, sha, raw_leg, _ = _resolve_artifact_content(root_res, task_id, entry["artifact"])
                if sha != entry["sha256"]:
                    stale_reasons[sid] = "artifact_digest_changed"
                    continue
                if role == "implementation":
                    leg_json = _try_parse_json(raw_leg)
                    if not _changed_product_files(root_res, task):
                        has_mod_map = bool(
                            not (root_res / ".git").exists()
                            and isinstance(leg_json, dict)
                            and isinstance(leg_json.get("modified_files"), list)
                            and leg_json.get("modified_files")
                            and isinstance(leg_json.get("requirement_test_map"), (dict, list))
                            and len(leg_json["requirement_test_map"]) > 0
                        )
                        if not has_mod_map:
                            stale_reasons[sid] = "missing_checkpoint_record_for_no_change_review"
                            continue
                if role == "verify":
                    require_pass(root_res, entry["artifact"], task_id=task_id)
                if sid in prior_stale_set:
                    stale_reasons[sid] = "previously_invalidated"
                    continue
                valid.append(sid)
                valid_cp_records[sid] = entry
            except (OSError, ValueError) as exc:
                stale_reasons[sid] = f"artifact_or_verify_stale:{exc}"
            continue

        bad_reason: str | None = None
        # Integrity check of checkpoint record digest
        cp_body = {k: v for k, v in cp_rec.items() if k != "checkpoint_digest"}
        if cp_rec.get("checkpoint_digest") != _canon_digest(CHECKPOINT_SCHEMA, cp_body):
            bad_reason = "checkpoint_digest_mismatch"
        elif cp_rec.get("task_id") != task_id or int(cp_rec.get("attempt", 0)) != int(task.get("attempt", 1)):
            bad_reason = "checkpoint_task_or_attempt_mismatch"

        # Check artifact digests
        if bad_reason is None:
            for aref, exp_sha in (cp_rec.get("artifact_digests") or {}).items():
                try:
                    _, actual_sha, _, _ = _resolve_artifact_content(root_res, task_id, aref)
                    if actual_sha != exp_sha:
                        bad_reason = "artifact_digest_changed"
                        break
                except (OSError, ValueError) as exc:
                    bad_reason = f"missing_artifact:{exc}"
                    break

        # Check dependency artifact digests AND dependency checkpoint_digests
        if bad_reason is None:
            for dep, exp_dep_sha in (cp_rec.get("dependency_digests") or {}).items():
                if dep not in task_cps or task_cps[dep].get("sha256") != exp_dep_sha:
                    bad_reason = "dependency_digest_changed"
                    break
        if bad_reason is None:
            for dep, exp_cp_dig in (cp_rec.get("dependency_checkpoint_digests") or {}).items():
                dep_cp = valid_cp_records.get(dep)
                if not isinstance(dep_cp, dict) or dep_cp.get("checkpoint_digest") != exp_cp_dig:
                    bad_reason = "dependency_checkpoint_digest_changed"
                    break

        # Check decision_refs validity + blocking question expiry/decline
        if bad_reason is None:
            for dref in cp_rec.get("decision_refs") or []:
                dec_obj = decisions_by_id.get(dref)
                if dec_obj is None or dec_obj.get("validity") != "valid":
                    bad_reason = f"decision_invalidated:{dref}:{(dec_obj or {}).get('validity', 'missing')}"
                    break
        if bad_reason is None:
            for q in open_or_expired_blocking:
                for bnode in q.get("blocked_nodes") or []:
                    if bnode == sid or (":" in sid and sid.split(":", 1)[1] == bnode):
                        bad_reason = f"blocking_question_{q.get('status')}:{q['question_id']}"
                        break
                if bad_reason is not None:
                    break

        # Role-specific verification & input digest pinning
        if bad_reason is None and role == "verify":
            try:
                require_pass(root_res, cp_rec["artifact_refs"][0], task_id=task_id)
            except ValueError as exc:
                bad_reason = f"verification_stale:{exc}"

        # Unified trusted independent review re-validation (restoration, freshness, completion, audit)
        if bad_reason is None:
            eff_rev_scope: str | None = None
            if role in ("spec_review", "code_review"):
                eff_rev_scope = role
            elif role == "implementation":
                if cp_rec.get("review_scope") == "no_change_implementation":
                    eff_rev_scope = "no_change_implementation"
                elif not _changed_product_files(root_res, task):
                    art_refs_nc = cp_rec.get("artifact_refs") or []
                    if art_refs_nc:
                        try:
                            _, _, raw_nc, _ = _resolve_artifact_content(root_res, task_id, art_refs_nc[0])
                            json_nc = _try_parse_json(raw_nc)
                            has_mod_map = bool(
                                not (root_res / ".git").exists()
                                and isinstance(json_nc, dict)
                                and isinstance(json_nc.get("modified_files"), list)
                                and json_nc.get("modified_files")
                                and isinstance(json_nc.get("requirement_test_map"), (dict, list))
                                and len(json_nc["requirement_test_map"]) > 0
                            )
                            if not has_mod_map:
                                eff_rev_scope = "no_change_implementation"
                        except (OSError, ValueError):
                            eff_rev_scope = "no_change_implementation"
            if eff_rev_scope is not None:
                art_refs_rev = cp_rec.get("artifact_refs") or []
                if not art_refs_rev:
                    bad_reason = "missing_review_artifact_ref"
                else:
                    try:
                        _, rev_art_sha, rev_art_raw, _ = _resolve_artifact_content(
                            root_res, task_id, art_refs_rev[0]
                        )
                        rev_art_json = _try_parse_json(rev_art_raw)
                        v_rev, r_rev, _ = validate_independent_review(
                            root_res,
                            task,
                            st,
                            primary_sha=rev_art_sha,
                            primary_json=rev_art_json,
                            review_identity=cp_rec.get("review_identity"),
                            review_scope=eff_rev_scope,
                            dependency_checkpoints=valid_cp_records,
                            submitting_actor=cp_rec.get("submitting_actor") or cp_rec.get("actor"),
                        )
                        if v_rev != "pass":
                            bad_reason = f"independent_review_invalid:{','.join(r_rev)}"
                    except (OSError, ValueError) as exc:
                        bad_reason = f"independent_review_error:{exc}"

        if bad_reason is None:
            pinned_inputs = cp_rec.get("input_digests")
            if isinstance(pinned_inputs, dict):
                cur_compiled = compile_stage_inputs(
                    root_res,
                    task,
                    st,
                    artifact_refs=cp_rec.get("artifact_refs"),
                    review_identity=cp_rec.get("review_identity"),
                    dependency_checkpoints=valid_cp_records,
                )
                cur_digs = cur_compiled["input_digests"]
                for iref, exp_dig in pinned_inputs.items():
                    if cur_digs.get(iref) != exp_dig:
                        bad_reason = f"role_input_changed:{role}:{iref}"
                        break
            elif role in ("code_review", "verify"):
                # Legacy fallback without input_digests
                cur_subject = core_digest(dict(_inputs(root_res)))
                rev_id = cp_rec.get("review_identity") or {}
                if rev_id.get("subject_digest") and rev_id["subject_digest"] != cur_subject:
                    bad_reason = "code_changed_after_review"
                elif cp_rec.get("subject_digest") and cp_rec["subject_digest"] != cur_subject:
                    bad_reason = "source_subject_changed_after_review"

        if bad_reason is None and sid in prior_stale_set:
            bad_reason = "previously_invalidated"

        if bad_reason is not None:
            stale_reasons[sid] = bad_reason
        else:
            valid.append(sid)
            valid_cp_records[sid] = cp_rec

    stale_closure = _downstream_of(task, set(stale_reasons)) if stale_reasons else []
    if stale_reasons and persist_invalidation:
        invalidate_task_checkpoints(
            root_res,
            task_id,
            stages=stale_closure,
            reason="; ".join(f"{k}:{v}" for k, v in sorted(stale_reasons.items())),
        )

    staleness_report = _build_staleness_report(task, stale_reasons, stale_closure)
    return {
        "task_id": task_id,
        "dag_valid": dag_valid,
        "valid_checkpoints": valid,
        "stale_checkpoints": stale_reasons,
        "stale_closure": stale_closure,
        "staleness_report": staleness_report,
    }


def _build_staleness_report(
    task: dict[str, Any],
    stale_reasons: dict[str, str],
    stale_closure: list[str],
) -> dict[str, Any]:
    """Group stale checkpoints by root cause and compute topological parallel recovery waves (CP01)."""
    stages = list(task.get("route", {}).get("stages", []))
    by_id = {st["id"]: st for st in stages if isinstance(st, dict) and st.get("id")}
    stage_order = [st["id"] for st in stages if isinstance(st, dict) and st.get("id")]
    order_idx = {sid: idx for idx, sid in enumerate(stage_order)}

    stale_all = set(stale_reasons)
    if not stale_all:
        return {
            "root_causes": [],
            "affected_by_root": {},
            "minimal_recovery_order": [],
            "parallel_ready_groups": [],
        }

    root_causes: list[dict[str, str]] = []
    affected_by_root: dict[str, list[str]] = {}
    for sid, why in sorted(stale_reasons.items(), key=lambda kv: order_idx.get(kv[0], 10**6)):
        deps_in_stale = any(str(d) in stale_reasons for d in (by_id.get(sid, {}).get("needs") or []))
        is_cascade = (
            why == "upstream_dependency_invalidated"
            or why.startswith("missing_dependency:")
            or (why == "previously_invalidated" and deps_in_stale)
        )
        if is_cascade:
            continue
        reason_kind = why.split(":", 1)[0]
        root_causes.append({"stage": sid, "reason": why, "kind": reason_kind})
        closure_for_root = [s for s in _downstream_of(task, {sid}) if s in stale_all]
        affected_by_root[sid] = sorted(
            set(closure_for_root) | {sid},
            key=lambda s: (order_idx.get(s, 10**6), s),
        )

    if not root_causes:
        for sid, why in sorted(stale_reasons.items(), key=lambda kv: order_idx.get(kv[0], 10**6)):
            root_causes.append({"stage": sid, "reason": why, "kind": why.split(":", 1)[0]})
            affected_by_root[sid] = [sid]

    # Compute topological waves over stale_all respecting stage needs
    in_deps: dict[str, set[str]] = {}
    rev_deps: dict[str, list[str]] = {sid: [] for sid in stale_all}
    for sid in stale_all:
        deps = {str(d) for d in (by_id.get(sid, {}).get("needs") or []) if str(d) in stale_all}
        in_deps[sid] = deps
        for d in deps:
            rev_deps.setdefault(d, []).append(sid)

    minimal_recovery_order: list[str] = []
    parallel_ready_groups: list[list[str]] = []
    remaining = set(stale_all)
    while remaining:
        wave = sorted(
            [sid for sid in remaining if not (in_deps.get(sid, set()) & remaining)],
            key=lambda s: (order_idx.get(s, 10**6), s),
        )
        if not wave:
            # Cycle safeguard: flush remaining in canonical order
            wave = sorted(remaining, key=lambda s: (order_idx.get(s, 10**6), s))
        parallel_ready_groups.append(wave)
        minimal_recovery_order.extend(wave)
        remaining -= set(wave)

    return {
        "root_causes": root_causes,
        "affected_by_root": affected_by_root,
        "minimal_recovery_order": minimal_recovery_order,
        "parallel_ready_groups": parallel_ready_groups,
    }


def _has_project_file_artifacts(task: dict[str, Any], root: Path) -> bool:
    for cp in completed_checkpoints(task).values():
        art = cp.get("artifact", "")
        if art and not is_store_ref(art):
            return True
    return False
