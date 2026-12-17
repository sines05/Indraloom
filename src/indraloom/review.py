"""Automatic non-blocking read-only independent review orchestration and findings management.

Implements Section 7 (P0) of the verification hardening plan:
- Automatic non-blocking read-only independent review without requiring a human reviewer.
- Read-only reviewer roles split by domain: spec, data_money, concurrency, auth, ux, oracle_formal.
- Strict separation between spec_review and code_review.
- Structured findings bound to exact diff_sha256 and subject_digest with counterexample/repro.
- Honest review_basis tracking: self_review NEVER satisfies an independent_review obligation.
- Respects valid [review] config and authorized waivers; never silently turns review 'off'.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import json
from pathlib import Path
import re
from typing import Any, Callable

from .checkpoints import (
    _compute_target_diff_sha256,
    _resolve_trusted_authors,
    _spec_review_targets,
    _stage_role,
)
from .config import REVIEW_MODES, review_settings
from .contracts import canon_digest, normalize_review_policy
from .core import _inputs, digest as core_digest, require_pass, resolve_report_path
from .governance import verify_record_signature
from .storage import atomic_write_json, locked_dir
from .tasks import _task_dir, load_task

REVIEW_PLAN_SCHEMA = "indraloom.review_plan/v1"
REVIEW_RECORD_SCHEMA = "indraloom.review_record/v1"
REVIEW_FINDING_SCHEMA = "indraloom.review_finding/v1"
FINDINGS_STORE_SCHEMA = "indraloom.review_findings_store/v1"

REVIEW_SCOPES: tuple[str, ...] = ("spec_review", "code_review")
REVIEW_DOMAINS: tuple[str, ...] = (
    "spec",
    "data_money",
    "concurrency",
    "auth",
    "ux",
    "oracle_formal",
)
REVIEW_PERSPECTIVES: tuple[str, ...] = ("spec", "domain", "verification", "product")
REVIEW_DOMAIN_PERSPECTIVES: dict[str, str] = {
    "spec": "spec",
    "oracle_formal": "verification",
    "ux": "product",
    "data_money": "domain",
    "concurrency": "domain",
    "auth": "domain",
}
REVIEW_SEVERITIES: tuple[str, ...] = ("critical", "high", "medium", "low")
BLOCKING_REVIEW_SEVERITIES = frozenset({"critical", "high"})
REVIEW_FINDING_STATUSES: tuple[str, ...] = ("open", "resolved", "waived", "reopened")
REVIEW_BASES: tuple[str, ...] = (
    "independent_agent_review",
    "independent_human_review",
    "self_review",
    "waived",
)
_AUTHORIZED_WAIVER_AUTHORITIES = frozenset({"human_user", "maintainer", "security_owner", "release_owner"})
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

_DOMAIN_PROFILES: dict[str, dict[str, Any]] = {
    "spec": {
        "title": "Specification & Invariant Reviewer",
        "focus": (
            "Challenge specification completeness, ambiguities, cross-flow interactions, "
            "acceptance criteria, and undocumented assumptions; produce concrete counterexamples."
        ),
        "keywords": (
            "spec",
            "requirement",
            "contract",
            "policy",
            "invariant",
            "plan",
            "architecture",
            "brief",
        ),
        "file_patterns": (".md", "spec", "plan", "contract", "manifest", "schema"),
    },
    "data_money": {
        "title": "Data Integrity & Financial/Ledger Reviewer",
        "focus": (
            "Search for ledger conservation violations, negative escrow/balances, rounding/FX drift, "
            "double-spend/double-refund, partial refund errors, and persistence corruption with repro."
        ),
        "keywords": (
            "money",
            "payment",
            "refund",
            "ledger",
            "escrow",
            "wallet",
            "payout",
            "balance",
            "currency",
            "fx",
            "commission",
            "voucher",
            "deposit",
            "fee",
            "auction",
            "bid",
            "order",
            "dispute",
            "db",
            "sql",
            "migration",
            "schema",
            "ky quy",
            "chi tra",
            "vi",
        ),
        "file_patterns": (
            "ledger",
            "payment",
            "refund",
            "escrow",
            "wallet",
            "money",
            "billing",
            "db",
            "sql",
            "schema",
            "migration",
        ),
    },
    "concurrency": {
        "title": "Concurrency, Ordering & Recovery Reviewer",
        "focus": (
            "Search for race conditions, TOCTOU, missing idempotency keys, lock ordering bugs, "
            "duplicate retries, partial failure without rollback, and crash/recovery inconsistencies."
        ),
        "keywords": (
            "concurrent",
            "concurrency",
            "race",
            "lock",
            "mutex",
            "async",
            "parallel",
            "retry",
            "idempoten",
            "transaction",
            "atomic",
            "queue",
            "worker",
            "bid",
            "auction",
            "crash",
            "recovery",
            "lease",
        ),
        "file_patterns": (
            "lock",
            "queue",
            "worker",
            "async",
            "retry",
            "transaction",
            "concurrency",
            "race",
            "lease",
        ),
    },
    "auth": {
        "title": "Auth, Ownership & Access-Control Reviewer",
        "focus": (
            "Search for authorization bypasses across role x ownership x state matrices, "
            "cross-tenant access, privilege escalation, frozen-account bypass, and spoofed actors."
        ),
        "keywords": (
            "auth",
            "permission",
            "role",
            "rbac",
            "acl",
            "owner",
            "tenant",
            "admin",
            "token",
            "session",
            "login",
            "frozen",
            "security",
            "privilege",
            "delegation",
            "approval",
            "waiver",
            "quyen",
        ),
        "file_patterns": (
            "auth",
            "rbac",
            "acl",
            "permission",
            "security",
            "session",
            "token",
            "login",
            "admin",
            "policy",
        ),
    },
    "ux": {
        "title": "UX, Journey & Accessibility Reviewer",
        "focus": (
            "Search for broken user journeys, unhandled error states, misleading UI state transitions, "
            "rejected-action feedback gaps, responsive/mobile breakages, and accessibility regressions."
        ),
        "keywords": (
            "ui",
            "ux",
            "frontend",
            "browser",
            "page",
            "view",
            "component",
            "form",
            "modal",
            "journey",
            "accessibility",
            "a11y",
            "mobile",
            "responsive",
            "css",
            "html",
            "playwright",
        ),
        "file_patterns": (
            ".tsx",
            ".jsx",
            ".vue",
            ".svelte",
            ".css",
            ".html",
            "frontend",
            "ui/",
            "pages/",
            "components/",
        ),
    },
    "oracle_formal": {
        "title": "Oracle Independence & Formal Verification Reviewer",
        "focus": (
            "Challenge test oracles for circularity (reusing implementation under test), verify negative controls, "
            "mutation/property coverage, and formal model assumptions/bounds/model-to-code correspondence."
        ),
        "keywords": (
            "test",
            "verify",
            "oracle",
            "property",
            "mutation",
            "formal",
            "tlc",
            "tla",
            "z3",
            "smt",
            "lean",
            "proof",
            "model",
            "invariant",
            "negative control",
        ),
        "file_patterns": (
            "test",
            "spec",
            ".tla",
            ".lean",
            "formal",
            "property",
            "mutation",
            "verify",
            "oracle",
            "assurance",
        ),
    },
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _reviews_dir(root_res: Path, task_id: str, *, create: bool = False) -> Path:
    tdir = _task_dir(root_res, task_id, create=False)
    if not (tdir / "events.jsonl").is_file():
        raise ValueError(f"Unknown task: {task_id!r}")
    rdir = tdir / "reviews"
    if create:
        rdir.mkdir(parents=True, exist_ok=True)
    return rdir


def _validate_waiver(waiver: dict[str, Any] | None, binding: dict[str, Any]) -> dict[str, Any] | None:
    if waiver is None:
        return None
    if not isinstance(waiver, dict):
        raise ValueError("Waiver must be a mapping")
    reason = str(waiver.get("reason") or "").strip()
    authority = str(waiver.get("authority") or "").strip()
    approved_by = str(waiver.get("approved_by") or waiver.get("actor") or "").strip()
    if not reason:
        raise ValueError("Authorized waiver requires a non-empty reason")
    if authority not in _AUTHORIZED_WAIVER_AUTHORITIES:
        raise ValueError(
            f"Unauthorized waiver authority {authority!r}; expected one of {sorted(_AUTHORIZED_WAIVER_AUTHORITIES)}"
        )
    if not approved_by or approved_by.lower() in ("agent", "coding-agent", "llm", "bot", "self", "auto"):
        raise ValueError("Waiver cannot be self-approved by an agent")
    payload = {
        "schema": "indraloom.review_waiver/v1",
        **binding,
        "reason": reason,
        "authority": authority,
        "approved_by": approved_by,
    }
    if not waiver.get("signature"):
        raise ValueError("Waiver requires verified authority channel: signed review waiver")
    verify_record_signature(payload, waiver["signature"], key_env="INDRALOOM_REVIEW_WAIVER_KEY")
    return {
        "waiver_id": str(
            waiver.get("waiver_id") or f"waiver-{canon_digest('indraloom.waiver/v1', waiver)[:12]}"
        ),
        "reason": reason,
        "authority": authority,
        "approved_by": approved_by,
        "channel_verified": True,
        "payload": payload,
        "signature": waiver["signature"],
        "release_eligible": False,
        "recorded_at": str(waiver.get("recorded_at") or _utc_now()),
    }


def local_auto_review(root: Path, task: dict[str, Any], mode: str) -> bool:
    """Only local patch reviews may disclose a missing runner instead of claiming independence."""
    from .decisions import conversational_allowed
    from .storage import active_enforcement_mode

    route = task["route"]
    return (
        mode == "auto"
        and route.get("policy_mode") == "local-enforce"
        and task.get("mode") == "local-enforce"
        and conversational_allowed(task)
        and active_enforcement_mode(root) != "team-enforce"
        and route.get("review_policy", {}).get("min_reviewers", 1) <= 1
    )


def resolve_review_config(
    root: Path,
    *,
    requested_mode: str | None = None,
    waiver: dict[str, Any] | None = None,
    binding: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Resolve effective review configuration; NEVER allows silently turning review 'off'."""
    root_res = Path(root).resolve()
    cfg = review_settings(root_res)
    cfg_mode = str(cfg.get("mode") or "auto")
    cfg_reason = cfg.get("reason")
    validated_waiver = _validate_waiver(waiver, binding or {"root": str(root_res)})

    if requested_mode is not None:
        if requested_mode not in REVIEW_MODES:
            raise ValueError(f"Invalid requested review mode: {requested_mode!r}")
        if cfg_mode == "required" and requested_mode in ("auto", "off"):
            raise ValueError("cannot_weaken_required_review_config")
        if requested_mode == "off":
            if cfg_mode != "off" and validated_waiver is None:
                raise ValueError(
                    "cannot_disable_review_without_authorized_waiver: "
                    "review cannot be silently turned 'off' without explicit [review] config or authorized waiver"
                )
            eff_mode = "off"
        elif cfg_mode == "human" and requested_mode in ("auto", "required") and validated_waiver is None:
            # Never silently weaken human-required review config to auto without authorized waiver.
            raise ValueError("cannot_weaken_human_review_config_without_authorized_waiver")
        else:
            eff_mode = requested_mode
    else:
        eff_mode = cfg_mode

    waived = eff_mode == "off" or validated_waiver is not None
    return {
        "mode": eff_mode,
        "config_mode": cfg_mode,
        "reason": (validated_waiver["reason"] if validated_waiver else cfg_reason),
        "waived": waived,
        "waiver": validated_waiver,
        "requires_human_reviewer": eff_mode == "human",
        "automatic_default": eff_mode == "auto",
        "non_blocking": True,
        "release_eligible": not waived,
    }


def compute_review_binding(
    root: Path,
    task_id: str,
    *,
    review_scope: str = "code_review",
    spec_ref: str | None = None,
    task: dict[str, Any] | None = None,
) -> dict[str, str]:
    """Compute canonical live subject_digest and diff_sha256 binding for a review scope."""
    if review_scope not in REVIEW_SCOPES:
        raise ValueError(f"Unsupported review_scope {review_scope!r}; expected {REVIEW_SCOPES}")
    root_res = Path(root).resolve()
    task_obj = task if task is not None else load_task(root_res, task_id)
    stages = list((task_obj.get("route") or {}).get("stages") or [])

    if review_scope == "spec_review":
        spec_stage = next(
            (st for st in stages if _stage_role(st) == "spec_review"), {"id": "spec_review", "needs": []}
        )
        spec_subj, allowed_spec = _spec_review_targets(
            root_res,
            task_obj,
            spec_stage,
            rev_meta={"spec_ref": spec_ref} if spec_ref else None,
        )
        diff_dig = next(iter(sorted(allowed_spec)))
        return {
            "review_scope": "spec_review",
            "subject_digest": spec_subj,
            "diff_sha256": diff_dig,
            "target_digest": diff_dig,
        }

    cur_subject = core_digest(dict(_inputs(root_res)))
    cur_diff = _compute_target_diff_sha256(root_res, task_obj)
    return {
        "review_scope": "code_review",
        "subject_digest": cur_subject,
        "diff_sha256": cur_diff,
        "target_digest": cur_diff,
    }


def select_review_domains(
    task: dict[str, Any],
    *,
    review_scope: str = "code_review",
    changed_files: list[str] | None = None,
    explicit_domains: list[str] | None = None,
) -> list[str]:
    """Select read-only reviewer domains based on review_scope, task risk/intent, and changed files."""
    if review_scope not in REVIEW_SCOPES:
        raise ValueError(f"Unsupported review_scope {review_scope!r}; expected {REVIEW_SCOPES}")
    if explicit_domains is not None:
        cleaned: list[str] = []
        for dom in explicit_domains:
            d = str(dom).strip().lower()
            if d not in REVIEW_DOMAINS:
                raise ValueError(f"Unknown review domain {dom!r}; expected one of {REVIEW_DOMAINS}")
            if d not in cleaned:
                cleaned.append(d)
        if not cleaned:
            raise ValueError("At least one review domain must be selected")
        return cleaned

    intent_low = str(task.get("intent") or "").lower()
    risk = str(task.get("risk") or "medium").lower()
    files_low = [str(f).lower() for f in (changed_files or [])]

    selected: list[str] = []

    def _add(dom: str) -> None:
        if dom not in selected:
            selected.append(dom)

    if review_scope == "spec_review":
        _add("spec")
        _add("oracle_formal")
    else:
        _add("spec")
        _add("oracle_formal")

    for dom in ("data_money", "concurrency", "auth", "ux"):
        prof = _DOMAIN_PROFILES[dom]
        kw_hit = any(kw in intent_low for kw in prof["keywords"])
        file_hit = any(any(pat in fp for pat in prof["file_patterns"]) for fp in files_low)
        if kw_hit or file_hit:
            _add(dom)

    if risk in ("high", "critical"):
        # High/critical tasks always check auth + data/concurrency signals if none matched yet.
        for dom in ("data_money", "concurrency", "auth"):
            if dom not in selected and (
                dom in intent_low or any(kw in intent_low for kw in _DOMAIN_PROFILES[dom]["keywords"])
            ):
                _add(dom)

    return selected


def select_review_perspectives(
    task: dict[str, Any],
    *,
    review_scope: str = "code_review",
    changed_files: list[str] | None = None,
    explicit_perspectives: list[str] | None = None,
) -> list[str]:
    """Select independent review perspective lenses without rigid domain hardcoding."""
    if explicit_perspectives is not None:
        cleaned: list[str] = []
        for raw_p in explicit_perspectives:
            p = str(raw_p or "").strip().lower()
            if p not in REVIEW_PERSPECTIVES:
                raise ValueError(f"Unsupported review perspective {raw_p!r}; expected {REVIEW_PERSPECTIVES}")
            if p not in cleaned:
                cleaned.append(p)
        if not cleaned:
            raise ValueError("At least one review perspective must be selected")
        return cleaned

    selected: list[str] = ["spec", "verification", "domain"]
    intent_low = str(task.get("intent") or "").lower()
    files_low = [str(f).lower() for f in (changed_files or [])]
    if (
        review_scope == "spec_review"
        or any(k in intent_low for k in ("ui", "ux", "page", "screen", "workflow", "product", "user"))
        or any(pat in fp for fp in files_low for pat in (".html", ".tsx", ".jsx", ".css", "ui", "view"))
    ):
        selected.append("product")
    return selected


def compute_finding_fingerprint(
    *,
    review_scope: str,
    domain: str,
    perspective: str,
    summary: str,
    location: str | None = None,
) -> str:
    """Compute a stable cross-diff finding fingerprint (excluding commit diff_sha256 & subject_digest)."""
    norm_summary = re.sub(r"\s+", " ", str(summary or "").strip().lower())
    norm_loc = re.sub(r"\s+", " ", str(location or "").strip().lower())
    return (
        "RFP-"
        + canon_digest(
            REVIEW_FINDING_SCHEMA,
            {
                "review_scope": str(review_scope or "code_review").strip().lower(),
                "domain": str(domain or "").strip().lower(),
                "perspective": str(perspective or "").strip().lower(),
                "location": norm_loc,
                "summary_core": norm_summary,
            },
        )[:16]
    )


def build_review_finding(
    *,
    finding_id: str | None = None,
    domain: str,
    severity: str,
    repro: str | dict[str, Any],
    summary: str,
    diff_sha256: str,
    subject_digest: str,
    review_scope: str = "code_review",
    status: str = "open",
    location: str | None = None,
    counterexample: str | dict[str, Any] | None = None,
    reviewer: str | None = None,
    perspective: str | None = None,
    fingerprint: str | None = None,
    waiver_ref: str | None = None,
    resolution_evidence: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Construct and validate a canonical indraloom.review_finding/v1 bound to diff_sha256 & subject_digest."""
    dom = str(domain or "").strip().lower()
    if dom not in REVIEW_DOMAINS:
        raise ValueError(f"Invalid finding domain {domain!r}; expected one of {REVIEW_DOMAINS}")
    persp = str(perspective or REVIEW_DOMAIN_PERSPECTIVES.get(dom, "domain")).strip().lower()
    if persp not in REVIEW_PERSPECTIVES:
        raise ValueError(
            f"Invalid finding perspective {perspective!r}; expected one of {REVIEW_PERSPECTIVES}"
        )
    sev = str(severity or "").strip().lower()
    if sev not in REVIEW_SEVERITIES:
        raise ValueError(f"Invalid finding severity {severity!r}; expected one of {REVIEW_SEVERITIES}")
    st = str(status or "open").strip().lower()
    if st not in REVIEW_FINDING_STATUSES:
        raise ValueError(f"Invalid finding status {status!r}; expected one of {REVIEW_FINDING_STATUSES}")
    if review_scope not in REVIEW_SCOPES:
        raise ValueError(f"Invalid review_scope {review_scope!r}; expected one of {REVIEW_SCOPES}")

    if not isinstance(diff_sha256, str) or not _SHA256_RE.fullmatch(diff_sha256):
        raise ValueError(f"Finding diff_sha256 must be a 64-hex SHA-256 digest, got {diff_sha256!r}")
    if not isinstance(subject_digest, str) or not _SHA256_RE.fullmatch(subject_digest):
        raise ValueError(f"Finding subject_digest must be a 64-hex SHA-256 digest, got {subject_digest!r}")

    eff_repro = repro if repro not in (None, "") else counterexample
    has_repro = (isinstance(eff_repro, str) and bool(eff_repro.strip())) or (
        isinstance(eff_repro, dict) and bool(eff_repro)
    )
    if sev in BLOCKING_REVIEW_SEVERITIES and not has_repro:
        raise ValueError(f"{sev} finding requires a concrete repro / counterexample")

    sum_clean = str(summary or "").strip()
    if not sum_clean:
        raise ValueError("Finding summary must be non-empty")

    if st == "waived" and not (isinstance(waiver_ref, str) and waiver_ref.strip()):
        raise ValueError("Waived finding must reference an authorized waiver_ref")

    fid = str(finding_id or "").strip()
    if fid and not re.fullmatch(r"[A-Za-z0-9_.-]+", fid):
        raise ValueError("Invalid finding ID")
    if not fid:
        fid = (
            "RF-"
            + canon_digest(
                REVIEW_FINDING_SCHEMA,
                {
                    "review_scope": review_scope,
                    "domain": dom,
                    "severity": sev,
                    "summary": sum_clean,
                    "repro": eff_repro,
                    "diff_sha256": diff_sha256,
                },
            )[:12]
        )

    stable_fp = (
        str(fingerprint).strip()
        if isinstance(fingerprint, str) and fingerprint.strip()
        else compute_finding_fingerprint(
            review_scope=review_scope,
            domain=dom,
            perspective=persp,
            summary=sum_clean,
            location=location,
        )
    )

    rec: dict[str, Any] = {
        "schema": REVIEW_FINDING_SCHEMA,
        "id": fid,
        "fingerprint": stable_fp,
        "domain": dom,
        "perspective": persp,
        "severity": sev,
        "summary": sum_clean,
        "repro": eff_repro if has_repro else "",
        "counterexample": counterexample if counterexample is not None else (eff_repro if has_repro else ""),
        "diff_sha256": diff_sha256,
        "subject_digest": subject_digest,
        "review_scope": review_scope,
        "status": st,
        "disposition": st,
    }
    if location:
        rec["location"] = str(location)
    if reviewer:
        rec["reviewer"] = str(reviewer)
    if waiver_ref:
        rec["waiver_ref"] = str(waiver_ref)
    if resolution_evidence is not None:
        rec["resolution_evidence"] = dict(resolution_evidence)
    return rec


def validate_review_finding(finding: dict[str, Any]) -> dict[str, Any]:
    """Validate an existing finding dict and return its normalized canonical form."""
    if not isinstance(finding, dict):
        raise ValueError("Finding must be a dict")
    return build_review_finding(
        finding_id=finding.get("id"),
        domain=str(finding.get("domain") or ""),
        severity=str(finding.get("severity") or ""),
        repro=finding.get("repro")
        if finding.get("repro") not in (None, "")
        else finding.get("counterexample"),
        summary=str(finding.get("summary") or ""),
        diff_sha256=str(finding.get("diff_sha256") or ""),
        subject_digest=str(finding.get("subject_digest") or ""),
        review_scope=str(finding.get("review_scope") or "code_review"),
        status=str(finding.get("status") or finding.get("disposition") or "open"),
        location=finding.get("location"),
        counterexample=finding.get("counterexample"),
        reviewer=finding.get("reviewer"),
        perspective=finding.get("perspective"),
        fingerprint=finding.get("fingerprint"),
        waiver_ref=finding.get("waiver_ref"),
        resolution_evidence=finding.get("resolution_evidence"),
    )


def plan_independent_review(
    root: Path,
    task_id: str,
    *,
    review_scope: str = "code_review",
    domains: list[str] | None = None,
    perspectives: list[str] | None = None,
    changed_files: list[str] | None = None,
    host_supports_subagents: bool = True,
    requested_mode: str | None = None,
    waiver: dict[str, Any] | None = None,
    spec_ref: str | None = None,
) -> dict[str, Any]:
    """Build a non-blocking read-only independent review plan split by domain, perspective, and review_scope."""
    if review_scope not in REVIEW_SCOPES:
        raise ValueError(f"Unsupported review_scope {review_scope!r}; expected {REVIEW_SCOPES}")
    root_res = Path(root).resolve()
    task = load_task(root_res, task_id)
    binding = compute_review_binding(
        root_res, task_id, review_scope=review_scope, spec_ref=spec_ref, task=task
    )
    rev_cfg = resolve_review_config(
        root_res, requested_mode=requested_mode, waiver=waiver, binding={"task_id": task_id, **binding}
    )
    selected_domains = select_review_domains(
        task,
        review_scope=review_scope,
        changed_files=changed_files,
        explicit_domains=domains,
    )
    selected_perspectives = select_review_perspectives(
        task,
        review_scope=review_scope,
        changed_files=changed_files,
        explicit_perspectives=perspectives,
    )

    if rev_cfg["waived"]:
        planned_basis = "waived"
    elif rev_cfg["mode"] == "human":
        planned_basis = "independent_human_review"
    elif host_supports_subagents:
        planned_basis = "independent_agent_review"
    else:
        planned_basis = "self_review"

    roles: list[dict[str, Any]] = []
    for dom in selected_domains:
        prof = _DOMAIN_PROFILES[dom]
        persp = REVIEW_DOMAIN_PERSPECTIVES.get(dom, "domain")
        roles.append(
            {
                "role_id": f"reviewer:{review_scope}:{dom}",
                "domain": dom,
                "perspective": persp,
                "title": prof["title"],
                "review_scope": review_scope,
                "read_only": True,
                "permissions": ["workspace_read"],
                "non_blocking": True,
                "prompt_focus": prof["focus"],
                "diff_sha256": binding["diff_sha256"],
                "subject_digest": binding["subject_digest"],
            }
        )

    rev_policy = normalize_review_policy((task.get("route") or {}).get("review_policy"))
    return {
        "schema": REVIEW_PLAN_SCHEMA,
        "task_id": task_id,
        "attempt": int(task.get("attempt", 1)),
        "review_scope": review_scope,
        "mode": rev_cfg["mode"],
        "automatic": rev_cfg["automatic_default"],
        "requires_human_reviewer": rev_cfg["requires_human_reviewer"],
        "non_blocking": True,
        "read_only": True,
        "host_supports_subagents": bool(host_supports_subagents),
        "planned_review_basis": planned_basis,
        "independent_required": bool(rev_policy.get("independent_required")) or rev_cfg["mode"] == "required",
        "waived": bool(rev_cfg["waived"]),
        "waiver": rev_cfg["waiver"],
        "release_eligible": bool(rev_cfg["release_eligible"] and planned_basis != "self_review"),
        "diff_sha256": binding["diff_sha256"],
        "subject_digest": binding["subject_digest"],
        "domains": selected_domains,
        "perspectives": selected_perspectives,
        "roles": roles,
    }


def satisfies_independent_review_obligation(
    record: dict[str, Any] | None,
    *,
    expected_scope: str | None = None,
    expected_diff_sha256: str | None = None,
    expected_subject_digest: str | None = None,
    independent_required: bool = True,
) -> tuple[bool, list[str]]:
    """Verify whether a review record honestly satisfies a mandatory independent_review obligation."""
    if not isinstance(record, dict):
        return False, ["missing_review_record"]

    reasons: list[str] = []
    basis = str(record.get("review_basis") or "")
    if basis not in REVIEW_BASES:
        reasons.append("invalid_review_basis")

    # CRITICAL: self_review NEVER satisfies an independent_review mandatory obligation.
    if basis in ("independent_agent_review", "independent_human_review"):
        executed = {role["domain"] for role in record.get("roles", []) if role.get("executed") is True}
        if not executed or executed != set(record.get("domains") or []):
            reasons.append("missing_review_runner_evidence")
    if independent_required and basis == "self_review":
        reasons.append("self_review_cannot_satisfy_independent_review")
    if independent_required and bool(record.get("self_declared_independent")):
        reasons.append("self_declared_independent_review_forbidden")
    if independent_required and basis == "waived":
        reasons.append("waived_review_not_independent")

    if expected_scope is not None and record.get("review_scope") != expected_scope:
        reasons.append(f"review_scope_mismatch:{record.get('review_scope')}!={expected_scope}")
    if record.get("stale") or record.get("validity") == "stale":
        reasons.append("stale_review_record")
    if expected_diff_sha256 is not None and record.get("diff_sha256") != expected_diff_sha256:
        reasons.append("review_diff_sha256_mismatch")
    if expected_subject_digest is not None and record.get("subject_digest") != expected_subject_digest:
        reasons.append("review_subject_digest_mismatch")

    open_blocking = [
        f
        for f in (record.get("findings") or [])
        if isinstance(f, dict)
        and str(f.get("severity") or "").lower() in BLOCKING_REVIEW_SEVERITIES
        and str(f.get("status") or f.get("disposition") or "open").lower() in ("open", "reopened")
    ]
    if open_blocking:
        reasons.append(f"open_blocking_review_findings:{len(open_blocking)}")

    return len(reasons) == 0, reasons


def run_independent_review(
    root: Path,
    task_id: str,
    *,
    review_scope: str = "code_review",
    domains: list[str] | None = None,
    perspectives: list[str] | None = None,
    changed_files: list[str] | None = None,
    reviewer_runners: dict[str, Callable[[dict[str, Any]], list[dict[str, Any]]]] | None = None,
    findings: list[dict[str, Any]] | None = None,
    host_supports_subagents: bool = True,
    reviewer_id: str | None = None,
    author: str | None = None,
    review_basis: str | None = None,
    requested_mode: str | None = None,
    waiver: dict[str, Any] | None = None,
    spec_ref: str | None = None,
    max_workers: int = 4,
) -> dict[str, Any]:
    """Run non-blocking read-only independent review roles and persist findings bound to diff/subject."""
    root_res = Path(root).resolve()
    tdir = _task_dir(root_res, task_id, create=False)
    if not (tdir / "events.jsonl").is_file():
        raise ValueError(f"Unknown task: {task_id!r}")

    plan_obj = plan_independent_review(
        root_res,
        task_id,
        review_scope=review_scope,
        domains=domains,
        perspectives=perspectives,
        changed_files=changed_files,
        host_supports_subagents=host_supports_subagents,
        requested_mode=requested_mode,
        waiver=waiver,
        spec_ref=spec_ref,
    )
    task = load_task(root_res, task_id)
    trusted_author, trusted_low = _resolve_trusted_authors(root_res, task, review_scope)
    eff_author = str(author or trusted_author or "agent").strip()
    if eff_author:
        trusted_low.add(eff_author.lower())

    diff_sha256 = plan_obj["diff_sha256"]
    subject_digest = plan_obj["subject_digest"]

    if review_basis is not None and review_basis not in REVIEW_BASES:
        raise ValueError(f"Invalid review_basis {review_basis!r}; expected {REVIEW_BASES}")
    eff_reviewer = str(reviewer_id or "").strip()
    collected_raw: list[dict[str, Any]] = []
    executed_roles: list[dict[str, Any]] = []
    # Host callbacks are the integration boundary; a plan or caller-provided list is not execution.
    if reviewer_runners and not plan_obj["waived"]:
        runnable = [role for role in plan_obj["roles"] if role["domain"] in reviewer_runners]
        with ThreadPoolExecutor(max_workers=min(max_workers, len(runnable) or 1)) as pool:
            futures = {pool.submit(reviewer_runners[r["domain"]], dict(r)): r for r in runnable}
            for future in as_completed(futures):
                role = futures[future]
                result = future.result()
                if not isinstance(result, list):
                    raise ValueError("Reviewer runner must return a list of findings")
                for item in result:
                    collected_raw.append(
                        {
                            "domain": role["domain"],
                            "review_scope": review_scope,
                            "diff_sha256": diff_sha256,
                            "subject_digest": subject_digest,
                            "reviewer": eff_reviewer or role["role_id"],
                            **item,
                        }
                    )
                executed_roles.append(
                    {
                        "role_id": role["role_id"],
                        "domain": role["domain"],
                        "read_only": True,
                        "executed": True,
                        "findings_count": len(result),
                    }
                )
        executed_roles.sort(key=lambda r: str(r["domain"]))

    eff_basis = "waived" if plan_obj["waived"] else "self_review"
    if (
        len(executed_roles) == len(plan_obj["roles"])
        and host_supports_subagents
        and eff_reviewer.lower() not in trusted_low
        and plan_obj["mode"] in ("auto", "required")
        and review_basis in (None, "independent_agent_review")
    ):
        eff_basis = "independent_agent_review"
    self_declared_independent = bool(
        review_basis and review_basis.startswith("independent_") and eff_basis != review_basis
    )

    if findings:
        for item in findings:
            enriched = dict(item)
            enriched.setdefault("review_scope", review_scope)
            enriched.setdefault("diff_sha256", diff_sha256)
            enriched.setdefault("subject_digest", subject_digest)
            if eff_reviewer:
                enriched.setdefault("reviewer", eff_reviewer)
            collected_raw.append(enriched)

    normalized_findings: list[dict[str, Any]] = []
    seen_fids: set[str] = set()
    for raw_f in collected_raw:
        nf = validate_review_finding(raw_f)
        if nf["review_scope"] != review_scope:
            raise ValueError(
                f"Finding {nf['id']!r} review_scope {nf['review_scope']!r} does not match {review_scope!r}"
            )
        if nf["diff_sha256"] != diff_sha256 or nf["subject_digest"] != subject_digest:
            raise ValueError(
                f"Finding {nf['id']!r} digest binding does not match current snapshot "
                f"(diff_sha256={diff_sha256[:12]}, subject_digest={subject_digest[:12]})"
            )
        if nf["status"] not in ("open", "reopened"):
            raise ValueError("New findings must be open or reopened; use a verified disposition")
        if nf["id"] in seen_fids:
            raise ValueError(f"Duplicate finding ID: {nf['id']}")
        seen_fids.add(nf["id"])
        normalized_findings.append(nf)

    recorded_at = _utc_now()
    review_id = (
        "rev-"
        + canon_digest(
            REVIEW_RECORD_SCHEMA,
            {
                "task_id": task_id,
                "attempt": int(task.get("attempt", 1)),
                "review_scope": review_scope,
                "diff_sha256": diff_sha256,
                "subject_digest": subject_digest,
                "recorded_at": recorded_at,
                "roles": executed_roles,
                "findings": normalized_findings,
                "reviewer": eff_reviewer,
            },
        )[:14]
    )

    record: dict[str, Any] = {
        "schema": REVIEW_RECORD_SCHEMA,
        "review_id": review_id,
        "task_id": task_id,
        "attempt": int(task.get("attempt", 1)),
        "review_scope": review_scope,
        "review_basis": eff_basis,
        "self_declared_independent": self_declared_independent,
        "author": eff_author,
        "reviewer": eff_reviewer
        or (f"auto:{review_scope}" if eff_basis == "independent_agent_review" else eff_author),
        "mode": plan_obj["mode"],
        "non_blocking": True,
        "read_only": True,
        "diff_sha256": diff_sha256,
        "subject_digest": subject_digest,
        "domains": plan_obj["domains"],
        "perspectives": plan_obj["perspectives"],
        "roles": executed_roles,
        "findings": normalized_findings,
        "reported_ids": sorted(seen_fids),
        "verification_count": len(task.get("verification_runs", [])),
        "waived": bool(plan_obj["waived"]),
        "waiver": plan_obj["waiver"],
        "stale": False,
        "validity": "valid",
        "stale_reason": None,
        "recorded_at": recorded_at,
    }
    with locked_dir(tdir):
        live = compute_review_binding(
            root_res, task_id, review_scope=review_scope, spec_ref=spec_ref, task=task
        )
        if live["subject_digest"] != subject_digest or live["diff_sha256"] != diff_sha256:
            raise ValueError("Review snapshot changed during execution")
        rdir = _reviews_dir(root_res, task_id, create=True)
        previous = load_review_record(root_res, task_id, review_scope)
        store = load_findings_store(root_res, task_id)
        carried: dict[str, dict[str, Any]] = {
            f["id"]: dict(f)
            for f in (previous or {}).get("findings", [])
            if isinstance(f, dict) and f.get("id")
        }
        # Rehydrate any unresolved findings for this review_scope from unified findings.json store
        by_fp: dict[str, dict[str, Any]] = {}
        for sf in store.get("findings") or []:
            if isinstance(sf, dict) and sf.get("id"):
                fp = str(sf.get("fingerprint") or "")
                if fp:
                    by_fp[fp] = dict(sf)
                if sf.get("review_scope") == review_scope and sf["id"] not in carried:
                    carried[sf["id"]] = dict(sf)
        for c_f in carried.values():
            fp = str(c_f.get("fingerprint") or "")
            if fp and fp not in by_fp:
                by_fp[fp] = dict(c_f)

        for finding in normalized_findings:
            fp = str(finding.get("fingerprint") or "")
            prior = carried.get(finding["id"]) or (by_fp.get(fp) if fp else None)
            if (
                prior
                and prior.get("status") in ("open", "reopened")
                and prior.get("severity") in BLOCKING_REVIEW_SEVERITIES
            ):
                if prior["domain"] != finding["domain"] or REVIEW_SEVERITIES.index(
                    finding["severity"]
                ) > REVIEW_SEVERITIES.index(prior["severity"]):
                    raise ValueError("Cannot downgrade or reassign an unresolved blocking finding")
            elif prior and prior.get("status") == "resolved":
                finding["status"] = "reopened"
                finding["disposition"] = "reopened"
                finding["reopened_from_id"] = prior["id"]
                finding["reopened_at"] = recorded_at
            finding["verification_offset"] = record["verification_count"]
            carried[finding["id"]] = finding
        record["findings"] = list(carried.values())
        _save_review(rdir, record, task_id=task_id)
    return record


def load_findings_store(root: Path, task_id: str) -> dict[str, Any]:
    """Load unified `<task_dir>/reviews/findings.json` store preserving cross-diff findings."""
    root_res = Path(root).resolve()
    rdir = _reviews_dir(root_res, task_id, create=False)
    fpath = rdir / "findings.json"
    if fpath.is_symlink():
        raise ValueError("Unsafe findings.json symlink")
    if not fpath.is_file():
        return {"schema": FINDINGS_STORE_SCHEMA, "task_id": task_id, "findings": []}
    data = json.loads(fpath.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("schema") != FINDINGS_STORE_SCHEMA:
        raise ValueError("Invalid findings.json store schema")
    return data


def _sync_findings_store(
    rdir: Path,
    task_id: str,
    review_scope: str,
    scope_findings: list[dict[str, Any]],
) -> dict[str, Any]:
    fpath = rdir / "findings.json"
    if fpath.is_symlink():
        raise ValueError("Unsafe findings.json symlink")
    if fpath.is_file():
        store = json.loads(fpath.read_text(encoding="utf-8"))
        if not isinstance(store, dict) or store.get("schema") != FINDINGS_STORE_SCHEMA:
            store = {"schema": FINDINGS_STORE_SCHEMA, "task_id": task_id, "findings": []}
    else:
        store = {"schema": FINDINGS_STORE_SCHEMA, "task_id": task_id, "findings": []}

    existing_list = [dict(f) for f in (store.get("findings") or []) if isinstance(f, dict) and f.get("id")]
    by_id: dict[str, dict[str, Any]] = {f["id"]: f for f in existing_list}
    for nf in scope_findings:
        if isinstance(nf, dict) and nf.get("id"):
            fid = str(nf["id"])
            old = by_id.get(fid)
            # Never allow erasing an unresolved blocking finding via a stale or downgraded overwrite
            if (
                old
                and old.get("status") in ("open", "reopened")
                and old.get("severity") in BLOCKING_REVIEW_SEVERITIES
            ):
                if REVIEW_SEVERITIES.index(nf.get("severity", old["severity"])) > REVIEW_SEVERITIES.index(
                    old["severity"]
                ):
                    raise ValueError("Cannot downgrade severity of an unresolved blocking finding")
            by_id[fid] = {**nf, "review_scope": nf.get("review_scope") or review_scope}

    store_out = {
        "schema": FINDINGS_STORE_SCHEMA,
        "task_id": task_id,
        "updated_at": _utc_now(),
        "findings": list(by_id.values()),
    }
    atomic_write_json(fpath, store_out)
    return store_out


def _save_review(rdir: Path, record: dict[str, Any], *, task_id: str | None = None) -> None:
    blocking = [f for f in record["findings"] if f["severity"] in BLOCKING_REVIEW_SEVERITIES]
    record["open_blocking_count"] = sum(f["status"] in ("open", "reopened") for f in blocking)
    record["waived"] = record["review_basis"] == "waived" or any(f["status"] == "waived" for f in blocking)
    ok, gaps = satisfies_independent_review_obligation(record)
    record["satisfies_independent_review"] = ok
    record["obligation_gaps"] = gaps
    record["release_eligible"] = ok and not record["waived"]
    record.setdefault("reported_ids", [])
    record.pop("record_digest", None)
    record["record_digest"] = canon_digest(REVIEW_RECORD_SCHEMA, record)
    atomic_write_json(rdir / f"{record['review_scope']}.json", record)
    _sync_findings_store(
        rdir, task_id or str(record.get("task_id") or ""), record["review_scope"], record["findings"]
    )
    with (rdir / "history.jsonl").open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, sort_keys=True, allow_nan=False) + "\n")


def load_review_record(
    root: Path,
    task_id: str,
    review_scope: str = "code_review",
) -> dict[str, Any] | None:
    """Load the latest persisted review record for a given review_scope."""
    if review_scope not in REVIEW_SCOPES:
        raise ValueError(f"Unsupported review_scope {review_scope!r}")
    root_res = Path(root).resolve()
    rdir = _reviews_dir(root_res, task_id, create=False)
    path = rdir / f"{review_scope}.json"
    if path.is_symlink():
        raise ValueError("Unsafe review record")
    obj = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None
    # Migrate pre-ledger records, where an empty re-review could have erased earlier findings.
    if obj is not None and (not isinstance(obj, dict) or obj.get("schema") != REVIEW_RECORD_SCHEMA):
        raise ValueError("Invalid review record")
    if obj is None or "reported_ids" not in obj:
        history = rdir / "history.jsonl"
        prior: dict[str, Any] = {}
        if history.is_file():
            for line in history.read_text(encoding="utf-8").splitlines():
                row = json.loads(line)
                if row.get("review_scope") == review_scope:
                    prior.update({f["id"]: f for f in row["findings"] if f["status"] in ("open", "reopened")})
        if obj is None:
            if prior:
                raise ValueError("Missing review record with finding history")
            return None
        obj["findings"] = list({**{f["id"]: f for f in obj["findings"]}, **prior}.values())
        if obj["review_basis"].startswith("independent_"):
            obj["review_basis"] = "self_review"
            obj["roles"] = []
            obj["release_eligible"] = False
            obj["satisfies_independent_review"] = False
    if obj.get("task_id") != task_id or obj.get("review_scope") != review_scope:
        raise ValueError("Review record binding mismatch")
    if "reported_ids" in obj and obj.get("record_digest") != canon_digest(
        REVIEW_RECORD_SCHEMA, {k: v for k, v in obj.items() if k != "record_digest"}
    ):
        raise ValueError("Review record digest mismatch")
    return obj


def list_review_records(root: Path, task_id: str) -> dict[str, dict[str, Any]]:
    """Return all persisted review records keyed by review_scope."""
    out: dict[str, dict[str, Any]] = {}
    for scope in REVIEW_SCOPES:
        rec = load_review_record(root, task_id, scope)
        if rec is not None:
            out[scope] = rec
    return out


def invalidate_stale_reviews(
    root: Path,
    task_id: str,
    *,
    scopes: list[str] | None = None,
    reason: str = "snapshot_changed",
    force: bool = False,
) -> dict[str, Any]:
    """Invalidate persisted review records whose diff_sha256 or subject_digest no longer matches live state."""
    root_res = Path(root).resolve()
    tdir = _task_dir(root_res, task_id, create=False)
    if not (tdir / "events.jsonl").is_file():
        raise ValueError(f"Unknown task: {task_id!r}")
    task = load_task(root_res, task_id)
    target_scopes = list(scopes) if scopes is not None else list(REVIEW_SCOPES)
    invalidated: list[str] = []
    still_valid: list[str] = []

    with locked_dir(tdir):
        rdir = _reviews_dir(root_res, task_id, create=False)
        if not rdir.is_dir():
            return {"task_id": task_id, "invalidated": [], "valid": []}
        for scope in target_scopes:
            if scope not in REVIEW_SCOPES:
                continue
            path = rdir / f"{scope}.json"
            if not path.is_file() or path.is_symlink():
                continue
            rec = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(rec, dict) or rec.get("schema") != REVIEW_RECORD_SCHEMA:
                continue
            live = compute_review_binding(root_res, task_id, review_scope=scope, task=task)
            mismatch = (
                rec.get("diff_sha256") != live["diff_sha256"]
                or rec.get("subject_digest") != live["subject_digest"]
            )
            if force or mismatch:
                rec["release_eligible"] = False
                rec["stale"] = True
                rec["validity"] = "stale"
                rec["stale_reason"] = reason if not mismatch else f"{reason}:digest_mismatch"
                rec["satisfies_independent_review"] = False
                rec["invalidated_at"] = _utc_now()
                body = {k: v for k, v in rec.items() if k != "record_digest"}
                rec["record_digest"] = canon_digest(REVIEW_RECORD_SCHEMA, body)
                atomic_write_json(path, rec)
                invalidated.append(scope)
            else:
                still_valid.append(scope)

    return {"task_id": task_id, "invalidated": invalidated, "valid": still_valid}


def finding_resolution_evidence(
    root: Path, task: dict[str, Any], finding: dict[str, Any], live: dict[str, str]
) -> dict[str, Any] | None:
    """Pair a post-finding test failure bearing the finding ID with a fresh full green rerun."""
    runs = task.get("verification_runs", [])[finding.get("verification_offset", 0) :]
    if len(runs) < 2 or finding["diff_sha256"] == live["diff_sha256"]:
        return None
    green = runs[-1]
    tid = task["task_id"]
    if green["status"] != "pass" or not green.get("report_ref"):
        return None
    try:
        require_pass(root, green["report_ref"], task=task["intent"], profile=green["profile"], task_id=tid)
    except (OSError, ValueError):
        return None
    passed = {r["check_id"]: r for r in green["execution_receipts"] if r["result"] == "pass"}
    for red in reversed(runs[:-1]):
        if (
            red["status"] != "fail"
            or not red.get("report_ref")
            or red["subject_digest"] == green["subject_digest"]
            or red["policy_digest"] != green["policy_digest"]
        ):
            continue
        path, _ = resolve_report_path(root, red["report_ref"], task_id=tid)
        report = json.loads(path.read_text(encoding="utf-8"))
        if report["task_id"] != tid or report["decision"]["status"] != "fail":
            continue
        for receipt in report.get("execution_receipts", []):
            rerun = passed.get(receipt["check_id"])
            witness = receipt.get("witness") or {}
            text = str(witness.get("traceback_tail") or witness)
            if (
                receipt.get("result") == "fail"
                and rerun
                and re.search(r"(?<![\w-])" + re.escape(finding["id"]) + r"(?![\w-])", text)
                and (
                    "AssertionError" in text
                    or witness.get("error_type") == "AssertionError"
                    or witness.get("failed")
                )
                and receipt.get("sanitized_command") == rerun.get("sanitized_command")
            ):
                return {
                    "red": red["report_ref"],
                    "green": green["report_ref"],
                    "check_id": receipt["check_id"],
                    "finding_id": finding["id"],
                    **live,
                }
    return None


def update_finding_status(
    root: Path,
    task_id: str,
    finding_id: str,
    *,
    status: str,
    review_scope: str = "code_review",
    resolution_evidence: dict[str, Any] | None = None,
    waiver: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Transition a persisted finding to 'resolved' or 'waived' (fail-closed on missing evidence/waiver)."""
    st = str(status or "").strip().lower()
    if st not in REVIEW_FINDING_STATUSES:
        raise ValueError(f"Invalid finding status {status!r}; expected {REVIEW_FINDING_STATUSES}")
    root_res = Path(root).resolve()
    tdir = _task_dir(root_res, task_id, create=False)
    if not (tdir / "events.jsonl").is_file():
        raise ValueError(f"Unknown task: {task_id!r}")

    if review_scope not in REVIEW_SCOPES:
        raise ValueError("Invalid review scope")
    task = load_task(root_res, task_id)
    with locked_dir(tdir):
        rdir = _reviews_dir(root_res, task_id, create=False)
        rec = load_review_record(root_res, task_id, review_scope)
        if rec is None:
            raise ValueError(f"No {review_scope!r} record found for task {task_id!r}")
        updated_finding = None
        new_findings: list[dict[str, Any]] = []
        for f in rec.get("findings") or []:
            if isinstance(f, dict) and f.get("id") == finding_id:
                nf = dict(f)
                nf["status"] = st
                nf["disposition"] = st
                if st == "resolved":
                    if not isinstance(resolution_evidence, dict) or not resolution_evidence:
                        raise ValueError("Resolving a finding requires non-empty resolution_evidence")
                    if f["severity"] in BLOCKING_REVIEW_SEVERITIES:
                        live = compute_review_binding(root_res, task_id, review_scope=review_scope, task=task)
                        verified = finding_resolution_evidence(root_res, task, f, live)
                        if (
                            not verified
                            or verified != resolution_evidence
                            or rec.get("stale")
                            or rec.get("verification_count") != len(task.get("verification_runs", []))
                            or rec["review_basis"] != "independent_agent_review"
                            or f["domain"] not in rec["domains"]
                            or finding_id in rec.get("reported_ids", [])
                            or rec["diff_sha256"] != live["diff_sha256"]
                            or rec["subject_digest"] != live["subject_digest"]
                            or not any(r.get("executed") and r["domain"] == f["domain"] for r in rec["roles"])
                        ):
                            raise ValueError("Verified repair and clean independent re-review required")
                    nf["resolution_evidence"] = dict(resolution_evidence)
                elif st == "waived":
                    validated_waiver = _validate_waiver(waiver, {"task_id": task_id, "finding": f})
                    if validated_waiver is None:
                        raise ValueError("Waiving a finding requires an authorized waiver")
                    nf["waiver_ref"] = validated_waiver["waiver_id"]
                    nf["waiver"] = validated_waiver
                updated_finding = nf
                new_findings.append(nf)
            else:
                new_findings.append(f)
        if updated_finding is None:
            raise ValueError(f"Finding {finding_id!r} not found in {review_scope!r} for task {task_id!r}")

        rec["findings"] = new_findings
        _save_review(rdir, rec, task_id=task_id)

    return {"finding": updated_finding, "record": rec}


def list_open_review_findings(
    root: Path,
    task_id: str,
    *,
    review_scope: str | None = None,
    blocking_only: bool = True,
    current_snapshot_only: bool = False,
    task: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """List open and reopened review findings from review records, unified findings.json, and legacy review_blockers."""
    root_res = Path(root).resolve()
    task_obj = task if task is not None else load_task(root_res, task_id)
    scopes = [review_scope] if review_scope is not None else list(REVIEW_SCOPES)
    bindings = {s: compute_review_binding(root_res, task_id, review_scope=s, task=task_obj) for s in scopes}

    out: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    for scope in scopes:
        rec = load_review_record(root_res, task_id, scope)
        if rec is None:
            continue
        live = bindings[scope]
        rec_stale = bool(
            rec.get("stale")
            or rec.get("diff_sha256") != live["diff_sha256"]
            or rec.get("subject_digest") != live["subject_digest"]
        )
        for f in rec.get("findings") or []:
            if not isinstance(f, dict):
                continue
            st = str(f.get("status") or f.get("disposition") or "open").lower()
            sev = str(f.get("severity") or "").lower()
            if st not in ("open", "reopened"):
                continue
            if blocking_only and sev not in BLOCKING_REVIEW_SEVERITIES:
                continue
            f_stale = bool(
                rec_stale
                or f.get("diff_sha256") != live["diff_sha256"]
                or f.get("subject_digest") != live["subject_digest"]
            )
            if current_snapshot_only and f_stale:
                continue
            fid = str(f.get("id") or "")
            if fid:
                seen_ids.add(fid)
            out.append({**f, "review_scope": scope, "review_id": rec.get("review_id"), "stale": f_stale})

    # Include any persistent unresolved findings in unified findings.json store (cross-diff / cross-replan safety)
    try:
        store = load_findings_store(root_res, task_id)
    except ValueError:
        store = {"findings": []}
    for f in store.get("findings") or []:
        if not isinstance(f, dict):
            continue
        f_scope = str(f.get("review_scope") or "code_review")
        if review_scope is not None and f_scope != review_scope:
            continue
        st = str(f.get("status") or f.get("disposition") or "open").lower()
        sev = str(f.get("severity") or "").lower()
        fid = str(f.get("id") or "")
        if st not in ("open", "reopened") or not fid or fid in seen_ids:
            continue
        if blocking_only and sev not in BLOCKING_REVIEW_SEVERITIES:
            continue
        live = bindings.get(f_scope) or compute_review_binding(
            root_res, task_id, review_scope=f_scope, task=task_obj
        )
        f_stale = bool(
            f.get("diff_sha256") != live["diff_sha256"] or f.get("subject_digest") != live["subject_digest"]
        )
        if current_snapshot_only and f_stale:
            continue
        seen_ids.add(fid)
        out.append({**f, "review_scope": f_scope, "stale": f_stale})

    # Include legacy task.review_blockers entries not already represented
    if review_scope is None or review_scope == "code_review":
        code_live = bindings.get("code_review") or compute_review_binding(
            root_res, task_id, review_scope="code_review", task=task_obj
        )
        for sid, blk in sorted((task_obj.get("review_blockers") or {}).items()):
            for idx, f in enumerate(blk.get("findings") or []):
                if not isinstance(f, dict):
                    continue
                sev = str(f.get("severity") or "high").lower()
                if sev in ("blocking", "blocker"):
                    sev = "critical"
                if sev not in REVIEW_SEVERITIES:
                    sev = "high"
                st = str(f.get("status") or f.get("disposition") or "open").lower()
                if st not in ("open", "unresolved", "pending", ""):
                    continue
                if blocking_only and sev not in BLOCKING_REVIEW_SEVERITIES:
                    continue
                fid = str(f.get("id") or f"legacy-{sid}-{idx}")
                if fid in seen_ids:
                    continue
                seen_ids.add(fid)
                out.append(
                    {
                        "schema": REVIEW_FINDING_SCHEMA,
                        "id": fid,
                        "domain": str(f.get("domain") or "spec"),
                        "severity": sev,
                        "summary": str(
                            f.get("summary") or f.get("description") or f"Blocking finding on {sid}"
                        ),
                        "repro": f.get("repro") or f.get("counterexample") or str(f.get("summary") or sid),
                        "counterexample": f.get("counterexample") or f.get("repro") or "",
                        "diff_sha256": str(f.get("diff_sha256") or code_live["diff_sha256"]),
                        "subject_digest": str(f.get("subject_digest") or code_live["subject_digest"]),
                        "review_scope": "code_review",
                        "status": "open",
                        "stage": sid,
                        "stale": False,
                    }
                )
    return out


def evaluate_review_gate(
    root: Path,
    task_id: str,
    *,
    task: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Authoritative read-only review gate check used by completion.py and repair.py."""
    root_res = Path(root).resolve()
    task_obj = task if task is not None else load_task(root_res, task_id)
    rev_cfg = resolve_review_config(root_res)
    rev_pol = normalize_review_policy((task_obj.get("route") or {}).get("review_policy"))
    indep_required = bool(rev_pol.get("independent_required")) or rev_cfg["mode"] == "required"

    records = list_review_records(root_res, task_id)
    open_blocking = list_open_review_findings(
        root_res, task_id, blocking_only=True, current_snapshot_only=False, task=task_obj
    )
    stale_reviews: list[str] = []
    self_review_scopes: list[str] = []
    waived_scopes: list[str] = []
    reasons: list[str] = []

    if indep_required:
        from .checkpoints import load_stage_checkpoint

        for stage in task_obj["route"]["stages"]:
            scope = _stage_role(stage)
            if scope not in REVIEW_SCOPES:
                continue
            checkpoint = load_stage_checkpoint(root_res, task_id, stage["id"]) or {}
            if checkpoint.get("review_level") == "self_review":
                self_review_scopes.append(scope)
                if not local_auto_review(root_res, task_obj, rev_cfg["mode"]):
                    reasons.append(f"self_review_cannot_satisfy_independent_review:{scope}")
            if checkpoint.get("review_level") != "agent_independent":
                continue
            record = records.get(scope) or {}
            identity = checkpoint.get("review_identity") or {}
            if (
                not record
                or not record.get("record_digest")
                or record.get("record_digest") != identity.get("runner_record_digest")
                or not satisfies_independent_review_obligation(record)[0]
            ):
                reasons.append(f"missing_review_runner_evidence:{scope}")
    for scope, rec in sorted(records.items()):
        live = compute_review_binding(root_res, task_id, review_scope=scope, task=task_obj)
        is_stale = bool(
            rec.get("stale")
            or rec.get("validity") == "stale"
            or rec.get("diff_sha256") != live["diff_sha256"]
            or rec.get("subject_digest") != live["subject_digest"]
        )
        if is_stale:
            stale_reviews.append(scope)
            reasons.append(f"stale_review:{scope}")

        basis = str(rec.get("review_basis") or "")
        if rev_cfg["mode"] == "human" and basis not in ("independent_human_review", "waived"):
            reasons.append(f"human_review_required:{scope}")
        if (
            basis == "self_review"
            or "missing_review_runner_evidence" in satisfies_independent_review_obligation(rec)[1]
        ):
            self_review_scopes.append(scope)
            if indep_required:
                reasons.append(f"self_review_cannot_satisfy_independent_review:{scope}")
        if rec.get("waived") or basis == "waived":
            waived_scopes.append(scope)

    for f in open_blocking:
        reasons.append(f"open_review_finding:{f['severity']}:{f['id']}")

    waived_any = bool(rev_cfg["waived"] or waived_scopes)
    self_review_any = bool(self_review_scopes)

    return {
        "task_id": task_id,
        "mode": rev_cfg["mode"],
        "independent_required": indep_required,
        "records": {
            scope: {
                "review_id": rec.get("review_id"),
                "review_scope": scope,
                "review_basis": rec.get("review_basis"),
                "diff_sha256": rec.get("diff_sha256"),
                "subject_digest": rec.get("subject_digest"),
                "open_blocking_count": rec.get("open_blocking_count", 0),
                "stale": scope in stale_reviews,
                "waived": bool(rec.get("waived")),
                "satisfies_independent_review": satisfies_independent_review_obligation(rec)[0]
                and scope not in stale_reviews,
            }
            for scope, rec in sorted(records.items())
        },
        "open_blocking_findings": open_blocking,
        "all_open_blocking_findings": open_blocking,
        "stale_reviews": stale_reviews,
        "self_review_scopes": self_review_scopes,
        "waived": waived_any,
        "self_review_used": self_review_any,
        "release_eligible": not waived_any
        and not self_review_any
        and not open_blocking
        and not stale_reviews,
        "reasons": reasons,
    }
