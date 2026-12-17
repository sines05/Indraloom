"""S03 Human Decision Gate (indraloom.question/v1 and indraloom.decision/v1)."""

from __future__ import annotations

from datetime import datetime, timedelta
import json
import os
from pathlib import Path
import re
import secrets
from typing import Any

from .contracts import build_rule_provenance_table, canon_digest
from .governance import (
    _read_nonce_store_unlocked,
    _write_nonce_store_unlocked,
    default_nonce_store_path,
    sign_record_payload,
    verify_record_signature,
)
from .storage import _canon_digest, locked_dir, runtime_subdir
from .tasks import (
    _append_event_unlocked,
    _fmt_utc,
    _now_utc,
    _parse_utc,
    _project_from_events,
    _read_events_unlocked,
    _rebuild_projections_unlocked,
    _task_dir,
    load_task,
    redact_task_payload,
)
from .workflow import _locked as wf_locked, _save as wf_save

QUESTION_SCHEMA = "indraloom.question/v1"
DECISION_SCHEMA = "indraloom.decision/v1"
QUESTION_PACKET_SCHEMA = "indraloom.question_packet/v1"

VALID_SEVERITIES = ("info", "blocking", "critical")
VALID_AUTHORITIES = ("user", "domain_owner", "maintainer", "release_owner", "security_owner")
_AUTH_RANK = {
    "user": 1,
    "domain_owner": 2,
    "maintainer": 3,
    "release_owner": 4,
    "security_owner": 5,
}
VALID_TRUST_LEVELS = ("proposal", "interactive_user", "signed_external", "trusted_ci")
_SPOOFED_SOURCES = frozenset(
    {
        "repo_file",
        "readme",
        "prompt_injection",
        "tool_output",
        "cli_approve_flag",
        "approve_flag",
        "cli_actor_spoof",
        "agent_injected",
        "untrusted_hook",
        "goal_mode",
        "/goal",
        "autonomous_goal",
        "goal_loop",
    }
)
_PROPOSAL_ONLY_SOURCES = frozenset(
    {
        "agent_paraphrase",
        "agent_copy",
        "agent",
        "agent_proposal",
        "agent_relay",
        "agent_relay_unverified",
        "summary",
    }
)
_CLI_UNVERIFIED_SOURCES = frozenset(
    {"cli", "cli_flag", "cli_actor", "cli_arg", "stdin", "env", "file", "local_file", "markdown", "doc"}
)
_TRUSTED_INTERACTIVE_SOURCES = frozenset(
    {"interactive_user", "interactive_session", "cli_interactive", "host_ui", "signed_external", "trusted_ci"}
)

APPROVAL_BASIS_INTERACTIVE_USER_VERIFIED = "interactive_user_verified"
APPROVAL_BASIS_AGENT_RELAY_UNVERIFIED = "agent_relay_unverified"
APPROVAL_BASIS_CONVERSATIONAL = "conversational"
APPROVAL_BASIS_DELEGATION_VERIFIED = "delegation_verified"
APPROVAL_BASIS_SELF_REVIEW = "self_review"
APPROVAL_BASIS_INDEPENDENT_REVIEW = "independent_review"

DEFAULT_DELEGATION_KEY_ENV = "INDRALOOM_DELEGATION_SIGNING_KEY"
DEFAULT_HOST_CHANNEL_KEY_ENV = "INDRALOOM_HOST_CHANNEL_KEY"

OS_TRUST_BOUNDARY_NOTE = (
    "OS trust boundary limitation: when the agent runs under the same OS UID and shares "
    "environment variables or local filesystem access with the user, local HMAC keys or local "
    "files cannot cryptographically isolate the agent from the user. Strong isolation requires "
    "an out-of-process host channel, separate OS UID, or external/hardware signer."
)

_GOAL_MODE_CLAIM_RE = re.compile(
    r"(?i)(?:^|\s)/goal\b|\bgoal_mode\b|\bautonomous_goal\b|\bgoal_loop\b|\bgoal_complete\b"
)
_FABRICATED_RULE_SOURCES = frozenset(
    {
        "",
        "fabricated",
        "guessed",
        "guess",
        "assumed",
        "assumption",
        "invented",
        "agent_guess",
        "agent_invented",
        "none",
        "n/a",
        "unknown",
        "placeholder",
        "tbd",
        "todo",
    }
)
_UNVERIFIED_RULE_AUTHORITIES = frozenset(
    {"", "agent", "coding-agent", "coding_agent", "llm", "bot", "proposal", "self", "auto", "unknown"}
)
_GENERIC_REVIEWERS = frozenset(
    {
        "",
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
    }
)

SPEC_DISCOVERY_GROUPS: dict[str, dict[str, Any]] = {
    "actors_and_permissions": {
        "title": "Actors, roles, ownership, and access matrix",
        "items": ["role_matrix", "ownership_boundaries", "frozen_or_suspended_actors", "admin_escalation"],
    },
    "assets_and_value_flows": {
        "title": "Protected assets, balances, fees, currency, and rounding",
        "items": [
            "value_conservation",
            "non_negative_balances",
            "currency_and_fx",
            "rounding_and_remainders",
        ],
    },
    "state_transitions_and_lifecycle": {
        "title": "State machine transitions and illegal transition guards",
        "items": ["valid_transitions", "invalid_state_transitions", "terminal_states", "reversals"],
    },
    "cross_flow_interactions": {
        "title": "Cross-flow interactions and invariants across workflows",
        "items": ["return_vs_dispute_vs_payout", "buy_now_vs_auction", "cancel_vs_settlement"],
    },
    "idempotency_and_retries": {
        "title": "Duplicate operations, idempotency keys, and retry safety",
        "items": ["duplicate_idempotent_ops", "key_payload_mismatch", "cross_actor_key_reuse"],
    },
    "ordering_and_concurrency": {
        "title": "Out-of-order steps, races, locks, and contention",
        "items": ["out_of_order_steps", "concurrent_writers", "expiration_vs_commit_race"],
    },
    "failure_rollback_and_recovery": {
        "title": "Mid-step failures, partial commits, rollback, and crash recovery",
        "items": ["mid_step_failures", "rollback_recovery", "post_commit_response_loss"],
    },
    "external_integrations_and_side_effects": {
        "title": "External APIs, webhooks, notifications, and irreversible effects",
        "items": ["external_writes", "webhook_replay", "timeout_compensation"],
    },
    "data_integrity_and_schema": {
        "title": "Schema constraints, migrations, and backfill safety",
        "items": ["schema_constraints", "migration_rollback", "audit_trail"],
    },
    "ux_and_accessibility": {
        "title": "UI journeys, responsive viewports, and keyboard/screen-reader accessibility",
        "items": ["role_journeys", "error_states", "accessibility_compliance"],
    },
}

SPEC_CHALLENGE_DIMENSIONS: tuple[str, ...] = (
    "cross_flow_interactions",
    "actors",
    "invariants",
    "invalid_state_transitions",
    "duplicate_idempotent_ops",
    "out_of_order_steps",
    "mid_step_failures",
    "rollback_recovery",
)

IMPORTANT_RULE_REQUIRED_FIELDS: tuple[str, ...] = (
    "source",
    "acceptance_criteria",
    "positive_examples",
    "negative_examples",
    "oracle",
    "test_mapping",
)


def _is_goal_mode_claim(value: str | None) -> bool:
    return bool(isinstance(value, str) and _GOAL_MODE_CLAIM_RE.search(value.strip()))


def build_spec_discovery_checklist(
    *,
    selected_groups: list[str] | None = None,
    na_groups: dict[str, str] | None = None,
    custom_items: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build an open, non-mandatory Spec Discovery checklist.

    Not every item is forced on every task: the agent selects relevant groups/items,
    can freely add custom items, and explains N/A at the group level.
    """
    sel = list(dict.fromkeys(selected_groups or []))
    na_map = {str(k).strip(): str(v).strip() for k, v in (na_groups or {}).items() if str(k).strip()}
    groups_out: list[dict[str, Any]] = []
    for gname in sel:
        meta = SPEC_DISCOVERY_GROUPS.get(gname)
        groups_out.append(
            {
                "group": gname,
                "status": "applies",
                "title": meta["title"] if meta else gname,
                "items": list(meta["items"]) if meta else [],
                "custom": meta is None,
            }
        )
    for gname, reason in na_map.items():
        if gname in sel:
            continue
        meta = SPEC_DISCOVERY_GROUPS.get(gname)
        groups_out.append(
            {
                "group": gname,
                "status": "not_applicable",
                "reason": reason,
                "title": meta["title"] if meta else gname,
                "custom": meta is None,
            }
        )
    custom_out: list[dict[str, Any]] = []
    for item in custom_items or []:
        if isinstance(item, dict) and str(item.get("name") or item.get("item") or "").strip():
            custom_out.append(
                {
                    "group": str(item.get("group") or "custom").strip(),
                    "name": str(item.get("name") or item.get("item")).strip(),
                    "status": str(item.get("status") or "applies").strip().lower(),
                    "detail": str(item.get("detail") or item.get("reason") or "").strip(),
                    "custom": True,
                }
            )
    return {
        "schema": "indraloom.spec_discovery_checklist/v1",
        "open_extensible": True,
        "non_mandatory_menu": True,
        "available_groups": sorted(SPEC_DISCOVERY_GROUPS.keys()),
        "challenge_dimensions": list(SPEC_CHALLENGE_DIMENSIONS),
        "groups": groups_out,
        "custom_items": custom_out,
    }


def validate_spec_discovery_record(
    record: dict[str, Any],
    *,
    require_adversarial_challenges: bool = True,
) -> tuple[bool, list[str]]:
    """Validate an open, extensible Spec Discovery record with group-level N/A and challenge coverage."""
    if not isinstance(record, dict):
        return False, ["spec_discovery_record_must_be_dict"]
    errors: list[str] = []

    groups = record.get("groups") or record.get("coverage") or []
    custom_items = record.get("custom_items") or []
    if not isinstance(groups, list) or (not groups and not custom_items):
        errors.append("spec_discovery_coverage_missing")
    else:
        applies_count = 0
        for g in groups:
            if not isinstance(g, dict):
                errors.append("spec_discovery_group_entry_invalid")
                continue
            gname = str(g.get("group") or g.get("dimension") or "").strip()
            st = str(g.get("status") or "").strip().lower()
            reason = str(g.get("reason") or g.get("detail") or g.get("ref") or "").strip()
            if not gname or st not in ("applies", "not_applicable"):
                errors.append(f"spec_discovery_group_invalid:{gname or '?'}")
                continue
            if st == "not_applicable" and len(reason) < 3:
                errors.append(f"spec_discovery_na_group_missing_reason:{gname}")
            if st == "applies":
                applies_count += 1
        for ci in custom_items:
            if isinstance(ci, dict) and str(ci.get("status") or "applies").strip().lower() == "applies":
                applies_count += 1
        if applies_count == 0:
            errors.append("spec_discovery_no_applicable_group_or_item")

    if require_adversarial_challenges:
        challenges = record.get("challenges")
        if not isinstance(challenges, dict) or not challenges:
            errors.append("spec_discovery_challenges_missing")
        else:
            for dim in SPEC_CHALLENGE_DIMENSIONS:
                entry = challenges.get(dim)
                if not isinstance(entry, dict):
                    errors.append(f"spec_challenge_missing:{dim}")
                    continue
                st = str(entry.get("status") or "").strip().lower()
                if st == "not_applicable":
                    reason = str(entry.get("reason") or "").strip()
                    if len(reason) < 3:
                        errors.append(f"spec_challenge_na_missing_reason:{dim}")
                elif st in ("challenged", "covered", "analyzed"):
                    findings = entry.get("findings")
                    notes = str(entry.get("notes") or entry.get("summary") or "").strip()
                    if not isinstance(findings, list) and not notes:
                        errors.append(f"spec_challenge_missing_analysis:{dim}")
                else:
                    errors.append(f"spec_challenge_invalid_status:{dim}:{st or 'empty'}")

    return not errors, errors


def validate_important_rule_spec(entry: dict[str, Any]) -> tuple[bool, list[str]]:
    """Validate that an important rule has non-fabricated provenance and full oracle/example/test mapping."""
    if not isinstance(entry, dict):
        return False, ["rule_entry_must_be_dict"]
    errors: list[str] = []
    rname = str(entry.get("rule") or "").strip() or "?"
    src = str(entry.get("source") or "").strip()
    if not src or src.lower() in _FABRICATED_RULE_SOURCES:
        errors.append(f"fabricated_or_missing_rule_source:{rname}")

    auth = str(entry.get("authority") or "").strip().lower()
    status = str(entry.get("status") or "").strip().lower()
    if (
        status in ("confirmed", "derived")
        and auth in _UNVERIFIED_RULE_AUTHORITIES
        and not entry.get("decision_ref")
    ):
        errors.append(f"unverified_rule_authority:{rname}:{auth or 'missing'}")

    ac = entry.get("acceptance_criteria")
    if isinstance(ac, str):
        if len(ac.strip()) < 3:
            errors.append(f"missing_rule_acceptance_criteria:{rname}")
    elif not isinstance(ac, list) or not [x for x in ac if str(x).strip()]:
        errors.append(f"missing_rule_acceptance_criteria:{rname}")

    pos = entry.get("positive_examples")
    if not isinstance(pos, list) or not pos:
        errors.append(f"missing_rule_positive_examples:{rname}")

    neg = entry.get("negative_examples")
    if not isinstance(neg, list) or not neg:
        errors.append(f"missing_rule_negative_examples:{rname}")

    oracle = entry.get("oracle")
    if not oracle or (isinstance(oracle, str) and len(oracle.strip()) < 3):
        errors.append(f"missing_rule_oracle:{rname}")

    tmap = entry.get("test_mapping")
    if isinstance(tmap, str):
        if len(tmap.strip()) < 3:
            errors.append(f"missing_rule_test_mapping:{rname}")
    elif not isinstance(tmap, (list, dict)) or not tmap:
        errors.append(f"missing_rule_test_mapping:{rname}")

    return not errors, errors


def _consume_nonce(root: Path, nonce: str) -> bool:
    """Atomically record a nonce in the persistent nonce store; returns False on replay."""
    store_path = default_nonce_store_path(root)
    store_path.parent.mkdir(parents=True, exist_ok=True)
    with locked_dir(store_path.parent):
        nonces = _read_nonce_store_unlocked(store_path)
        if nonce in nonces:
            return False
        nonces.add(nonce)
        _write_nonce_store_unlocked(store_path, nonces)
        return True


def issue_host_challenge(
    root: Path,
    task_id: str,
    *,
    subject_digest: str,
    stage: str | None = None,
    question_id: str | None = None,
    key_env: str = DEFAULT_HOST_CHANNEL_KEY_ENV,
    ttl_seconds: int = 300,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Issue a short-lived HMAC-bound interactive host challenge for user approval verification."""
    if ttl_seconds <= 0:
        raise ValueError("ttl_seconds must be positive")
    now = _now_utc(now_utc)
    nonce = secrets.token_hex(16)
    body = {
        "schema": "indraloom.host_challenge/v1",
        "challenge_id": f"CHL-{nonce[:12]}",
        "task_id": str(task_id),
        "stage": stage,
        "question_id": question_id,
        "subject_digest": str(subject_digest),
        "nonce": nonce,
        "issued_at": _fmt_utc(now),
        "expires_at": _fmt_utc(now + timedelta(seconds=ttl_seconds)),
    }
    if question_id is not None:
        question = get_question(root, task_id, question_id)
        if stage is not None and stage != question["stage"]:
            raise ValueError("host_challenge_stage_mismatch")
        body["stage"] = question["stage"]
        body["question_digest"] = compute_question_digest(question)
    sig = sign_record_payload(body, key_env)
    return {**body, "challenge_signature": sig, "trust_boundary_note": OS_TRUST_BOUNDARY_NOTE}


def sign_host_challenge_response(
    challenge: dict[str, Any],
    *,
    actor: str,
    answer_digest: str,
    key_env: str = DEFAULT_HOST_CHANNEL_KEY_ENV,
) -> dict[str, Any]:
    """Sign a host interactive challenge response proving user approval over the challenge nonce."""
    payload = {
        "challenge_id": challenge["challenge_id"],
        "task_id": challenge["task_id"],
        "stage": challenge.get("stage"),
        "question_id": challenge.get("question_id"),
        "subject_digest": challenge["subject_digest"],
        "nonce": challenge["nonce"],
        "actor": str(actor).strip(),
        "answer_digest": str(answer_digest),
    }
    if challenge.get("question_id") is not None:
        payload["question_digest"] = challenge["question_digest"]
    sig = sign_record_payload(payload, key_env)
    return {**payload, "response_signature": sig}


def verify_host_challenge_response(
    root: Path,
    challenge: dict[str, Any],
    response: dict[str, Any],
    *,
    expected_task_id: str,
    expected_subject_digest: str,
    expected_stage: str,
    expected_actor: str,
    expected_question_id: str | None = None,
    expected_question_digest: str | None = None,
    expected_answer_digest: str | None = None,
    key_env: str = DEFAULT_HOST_CHANNEL_KEY_ENV,
    now_utc: datetime | None = None,
    consume_nonce: bool = True,
) -> tuple[bool, str]:
    """Verify an HMAC challenge-response with expiry, task/digest binding, and anti-replay nonce check."""
    if not isinstance(challenge, dict) or not isinstance(response, dict):
        return False, "missing_host_challenge_or_response"
    now = _now_utc(now_utc)
    try:
        if _parse_utc(challenge.get("expires_at", "")) <= now:
            return False, "host_challenge_expired"
    except (ValueError, TypeError):
        return False, "host_challenge_invalid_expiry"

    if challenge.get("task_id") != expected_task_id or response.get("task_id") != expected_task_id:
        return False, "host_challenge_task_mismatch"
    if (
        challenge.get("subject_digest") != expected_subject_digest
        or response.get("subject_digest") != expected_subject_digest
    ):
        return False, "host_challenge_subject_digest_mismatch"
    for field, expected in (
        ("stage", expected_stage),
        ("question_id", expected_question_id),
        ("question_digest", expected_question_digest),
    ):
        if challenge.get(field) != expected or response.get(field) != expected:
            return False, f"host_challenge_{field}_mismatch"
    if not expected_actor.strip() or response.get("actor") != expected_actor.strip():
        return False, "host_challenge_actor_mismatch"
    if expected_answer_digest is not None and response.get("answer_digest") != expected_answer_digest:
        return False, "host_challenge_answer_digest_mismatch"
    if challenge.get("nonce") != response.get("nonce") or challenge.get("challenge_id") != response.get(
        "challenge_id"
    ):
        return False, "host_challenge_nonce_mismatch"

    chal_body = {
        k: challenge.get(k)
        for k in (
            "schema",
            "challenge_id",
            "task_id",
            "stage",
            "question_id",
            "subject_digest",
            "nonce",
            "issued_at",
            "expires_at",
        )
    }
    resp_body = {
        k: response.get(k)
        for k in (
            "challenge_id",
            "task_id",
            "stage",
            "question_id",
            "subject_digest",
            "nonce",
            "actor",
            "answer_digest",
        )
    }
    if expected_question_id is not None:
        if not expected_question_digest:
            return False, "host_challenge_question_digest_missing"
        chal_body["question_digest"] = expected_question_digest
        resp_body["question_digest"] = expected_question_digest
    try:
        verify_record_signature(chal_body, challenge.get("challenge_signature"), key_env=key_env)
        verify_record_signature(resp_body, response.get("response_signature"), key_env=key_env)
    except (ValueError, TypeError):
        return False, "host_challenge_signature_invalid"

    nonce_key = f"host_challenge:{challenge['task_id']}:{challenge['nonce']}"
    if consume_nonce and not _consume_nonce(Path(root).resolve(), nonce_key):
        return False, "host_challenge_replay_detected"
    return True, "ok"


def classify_review_basis(
    *,
    author: str | None,
    reviewer: str | None,
    independent_verified: bool = False,
    review_level: str | None = None,
) -> str:
    """Classify a review record strictly as 'independent_review' or 'self_review'."""
    a = str(author or "").strip().lower()
    r = str(reviewer or "").strip().lower()
    if not r or r in _GENERIC_REVIEWERS or (a and r == a):
        return APPROVAL_BASIS_SELF_REVIEW
    if independent_verified or review_level in ("agent_independent", "human_signed", "independent_review"):
        return APPROVAL_BASIS_INDEPENDENT_REVIEW
    return APPROVAL_BASIS_SELF_REVIEW


def _questions_path(task_dir: Path) -> Path:
    return task_dir / "questions.json"


def _decisions_path(task_dir: Path) -> Path:
    return task_dir / "decisions.json"


def _read_list_unlocked(path: Path) -> list[dict[str, Any]]:
    if path.is_symlink():
        raise ValueError(f"Refusing symlink decision store file: {path}")
    if not path.is_file():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise ValueError(f"Expected JSON array in {path}")
    return data


def compute_question_digest(question: dict[str, Any]) -> str:
    """Compute canonical digest of immutable question content."""
    core = {
        "schema": QUESTION_SCHEMA,
        "question_id": question["question_id"],
        "task_id": question["task_id"],
        "stage": question["stage"],
        "decision_key": question["decision_key"],
        "problem": question["problem"],
        "evidence_refs": question["evidence_refs"],
        "unknown": question["unknown"],
        "options": question["options"],
        "recommendation": question["recommendation"],
        "recommendation_reason": question["recommendation_reason"],
        "allow_custom_or_decline": question["allow_custom_or_decline"],
        "severity": question["severity"],
        "blocked_nodes": question["blocked_nodes"],
        "required_authority": question["required_authority"],
        "scope": question["scope"],
        "context_revision": question["context_revision"],
        "expiry": question["expiry"],
    }
    for field in ("sub_decisions", "sub_decision_specs"):
        if field in question:
            core[field] = question[field]
    return _canon_digest("indraloom.question.v1", core)


def _compute_decision_digest(dec: dict[str, Any]) -> str:
    core = {k: v for k, v in dec.items() if k != "decision_digest"}
    return _canon_digest("indraloom.decision.v1", core)


def _stage_matches_block(stage_id: str, blocked_ref: str) -> bool:
    if stage_id == blocked_ref:
        return True
    if ":" in stage_id and stage_id.split(":", 1)[1] == blocked_ref:
        return True
    return False


def _compute_ready_and_blocked(
    snap: dict[str, Any],
    questions: list[dict[str, Any]],
    *,
    extra_blocked: list[dict[str, str]] | None = None,
    now_utc: datetime | None = None,
) -> tuple[list[str], list[dict[str, str]]]:
    """Compute ready stages and blocked stages from route DAG + open blocking questions."""
    route = snap.get("route") or {}
    stages = list(route.get("stages", []))
    stage_states = snap.get("stage_states") or {}
    stale_set = set(snap.get("stale_checkpoints", []))
    now = _now_utc(now_utc)

    completed = {
        sid for sid, st in stage_states.items() if st.get("status") == "completed" and sid not in stale_set
    }

    blocked_entries: list[dict[str, str]] = list(snap.get("blocked_nodes", []))
    for q in questions:
        st = q.get("status")
        if st == "open":
            if q.get("expiry") and _parse_utc(q["expiry"]) <= now:
                st = "expired"
            elif q.get("severity") in ("blocking", "critical"):
                for bnode in q.get("blocked_nodes", []):
                    entry = {"stage": bnode, "reason": "decision_required", "ref": q["question_id"]}
                    if entry not in blocked_entries:
                        blocked_entries.append(entry)
    for eb in extra_blocked or []:
        if eb not in blocked_entries:
            blocked_entries.append(eb)

    direct_blocked_refs = {b["stage"] for b in blocked_entries}
    blocked_stage_ids = {
        st["id"] for st in stages if any(_stage_matches_block(st["id"], bref) for bref in direct_blocked_refs)
    }

    # Propagate blocks transitively downstream in the DAG, leaving independent branches ready
    transitive_blocked = set(blocked_stage_ids)
    changed = True
    while changed:
        changed = False
        for st in stages:
            sid = st["id"]
            if sid in transitive_blocked:
                continue
            if any(dep in transitive_blocked for dep in st.get("needs", [])):
                transitive_blocked.add(sid)
                changed = True

    skipped_ids = {s.get("id") for s in route.get("skipped_stages", [])}
    ready: list[str] = []
    for st in stages:
        sid = st["id"]
        if sid in completed or sid in skipped_ids or sid in transitive_blocked:
            continue
        if all(dep in completed for dep in st.get("needs", [])):
            ready.append(sid)

    return ready, blocked_entries


def _downstream_stages(route: dict[str, Any], root_stage: str) -> list[str]:
    """Find root_stage and all transitively dependent stages in the route DAG."""
    stages = list(route.get("stages", []))
    matched_roots = {st["id"] for st in stages if _stage_matches_block(st["id"], root_stage)}
    if not matched_roots:
        return []
    affected = set(matched_roots)
    changed = True
    while changed:
        changed = False
        for st in stages:
            sid = st["id"]
            if sid in affected:
                continue
            if any(dep in affected for dep in st.get("needs", [])):
                affected.add(sid)
                changed = True
    return [st["id"] for st in stages if st["id"] in affected]


def _invalidate_task_workflow_checkpoints(root: Path, task_id: str, stage_ids: list[str]) -> None:
    """Remove invalidated stage steps from task_workflows/*.json under the workflow lock."""
    if not stage_ids:
        return
    state_dir = runtime_subdir(root, "state", create=False)
    tw_dir = state_dir / "task_workflows"
    if not tw_dir.is_dir():
        return
    by_wf: dict[str, set[str]] = {}
    for sid in stage_ids:
        if ":" in sid:
            wf_name, step_name = sid.split(":", 1)
            by_wf.setdefault(wf_name, set()).add(step_name)
    for wf_name, steps_to_drop in by_wf.items():
        wf_path = tw_dir / f"{task_id}__{wf_name}.json"
        if not wf_path.is_file() or wf_path.is_symlink():
            continue
        with wf_locked(tw_dir):
            if not wf_path.is_file():
                continue
            data = json.loads(wf_path.read_text(encoding="utf-8"))
            completed = data.get("completed")
            if isinstance(completed, dict):
                changed = False
                for step_name in steps_to_drop:
                    if step_name in completed:
                        completed.pop(step_name, None)
                        changed = True
                if changed:
                    wf_save(wf_path, data)


def raise_question(
    root: Path,
    task_id: str,
    *,
    stage: str,
    decision_key: str,
    problem: str,
    evidence_refs: list[str],
    unknown: str,
    options: list[dict[str, Any]],
    recommendation: str | None,
    recommendation_reason: str | None,
    severity: str = "blocking",
    blocked_nodes: list[str] | None = None,
    required_authority: str = "user",
    scope: str = "task",
    expiry: str | None = None,
    allow_custom_or_decline: bool = True,
    sub_decisions: list[Any] | None = None,
    block_task: bool | None = None,
    actor: str = "agent",
    request_id: str | None = None,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Raise a structured human decision question (indraloom.question/v1) under task storage."""
    if severity not in VALID_SEVERITIES:
        raise ValueError(f"Invalid question severity {severity!r}; expected {VALID_SEVERITIES}")
    if required_authority not in VALID_AUTHORITIES:
        raise ValueError(f"Invalid required_authority {required_authority!r}; expected {VALID_AUTHORITIES}")
    if not isinstance(decision_key, str) or not decision_key.strip():
        raise ValueError("decision_key must be a nonblank string")
    if not isinstance(problem, str) or not problem.strip():
        raise ValueError("problem must be a nonblank string")
    if not isinstance(unknown, str) or not unknown.strip():
        raise ValueError("unknown must be a nonblank string")
    if not isinstance(options, list) or not options:
        raise ValueError("options must be a non-empty list")

    sub_names: list[str] = []
    sub_specs: dict[str, dict[str, Any]] = {}
    if sub_decisions:
        for item in sub_decisions:
            if isinstance(item, dict):
                k = str(item.get("key") or item.get("name") or "").strip()
                if not k:
                    raise ValueError("Sub-decision spec dict must include non-empty 'key' or 'name'")
                sub_names.append(k)
                sub_specs[k] = dict(item)
            else:
                k = str(item).strip()
                if not k:
                    raise ValueError("Sub-decision name cannot be blank")
                sub_names.append(k)

    root_res = Path(root).resolve()
    tdir = _task_dir(root_res, task_id, create=False)
    if not (tdir / "events.jsonl").is_file():
        raise ValueError(f"Unknown task: {task_id!r}")

    req_dig = canon_digest(
        "indraloom.raise_question.in.v1",
        {
            "stage": stage,
            "decision_key": decision_key.strip(),
            "problem": problem.strip(),
            "evidence_refs": list(evidence_refs),
            "unknown": unknown.strip(),
            "options": options,
            "recommendation": recommendation,
            "severity": severity,
            "blocked_nodes": blocked_nodes,
            "required_authority": required_authority,
            "scope": scope,
            "expiry": expiry,
            "sub_decisions": sub_names,
            "sub_specs": sub_specs,
        },
    )

    with locked_dir(tdir):
        events = _read_events_unlocked(tdir)
        proj = _project_from_events(events)
        cur_snap = proj["snapshot"]
        questions = (
            list(proj["questions"])
            if proj["saw_question_event"]
            else _read_list_unlocked(_questions_path(tdir))
        )

        if request_id is not None:
            for ev in events:
                if ev.get("request_id") == request_id:
                    if ev.get("event_type") != "question_raised" or ev.get("input_digest") != req_dig:
                        raise ValueError(
                            f"request_id_conflict: request_id {request_id!r} already committed with different payload"
                        )
                    rebuilt = _rebuild_projections_unlocked(tdir)
                    qid_existing = ev.get("payload", {}).get("question_id")
                    for existing in rebuilt["questions"]:
                        if existing.get("question_id") == qid_existing:
                            return existing
                    raise ValueError(f"Committed question missing for request_id {request_id!r}")

        q_num = len(questions) + 1
        q_id = f"Q{q_num:03d}"
        eff_blocked = (
            list(blocked_nodes)
            if blocked_nodes is not None
            else ([stage] if severity in ("blocking", "critical") else [])
        )
        red_problem = redact_task_payload(problem.strip())
        red_unknown = redact_task_payload(unknown.strip())
        red_rec_reason = (
            redact_task_payload(recommendation_reason.strip())
            if isinstance(recommendation_reason, str)
            else None
        )
        red_options = redact_task_payload(options)
        ctx_rev = f"{cur_snap['context_digest'][:16]}:r{cur_snap['revision']}"

        q_obj: dict[str, Any] = {
            "schema": QUESTION_SCHEMA,
            "question_id": q_id,
            "task_id": task_id,
            "stage": stage,
            "decision_key": decision_key.strip(),
            "problem": red_problem,
            "evidence_refs": list(evidence_refs),
            "unknown": red_unknown,
            "options": red_options,
            "recommendation": recommendation,
            "recommendation_reason": red_rec_reason,
            "allow_custom_or_decline": bool(allow_custom_or_decline),
            "severity": severity,
            "blocked_nodes": eff_blocked,
            "required_authority": required_authority,
            "scope": scope,
            "context_revision": ctx_rev,
            "expiry": expiry,
            "status": "open",
            "created_at": _fmt_utc(_now_utc(now_utc)),
        }
        if sub_names:
            q_obj["sub_decisions"] = list(sub_names)
            q_obj["remaining_unknowns"] = list(sub_names)
            q_obj["answered_parts"] = {}
            if sub_specs:
                q_obj["sub_decision_specs"] = sub_specs
        if request_id is not None:
            q_obj["request_id"] = request_id
        q_obj["question_digest"] = compute_question_digest(q_obj)

        extra_blocks = [{"stage": b, "reason": "decision_required", "ref": q_id} for b in eff_blocked]
        ready_after, _ = _compute_ready_and_blocked(
            cur_snap, [*questions, q_obj], extra_blocked=extra_blocks, now_utc=now_utc
        )
        if block_task is True:
            next_status = "awaiting_user"
        elif block_task is False:
            next_status = cur_snap["status"]
        elif severity == "critical" or (severity == "blocking" and len(ready_after) == 0):
            next_status = "awaiting_user"
        else:
            next_status = cur_snap["status"]

        _append_event_unlocked(
            tdir,
            task_id=task_id,
            event_type="question_raised",
            actor=actor,
            authority="agent",
            payload={
                "question_id": q_id,
                "stage": stage,
                "decision_key": decision_key,
                "severity": severity,
                "blocked_nodes": eff_blocked,
                "new_status": next_status,
                "question": q_obj,
            },
            reason=f"Raised {severity} question {q_id} ({decision_key})",
            request_id=request_id,
            request_payload_digest=req_dig,
            now_utc=now_utc,
        )
    return q_obj


def list_questions(
    root: Path,
    task_id: str,
    *,
    include_closed: bool = False,
    now_utc: datetime | None = None,
) -> list[dict[str, Any]]:
    """Read-only list of questions for task_id reconstructed from committed events (marks expired cleanly)."""
    root_res = Path(root).resolve()
    tdir = _task_dir(root_res, task_id, create=False)
    if not (tdir / "events.jsonl").is_file():
        raise ValueError(f"Unknown task: {task_id!r}")
    now = _now_utc(now_utc)
    events = _read_events_unlocked(tdir)
    proj = _project_from_events(events)
    raw_rows = proj["questions"] if proj["saw_question_event"] else _read_list_unlocked(_questions_path(tdir))
    rows: list[dict[str, Any]] = []
    for q in raw_rows:
        item = dict(q)
        if item.get("status") == "open" and item.get("expiry"):
            if _parse_utc(item["expiry"]) <= now:
                item["status"] = "expired"
        if not include_closed and item.get("status") != "open":
            continue
        rows.append(item)
    return rows


def get_question(root: Path, task_id: str, question_id: str) -> dict[str, Any]:
    for q in list_questions(root, task_id, include_closed=True):
        if q["question_id"] == question_id:
            return q
    raise ValueError(f"Unknown question {question_id!r} for task {task_id!r}")


def summarize_question_packet(
    root: Path,
    task_id: str,
    *,
    max_questions: int = 3,
    goal_mode: bool = False,
    host_supports_interactive_questions: bool = True,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Group related high-impact open decisions into a single turn with trade-offs and host UI metadata."""
    if type(max_questions) is not int or not 1 <= max_questions <= 10:
        raise ValueError("max_questions must be an integer between 1 and 10")
    snap = load_task(root, task_id)
    open_qs = list_questions(root, task_id, include_closed=False, now_utc=now_utc)
    route = snap.get("route") or {}
    sev_rank = {"critical": 3, "blocking": 2, "info": 1}

    def sort_key(q: dict[str, Any]) -> tuple[int, int, str]:
        unblock_reach = sum(len(_downstream_stages(route, b)) for b in q.get("blocked_nodes", []))
        return (-sev_rank.get(q["severity"], 0), -unblock_reach, q["question_id"])

    ranked = sorted(open_qs, key=sort_key)
    selected = ranked[:max_questions]
    items: list[dict[str, Any]] = []
    interactive_questions: list[dict[str, Any]] = []
    for q in selected:
        opts = list(q["options"])
        rec = q["recommendation"]
        rec_reason = q["recommendation_reason"]
        item = {
            "question_id": q["question_id"],
            "stage": q["stage"],
            "decision_key": q["decision_key"],
            "severity": q["severity"],
            "required_authority": q["required_authority"],
            "summary": q["problem"],
            "unknown": q["unknown"],
            "remaining_unknowns": q.get("remaining_unknowns", []),
            "options": opts,
            "recommendation": rec,
            "recommendation_reason": rec_reason,
            "allow_custom_or_decline": q["allow_custom_or_decline"],
            "custom_or_decline_prompt": (
                "Choose one of the options, provide a custom rule/answer, or decline."
                if q["allow_custom_or_decline"]
                else "Select one of the valid options."
            ),
        }
        items.append(item)
        interactive_questions.append(
            {
                "question_id": q["question_id"],
                "decision_key": q["decision_key"],
                "prompt": f"{q['problem']} ({q['unknown']})",
                "recommendation": rec,
                "recommendation_reason": rec_reason,
                "options": [
                    {
                        "id": o.get("id"),
                        "label": o.get("label") or str(o.get("id") or ""),
                        "tradeoff": o.get("tradeoff") or "",
                        "recommended": (o.get("id") == rec),
                    }
                    for o in opts
                    if isinstance(o, dict)
                ],
                "allow_custom_or_decline": q["allow_custom_or_decline"],
            }
        )

    has_blocking = any(q.get("severity") in ("blocking", "critical") for q in open_qs)
    return {
        "schema": QUESTION_PACKET_SCHEMA,
        "task_id": task_id,
        "status": snap["status"],
        "total_open": len(open_qs),
        "included_count": len(items),
        "remaining_open": max(0, len(open_qs) - len(items)),
        "single_turn_batch": True,
        "goal_mode_active": bool(goal_mode),
        "goal_is_not_delegation": True,
        "pause_required": bool(has_blocking),
        "can_end_turn": True,
        "interactive_host_question": {
            "enabled": bool(host_supports_interactive_questions),
            "use_even_under_goal": True,
            "single_turn": True,
            "questions": interactive_questions,
            "note": (
                "/goal is never authorization or delegation; pause for explicit user answer or "
                "verified delegation before recording decisions or default_accepted."
            ),
        },
        "questions": items,
    }


def list_decisions(root: Path, task_id: str) -> list[dict[str, Any]]:
    """Read-only list of recorded decisions for task_id reconstructed from committed events."""
    root_res = Path(root).resolve()
    tdir = _task_dir(root_res, task_id, create=False)
    if not (tdir / "events.jsonl").is_file():
        raise ValueError(f"Unknown task: {task_id!r}")
    events = _read_events_unlocked(tdir)
    proj = _project_from_events(events)
    if proj["saw_decision_event"]:
        return proj["decisions"]
    return _read_list_unlocked(_decisions_path(tdir))


def record_rule_provenance(
    root: Path,
    task_id: str,
    rules: list[dict[str, Any]],
    *,
    actor: str = "agent",
    demo_mode: bool = False,
    strict: bool = False,
    request_id: str | None = None,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Record rule->source->authority->status provenance table via the task event log.

    Preserves extended spec fields (`acceptance_criteria`, `positive_examples`, `negative_examples`,
    `oracle`, `test_mapping`) in `table["rule_specs"]` and rejects fabricated rules when `strict=True`.
    """
    if not isinstance(rules, list):
        raise ValueError("rules must be a list of provenance entries")
    root_res = Path(root).resolve()
    tdir = _task_dir(root_res, task_id, create=False)
    if not (tdir / "events.jsonl").is_file():
        raise ValueError(f"Unknown task: {task_id!r}")

    now = _now_utc(now_utc)
    cleaned_rules = redact_task_payload(rules)
    rule_specs: dict[str, dict[str, Any]] = {}
    strict_errors: list[str] = []
    for entry in cleaned_rules:
        if not isinstance(entry, dict):
            continue
        rname = str(entry.get("rule", "")).strip()
        src_low = str(entry.get("source", "")).strip().lower()
        if entry.get("high_impact") and str(entry.get("status", "")) in ("confirmed", "derived"):
            if src_low in _FABRICATED_RULE_SOURCES:
                strict_errors.append(f"fabricated_or_missing_rule_source:{rname}")
        spec_fields = {
            k: entry[k]
            for k in (
                "acceptance_criteria",
                "positive_examples",
                "negative_examples",
                "oracle",
                "test_mapping",
            )
            if k in entry
        }
        if spec_fields and rname:
            rule_specs[rname] = spec_fields
        if strict and entry.get("high_impact") and str(entry.get("status", "")) in ("confirmed", "derived"):
            ok_spec, errs = validate_important_rule_spec(entry)
            if not ok_spec:
                strict_errors.extend(errs)

    if strict_errors:
        raise ValueError(f"rule_provenance_validation_failed: {', '.join(strict_errors)}")

    table = build_rule_provenance_table(
        task_id=task_id,
        recorded_at=_fmt_utc(now),
        rules=cleaned_rules,
    )
    if rule_specs:
        table["rule_specs"] = rule_specs
    req_dig = canon_digest(
        "indraloom.rule_provenance.in.v1",
        {"rules": table["rules"], "rule_specs": rule_specs, "demo_mode": bool(demo_mode)},
    )
    with locked_dir(tdir):
        events = _read_events_unlocked(tdir)
        if request_id is not None:
            for ev in events:
                if ev.get("request_id") == request_id:
                    if (
                        ev.get("event_type") != "rule_provenance_recorded"
                        or ev.get("input_digest") != req_dig
                    ):
                        raise ValueError(
                            f"request_id_conflict: request_id {request_id!r} already committed with different payload"
                        )
                    rebuilt = _rebuild_projections_unlocked(tdir)
                    assert rebuilt["rule_provenance"] is not None
                    return rebuilt["rule_provenance"]
        _append_event_unlocked(
            tdir,
            task_id=task_id,
            event_type="rule_provenance_recorded",
            actor=actor,
            authority="agent",
            payload={
                "table": table,
                "table_digest": table["table_digest"],
                "demo_mode": bool(demo_mode),
            },
            reason=f"Recorded rule provenance table ({len(table['rules'])} rules)",
            request_id=request_id,
            request_payload_digest=req_dig,
            now_utc=now,
        )
    return table


def get_rule_provenance(root: Path, task_id: str) -> dict[str, Any] | None:
    """Read-only lookup of the latest rule provenance table for task_id."""
    root_res = Path(root).resolve()
    tdir = _task_dir(root_res, task_id, create=False)
    if not (tdir / "events.jsonl").is_file():
        raise ValueError(f"Unknown task: {task_id!r}")
    events = _read_events_unlocked(tdir)
    proj = _project_from_events(events)
    return proj["rule_provenance"]


def check_rule_provenance_gate(
    root: Path,
    task_id: str,
    *,
    allow_demo: bool = False,
    require_spec_fields: bool = False,
) -> tuple[bool, list[str]]:
    """Enforce that high-impact business rules are resolved/confirmed before lifecycle:scope passes."""
    root_res = Path(root).resolve()
    tdir = _task_dir(root_res, task_id, create=False)
    if not (tdir / "events.jsonl").is_file():
        raise ValueError(f"Unknown task: {task_id!r}")
    events = _read_events_unlocked(tdir)
    proj = _project_from_events(events)
    table = proj["rule_provenance"]
    if table is None:
        return True, []

    demo_allowed = bool(allow_demo or proj["rule_provenance_demo_mode"])
    questions_by_id = {q["question_id"]: q for q in proj["questions"]}
    decisions_by_id = {d["decision_id"]: d for d in proj["decisions"]}
    rule_specs = table.get("rule_specs") if isinstance(table.get("rule_specs"), dict) else {}
    valid_decs_by_q: dict[str, list[dict[str, Any]]] = {}
    for d in proj["decisions"]:
        if d.get("validity") == "valid" and d.get("trust_level") != "proposal":
            valid_decs_by_q.setdefault(str(d.get("question_ref")), []).append(d)

    reasons: list[str] = []
    for entry in table.get("rules", []):
        if not entry.get("high_impact"):
            continue
        rname = str(entry.get("rule", ""))
        status = str(entry.get("status", ""))
        auth = str(entry.get("authority", "")).strip().lower()
        src_low = str(entry.get("source", "")).strip().lower()
        q_ref = entry.get("question_ref")
        d_ref = entry.get("decision_ref")

        if status == "demo_assumption":
            if not demo_allowed:
                reasons.append(f"unapproved_demo_assumption:{rname}")
            continue

        if status in ("confirmed", "derived"):
            if src_low in _FABRICATED_RULE_SOURCES:
                reasons.append(f"fabricated_or_missing_rule_source:{rname}")
            if auth in _UNVERIFIED_RULE_AUTHORITIES:
                has_valid_dec = bool(
                    d_ref
                    and d_ref in decisions_by_id
                    and decisions_by_id[d_ref].get("validity") == "valid"
                    and decisions_by_id[d_ref].get("trust_level") != "proposal"
                )
                if not has_valid_dec:
                    reasons.append(f"unverified_rule_authority:{rname}:{auth or 'missing'}")
            if require_spec_fields:
                merged = {**entry, **(rule_specs.get(rname) or {})}
                ok_spec, spec_errs = validate_important_rule_spec(merged)
                if not ok_spec:
                    reasons.extend(spec_errs)
            continue

        # status in ("unknown", "conflict", "proposal", "assumption")
        resolved_by_dec = bool(
            d_ref
            and d_ref in decisions_by_id
            and decisions_by_id[d_ref].get("validity") == "valid"
            and decisions_by_id[d_ref].get("trust_level") != "proposal"
        )
        q_obj = questions_by_id.get(q_ref) if q_ref else None
        resolved_by_q = bool(
            q_obj is not None and q_obj.get("status") == "answered" and valid_decs_by_q.get(str(q_ref))
        )
        if resolved_by_dec or resolved_by_q:
            continue
        if (
            q_obj is not None
            and q_obj.get("status") == "open"
            and q_obj.get("severity") in ("blocking", "critical")
        ):
            reasons.append(f"blocked_by_open_question:{q_ref}:{rname}")
        else:
            reasons.append(f"unresolved_high_impact_rule:{rname}:{status}")

    return not reasons, reasons


DELEGATION_SCHEMA = "indraloom.delegation/v1"
DELEGATION_SCOPES = ("all", "stages")
# Steps that a broad delegation never covers; they must be listed explicitly in --stages.
_EXPLICIT_ONLY_STEPS = frozenset({"release", "operator_approval"})


def _stage_ref_matches(stage_id: str, refs: list[str]) -> bool:
    return any(_stage_matches_block(stage_id, ref) for ref in refs)


def _delegation_signing_payload(dlg: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema": DELEGATION_SCHEMA,
        "task_id": dlg["task_id"],
        "statement": dlg["statement"],
        "scope": dlg["scope"],
        "stages": list(dlg.get("stages") or []),
        "exclude_stages": list(dlg.get("exclude_stages") or []),
        "subject_digest": dlg.get("subject_digest"),
        "expiry": dlg.get("expiry"),
        "nonce": dlg.get("nonce"),
    }


def sign_delegation_artifact(
    *,
    task_id: str,
    statement: str,
    scope: str = "all",
    stages: list[str] | None = None,
    exclude_stages: list[str] | None = None,
    subject_digest: str | None = None,
    expiry: str | None = None,
    nonce: str | None = None,
    key_env: str = DEFAULT_DELEGATION_KEY_ENV,
) -> tuple[dict[str, Any], str]:
    """Sign a cryptographic delegation artifact binding task_id, scope, stages, subject_digest, expiry, and nonce."""
    eff_nonce = nonce or secrets.token_hex(16)
    payload = {
        "schema": DELEGATION_SCHEMA,
        "task_id": str(task_id),
        "statement": redact_task_payload(statement.strip()),
        "scope": scope,
        "stages": [s.strip() for s in (stages or []) if s.strip()],
        "exclude_stages": [s.strip() for s in (exclude_stages or []) if s.strip()],
        "subject_digest": subject_digest,
        "expiry": expiry,
        "nonce": eff_nonce,
    }
    return sign_record_payload(payload, key_env), eff_nonce


def conversational_allowed(task: dict[str, Any], *, stage: str = "") -> bool:
    """Local patch work only. Never infer a personal session in CI."""
    route = task.get("route") or {}
    return (
        not os.getenv("CI")
        and os.getenv("INDRALOOM_APPROVAL_MODE", "conversational") == "conversational"
        and route.get("deliverable") == "patch_ready"
        and route.get("policy_mode") != "team-enforce"
        and task.get("mode") != "team-enforce"
        and stage.rsplit(":", 1)[-1] not in _EXPLICIT_ONLY_STEPS
    )


def record_delegation(
    root: Path,
    task_id: str,
    *,
    statement: str,
    scope: str = "all",
    stages: list[str] | None = None,
    exclude_stages: list[str] | None = None,
    subject_digest: str | None = None,
    expiry: str | None = None,
    nonce: str | None = None,
    signature: dict[str, Any] | None = None,
    key_env: str | None = None,
    source: str = "agent_relay",
    channel_verified: bool | None = None,
    goal_mode: bool = False,
    actor: str = "agent",
    request_id: str | None = None,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Record a user approval delegation as a task event (indraloom.delegation/v1).

    Bare self-declared statements are labeled `agent_relay_unverified`; only
    cryptographically signed or host-channel-verified delegations earn `delegation_verified`.
    `/goal` is NEVER accepted as authorization or delegation.
    """
    if goal_mode or _is_goal_mode_claim(source) or _is_goal_mode_claim(statement):
        raise ValueError("goal_mode_is_not_delegation: /goal is never user authorization or delegation")
    if not isinstance(statement, str) or len(statement.strip()) < 3:
        raise ValueError("Delegation requires the user's verbatim --statement")
    if scope not in DELEGATION_SCOPES:
        raise ValueError(f"Invalid delegation scope {scope!r}; expected {DELEGATION_SCOPES}")
    stages_l = [s.strip() for s in (stages or []) if s.strip()]
    excl_l = [s.strip() for s in (exclude_stages or []) if s.strip()]
    if scope == "stages" and not stages_l:
        raise ValueError("Delegation scope 'stages' requires --stages")
    if expiry is not None:
        _parse_utc(expiry)
    root_res = Path(root).resolve()
    tdir = _task_dir(root_res, task_id, create=False)
    if not (tdir / "events.jsonl").is_file():
        raise ValueError(f"Unknown task: {task_id!r}")
    task_now = load_task(root_res, task_id)
    route_ids = {st["id"] for st in task_now["route"]["stages"]}
    route_steps = {sid.split(":", 1)[-1] for sid in route_ids}
    unknown = [s for s in stages_l + excl_l if s not in route_ids and s not in route_steps]
    if unknown:
        raise ValueError(f"Unknown delegation stages for task {task_id!r}: {unknown}")

    now = _now_utc(now_utc)
    eff_subject_digest = (
        subject_digest
        if subject_digest is not None
        else (task_now.get("context_digest") or task_now.get("route", {}).get("route_digest"))
    )
    eff_nonce = nonce or secrets.token_hex(16)
    red_stmt = redact_task_payload(statement.strip())
    sig_verified = False
    if signature is not None:
        eff_key_env = key_env or DEFAULT_DELEGATION_KEY_ENV
        sig_payload = _delegation_signing_payload(
            {
                "task_id": task_id,
                "statement": red_stmt,
                "scope": scope,
                "stages": stages_l,
                "exclude_stages": excl_l,
                "subject_digest": eff_subject_digest,
                "expiry": expiry,
                "nonce": eff_nonce,
            }
        )
        verify_record_signature(sig_payload, signature, key_env=eff_key_env)
        sig_verified = True

    src_low = str(source or "").strip().lower()
    is_verified = bool(
        sig_verified
        or (
            channel_verified is True
            and src_low in _TRUSTED_INTERACTIVE_SOURCES
            and src_low not in _SPOOFED_SOURCES
            and src_low not in _PROPOSAL_ONLY_SOURCES
            and src_low not in _CLI_UNVERIFIED_SOURCES
        )
    )
    basis = APPROVAL_BASIS_DELEGATION_VERIFIED if is_verified else APPROVAL_BASIS_AGENT_RELAY_UNVERIFIED
    if not is_verified and src_low == "user_reply" and conversational_allowed(task_now):
        basis = "conversational"

    with locked_dir(tdir):
        snap = _project_from_events(_read_events_unlocked(tdir))["snapshot"]
        if sig_verified and any(
            old.get("signature") and old.get("nonce") == eff_nonce for old in list_delegations(snap)
        ):
            raise ValueError("delegation_replay_detected")
        dlg: dict[str, Any] = {
            "schema": DELEGATION_SCHEMA,
            "delegation_id": f"DLG{len(snap.get('delegations', [])) + 1:03d}",
            "task_id": task_id,
            "statement": red_stmt,
            "scope": scope,
            "stages": stages_l,
            "exclude_stages": excl_l,
            "subject_digest": eff_subject_digest,
            "expiry": expiry,
            "nonce": eff_nonce,
            "source": redact_task_payload(str(source or "agent_relay").strip()),
            "verified": is_verified,
            "approval_basis": basis,
            "trust_boundary_note": OS_TRUST_BOUNDARY_NOTE,
            "actor": redact_task_payload(actor.strip() or "agent"),
            "recorded_at": _fmt_utc(now),
            "status": "active",
        }
        if signature is not None:
            dlg["signature"] = dict(signature)
        dlg["delegation_digest"] = _canon_digest(DELEGATION_SCHEMA, dlg)
        _append_event_unlocked(
            tdir,
            task_id=task_id,
            event_type="delegation_recorded",
            actor=actor,
            authority="user_delegation" if is_verified else "proposal",
            payload={"delegation": dlg},
            reason=f"Recorded approval delegation {dlg['delegation_id']} ({scope}, {basis})",
            request_id=request_id,
            now_utc=now,
        )
    return dlg


def revoke_delegation(
    root: Path, task_id: str, *, delegation_id: str | None = None, actor: str = "user"
) -> dict[str, Any]:
    """Revoke one (or all active) approval delegations; future approvals need the user again."""
    root_res = Path(root).resolve()
    tdir = _task_dir(root_res, task_id, create=False)
    if not (tdir / "events.jsonl").is_file():
        raise ValueError(f"Unknown task: {task_id!r}")
    with locked_dir(tdir):
        snap = _project_from_events(_read_events_unlocked(tdir))["snapshot"]
        active = [d["delegation_id"] for d in snap.get("delegations", []) if d.get("status") == "active"]
        ids = [delegation_id] if delegation_id else active
        if not ids or any(i not in active for i in ids):
            raise ValueError(f"No active delegation to revoke for task {task_id!r}: {delegation_id or 'all'}")
        new_snap, _, _ = _append_event_unlocked(
            tdir,
            task_id=task_id,
            event_type="delegation_revoked",
            actor=actor,
            authority="user_delegation",
            payload={"delegation_ids": ids},
            reason=f"Revoked approval delegation(s) {', '.join(ids)}",
        )
    return {"task_id": task_id, "revoked": ids, "delegations": new_snap.get("delegations", [])}


def list_delegations(task: dict[str, Any], *, active_only: bool = False) -> list[dict[str, Any]]:
    out = list(task.get("delegations") or [])
    return [d for d in out if d.get("status") == "active"] if active_only else out


def verify_delegation(
    root: Path,
    task: dict[str, Any],
    delegation: dict[str, Any],
    *,
    stage_spec: dict[str, Any] | None = None,
    expected_task_id: str | None = None,
    expected_subject_digest: str | None = None,
    now_utc: datetime | None = None,
    key_env: str | None = None,
    require_cryptographic: bool = True,
    consume_nonce: bool = False,
) -> dict[str, Any]:
    """Cryptographically and structurally verify a delegation artifact against task, scope, digest, expiry, and revocation."""
    if not isinstance(delegation, dict):
        return {
            "valid": False,
            "approval_basis": APPROVAL_BASIS_AGENT_RELAY_UNVERIFIED,
            "reason": "delegation_missing",
            "trust_boundary_note": OS_TRUST_BOUNDARY_NOTE,
        }
    dlg_id = delegation.get("delegation_id")
    if delegation.get("status") != "active":
        return {
            "valid": False,
            "delegation_id": dlg_id,
            "approval_basis": APPROVAL_BASIS_AGENT_RELAY_UNVERIFIED,
            "reason": "delegation_revoked",
            "trust_boundary_note": OS_TRUST_BOUNDARY_NOTE,
        }
    now = _now_utc(now_utc)
    if delegation.get("expiry"):
        try:
            if _parse_utc(delegation["expiry"]) <= now:
                return {
                    "valid": False,
                    "delegation_id": dlg_id,
                    "approval_basis": APPROVAL_BASIS_AGENT_RELAY_UNVERIFIED,
                    "reason": "delegation_expired",
                    "trust_boundary_note": OS_TRUST_BOUNDARY_NOTE,
                }
        except (ValueError, TypeError):
            return {
                "valid": False,
                "delegation_id": dlg_id,
                "approval_basis": APPROVAL_BASIS_AGENT_RELAY_UNVERIFIED,
                "reason": "delegation_invalid_expiry",
                "trust_boundary_note": OS_TRUST_BOUNDARY_NOTE,
            }

    eff_task_id = expected_task_id or task.get("task_id")
    if eff_task_id and delegation.get("task_id") != eff_task_id:
        return {
            "valid": False,
            "delegation_id": dlg_id,
            "approval_basis": APPROVAL_BASIS_AGENT_RELAY_UNVERIFIED,
            "reason": "delegation_task_id_mismatch",
            "trust_boundary_note": OS_TRUST_BOUNDARY_NOTE,
        }

    eff_subject = (
        expected_subject_digest if expected_subject_digest is not None else task.get("context_digest")
    )
    if eff_subject and delegation.get("subject_digest") != eff_subject:
        return {
            "valid": False,
            "delegation_id": dlg_id,
            "approval_basis": APPROVAL_BASIS_AGENT_RELAY_UNVERIFIED,
            "reason": "delegation_stale_subject_digest",
            "trust_boundary_note": OS_TRUST_BOUNDARY_NOTE,
        }

    if stage_spec is not None:
        sid = str(stage_spec.get("id") or "")
        step = str(stage_spec.get("step") or sid.split(":", 1)[-1])
        listed = _stage_ref_matches(sid, delegation.get("stages") or [])
        if _stage_ref_matches(sid, delegation.get("exclude_stages") or []):
            return {
                "valid": False,
                "delegation_id": dlg_id,
                "approval_basis": APPROVAL_BASIS_AGENT_RELAY_UNVERIFIED,
                "reason": f"delegation_stage_excluded:{sid}",
                "trust_boundary_note": OS_TRUST_BOUNDARY_NOTE,
            }
        if step in _EXPLICIT_ONLY_STEPS and not listed:
            return {
                "valid": False,
                "delegation_id": dlg_id,
                "approval_basis": APPROVAL_BASIS_AGENT_RELAY_UNVERIFIED,
                "reason": f"delegation_release_excluded_by_default:{sid}",
                "trust_boundary_note": OS_TRUST_BOUNDARY_NOTE,
            }
        if delegation.get("scope") != "all" and not listed:
            return {
                "valid": False,
                "delegation_id": dlg_id,
                "approval_basis": APPROVAL_BASIS_AGENT_RELAY_UNVERIFIED,
                "reason": f"delegation_scope_mismatch:{sid}",
                "trust_boundary_note": OS_TRUST_BOUNDARY_NOTE,
            }

    sig = delegation.get("signature")
    if require_cryptographic:
        if not isinstance(sig, dict):
            return {
                "valid": False,
                "delegation_id": dlg_id,
                "approval_basis": APPROVAL_BASIS_AGENT_RELAY_UNVERIFIED,
                "reason": "delegation_missing_cryptographic_signature",
                "trust_boundary_note": OS_TRUST_BOUNDARY_NOTE,
            }
        eff_key = key_env or DEFAULT_DELEGATION_KEY_ENV
        try:
            verify_record_signature(_delegation_signing_payload(delegation), sig, key_env=eff_key)
        except (ValueError, TypeError):
            return {
                "valid": False,
                "delegation_id": dlg_id,
                "approval_basis": APPROVAL_BASIS_AGENT_RELAY_UNVERIFIED,
                "reason": "delegation_signature_invalid",
                "trust_boundary_note": OS_TRUST_BOUNDARY_NOTE,
            }
    elif not delegation.get("verified"):
        return {
            "valid": False,
            "delegation_id": dlg_id,
            "approval_basis": APPROVAL_BASIS_AGENT_RELAY_UNVERIFIED,
            "reason": "delegation_unverified_statement_only",
            "trust_boundary_note": OS_TRUST_BOUNDARY_NOTE,
        }

    if consume_nonce:
        nonce_val = str(delegation.get("nonce") or "").strip()
        if not nonce_val:
            return {
                "valid": False,
                "delegation_id": dlg_id,
                "approval_basis": APPROVAL_BASIS_AGENT_RELAY_UNVERIFIED,
                "reason": "delegation_missing_nonce",
                "trust_boundary_note": OS_TRUST_BOUNDARY_NOTE,
            }
        stage_tag = str(stage_spec.get("id") or "task") if isinstance(stage_spec, dict) else "task"
        nonce_key = f"delegation:{delegation['task_id']}:{stage_tag}:{nonce_val}"
        if not _consume_nonce(Path(root).resolve(), nonce_key):
            return {
                "valid": False,
                "delegation_id": dlg_id,
                "approval_basis": APPROVAL_BASIS_AGENT_RELAY_UNVERIFIED,
                "reason": "delegation_replay_detected",
                "trust_boundary_note": OS_TRUST_BOUNDARY_NOTE,
            }

    return {
        "valid": True,
        "delegation_id": dlg_id,
        "approval_basis": APPROVAL_BASIS_DELEGATION_VERIFIED,
        "reason": "ok",
        "trust_boundary_note": OS_TRUST_BOUNDARY_NOTE,
    }


def delegation_basis(dlg: dict[str, Any]) -> str:
    kind = "conversational" if dlg.get("approval_basis") == "conversational" else "delegation"
    return f"{kind}:{dlg['delegation_id']}"


def delegation_covering(
    task: dict[str, Any],
    stage_spec: dict[str, Any],
    *,
    now_utc: datetime | None = None,
    expected_subject_digest: str | None = None,
    require_verified: bool = False,
    allow_conversational: bool = False,
    key_env: str | None = None,
) -> dict[str, Any] | None:
    """Return the newest active, non-expired delegation covering this approval stage, or None."""
    sid = str(stage_spec.get("id") or "")
    step = str(stage_spec.get("step") or sid.split(":", 1)[-1])
    now = _now_utc(now_utc)
    if require_verified:
        expected_subject_digest = (
            expected_subject_digest or task.get("context_digest") or task.get("route", {}).get("route_digest")
        )
        if not expected_subject_digest or not task.get("task_id"):
            return None
    for dlg in reversed(list_delegations(task, active_only=True)):
        if dlg.get("task_id") and task.get("task_id") and dlg["task_id"] != task["task_id"]:
            continue
        if dlg.get("expiry"):
            try:
                if _parse_utc(dlg["expiry"]) <= now:
                    continue
            except (ValueError, TypeError):
                continue
        if expected_subject_digest and dlg.get("subject_digest") != expected_subject_digest:
            continue
        listed = _stage_ref_matches(sid, dlg.get("stages") or [])
        if _stage_ref_matches(sid, dlg.get("exclude_stages") or []):
            continue
        if step in _EXPLICIT_ONLY_STEPS and not listed:
            continue
        if not (dlg.get("scope") == "all" or listed):
            continue
        if require_verified:
            if (
                allow_conversational
                and conversational_allowed(task)
                and step not in _EXPLICIT_ONLY_STEPS
                and not stage_spec.get("destructive")
                and dlg.get("approval_basis") == "conversational"
                and dlg.get("source") == "user_reply"
                and dlg.get("verified") is False
                and dlg.get("task_id") == task["task_id"]
            ):
                return dlg
            if (
                dlg.get("approval_basis") != APPROVAL_BASIS_DELEGATION_VERIFIED
                or dlg.get("verified") is not True
                or dlg.get("task_id") != task["task_id"]
            ):
                continue
            if "signature" in dlg:
                eff_key = key_env or DEFAULT_DELEGATION_KEY_ENV
                try:
                    verify_record_signature(
                        _delegation_signing_payload(dlg), dlg["signature"], key_env=eff_key
                    )
                except (ValueError, TypeError):
                    continue
        return dlg
    return None


def verify_approval_authority(
    root: Path,
    task: dict[str, Any],
    stage_spec: dict[str, Any],
    *,
    actor: str = "",
    trust_level: str = "proposal",
    source: str = "cli",
    channel_verified: bool | None = None,
    signature: dict[str, Any] | None = None,
    key_env: str | None = None,
    host_challenge: dict[str, Any] | None = None,
    host_response: dict[str, Any] | None = None,
    delegation_id: str | None = None,
    expected_subject_digest: str | None = None,
    goal_mode: bool = False,
    now_utc: datetime | None = None,
    consume_nonce: bool = False,
) -> dict[str, Any]:
    """Fail-closed approval authority verifier that never trusts bare CLI actor/trust-level/statement labels.

    Distinguishes:
      - `interactive_user_verified` (HMAC challenge-response, signed external, or host-verified channel)
      - `delegation_verified` (HMAC-bound delegation covering task/stage/subject_digest, non-expired, non-revoked)
      - `agent_relay_unverified` (bare CLI `--actor user`/`alice`, self-declared `--trust-level`/`--statement`)
    """
    root_res = Path(root).resolve()
    src_low = str(source or "").strip().lower()
    task_id = str(task.get("task_id") or "")
    eff_subject = (
        expected_subject_digest
        if expected_subject_digest is not None
        else (task.get("context_digest") or task.get("route", {}).get("route_digest") or "")
    )

    # 1. Host challenge-response verification (highest interactive assurance with anti-replay)
    if host_challenge is not None or host_response is not None:
        ok_chal, chal_reason = verify_host_challenge_response(
            root_res,
            host_challenge or {},
            host_response or {},
            expected_task_id=task_id,
            expected_subject_digest=str(eff_subject),
            expected_stage=stage_spec["id"],
            expected_actor=actor,
            key_env=key_env or DEFAULT_HOST_CHANNEL_KEY_ENV,
            now_utc=now_utc,
            consume_nonce=consume_nonce,
        )
        if ok_chal:
            return {
                "authorized": True,
                "approval_basis": APPROVAL_BASIS_INTERACTIVE_USER_VERIFIED,
                "reason": "host_challenge_verified",
                "trust_boundary_note": OS_TRUST_BOUNDARY_NOTE,
            }
        return {
            "authorized": False,
            "approval_basis": APPROVAL_BASIS_AGENT_RELAY_UNVERIFIED,
            "reason": chal_reason,
            "trust_boundary_note": OS_TRUST_BOUNDARY_NOTE,
        }

    # 2. Signed external approval verification
    if signature is not None:
        eff_key = (
            key_env
            or (signature.get("key_env") if isinstance(signature, dict) else None)
            or "INDRALOOM_DECISION_SIGNING_KEY"
        )
        sig_payload = {
            "task_id": task_id,
            "stage": str(stage_spec.get("id") or ""),
            "subject_digest": str(eff_subject),
            "actor": str(actor).strip(),
        }
        try:
            verify_record_signature(sig_payload, signature, key_env=eff_key)
            return {
                "authorized": True,
                "approval_basis": APPROVAL_BASIS_INTERACTIVE_USER_VERIFIED,
                "reason": "signed_external_verified",
                "trust_boundary_note": OS_TRUST_BOUNDARY_NOTE,
            }
        except (ValueError, TypeError):
            return {
                "authorized": False,
                "approval_basis": APPROVAL_BASIS_AGENT_RELAY_UNVERIFIED,
                "reason": "signature_verification_failed",
                "trust_boundary_note": OS_TRUST_BOUNDARY_NOTE,
            }

    # 3. Verified host interactive channel (never trusts bare CLI/spoofed/agent-relay sources)
    if (
        channel_verified is True
        and not goal_mode
        and src_low in _TRUSTED_INTERACTIVE_SOURCES
        and src_low not in _SPOOFED_SOURCES
        and src_low not in _CLI_UNVERIFIED_SOURCES
        and src_low not in _PROPOSAL_ONLY_SOURCES
    ):
        return {
            "authorized": True,
            "approval_basis": APPROVAL_BASIS_INTERACTIVE_USER_VERIFIED,
            "reason": "host_channel_verified",
            "trust_boundary_note": OS_TRUST_BOUNDARY_NOTE,
        }

    # 4. Cryptographically verified delegation covering this stage (does NOT require user approval for covered intermediate steps!)
    dlgs = list_delegations(task, active_only=False)
    if delegation_id is not None:
        target_dlg = next((d for d in dlgs if d.get("delegation_id") == delegation_id), None)
        res = verify_delegation(
            root_res,
            task,
            target_dlg or {},
            stage_spec=stage_spec,
            expected_task_id=task_id,
            expected_subject_digest=eff_subject or None,
            now_utc=now_utc,
            key_env=key_env,
            require_cryptographic=True,
            consume_nonce=consume_nonce,
        )
        return {
            "authorized": bool(res["valid"]),
            "approval_basis": res["approval_basis"],
            "delegation_id": res.get("delegation_id"),
            "reason": res["reason"],
            "trust_boundary_note": OS_TRUST_BOUNDARY_NOTE,
        }

    for dlg in reversed(dlgs):
        res = verify_delegation(
            root_res,
            task,
            dlg,
            stage_spec=stage_spec,
            expected_task_id=task_id,
            expected_subject_digest=eff_subject or None,
            now_utc=now_utc,
            key_env=key_env,
            require_cryptographic=True,
            consume_nonce=consume_nonce,
        )
        if res["valid"]:
            return {
                "authorized": True,
                "approval_basis": APPROVAL_BASIS_DELEGATION_VERIFIED,
                "delegation_id": res.get("delegation_id"),
                "reason": "delegation_verified",
                "trust_boundary_note": OS_TRUST_BOUNDARY_NOTE,
            }

    # 5. Fail closed: bare --actor user/alice, self-declared --trust-level, --statement, or /goal are NOT verified authority
    if goal_mode or _is_goal_mode_claim(src_low):
        fail_reason = "goal_mode_is_not_delegation"
    else:
        fail_reason = "unverified_actor_or_channel_spoof_blocked"
    return {
        "authorized": False,
        "approval_basis": APPROVAL_BASIS_AGENT_RELAY_UNVERIFIED,
        "reason": fail_reason,
        "trust_boundary_note": OS_TRUST_BOUNDARY_NOTE,
    }


def validate_default_acceptance(
    root: Path,
    task: dict[str, Any],
    stage_spec: dict[str, Any] | None = None,
    *,
    user_explicitly_accepted: bool = False,
    actor: str = "",
    channel_verified: bool | None = None,
    source: str = "cli",
    signature: dict[str, Any] | None = None,
    host_challenge: dict[str, Any] | None = None,
    host_response: dict[str, Any] | None = None,
    delegation_id: str | None = None,
    goal_mode: bool = False,
    key_env: str | None = None,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Allow recording `default_accepted` ONLY when user explicitly accepted defaults or granted matching verified delegation."""
    if (
        goal_mode
        and not (user_explicitly_accepted and (channel_verified is True or signature or host_response))
        and delegation_id is None
    ):
        # Check if a verified delegation covers the stage even under /goal
        if stage_spec is not None:
            auth_check = verify_approval_authority(
                root,
                task,
                stage_spec,
                source=source,
                channel_verified=False,
                goal_mode=True,
                key_env=key_env,
                now_utc=now_utc,
            )
            if (
                auth_check["authorized"]
                and auth_check["approval_basis"] == APPROVAL_BASIS_DELEGATION_VERIFIED
            ):
                return {
                    "allowed": True,
                    "approval_basis": APPROVAL_BASIS_DELEGATION_VERIFIED,
                    "delegation_id": auth_check.get("delegation_id"),
                    "pause_required": False,
                    "reason": "covered_by_verified_delegation",
                }
        return {
            "allowed": False,
            "approval_basis": APPROVAL_BASIS_AGENT_RELAY_UNVERIFIED,
            "pause_required": True,
            "reason": "goal_mode_is_not_delegation_cannot_auto_accept_defaults",
        }

    eff_stage = stage_spec or {"id": "lifecycle:scope", "step": "scope"}
    auth = verify_approval_authority(
        root,
        task,
        eff_stage,
        actor=actor,
        source=source,
        channel_verified=channel_verified if user_explicitly_accepted else False,
        signature=signature if user_explicitly_accepted else None,
        host_challenge=host_challenge if user_explicitly_accepted else None,
        host_response=host_response if user_explicitly_accepted else None,
        delegation_id=delegation_id,
        key_env=key_env,
        goal_mode=goal_mode,
        now_utc=now_utc,
    )
    if (
        auth["authorized"]
        and auth["approval_basis"] == APPROVAL_BASIS_INTERACTIVE_USER_VERIFIED
        and user_explicitly_accepted
    ):
        return {
            "allowed": True,
            "approval_basis": APPROVAL_BASIS_INTERACTIVE_USER_VERIFIED,
            "pause_required": False,
            "reason": "user_explicitly_accepted_defaults",
        }
    if auth["authorized"] and auth["approval_basis"] == APPROVAL_BASIS_DELEGATION_VERIFIED:
        return {
            "allowed": True,
            "approval_basis": APPROVAL_BASIS_DELEGATION_VERIFIED,
            "delegation_id": auth.get("delegation_id"),
            "pause_required": False,
            "reason": "covered_by_verified_delegation",
        }
    return {
        "allowed": False,
        "approval_basis": APPROVAL_BASIS_AGENT_RELAY_UNVERIFIED,
        "pause_required": True,
        "reason": "default_accepted_requires_explicit_user_acceptance_or_verified_delegation",
    }


def get_task_readiness(root: Path, task_id: str, *, now_utc: datetime | None = None) -> dict[str, Any]:
    """Compute ready stages, blocked stages, open questions, and completion eligibility."""
    snap = load_task(root, task_id)
    questions = list_questions(root, task_id, include_closed=True, now_utc=now_utc)
    ready, blocked = _compute_ready_and_blocked(snap, questions, now_utc=now_utc)
    open_qs = [q for q in questions if q.get("status") == "open"]
    open_blocking = [q for q in open_qs if q.get("severity") in ("blocking", "critical")]
    return {
        "schema": "indraloom.task.status/v1",
        "task_id": task_id,
        "status": snap["status"],
        "workflow": "+".join(snap["route"]["workflows"]),
        "ready": ready,
        "blocked": blocked,
        "open_questions": [q["question_id"] for q in open_qs],
        "completion_allowed": False if (open_blocking or snap["status"] != "ready_to_finish") else True,
        "next": (
            {"kind": "ask_user", "question_id": open_blocking[0]["question_id"], "can_end_turn": True}
            if open_blocking
            else ({"kind": "work", "stage": ready[0]} if ready else {"kind": "finish"})
        ),
    }


def _validate_sub_decision_values(
    q: dict[str, Any],
    red_answer: Any,
) -> dict[str, Any]:
    """Strictly validate typed/domain-valid sub-decision answers and reject strings/unknowns/blanks."""
    sub_parts = [str(p) for p in q.get("sub_decisions", [])]
    if not isinstance(red_answer, dict):
        raise ValueError(
            f"Question {q['question_id']!r} has sub_decisions {sub_parts}; expected dict mapping parts, got {type(red_answer).__name__}"
        )
    if not red_answer:
        raise ValueError(f"Question {q['question_id']!r} requires non-empty sub_decision answer dict")
    unknown_keys = set(red_answer.keys()) - set(sub_parts)
    if unknown_keys:
        raise ValueError(
            f"Unknown sub_decision key(s) {sorted(unknown_keys)} for question {q['question_id']!r}; allowed {sub_parts}"
        )
    specs = q.get("sub_decision_specs") if isinstance(q.get("sub_decision_specs"), dict) else {}
    cleaned: dict[str, Any] = {}
    for k, val in red_answer.items():
        if val is None:
            raise ValueError(f"Sub-decision {k!r} cannot be null")
        if isinstance(val, str):
            if not val.strip():
                raise ValueError(f"Sub-decision {k!r} cannot be empty or whitespace-only")
            val_clean: Any = val.strip()
        elif isinstance(val, (list, dict)) and not val:
            raise ValueError(f"Sub-decision {k!r} cannot be empty")
        else:
            val_clean = val

        spec = specs.get(k)
        if isinstance(spec, dict):
            expected_type = spec.get("type")
            if expected_type == "string" and not isinstance(val_clean, str):
                raise ValueError(f"Sub-decision {k!r} must be string")
            elif expected_type == "integer" and type(val_clean) is not int:
                raise ValueError(f"Sub-decision {k!r} must be integer")
            elif expected_type == "number" and (
                type(val_clean) not in (int, float) or isinstance(val_clean, bool)
            ):
                raise ValueError(f"Sub-decision {k!r} must be number")
            elif expected_type == "boolean" and not isinstance(val_clean, bool):
                raise ValueError(f"Sub-decision {k!r} must be boolean")
            allowed = spec.get("enum") if spec.get("enum") is not None else spec.get("allowed")
            if isinstance(allowed, list) and val_clean not in allowed:
                raise ValueError(f"Sub-decision {k!r} value {val_clean!r} not in allowed domain {allowed}")
        cleaned[k] = val_clean

    return cleaned


def _has_conversational_answer_content(value: Any) -> bool:
    if isinstance(value, str):
        text = value.strip()
        return bool(text) and text.lower() != "default_accepted" and not _is_goal_mode_claim(text)
    if isinstance(value, dict):
        for key, item in value.items():
            field = key.strip().lower()
            marker = item.strip().lower() if isinstance(item, str) else ""
            if not field or (field in ("goal_mode", "default_accepted") and item is True):
                return False
            if field in ("status", "trust_level") and marker == "proposal":
                return False
            if field == "source" and marker in (_PROPOSAL_ONLY_SOURCES | _SPOOFED_SOURCES):
                return False
        return bool(value) and all(_has_conversational_answer_content(item) for item in value.values())
    if isinstance(value, list):
        return bool(value) and all(_has_conversational_answer_content(item) for item in value)
    return type(value) in (bool, int, float)


def _prior_sub_decision_parts(
    question: dict[str, Any], decisions: list[dict[str, Any]], *, conversational: bool
) -> dict[str, Any]:
    parts = dict(question.get("answered_parts") or {})
    if conversational:
        return parts

    # Do not let a verified reply adopt parts that were only relayed in a local conversation.
    conversational_parts: set[str] = set()
    for decision in decisions:
        if decision.get("question_ref") != question["question_id"] or decision.get("validity") not in (
            "partial",
            "valid",
            "superseded",
        ):
            continue
        answer = decision.get("normalized_answer")
        if not isinstance(answer, dict):
            continue
        if decision.get("trust_level") == APPROVAL_BASIS_CONVERSATIONAL:
            conversational_parts.update(answer)
        elif decision.get("trust_level") != "proposal":
            conversational_parts.difference_update(answer)
    return {key: value for key, value in parts.items() if key not in conversational_parts}


def record_decision(
    root: Path,
    task_id: str,
    *,
    question_id: str,
    answer: Any,
    source: str,
    actor: str,
    role: str = "user",
    trust_level: str = "interactive_user",
    supersedes: str | None = None,
    affected_requirements: list[str] | None = None,
    affected_tests: list[str] | None = None,
    affected_assumptions: list[str] | None = None,
    require_trusted_authority: bool = True,
    require_verified_channel: bool = False,
    channel_verified: bool | None = None,
    key_env: str | None = None,
    signature: dict[str, Any] | None = None,
    host_challenge: dict[str, Any] | None = None,
    host_response: dict[str, Any] | None = None,
    delegation_id: str | None = None,
    goal_mode: bool = False,
    default_accepted: bool = False,
    consume_nonce: bool = True,
    unresolved_parts: list[str] | None = None,
    declined: bool = False,
    decline_action: str | None = None,
    now_utc: datetime | None = None,
    request_id: str | None = None,
) -> dict[str, Any]:
    """Record a decision (indraloom.decision/v1) with channel trust, sub-decision validation, and event-first persistence."""
    if trust_level not in VALID_TRUST_LEVELS:
        raise ValueError(f"Invalid trust_level {trust_level!r}; expected {VALID_TRUST_LEVELS}")
    if not isinstance(source, str) or not source.strip():
        raise ValueError("source must be a nonblank string")
    if not isinstance(actor, str) or not actor.strip():
        raise ValueError("actor must be a nonblank string")

    root_res = Path(root).resolve()
    tdir = _task_dir(root_res, task_id, create=False)
    if not (tdir / "events.jsonl").is_file():
        raise ValueError(f"Unknown task: {task_id!r}")

    now = _now_utc(now_utc)
    invalidated_stages_to_sync: list[str] = []
    red_answer = redact_task_payload(answer)
    req_dig = canon_digest(
        "indraloom.record_decision.in.v1",
        {
            "question_id": question_id,
            "answer": red_answer,
            "source": source.strip(),
            "actor": actor.strip(),
            "role": role,
            "trust_level": trust_level,
            "supersedes": supersedes,
            "affected_requirements": list(affected_requirements or []),
            "affected_tests": list(affected_tests or []),
            "affected_assumptions": list(affected_assumptions or []),
            "unresolved_parts": list(unresolved_parts or []),
            "declined": bool(declined),
            "decline_action": decline_action,
        },
    )

    with locked_dir(tdir):
        events = _read_events_unlocked(tdir)
        proj = _project_from_events(events)
        cur_snap = proj["snapshot"]
        questions = (
            list(proj["questions"])
            if proj["saw_question_event"]
            else _read_list_unlocked(_questions_path(tdir))
        )
        decisions = (
            list(proj["decisions"])
            if proj["saw_decision_event"]
            else _read_list_unlocked(_decisions_path(tdir))
        )

        if request_id is not None:
            for ev in events:
                if ev.get("request_id") == request_id:
                    if ev.get("event_type") != "decision_recorded" or ev.get("input_digest") != req_dig:
                        raise ValueError(
                            f"request_id_conflict: request_id {request_id!r} already committed with different payload"
                        )
                    rebuilt = _rebuild_projections_unlocked(tdir)
                    dec_id_existing = ev.get("payload", {}).get("decision_id")
                    for existing in rebuilt["decisions"]:
                        if existing.get("decision_id") == dec_id_existing:
                            return existing
                    raise ValueError(f"Committed decision missing for request_id {request_id!r}")

        q_idx = next((i for i, q in enumerate(questions) if q["question_id"] == question_id), None)
        if q_idx is None:
            raise ValueError(f"Unknown question {question_id!r} for task {task_id!r}")
        q = dict(questions[q_idx])
        q_digest = compute_question_digest(q)

        is_declined = bool(declined or (isinstance(red_answer, dict) and red_answer.get("declined") is True))
        sub_parts: dict[str, Any] = {}
        if q.get("sub_decisions") and not is_declined:
            sub_parts = _validate_sub_decision_values(q, red_answer)

        src_low = source.strip().lower()
        is_expired = bool(q.get("expiry") and _parse_utc(q["expiry"]) <= now)
        is_spoof = src_low in _SPOOFED_SOURCES or _is_goal_mode_claim(src_low)
        is_agent_copy = src_low in _PROPOSAL_ONLY_SOURCES
        is_cli_unverified = src_low in _CLI_UNVERIFIED_SOURCES
        role_ok = _AUTH_RANK.get(role, 0) >= _AUTH_RANK.get(q["required_authority"], 1)

        sig_required = trust_level == "signed_external" or signature is not None
        sig_verified = False
        sig_ok = True
        if sig_required:
            eff_key_env = (
                key_env
                or (signature.get("key_env") if isinstance(signature, dict) else None)
                or "INDRALOOM_DECISION_SIGNING_KEY"
            )
            sig_payload = {
                "task_id": task_id,
                "question_ref": question_id,
                "question_digest": q_digest,
                "normalized_answer": red_answer,
                "actor": actor,
                "role": role,
                "scope": q["scope"],
            }
            try:
                verify_record_signature(sig_payload, signature, key_env=eff_key_env)
                sig_verified = True
            except (ValueError, TypeError):
                sig_ok = False

        # Host interactive challenge-response verification (with anti-replay)
        host_challenge_verified = False
        host_challenge_failed = False
        if host_challenge is not None or host_response is not None:
            ans_dig = canon_digest("indraloom.answer.v1", red_answer)
            ok_chal, _ = verify_host_challenge_response(
                root_res,
                host_challenge or {},
                host_response or {},
                expected_task_id=task_id,
                expected_subject_digest=str(cur_snap.get("context_digest") or q_digest),
                expected_stage=q["stage"],
                expected_actor=actor,
                expected_question_id=question_id,
                expected_question_digest=q_digest,
                expected_answer_digest=ans_dig,
                key_env=key_env or DEFAULT_HOST_CHANNEL_KEY_ENV,
                now_utc=now,
                consume_nonce=consume_nonce,
            )
            if ok_chal:
                host_challenge_verified = True
            else:
                host_challenge_failed = True

        # Cryptographic delegation verification (if delegation_id provided)
        delegation_verified = False
        delegation_failed = False
        if delegation_id is not None:
            stage_spec_for_q = next(
                (st for st in cur_snap.get("route", {}).get("stages", []) if st.get("id") == q["stage"]),
                {"id": q["stage"], "step": str(q["stage"]).split(":", 1)[-1]},
            )
            target_dlg = next(
                (
                    d
                    for d in list_delegations(cur_snap, active_only=False)
                    if d.get("delegation_id") == delegation_id
                ),
                None,
            )
            dlg_check = verify_delegation(
                root_res,
                cur_snap,
                target_dlg or {},
                stage_spec=stage_spec_for_q,
                expected_task_id=task_id,
                expected_subject_digest=cur_snap.get("context_digest"),
                now_utc=now,
                key_env=key_env,
                require_cryptographic=True,
                consume_nonce=consume_nonce,
            )
            if dlg_check["valid"]:
                delegation_verified = True
            else:
                delegation_failed = True

        # Determine true approval_basis (never inflate bare CLI actor / unverified relay to interactive_user_verified)
        if sig_verified or host_challenge_verified:
            dec_approval_basis = APPROVAL_BASIS_INTERACTIVE_USER_VERIFIED
        elif delegation_verified:
            dec_approval_basis = APPROVAL_BASIS_DELEGATION_VERIFIED
        elif (
            channel_verified is True
            and not goal_mode
            and not is_spoof
            and not is_agent_copy
            and not is_cli_unverified
            and src_low in _TRUSTED_INTERACTIVE_SOURCES
        ):
            dec_approval_basis = APPROVAL_BASIS_INTERACTIVE_USER_VERIFIED
        else:
            dec_approval_basis = APPROVAL_BASIS_AGENT_RELAY_UNVERIFIED

        # Check if answer claims default_accepted
        claims_default_accepted = bool(
            default_accepted
            or (isinstance(red_answer, str) and red_answer.strip().lower() == "default_accepted")
            or (
                isinstance(red_answer, dict)
                and str(red_answer.get("status") or "").strip().lower() == "default_accepted"
            )
        )
        default_acceptance_unverified = bool(
            claims_default_accepted
            and dec_approval_basis
            not in (APPROVAL_BASIS_INTERACTIVE_USER_VERIFIED, APPROVAL_BASIS_DELEGATION_VERIFIED)
        )
        goal_without_authority = bool(
            goal_mode
            and dec_approval_basis
            not in (APPROVAL_BASIS_INTERACTIVE_USER_VERIFIED, APPROVAL_BASIS_DELEGATION_VERIFIED)
        )

        # Channel trust verification: fail closed for raw host_ui/elevated roles/unverified CLI without signature or channel_verified=True
        is_elevated_auth = role in ("domain_owner", "maintainer", "release_owner", "security_owner") or q.get(
            "required_authority"
        ) in ("domain_owner", "maintainer", "release_owner", "security_owner")
        channel_untrusted = False
        if not (sig_verified or host_challenge_verified or delegation_verified):
            if channel_verified is False:
                channel_untrusted = True
            elif require_verified_channel and channel_verified is not True:
                channel_untrusted = True
            elif trust_level == "trusted_ci" and channel_verified is not True:
                channel_untrusted = True
            elif src_low == "host_ui" and channel_verified is not True:
                channel_untrusted = True
            elif is_elevated_auth and not is_declined and channel_verified is not True:
                channel_untrusted = True

        conversational = (
            src_low == "user_reply"
            and conversational_allowed(cur_snap, stage=q["stage"])
            and role == q["required_authority"] == "user"
            and trust_level == "interactive_user"
            and not require_verified_channel
            and not (sig_verified or host_challenge_verified or delegation_verified)
            and not claims_default_accepted
            and (isinstance(red_answer, str) or bool(sub_parts))
            and _has_conversational_answer_content(red_answer)
        )
        # Determine effective trust_level and validity
        remaining_unknowns: list[str] = []
        merged_sub_parts: dict[str, Any] = {}
        if is_expired:
            eff_trust = "proposal"
            validity = "expired"
        elif (
            is_spoof
            or not sig_ok
            or not role_ok
            or host_challenge_failed
            or delegation_failed
            or goal_without_authority
        ):
            eff_trust = "proposal"
            validity = "untrusted"
        elif is_agent_copy or trust_level == "proposal" or default_acceptance_unverified:
            eff_trust = "proposal"
            validity = "needs_confirmation"
        elif (
            require_trusted_authority
            and not conversational
            and not (sig_verified or host_challenge_verified or delegation_verified)
            and (
                is_cli_unverified
                or channel_untrusted
                or (trust_level == "interactive_user" and src_low not in _TRUSTED_INTERACTIVE_SOURCES)
            )
        ):
            eff_trust = "proposal"
            validity = "untrusted" if src_low == "cli_actor" else "needs_confirmation"
        else:
            eff_trust = (
                "signed_external"
                if (sig_verified or host_challenge_verified or delegation_verified)
                and trust_level == "proposal"
                else trust_level
            )
            if conversational:
                eff_trust = APPROVAL_BASIS_CONVERSATIONAL
                dec_approval_basis = APPROVAL_BASIS_CONVERSATIONAL
            if is_declined:
                validity = "declined"
            else:
                remaining_unknowns = [str(p) for p in unresolved_parts or [] if str(p).strip()]
                if sub_parts:
                    merged_sub_parts = _prior_sub_decision_parts(q, decisions, conversational=conversational)
                    merged_sub_parts.update(sub_parts)
                    remaining_unknowns.extend(
                        part
                        for part in q["sub_decisions"]
                        if part not in merged_sub_parts and part not in remaining_unknowns
                    )
                validity = "partial" if remaining_unknowns else "valid"

        # Handle supersession when a valid decision revises an earlier decision
        eff_supersedes = supersedes
        superseded_ids: list[str] = []
        superseded_valid_ids: list[str] = []
        if validity == "valid":
            prior_active = [
                d
                for d in decisions
                if d.get("question_ref") == question_id and d.get("validity") in ("valid", "partial")
            ]
            if eff_supersedes is None and prior_active:
                eff_supersedes = prior_active[-1]["decision_id"]
            if eff_supersedes is not None:
                for d in decisions:
                    if d["decision_id"] == eff_supersedes or (
                        d.get("question_ref") == question_id and d.get("validity") in ("valid", "partial")
                    ):
                        if d.get("validity") == "valid":
                            superseded_valid_ids.append(d["decision_id"])
                        superseded_ids.append(d["decision_id"])

        dec_num = len(decisions) + 1
        dec_id = f"D{dec_num:03d}"
        dec_obj: dict[str, Any] = {
            "schema": DECISION_SCHEMA,
            "decision_id": dec_id,
            "task_id": task_id,
            "question_ref": question_id,
            "question_digest": q_digest,
            "normalized_answer": red_answer,
            "source": redact_task_payload(source.strip()),
            "trust_level": eff_trust,
            "approval_basis": dec_approval_basis,
            "trust_boundary_note": OS_TRUST_BOUNDARY_NOTE,
            "actor": redact_task_payload(actor.strip()),
            "role": role,
            "scope": q["scope"],
            "decided_at": _fmt_utc(now),
            "validity": validity,
            "supersedes": eff_supersedes,
            "affected_requirements": list(affected_requirements or []),
            "affected_tests": list(affected_tests or []),
            "affected_assumptions": list(affected_assumptions or []),
        }
        if delegation_verified and delegation_id is not None:
            dec_obj["delegation_id"] = delegation_id
        if remaining_unknowns:
            dec_obj["remaining_unknowns"] = remaining_unknowns
        if request_id is not None:
            dec_obj["request_id"] = request_id
        dec_obj["decision_digest"] = _compute_decision_digest(dec_obj)

        # Compute next question state & selective dependent checkpoint invalidation
        unblock_q = False
        inv_stages: list[str] = []
        inv_receipts: list[dict[str, Any]] = []
        next_status: str | None = None

        route = cur_snap.get("route") or {}
        downstream_for_q = _downstream_stages(route, q["stage"])
        if not downstream_for_q:
            downstream_for_q = [
                st["id"] for st in route.get("stages", []) if st["step"] in ("verify", "review", "release")
            ]

        if validity == "expired":
            q["status"] = "expired"
            inv_stages = list(downstream_for_q)
            invalidated_stages_to_sync = list(inv_stages)
            if cur_snap.get("completion_receipt_id") or inv_stages:
                inv_receipts.append(
                    {
                        "receipt_ref": f"decision-expired:{question_id}",
                        "validity": "stale",
                        "reason": f"Question {question_id} expired",
                    }
                )
        elif validity == "partial":
            q["status"] = "open"
            q["remaining_unknowns"] = remaining_unknowns
            if q.get("sub_decisions"):
                q["answered_parts"] = merged_sub_parts
            elif isinstance(red_answer, dict):
                prev_parts = dict(q.get("answered_parts", {}))
                prev_parts.update({k: v for k, v in red_answer.items() if v not in (None, "")})
                q["answered_parts"] = prev_parts
        elif validity == "declined":
            q["status"] = "declined"
            inv_stages = list(downstream_for_q)
            invalidated_stages_to_sync = list(inv_stages)
            if cur_snap.get("completion_receipt_id") or inv_stages:
                inv_receipts.append(
                    {
                        "receipt_ref": f"decision-declined:{question_id}",
                        "validity": "stale",
                        "reason": f"Question {question_id} declined ({decline_action or 'blocked'})",
                    }
                )
            if decline_action == "cancel":
                next_status = "cancelled"
            elif decline_action == "reduce_scope":
                unblock_q = True
                next_status = "active"
            else:
                next_status = "blocked"
        elif validity == "valid":
            q["status"] = "answered"
            q["remaining_unknowns"] = []
            if q.get("sub_decisions"):
                q["answered_parts"] = merged_sub_parts
            unblock_q = True
            scope_changed = bool(affected_requirements or affected_tests or affected_assumptions)
            if (
                superseded_valid_ids
                or supersedes is not None
                or (
                    scope_changed
                    and any(
                        cur_snap.get("stage_states", {}).get(sid, {}).get("status") == "completed"
                        for sid in downstream_for_q
                    )
                )
            ):
                inv_stages = list(downstream_for_q)
                invalidated_stages_to_sync = list(inv_stages)
                inv_receipts.append(
                    {
                        "receipt_ref": f"decision-revision:{eff_supersedes or question_id}",
                        "validity": "stale",
                        "reason": f"Decision {dec_id} superseded {eff_supersedes or question_id}",
                    }
                )

        if next_status is None and unblock_q:
            other_open_blocking = [
                other
                for other in questions
                if other["question_id"] != question_id
                and other.get("status") == "open"
                and other.get("severity") in ("blocking", "critical")
                and not (other.get("expiry") and _parse_utc(other["expiry"]) <= now)
            ]
            if not other_open_blocking and cur_snap["status"] in ("awaiting_user", "blocked"):
                next_status = "active"

        # Event-first: commit to events.jsonl FIRST; _append_event_unlocked rebuilds snapshot/questions/decisions atomically
        _append_event_unlocked(
            tdir,
            task_id=task_id,
            event_type="decision_recorded",
            actor=actor,
            authority=role if validity in ("valid", "partial", "declined") else "proposal",
            payload={
                "decision_id": dec_id,
                "question_id": question_id,
                "validity": validity,
                "trust_level": eff_trust,
                "unblock_question": unblock_q,
                "invalidated_stages": inv_stages,
                "invalidated_receipts": inv_receipts,
                "affected_requirements": dec_obj["affected_requirements"],
                "affected_tests": dec_obj["affected_tests"],
                "affected_assumptions": dec_obj["affected_assumptions"],
                "new_status": next_status,
                "decision": dec_obj,
                "superseded_decision_ids": superseded_ids,
                "question_state": {
                    "status": q["status"],
                    "remaining_unknowns": q.get("remaining_unknowns", []),
                    "answered_parts": q.get("answered_parts", {}),
                },
            },
            reason=f"Recorded decision {dec_id} ({validity}/{eff_trust}) for {question_id}",
            request_id=request_id,
            request_payload_digest=req_dig,
            now_utc=now,
        )

    if invalidated_stages_to_sync:
        _invalidate_task_workflow_checkpoints(root_res, task_id, invalidated_stages_to_sync)

    return dec_obj
