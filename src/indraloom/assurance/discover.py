"""Intent source loading and candidate invariant discovery with provenance and contradiction handling."""

from __future__ import annotations

import hashlib
from pathlib import Path
import re
import subprocess
from typing import Any

from ..contracts import canon_digest
from .analyze import AnalysisLimits, analyze_project
from .records import SCHEMA_VERSION, loads_strict, normalize_rel_path, record_digest


_TECH_STACK_TOKENS = frozenset(
    {
        "python",
        "typescript",
        "javascript",
        "node",
        "nodejs",
        "rust",
        "go",
        "golang",
        "java",
        "kotlin",
        "sqlite",
        "sqlite3",
        "postgres",
        "postgresql",
        "mysql",
        "redis",
        "fastapi",
        "flask",
        "django",
        "express",
        "nextjs",
        "react",
        "vue",
        "svelte",
        "pytest",
        "unittest",
        "vitest",
        "jest",
        "cargo",
        "maven",
        "gradle",
        "docker",
        "sqlalchemy",
    }
)

_TECH_STACK_PHRASE_RE = re.compile(
    r"(?i)^(?:use|using|built with|stack|tech stack|runtime|database|framework|language)\s*[:\-]?\s*"
)
_UNRESOLVED_MARKERS_RE = re.compile(
    r"(?i)(?:\?$|(?:\b(?:tbd|todo|unclear|unspecified|unresolved|open question|assume|assumed|assumption|"
    r"maybe|perhaps|should we|whether to|if not specified|default\?)\b))"
)
_INFERRED_MARKERS_RE = re.compile(
    r"(?i)\b(?:inferred|probably|presumably|likely|seems to|heuristic|from code)\b"
)
_EXCEPTION_CLAUSE_RE = re.compile(
    r"(?i)\b(?:unless|except when|except if|except where|other than|save when)\b\s+(.+)$"
)
_CONSEQUENTIAL_SIGNAL_RE = re.compile(
    r"(?i)\b(?:refund|payout|payment|ledger|balance|escrow|transfer|currency|fee|rate|price|"
    r"cancel|revoke|expire|reissue|offer|booking|reservation|slot|interval|allocate|allocation|"
    r"owner|permission|role|auth|tenant|retry|idempotent|idempotency|crash|recovery|rollback|"
    r"atomic|snapshot|version|route|endpoint|station|index|quota|limit)\b"
)

_CLASSIFICATION_VALUES = frozenset({"explicit", "inferred", "approved_default", "unresolved_assumption"})

INVARIANT_PATTERN_FAMILIES: dict[str, dict[str, Any]] = {}


def register_invariant_pattern_family(name: str, spec: dict[str, Any]) -> dict[str, Any]:
    """Register or update a consequence-driven candidate invariant pattern family."""
    if not isinstance(name, str) or not re.fullmatch(r"[a-z][a-z0-9_]{1,63}", name.strip()):
        raise ValueError(f"Invalid invariant pattern family name: {name!r}")
    if not isinstance(spec, dict):
        raise ValueError(f"Pattern family {name!r} spec must be a dict")
    for req_key in (
        "signals",
        "challenge_questions",
        "proof_methods",
        "exception_shapes",
        "negative_controls",
    ):
        val = spec.get(req_key)
        if not val:
            raise ValueError(f"Pattern family {name!r} requires non-empty {req_key!r}")

    signals_raw = spec["signals"]
    if isinstance(signals_raw, dict):
        signals = {
            "keywords": [
                str(k).strip().lower() for k in (signals_raw.get("keywords") or []) if str(k).strip()
            ],
            "ast_hints": [
                str(h).strip().lower() for h in (signals_raw.get("ast_hints") or []) if str(h).strip()
            ],
            "requires_explicit_assumption": bool(signals_raw.get("requires_explicit_assumption", False)),
        }
    elif isinstance(signals_raw, (list, tuple)):
        signals = {
            "keywords": [str(k).strip().lower() for k in signals_raw if str(k).strip()],
            "ast_hints": [],
            "requires_explicit_assumption": bool(spec.get("requires_explicit_assumption", False)),
        }
    else:
        raise ValueError(f"Pattern family {name!r} signals must be dict or list")

    norm_entry = {
        "name": name.strip(),
        "description": str(spec.get("description") or name).strip(),
        "category": str(spec.get("category") or "safety").strip(),
        "default_severity": str(spec.get("default_severity") or "high").strip(),
        "signals": signals,
        "challenge_questions": [str(q).strip() for q in spec["challenge_questions"] if str(q).strip()],
        "proof_methods": [str(m).strip() for m in spec["proof_methods"] if str(m).strip()],
        "exception_shapes": [str(e).strip() for e in spec["exception_shapes"] if str(e).strip()],
        "negative_controls": [str(n).strip() for n in spec["negative_controls"] if str(n).strip()],
    }
    INVARIANT_PATTERN_FAMILIES[norm_entry["name"]] = norm_entry
    return dict(norm_entry)


def _register_builtin_invariant_families() -> None:
    builtins: list[tuple[str, dict[str, Any]]] = [
        (
            "conservation",
            {
                "description": "Per-owner, per-account, per-resource, and per-currency quantity preservation.",
                "category": "conservation",
                "default_severity": "critical",
                "signals": {
                    "keywords": [
                        "balance",
                        "ledger",
                        "debit",
                        "credit",
                        "refund",
                        "payout",
                        "transfer",
                        "escrow",
                        "quota",
                        "budget",
                        "capacity",
                        "allocation",
                        "currency",
                        "units",
                        "amount",
                        "remaining",
                        "deposit",
                        "withdraw",
                        "fee",
                        "total",
                    ],
                    "ast_hints": ["state_write", "db_write"],
                },
                "challenge_questions": [
                    "Does conservation hold per owner, account, resource key, and currency unit rather than only across a global aggregate sum?",
                    "Can combined refund/release/transfer paths exceed captured value or drive an individual account negative?",
                ],
                "proof_methods": ["property", "differential", "z3", "stateful"],
                "exception_shapes": [
                    "Explicitly authorized credit-line or overdraft policy with bounded limit and audit record",
                    "Deterministic rounding remainder allocation rule defined in spec",
                ],
                "negative_controls": [
                    "Mutant preserving global sum while over-refunding one entity or driving an individual balance negative"
                ],
            },
        ),
        (
            "interval_exclusivity",
            {
                "description": "Non-overlapping time/resource intervals and mutually exclusive allocations.",
                "category": "exclusivity",
                "default_severity": "critical",
                "signals": {
                    "keywords": [
                        "interval",
                        "overlap",
                        "overlapping",
                        "slot",
                        "window",
                        "schedule",
                        "booking",
                        "reservation",
                        "lease",
                        "lock",
                        "exclusive",
                        "start_at",
                        "end_at",
                        "start_time",
                        "end_time",
                        "double_booking",
                        "mutex",
                        "range",
                        "seat",
                    ],
                    "ast_hints": ["db_write", "state_write"],
                },
                "challenge_questions": [
                    "Are interval boundary checks (half-open vs closed) consistent across creation, modification, and concurrent acquisition?",
                    "Do pending holds and active allocations both block overlapping claims?",
                ],
                "proof_methods": ["property", "stateful", "concurrency", "tlc", "z3"],
                "exception_shapes": [
                    "Adjacent half-open intervals [t0, t1) and [t1, t2) sharing only a boundary instant",
                    "Shared-capacity resource with explicit capacity counter > 1",
                ],
                "negative_controls": [
                    "Mutant allowing overlapping intervals due to < vs <= boundary bug or ignoring concurrent holds"
                ],
            },
        ),
        (
            "identity_vs_position",
            {
                "description": "Match entities, endpoints, and records by canonical identity rather than ordinal/index position.",
                "category": "identity",
                "default_severity": "high",
                "signals": {
                    "keywords": [
                        "index",
                        "position",
                        "ordinal",
                        "offset",
                        "endpoint",
                        "origin",
                        "destination",
                        "leg",
                        "segment",
                        "route",
                        "station",
                        "stop",
                        "entity_id",
                        "item_id",
                        "match",
                    ],
                    "ast_hints": ["state_read", "state_write"],
                },
                "challenge_questions": [
                    "Could matching by array index or step position silently bind two different endpoints or entities?",
                    "Does reordering or partial replacement preserve identity verification across legs/items?",
                ],
                "proof_methods": ["property", "metamorphic", "differential", "unit"],
                "exception_shapes": [
                    "Strictly immutable fixed-schema tuple where positional slots are explicitly defined as structural fields"
                ],
                "negative_controls": [
                    "Mutant comparing positional index instead of canonical entity/endpoint identifiers"
                ],
            },
        ),
        (
            "ownership_authorization",
            {
                "description": "Actor ownership, tenant isolation, and authority boundaries across all state transitions.",
                "category": "authorization",
                "default_severity": "critical",
                "signals": {
                    "keywords": [
                        "owner",
                        "actor",
                        "role",
                        "permission",
                        "authorize",
                        "authorization",
                        "authz",
                        "tenant",
                        "principal",
                        "admin",
                        "caller",
                        "requester",
                        "delegation",
                        "scope",
                        "acl",
                        "rbac",
                        "owned_by",
                    ],
                    "ast_hints": ["network_write", "db_write"],
                },
                "challenge_questions": [
                    "Can a non-owner or cross-tenant actor mutate, read, or accept a resource via an alternate endpoint?",
                    "Does delegated or elevated authority carry explicit scope and expiry verification?",
                ],
                "proof_methods": ["access_matrix", "stateful", "negative", "integration"],
                "exception_shapes": [
                    "Explicitly authorized admin/arbitrator/delegate role with scoped permission and audit entry"
                ],
                "negative_controls": ["Mutant omitting actor/ownership predicate on state-changing endpoint"],
            },
        ),
        (
            "terminal_entitlement",
            {
                "description": "Terminal states cannot be resurrected by stale tokens/offers; re-issuance requires fresh authority.",
                "category": "lifecycle",
                "default_severity": "critical",
                "signals": {
                    "keywords": [
                        "revoke",
                        "revoked",
                        "cancel",
                        "cancelled",
                        "canceled",
                        "expire",
                        "expired",
                        "terminal",
                        "closed",
                        "void",
                        "entitlement",
                        "offer",
                        "quote",
                        "reissue",
                        "re-issue",
                        "resurrect",
                        "superseded",
                    ],
                    "ast_hints": ["db_write", "state_write"],
                },
                "challenge_questions": [
                    "After cancellation, revocation, or expiry, can an earlier pending offer/token reactivate the entitlement?",
                    "If re-issuance is permitted, does it require a fresh authority/version rather than reusing stale state, and are repeated terminal calls idempotent?",
                ],
                "proof_methods": ["stateful", "tlc", "fault_injection", "regression"],
                "exception_shapes": [
                    "Authorized re-issuance minting a brand-new version/authority record with distinct ID"
                ],
                "negative_controls": [
                    "Mutant allowing prior pending offer to transition a terminal/revoked record back to active"
                ],
            },
        ),
        (
            "temporal_version_snapshot",
            {
                "description": "Evaluations use policy/rate/terms snapshots pinned at commitment time rather than live mutable overrides.",
                "category": "temporal_version",
                "default_severity": "high",
                "signals": {
                    "keywords": [
                        "snapshot",
                        "version",
                        "policy_version",
                        "rate",
                        "fee",
                        "price",
                        "effective_at",
                        "created_at",
                        "ttl",
                        "expiry",
                        "clock",
                        "timezone",
                        "pinned",
                        "retroactive",
                        "epoch",
                        "tariff",
                    ],
                    "ast_hints": ["state_read", "db_read"],
                },
                "challenge_questions": [
                    "When rules, fees, or rates change after creation, does settlement read the pinned snapshot version rather than current live config?",
                    "Are clock/timezone and TTL boundaries evaluated deterministically against an explicit reference time?",
                ],
                "proof_methods": ["stateful", "property", "differential", "regression"],
                "exception_shapes": [
                    "Explicitly approved retroactive policy amendment gated by authority and recorded version migration"
                ],
                "negative_controls": [
                    "Mutant reading live policy/rate state instead of the version/snapshot pinned on the record"
                ],
            },
        ),
        (
            "atomicity",
            {
                "description": "Multi-write state changes commit all-or-nothing without partial durable side effects on failure.",
                "category": "atomicity",
                "default_severity": "critical",
                "signals": {
                    "keywords": [
                        "atomic",
                        "atomicity",
                        "transaction",
                        "rollback",
                        "commit",
                        "all_or_nothing",
                        "multi_write",
                        "partial",
                        "two_phase",
                        "batch",
                        "transfer",
                    ],
                    "ast_hints": ["db_write", "db_rollback", "network_write"],
                },
                "challenge_questions": [
                    "If a mid-operation write or external call fails, are all preceding state mutations rolled back cleanly?",
                    "Can concurrent readers observe half-committed multi-table updates?",
                ],
                "proof_methods": ["fault_injection", "crash_recovery", "integration", "stateful"],
                "exception_shapes": [
                    "Explicitly modeled saga with pending/compensating state transitions and reconciliation"
                ],
                "negative_controls": [
                    "Mutant committing partial write before failing on dependent write without rollback"
                ],
            },
        ),
        (
            "idempotency",
            {
                "description": "Repeated requests or post-commit retries produce at most one durable effect and reject key-payload mismatches.",
                "category": "idempotency",
                "default_severity": "critical",
                "signals": {
                    "keywords": [
                        "idempotent",
                        "idempotency",
                        "retry",
                        "duplicate",
                        "dedup",
                        "replay",
                        "resubmit",
                        "idempotency_key",
                        "request_id",
                        "exactly_once",
                    ],
                    "ast_hints": ["retry_loop", "network_write", "db_write"],
                },
                "challenge_questions": [
                    "If a timeout occurs after commit and the caller retries with the same key, is a duplicate effect prevented?",
                    "If the same idempotency key is reused with different parameters, is the conflict rejected?",
                ],
                "proof_methods": ["fault_injection", "retry", "stateful", "concurrency"],
                "exception_shapes": [
                    "Single-use nonce operation explicitly rejecting all duplicate submissions"
                ],
                "negative_controls": [
                    "Mutant applying durable effect twice when retried after commit timeout"
                ],
            },
        ),
        (
            "causality_recovery",
            {
                "description": "Crash/restart recovery and out-of-order delivery preserve causal invariants and durable state.",
                "category": "reliability",
                "default_severity": "high",
                "signals": {
                    "keywords": [
                        "recovery",
                        "recover",
                        "crash",
                        "restart",
                        "durable",
                        "persistence",
                        "persist",
                        "causal",
                        "causality",
                        "out_of_order",
                        "checkpoint",
                        "journal",
                        "reconcile",
                        "timeout",
                    ],
                    "ast_hints": ["retry_loop", "finally_cleanup", "exception_handler", "db_write"],
                },
                "challenge_questions": [
                    "Does restarting from persisted storage after a mid-step crash restore consistent state and resume safely?",
                    "Are out-of-order callbacks or stale completions rejected or reconciled deterministically?",
                ],
                "proof_methods": ["crash_recovery", "fault_injection", "tlc", "stateful"],
                "exception_shapes": [
                    "Ephemeral cache explicitly excluded from durability guarantees and rebuilt from source of truth"
                ],
                "negative_controls": [
                    "Mutant acknowledging before durable commit or corrupting state on restart recovery"
                ],
            },
        ),
        (
            "liveness_fairness",
            {
                "description": "Progress and bounded-wait fairness guarantees under explicit scheduler/progress assumptions.",
                "category": "liveness",
                "default_severity": "high",
                "signals": {
                    "keywords": [
                        "liveness",
                        "fairness",
                        "starvation",
                        "eventually",
                        "progress",
                        "deadlock_free",
                        "bounded_wait",
                        "queue_drain",
                    ],
                    "ast_hints": [],
                    "requires_explicit_assumption": True,
                },
                "challenge_questions": [
                    "Under the explicit fairness/progress assumptions, can an eligible request starve indefinitely?",
                    "Are retry/backoff bounds and queue drains guaranteed to terminate or shed load deterministically?",
                ],
                "proof_methods": ["tlc", "bounded_stress", "concurrency"],
                "exception_shapes": [
                    "Explicit bounded load-shedding returning deterministic rejection when capacity is saturated"
                ],
                "negative_controls": [
                    "Mutant causing unbounded starvation or priority inversion despite fairness assumptions"
                ],
            },
        ),
    ]
    for fam_name, fam_spec in builtins:
        register_invariant_pattern_family(fam_name, fam_spec)


_register_builtin_invariant_families()


def _sha256_file(root: Path, rel_path: str) -> tuple[Path, str]:
    rel = normalize_rel_path(rel_path)
    root_res = root.resolve(strict=True)
    target = (root_res / rel).resolve(strict=True)
    if (root_res / rel).is_symlink() or not target.is_relative_to(root_res) or not target.is_file():
        raise ValueError(f"Unsafe or missing intent file: {rel}")
    return target, hashlib.sha256(target.read_bytes()).hexdigest()


def load_intent_sources(
    root: Path,
    *,
    requirements_path: Path | None = None,
    api_snapshot: Path | None = None,
    incidents: list[Path] | None = None,
    examples_path: Path | None = None,
    git_commits: list[str] | None = None,
) -> dict:
    """Load requirements, API snapshots, incidents, examples, and local git diffs with provenance."""
    root_res = root.resolve(strict=True)
    requirements: list[dict] = []
    api_items: list[dict] = []
    incident_items: list[dict] = []
    example_items: list[dict] = []
    git_diffs: list[dict] = []

    if requirements_path is not None:
        rel = (
            requirements_path.relative_to(root_res).as_posix()
            if requirements_path.is_absolute()
            else requirements_path.as_posix()
        )
        fpath, fsha = _sha256_file(root_res, rel)
        raw = loads_strict(fpath.read_bytes())
        rows = raw.get("requirements", []) if isinstance(raw, dict) else raw
        if not isinstance(rows, list):
            raise ValueError("Expected list of requirement objects")
        for r in rows:
            if not isinstance(r, dict) or not r.get("id") or not r.get("text"):
                raise ValueError(f"Invalid requirement entry: {r!r}")
            requirements.append(
                {
                    **r,
                    "origin": r.get("origin", rel),
                    "origin_sha256": fsha,
                    "source_ref": {
                        "path": rel,
                        "blob_sha256": fsha,
                        "symbol": str(r["id"]),
                        "start_line": 1,
                        "end_line": 1,
                    },
                }
            )

    if api_snapshot is not None:
        rel = (
            api_snapshot.relative_to(root_res).as_posix()
            if api_snapshot.is_absolute()
            else api_snapshot.as_posix()
        )
        fpath, fsha = _sha256_file(root_res, rel)
        snap = loads_strict(fpath.read_bytes())
        api_items.append({"path": rel, "sha256": fsha, "snapshot": snap})

    for inc_path in incidents or []:
        rel = inc_path.relative_to(root_res).as_posix() if inc_path.is_absolute() else inc_path.as_posix()
        fpath, fsha = _sha256_file(root_res, rel)
        inc = loads_strict(fpath.read_bytes())
        incident_items.append({"path": rel, "sha256": fsha, "incident": inc})

    if examples_path is not None:
        rel = (
            examples_path.relative_to(root_res).as_posix()
            if examples_path.is_absolute()
            else examples_path.as_posix()
        )
        fpath, fsha = _sha256_file(root_res, rel)
        exs = loads_strict(fpath.read_bytes())
        example_items.append({"path": rel, "sha256": fsha, "examples": exs})

    for sha in git_commits or []:
        if not sha or sha.startswith("-"):
            raise ValueError(f"Invalid git commit ref: {sha!r}")
        proc = subprocess.run(
            ["git", "show", "--stat", "--unified=2", sha],
            cwd=root_res,
            capture_output=True,
            text=True,
            timeout=15,
        )
        if proc.returncode != 0:
            raise ValueError(f"git show failed for {sha!r}: {proc.stderr.strip()}")
        git_diffs.append({"commit": sha, "diff": proc.stdout[:12_000]})

    return {
        "requirements": requirements,
        "api_snapshots": api_items,
        "incidents": incident_items,
        "examples": example_items,
        "git_diffs": git_diffs,
    }


def _norm_constraint(text: str) -> str:
    """Normalize whitespace while preserving case inside string literals."""
    parts = re.split(r"""('[^']*'|"[^"]*")""", text.strip())
    out: list[str] = []
    for idx, part in enumerate(parts):
        if idx % 2 == 1:
            out.append(part)
        else:
            out.append(re.sub(r"\s+", " ", part).lower())
    return "".join(out).strip()


def _parse_numeric_bound(op: str, rhs: str) -> tuple[float | None, bool, float | None, bool] | None:
    try:
        val = float(rhs)
    except ValueError:
        return None
    if op == "==":
        return (val, True, val, True)
    if op == ">=":
        return (val, True, None, False)
    if op == ">":
        return (val, False, None, False)
    if op == "<=":
        return (None, False, val, True)
    if op == "<":
        return (None, False, val, False)
    return None


def _bounds_disjoint(
    b1: tuple[float | None, bool, float | None, bool],
    b2: tuple[float | None, bool, float | None, bool],
) -> bool:
    lo1, lo1_inc, hi1, hi1_inc = b1
    lo2, lo2_inc, hi2, hi2_inc = b2
    if lo1 is None:
        lo, lo_inc = lo2, lo2_inc
    elif lo2 is None or lo1 > lo2:
        lo, lo_inc = lo1, lo1_inc
    elif lo2 > lo1:
        lo, lo_inc = lo2, lo2_inc
    else:
        lo, lo_inc = lo1, (lo1_inc and lo2_inc)

    if hi1 is None:
        hi, hi_inc = hi2, hi2_inc
    elif hi2 is None or hi1 < hi2:
        hi, hi_inc = hi1, hi1_inc
    elif hi2 < hi1:
        hi, hi_inc = hi2, hi2_inc
    else:
        hi, hi_inc = hi1, (hi1_inc and hi2_inc)

    if lo is not None and hi is not None:
        return lo > hi or (lo == hi and not (lo_inc and hi_inc))
    return False


def _are_conflicting(c1: str, c2: str) -> bool:
    n1, n2 = _norm_constraint(c1), _norm_constraint(c2)
    if n1 == n2:
        return False
    m1 = re.match(r"^([a-zA-Z0-9_.\s+*-]+?)\s*(==|!=|<=|>=|<|>)\s*(.+)$", n1)
    m2 = re.match(r"^([a-zA-Z0-9_.\s+*-]+?)\s*(==|!=|<=|>=|<|>)\s*(.+)$", n2)
    if m1 and m2 and m1.group(1).strip() == m2.group(1).strip():
        op1, r1 = m1.group(2), m1.group(3).strip()
        op2, r2 = m2.group(2), m2.group(3).strip()
        if (op1, op2) == ("==", "!=") or (op1, op2) == ("!=", "=="):
            if r1 == r2:
                return True
        if op1 == "==" and op2 == "==" and r1 != r2:
            return True
        b1 = _parse_numeric_bound(op1, r1)
        b2 = _parse_numeric_bound(op2, r2)
        if b1 is not None and b2 is not None:
            return _bounds_disjoint(b1, b2)
        if r1 == r2 and {op1, op2} in (
            {"<=", "<"},
            {">=", ">"},
            {"<=", ">"},
            {"<", ">="},
            {"<", ">"},
            {"==", "<"},
            {"==", ">"},
            {"==", "!="},
        ):
            return True
        return False
    if ("never " in n1 and "always " in n2) or ("always " in n1 and "never " in n2):
        return True
    return False


_NEG_POLARITY_RE = re.compile(
    r"(?i)\b(?:cannot|can't|never|forbid|forbids|forbidden|prohibit|prohibits|reject|rejects|rejected|"
    r"disallow|disallows|disallowed|must\s+not|shall\s+not|may\s+not|do\s+not|does\s+not|no\s+longer)\b"
)
_POS_POLARITY_RE = re.compile(
    r"(?i)\b(?:can|allow|allows|allowed|permit|permits|permitted|accept|accepts|accepted|"
    r"enable|enables|enabled|reactivate|reactivates|resurrect|always|must)\b"
)
_STOPWORDS = frozenset(
    {
        "the",
        "and",
        "for",
        "that",
        "with",
        "from",
        "this",
        "when",
        "then",
        "only",
        "must",
        "shall",
        "should",
        "will",
        "are",
        "was",
        "were",
        "been",
        "being",
        "into",
        "via",
        "per",
        "all",
        "any",
        "can",
        "not",
        "may",
        "allow",
        "allows",
        "allowed",
        "cannot",
        "never",
        "always",
        "reject",
        "rejected",
        "accept",
        "accepted",
    }
)


def _rule_content_tokens(text: str) -> set[str]:
    return {
        t.lower() for t in re.findall(r"[a-zA-Z][a-zA-Z0-9_]{2,}", text or "") if t.lower() not in _STOPWORDS
    }


def _are_rules_conflicting(text_a: str, text_b: str) -> bool:
    if _are_conflicting(text_a, text_b):
        return True
    toks_a = _rule_content_tokens(text_a)
    toks_b = _rule_content_tokens(text_b)
    shared = toks_a & toks_b
    if len(shared) < 2 and not (
        shared & {"revoked", "cancelled", "snapshot", "index", "fee", "refund", "release"}
    ):
        return False
    neg_a = bool(_NEG_POLARITY_RE.search(text_a))
    pos_a = bool(_POS_POLARITY_RE.search(text_a)) and not neg_a
    neg_b = bool(_NEG_POLARITY_RE.search(text_b))
    pos_b = bool(_POS_POLARITY_RE.search(text_b)) and not neg_b
    if (neg_a and pos_b) or (pos_a and neg_b):
        return True
    low_a, low_b = text_a.lower(), text_b.lower()
    if ("snapshot" in low_a or "pinned" in low_a) and ("live" in low_b or "current" in low_b):
        return True
    if ("snapshot" in low_b or "pinned" in low_b) and ("live" in low_a or "current" in low_a):
        return True
    return False


def _is_tech_stack_clause(text: str) -> bool:
    low = text.strip().lower()
    toks = set(re.findall(r"[a-z0-9_]+", low))
    stack_hits = toks & _TECH_STACK_TOKENS
    if not stack_hits:
        return False
    if _TECH_STACK_PHRASE_RE.match(low):
        return True
    # Pure tech stack sentence without behavioral rule verbs/consequence markers
    if not _CONSEQUENTIAL_SIGNAL_RE.search(low) and not _NEG_POLARITY_RE.search(low):
        non_stack = (
            toks
            - _TECH_STACK_TOKENS
            - {
                "use",
                "using",
                "with",
                "and",
                "or",
                "in",
                "on",
                "for",
                "build",
                "built",
                "stack",
                "tech",
                "database",
                "framework",
                "language",
                "version",
                "v3",
                "3",
                "12",
            }
        )
        if len(non_stack) <= 3:
            return True
    return False


def _split_text_clauses(text: str, source_name: str) -> list[dict[str, Any]]:
    clauses: list[dict[str, Any]] = []
    if not text or not text.strip():
        return clauses
    lines = text.splitlines()
    for line_idx, raw_line in enumerate(lines, 1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        # Remove leading markdown bullet / numbering / [R1] tags
        cleaned_line = re.sub(r"^(?:[-*+]\s+|\d+[.)]\s+|\[R\d+\]\s*)", "", stripped).strip()
        if not cleaned_line:
            continue
        # Split multi-sentence lines outside quotes
        parts = re.split(r"(?<=[.;])\s+(?=(?:[^\"']*[\"'][^\"']*[\"'])*[^\"']*$)", cleaned_line)
        for part in parts:
            p = part.strip().rstrip(".")
            if not p:
                continue
            clauses.append(
                {
                    "text": p,
                    "origin_span": {
                        "source": source_name,
                        "text": raw_line.strip(),
                        "start_line": line_idx,
                        "end_line": line_idx,
                    },
                }
            )
    return clauses


def _canonical_rule_text(text: str) -> str:
    return re.sub(r"\s+", " ", text.strip().rstrip(".")).lower()


def _extract_exceptions(text: str, explicit_exceptions: Any = None) -> list[str]:
    out = [str(e).strip() for e in (explicit_exceptions or []) if str(e).strip()]
    m = _EXCEPTION_CLAUSE_RE.search(text or "")
    if m:
        exc = m.group(1).strip().rstrip(".")
        if exc and exc not in out:
            out.append(exc)
    return out


def _normalize_decisions(decisions: Any) -> tuple[list[dict[str, Any]], set[str]]:
    dec_list: list[dict[str, Any]] = []
    decided_stack: set[str] = set()
    if isinstance(decisions, dict):
        if isinstance(decisions.get("tech_stack"), (list, tuple)):
            decided_stack.update(str(x).strip().lower() for x in decisions["tech_stack"] if str(x).strip())
        if isinstance(decisions.get("stack"), (list, tuple, dict)):
            st = decisions["stack"]
            if isinstance(st, dict):
                decided_stack.update(str(v).strip().lower() for v in st.values() if str(v).strip())
            else:
                decided_stack.update(str(x).strip().lower() for x in st if str(x).strip())
        raw_items = decisions.get("decisions") or decisions.get("items")
        if isinstance(raw_items, list):
            dec_list.extend(d for d in raw_items if isinstance(d, dict))
        elif not raw_items:
            for k, v in decisions.items():
                if k in ("tech_stack", "stack"):
                    continue
                if isinstance(v, dict):
                    dec_list.append({"topic": k, **v})
                else:
                    dec_list.append({"topic": k, "decision": str(v), "source": "user"})
    elif isinstance(decisions, list):
        for item in decisions:
            if isinstance(item, dict):
                dec_list.append(item)
    return dec_list, decided_stack


def _match_decision(
    rule_raw: dict[str, Any],
    canon_text: str,
    dec_list: list[dict[str, Any]],
) -> dict[str, Any] | None:
    src_id = rule_raw.get("source_id")
    explicit_rid = rule_raw.get("explicit_id")
    topic = str(rule_raw.get("topic") or "").strip().lower()
    r_toks = _rule_content_tokens(canon_text)
    is_unresolved = rule_raw.get("classification") == "unresolved_assumption" or bool(
        _UNRESOLVED_MARKERS_RE.search(canon_text)
    )
    for idx, dec in enumerate(dec_list, 1):
        d_rid = dec.get("rule_id")
        if (explicit_rid and d_rid == explicit_rid) or (src_id and d_rid == src_id):
            return {"decision_id": str(dec.get("id") or f"DEC-{idx}"), **dec}
        d_topic = str(dec.get("topic") or dec.get("rule") or "").strip().lower()
        if d_topic and (d_topic == topic or d_topic.replace("_", " ") in canon_text):
            return {"decision_id": str(dec.get("id") or f"DEC-{idx}"), **dec}
        if is_unresolved:
            d_toks = _rule_content_tokens(f"{d_topic.replace('_', ' ')} {dec.get('question', '')}")
            if len(r_toks & d_toks) >= 2:
                return {"decision_id": str(dec.get("id") or f"DEC-{idx}"), **dec}
    return None


def _build_decision_bundle(
    unresolved_rules: list[dict[str, Any]],
    skipped_topics: list[str],
) -> dict[str, Any]:
    items: list[dict[str, Any]] = []
    for idx, rule in enumerate(unresolved_rules, 1):
        if not rule.get("consequential", True):
            continue
        text = rule.get("proposed_behavior") or rule.get("origin_span", {}).get("text") or rule["id"]
        topic = str(rule.get("topic") or rule.get("scope") or f"rule_{rule['id']}").strip()
        options = rule.get("options") or [
            {
                "id": "strict_reject",
                "label": f"Enforce strict constraint for: {text[:80]}",
                "tradeoff": "Maximum safety and zero ambiguity; rejects borderline transitions.",
            },
            {
                "id": "bounded_exception",
                "label": "Allow with explicit authority/bounds and audit record",
                "tradeoff": "More operational flexibility; requires explicit exception policy and verification.",
            },
        ]
        default_rec = rule.get("recommended_default") or options[0]["id"]
        items.append(
            {
                "id": f"DEC-Q{idx}",
                "rule_id": rule["id"],
                "topic": topic,
                "question": rule.get("question") or f"Confirm expected behavior for {rule['id']}: {text}",
                "options": options,
                "recommended_default": default_rec,
                "default_rationale": rule.get(
                    "default_rationale",
                    "Fail-closed default prevents silent invariant violation until explicitly broadened.",
                ),
                "trade_offs": [
                    f"{opt['id']}: {opt.get('tradeoff', opt.get('label', ''))}" for opt in options
                ],
                "consequence": rule.get(
                    "consequence",
                    "Directly affects acceptance oracle and state/asset safety.",
                ),
            }
        )

    bundle_digest = canon_digest(
        "indraloom.decision_bundle/v1",
        {"items": [{"rule_id": it["rule_id"], "topic": it["topic"]} for it in items]},
    )
    return {
        "bundle_id": f"BUNDLE-{bundle_digest[:10]}",
        "requires_user_decision": bool(items),
        "items": items,
        "skipped_decided_topics": sorted(set(skipped_topics)),
        "summary": (
            f"{len(items)} consequential assumption(s) grouped for one decision round"
            if items
            else "No unresolved consequential assumptions requiring decision"
        ),
    }


def decompose_intent_rules(
    intent: dict[str, Any] | str | list[Any],
    *,
    spec: dict[str, Any] | str | None = None,
    decisions: dict[str, Any] | list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Decompose intent text or structured spec into stable ID rules, one decision bundle, and conflicts."""
    raw_entries: list[dict[str, Any]] = []
    decided_stack: set[str] = set()
    dec_list, dec_stack = _normalize_decisions(decisions)
    decided_stack.update(dec_stack)
    skipped_topics: list[str] = []

    model_items: list[dict[str, Any]] = []
    hypothesis_items: list[dict[str, Any]] = []

    def _ingest_structured(obj: Any, source_name: str) -> None:
        if isinstance(obj, str):
            for cl in _split_text_clauses(obj, source_name):
                raw_entries.append({**cl, "origin_kind": "text"})
            return
        if isinstance(obj, list):
            for idx, item in enumerate(obj, 1):
                if isinstance(item, str):
                    for cl in _split_text_clauses(item, f"{source_name}[{idx}]"):
                        raw_entries.append({**cl, "origin_kind": "text"})
                elif isinstance(item, dict):
                    txt = str(
                        item.get("text") or item.get("constraint") or item.get("behavior") or ""
                    ).strip()
                    if not txt:
                        continue
                    raw_entries.append(
                        {
                            "text": txt,
                            "explicit_id": item.get("id")
                            if re.fullmatch(r"R\d+", str(item.get("id") or ""))
                            else None,
                            "source_id": item.get("id"),
                            "scope": str(item.get("scope") or "default"),
                            "topic": item.get("topic"),
                            "classification": item.get("classification"),
                            "exceptions": item.get("exceptions"),
                            "consequential": item.get("consequential"),
                            "options": item.get("options"),
                            "recommended_default": item.get("recommended_default"),
                            "origin_kind": "structured",
                            "origin_span": item.get("origin_span")
                            or {
                                "source": source_name,
                                "text": txt,
                                "start_line": 1,
                                "end_line": 1,
                            },
                            "source_ref": item.get("source_ref"),
                            "actions": item.get("actions") or item.get("transitions") or [],
                        }
                    )
            return
        if not isinstance(obj, dict):
            return

        # Extract decided tech stack
        for sk in ("tech_stack", "stack"):
            if sk in obj:
                st = obj[sk]
                if isinstance(st, dict):
                    decided_stack.update(str(v).strip().lower() for v in st.values() if str(v).strip())
                elif isinstance(st, (list, tuple)):
                    decided_stack.update(str(x).strip().lower() for x in st if str(x).strip())
                elif isinstance(st, str) and st.strip():
                    decided_stack.update(
                        t.lower() for t in re.findall(r"[a-zA-Z0-9_]+", st) if t.lower() in _TECH_STACK_TOKENS
                    )

        if isinstance(obj.get("decisions"), (list, dict)):
            extra_decs, extra_stack = _normalize_decisions(obj["decisions"])
            dec_list.extend(extra_decs)
            decided_stack.update(extra_stack)

        for tk in ("raw_prompt", "intent", "text", "prompt", "description"):
            if isinstance(obj.get(tk), str) and obj[tk].strip():
                for cl in _split_text_clauses(obj[tk], f"{source_name}.{tk}"):
                    raw_entries.append({**cl, "origin_kind": "text"})

        for rk in ("requirements", "rules"):
            if isinstance(obj.get(rk), list):
                _ingest_structured(obj[rk], f"{source_name}.{rk}")

        for ak in ("assumptions", "open_questions", "unresolved_assumptions"):
            items = obj.get(ak)
            if isinstance(items, list):
                for idx, item in enumerate(items, 1):
                    if isinstance(item, str) and item.strip():
                        raw_entries.append(
                            {
                                "text": item.strip(),
                                "classification": "unresolved_assumption",
                                "consequential": True,
                                "origin_kind": ak,
                                "origin_span": {
                                    "source": f"{source_name}.{ak}[{idx}]",
                                    "text": item.strip(),
                                    "start_line": idx,
                                    "end_line": idx,
                                },
                            }
                        )
                    elif isinstance(item, dict):
                        txt = str(
                            item.get("question") or item.get("text") or item.get("assumption") or ""
                        ).strip()
                        if txt:
                            raw_entries.append(
                                {
                                    "text": txt,
                                    "topic": item.get("topic"),
                                    "classification": "unresolved_assumption",
                                    "consequential": bool(item.get("consequential", True)),
                                    "options": item.get("options"),
                                    "recommended_default": item.get("default")
                                    or item.get("recommended_default"),
                                    "origin_kind": ak,
                                    "origin_span": {
                                        "source": f"{source_name}.{ak}[{idx}]",
                                        "text": txt,
                                        "start_line": idx,
                                        "end_line": idx,
                                    },
                                }
                            )

        if isinstance(obj.get("model"), dict):
            m = obj["model"]
            for mk in ("rules", "invariants", "constraints", "transitions"):
                for idx, entry in enumerate(m.get(mk) or [], 1):
                    if isinstance(entry, str) and entry.strip():
                        model_items.append(
                            {"id": f"MODEL-{mk}-{idx}", "text": entry.strip(), "scope": "default"}
                        )
                    elif isinstance(entry, dict):
                        txt = str(
                            entry.get("constraint") or entry.get("text") or entry.get("effect") or ""
                        ).strip()
                        if txt:
                            model_items.append(
                                {
                                    "id": str(entry.get("id") or f"MODEL-{mk}-{idx}"),
                                    "text": txt,
                                    "scope": str(entry.get("scope") or "default"),
                                }
                            )

        if isinstance(obj.get("hypotheses"), list):
            for idx, h in enumerate(obj["hypotheses"], 1):
                if isinstance(h, dict):
                    txt = str(h.get("claim") or h.get("text") or h.get("body", {}).get("claim") or "").strip()
                    if txt:
                        hypothesis_items.append(
                            {
                                "id": str(h.get("id") or f"HYP-{idx}"),
                                "text": txt,
                                "scope": str(h.get("scope") or "default"),
                            }
                        )
                elif isinstance(h, str) and h.strip():
                    hypothesis_items.append({"id": f"HYP-{idx}", "text": h.strip(), "scope": "default"})

    _ingest_structured(intent, "intent")
    if spec is not None:
        _ingest_structured(spec, "spec")

    # Filter pure tech-stack declarations into decided_stack, deduplicate clauses, and sort stably
    prepared: list[dict[str, Any]] = []
    seen_canon: set[tuple[str, str]] = set()
    for ent in raw_entries:
        txt = ent["text"].strip()
        if _is_tech_stack_clause(txt) and ent.get("origin_kind") == "text":
            toks = {t.lower() for t in re.findall(r"[a-zA-Z0-9_]+", txt) if t.lower() in _TECH_STACK_TOKENS}
            decided_stack.update(toks)
            skipped_topics.append(f"tech_stack:{','.join(sorted(toks))}")
            continue
        scope = str(ent.get("scope") or "default")
        canon = _canonical_rule_text(txt)
        key = (scope, canon)
        if key in seen_canon:
            continue
        seen_canon.add(key)
        prepared.append({**ent, "canon_text": canon, "scope": scope})

    # Detect missing consequential policy assumptions on raw-text prompts when not already addressed
    combined_canon = " ".join(p["canon_text"] for p in prepared)
    if combined_canon:
        gap_probes = [
            (
                "refund_boundary_policy",
                re.compile(r"(?i)\b(?:refund|refunds|payout|reimburse)\b"),
                re.compile(r"(?i)\b(?:partial|full|cap|exceed|max|limit|captured|window|total)\b"),
                "Whether partial/multiple refunds are permitted up to captured total or only single full refund",
                [
                    {
                        "id": "bounded_partial",
                        "label": "Allow multiple partial refunds up to captured amount per entity/currency",
                        "tradeoff": "Supports partial adjustments while enforcing per-transaction conservation",
                    },
                    {
                        "id": "single_full",
                        "label": "Allow only single full refund",
                        "tradeoff": "Simpler state machine; disallows partial compensation",
                    },
                ],
            ),
            (
                "stale_offer_reissue_policy",
                re.compile(
                    r"(?i)\b(?:offer|quote|proposal)\b.*\b(?:cancel|revoke|expire)\b|\b(?:cancel|revoke|expire)\b.*\b(?:offer|quote|proposal)\b"
                ),
                re.compile(r"(?i)\b(?:reject|cannot|never|reissue|new authority|stale|version)\b"),
                "Whether terminal/revoked entities strictly reject prior offers and require fresh authority to reissue",
                [
                    {
                        "id": "reject_stale_allow_new_authority",
                        "label": "Reject prior offers after revocation; allow reissue only via new authority/version",
                        "tradeoff": "Prevents stale-offer resurrection while supporting authorized re-issuance",
                    },
                    {
                        "id": "strict_terminal",
                        "label": "Terminal state permanently blocks all future offers and re-issuance",
                        "tradeoff": "Strongest safety; requires creating a new entity for re-issuance",
                    },
                ],
            ),
            (
                "rate_snapshot_policy",
                re.compile(r"(?i)\b(?:currency|fx|exchange rate|fee|tariff|pricing)\b"),
                re.compile(r"(?i)\b(?:snapshot|pinned|at creation|at purchase|retroactive|live|current)\b"),
                "Whether rate/fee rules are pinned to creation snapshot or evaluated against live policy",
                [
                    {
                        "id": "pin_snapshot_at_creation",
                        "label": "Pin rate/fee snapshot at creation time unless explicit retroactive rule applies",
                        "tradeoff": "Protects committed agreements from silent mid-flight rate changes",
                    },
                    {
                        "id": "live_policy",
                        "label": "Evaluate using current live policy at settlement",
                        "tradeoff": "Simpler lookup; exposes users to post-commitment price/fee drift",
                    },
                ],
            ),
        ]
        for topic, trigger_re, settled_re, q_text, opts in gap_probes:
            if trigger_re.search(combined_canon) and not settled_re.search(combined_canon):
                # Check if already covered by decisions
                matched_dec = _match_decision({"topic": topic}, topic.replace("_", " "), dec_list)
                if matched_dec:
                    skipped_topics.append(topic)
                else:
                    canon_gap = _canonical_rule_text(q_text)
                    if ("default", canon_gap) not in seen_canon:
                        seen_canon.add(("default", canon_gap))
                        prepared.append(
                            {
                                "text": q_text,
                                "canon_text": canon_gap,
                                "scope": "default",
                                "topic": topic,
                                "classification": "unresolved_assumption",
                                "consequential": True,
                                "options": opts,
                                "recommended_default": opts[0]["id"],
                                "origin_kind": "gap_probe",
                                "origin_span": {
                                    "source": "intent.gap_probe",
                                    "text": q_text,
                                    "start_line": 1,
                                    "end_line": 1,
                                },
                            }
                        )

    # Sort deterministically by canonical content so IDs R1, R2, ... are independent of formatting/order
    prepared.sort(key=lambda p: (p["canon_text"], p["scope"], str(p.get("source_id") or "")))

    used_ids: set[str] = set()
    next_num = 1
    rules: list[dict[str, Any]] = []
    for p in prepared:
        exp_id = p.get("explicit_id")
        if exp_id and exp_id not in used_ids:
            rid = str(exp_id)
        else:
            while f"R{next_num}" in used_ids:
                next_num += 1
            rid = f"R{next_num}"
            next_num += 1
        used_ids.add(rid)

        raw_cls = p.get("classification")
        dec_match = _match_decision(p, p["canon_text"], dec_list)
        decision_refs: list[str] = []

        if dec_match is not None:
            decision_refs.append(dec_match["decision_id"])
            dec_src = str(dec_match.get("source") or "").lower()
            if dec_src in ("default", "approved_default", "default_accepted") or dec_match.get(
                "approved_default"
            ):
                classification = "approved_default"
            else:
                classification = "explicit"
            resolved_behavior = str(dec_match.get("decision") or p["text"]).strip()
            status = "accepted"
            accepted_behavior: str | None = resolved_behavior
            proposed_behavior: str | None = None
            is_oracle = True
        elif raw_cls in _CLASSIFICATION_VALUES:
            classification = raw_cls
            if classification in ("explicit", "approved_default"):
                status = "accepted"
                accepted_behavior = p["text"]
                proposed_behavior = None
                is_oracle = True
            elif classification == "inferred":
                status = "needs_review"
                accepted_behavior = None
                proposed_behavior = p["text"]
                is_oracle = False
            else:
                status = "pending_decision"
                accepted_behavior = None
                proposed_behavior = p["text"]
                is_oracle = False
        else:
            txt = p["text"]
            if _UNRESOLVED_MARKERS_RE.search(txt):
                classification = "unresolved_assumption"
                status = "pending_decision"
                accepted_behavior = None
                proposed_behavior = txt
                is_oracle = False
            elif _INFERRED_MARKERS_RE.search(txt):
                classification = "inferred"
                status = "needs_review"
                accepted_behavior = None
                proposed_behavior = txt
                is_oracle = False
            else:
                classification = "explicit"
                status = "accepted"
                accepted_behavior = txt
                proposed_behavior = None
                is_oracle = True

        exceptions = _extract_exceptions(p["text"], p.get("exceptions"))
        consequential = (
            bool(p["consequential"])
            if p.get("consequential") is not None
            else bool(_CONSEQUENTIAL_SIGNAL_RE.search(p["text"]) or p.get("origin_kind") == "structured")
        )
        rule_digest = canon_digest(
            "indraloom.rule/v1",
            {
                "canon_text": p["canon_text"],
                "scope": p["scope"],
                "exceptions": exceptions,
            },
        )
        rule_obj: dict[str, Any] = {
            "id": rid,
            "rule_digest": rule_digest,
            "source_id": p.get("source_id"),
            "scope": p["scope"],
            "topic": p.get("topic") or p["scope"],
            "origin_span": p["origin_span"],
            "classification": classification,
            "decision_refs": decision_refs,
            "accepted_behavior": accepted_behavior,
            "proposed_behavior": proposed_behavior,
            "exceptions": exceptions,
            "status": status,
            "consequential": consequential,
            "is_oracle": is_oracle,
            "actions": list(p.get("actions") or []),
        }
        if p.get("source_ref") is not None:
            rule_obj["source_ref"] = p["source_ref"]
        if p.get("options") is not None:
            rule_obj["options"] = p["options"]
        if p.get("recommended_default") is not None:
            rule_obj["recommended_default"] = p["recommended_default"]
        rules.append(rule_obj)

    # Detect conflicts: rule-vs-rule, model-vs-spec, hypothesis-vs-rule
    conflicts: list[dict[str, Any]] = []
    conflicted_rule_ids: set[str] = set()

    def _record_conflict(
        kind: str, left_id: str, right_id: str, left_text: str, right_text: str, scope: str
    ) -> None:
        cid = f"CONF-{len(conflicts) + 1}"
        conflicts.append(
            {
                "id": cid,
                "edge": "contradicts",
                "kind": kind,
                "left_id": left_id,
                "right_id": right_id,
                "left_text": left_text,
                "right_text": right_text,
                "scope": scope,
                "requires_alignment_before_implementation": True,
                "resolution_action": "Align specification and model/hypothesis before implementation.",
            }
        )

    for i in range(len(rules)):
        ra = rules[i]
        ta = ra["accepted_behavior"] or ra["proposed_behavior"] or ""
        for j in range(i + 1, len(rules)):
            rb = rules[j]
            if ra["scope"] != rb["scope"] and "default" not in (ra["scope"], rb["scope"]):
                continue
            tb = rb["accepted_behavior"] or rb["proposed_behavior"] or ""
            if _are_rules_conflicting(ta, tb):
                conflicted_rule_ids.update((ra["id"], rb["id"]))
                _record_conflict("rule_vs_rule", ra["id"], rb["id"], ta, tb, ra["scope"])

    for m_item in model_items:
        for r in rules:
            if r["scope"] != m_item["scope"] and "default" not in (r["scope"], m_item["scope"]):
                continue
            r_text = r["accepted_behavior"] or r["proposed_behavior"] or ""
            if _are_rules_conflicting(r_text, m_item["text"]):
                conflicted_rule_ids.add(r["id"])
                _record_conflict("model_vs_spec", r["id"], m_item["id"], r_text, m_item["text"], r["scope"])

    for h_item in hypothesis_items:
        for r in rules:
            if r["scope"] != h_item["scope"] and "default" not in (r["scope"], h_item["scope"]):
                continue
            r_text = r["accepted_behavior"] or r["proposed_behavior"] or ""
            if _are_rules_conflicting(r_text, h_item["text"]):
                conflicted_rule_ids.add(r["id"])
                _record_conflict(
                    "hypothesis_vs_rule", r["id"], h_item["id"], r_text, h_item["text"], r["scope"]
                )

    for r in rules:
        if r["id"] in conflicted_rule_ids:
            r["status"] = "conflicted"
            r["is_oracle"] = False

    unresolved_rules = [r for r in rules if r["classification"] == "unresolved_assumption"]
    decision_bundle = _build_decision_bundle(unresolved_rules, skipped_topics)

    return {
        "rules": rules,
        "decision_bundle": decision_bundle,
        "conflicts": conflicts,
        "alignment_required": bool(conflicts),
        "decided_tech_stack": sorted(decided_stack),
        "summary": {
            "total_rules": len(rules),
            "explicit": sum(1 for r in rules if r["classification"] == "explicit"),
            "inferred": sum(1 for r in rules if r["classification"] == "inferred"),
            "approved_default": sum(1 for r in rules if r["classification"] == "approved_default"),
            "unresolved_assumption": len(unresolved_rules),
            "conflicts": len(conflicts),
            "pending_decisions": len(decision_bundle["items"]),
        },
    }


def match_invariant_families(
    intent_or_rules: dict[str, Any] | list[dict[str, Any]] | str,
    *,
    analysis: dict[str, Any] | None = None,
    actions: list[Any] | None = None,
    progress_assumptions: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Dynamically match consequence-driven invariant families based on structural & semantic signals."""
    texts: list[str] = []
    explicit_progress = [str(x).strip() for x in (progress_assumptions or []) if str(x).strip()]

    if isinstance(intent_or_rules, str):
        texts.append(intent_or_rules)
    elif isinstance(intent_or_rules, list):
        for r in intent_or_rules:
            if isinstance(r, dict):
                texts.append(
                    str(r.get("accepted_behavior") or r.get("proposed_behavior") or r.get("text") or "")
                )
            else:
                texts.append(str(r))
    elif isinstance(intent_or_rules, dict):
        for k in ("raw_prompt", "intent", "text", "prompt", "description"):
            if isinstance(intent_or_rules.get(k), str):
                texts.append(intent_or_rules[k])
        for req in intent_or_rules.get("requirements") or []:
            if isinstance(req, dict):
                texts.append(f"{req.get('text', '')} {req.get('constraint', '')} {req.get('category', '')}")
        for r in intent_or_rules.get("rules") or []:
            if isinstance(r, dict):
                texts.append(str(r.get("accepted_behavior") or r.get("proposed_behavior") or ""))
        if isinstance(intent_or_rules.get("progress_assumptions"), list):
            explicit_progress.extend(
                str(x).strip() for x in intent_or_rules["progress_assumptions"] if str(x).strip()
            )
        if isinstance(intent_or_rules.get("fairness_assumptions"), list):
            explicit_progress.extend(
                str(x).strip() for x in intent_or_rules["fairness_assumptions"] if str(x).strip()
            )

    if actions:
        for act in actions:
            if isinstance(act, dict):
                texts.append(
                    " ".join(
                        [
                            str(act.get("id") or ""),
                            " ".join(str(g) for g in (act.get("guards") or [])),
                            " ".join(str(e) for e in (act.get("effects") or [])),
                            " ".join(str(v) for v in (act.get("version_refs") or [])),
                        ]
                    )
                )
            elif hasattr(act, "id"):
                texts.append(
                    " ".join(
                        [
                            str(getattr(act, "id", "")),
                            " ".join(str(g) for g in (getattr(act, "guards", []) or [])),
                            " ".join(str(e) for e in (getattr(act, "effects", []) or [])),
                            " ".join(str(v) for v in (getattr(act, "version_refs", []) or [])),
                        ]
                    )
                )

    combined = " ".join(texts).lower()
    tokens = set(re.findall(r"[a-z0-9_]+", combined))
    ast_hints = {
        str(f.get("effect_hint") or f.get("kind") or "").lower()
        for f in ((analysis or {}).get("facts") or [])
    }

    matched: list[dict[str, Any]] = []
    for fam_name, fam in INVARIANT_PATTERN_FAMILIES.items():
        sigs = fam["signals"]
        if sigs.get("requires_explicit_assumption") and not explicit_progress:
            continue
        kw_hits = sorted(
            kw for kw in sigs.get("keywords", []) if kw in tokens or (len(kw) >= 4 and kw in combined)
        )
        hint_hits = sorted(h for h in sigs.get("ast_hints", []) if h in ast_hints)
        if fam_name == "liveness_fairness" and explicit_progress:
            kw_hits = sorted(set(kw_hits) | {"explicit_progress_assumption"})
        _BUILTIN_KW_REQUIRED = frozenset(
            {
                "conservation",
                "interval_exclusivity",
                "identity_vs_position",
                "ownership_authorization",
                "terminal_entitlement",
                "temporal_version_snapshot",
                "idempotency",
            }
        )
        if kw_hits or (hint_hits and (fam_name not in _BUILTIN_KW_REQUIRED)):
            matched.append(
                {
                    "family": fam_name,
                    "description": fam["description"],
                    "category": fam["category"],
                    "default_severity": fam["default_severity"],
                    "matched_keywords": kw_hits,
                    "matched_ast_hints": hint_hits,
                    "challenge_questions": list(fam["challenge_questions"]),
                    "proof_methods": list(fam["proof_methods"]),
                    "exception_shapes": list(fam["exception_shapes"]),
                    "negative_controls": list(fam["negative_controls"]),
                }
            )
    return matched


def discover_invariants(
    root: Path,
    intent: dict | str,
    *,
    analysis: dict | None = None,
    files: list[str] | None = None,
    traces: list[dict] | None = None,
    spec: dict | str | None = None,
    decisions: dict | list[dict] | None = None,
    progress_assumptions: list[str] | None = None,
    actions: list[Any] | None = None,
) -> dict:
    """Propose candidate invariants with provenance, rule decomposition, consequence families, and conflicts."""
    root_res = root.resolve()
    if isinstance(intent, str):
        intent_dict: dict[str, Any] = {"raw_prompt": intent, "requirements": []}
    else:
        intent_dict = dict(intent or {})

    if analysis is None:
        analysis = analyze_project(root_res, files=files, limits=AnalysisLimits())

    decomposed = decompose_intent_rules(intent_dict, spec=spec, decisions=decisions)

    facts = analysis.get("facts", [])
    req_records: list[dict] = []
    hypotheses: list[dict] = []
    invariants: list[dict] = []
    conflicts: list[dict] = []
    seen_by_key: dict[tuple[str, str], dict] = {}
    by_scope: dict[str, list[dict]] = {}

    def _add_candidate(
        *,
        inv_id: str,
        req_id: str | None,
        category: str,
        severity: str,
        scope: str,
        constraint: str,
        variables: list[str],
        transitions: list[str],
        harm: str,
        witness_ids: list[str],
        strategy: str,
        source_refs: list[dict],
        oracle_missing: bool,
        assumptions: list[str],
        unknowns: list[str],
        supporting_fact_exprs: list[str],
    ) -> None:
        norm = _norm_constraint(constraint)
        dedup_key = (scope, norm)
        if dedup_key in seen_by_key:
            existing = seen_by_key[dedup_key]
            existing["body"]["supporting_facts"] = sorted(
                set(existing["body"].get("supporting_facts", [])) | set(supporting_fact_exprs)
            )
            return

        links = []
        if req_id is not None:
            links.append(
                {"edge": "derived_from", "target_id": req_id, "target_revision": 1, "target_digest": None}
            )
        hyp_id = f"HYP-{inv_id}"
        hyp_rec = {
            "schema": SCHEMA_VERSION,
            "type": "hypothesis",
            "id": hyp_id,
            "revision": 1,
            "subject": f"{scope}:{inv_id}",
            "producer": {"name": "indraloom-discover", "version": "2.0.0"},
            "source_refs": source_refs,
            "body": {
                "claim": constraint,
                "supporting_facts": sorted(set(supporting_fact_exprs)),
                "contradicting_facts": [],
                "alternative": "Missing guard, fake/mocked transport, or ambiguous dynamic target",
                "unknowns": unknowns,
                "strategy_to_disprove": strategy,
                "oracle_missing": oracle_missing,
            },
            "links": list(links),
        }
        inv_rec = {
            "schema": SCHEMA_VERSION,
            "type": "invariant",
            "id": inv_id,
            "revision": 1,
            "subject": f"{scope}:{inv_id}",
            "producer": {"name": "indraloom-discover", "version": "2.0.0"},
            "source_refs": source_refs,
            "body": {
                "category": category,
                "severity": severity,
                "variables": variables,
                "transitions": transitions,
                "predicate_ref": constraint,
                "assumptions": assumptions,
                "scope": scope,
                "excludes": [],
                "harm": harm,
                "owner": "unassigned" if oracle_missing else "spec-owner",
                "state": "proposed",
                "witness_ids": witness_ids,
                "verification_strategy": strategy,
                "unknowns": unknowns,
                "supporting_facts": sorted(set(supporting_fact_exprs)),
                "oracle_missing": oracle_missing,
                "needs_review": bool(oracle_missing or unknowns),
            },
            "links": [
                {
                    "edge": "derived_from",
                    "target_id": hyp_id,
                    "target_revision": 1,
                    "target_digest": record_digest(hyp_rec),
                }
            ],
        }

        # Check contradictions against existing candidates in the same scope (preserve both!)
        for other in by_scope.get(scope, []):
            if _are_conflicting(constraint, other["body"]["predicate_ref"]):
                inv_rec["body"]["needs_review"] = True
                other["body"]["needs_review"] = True
                inv_rec["links"].append(
                    {
                        "edge": "contradicts",
                        "target_id": other["id"],
                        "target_revision": other["revision"],
                        "target_digest": None,
                    }
                )
                conflicts.append(
                    {
                        "scope": scope,
                        "left_id": other["id"],
                        "left_constraint": other["body"]["predicate_ref"],
                        "right_id": inv_rec["id"],
                        "right_constraint": constraint,
                    }
                )

        seen_by_key[dedup_key] = inv_rec
        by_scope.setdefault(scope, []).append(inv_rec)
        hypotheses.append(hyp_rec)
        invariants.append(inv_rec)

    # 1. Requirements -> Requirements records + traceable Invariant candidates
    raw_reqs = list(intent_dict.get("requirements", []))
    for req in raw_reqs:
        rid = str(req["id"])
        srefs = [req["source_ref"]] if "source_ref" in req else []
        req_rec = {
            "schema": SCHEMA_VERSION,
            "type": "requirement",
            "id": rid,
            "revision": 1,
            "subject": str(req.get("scope", rid)),
            "producer": {"name": "indraloom-discover", "version": "2.0.0"},
            "source_refs": srefs,
            "body": {
                "text": str(req["text"]),
                "origin": str(req.get("origin", "requirements.json")),
                "owner": str(req.get("owner", "maintainers")),
                "acceptance_examples": req.get("acceptance_examples", []),
                "constraint": str(req.get("constraint", req["text"])),
                "authority": str(req.get("authority", "spec")),
            },
            "links": [],
        }
        req_records.append(req_rec)

        inv_id = str(req.get("invariant_id") or f"INV-{rid.removeprefix('REQ-')}")
        matching_facts = [
            f["expression"]
            for f in facts
            if str(req.get("scope", "")) in f.get("scope", "")
            or f.get("effect_hint") in ("network_write", "db_write", "retry_loop")
        ]
        unknowns = [
            u["expression"]
            for u in analysis.get("unresolved", [])
            if str(req.get("scope", "")) in u.get("location", {}).get("symbol", "")
        ]
        _add_candidate(
            inv_id=inv_id,
            req_id=rid,
            category=str(req.get("category", "safety")),
            severity=str(req.get("severity", "critical")),
            scope=str(req.get("scope", "default")),
            constraint=str(req.get("constraint", req["text"])),
            variables=list(req.get("variables", [])),
            transitions=list(req.get("transitions", [])),
            harm=str(req.get("harm", "Violates domain safety or correctness requirement")),
            witness_ids=list(req.get("witness_ids", ["positive-witness", "negative-control"])),
            strategy=str(
                req.get(
                    "method",
                    "fault+stateful" if "reconcile" in rid.lower() or "R" in rid else "property+alignment",
                )
            ),
            source_refs=srefs,
            oracle_missing=not bool(req.get("acceptance_examples") or req.get("constraint")),
            assumptions=list(req.get("assumptions", ["All relevant transition paths observed"])),
            unknowns=unknowns,
            supporting_fact_exprs=matching_facts[:10],
        )

    # 1b. If no explicit requirements list was supplied, emit records from decomposed rules
    if not raw_reqs:
        for rule in decomposed["rules"]:
            rid = rule["id"]
            is_accepted = rule["is_oracle"]
            behavior = rule["accepted_behavior"] or rule["proposed_behavior"] or rid
            srefs = [rule["source_ref"]] if isinstance(rule.get("source_ref"), dict) else []
            if is_accepted:
                req_records.append(
                    {
                        "schema": SCHEMA_VERSION,
                        "type": "requirement",
                        "id": rid,
                        "revision": 1,
                        "subject": rule["scope"],
                        "producer": {"name": "indraloom-discover", "version": "2.0.0"},
                        "source_refs": srefs,
                        "body": {
                            "text": behavior,
                            "origin": str(rule["origin_span"].get("source", "intent")),
                            "owner": "spec-owner",
                            "acceptance_examples": [],
                            "constraint": behavior,
                            "authority": "decision" if rule["decision_refs"] else "spec",
                        },
                        "links": [],
                    }
                )
            _add_candidate(
                inv_id=f"INV-{rid}",
                req_id=rid if is_accepted else None,
                category="safety",
                severity="critical" if rule["consequential"] else "medium",
                scope=rule["scope"],
                constraint=behavior,
                variables=[],
                transitions=list(rule.get("actions") or []),
                harm="Violates behavior rule or unresolved assumption",
                witness_ids=["positive-witness", "negative-control"],
                strategy="property+stateful",
                source_refs=srefs,
                oracle_missing=not is_accepted,
                assumptions=[f"classification={rule['classification']}"],
                unknowns=[] if is_accepted else [f"Unconfirmed rule {rid} ({rule['classification']})"],
                supporting_fact_exprs=[],
            )

    # 2. Incidents & git diffs -> candidate hypotheses/invariants
    for idx, inc in enumerate(intent_dict.get("incidents", []), 1):
        body = inc["incident"]
        if isinstance(body, dict):
            scope = str(body.get("scope", "incident"))
            constraint = str(body.get("invariant", body.get("summary", f"Prevent incident {idx}")))
            _add_candidate(
                inv_id=str(body.get("id", f"INV-INC-{idx}")),
                req_id=None,
                category="reliability",
                severity="high",
                scope=scope,
                constraint=constraint,
                variables=list(body.get("variables", [])),
                transitions=list(body.get("transitions", [])),
                harm=str(body.get("impact", "Incident recurrence")),
                witness_ids=list(body.get("witness_ids", ["repro-trace"])),
                strategy="fault+regression",
                source_refs=[
                    {
                        "path": inc["path"],
                        "blob_sha256": inc["sha256"],
                        "symbol": "incident",
                        "start_line": 1,
                        "end_line": 1,
                    }
                ],
                oracle_missing=False,
                assumptions=["Incident reproduction conditions hold"],
                unknowns=[],
                supporting_fact_exprs=[str(body.get("summary", ""))],
            )

    # 3. Unbacked code-only static findings (flagged oracle_missing=True, needs_review=True)
    req_scopes = {r["body"].get("scope", "") for r in invariants}
    for idx, fact in enumerate(facts):
        hint = fact.get("effect_hint", "")
        if (
            hint in ("network_write", "db_write", "retry_loop", "dynamic_import")
            and fact["scope"] not in req_scopes
        ):
            loc = fact["location"]
            _add_candidate(
                inv_id=f"INV-CODE-{idx + 1}",
                req_id=None,
                category="safety",
                severity="medium",
                scope=fact["scope"],
                constraint=f"Unverified effect {hint} at {fact['expression'][:60]}",
                variables=[],
                transitions=[fact["scope"]],
                harm="Unreviewed side effect or unbounded retry discovered in code without requirement oracle",
                witness_ids=[hint],
                strategy="review+fault",
                source_refs=[
                    {
                        "path": loc["path"],
                        "blob_sha256": loc["blob_sha256"],
                        "symbol": loc["symbol"],
                        "start_line": loc["start_line"],
                        "end_line": loc["end_line"],
                    }
                ],
                oracle_missing=True,
                assumptions=["Inferred from source code alone; independent oracle required"],
                unknowns=[f"No independent requirement backing {fact['expression'][:60]}"],
                supporting_fact_exprs=[fact["expression"]],
            )

    # 4. Trace observations -> trace-backed candidates needing review
    for tidx, tr in enumerate(traces or [], 1):
        if isinstance(tr, dict) and tr.get("constraint"):
            _add_candidate(
                inv_id=str(tr.get("id", f"INV-TRACE-{tidx}")),
                req_id=None,
                category="behavior",
                severity="medium",
                scope=str(tr.get("scope", "trace")),
                constraint=str(tr["constraint"]),
                variables=list(tr.get("variables", [])),
                transitions=[],
                harm="Trace-observed behavior requires independent confirmation",
                witness_ids=["trace-witness"],
                strategy="property",
                source_refs=[],
                oracle_missing=True,
                assumptions=["Observed on trace sample only"],
                unknowns=["Learned from trace; may encode existing bug or narrow input slice"],
                supporting_fact_exprs=[str(tr.get("summary", tr["constraint"]))],
            )

    # 5. Dynamic Consequence-Driven Family Candidates (triggered by signals only, never fixed 15-box form)
    matched_families = match_invariant_families(
        {**intent_dict, "rules": decomposed["rules"]},
        analysis=analysis,
        actions=actions,
        progress_assumptions=progress_assumptions,
    )
    for fam in matched_families:
        fam_slug = fam["family"].upper().replace("_", "-")
        fam_inv_id = f"INV-FAM-{fam_slug}"
        _add_candidate(
            inv_id=fam_inv_id,
            req_id=None,
            category=fam["category"],
            severity=fam["default_severity"],
            scope=f"family.{fam['family']}",
            constraint=f"[{fam['family']}] {fam['description']}",
            variables=[],
            transitions=[],
            harm=fam["challenge_questions"][0],
            witness_ids=[f"neg-{fam['family']}"],
            strategy="+".join(fam["proof_methods"][:3]),
            source_refs=[],
            oracle_missing=True,
            assumptions=fam["exception_shapes"],
            unknowns=fam["challenge_questions"],
            supporting_fact_exprs=fam["matched_keywords"] + fam["matched_ast_hints"],
        )

    # Merge rule/model/hypothesis conflicts into conflicts output
    for rc in decomposed["conflicts"]:
        conflicts.append(rc)

    return {
        "requirements": req_records,
        "hypotheses": hypotheses,
        "invariants": invariants,
        "conflicts": conflicts,
        "rule_conflicts": decomposed["conflicts"],
        "alignment_required": decomposed["alignment_required"] or bool(conflicts),
        "rules": decomposed["rules"],
        "decision_bundle": decomposed["decision_bundle"],
        "matched_families": matched_families,
        "review_required_ids": [inv["id"] for inv in invariants if inv["body"]["needs_review"]],
        "oracle_missing_ids": [inv["id"] for inv in invariants if inv["body"]["oracle_missing"]],
        "analysis_summary": {
            "files_analyzed": analysis.get("coverage", {}).get("files_analyzed", 0),
            "facts_count": len(facts),
            "unresolved_count": len(analysis.get("unresolved", [])),
        },
    }
