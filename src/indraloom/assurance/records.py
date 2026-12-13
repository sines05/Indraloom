"""Canonical wire contract, validation, domain-separated digests, and graph checks for assurance v2."""

from __future__ import annotations

import json
import math
from pathlib import PurePosixPath
import re

from ..config import identifier
from ..core import digest as core_digest

SCHEMA_VERSION = "indraloom.assurance/v2"
DIGEST_DOMAIN = "indraloom.assurance.record.v2"

RECORD_TYPES = frozenset(
    {
        "requirement",
        "fact",
        "hypothesis",
        "invariant",
        "obligation",
        "evidence",
        "counterexample",
        "review",
        "exception",
        "decision",
    }
)

EDGE_TYPES = frozenset(
    {
        "derived_from",
        "governed_by",
        "requires",
        "checks",
        "supports",
        "contradicts",
        "projects",
        "supersedes",
        "invalidates",
    }
)

DAG_EDGE_TYPES = frozenset(
    {
        "derived_from",
        "governed_by",
        "requires",
        "checks",
        "projects",
        "supersedes",
        "invalidates",
    }
)

_ENVELOPE_REQUIRED = frozenset(
    {"schema", "type", "id", "revision", "subject", "producer", "source_refs", "body", "links"}
)
_ENVELOPE_OPTIONAL = frozenset({"digest", "signature", "recorded_at", "created_at"})
_NON_SEMANTIC_ENVELOPE = frozenset({"digest", "signature", "recorded_at", "created_at"})

_REQUIRED_BODY_FIELDS: dict[str, tuple[str, ...]] = {
    "requirement": ("text", "origin", "owner", "acceptance_examples", "constraint", "authority"),
    "fact": (
        "kind",
        "location",
        "resolved_targets",
        "resolution",
        "conditions",
        "modality",
        "scope",
        "uncertainty",
    ),
    "hypothesis": (
        "claim",
        "supporting_facts",
        "contradicting_facts",
        "alternative",
        "unknowns",
        "strategy_to_disprove",
    ),
    "invariant": (
        "category",
        "severity",
        "variables",
        "transitions",
        "predicate_ref",
        "assumptions",
        "scope",
        "excludes",
        "harm",
        "owner",
    ),
    "obligation": (
        "invariant_or_risk_id",
        "method",
        "target",
        "required_check_ids",
        "coverage",
        "witness_ids",
        "negative_control",
        "bound",
        "policy_rule",
        "applicability",
    ),
    "evidence": (
        "obligation_id",
        "attempt",
        "target",
        "tool",
        "version",
        "method",
        "scope",
        "expected_ids",
        "executed_ids",
        "coverage",
        "valid_count",
        "discarded",
        "assumptions",
        "result",
        "replay",
        "log_digests",
    ),
    "counterexample": (
        "trace",
        "original",
        "minimized",
        "first_difference",
        "cause",
        "reproducibility",
        "seed",
        "generator_version",
    ),
    "review": ("subject_digest", "decision", "reason", "approver", "authority", "issue"),
    "exception": (
        "subject_digest",
        "reason",
        "approver",
        "authority",
        "issue",
        "expiry",
        "residual_risk",
        "compensating_checks",
    ),
    "decision": ("status", "unmet_obligations", "reason_codes", "exceptions", "scope", "next_actions"),
}

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _no_dup_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _reject_constant(val: str) -> None:
    raise ValueError(f"Unsupported non-finite JSON constant: {val}")


def _check_depth_and_numbers(obj: object, depth: int, max_depth: int) -> None:
    if depth > max_depth:
        raise ValueError(f"JSON nesting exceeds max_depth={max_depth}")
    if isinstance(obj, float) and not math.isfinite(obj):
        raise ValueError("Non-finite float is forbidden")
    if isinstance(obj, dict):
        for v in obj.values():
            _check_depth_and_numbers(v, depth + 1, max_depth)
    elif isinstance(obj, list):
        for item in obj:
            _check_depth_and_numbers(item, depth + 1, max_depth)


def loads_strict(raw: str | bytes, *, max_bytes: int = 2_097_152, max_depth: int = 32) -> object:
    """Parse strict UTF-8 JSON without duplicate keys, NaN/Infinity, or excessive nesting."""
    data = raw.encode("utf-8") if isinstance(raw, str) else raw
    if len(data) > max_bytes:
        raise ValueError(f"JSON payload exceeds max_bytes={max_bytes}")
    text = data.decode("utf-8")
    parsed = json.loads(
        text,
        object_pairs_hook=_no_dup_pairs,
        parse_constant=_reject_constant,
    )
    _check_depth_and_numbers(parsed, 1, max_depth)
    return parsed


def dumps_strict(obj: object, *, indent: int | None = 2) -> str:
    """Serialize JSON forbidding NaN/Infinity."""
    _check_depth_and_numbers(obj, 1, 64)
    return json.dumps(obj, indent=indent, sort_keys=True, allow_nan=False) + (
        "\n" if indent is not None else ""
    )


def normalize_rel_path(path: str) -> str:
    """Normalize a project-relative POSIX path, rejecting traversal, absolute paths, and NUL bytes."""
    if not isinstance(path, str) or not path.strip() or "\x00" in path:
        raise ValueError(f"Invalid path: {path!r}")
    if "\\" in path:
        raise ValueError(f"Backslashes not permitted in normalized path: {path!r}")
    if path.startswith("/") or (len(path) >= 2 and path[1] == ":" and path[0].isalpha()):
        raise ValueError(f"Expected relative path, got {path!r}")
    pure = PurePosixPath(path)
    if pure.is_absolute() or any(part in ("..", "") for part in pure.parts):
        raise ValueError(f"Invalid relative path segments: {path!r}")
    norm = pure.as_posix()
    if norm in (".", ""):
        raise ValueError(f"Empty path not permitted: {path!r}")
    return norm


def _nonblank_str(val: object, field: str) -> str:
    if not isinstance(val, str) or not val.strip():
        raise ValueError(f"Expected nonblank string for {field}")
    return val


def _strict_int(val: object, field: str, *, minimum: int = 1) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < minimum:
        raise ValueError(f"Expected integer >= {minimum} for {field}, got {val!r}")
    return val


def _validate_source_ref(ref: object, idx: int) -> dict:
    if not isinstance(ref, dict):
        raise ValueError(f"source_refs[{idx}] must be an object")
    expected = {"path", "blob_sha256", "symbol", "start_line", "end_line"}
    unknown = set(ref) - expected
    missing = expected - set(ref)
    if missing or unknown:
        raise ValueError(
            f"source_refs[{idx}] key mismatch: missing={sorted(missing)}, unknown={sorted(unknown)}"
        )
    path = normalize_rel_path(ref["path"])
    sha = ref["blob_sha256"]
    if sha is not None and (not isinstance(sha, str) or not _SHA256_RE.fullmatch(sha)):
        raise ValueError(f"source_refs[{idx}].blob_sha256 must be 64-char hex sha256 or null")
    symbol = ref["symbol"]
    if not isinstance(symbol, str):
        raise ValueError(f"source_refs[{idx}].symbol must be a string")
    start = _strict_int(ref["start_line"], f"source_refs[{idx}].start_line", minimum=1)
    end = _strict_int(ref["end_line"], f"source_refs[{idx}].end_line", minimum=start)
    return {
        "path": path,
        "blob_sha256": sha,
        "symbol": symbol,
        "start_line": start,
        "end_line": end,
    }


def _validate_link(link: object, idx: int) -> dict:
    if not isinstance(link, dict):
        raise ValueError(f"links[{idx}] must be an object")
    unknown = set(link) - {"edge", "target_id", "target_revision", "target_digest"}
    if unknown:
        raise ValueError(f"links[{idx}] has unknown fields: {sorted(unknown)}")
    edge = link.get("edge")
    if edge not in EDGE_TYPES:
        raise ValueError(f"links[{idx}].edge invalid: {edge!r}")
    target_id = identifier(link.get("target_id"))
    target_rev = link.get("target_revision")
    if target_rev is not None:
        target_rev = _strict_int(target_rev, f"links[{idx}].target_revision", minimum=1)
    target_dig = link.get("target_digest")
    if target_dig is not None and (not isinstance(target_dig, str) or not _SHA256_RE.fullmatch(target_dig)):
        raise ValueError(f"links[{idx}].target_digest must be sha256 hex or null")
    return {
        "edge": edge,
        "target_id": target_id,
        "target_revision": target_rev,
        "target_digest": target_dig,
    }


def validate_record(record: object) -> dict:
    """Validate an Indraloom assurance v2 record and normalize envelope fields."""
    if not isinstance(record, dict):
        raise ValueError("Assurance record must be a JSON object")
    _check_depth_and_numbers(record, 1, 64)

    missing = _ENVELOPE_REQUIRED - set(record)
    unknown = set(record) - (_ENVELOPE_REQUIRED | _ENVELOPE_OPTIONAL)
    if missing or unknown:
        raise ValueError(f"Envelope keys invalid: missing={sorted(missing)}, unknown={sorted(unknown)}")

    if record["schema"] != SCHEMA_VERSION:
        raise ValueError(f"Expected schema={SCHEMA_VERSION!r}, got {record['schema']!r}")
    rtype = record["type"]
    if rtype not in RECORD_TYPES:
        raise ValueError(f"Unsupported assurance record type: {rtype!r}")
    rid = identifier(record["id"])
    rev = _strict_int(record["revision"], "revision", minimum=1)
    subject = _nonblank_str(record["subject"], "subject")

    prod = record["producer"]
    if not isinstance(prod, dict) or set(prod) != {"name", "version"}:
        raise ValueError("producer must be an object with {name, version}")
    producer = {
        "name": _nonblank_str(prod["name"], "producer.name"),
        "version": _nonblank_str(prod["version"], "producer.version"),
    }

    raw_refs = record["source_refs"]
    if not isinstance(raw_refs, list):
        raise ValueError("source_refs must be a list")
    source_refs = [_validate_source_ref(r, i) for i, r in enumerate(raw_refs)]

    raw_links = record["links"]
    if not isinstance(raw_links, list):
        raise ValueError("links must be a list")
    links = [_validate_link(lnk, i) for i, lnk in enumerate(raw_links)]

    body = record["body"]
    if not isinstance(body, dict):
        raise ValueError("body must be a JSON object")
    req_body = set(_REQUIRED_BODY_FIELDS[rtype])
    missing_body = req_body - set(body)
    if missing_body:
        raise ValueError(f"{rtype} body missing required fields: {sorted(missing_body)}")

    # Semantic guards per type
    if rtype == "evidence":
        _strict_int(body["attempt"], "evidence.attempt", minimum=1)
        _strict_int(body["valid_count"], "evidence.valid_count", minimum=0)
        if body["result"] not in ("pass", "fail", "inconclusive"):
            raise ValueError(f"evidence.result invalid: {body['result']!r}")
    elif rtype == "decision":
        if body["status"] not in ("pass", "fail", "inconclusive"):
            raise ValueError(f"decision.status invalid: {body['status']!r}")
    elif rtype == "fact":
        if body["modality"] not in ("syntactic", "possible", "observed"):
            raise ValueError(f"fact.modality invalid: {body['modality']!r}")
        if body["resolution"] not in ("explicit", "resolved", "ambiguous", "unresolved"):
            raise ValueError(f"fact.resolution invalid: {body['resolution']!r}")
    elif rtype in ("review", "exception", "invariant"):
        approver = body.get("approver")
        author = body.get("author")
        if approver is not None:
            _nonblank_str(approver, f"{rtype}.approver")
            if approver == producer["name"] or (author is not None and approver == author):
                raise ValueError(f"Self-approval is forbidden ({approver!r})")
        is_approved = (
            (rtype == "review" and body.get("decision") == "approved")
            or (rtype == "invariant" and body.get("state") == "approved")
            or (rtype == "exception")
        )
        if is_approved and not source_refs and not links:
            raise ValueError(f"Approved {rtype} requires provenance (source_refs or links)")

    normalized = {
        "schema": SCHEMA_VERSION,
        "type": rtype,
        "id": rid,
        "revision": rev,
        "subject": subject,
        "producer": producer,
        "source_refs": source_refs,
        "body": body,
        "links": links,
    }
    for k in _ENVELOPE_OPTIONAL:
        if k in record:
            normalized[k] = record[k]
    return normalized


def canonicalize_record(record: object) -> dict:
    """Return canonical representation for hashing (excludes non-semantic metadata; sorts set-like envelope lists)."""
    norm = validate_record(record)
    canonical = {k: v for k, v in norm.items() if k not in _NON_SEMANTIC_ENVELOPE}
    canonical["source_refs"] = sorted(
        canonical["source_refs"],
        key=lambda r: (r["path"], r["symbol"], r["start_line"], r["end_line"], r["blob_sha256"] or ""),
    )
    canonical["links"] = sorted(
        canonical["links"],
        key=lambda lnk: (
            lnk["edge"],
            lnk["target_id"],
            lnk["target_revision"] or 0,
            lnk["target_digest"] or "",
        ),
    )
    return canonical


def record_digest(record: object) -> str:
    """Compute domain-separated SHA-256 digest of a validated canonical assurance record."""
    return core_digest({"domain": DIGEST_DOMAIN, "record": canonicalize_record(record)})


def validate_graph(records: list[dict], *, require_closed: bool = True) -> dict:
    """Validate uniqueness, case-fold safety, link targets/digests, and DAG acyclicity."""
    if not isinstance(records, list):
        raise ValueError("Expected list of records")
    by_key: dict[tuple[str, int], dict] = {}
    by_id: dict[str, list[dict]] = {}
    fold_ids: dict[str, str] = {}
    digests: dict[tuple[str, int], str] = {}

    for raw in records:
        rec = validate_record(raw)
        rid, rev = rec["id"], rec["revision"]
        folded = rid.casefold()
        if folded in fold_ids and fold_ids[folded] != rid:
            raise ValueError(f"Case-folding ID collision: {fold_ids[folded]!r} vs {rid!r}")
        fold_ids[folded] = rid

        key = (rid, rev)
        if key in by_key:
            raise ValueError(f"Duplicate record key: {rid}@{rev}")
        dig = record_digest(rec)
        if "digest" in rec and rec["digest"] != dig:
            raise ValueError(f"Record {rid}@{rev} digest mismatch")
        by_key[key] = rec
        by_id.setdefault(rid, []).append(rec)
        digests[key] = dig

    adj: dict[tuple[str, int], list[tuple[str, int]]] = {k: [] for k in by_key}
    for key, rec in by_key.items():
        for lnk in rec["links"]:
            tid = lnk["target_id"]
            trev = lnk["target_revision"]
            tdig = lnk["target_digest"]
            if trev is not None:
                target_key = (tid, trev)
                target = by_key.get(target_key)
                if target is None:
                    if require_closed:
                        raise ValueError(f"Dangling pinned link from {key[0]}@{key[1]} -> {tid}@{trev}")
                    continue
            else:
                candidates = by_id.get(tid, [])
                if not candidates:
                    if require_closed:
                        raise ValueError(f"Dangling link from {key[0]}@{key[1]} -> {tid}")
                    continue
                target = max(candidates, key=lambda c: c["revision"])
                target_key = (target["id"], target["revision"])

            if tdig is not None and digests[target_key] != tdig:
                raise ValueError(
                    f"Pinned digest mismatch on link {key[0]} -> {target_key[0]}@{target_key[1]}"
                )
            if lnk["edge"] in DAG_EDGE_TYPES:
                adj[key].append(target_key)

    # DFS 3-color cycle detection on DAG edges
    state: dict[tuple[str, int], int] = {}

    def visit(node: tuple[str, int]) -> None:
        st = state.get(node, 0)
        if st == 1:
            raise ValueError(f"Cycle detected in assurance DAG involving {node[0]}@{node[1]}")
        if st == 2:
            return
        state[node] = 1
        for nxt in adj[node]:
            visit(nxt)
        state[node] = 2

    for node in adj:
        if state.get(node, 0) == 0:
            visit(node)

    return {
        "count": len(by_key),
        "digests": {f"{k[0]}@{k[1]}": v for k, v in digests.items()},
    }
