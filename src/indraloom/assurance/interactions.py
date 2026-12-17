"""Action/resource indexing, cross-action interaction discovery, >=3-step sequence synthesis, sound POR, and exclusions."""

from __future__ import annotations

from collections import deque
from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
import random
import re
from typing import Any, Callable, Iterable

from ..contracts import (
    build_exclusion_record,
    canon_digest,
    validate_exclusion_record,
)
from .analyze import AnalysisLimits, analyze_project
from .records import normalize_rel_path

_SEVERITY_WEIGHT: dict[str, int] = {
    "critical": 40,
    "high": 30,
    "medium": 20,
    "low": 10,
}

_WILDCARD_KEYS = frozenset({"", "*", "?", "unknown", "any", "all", "<unknown>"})
_SQL_TABLE_RE = re.compile(r"(?i)\b(?:FROM|INTO|UPDATE|JOIN)\s+([a-zA-Z_][a-zA-Z0-9_]*)\b")
_SQL_WHERE_KEY_RE = re.compile(r"(?i)\bWHERE\s+([a-zA-Z_][a-zA-Z0-9_.]*)\s*=")
_TOKEN_RE = re.compile(r"[a-zA-Z][a-zA-Z0-9_]{1,}")
_TERMINAL_EFFECT_TOKENS = frozenset(
    {
        "revoke",
        "revoked",
        "cancel",
        "cancelled",
        "canceled",
        "expire",
        "expired",
        "close",
        "closed",
        "void",
        "voided",
        "delete",
        "deleted",
        "terminal",
    }
)
_BLOCKING_STATE_TOKENS = frozenset(
    {
        "dispute",
        "disputed",
        "freeze",
        "frozen",
        "lock",
        "locked",
        "hold",
        "held",
        "suspend",
        "suspended",
    }
)
_ISSUE_OR_OFFER_TOKENS = frozenset(
    {
        "propose",
        "offer",
        "quote",
        "issue",
        "reserve",
        "hold",
        "create",
        "open",
        "init",
    }
)
_CONSUME_OR_RELEASE_TOKENS = frozenset(
    {
        "accept",
        "accept_old",
        "claim",
        "redeem",
        "release",
        "refund",
        "payout",
        "settle",
        "complete",
        "execute",
        "apply",
    }
)


def _norm_str_list(items: Any) -> list[str]:
    if items is None:
        return []
    if isinstance(items, str):
        val = items.strip()
        return [val] if val else []
    if isinstance(items, (list, tuple, set)):
        out: list[str] = []
        for item in items:
            s = str(item).strip()
            if s and s not in out:
                out.append(s)
        return out
    return [str(items).strip()] if str(items).strip() else []


def _norm_rw(raw: Any, *, explicit_present: bool) -> tuple[list[str] | str, bool]:
    """Normalize reads/writes; undetermined accesses MUST be 'unknown', never []."""
    if not explicit_present or raw is None:
        return "unknown", True
    if isinstance(raw, str):
        low = raw.strip().lower()
        if low in ("", "unknown", "?", "*"):
            return "unknown", True
        return [raw.strip()], False
    if isinstance(raw, (list, tuple, set)):
        cleaned = _norm_str_list(list(raw))
        if any(x.lower() in ("unknown", "?") for x in cleaned):
            return "unknown", True
        return cleaned, False
    return "unknown", True


def _parse_resource_entry(raw: Any, *, default_access: str = "unknown") -> dict[str, Any]:
    if isinstance(raw, dict):
        rtype = str(raw.get("resource_type") or raw.get("type") or raw.get("table") or "resource").strip()
        rkey = str(raw.get("resource_key") or raw.get("key") or raw.get("id") or "*").strip()
        access = str(raw.get("access") or default_access).strip().lower()
        if access not in ("read", "write", "read_write", "unknown"):
            access = "unknown"
        witness = raw.get("key_disjoint_witness") or raw.get("disjoint_witness") or raw.get("witness")
        key_kind = str(raw.get("key_kind") or ("literal" if witness else "symbolic")).strip().lower()
        disjoint_from = _norm_str_list(raw.get("disjoint_from"))
        return {
            "resource_type": rtype or "resource",
            "resource_key": rkey or "*",
            "key_domain": raw.get("key_domain"),
            "key_kind": key_kind,
            "access": access,
            "key_disjoint_witness": str(witness).strip() if witness else None,
            "disjoint_from": disjoint_from,
            "unknown_alias": bool(raw.get("unknown_alias", False)),
            "table": str(raw.get("table")).strip() if raw.get("table") else None,
            "entitlement_ref": str(raw.get("entitlement_ref")).strip()
            if raw.get("entitlement_ref")
            else None,
        }
    text = str(raw).strip()
    if ":" in text:
        rtype, rkey = text.split(":", 1)
    elif "." in text:
        rtype, rkey = text.split(".", 1)
    else:
        rtype, rkey = text or "resource", "*"
    return {
        "resource_type": rtype.strip() or "resource",
        "resource_key": rkey.strip() or "*",
        "key_domain": None,
        "key_kind": "symbolic",
        "access": default_access,
        "key_disjoint_witness": None,
        "disjoint_from": [],
        "unknown_alias": False,
        "table": None,
        "entitlement_ref": None,
    }


@dataclass
class ActionSpec:
    """Language-neutral action specification for cross-action interference analysis."""

    id: str
    actor: str = "default"
    resources: list[dict[str, Any]] = field(default_factory=list)
    reads: list[str] | str = "unknown"
    writes: list[str] | str = "unknown"
    unknown_reads_writes: bool = False
    guards: list[str] = field(default_factory=list)
    effects: list[str] = field(default_factory=list)
    rejected_effects: list[str] = field(default_factory=list)
    version_refs: list[str] = field(default_factory=list)
    external_effects: list[str] = field(default_factory=list)
    entitlements: list[str] = field(default_factory=list)
    rule_refs: list[str] = field(default_factory=list)
    workflow_refs: list[str] = field(default_factory=list)
    consequence_severity: str = "medium"
    irreversible: bool = False
    diff_recent: bool = False
    has_evidence: bool = False
    axes: dict[str, Any] = field(default_factory=dict)
    source_ref: dict[str, Any] | None = None
    prerequisites: list[str] = field(default_factory=list)
    transitions_from: list[str] = field(default_factory=list)
    transitions_to: str | None = None
    is_terminal: bool = False
    service: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: ActionSpec | dict[str, Any]) -> ActionSpec:
        if isinstance(raw, ActionSpec):
            return raw
        if not isinstance(raw, dict):
            raise ValueError(f"Expected ActionSpec or dict, got {type(raw).__name__}")
        aid = str(raw.get("id") or "").strip()
        if not aid:
            raise ValueError("ActionSpec requires non-empty 'id'")

        reads_present = "reads" in raw
        writes_present = "writes" in raw
        reads, r_unk = _norm_rw(raw.get("reads"), explicit_present=reads_present)
        writes, w_unk = _norm_rw(raw.get("writes"), explicit_present=writes_present)
        declared_pure = bool(raw.get("declared_pure", False))
        explicit_unk = bool(raw.get("unknown_reads_writes", False))

        # Fail closed: if both reads and writes are empty without declared_pure=True,
        # or if unknown_reads_writes=True with missing/empty access, mark unknown.
        if reads == [] and writes == [] and not declared_pure:
            reads = "unknown"
            writes = "unknown"
            r_unk = True
            w_unk = True
        if explicit_unk:
            if not reads or reads == []:
                reads = "unknown"
            if not writes or writes == []:
                writes = "unknown"

        unknown_rw = bool(explicit_unk or r_unk or w_unk or reads == "unknown" or writes == "unknown")

        raw_resources = raw.get("resources") or []
        resources = [_parse_resource_entry(r) for r in raw_resources]

        # Synthesize resource entries from explicit reads/writes if resources omitted
        if not resources:
            seen_res: set[tuple[str, str, str]] = set()
            if isinstance(reads, list):
                for item in reads:
                    ent = _parse_resource_entry(item, default_access="read")
                    key = (ent["resource_type"], ent["resource_key"], ent["access"])
                    if key not in seen_res:
                        seen_res.add(key)
                        resources.append(ent)
            if isinstance(writes, list):
                for item in writes:
                    ent = _parse_resource_entry(item, default_access="write")
                    key = (ent["resource_type"], ent["resource_key"], ent["access"])
                    if key not in seen_res:
                        seen_res.add(key)
                        resources.append(ent)

        sev = str(raw.get("consequence_severity") or raw.get("severity") or "medium").strip().lower()
        if sev not in _SEVERITY_WEIGHT:
            sev = "medium"

        effects = _norm_str_list(raw.get("effects"))
        guards = _norm_str_list(raw.get("guards") or raw.get("preconditions"))
        axes_raw = raw.get("axes") if isinstance(raw.get("axes"), dict) else {}
        actor = str(raw.get("actor") or axes_raw.get("actor") or "default").strip() or "default"
        axes = {
            "actor": actor,
            "clock": axes_raw.get("clock", raw.get("clock")),
            "version": axes_raw.get("version", raw.get("version")),
            "currency": axes_raw.get("currency", raw.get("currency")),
        }

        is_terminal = bool(raw.get("is_terminal", False)) or any(
            tok in " ".join([aid, *effects]).lower() for tok in _TERMINAL_EFFECT_TOKENS
        )
        irreversible = bool(raw.get("irreversible", False)) or bool(
            _norm_str_list(raw.get("external_effects"))
        )

        return cls(
            id=aid,
            actor=actor,
            resources=resources,
            reads=reads,
            writes=writes,
            unknown_reads_writes=unknown_rw,
            guards=guards,
            effects=effects,
            rejected_effects=_norm_str_list(raw.get("rejected_effects")),
            version_refs=_norm_str_list(raw.get("version_refs")),
            external_effects=_norm_str_list(raw.get("external_effects")),
            entitlements=_norm_str_list(raw.get("entitlements")),
            rule_refs=_norm_str_list(raw.get("rule_refs")),
            workflow_refs=_norm_str_list(raw.get("workflow_refs")),
            consequence_severity=sev,
            irreversible=irreversible,
            diff_recent=bool(raw.get("diff_recent", False)),
            has_evidence=bool(raw.get("has_evidence", False)),
            axes=axes,
            source_ref=dict(raw["source_ref"]) if isinstance(raw.get("source_ref"), dict) else None,
            prerequisites=_norm_str_list(raw.get("prerequisites")),
            transitions_from=_norm_str_list(raw.get("transitions_from")),
            transitions_to=str(raw["transitions_to"]).strip() if raw.get("transitions_to") else None,
            is_terminal=is_terminal,
            service=str(raw["service"]).strip() if raw.get("service") else None,
        )


def _extract_sql_resources(sql_text: str, access: str) -> tuple[list[str], list[dict[str, Any]]]:
    tables = [m.group(1).lower() for m in _SQL_TABLE_RE.finditer(sql_text)]
    key_match = _SQL_WHERE_KEY_RE.search(sql_text)
    key_col = key_match.group(1).lower() if key_match else "id"
    rw_names: list[str] = []
    res_entries: list[dict[str, Any]] = []
    for tbl in tables:
        rw_names.append(f"table.{tbl}")
        res_entries.append(
            {
                "resource_type": tbl,
                "resource_key": key_col,
                "key_domain": None,
                "key_kind": "symbolic",
                "access": access,
                "key_disjoint_witness": None,
                "disjoint_from": [],
                "unknown_alias": False,
                "table": tbl,
                "entitlement_ref": tbl
                if tbl in ("entitlements", "holdings", "allocations", "offers", "records")
                else None,
            }
        )
    return rw_names, res_entries


def extract_action_specs(
    root: Path,
    *,
    analysis: dict | None = None,
    declared_actions: list[ActionSpec | dict[str, Any]] | None = None,
    files: list[str] | None = None,
    changed: list[str] | None = None,
) -> list[ActionSpec]:
    """Extract ActionSpecs from Python AST facts and/or language-neutral declared actions.

    Never drops undetermined reads/writes as empty lists; represents them explicitly as 'unknown'
    with unknown_reads_writes=True.
    """
    root_res = Path(root).resolve()
    changed_set = {normalize_rel_path(c) for c in (changed or []) if isinstance(c, str) and c.strip()}
    specs_by_id: dict[str, ActionSpec] = {}

    if declared_actions:
        for raw in declared_actions:
            act = ActionSpec.from_dict(raw)
            if act.source_ref and act.source_ref.get("path") in changed_set:
                act.diff_recent = True
            specs_by_id[act.id] = act

    # Extract from Python AST analysis when available or Python files exist
    if analysis is None:
        has_py = (
            any(f.endswith(".py") for f in (files or []))
            or any(root_res.glob("*.py"))
            or any(root_res.glob("src/**/*.py"))
        )
        if has_py:
            analysis = analyze_project(root_res, files=files, limits=AnalysisLimits())

    if isinstance(analysis, dict):
        facts = analysis.get("facts") or []
        unresolved = analysis.get("unresolved") or []
        by_scope: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for f in facts:
            scope = str(f.get("scope") or "<module>")
            if scope == "<module>":
                continue
            path = str((f.get("location") or {}).get("path") or "")
            by_scope.setdefault((path, scope), []).append(f)
        owners: dict[str, set[str]] = {}
        parents = set()
        for path, scope in by_scope:
            owners.setdefault(scope, set()).add(path)
            parts = scope.split(".")
            parents.update((path, ".".join(parts[:i])) for i in range(1, len(parts)))
        unresolved_scopes = {
            (str(u.get("location", {}).get("path") or ""), str(u.get("location", {}).get("symbol") or ""))
            for u in unresolved
            if isinstance(u, dict)
        }
        for (path, scope), sfacts in sorted(by_scope.items()):
            if (path, scope) in parents:
                continue
            aid = scope.removeprefix("<module>.")
            if len(owners[scope]) > 1:
                aid = f"{path}:{aid}"
            if aid in specs_by_id:
                continue
            reads: list[str] = []
            writes: list[str] = []
            guards: list[str] = []
            external_effects: list[str] = []
            resources: list[dict[str, Any]] = []
            version_refs: list[str] = []
            unknown_rw = (path, scope) in unresolved_scopes
            first_loc = sfacts[0].get("location") if sfacts else None

            for fact in sfacts:
                for cond in fact.get("conditions") or []:
                    cstr = str(cond).strip()
                    if cstr and cstr not in guards:
                        guards.append(cstr)
                        if "version" in cstr.lower() and cstr not in version_refs:
                            version_refs.append(cstr)
                hint = str(fact.get("effect_hint") or "")
                kind = str(fact.get("kind") or "")
                expr = str(fact.get("expression") or "")
                res_status = str(fact.get("resolution") or "")

                if res_status in ("unresolved", "ambiguous") or hint == "unknown":
                    unknown_rw = True
                if hint == "state_read":
                    if expr and expr not in reads:
                        reads.append(expr)
                    if "version" in expr.lower() and expr not in version_refs:
                        version_refs.append(expr)
                elif hint == "state_write":
                    if expr and expr not in writes:
                        writes.append(expr)
                    if "version" in expr.lower() and expr not in version_refs:
                        version_refs.append(expr)
                elif hint == "db_read":
                    sql_prev = str(fact.get("sql_preview") or "")
                    r_names, r_ents = _extract_sql_resources(sql_prev, "read")
                    for rn in r_names:
                        if rn not in reads:
                            reads.append(rn)
                    resources.extend(r_ents)
                    if "version" in sql_prev.lower():
                        version_refs.append("sql.version")
                elif hint == "db_write":
                    sql_prev = str(fact.get("sql_preview") or "")
                    w_names, w_ents = _extract_sql_resources(sql_prev, "write")
                    if w_names:
                        for wn in w_names:
                            if wn not in writes:
                                writes.append(wn)
                        resources.extend(w_ents)
                    elif expr and expr not in writes:
                        writes.append(expr)
                    if "version" in sql_prev.lower():
                        version_refs.append("sql.version")
                    if expr:
                        external_effects.append(f"db_write:{expr[:80]}")
                elif hint == "network_write":
                    external_effects.append(f"network_write:{expr[:80]}")
                    unknown_rw = True  # external HTTP side effect cannot prove local state completeness
                elif hint == "network_read":
                    if expr and expr not in reads:
                        reads.append(expr)
                elif hint == "local_call" and kind == "call":
                    # Callees may mutate state not visible locally unless analyzed
                    if fact.get("resolved_targets"):
                        pass

            # Critical rule: if static analysis could not determine reads or writes, mark 'unknown'
            final_reads: list[str] | str = (
                "unknown" if (unknown_rw and not reads) or (not reads and not writes) else reads
            )
            final_writes: list[str] | str = (
                "unknown" if (unknown_rw and not writes) or (not reads and not writes) else writes
            )
            if unknown_rw:
                if not final_reads:
                    final_reads = "unknown"
                if not final_writes:
                    final_writes = "unknown"

            src_ref = None
            if isinstance(first_loc, dict) and first_loc.get("path"):
                src_ref = {
                    "path": first_loc["path"],
                    "blob_sha256": first_loc.get("blob_sha256"),
                    "symbol": scope,
                    "start_line": int(first_loc.get("start_line") or 1),
                    "end_line": int(first_loc.get("end_line") or 1),
                }

            inferred_actor = "default"
            low_id = aid.lower()
            for role in ("admin", "buyer", "seller", "owner", "operator", "user", "system"):
                if role in low_id:
                    inferred_actor = role
                    break

            specs_by_id[aid] = ActionSpec.from_dict(
                {
                    "id": aid,
                    "actor": inferred_actor,
                    "resources": resources,
                    "reads": final_reads,
                    "writes": final_writes,
                    "unknown_reads_writes": bool(
                        unknown_rw or final_reads == "unknown" or final_writes == "unknown"
                    ),
                    "guards": guards,
                    "effects": list(writes) if isinstance(writes, list) else ["unknown_effect"],
                    "rejected_effects": [],
                    "version_refs": version_refs,
                    "external_effects": external_effects,
                    "diff_recent": bool(src_ref and src_ref.get("path") in changed_set),
                    "source_ref": src_ref,
                    "service": src_ref["path"] if src_ref else None,
                    "declared_pure": bool(reads and not writes and not unknown_rw),
                }
            )

    return [specs_by_id[k] for k in sorted(specs_by_id)]


def _normalize_actions(actions: Iterable[ActionSpec | dict[str, Any]]) -> list[ActionSpec]:
    return [ActionSpec.from_dict(a) for a in actions]


def _classify_resource_pair(
    act_a: ActionSpec,
    res_a: dict[str, Any],
    act_b: ActionSpec,
    res_b: dict[str, Any],
) -> tuple[str, str | None]:
    """Classify two resource accesses as 'same_key', 'distinct_key', or 'unknown_alias'."""
    if act_a.unknown_reads_writes or act_b.unknown_reads_writes:
        return "unknown_alias", None
    if res_a.get("unknown_alias") or res_b.get("unknown_alias"):
        return "unknown_alias", None

    type_a = res_a["resource_type"]
    type_b = res_b["resource_type"]
    key_a = res_a["resource_key"]
    key_b = res_b["resource_key"]

    if type_a != type_b:
        # Check cross-table shared entitlement or explicit key domain match
        ent_a = res_a.get("entitlement_ref")
        ent_b = res_b.get("entitlement_ref")
        if ent_a and ent_b and ent_a == ent_b:
            return "same_key", None
        dom_a = res_a.get("key_domain")
        dom_b = res_b.get("key_domain")
        if dom_a and dom_b and dom_a == dom_b:
            if key_a == key_b:
                return "same_key", None
            return "unknown_alias", None
        return "distinct_key", f"disjoint_resource_types:{type_a}!={type_b}"

    # Same resource_type
    if key_a.lower() in _WILDCARD_KEYS or key_b.lower() in _WILDCARD_KEYS:
        return "unknown_alias", None

    # Explicit disjointness proof/witness between unequal keys
    witness_a = res_a.get("key_disjoint_witness")
    witness_b = res_b.get("key_disjoint_witness")
    disjoint_set_a = set(res_a.get("disjoint_from") or [])
    disjoint_set_b = set(res_b.get("disjoint_from") or [])

    if key_a == key_b:
        # Identical symbolic or literal key name -> same_key unless impossible
        return "same_key", None

    if key_b in disjoint_set_a or key_a in disjoint_set_b:
        return "distinct_key", witness_a or witness_b or f"explicit_disjoint:{key_a}!={key_b}"

    if (witness_a or witness_b) and key_a != key_b:
        return "distinct_key", witness_a or witness_b

    if res_a.get("key_kind") == "literal" and res_b.get("key_kind") == "literal" and key_a != key_b:
        return "distinct_key", f"literal_keys:{key_a}!={key_b}"

    # Symbolic unequal keys on the same resource type without disjointness proof MUST fail closed
    return "unknown_alias", None


def build_resource_index(actions: Iterable[ActionSpec | dict[str, Any]]) -> dict[str, Any]:
    """Index actions by (resource_type, resource_key) and classify pairwise access aliasing."""
    norm_actions = _normalize_actions(actions)
    by_resource: dict[str, dict[str, Any]] = {}
    unknown_actions: list[str] = []

    for act in norm_actions:
        if act.unknown_reads_writes:
            unknown_actions.append(act.id)
        for res in act.resources:
            rkey = f"{res['resource_type']}::{res['resource_key']}"
            bucket = by_resource.setdefault(
                rkey,
                {
                    "resource_type": res["resource_type"],
                    "resource_key": res["resource_key"],
                    "accesses": [],
                },
            )
            bucket["accesses"].append(
                {
                    "action_id": act.id,
                    "access": res["access"],
                    "actor": act.actor,
                    "table": res.get("table"),
                    "key_kind": res.get("key_kind"),
                    "key_disjoint_witness": res.get("key_disjoint_witness"),
                }
            )

    pair_classifications: list[dict[str, Any]] = []
    pairs_by_action: dict[tuple[str, str], list[dict[str, Any]]] = {}

    for i in range(len(norm_actions)):
        for j in range(i + 1, len(norm_actions)):
            a, b = norm_actions[i], norm_actions[j]
            pair_key = (a.id, b.id) if a.id <= b.id else (b.id, a.id)
            entries: list[dict[str, Any]] = []

            if a.unknown_reads_writes or b.unknown_reads_writes:
                entry = {
                    "action_a": pair_key[0],
                    "action_b": pair_key[1],
                    "resource_type": "*",
                    "key_a": "unknown" if a.unknown_reads_writes else "*",
                    "key_b": "unknown" if b.unknown_reads_writes else "*",
                    "classification": "unknown_alias",
                    "disjointness_witness": None,
                }
                entries.append(entry)
                pair_classifications.append(entry)
            else:
                for ra in a.resources:
                    for rb in b.resources:
                        cls_name, witness = _classify_resource_pair(a, ra, b, rb)
                        if ra["resource_type"] == rb["resource_type"] or cls_name == "same_key":
                            entry = {
                                "action_a": pair_key[0],
                                "action_b": pair_key[1],
                                "resource_type": ra["resource_type"],
                                "key_a": ra["resource_key"],
                                "key_b": rb["resource_key"],
                                "access_a": ra["access"],
                                "access_b": rb["access"],
                                "classification": cls_name,
                                "disjointness_witness": witness,
                            }
                            entries.append(entry)
                            pair_classifications.append(entry)
            pairs_by_action[pair_key] = entries

    return {
        "by_resource": by_resource,
        "unknown_actions": sorted(set(unknown_actions)),
        "pair_classifications": pair_classifications,
        "pairs_by_action": {f"{k[0]}|{k[1]}": v for k, v in pairs_by_action.items()},
    }


def _tokens(text: str) -> set[str]:
    return {t.lower() for t in _TOKEN_RE.findall(text or "")}


def _rule_links_actions(rules: list[dict[str, Any]], a: ActionSpec, b: ActionSpec) -> list[str]:
    linked_rule_ids: list[str] = []
    # Explicit rule_refs intersection
    shared_refs = set(a.rule_refs) & set(b.rule_refs)
    if shared_refs:
        linked_rule_ids.extend(sorted(shared_refs))

    a_toks = _tokens(" ".join([a.id, *a.effects, *a.guards, *a.entitlements]))
    b_toks = _tokens(" ".join([b.id, *b.effects, *b.guards, *b.entitlements]))
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        rid = str(rule.get("id") or rule.get("rule_id") or "")
        if rid and rid in linked_rule_ids:
            continue
        r_actions = {str(x).strip() for x in (rule.get("actions") or rule.get("transitions") or [])}
        if a.id in r_actions and b.id in r_actions:
            linked_rule_ids.append(rid or "rule")
            continue
        r_text = " ".join(
            [
                str(rule.get("accepted_behavior") or ""),
                str(rule.get("proposed_behavior") or ""),
                str(rule.get("text") or ""),
                " ".join(str(e) for e in (rule.get("exceptions") or [])),
            ]
        )
        r_toks = _tokens(r_text)
        if not r_toks:
            continue
        a_hit = any(tok in r_toks for tok in a_toks if len(tok) >= 3)
        b_hit = any(tok in r_toks for tok in b_toks if len(tok) >= 3)
        if a_hit and b_hit:
            # Ensure they are not strictly disjoint concrete keys
            linked_rule_ids.append(rid or "rule")
    return sorted(set(linked_rule_ids))


def register_interaction_exclusion(
    interaction_id: str,
    *,
    reason_kind: str,
    assumptions: list[str],
    evidence_ref: str,
    decided_by: str,
    reopen_conditions: list[str],
    model_digest: str,
    rationale: str | None = None,
) -> dict[str, Any]:
    """Register a grounded interaction exclusion; rejects empty or ungrounded reasons."""
    return build_exclusion_record(
        interaction_id=interaction_id,
        reason_kind=reason_kind,
        assumptions=assumptions,
        evidence_ref=evidence_ref,
        decided_by=decided_by,
        reopen_conditions=reopen_conditions,
        model_digest=model_digest,
        rationale=rationale,
        status="active",
    )


def evaluate_exclusions(
    exclusions: Iterable[dict[str, Any]],
    *,
    current_assumptions: Iterable[str] | dict[str, Any],
    current_model_digest: str,
) -> dict[str, Any]:
    """Evaluate exclusions against current assumptions and model_digest; reopen on any drift."""
    if isinstance(current_assumptions, dict):
        cur_set = {f"{k}={v}" for k, v in current_assumptions.items()}
    else:
        cur_set = {str(a).strip() for a in current_assumptions if str(a).strip()}

    evaluated: list[dict[str, Any]] = []
    active_ids: list[str] = []
    reopened_ids: list[str] = []

    for raw in exclusions or []:
        rec = validate_exclusion_record(dict(raw))
        reopen_reasons: list[str] = []
        if rec["model_digest"] != str(current_model_digest).strip():
            reopen_reasons.append("model_digest_changed")
        excl_assumptions = {a.strip() for a in rec["assumptions"]}
        if excl_assumptions != cur_set and not excl_assumptions.issubset(cur_set):
            reopen_reasons.append("assumptions_changed")
        elif cur_set != excl_assumptions:
            # Any added or removed assumption invalidates the closed-world assumption scope
            reopen_reasons.append("assumptions_changed")

        out_rec = dict(rec)
        if reopen_reasons:
            out_rec["status"] = "reopened"
            out_rec["reopen_reasons"] = reopen_reasons
            reopened_ids.append(rec["interaction_id"])
        else:
            out_rec["status"] = "active"
            out_rec["reopen_reasons"] = []
            active_ids.append(rec["interaction_id"])
        evaluated.append(out_rec)

    return {
        "exclusions": evaluated,
        "active_ids": sorted(set(active_ids)),
        "reopened_ids": sorted(set(reopened_ids)),
        "has_reopened": bool(reopened_ids),
    }


def _priority_for_interaction(
    a: ActionSpec,
    b: ActionSpec,
    hazards: list[str],
    resource_refs: list[str],
    rule_links: list[str],
) -> tuple[int, dict[str, Any]]:
    sev = max(_SEVERITY_WEIGHT[a.consequence_severity], _SEVERITY_WEIGHT[b.consequence_severity])
    blast_radius = len(
        set(resource_refs) | set(a.external_effects) | set(b.external_effects) | {a.actor, b.actor}
    )
    workflow_count = len(set(a.workflow_refs) | set(b.workflow_refs) | set(rule_links))
    diff_recent = bool(a.diff_recent or b.diff_recent)
    irreversible = bool(a.irreversible or b.irreversible or a.is_terminal or b.is_terminal)
    missing_evidence = bool((not a.has_evidence) or (not b.has_evidence))

    hazard_bonus = 0
    if "stale_reference_or_version" in hazards or "guard_invalidation" in hazards:
        hazard_bonus += 15
    if "shared_entitlement_cross_table" in hazards or "write_write" in hazards:
        hazard_bonus += 12
    if "unknown_alias_interference" in hazards:
        hazard_bonus += 10

    score = (
        sev
        + hazard_bonus
        + min(blast_radius, 10) * 3
        + min(workflow_count, 10) * 4
        + (12 if diff_recent else 0)
        + (10 if irreversible else 0)
        + (8 if missing_evidence else 0)
    )
    breakdown = {
        "consequence_severity": sev,
        "blast_radius": blast_radius,
        "workflow_count": workflow_count,
        "diff_recent": diff_recent,
        "irreversible": irreversible,
        "missing_evidence": missing_evidence,
        "hazard_bonus": hazard_bonus,
    }
    return score, breakdown


def detect_interactions(
    actions: Iterable[ActionSpec | dict[str, Any]],
    *,
    rules: list[dict[str, Any]] | dict[str, Any] | None = None,
    resource_index: dict[str, Any] | None = None,
    exclusions: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Detect cross-action interference hazards across modules, tables, and rules.

    Provably distinct-key action pairs with disjointness witnesses and no shared
    external effects, entitlements, or rule links emit zero spurious interactions.
    """
    norm_actions = _normalize_actions(actions)
    idx = resource_index if resource_index is not None else build_resource_index(norm_actions)
    rule_list = list(rules.get("rules", [])) if isinstance(rules, dict) else list(rules or [])

    active_exclusions: dict[str, dict[str, Any]] = {}
    for ex in exclusions or []:
        if isinstance(ex, dict) and ex.get("status", "active") == "active":
            active_exclusions[str(ex["interaction_id"])] = ex

    interactions: list[dict[str, Any]] = []
    excluded_interactions: list[dict[str, Any]] = []

    for i in range(len(norm_actions)):
        for j in range(i + 1, len(norm_actions)):
            a, b = norm_actions[i], norm_actions[j]
            pair = (a, b) if a.id <= b.id else (b, a)
            act_a, act_b = pair

            hazards: list[str] = []
            resource_refs: list[str] = []
            alias_statuses: list[str] = []
            disjoint_proofs: list[str] = []

            # 1. Check resource pairs & unknown reads/writes
            if act_a.unknown_reads_writes or act_b.unknown_reads_writes:
                alias_statuses.append("unknown_alias")
                hazards.append("unknown_alias_interference")
            else:
                has_non_disjoint = False
                for ra in act_a.resources:
                    for rb in act_b.resources:
                        cls_name, witness = _classify_resource_pair(act_a, ra, act_b, rb)
                        if cls_name == "distinct_key":
                            if witness:
                                disjoint_proofs.append(witness)
                            continue
                        has_non_disjoint = True
                        alias_statuses.append(cls_name)
                        resource_refs.append(f"{ra['resource_type']}:{ra['resource_key']}")
                        acc_a, acc_b = ra["access"], rb["access"]
                        if acc_a == "write" and acc_b == "write":
                            hazards.append("write_write")
                        elif (acc_a == "write" and acc_b in ("read", "read_write")) or (
                            acc_b == "write" and acc_a in ("read", "read_write")
                        ):
                            hazards.append("write_read")
                        elif acc_a == "unknown" or acc_b == "unknown":
                            hazards.append("unknown_alias_interference")

                # Also check direct reads/writes string overlap if not already captured
                if not has_non_disjoint and not act_a.resources and not act_b.resources:
                    if isinstance(act_a.writes, list) and isinstance(act_b.writes, list):
                        overlap_ww = set(act_a.writes) & set(act_b.writes)
                        if overlap_ww:
                            hazards.append("write_write")
                            resource_refs.extend(sorted(overlap_ww))
                    if isinstance(act_a.writes, list) and isinstance(act_b.reads, list):
                        overlap_wr = set(act_a.writes) & set(act_b.reads)
                        if overlap_wr:
                            hazards.append("write_read")
                            resource_refs.extend(sorted(overlap_wr))
                    if isinstance(act_b.writes, list) and isinstance(act_a.reads, list):
                        overlap_rw = set(act_b.writes) & set(act_a.reads)
                        if overlap_rw:
                            hazards.append("write_read")
                            resource_refs.extend(sorted(overlap_rw))

            # Check whether all accessed resources are provably distinct_key
            all_distinct = (
                not act_a.unknown_reads_writes
                and not act_b.unknown_reads_writes
                and "same_key" not in alias_statuses
                and "unknown_alias" not in alias_statuses
                and bool(disjoint_proofs)
            )

            # 2. Shared external effects (sink overlap)
            shared_ext = sorted(set(act_a.external_effects) & set(act_b.external_effects))
            if shared_ext:
                hazards.append("shared_external_effect")
                resource_refs.extend(shared_ext)

            # 3. Shared entitlement across tables/services
            shared_ent = sorted(set(act_a.entitlements) & set(act_b.entitlements))
            tables_a = {r.get("table") for r in act_a.resources if r.get("table")}
            tables_b = {r.get("table") for r in act_b.resources if r.get("table")}
            if shared_ent and (tables_a != tables_b or act_a.service != act_b.service or not all_distinct):
                hazards.append("shared_entitlement_cross_table")
                resource_refs.extend(f"entitlement:{e}" for e in shared_ent)

            # 4. Guard invalidation (only if not strictly distinct_key isolated)
            if not all_distinct:
                w_toks_a = _tokens(
                    " ".join([*(act_a.writes if isinstance(act_a.writes, list) else []), *act_a.effects])
                )
                g_toks_b = _tokens(" ".join(act_b.guards))
                w_toks_b = _tokens(
                    " ".join([*(act_b.writes if isinstance(act_b.writes, list) else []), *act_b.effects])
                )
                g_toks_a = _tokens(" ".join(act_a.guards))
                if (w_toks_a & g_toks_b) or (w_toks_b & g_toks_a):
                    hazards.append("guard_invalidation")

            # 5. Stale reference or version drift
            if not all_distinct:
                shared_ver = set(act_a.version_refs) & set(act_b.version_refs)
                has_ver_mutation = bool(act_a.version_refs or act_b.version_refs) and (
                    act_a.is_terminal
                    or act_b.is_terminal
                    or bool(shared_ver)
                    or "write_read" in hazards
                    or "write_write" in hazards
                    or "shared_entitlement_cross_table" in hazards
                )
                if has_ver_mutation:
                    hazards.append("stale_reference_or_version")

            # 6. Rule-linked dependency across separated code/services
            rule_links = _rule_links_actions(rule_list, act_a, act_b)
            if rule_links:
                hazards.append("rule_linked_dependency")

            unique_hazards = sorted(set(hazards))
            if not unique_hazards:
                continue

            alias_status = (
                "unknown_alias"
                if "unknown_alias" in alias_statuses or "unknown_alias_interference" in unique_hazards
                else ("same_key" if "same_key" in alias_statuses else "rule_or_effect_linked")
            )
            int_id = f"INT-{canon_digest('indraloom.interaction/v1', {'a': act_a.id, 'b': act_b.id})[:10]}"
            prio_score, prio_breakdown = _priority_for_interaction(
                act_a, act_b, unique_hazards, resource_refs, rule_links
            )

            entry = {
                "interaction_id": int_id,
                "actions": [act_a.id, act_b.id],
                "actors": sorted({act_a.actor, act_b.actor}),
                "services": sorted({s for s in (act_a.service, act_b.service) if s}),
                "hazard_types": unique_hazards,
                "alias_status": alias_status,
                "resource_refs": sorted(set(resource_refs)),
                "rule_refs": rule_links,
                "priority_score": prio_score,
                "priority_breakdown": prio_breakdown,
                "disposition": "excluded" if int_id in active_exclusions else "active",
            }
            if int_id in active_exclusions:
                entry["exclusion"] = active_exclusions[int_id]
                excluded_interactions.append(entry)
            else:
                interactions.append(entry)

    interactions.sort(key=lambda x: (-x["priority_score"], x["interaction_id"]))
    excluded_interactions.sort(key=lambda x: x["interaction_id"])

    return {
        "interactions": interactions,
        "excluded_interactions": excluded_interactions,
        "resource_index": idx,
        "summary": {
            "actions_count": len(norm_actions),
            "active_count": len(interactions),
            "excluded_count": len(excluded_interactions),
            "unknown_actions_count": len(idx["unknown_actions"]),
            "hazard_counts": {
                h: sum(1 for it in interactions if h in it["hazard_types"])
                for h in sorted({h for it in interactions for h in it["hazard_types"]})
            },
        },
    }


def _build_setup_prefix(target_actions: list[ActionSpec], all_actions: dict[str, ActionSpec]) -> list[str]:
    """Build a minimal topological setup prefix of prerequisite actions."""
    visited: set[str] = set()
    prefix: list[str] = []
    target_ids = {a.id for a in target_actions}

    def visit(act_id: str, depth: int = 0) -> None:
        if depth > 6 or act_id in visited:
            return
        visited.add(act_id)
        act = all_actions.get(act_id)
        if act is None:
            return
        for pre in act.prerequisites:
            if pre not in target_ids:
                visit(pre, depth + 1)
                if pre not in prefix:
                    prefix.append(pre)

    for act in target_actions:
        visit(act.id)

    # Also infer creator/issuer action if target actions consume or mutate a resource
    if not prefix:
        shared_res = set()
        for act in target_actions:
            for r in act.resources:
                shared_res.add(r["resource_type"])
            for e in act.entitlements:
                shared_res.add(e)
        creators: list[ActionSpec] = []
        for aid, cand in sorted(all_actions.items()):
            if aid in target_ids:
                continue
            low = aid.lower()
            if any(tok in low for tok in ("create", "init", "issue", "open", "reserve")):
                cand_res = {r["resource_type"] for r in cand.resources} | set(cand.entitlements)
                if not shared_res or (cand_res & shared_res):
                    creators.append(cand)
        if creators:
            prefix.append(creators[0].id)

    return prefix


def _is_step_expected_rejected(
    step_act: ActionSpec,
    prior_acts: list[ActionSpec],
    interaction: dict[str, Any],
) -> bool:
    if not prior_acts:
        return False
    step_toks = _tokens(" ".join([step_act.id, *step_act.effects]))
    prior_terminal = any(p.is_terminal for p in prior_acts)
    prior_blocking = any(_tokens(" ".join([p.id, *p.effects])) & _BLOCKING_STATE_TOKENS for p in prior_acts)
    hazards = set(interaction.get("hazard_types") or [])

    if prior_terminal and (
        step_toks & _CONSUME_OR_RELEASE_TOKENS
        or "stale_reference_or_version" in hazards
        or "guard_invalidation" in hazards
    ):
        return True
    if prior_blocking and (step_toks & _CONSUME_OR_RELEASE_TOKENS):
        return True
    if step_act.rejected_effects and (
        "guard_invalidation" in hazards or "stale_reference_or_version" in hazards
    ):
        # If a prior action invalidated a guard or moved version
        if any(p.id != step_act.id and (p.is_terminal or p.version_refs) for p in prior_acts):
            return True
    return False


def _normalize_por_pairs(por_commutativity: Any) -> set[tuple[str, str]]:
    pairs: set[tuple[str, str]] = set()
    if not por_commutativity:
        return pairs
    for item in por_commutativity:
        if isinstance(item, (tuple, list, frozenset, set)) and len(item) == 2:
            a, b = sorted(str(x) for x in item)
            pairs.add((a, b))
    return pairs


def _normalize_symmetry_map(symmetry_groups: Any) -> dict[str, str]:
    """Map action_id -> canonical representative ONLY when explicitly supplied."""
    rep: dict[str, str] = {}
    if not symmetry_groups:
        return rep
    groups = symmetry_groups.values() if isinstance(symmetry_groups, dict) else symmetry_groups
    for grp in groups:
        members = sorted(str(x) for x in grp)
        if len(members) >= 2:
            canon = members[0]
            for m in members:
                rep[m] = canon
    return rep


def _axes_compatible(a: ActionSpec, b: ActionSpec) -> bool:
    """POR/symmetry must NEVER collapse distinct actor, clock, version, or currency axes."""
    return (
        a.actor == b.actor
        and a.axes.get("clock") == b.axes.get("clock")
        and a.axes.get("version") == b.axes.get("version")
        and a.axes.get("currency") == b.axes.get("currency")
    )


def synthesize_interaction_sequences(
    interactions: list[dict[str, Any]] | dict[str, Any],
    actions: Iterable[ActionSpec | dict[str, Any]],
    *,
    max_depth: int = 4,
    max_sequences: int = 64,
    seed: int = 0,
    por_commutativity: Any = None,
    symmetry_groups: Any = None,
) -> dict[str, Any]:
    """Synthesize prioritized >=3-step and 2-step fault/actor/stale-ref sequences within budget."""
    if max_depth < 2:
        raise ValueError("max_depth must be >= 2")
    if max_sequences < 1:
        raise ValueError("max_sequences must be >= 1")

    int_list = (
        list(interactions.get("interactions", []))
        if isinstance(interactions, dict)
        else list(interactions or [])
    )
    active_ints = [it for it in int_list if it.get("disposition", "active") != "excluded"]
    act_map = {a.id: a for a in _normalize_actions(actions)}
    por_pairs = _normalize_por_pairs(por_commutativity)
    sym_map = _normalize_symmetry_map(symmetry_groups)

    pruned_by_reason = {
        "semantic_dedup": 0,
        "por_commutative": 0,
        "symmetry_equivalent": 0,
        "depth_exceeded": 0,
    }
    seen_canonical: set[str] = set()
    candidates: list[dict[str, Any]] = []

    def _add_candidate(
        *,
        interaction: dict[str, Any],
        pattern: str,
        step_specs: list[dict[str, Any]],
        extra_priority: int = 0,
    ) -> None:
        if len(step_specs) > max_depth:
            pruned_by_reason["depth_exceeded"] += 1
            return

        # Sound symmetry reduction: ONLY if symmetry_groups supplied AND axes match
        sym_steps = []
        for s in step_specs:
            aid = s["action_id"]
            act_obj = act_map.get(aid)
            canon_aid = sym_map.get(aid, aid)
            # Only apply symmetry representative if all axes match representative
            if canon_aid != aid and act_obj and canon_aid in act_map:
                if not _axes_compatible(act_obj, act_map[canon_aid]):
                    canon_aid = aid
            sym_steps.append(
                (
                    canon_aid,
                    s.get("actor"),
                    s.get("fault"),
                    s.get("clock"),
                    s.get("version"),
                    s.get("currency"),
                )
            )
        if any(sym_map.get(s["action_id"], s["action_id"]) != s["action_id"] for s in step_specs):
            sym_sig = json.dumps(sym_steps, sort_keys=True)
            if sym_sig in seen_canonical:
                pruned_by_reason["symmetry_equivalent"] += 1
                return

        exact_sig = json.dumps(
            [
                (
                    s["action_id"],
                    s.get("actor"),
                    s.get("fault"),
                    s.get("clock"),
                    s.get("version"),
                    s.get("currency"),
                )
                for s in step_specs
            ],
            sort_keys=True,
        )
        if exact_sig in seen_canonical:
            pruned_by_reason["semantic_dedup"] += 1
            return
        seen_canonical.add(exact_sig)
        if sym_map:
            seen_canonical.add(json.dumps(sym_steps, sort_keys=True))

        # Annotate step details and guard expectations
        prior_objs: list[ActionSpec] = []
        detailed_steps: list[dict[str, Any]] = []
        guard_expectations: list[dict[str, Any]] = []
        for idx, st in enumerate(step_specs):
            act_obj = act_map.get(st["action_id"])
            rejected = bool(st.get("expected_decision") == "rejected")
            if not rejected and act_obj is not None:
                rejected = _is_step_expected_rejected(act_obj, prior_objs, interaction)
            decision = "rejected" if rejected else "accepted"
            rej_effects = list(act_obj.rejected_effects) if act_obj and act_obj.rejected_effects else []
            step_entry = {
                "step_index": idx,
                "action_id": st["action_id"],
                "actor": st.get("actor") or (act_obj.actor if act_obj else "default"),
                "fault": st.get("fault"),
                "axes": {
                    "actor": st.get("actor") or (act_obj.actor if act_obj else "default"),
                    "clock": st.get("clock"),
                    "version": st.get("version"),
                    "currency": st.get("currency"),
                },
                "expected_decision": decision,
                "expected_rejected_effects": rej_effects if decision == "rejected" else [],
            }
            detailed_steps.append(step_entry)
            if decision == "rejected":
                guard_expectations.append(
                    {
                        "step_index": idx,
                        "action_id": st["action_id"],
                        "expected_decision": "rejected",
                        "expected_rejected_effects": rej_effects,
                    }
                )
            if act_obj is not None:
                prior_objs.append(act_obj)

        seq_id = f"SEQ-{canon_digest('indraloom.seq/v1', {'int': interaction['interaction_id'], 'steps': detailed_steps})[:12]}"
        candidates.append(
            {
                "sequence_id": seq_id,
                "interaction_id": interaction["interaction_id"],
                "pattern": pattern,
                "steps": [s["action_id"] for s in detailed_steps],
                "step_details": detailed_steps,
                "guard_expectations": guard_expectations,
                "depth": len(detailed_steps),
                "priority_score": int(interaction.get("priority_score", 0)) + extra_priority,
                "axes": [
                    list(axis)
                    for axis in sorted(
                        {
                            (
                                s["axes"]["actor"],
                                s["axes"]["clock"],
                                s["axes"]["version"],
                                s["axes"]["currency"],
                            )
                            for s in detailed_steps
                        },
                        key=lambda t: tuple("" if x is None else str(x) for x in t),
                    )
                ],
            }
        )

    def _mk_step(
        aid: str, *, actor_override: str | None = None, fault: str | None = None, rejected: bool | None = None
    ) -> dict[str, Any]:
        obj = act_map.get(aid)
        st: dict[str, Any] = {
            "action_id": aid,
            "actor": actor_override or (obj.actor if obj else "default"),
            "fault": fault,
            "clock": obj.axes.get("clock") if obj else None,
            "version": obj.axes.get("version") if obj else None,
            "currency": obj.axes.get("currency") if obj else None,
        }
        if rejected is True:
            st["expected_decision"] = "rejected"
        return st

    # Synthesize sequences per interaction
    for it in active_ints:
        aid, bid = it["actions"][0], it["actions"][1]
        act_a = act_map.get(aid)
        act_b = act_map.get(bid)
        if act_a is None or act_b is None:
            continue

        prefix_ids = _build_setup_prefix([act_a, act_b], act_map)
        avail_prefix = prefix_ids[: max(0, max_depth - 2)]
        prefix_steps = [_mk_step(pid) for pid in avail_prefix]

        # 1. A -> B
        _add_candidate(
            interaction=it,
            pattern="A->B",
            step_specs=[*prefix_steps, _mk_step(aid), _mk_step(bid)],
            extra_priority=5,
        )

        # 2. B -> A (apply POR pruning ONLY if explicitly proven commutative AND axes compatible)
        pair_sorted = tuple(sorted((aid, bid)))
        if pair_sorted in por_pairs and _axes_compatible(act_a, act_b):
            pruned_by_reason["por_commutative"] += 1
        else:
            _add_candidate(
                interaction=it,
                pattern="B->A",
                step_specs=[*prefix_steps, _mk_step(bid), _mk_step(aid)],
                extra_priority=4,
            )

        # 3. Repeat / retry
        _add_candidate(
            interaction=it,
            pattern="repeat_retry",
            step_specs=[*prefix_steps[: max(0, max_depth - 2)], _mk_step(aid), _mk_step(aid)],
            extra_priority=6,
        )

        # 4. Timeout before commit
        _add_candidate(
            interaction=it,
            pattern="timeout_before_commit",
            step_specs=[
                *prefix_steps[: max(0, max_depth - 2)],
                _mk_step(aid, fault="timeout_before_commit"),
                _mk_step(bid),
            ],
            extra_priority=7,
        )

        # 5. Timeout after commit (critical for idempotency / double effect)
        _add_candidate(
            interaction=it,
            pattern="timeout_after_commit",
            step_specs=[
                *prefix_steps[: max(0, max_depth - 2)],
                _mk_step(aid, fault="timeout_after_commit"),
                _mk_step(aid),
            ],
            extra_priority=9,
        )

        # 6. Cross-actor
        alt_actor = f"{act_b.actor}_peer" if act_b.actor == act_a.actor else act_b.actor
        _add_candidate(
            interaction=it,
            pattern="cross_actor",
            step_specs=[
                *prefix_steps[: max(0, max_depth - 2)],
                _mk_step(aid, actor_override=act_a.actor),
                _mk_step(bid, actor_override=alt_actor),
            ],
            extra_priority=8,
        )

        # 7. Stale reference & >=3-step dependency chains (length 3..max_depth)
        if max_depth >= 3:
            # Find intermediate or follow-up actions sharing resources/entitlements/rules with (act_a, act_b)
            rel_types = {r["resource_type"] for r in (*act_a.resources, *act_b.resources)}
            rel_ents = set(act_a.entitlements) | set(act_b.entitlements)
            rel_rules = set(act_a.rule_refs) | set(act_b.rule_refs)

            related: list[ActionSpec] = []
            for cand_id, cand in sorted(act_map.items()):
                if cand_id in (aid, bid) or cand_id in avail_prefix:
                    continue
                c_types = {r["resource_type"] for r in cand.resources}
                if (
                    (c_types & rel_types)
                    or (set(cand.entitlements) & rel_ents)
                    or (set(cand.rule_refs) & rel_rules)
                ):
                    related.append(cand)

            # Classify chain roles cleanly by generic lifecycle phase
            creators = [act_map[p] for p in prefix_ids if p in act_map] + [
                c for c in related if any(t in c.id.lower() for t in ("create", "init", "open", "reserve"))
            ]
            issuers = [
                c
                for c in [act_a, act_b, *related]
                if any(t in c.id.lower() for t in _ISSUE_OR_OFFER_TOKENS) and not c.is_terminal
            ]
            mutators = [
                c
                for c in [act_a, act_b, *related]
                if c.is_terminal or (_tokens(c.id) & _BLOCKING_STATE_TOKENS)
            ]
            consumers = [
                c
                for c in [act_a, act_b, *related]
                if (_tokens(c.id) & _CONSUME_OR_RELEASE_TOKENS) and not c.is_terminal
            ]

            chain_ids: list[str] = []
            for bucket in (creators, issuers, mutators, consumers):
                for item in bucket:
                    if item.id not in chain_ids:
                        chain_ids.append(item.id)
                        break
            # Ensure both aid and bid appear in the chain if space permits
            for req_id in (aid, bid):
                if req_id not in chain_ids and len(chain_ids) < max_depth:
                    chain_ids.append(req_id)

            if len(chain_ids) >= 3:
                chain_steps = []
                seen_terminal = False
                for cid in chain_ids[:max_depth]:
                    c_obj = act_map[cid]
                    is_rej = bool(
                        seen_terminal
                        and (
                            (_tokens(cid) & _CONSUME_OR_RELEASE_TOKENS)
                            or "stale_reference_or_version" in it["hazard_types"]
                        )
                    )
                    chain_steps.append(_mk_step(cid, rejected=is_rej if is_rej else None))
                    if c_obj.is_terminal or (_tokens(cid) & _BLOCKING_STATE_TOKENS):
                        seen_terminal = True
                _add_candidate(
                    interaction=it,
                    pattern="multi_step_dependency_chain"
                    if "stale_reference_or_version" not in it["hazard_types"]
                    else "stale_reference_chain",
                    step_specs=chain_steps,
                    extra_priority=12,
                )

            # Explicit stale_reference 3+ step pattern when version/terminal hazard exists
            if (
                "stale_reference_or_version" in it["hazard_types"]
                or "guard_invalidation" in it["hazard_types"]
            ):
                # Ensure >=3 steps: prefix/issuer -> mutator/revoker -> consumer
                first_id = prefix_ids[0] if prefix_ids else (issuers[0].id if issuers else None)
                mut_id = act_a.id if act_a.is_terminal else (act_b.id if act_b.is_terminal else act_a.id)
                cons_id = act_b.id if mut_id == act_a.id else act_a.id
                stale_seq = (
                    [first_id, mut_id, cons_id]
                    if first_id and first_id not in (mut_id, cons_id)
                    else [mut_id, cons_id]
                )
                if len(stale_seq) >= 3:
                    _add_candidate(
                        interaction=it,
                        pattern="stale_reference",
                        step_specs=[
                            _mk_step(stale_seq[0]),
                            _mk_step(stale_seq[1]),
                            _mk_step(stale_seq[2], rejected=True),
                        ],
                        extra_priority=11,
                    )

    # Deterministic prioritization with seeded tie-breaker
    rng = random.Random(seed)
    tie_breakers = {c["sequence_id"]: rng.random() for c in candidates}
    candidates.sort(key=lambda c: (-c["priority_score"], tie_breakers[c["sequence_id"]], c["sequence_id"]))

    selected_seqs = candidates[:max_sequences]
    unexplored_seqs = candidates[max_sequences:]
    covered_ints = {s["interaction_id"] for s in selected_seqs}
    uncovered_mandatory = [
        it["interaction_id"] for it in active_ints if it["interaction_id"] not in covered_ints
    ]

    truncated = len(unexplored_seqs) > 0 or bool(uncovered_mandatory)
    status = "inconclusive" if truncated else "complete_within_bounds"

    return {
        "status": status,
        "exhaustive": False,  # Bounded by max_depth (and max_sequences when truncated)
        "generated": len(candidates) + sum(pruned_by_reason.values()),
        "kept_before_budget": len(candidates),
        "selected": len(selected_seqs),
        "action_traces": [
            {"steps": s["steps"], "sequence_id": s["sequence_id"]}
            for s in selected_seqs
            if s["pattern"] not in {"timeout_before_commit", "timeout_after_commit", "cross_actor"}
        ],
        "executed": 0,
        "pruned_by_reason": pruned_by_reason,
        "unexplored": len(unexplored_seqs),
        "uncovered_mandatory_interactions": uncovered_mandatory,
        "max_depth": max_depth,
        "seed": seed,
        "sequences": selected_seqs,
        "next_traces": [
            {
                "sequence_id": s["sequence_id"],
                "interaction_id": s["interaction_id"],
                "pattern": s["pattern"],
                "steps": s["steps"],
            }
            for s in unexplored_seqs[:16]
        ],
    }


def _state_key(state: Any) -> str:
    return json.dumps(state, sort_keys=True, default=repr)


def verify_por_soundness_small_domain(
    actions: Iterable[ActionSpec | dict[str, Any] | str],
    initial_state: Any,
    step_fn: Callable[[Any, str], Any],
    invariant_fn: Callable[[Any, list[str]], bool],
    *,
    max_depth: int = 3,
    por_commutativity: Any = None,
    raise_on_unsound: bool = False,
) -> dict[str, Any]:
    """Compare exhaustive small-domain exploration vs POR-pruned exploration and verify zero missed violations."""
    action_ids = [
        a if isinstance(a, str) else (a.id if isinstance(a, ActionSpec) else str(a["id"])) for a in actions
    ]
    por_pairs = _normalize_por_pairs(por_commutativity)

    def _run_bfs(*, use_por: bool) -> tuple[int, list[dict[str, Any]]]:
        queue: deque[tuple[Any, list[str]]] = deque([(initial_state, [])])
        visited_states: set[tuple[str, int]] = {(_state_key(initial_state), 0)}
        traces_explored = 0
        violations: list[dict[str, Any]] = []

        while queue:
            state, trace = queue.popleft()
            if len(trace) >= max_depth:
                continue
            prev_act = trace[-1] if trace else None
            for aid in action_ids:
                # Sound Mazurkiewicz trace canonicalization: if (prev_act, aid) commute globally,
                # only explore canonical order prev_act <= aid.
                if use_por and prev_act is not None and prev_act > aid:
                    if tuple(sorted((prev_act, aid))) in por_pairs:
                        continue
                res = step_fn(state, aid)
                if isinstance(res, tuple) and len(res) == 2 and isinstance(res[1], bool):
                    next_state, _accepted = res
                else:
                    next_state = res
                next_trace = [*trace, aid]
                traces_explored += 1
                if not invariant_fn(next_state, next_trace):
                    violations.append(
                        {
                            "trace": next_trace,
                            "state": next_state,
                            "state_key": _state_key(next_state),
                        }
                    )
                skey = (_state_key(next_state), len(next_trace))
                if skey not in visited_states:
                    visited_states.add(skey)
                    queue.append((next_state, next_trace))
        return traces_explored, violations

    ex_traces, ex_violations = _run_bfs(use_por=False)
    por_traces, por_violations = _run_bfs(use_por=True)

    por_viol_keys = {v["state_key"] for v in por_violations}
    missed = [v for v in ex_violations if v["state_key"] not in por_viol_keys]
    sound = len(missed) == 0

    if raise_on_unsound and not sound:
        raise AssertionError(f"POR pruning missed {len(missed)} invariant violation(s): {missed[:3]}")

    return {
        "sound": sound,
        "max_depth": max_depth,
        "exhaustive_traces": ex_traces,
        "por_traces": por_traces,
        "exhaustive_violations": ex_violations,
        "por_violations": por_violations,
        "missed_violations": missed,
    }
