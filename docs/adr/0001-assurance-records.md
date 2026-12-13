# ADR 0001: Indraloom 2.0 Assurance Records, Digests, and Provenance Graph

- **Status:** Accepted
- **Scope:** Opt-in `indraloom.assurance/v2` records (`version = 2` with `[assurance]`)

## Context

Indraloom 1.x executes checks and produces run-level `report.json` files bound to `policy` and `subject` SHA-256 digests. Indraloom 2.0 introduces structured traceability across intent (`requirement`), program observations (`fact`, `counterexample`), proposed properties (`hypothesis`, `invariant`), verification plans and outcomes (`obligation`, `evidence`, `decision`), and independent approvals (`review`, `exception`).

## Decision

1. **Canonical Wire Envelope:** Every assurance record uses a versioned JSON UTF-8 envelope:
   `schema`, `type`, `id`, `revision`, `subject`, `producer`, `source_refs`, `body`, `links`.
2. **Domain-Separated Digests:** Digests are computed via `core.digest` under `{"domain": "indraloom.assurance.record.v2", "record": <canonical>}` after strict validation (rejecting `NaN`, `Infinity`, duplicate keys, boolean-as-number coercion, self-approval, path traversal, and escaping symlinks). Non-semantic envelope metadata (`digest`, `signature`, `recorded_at`, `created_at`) is excluded from the canonical payload; set-like envelope arrays (`source_refs`, `links`) are normalized sorted, while ordered arrays inside `body` (such as `actions` or traces) preserve order.
3. **Typed Provenance Graph & Cycle Freedom:** Edges are typed (`derived_from`, `governed_by`, `requires`, `checks`, `supports`, `contradicts`, `projects`, `supersedes`, `invalidates`). Dependency edges used for freshness propagation form a strict DAG; contradiction/dispute edges (`contradicts`, `supports`) remain queryable without delegating approval authority.
4. **v1 Isolation:** Legacy `version = 1` policies continue operating without assurance sidecars. Assurance semantics are activated exclusively by opt-in `version = 2` with an explicit `[assurance]` manifest path.
