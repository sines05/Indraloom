# Indraloom 2.0 Assurance Contracts (`indraloom.assurance/v2`)

This specification stabilizes the wire formats, CLI/MCP boundaries, trust-boundary pins, and backward-compatibility guarantees for Indraloom 2.0.

## 1. Compatibility & Opt-In Rule

- Projects with `version = 1` in `indraloom.toml` run identically to v1.x with zero v2 enforcement.
- V2 obligations activate **only** when `version = 2` and `[assurance]` (`manifest`, `mode = "observe" | "enforce"`) are explicitly configured.
- Standard exit codes remain `0` (`pass` / `planned`), `1` (`fail`), and `2` (`inconclusive`). Missing external tools, timeouts, truncated outputs, zero preconditions, or incomplete evidence **never** downgrade to `pass`.

## 2. Canonical Record Envelope (`indraloom.assurance/v2`)

- Validated by `schemas/assurance/envelope.schema.json` and `schemas/assurance/types.schema.json`.
- Required keys: `schema`, `type`, `id`, `revision`, `subject`, `producer`, `source_refs`, `body`, `links`.
- Record types: `requirement`, `fact`, `hypothesis`, `invariant`, `obligation`, `evidence`, `counterexample`, `review`, `exception`, `decision`.
- Canonical digests use `indraloom.assurance.record.v2` domain separation, rejecting duplicate JSON keys, `NaN`, and `Infinity`.

## 3. Sidecar Manifest (`indraloom.assurance.manifest/v2`)

Declared via `[assurance]` in `indraloom.toml`:
- `requirements_file`: project-relative path verified via strict closure check.
- `obligations`: array of `{id, requirement_id, invariant_id, method, scope, checks, witnesses, negative_controls, min_count, critical}`.
- Under `mode = "observe"`, `decision.assurance` records `unmet_messages` and `failed_obligations` without failing the v1 gate.
- Under `mode = "enforce"`, missing witnesses or unmet critical obligations fail or block the gate decision.

## 4. Two-Process Alignment Protocol (`kind = "alignment"`, `schema = 1`)

- Request JSON sent on `stdin`: `{schema: 1, case_id, seed, initial, actions, schedule, faults}`. Expected answers are never sent to candidate drivers.
- Response JSON read strictly (`loads_strict`): `{schema: 1, case_id, initial, observations}` where each observation contains `{id, accepted (bool), error, state, effects}`.
- Compares initial state (`index = -1`) and prefix step-by-step without `zip` truncation, distinguishing `bool` vs `int` and missing keys vs explicit `null`.

## 5. Governance & Trust Boundary (`E01`)

- `attest_bundle` binds `report_sha256`, `policy_sha256`, `subject_sha256`, `plan_digest`, optional `pins` (`expected_commit`, `toolchain_version`, `oracle_sha256`, `normalizer_id`, `scripts_sha256`, `generators_sha256`, `reviewer_id`, `session_nonce`), optional explicit-env HMAC signature, and optional `in-toto` v1 Statement.
- `verify_trust_boundary` rejects unsigned downgrades, wrong reports/signatures, pin drift, expired reports, replayed session nonces, skipped mandatory jobs, secret sentinels in logs, and self-modified policy paths in the audited PR patch.

## 6. CLI & MCP Surface

- **Write / Gate CLI:** `assess`, `invariants {discover, list, show, propose, review, challenge, formalize, verify}` (`propose`, `review`, and `formalize` preview by default and require explicit `--write`; `review` forbids self-approval).
- **Read-Only MCP (`12` tools):** `assess`, `catalog`, `doctor`, `explain`, `handoff`, `impact`, `inspect`, `obligations`, `plan`, `search`, `suggest`, `workflow_status`.
