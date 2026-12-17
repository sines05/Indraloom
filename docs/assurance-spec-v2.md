# Indraloom 2.2.1 Assurance Contracts (`indraloom.assurance/v2`)

This specification stabilizes the wire formats, M0–M5 contracts, CLI/MCP boundaries, profiles, trust-boundary pins, and backward-compatibility guarantees for Indraloom 2.2.1.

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

- **Write / Gate CLI:** `assess`, `invariants {discover, list, show, propose, review, challenge, formalize, verify}` (`propose`, `review`, and `formalize` preview by default and require explicit `--write`; `review` forbids self-approval), `coverage {show, diff}`, `provenance {build, verify}`, `drt {replay, crystallize, replay-corpus}`, and `explain <id> --invariant`.
- **Read-Only MCP (`12` tools):** `assess`, `catalog`, `doctor`, `explain`, `handoff`, `impact`, `inspect`, `obligations`, `plan`, `search`, `suggest`, `workflow_status`. MCP tools never sign, build, run plugins, or auto-approve.

## 7. M0–M5 Contracts, Profiles & Privacy Limits

- **M0 Task & Context Digest (`indraloom.assurance.context/v1`):** `plan`, `assess --compile`, and `handoff` bind a canonical `context_digest` (task, base, base SHA, dirty/untracked fingerprint, changed files, compiled manifest obligations, profile). Derived artifacts (`__pycache__/`, `*.pyc`, `.lifecycle.lock`, `.lake/`, `.indraloom/{runs,state,bench,lab,attestations,formal_lean_build,drt}/`) are excluded from source hashing so evaluation does not drift subject/context digests.
- **M1 Evidence Types & Strict Obligations:** Typed obligations distinguish `formal_proof`, `exhaustive_exploration`, `differential_drt`, `mutation_matrix`, `runtime_trace`, `oracle_calibration`, `review`, `approval`, and `command`. Compound methods (`+`) cannot pass without evidence matching every component type, and `unbound_required_obligations` fails/blocks `decide()` in `enforce` mode.
- **M2 Invariant Coverage (`indraloom.assurance.coverage.{plan,report}/v1`):** Matrix over `invariant_revision × transition × fault × observer × control` with fail-closed `unknown` cells, explicit `(reason, scope, authority)` on `not_applicable`, deduped retries, mutation kill-reason buckets (`killed_correct_reason`, `survived`, `wrong_failure`, `not_reached`, `equivalent_reviewed`, `infra_error`, `timeout`), and `diff_coverage` denominator-shrinkage detection.
- **M3 Isolated Build Provenance (`indraloom.assurance.build_provenance/v1`):** Clean temp workspace copy of validated `source_closure`, explicit env whitelist, builder tool version verification, hash-pinned `in-toto` v1 statement (`slsa_claimed=false` under local HMAC), and read-only staging prior to execution. **Trust limits:** local HMAC assumes key secrecy outside the workspace; full multi-party hardware/OIDC SLSA provenance requires an external trusted CI KMS.
- **M4 Differential Random Testing (`indraloom.assurance.drt.{campaign,case}/v1`):** Three input classes (`valid`, `malformed_structure`, `semantic_contradiction`) with fixed+fresh seeds, shrinking preserving `divergence_class`, append-only crystallization, `reproduce` vs `verify_fix` replay, and CEGIS repair loop. Bounded DRT explores finite seeds and never proves general functional equivalence.
- **Profiles & Privacy:** `portable` allows smoke verification without Lean/TLC/Z3 while recording unverified tools; `release` blocks (`inconclusive`) whenever pinned tools (`lean` `4.16.0`, `node` `22.23.2`, `tlc`, `z3`, `browser`) or provenance receipts are missing. Trace recorders redact common secret tokens and PII emails (`alice@example.org` -> `[REDACTED_EMAIL]`), while corpus/logs remain stored locally under `.indraloom/` — avoid committing trace logs or raw customer payloads.

## 8. v2.4 Adaptive Claim & Provenance Extensions

v2.4 keeps the core assurance bar fixed regardless of agent strength:

- **Observation & Provenance Integrity:** Legacy v2.3 evidence lacking v2.4 required observation fields is flagged `insufficient_for_new_claim` for selective replay; non-interactive/toy commands and fabricated plugin fields fail closed.
- **Semantic Mutation & Review Persistence:** Claim-targeted semantic mutants run in isolated temporary copies and fail obligations with `oracle_insufficient` when critical mutants survive; review findings persist across diffs in `reviews/findings.json`, transition recurring defects to `reopened`, and block empty follow-up or relabel erasure.
- **Details & Boundaries:** See [docs/v24-adaptive-verification.md](v24-adaptive-verification.md).
