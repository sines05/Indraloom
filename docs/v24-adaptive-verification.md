# Indraloom 2.4 — Adaptive Verification & Evidence Integrity

This document records the Indraloom 2.4 adaptive verification contract, additive schema extensions, provenance boundaries, and honest tool/verification limits.

## 1. Adaptive Separation Contract

Indraloom separates three independent concerns so neither weak-agent guidance nor strong-agent autonomy can lower the verification standard:

1. **Obligations**: Determined strictly by risk, consequence, diff/impact, policy, and evidence gaps. Model tier, token count, self-reported confidence, or prior failure count never waive mandatory obligations.
2. **Proof Strategy**: Open to native adapters, native report imports, custom methods, and complementary suites when they satisfy the required observable properties, independence, bounds, and positive/negative controls.
3. **Guidance Level (`native` | `assisted` | `guided`)**: Controls only the verbosity and scaffolding of handoff packets via the shared resolver (`handoff.resolve_next_guidance`). Switching levels never changes digests, never invalidates checkpoints, and never grants shortcuts.

## 2. Additive Schema & Migration Table (v2.3.x -> v2.4)

All v2.4 fields are strictly additive and backward-compatible with v1 (`version = 1`) and v2 (`indraloom.assurance/v2`, `indraloom.task/v1`) records.

| Concept | Module & Schema / Record Target | Additive v2.4 Fields | Backward Compatibility |
|---|---|---|---|
| Rule / Behavior Span | `assurance/discover.py` (`requirement` / `rules`) | `classification` (`explicit`\|`inferred`\|`approved_default`\|`unresolved_assumption`), `decision_refs`, `accepted_behavior`, `exceptions`, `status`, `origin_span` | Existing `requirements` without these default cleanly; no destructive rewrite. |
| Action & Resource Index | `assurance/interactions.py` (`ActionSpec`, `ResourceIndex`) | `actor`, `resources[{type, key, domain}]`, `reads`, `writes`, `guards`, `effects`, `rejected_effects`, `version_refs`, `external_effects`, unknown markers | Missing AST adapter falls back to explicit `"unknown"` or declarative model; never empty set. |
| Cross-Action Interaction & Exclusions | `assurance/interactions.py`, `assurance/coverage.py` | `sequence` (>=3 steps), `resource_key_status` (`same_key`\|`distinct_key`\|`unknown_alias`), `por_budget`, `ExclusionRecord` (`assumptions`, `evidence_ref`, `decided_by`, `reopen_conditions`) | Additive to coverage/discovery outputs; reopens automatically if assumptions/model drift. |
| Orthogonal Provenance & Claim Contracts | `verification_plan.py`, `assurance/evidence_types.py`, `plugin.py` | `provenance_level` (`reported`\|`runner_observed`\|`independently_checked`\|`formal_with_mapping`), `claim_observations`, `custom_methods` recognition verdict, `unsupported_evidence` | Legacy v2 evidence lacking new claim observations loads cleanly and is flagged `insufficient_for_new_claim` for replay of missing claims only. |
| Concurrency Histories & App Restart | `assurance/schedule.py`, `assurance/trace.py` | `ConcurrencyHistory` (`op_id`, `actor`, `resource_key`, `invoke_ns`, `return_ns`, `result`, `error`, `commit_status`, `retry_id`), `contract`, `overlap_verified`, `run_application_crash_recovery_campaign` | Existing `run_hard_crash_campaign` and cooperative `run_schedule_campaign` remain intact. |
| Semantic Mutation & Oracle Sufficiency | `mutants.py`, `calibration.py`, `assurance/obligations.py` | Unified outcome taxonomy (`killed`, `survived`, `invalid`, `equivalent`, `unreached`, `infra_error`), `oracle_insufficient` reason/obligation | Existing `python_mutation` and `run_mutation_matrix` callers continue working cleanly. |
| Review Findings & Traceability | `review.py`, `assurance/evidence_types.py`, `completion.py` | Stable cross-diff finding `fingerprint`, `status = "reopened"`, `perspectives`, `<task_dir>/reviews/findings.json`, `trace_claim_graph` review/finding layers | Legacy `reviews/{spec,code}_review.json` without `fingerprint` load and auto-normalize. |
| Root-Cause Staleness & Batch Checkpoints | `checkpoints.py`, `repair.py`, `handoff.py` | `staleness_report` (`root_causes`, `affected_by_root`, `minimal_recovery_order`, `parallel_ready_groups`), `submit_checkpoints_batch`, cursor pagination | Single-stage `submit_checkpoint` and `page=` pagination stay fully supported. |

## 3. Honest Verification & Provenance Boundaries

- **Native Adapter vs Native Import vs Raw Command**: Native Indraloom adapters (`property`, `stateful`, `fault`, `tlc`, `z3`, `lean`, `browser`, `journey`, `python_mutation`, `alignment`, `calibration`) execute typed checks directly; validated native imports (e.g., JUnit XML, Vitest/fast-check JSON, Stryker JSON, Playwright JSON, ITF traces) map structured runner artifacts into typed observations; raw `command` exits (e.g. `true`, `python -c 'print(1)'`) only prove command exit and never satisfy strong claim obligations (`property`, `stateful`, `fault`, `concurrency`, `differential`, `mutation`, `browser`, `journey`, `tlc`, `z3`, `lean`, `review`).
- **Reported vs Checked Provenance**: `reported` plugin or agent outputs are preserved for inspection (`unsupported_evidence` when an independent/trusted verifier is absent) and are never promoted to `independently_checked` or `formal_with_mapping` by label alone.
- **Bounded Exploration vs Mathematical Proof**: Finite-seed DRT, bounded TLC BFS (`finite_state_space_model`), and bounded concurrency history linearizability checking establish conformance within their declared bounds and seed budgets. Unexplored states beyond bounds return `inconclusive` / `unknown`, never `exhaustive`.
- **Supported Stacks & Unavailable Tools**: First-class verified adapters/recipes are provided for Python and TypeScript/Node; Java, Rust, and Go integrations operate through plugin/JUnit/native import contracts. Unavailable tools (`lean`, `tlc`, `z3`, `playwright`) are blockers on full/release profiles and explicit `not_verified_missing_tool` gaps on `portable` profile — never valid `not_applicable` exemptions.


## 4. Using the adaptive path

### Bootstrap an unconfigured project

`indraloom task start --intent "<intent>"` can create a task before verification is configured. If the CLI returns `verification_setup`, read its reason and next steps. A missing checkout `indraloom.toml` is not by itself a blocker; external mode may already have an active policy.

1. Confirm the project root and configured storage (`indraloom integration status`). If verification has no usable policy and this is an authorized first-time setup, run `indraloom init` from that root. In `external` mode, use the returned external paths and do not pass `--export-to-repo`. Do not replace an existing policy, reset state or switch modes to make a failure pass.
2. The default starter uses assurance v2 in `enforce` mode. It is not a working verification plan. Use `indraloom show verification.evidence --level guided` to select typed `[[checks]]` backed by real project tests, drivers or verifiers. Use `indraloom obligations --task-id <id>` to find required obligations and bind them to the check IDs, invariants and controls in the active manifest. Do not use no-op commands, empty suites or placeholder evidence.
3. Inspect selection and bindings with `indraloom plan --task-id <id>`; run `indraloom verify --task-id <id>` at the verification gate. Missing checks, missing tools and unbound obligations are unresolved gaps, not passing results.

### Advance or recover the existing task

Run `indraloom task next <id>`; use `--level native` for terse output or `--level guided` for a recipe. Follow `--cursor` to see remaining sections. Both paths use the same evidence policy. The first page prioritizes actionable repair work. A fresh success interrupts a repeated failure streak. Do not rerun checks just to change levels.

If blocked, use `indraloom task status <id>` and `indraloom task repair <id> --list` to identify the current blocker. For an open question, run `indraloom task questions <id>` and follow [Conversational approvals](conversational-approvals.md) when that mode applies. For a dependency or stale checkpoint, complete or recompute the required predecessor when ready. For evidence gaps, run or repair the real check and verify its current result. Rebind only when context drift is confirmed. Rerun `task next` after resolving the blocker; neither answering a question nor fixing a check grants separate stage approval. If the required authority or evidence is unavailable, report the blocker and the next action. Do not create a replacement task or reset or skip stages to clear it.

Inspect `intent_requirements` in the task or handoff. Multi-clause and explicitly mandatory behaviors get IDs before implementation. Use those IDs in manifest requirements, or add `intent_ref` to the corresponding requirement object alongside `id`, `kind` and `checks`. A write needs a positive effect observation, not only HTTP methods. Extraction is heuristic, **not** a natural-language completeness proof. Review the original brief for omissions and record missed behaviors explicitly. Bare read-only tasks and simple edits do not need a state model.

An optional manifest `action_model` can supply `actions`, `planning_window` (default 32), `max_sequences` (64) and `max_depth` (4). Use `include_interactions = true` on a stateful check to include selected action traces supported by its `actions`. `sequences` adds explicit long prefixes without removing exhaustive short cases. The driver must return one observed step per action, in order. Planning never counts as execution. `interaction_budget_exhausted` requires revisiting bounds or proving an exclusion. Retry, fault and cross-actor claims need their own observations. Matching an ordered trace does not authenticate a driver or establish every possible interleaving.

## 5. Evidence protocols

- `kind = "fault"`, `protocol = "sqlite_retry"`: choose `faults = ["response_lost_after_commit"]` or `duplicate_delivery`. The Python `driver` receives JSON with `database`, `op` and `case_id`. Initialize the supplied disposable database on `setup`. On `apply`, execute the operation using that ID as the idempotency key and return JSON with boolean `ok`. The runner discards the first response, starts a new process with the same input, and independently compares read-only `observe_sql` results before commit, after commit and after retry. Select affected IDs, counts and amounts in stable order, not a global net total. This tests the retry seam, not power loss, arbitrary timeouts or full database recovery. Legacy self-reported faults remain diagnostic; they cannot close this claim by echoing labels.
- `kind = "differential"`, `protocol = "json"`: `reference` and `candidate` are distinct argv lists. Each receives the raw JSON input of a `cases = [{input = {n = 2}}]` entry on stdin. Emit a JSON observation, exit zero even for modeled rejection, and reserve process errors for infrastructure failures. Optional `distinguishing_mutant` uses the same protocol. This is bounded comparison, not a general proof of independence.
- `kind = "history"`: `argv` returns a JSON concurrency history including operations and final durable state. Provide `contract`, `initial_state`, `transitions` (rows: `before`, `action`, `args`, `after`, `result` and optional `error`) and optionally `max_ops`, `max_states`. This checks consistency of a supplied history; it does not by itself certify real contention. Search exhaustion is inconclusive.
- `kind = "semantic_mutation"`: supply Python `source`, `claim_id`, test `argv`, and `operators` or submitted `mutants`. The baseline must be green. An import crash is not a kill. For explicit expected exceptions use test assertions rather than an uncaught process error.
- `kind = "custom"`: declare a matching `method = "custom:name"`, a `declaration` table with the observable contract, and distinct files for `positive`, `negative` and `artifact`. Configure the checker path in `assurance.trust_policy.trusted_verifiers`. The **host** must independently approve and pin the standalone checker digest in `INDRALOOM_TRUSTED_CHECKER_SHA256` (comma-separated SHA-256 values); the coding agent must not set its own trust pins. The checker runs under Python isolated mode, reads one artifact on stdin and emits JSON with boolean `ok` and `observables`. Other stacks can produce the artifact. The two calibration cases must be distinguished. The checker is responsible for subject binding and semantic validation of the artifact. This does not replace mandatory built-in obligations or a trusted reviewer. A shared OS account is not a security boundary.

For mandatory independent agent reviews, use a host callback through `run_independent_review` for the same scope, target, attempt and reviewer before submitting the checkpoint. A label alone is insufficient. Signed human reviews retain their separate validation path.

See `tests/test_v24_regression_contracts.py` and `tests/test_v24_adaptive_a01_a08.py` for runnable examples. Offline simulations exercise packet size, parity, escalation and batching; they are **not** independent holdouts or measurements on live models.
