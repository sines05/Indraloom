# Changelog

All notable changes to Indraloom are documented here.

## [2.5.0-alpha.2] - 2026-12-18

### Invariant-driven development

- Scan changed code for candidate invariants with `indraloom invariants scan --task-id <id>`. Task guidance surfaces candidate constraints and counterexample questions during development and repair.
- Register a new task claim and its verification plan with `indraloom invariants register --task-id <id> --file <path>`. Recheck affected obligations and invalidate outdated verification and completion receipts.
- Require fresh evidence for the registered methods. Unrelated passing tests or examples alone cannot establish high-risk claims.
- Guide agents through domain modeling, ownership, interfaces, transaction boundaries and independently verifiable changes without requiring TDD or new workflow stages.

### Preview limitations

Scanning is bounded and advisory, not continuous monitoring or proof of coverage. Registered claims need matching v2 manifest obligations. Existing installations should refresh their integrations to receive the updated Skill.

## [2.5.0-alpha.1] - 2026-12-17

### Dynamic discovery and adaptive verification

- Register, validate, run and list worktree-local discovery analyzers with `indraloom capability`. Proposals add obligations, not proof. Custom checkers require independent host pinning.
- Track cross-action interactions, replay and recovery evidence, and give agents more specific guidance when a check cannot substantiate a claim.
- Keep the full workflow, approval and review checkpoints. The bundled Skill adds deeper requirements discovery, counterexample testing and guidance for maintaining a living specification.

### Preview limitations

Use only trusted analyzers: the temporary working copy is not an OS sandbox. Registrations are local to each worktree and state directory. Refresh installed integrations after upgrading to pick up the revised Skill.

## [2.3.4] - 2026-12-16

### Agent verification guidance

- Select complementary checks by failure mode before coding. The packaged Skill now covers formal proofs, Cedar-style differential testing, Quint-style trace replay, concurrency, fault injection, and mutation controls.
- Run `indraloom show testing.strategy --level guided` for a structured verification plan and `indraloom show verification.evidence --level guided` for tool selection, typed check templates and runnable example locations.
- Correct CLI and adapter examples and check them against the parser and validators. Update project integrations after upgrading the CLI to refresh installed skills.

## [2.3.3] - 2026-12-16

### Verification hardening and performance

- Use a reviewed test inventory, separate portable and full CI jobs, fail on unexpected successes, and parallelize test modules. Git identity caching reduces repeated subprocess launches. Optional verification-result caching is limited to pure source-anchor checks. External commands always run again.
- Handle staged and worktree changes before the first Git commit. Resolve npm workspace links within isolated snapshots and stop on dependency provisioning failures.
- Expand English/Vietnamese risk assessment and validate structured verification plans. Validate evidence at requirement leaves, including alternatives and nested requirements. Include formal selection and replay checks for modeled behavior.
- Bind user decisions to the actual question and authority. Preserve unresolved independent review findings across replacement reviews; do not infer reviewer activity from an empty plan.
- Default the setup command to full readiness checks. Keep a dependency-free Python core for explicit minimal deployments; use the full extra and bootstrap for operational tools. Update packaged skills and preserve user-managed integration sections.

### Upgrade notes

- Re-run setup and verify. Earlier evidence does not gain stronger authority or new coverage automatically. A name supplied through `--actor` is not proof of human approval.
- See `docs/benchmark-and-acceptance.md` for test scope and limitations. Local engineering verification is not a third-party signed certification.

## [2.3.2] - 2026-12-15

### Changed — lower-effort SDLC flow for agents
- **Approval delegation:** `indraloom task delegate <id> --statement "<user words>"` records the user's verbatim delegation (revocable with `--revoke`). Agents may self-approve covered approval stages; checkpoints record `approval_basis` (`user` or `delegation:<id>`) and completion receipts list them. Release and operator-approval steps are never covered unless listed in `--stages`. Without a delegation, `task next` tells the agent to stop and present one consolidated summary.
- **Dynamic spec discovery:** new capability guide `requirements.spec-discovery` — a broad menu of core, non-functional and domain dimensions that the agent selects from, extends, or marks not applicable. High/critical-risk scope artifacts must record agent-chosen coverage, a gap challenge with dispositions, and no unresolved questions; it never judges business correctness.
- **Non-blocking code review:** `[review] mode = "auto" | "human" | "off"` (default `auto`). `auto` accepts a separate reviewer agent (`review record --level agent_independent`) or a signed human review, with a labelled `self_review` fallback; `off` records a waiver; `human` keeps signed reviews. Open blocking findings become repair work items. Receipts state the review level honestly.
- **Bootstrap:** an empty `obligations` list after `indraloom init` no longer blocks `task route` / `task start`; `verify` stays `INCONCLUSIVE` until checks are bound.
- **Skill:** spec-first flow, ask once with defaults, delegation rule, reviewer subagent, and "no task, no edits".

## [2.3.1] - 2026-12-15

### Hardening (`H00–H10`, `T01–T16`, `AV1–AV8`)
- **Transactional installer & honest host probes (`H01`, `H08`):** 3-way Git tracking probes, fail-closed corrupt-index/missing-HEAD handling in `local-files`, scope-bound `plan_digest`, Cursor `.mdc` `O_CREAT|O_EXCL|O_NOFOLLOW` whole-file guards, BOM/CRLF/`st_mode` preservation, intent→write→postimage journals with race-safe rollback, 6-axis honest host capability probing, and external host-level `indraloom supervise --task-id ... --require-completion -- <cmd>` verdicts.
- **Zero-repo-trace external storage & workspace isolation (`H02`):** Every `ExternalArtifactStore.resolve` recomputes SHA-256 over canonical path bytes, enforces non-empty `task_id` on `resolve_report_path`/`require_pass`, hardens snapshot symlink validation + `isolated_env_context`, routes lab/formal/regression/delegation writers outside repo checkouts in `external` mode, and removes nested `build/`/`dist/`/`.indraloom/` subject-hash exclusions.
- **Canonical `ReviewPolicy`, task/hook binding & read-only Git hooks (`H03`):** Stop/finish/commit/push gates evaluate canonical `ReviewPolicy` contracts and role-bound structured artifacts without mutating `.git/objects`, and `pre-push` validates pushed refs in isolation across `tuple`/`list`/`dict` target entries.
- **Human decision authority, event-sourced log & stage-specific freshness (`H04`, `H05`):** `task ask` / `task rules` / strict sub-decision completeness validation (`--unresolved-part` / `--sub-decisions`), fail-closed trust levels (`proposal` unless verified CLI/HMAC), monotone `reclassify_task`, fsync-first `events.jsonl` replay/conflict detection, and DAG reverse-dependency stage invalidation (`compile_stage_inputs`).
- **Requirements-to-evidence traceability, obligation binding & autonomous repair (`H06`, `H07`):** Structured claim decomposition (`compile_claim_decomposition`, `trace_claim_graph`), anti-bypass `binding_plan` work items, real process execution probes (`execution_receipt`), structured failure fingerprinting, 3-attempt `repair_required` escalation loop, and `task_handoff` page-1 budget preservation.
- **Release gate integrity, evaluation & migration (`H09`, `H10`, `W4`):** Semantic DRT scenario keys + cryptographically fresh entropy, 8-worker target-bound `scripts/release_verify.py` + `verify_bound_job_receipts`, synthetic AV1–AV8 independent oracle suite, strict `eval_bench` canary & AST/process graders + offline 3-arm conformance harness, and `indraloom migrate` (`--dry-run`, `--rollback`) with `revalidate_required` flagging for legacy state.
- **Post-review fixes (`P0-01`, `P0-02`, `P1-01`) & bootstrap:** Confined `dir_fd` + `O_NOFOLLOW` ancestor/TOCTOU safety across installer `install`/`update`/`uninstall`/`rollback`/`purge`; HMAC-bound `indraloom.review_approval/v1` + `indraloom review sign` closing self-declared reviewer bypasses across checkpoint/freshness/completion/audit paths; full production Repair Coordinator wiring (`indraloom task repair`, `core.run` failure work-item reconciliation, durable budgets, and escalation); and clean `init --version 2` empty-manifest task bootstrap (`verify` returns `INCONCLUSIVE` until obligations are bound).

## [2.3.0] - 2026-12-14

### Added — Agent-Native SDLC Runtime (`S01–S05`, `L01–L04`)
- **External Zero-Repo-Trace Storage & Identity (`L01–L02`, `storage.py`):**
  - Default `external` runtime storage under OS-private directories (`0o700` dirs / `0o600` files, `INDRALOOM_HOME` / XDG overrides), canonical Git/worktree/clone/submodule/bare/detached/subdir/symlink/non-Git identity resolution (`resolve_repo_identity`, `repo_id`, `worktree_id`), `store://<opaque-id>` domain-separated artifact references bound to `(repo_id, worktree_id, task_id, sha256)`, monotonic config overlay merge (`merge_configs_monotone`, blocking weakening), and isolated snapshot execution (`PYTHONDONTWRITEBYTECODE=1`) across `core`, `workflow`, `lab`, `regressions`, `assurance/store`, `calibration`, `upstream`, `governance`, and `cli`.
- **Transactional Host Installer & Audit (`L03–L04`, `installer.py`, `SKILL.md`):**
  - Read-only host capability probing (`probe_host_capabilities`) verified against live installed `claude`, `gemini`, `prime-agent` binaries (`generated`/`installed`/`loaded`/`manual_required`/`unsupported`), transactional `preview_integration` / `apply_integration` with `plan_digest` verification and crash-recovery journal, zero-repo-trace `external` launchers, opt-in `local-files` sidecar management with `.gitignore` negation checks, BOM/CRLF/permission preservation, pre-existing `info/exclude` safety, `integration {status,audit --git,update,uninstall,purge}`, and unified packaged Skill (`src/indraloom/assets/skills/indraloom/SKILL.md` byte-identical to `integrations/skills/indraloom/SKILL.md`).
- **Persistent SDLC Tasks, Dynamic Routing, Decisions, Checkpoints & Completion Gate (`S01–S05`, `tasks.py`, `router.py`, `decisions.py`, `checkpoints.py`, `completion.py`, `handoff.py`):**
  - Append-only event-sourced task sessions (`tasks.py`) with atomic snapshots, `flock`, CAS `expected_revision`, `request_id` idempotency, subagent step leases, drift detection & explicit `--rebind`, pause/resume/cancel, and automatic attempt bumping on post-completion input changes.
  - Dynamic workflow router & DAG composer (`router.py`, +5 templates `research`, `trivial-docs`, `migration`, `release`, `incident`), monotone mid-flight risk reclassification, and audited route overrides.
  - Structured Human Decision Gate (`decisions.py`: `question/v1`, `decision/v1`) distinguishing `valid`, `partial`, `declined`, `expired`, `needs_confirmation`, and `untrusted` responses, rejecting agent self-approval/spoofed sources, and cascading supersession invalidations.
  - Stage checkpoint quality & provenance verification (`checkpoints.py`), bounded pagination `task_handoff` (`handoff.py`), unified completion gate (`evaluate_completion`, `finish_task`, `audit_completion_receipt`) separating technical verdicts from workflow/release authorization, Stop hook turn-end allowance on `awaiting_user` (`completion_allowed=False`), CLI `task` & `integration` commands (`cli.py`), 5 new strictly read-only MCP tools (`task_route`, `task_status`, `task_questions`, `task_next`, `integration_status`), and 3 offline demos (`demo_v23_bugfix.py`, `demo_v23_daily_budget_decisions.py`, `demo_v23_company_repo_external.py`).

## [2.2.1] - 2026-12-13

### Added & Hardened
- **M0–M5 Generalized Assurance Mechanisms:**
  - **M0 (`assurance/context.py`):** Canonical task/git/selection context binding (`indraloom.assurance.context/v1`) across `plan`, `assess --compile`, and `handoff`, ignoring runtime/derived dirs (`__pycache__/`, `.lake/`, `.lifecycle.lock`, `.indraloom/{runs,state,bench,lab,attestations,formal_lean_build,drt}/`).
  - **M1 (`assurance/evidence_types.py`, `core.py`):** Typed evidence compatibility matrix, fail-closed compound `+` methods, monotonic obligation merge on ID collision, and enforced `unbound_required_obligations` gating in `enforce` mode.
  - **M2 (`assurance/coverage.py`):** Generalized `plan_coverage` (`invariant_revision × transition × fault × observer × control`), `evaluate_coverage` (fail-closed `unknown` cells, explicit `not_applicable` authority, deduped retries, mutation kill-reason buckets), and `diff_coverage` denominator-shrinkage checks.
  - **M3 (`assurance/provenance.py`):** Isolated temp-workspace `build_and_attest`, `verify_build`, and `export_intoto_statement` (`in-toto` v1 + local HMAC, `slsa_claimed=false`) with toolchain version probing, closed materials hashing, and read-only staging prior to execution.
  - **M4 (`assurance/drt.py`):** Generalized budgeted Differential Random Testing (`PR_BUDGET`/`RELEASE_BUDGET`, `run_campaign`, `shrink_drt_case`, `replay_case`, `crystallize_drt_case`, `replay_drt_corpus`, `run_drt_repair_loop`).
  - **M5 CLI & Offline Demos (`cli.py`, `examples/demos/`):** Added `coverage {show,diff}`, `provenance {build,verify}`, `drt {replay,crystallize,replay-corpus}`, `explain <id> --invariant`, bounded `assurance_packet` paging, and three end-to-end offline demos (`demo_recovery.py`, `demo_budget.py`, `demo_verifier_self.py`).
- **P0 Blockers B1–B5 & P1 Verifier/Governance V1–V5 & P2:**
  - **B1–B3:** Eliminated manifest/assessed/unbound bypasses, weak-method substitutions (`print(1)`), and self-signed/untrusted local approval promotion; enforced append-only locked revisions (`flock`) and external trust-root keys for `release`/`enforce` approvals.
  - **B4 & B5:** Bound proof receipts cleanly to M3 build statements (`Budget.lean`: `reserve_iff_eligible`, `commit_iff_eligible`, `release_iff_eligible`, `reject_preserves_state`) blocking Proof B + Binary A mismatches pre-alignment; enforced zero-POST reconcile observer invariants (`Δsubmit_attempts = 0`), observer liveness control, fail-closed SQLite errors including `finally`, and R1–R6 coverage.
  - **V1:** Separated `portable`, `project`, and `release` profiles; added real binary version checks in `doctor`, split CI workflows (`.github/workflows/ci.yml`), `scripts/release_verify.py` gate, and self-enforcing root `version = 2` manifest.
  - **V2:** Fixed all Python–Lean `Verifier.lean`/`Main.lean` contract discrepancies (strict JSON parser, dynamic `config.KINDS` matrix, malformed/surrogate/type validation, duplicate IDs, 14 Lean theorems + 4 live Python verifier mutants).
  - **V3–V5 & P2:** Split offline transcript parsing from live Lean receipt issuance; added causal trace correlation, transaction commit vs rollback isolation, email PII redaction, strict `classify_spurious_trace`, immutable report `executed_at_utc` signing + cross-process atomic `nonce_store_path`, bidirectional split hygiene & fake-runner blocking in `eval_bench.py`, zero-dependency JS/TS lexer in `impact.py`, pinned `base_sha` + diff digest worktree delegation, real `SIGKILL` hard-crash subprocess campaigns in `schedule.py`, tuple/list unpacking + alias tracking in `domains.py`, and type-preserving comparisons in `relations.py` and `mining.py`.

## [2.0.0] - 2026-12-13

### Added
- **Live Formal & E02 Pilot Verification:**
  - Verified P01 (`Budget.lean`: 6/6 theorems, `0` sorry, axioms `[propext, Quot.sound]`) with `leanprover/lean4:v4.16.0` and P02 compiled `budget_ref` binary alignment (`23/23` clean match; `--buggy` caught at `m3`).
  - Verified P03 (`Recovery.tla`) via live `tla2tools.jar` exhaustive BFS on `Recovery.cfg` (`385` generated / `116` distinct states) and `RecoveryTwoJobs.cfg` (`14850` generated / `3608` distinct states) plus R1 (`ExclusiveBeliefOwnership`) & R2 (`NoReconcileSubmit`) mutant rejection.
  - Completed E02 closed-loop paired pilot (`Arm A` baseline vs `Arm D` Indraloom) with two isolated `antigravity/flash` subagents (`9/9` blind oracle checks on held-out `escrow` and `quota` modules; see `benchmarks/ablation_e02/PILOT_REPORT.md`).
- **Assurance Core (`src/indraloom/assurance/`):**
  - `records`, `store`: Canonical `indraloom.assurance/v2` records, JSON Schemas, atomic writes with `flock`, and reverse-DAG staleness invalidation (`docs/adr/0001-assurance-records.md`).
  - `analyze`, `flow`, `domains`: Opt-in read-only Python AST static analyzer, on-demand CFG/dominators/postdominators/def-use/PDG side-effect slices, and bounded abstract interpretation intervals/typestate.
  - `discover`, `lifecycle`, `assess`, `obligations`: Intent discovery, non-self-approval lifecycle transitions (`proposed -> reviewed -> approved`), HMAC record signatures, monotone risk assessment, and opt-in `version = 2` `[assurance]` enforcement (`observe` / `enforce`).
  - `trace`, `mining`, `effects`: Sentinel-redacted JSONL trace recorder, `TracedSQLiteConnection` / `TracedFakeTransport`, Python 3.12+ `sys.monitoring` / OTel import, Daikon-style conjecture mining with holdout separation, and effect reconciliation.
  - `relations`, `alignment`, `refinement`, `schedule`, `loop`: Metamorphic testing (`kind = "metamorphic"`), two-process JSON stdin/stdout alignment (`kind = "alignment"`), existential finite-trace refinement with opt-in ITF import, virtual clock/network fault schedules, and bounded CEGIS counterexample loop.
- **Verification & Formal Gates:**
  - Strict structured AST & Z3 SMT spec-quality evaluation (`evaluate_spec_quality`, `calibrate_spec_quality`).
  - Three-target (`implementation`, `spec`, `model`) red-team mutation matrix with isolated buckets (`killed`, `survived`, `wrong_witness`, `compile_error`, `equivalent`, `not_run`, `timeout`, `infra_error`) and blocking dissents.
  - Lean 4 proof-receipt closure/theorem/axiom verifier (`verify_lean_proof_receipt`), proof-pinned executable alignment (`run_proof_pinned_alignment`), TLA+ exhaustive coverage evaluator, spurious-trace classifier, and `vstack-anchors` operator checker.
  - E01 8-gate trust boundary verifier with in-toto v1 statement export, B02/E02 strict historical evaluation & paired offline A–E ablation framework.
- **Vertical Slices & Pilots:**
  - Runnable `version = 2` Budget (`examples/assurance/budget/`) and Recovery (`examples/assurance/recovery/`) vertical slices, Python + Node.js cross-language ledger port (`examples/assurance/ports/`), and Job Tracking Screen SDLC pilot (`examples/assurance/design/`).
- **CLI / MCP / Workflows:**
  - Added `assess` and full `invariants` CLI (`discover`, `list`, `show`, `propose`, `review`, `challenge`, `formalize`, `verify`), `assurance` built-in workflow, `delgates` mandatory `verify_argv` enforcement on applied patches, `doctor --deep` node/browser readiness, and 12 read-only MCP tools.

## [1.0.1] - Historical Baseline
- Bound `audit` attestation verification strictly to audited report digests and policy pins.
- Fixed `git` pre-commit/pre-push hooks to verify staged index and pushed object snapshots rather than dirty working trees.
- Synchronized `uv.lock`, added plugin `requires` readiness propagation in `doctor`, and added `doctor --deep` browser operational probe.
- Added historical bug benchmark engine (`indraloom eval`).

## [1.0.0] - Earlier Release
- Dynamic `indraloom lab`, regression crystallization (`crystallize`), progressive 3-level guidance, SDLC workflows, V1–V8 adapters, and Playwright design/journey verification.
