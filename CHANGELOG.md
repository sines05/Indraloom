# Changelog

All notable changes to Indraloom are documented here.
Release `2.0.0` is verified locally on Linux (Python 3.12) across 223 unit checks, Lean 4.16.0 proofs, TLC 1.8.0 model checks, Budget/Recovery/Ports vertical slices, clean wheel/sdist installs, and the E02 Antigravity 2-subagent pilot (`n = 2`). Non-Linux CI runners (`macOS`/`Windows`) remain unverified locally pending remote CI execution.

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
