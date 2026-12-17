# How Indraloom fits together

Indraloom separates **dynamic intelligence** (agents exploring, designing, and proposing solutions) from **deterministic evidence** (reproducible lab feedback, boundary gates, and regressions).

```text
CLI / SDK ─┬── doctor / setup             → inspect missing optional extras/binaries and install Python/Playwright deps
           ├── detect / suggest / catalog → stack detection + 37 built-in capabilities (native/assisted/guided)
           ├── lab                        → on-the-fly UI, mutation, fuzz, differential checks without indraloom.toml
           ├── crystallize / regressions  → lock discovered counterexamples (including alignment traces) into corpus
           ├── workflow / handoff         → 7 workflows (assurance, bugfix, refactor, feature, design-sprint, lifecycle, design)
           ├── plan / run / verify        → Python+JS/TS impact → dependency waves → 24 adapters → decide (0/1/2)
           ├── assess / invariants / drt  → opt-in v2 risk routing, alignment, CEGIS loop, refinement, schedules
           ├── delegates                  → snapshot or git worktree isolation + enforced verifier + judge
           ├── integrate / hook           → anti-laziness Stop/Git/CI gates + host configuration generator
           ├── attest / audit / trust     → SHA-256 + optional HMAC-SHA256 + in-toto statement & pin verification
           └── bench / eval               → paired command outcomes, strict B02 calibration & E02 ablation
MCP ────────── 12 read-only tools (assess, catalog, doctor, explain, handoff, impact, inspect, obligations, plan, search, suggest, workflow_status)
```

## Verification Architecture (V1–V8 + Meta-Verification + Design)

- **V1 Static & Impact:** `command`, AST/comment-aware `impact` (Python + JS/TS), opt-in flow/PDG & abstract interpretation (`assurance.analyze`, `flow`, `domains`).
- **V2 Example-Based:** `junit`, `command`, OpenAPI contract & SQLite migration/rollback checks (`design`).
- **V3 Behavioral & Regressions:** `differential`, `golden`, `metamorphic`, `alignment`, `json_parity`, `regression` corpus.
- **V4 Property-Based:** `property`, `hypothesis`, delta-debugging sequence shrinking & Daikon-style mining (`mining`).
- **V5 Stateful:** `stateful`, `refinement` (existential finite-trace prefix checking & opt-in ITF import).
- **V6 Fault Injection:** `fault`, `effects`, `schedule` (controlled interleavings, VirtualNetwork & SIGKILL/SQLite rollback campaigns).
- **V7 Model Checking:** `tlc` (TLA+ exhaustive coverage + spurious trace classification), `z3` (SMT-LIB spec quality & SAT non-vacuity).
- **V8 Theorem Proving:** `lean` (Lean 4 proof receipt closure, theorem parity & pinned alignment).
- **Meta-Verification & Alignment:** `mutation`, `python_mutation`, 3-target red-team mutation matrix (`mutants`, `calibration`), `vstack-anchors`, `verify_trust_boundary`.
- **Design & Accessibility:** `visual`, `browser` (overflow, interactive overlap, WCAG AA contrast, positive tabindex, design tokens, console/page errors, visual baseline comparison), `journey`, `evaluate_perf_profile`.

## Upstream attribution

Indraloom vendors MIT-licensed utilities from [gstack](https://github.com/garrytan/gstack) (`src/indraloom/vendor/gstack`) and [VStack](https://github.com/hao-ai-lab/vstack) (`src/indraloom/vendor/vstack`), and draws architectural ideas from Superpowers, Spec Kit, Matt Pocock Skills, GSD, ECC, SDLC Harness, Trail of Bits Skills, and Liquid Spec. This is an architectural crosswalk, not a claim of feature parity.

## v2.4 Adaptive Verification Layer

Indraloom v2.4 preserves the unified runtime while pairing strict evidence contracts with agent-adaptive guidance (`native`, `assisted`, `guided`, auto-escalating only when level is omitted), atomic `--batch` stage submission, declared `custom:*` method recognition, cross-action interaction synthesis, semantic claim-targeted mutation (`oracle_insufficient`), persistent cross-diff review findings (`findings.json` with `reopened`), requirement coverage checks, and grouped recovery waves (`staleness_report`). See [docs/v24-adaptive-verification.md](v24-adaptive-verification.md) for schemas and honest proof boundaries.
