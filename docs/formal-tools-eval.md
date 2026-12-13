# Formal Verification Tools Evaluation (TLC vs Apalache vs TLAPS)

This note documents Indraloom 2.0's architectural assessment of TLA+ verification backends for the Recovery and concurrency protocols (`P03`), separated by capability, assumptions, and host tool availability.

## 1. Summary Comparison

| Tool | Verification Mode | Strengths in Indraloom | Limitations & Failure Modes |
|---|---|---|---|
| **TLC** | Explicit-state finite BFS model checker (`tla2tools.jar`) | Exhaustive finite-model exploration, action coverage reporting (`0`-hit guard detection), deadlock checking (`CHECK_DEADLOCK TRUE`), concrete counterexample state traces. | State-space explosion on >2 workers or unbounded counters; requires explicit `MaxSubmits` / finite sets; simulation mode (`-simulate`) cannot certify safety. |
| **Apalache** | Symbolic SMT-backed model checker (Z3 / JSON / ITF output) | Handles larger integer bounds and symbolic parameters; exports machine-readable ITF traces directly ingestible by `import_itf_trace` (`L03`). | Bounded model checking up to `length` by default unless inductive invariant `CInit` + `Inv` is proved; requires JVM + Apalache distribution. |
| **TLAPS** | Interactive deductive proof assistant (Isabelle / Zenon / SMT backends) | Unbounded safety theorems over arbitrary `Nat` counts and arbitrary worker sets. | High authoring effort; does not generate interactive counterexamples; independent axiom/obligation audit still required. |

## 2. Recommended Use in Indraloom

- **Default finite protocol checking (`P03`):** Use **TLC** in exhaustive BFS mode (`Recovery.cfg` for 2 workers / 1 job, `RecoveryTwoJobs.cfg` for 2 workers / 2 jobs) with deadlock checking enabled (`Done` stuttering terminal state explicitly modeled) and require `> 0` hit counts on `ReconcileTimeoutRelease`, `LoseResponse`, and `SubmitInitial`.
- **Symbolic trace generation (`L03` bridge):** Prefer **Apalache** (or Quint `--out-itf`) when emitting ITF JSON traces for `import_itf_trace(..., opt_in=True)`.
- **Unbounded properties (`P01` / TLAPS):** Keep unbounded numeric safety laws in **Lean 4** (or **TLAPS** when reasoning about TLA+ actions directly), never claiming unbounded safety from finite TLC runs.

## 3. Host Status

- Checked binaries on current host: `java` is present (`/usr/bin/java`), while `tla2tools.jar`, `apalache-mc`, `quint`, `tlaps`, and `lean`/`lake` are not pre-installed globally.
- Per repository policy, Indraloom fails closed (`inconclusive`) when required external jars/binaries are missing and never synthesizes mock execution proofs.
