# Empirical Historical Bug Benchmark — `alpha_miner_consultant`

Executed against read-only `git archive` snapshots of `/home/son/alpha_miner_consultant` (`dataset.json`, 8 subtle production bugs). Zero edits were made to the target repository.

## 1. Calibration results (`indraloom eval calibrate`)

- **Total cases:** 8
- **Calibrated (hidden oracle fails on `parent_sha` AND passes on `fix_sha`):** **8/8**
- **Pre-existing tests passed on buggy `parent_sha` (bug escaped existing suite):** **6/6** cases with compatible pre-existing test files (`01`, `03`, `04`, `05`, `06`, `07`; cases `02` and `08` had no non-spec-breaking pre-existing suite)
- **Domain invariant probes (`indraloom_probe`) calibrated (caught bug on `parent_sha` AND passed on `fix_sha`):** **4/4** (`01-field-extraction`, `04-pp-unary-minus`, `05-pnl-cache-window`, `06-pp-desc-warning`)

| Case ID | Category | Parent SHA | Fix SHA | Pre-existing escaped? | Oracle buggy rc | Oracle fix rc | Invariant probe |
|---|---|---|---|---:|---:|---:|---|
| `01-field-extraction` | `parser-edge-case` | `39800515~1` | `39800515` | Yes | 1 | 0 | Caught bug & passed fix |
| `02-catalog-delta-prune` | `fault-handling` | `22f763f8~1` | `22f763f8` | No pre-existing | 1 | 0 | — |
| `03-pp-theme-non-pp` | `gate-logic` | `3613aab4~1` | `3613aab4` | Yes | 1 | 0 | — |
| `04-pp-unary-minus` | `spec-alignment` | `a7430fc3~1` | `a7430fc3` | Yes | 1 | 0 | Caught bug & passed fix |
| `05-pnl-cache-window` | `cache-boundary` | `6beaf178~1` | `6beaf178` | Yes | 1 | 0 | Caught bug & passed fix |
| `06-pp-desc-warning` | `multi-check-interaction` | `c71a6f80~1` | `c71a6f80` | Yes | 2 | 0 | Caught bug & passed fix |
| `07-corr-lock-starvation` | `concurrency-lock` | `5fb6d67f~1` | `5fb6d67f` | Yes | 1 | 0 | — |
| `08-final-selection-pairwise` | `portfolio-invariant` | `1c510a7e~1` | `1c510a7e` | Spec changed | 2 | 0 | — |

## 2. Deterministic Baseline Arm Comparison (`indraloom eval run --arms arms_baseline.json`)

| Arm | Fixed | Escaped | False completions | Regressions | Gate blocks | Duration (s) |
|---|---:|---:|---:|---:|---:|---:|
| `lazy_preexisting_only` | 0/8 | 8 | 8 (100.0%) | 0 | 0 | 24.48 |
| `indraloom_gated_lazy` | 0/8 | 8 | 4 (50.0%) | 0 | 4 | 24.08 |
| `historical_human_fix` | 8/8 | 0 | 0 (0.0%) | 0 | 0 | 0.33 |

## 3. Empirical Takeaways

1. **Pre-existing unit tests missed 100% of these subtle bugs (`6/6` escaped):** An agent stopping whenever existing tests pass (`lazy_preexisting_only`) produced a **100% false-completion rate (8/8)**.
2. **Indraloom invariant probes cut false completions to 0% where invariants were encoded:** For all 4 cases backed by a domain property/cache/interaction invariant probe (`01`, `04`, `05`, `06`), Indraloom blocked the false completion (`gate_blocks = 4`), cutting total false completions in half (`8/8 → 4/8`).
3. **Where Indraloom cannot substitute for engineering judgment:** The 4 remaining bugs without automated probes (`02` partial catalog API fault handling, `03` runner logging noise, `07` multi-thread lock contention starvation, `08` portfolio pairwise selection semantics) escaped because no domain invariant or fault probe had been authored for those seams yet. This empirically confirms Indraloom's boundary: *runtime gates enforce every encoded invariant without fail, while humans/agents remain responsible for authoring domain invariants for concurrency, fault modes, and business semantics.*

## 4. Running Live Coding Agent Arms (`agent_only` vs `agent_skills` vs `agent_indraloom`)

To benchmark live LLMs across all 3 arms with token/cost tracking, configure `INDRALOOM_EVAL_AGENT_CMD` and run:

```sh
INDRALOOM_EVAL_AGENT_CMD="claude -p --dangerously-skip-permissions" \
  uv run --no-sync indraloom eval run benchmarks/alpha_miner_historical/dataset.json \
  --arms benchmarks/alpha_miner_historical/arms_live_template.json
```
