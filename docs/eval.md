# Historical bug evaluation (`indraloom eval`)

Evaluate whether verification gates, skills, or agent workflows catch subtle bugs that pre-existing unit tests miss:

```sh
indraloom eval calibrate benchmarks/alpha_miner_historical/dataset_strict.json --strict
indraloom eval run benchmarks/alpha_miner_historical/dataset_strict.json --arms benchmarks/alpha_miner_historical/arms_baseline.json
```

- `calibrate` extracts each case's `parent_sha` and `fix_sha` into clean temporary directories (via `git archive`), checks whether `pre_existing_tests` missed the bug, verifies that `hidden_oracle_tests` fail on `parent_sha` and pass on `fix_sha` with structured pytest JUnit / unittest JSON grading (separating `valid`, `wrong_failure`, `invalid_fixture`, `infra_error`, `unsupported`, `unreproducible`), and evaluates any configured `indraloom_probe`.
- `run` executes each configured arm on an isolated `parent_sha` snapshot without exposing `hidden_oracle_files`, restores `pre_existing_tests` before regression checks, runs optional Indraloom gates, and scores `verified_fix`, `false_completion_rate`, `regression_rate`, `gate_blocks`, duration, and optional token/cost metrics.

## Strict E02 Paired Benchmark & Ablation Protocol

- **Split hygiene (`validate_split_hygiene`):** `calibration`, `training`, and `held_out` sets must be strictly disjoint, and published benchmark cases (`01`–`08`, `budget`, `recovery`) are forbidden in `held_out`.
- **Two separated questions:** Gate-only false-accept / false-reject rates over labeled valid vs buggy patches are reported separately from `verified_task_success_rate` (which requires passing independent hidden oracles, counts timeouts/infra errors as non-success, and returns `None`/`N/A` on zero denominator).
- **Arms A–E and ablations (`run_paired_ablation`):** Supports paired `(case, seed)` comparison under shared budgets (`A`: baseline, `B`: +selective guides, `C`: +machine obligations/gates, `D`: +bootstrap, `E`: +full workflow, plus targeted ablations disabling analysis/DRT/challenge) while stripping hidden oracle fields before arm invocation.
- **Authorization boundary:** Offline synthetic runs explicitly record `"mode": "offline_deterministic"`, `"live_llm_executed": false`, `small_sample_warning` when `n < 20`, and `token_source = "self_reported_offline"`. Live multi-model LLM benchmarks require explicit owner budget & API authorization. See [`benchmarks/ablation_e02/PILOT_REPORT.md`](../benchmarks/ablation_e02/PILOT_REPORT.md) for the closed-loop Antigravity 2-subagent pilot (`n = 2`).
