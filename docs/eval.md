# Historical bug evaluation (`indraloom eval`)

Evaluate whether verification gates, skills, or agent workflows catch subtle bugs that pre-existing unit tests miss:

```sh
indraloom eval calibrate benchmarks/alpha_miner_historical/dataset.json
indraloom eval run benchmarks/alpha_miner_historical/dataset.json --arms benchmarks/alpha_miner_historical/arms_baseline.json
```

- `calibrate` extracts each case's `parent_sha` and `fix_sha` into clean temporary directories (via `git archive`), checks whether `pre_existing_tests` missed the bug, verifies that `hidden_oracle_tests` fail on `parent_sha` and pass on `fix_sha`, and evaluates any configured `indraloom_probe`.
- `run` executes each configured arm on an isolated `parent_sha` snapshot without exposing `hidden_oracle_files`, restores `pre_existing_tests` before regression checks, runs optional Indraloom gates, and scores `verified_fix`, `false_completion_rate`, `regression_rate`, `gate_blocks`, duration, and optional token/cost metrics.
