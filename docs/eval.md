# Historical bug evaluation (`indraloom eval`)

Evaluate whether verification gates, skills, or agent workflows catch subtle bugs that pre-existing unit tests miss:

```sh
indraloom eval calibrate benchmarks/alpha_miner_historical/dataset_strict.json --strict
indraloom eval run benchmarks/alpha_miner_historical/dataset_strict.json --arms benchmarks/alpha_miner_historical/arms_baseline.json
```

- `calibrate` extracts each case's `parent_sha` and `fix_sha` into clean temporary directories (via `git archive`), checks whether `pre_existing_tests` missed the bug, verifies that `hidden_oracle_tests` fail on `parent_sha` and pass on `fix_sha` with structured pytest JUnit / unittest JSON grading (separating `valid`, `wrong_failure`, `invalid_fixture`, `infra_error`, `unsupported`, `unreproducible`), and evaluates any configured `indraloom_probe`.
- `run` executes each configured arm on an isolated `parent_sha` snapshot without exposing `hidden_oracle_files`, restores `pre_existing_tests` before regression checks, runs optional Indraloom gates, and scores `verified_fix`, `false_completion_rate`, `regression_rate`, `gate_blocks`, duration, and optional token/cost metrics.

## Strict E02 / H10 Paired Benchmark & Ablation Protocol

- **Split hygiene (`validate_split_hygiene`):** `calibration`, `training`, `regression`, and `held_out` sets must remain strictly disjoint, and published benchmark/evaluation cases (`01`–`08`, `budget`, `recovery`, and `av1`–`av8`) are forbidden in `held_out`. Missing splits never silently fall back to `calibration` or all rows.
- **Independent 3-valued grading (`_normalize_grader_outcome`, `_ratio_metric`):** Separates `blocked_correctly`, `false_acceptance_known_bad`, `false_block_known_good`, `agent_claimed_done_when_wrong`, and `runtime_receipt_issued_when_wrong` from `verified_fix` / `verified_task_success_rate` (pass/fail/inconclusive oracle outcomes, counting timeouts/infra errors as non-success, displaying `N/A` on zero denominators, and isolating `summary_by_split` views).
- **Scripted Q&A oracle & 3-arm conformance (`scripted_qa_oracle`, `run_paired_ablation`):** Reveals domain policy answers only when an arm explicitly raises matching decision keys, tracking `mandatory_decisions_confirmed` and `unnecessary_questions`. Supports both A–E research ablations and v2.3.1 3-arm comparison (`no_indraloom`, `v2.3.0`, `v2.3.1_hardened`) with oracle leak fields (`qa_bank`, hidden oracle files) stripped prior to arm invocation.
- **Authorization boundary:** Offline synthetic runs explicitly record `"mode": "scripted_offline_conformance"` / `"offline_deterministic"`, `"paid_live_llm_run": false`, `"live_llm_executed": false`, `small_sample_warning` when `n < 20`, and `cost_tokens: "N/A"`. Live multi-model LLM benchmarks require explicit owner budget & API authorization. See [`benchmarks/ablation_e02/PILOT_REPORT.md`](../benchmarks/ablation_e02/PILOT_REPORT.md) for the closed-loop Antigravity 2-subagent pilot (`n = 2`).
