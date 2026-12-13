# Alpha Miner Historical Bug Benchmark

A calibrated, strictly read-only benchmark of 8 subtle historical bugs from `/home/son/alpha_miner_consultant` (covering parser edge cases, fault handling, gate logic, spec alignment, temporal cache boundaries, multi-check interaction, concurrency lock contention, and portfolio selection invariants).

## Commands

```sh
# 1. Calibrate negative/positive controls and domain probes
uv run --no-sync indraloom eval calibrate benchmarks/alpha_miner_historical/dataset.json

# 2. Run deterministic baseline arms (lazy, gated-lazy, historical fix control)
uv run --no-sync indraloom eval run benchmarks/alpha_miner_historical/dataset.json \
  --arms benchmarks/alpha_miner_historical/arms_baseline.json
```

See [REPORT.md](REPORT.md) for measured empirical results and [arms_live_template.json](arms_live_template.json) for running live `agent_only` vs `agent_skills` vs `agent_indraloom` evaluations.
