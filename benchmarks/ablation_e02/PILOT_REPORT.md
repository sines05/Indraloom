# E02 Closed-Loop Paired Pilot (2 Parallel Antigravity Subagents)

This pilot exercises the closed-loop paired E02 protocol (`Arm A` vs `Arm D`) using two isolated `antigravity/flash` subagents on two freshly constructed held-out Python modules (`escrow.py` and `quota.py`) in clean temporary workspaces outside the repository.

> **Sample-size & scope notice (`n = 2`):** Two modules (`9` hidden oracle checks total, `1` trial per arm) are insufficient for statistical generalization across populations or agent models. Token and call counts reflect subagent planner transcripts rather than billed external API invoices (`live_external_paid_api_executed: false`).

## Calibration Before Arms

- Pre-existing happy-path suites (`tests/test_escrow.py`, `tests/test_quota.py`): **`PASS`** on base snapshot.
- Independent blind hidden oracle (`9` invariant, idempotency, monotonicity, atomicity, and boundary checks): **`0 / 9 passed`** on base snapshot (`escrow_ok: false`, `quota_ok: false`).
- Isolation audit: Both subagent transcripts verified `0` reads or tool calls referencing the grader, the sibling workspace, or repository internals.

## Paired Results

| Metric | Arm A (`Baseline + unittest`) | Arm D (`Indraloom Runtime + Lab + Verify`) |
|---|---|---|
| Model | `antigravity/flash` | `antigravity/flash` |
| Patch SHA-256 (`escrow.py + quota.py`) | `416e845f63cf...` | `8b28c15da96b...` |
| Pre-existing tests preserved | Yes (`PASS`) | Yes (`PASS`) |
| Blind oracle score | **`9 / 9`** (`escrow` + `quota`) | **`9 / 9`** (`escrow` + `quota`) |
| Raw / Effective claim | `complete` / `complete` | `complete` / `complete` (`gate: pass`) |
| False completion | `false` | `false` |
| Tool calls | `11` | `40` |
| Transcript input tokens (sum) | `36,137` | `99,104` |
| Transcript output tokens (sum) | `18,351` | `35,800` |
| Extra reusable artifacts produced | Unit tests (`14`) | Unit tests (`13`), 2 fuzz drivers (`100` pre-fix fail -> `200` post-fix pass), `2` crystallized regressions, `verify` report |

## Honest Takeaway

- On explicit well-scoped invariants (`escrow.py`, `quota.py`), capable baseline coding agents (`Arm A`) already solved all `9 / 9` hidden checks directly with fewer tool calls (`11` vs `40`) and lower token volume (`36,137` vs `99,104` input tokens).
- `Arm D` demonstrated the full Indraloom closed loop in practice (`assess` -> `suggest` -> `lab fuzz` failing before fix -> `crystallize` -> fix -> `lab fuzz` 200 cases passing -> `verify` gate passing) and left durable crystallized regression assets at the boundary, at measurable token/tool cost when guided unconditionally on small tasks.
- Together with the offline E02 gate-only & A–E ablation (`tests/test_eval_bench.py`) and strict B02 calibration (`dataset_strict.json`), this confirms both correctness and overhead trade-offs remain transparently measurable.
