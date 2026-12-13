# Migration v1 -> v2, Compatibility & Packaging Matrix

This guide covers adopting Indraloom 2.0 assurance features without breaking existing v1 policies, verifying package distribution, and rolling back safely.

## 1. Opt-in v1 -> v2 Migration

1. Keep your immutable v1 backup (`indraloom.toml` with `version = 1`). All v1 check kinds, schemas, exit codes (`0=pass`, `1=fail`, `2=inconclusive`), and CLI flags remain unchanged.
2. Add an approved `assurance/manifest.json` sidecar (schema `indraloom.assurance.manifest/v2`) and start in **`observe` mode**:
   ```toml
   version = 2

   [assurance]
   manifest = "assurance/manifest.json"
   mode = "observe"
   ```
   In `observe` mode, Indraloom computes and reports `assurance.unmet_obligations` while preserving the existing gate decision.
3. Promote to **`mode = "enforce"`** only after calibration, negative-control verification, and maintainer review: missing critical obligations then fail or mark the gate `inconclusive`.
4. Never silently upgrade v1 reports to claim v2 satisfaction; re-run verification after enabling `version = 2`.

## 2. Rollback Procedure

1. Restore the pinned v1 `indraloom.toml` (`version = 1`), removing `[assurance]`.
2. Re-run `indraloom verify -j 2` on the restored snapshot so only fresh v1 evidence gates downstream steps.

## 3. SBOM & Zero Core Dependencies

- **Core (`indraloom` package):** Zero third-party runtime dependencies (`dependencies = []` in `pyproject.toml`; pure Python 3.11+ standard library).
- **Optional extras:** `property` (`hypothesis>=6.100`), `visual` (`pillow>=10`), `browser` (`playwright>=1.49`), all with upstream licenses preserved.
- **Vendored utilities:** MIT-licensed helpers from `gstack` and `vstack` inside `src/indraloom/vendor/` with explicit `LICENSE` and `NOTICE` files shipped in both wheel and sdist artifacts (see `THIRD_PARTY.md`).

## 4. Platform, Toolchain & Host Verification Matrix

| Component / Host | Current Status on Release Candidate | Notes |
|---|---|---|
| Core stdlib + CLI + MCP (Python 3.12 Linux) | **Verified** | Clean wheel & sdist installs outside checkout pass |
| Property (`hypothesis`), Visual (`Pillow`), Browser (`Playwright` + Chromium) | **Verified (Linux)** | 0 skipped tests under `uv run --no-sync indraloom verify -j 2` |
| Python + Node.js (`v22`) cross-language port | **Verified (Linux)** | BigInt, Unicode NFC, null vs missing, TZ UTC, order |
| SMT Spec Quality (`Z3 4.16.0`) | **Verified (Linux)** | Tested with live `INDRALOOM_Z3` + fail-closed `inconclusive` fallback |
| macOS / Windows CI targets | **Unverified locally** | CI defines Linux matrix; non-Linux runners not exercised here |
| Live Lean 4 / Lake proofs (`P01`, `P02`) | **Verified (Linux)** | Live `leanprover/lean4:v4.16.0` proved 6/6 theorems; compiled `budget_ref` binary aligned 23/23 clean & caught `--buggy` at `m3` |
| Live TLC (`tla2tools.jar`) (`P03`) | **Verified (Linux)** | Live TLC exhaustive BFS passed `Recovery.cfg` (116 distinct/385 generated) & `RecoveryTwoJobs.cfg` (3608/14850) and caught R1 & R2 mutants |
| Multi-model live LLM benchmark (`E02`) | **Antigravity pilot + offline verified** | Offline deterministic A–E ablation + 2-subagent `antigravity/flash` pilot (`n = 2`, `9/9` blind oracle) verified in `benchmarks/ablation_e02/PILOT_REPORT.md`; billed multi-vendor API sweeps unexecuted |
| Claude / Codex / Gemini host integrations | **Protocol verified** | Tested locally via `integrate` & MCP protocol tests; live cloud hosts unverified |
