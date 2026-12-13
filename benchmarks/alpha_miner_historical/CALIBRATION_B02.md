# Historical Bug Benchmark — `B02` Strict Calibration & Structured Grading

This document records the `B02` structured-grading upgrade against `/home/son/alpha_miner_consultant` (`git archive` snapshots only; legacy `dataset.json` and `REPORT.md` remain unmodified for historical comparability).

## 1. Findings on Legacy `dataset.json` Under `--strict`

Running `indraloom eval calibrate benchmarks/alpha_miner_historical/dataset.json --strict` immediately surfaced the two `rc = 2` failures that simple exit-code calibration (`returncode != 0`) previously masked:

- **6/8 strictly calibrated (`01`, `02`, `03`, `04`, `05`, `07`):** Call-phase behavioral failures (`rc = 1`, `AssertionError`).
- **2/8 classified `wrong_failure` (`06-pp-desc-warning`, `08-final-selection-pairwise`):**
  - `06-pp-desc-warning`: `tests/test_pp_themes.py` failed during pytest **collection** (`rc = 2`) with `ImportError: cannot import name 'pp_description_missing' from 'alpha_factory.policies.pp_themes'` (an internal helper added in `c71a6f80`). When `tests/test_lane_cross_record.py` runs alone, it executes and fails on the behavioral assertion `test_no_theme_warning_when_pp_description_is_missing` (`rc = 1`).
  - `08-final-selection-pairwise`: `tests/test_final_selection_farm.py` failed during pytest **collection** (`rc = 2`) with `ImportError: cannot import name 'select_ranked_candidates' from 'alpha_factory.workflows.final_selection'` (introduced in `1c510a7e`). When `tests/test_consultant_final_selection.py` runs alone, it fails on 17 behavioral selection assertions (`rc = 1`).
- **Observation on `05` (`probe_pnl_cache.py`):** In `6beaf178~1`, `CachedPnlFetcher.__init__` lacked the `window_end` parameter, causing `probe_pnl_cache.py` to fail with `TypeError` on `parent_sha` and pass cleanly on `fix_sha` (`probe_expected_error_type` lists `["TypeError", "AssertionError"]` explicitly in `dataset_strict.json`).
- **Observation on `07` (`test_consultant_correlation_lock_scope.py`):** On `5fb6d67f~1`, `WQ_CORRELATION_WALL_TIMEOUT` was not yet imported into `alpha_factory.workflows.runner`, so pytest raised `AttributeError` during `monkeypatch.setattr`; the standalone behavioral probe `probe_corr_lock_starvation.py` handles the optional attribute and fails cleanly on starvation (`AssertionError`).

## 2. Stratified `dataset_strict.json` & Handwritten Development Probes

`benchmarks/alpha_miner_historical/dataset_strict.json` pairs behavioral oracle files with explicit `expected_oracle_ids` / `expected_failure_types` and 8 handwritten domain probes (`probe_origin: "handwritten"`):

| Case ID | Pre-existing suite | Strict behavioral oracle | Probe file (`probe_origin = handwritten`) |
|---|---|---|---|
| `01-field-extraction` | Escaped (`pass` on buggy) | `AssertionError` (`9` failed) | `probes/probe_field_extraction.py` (`ExitCode(1)`, `COUNTEREXAMPLE`) |
| `02-catalog-delta-prune` | No pre-existing (oracle-only) | `test_partial_dataset_listing_never_prunes` (`AssertionError`) | `probes/probe_catalog_delta.py` (`AssertionError`) |
| `03-pp-theme-non-pp` | Escaped (`pass` on buggy) | `test_no_theme_warning_for_non_pp_alpha` (`AssertionError`) | `probes/probe_pp_theme_non_pp.py` (`AssertionError`) |
| `04-pp-unary-minus` | Escaped (`pass` on buggy) | `AssertionError` (`7` failed) | `probes/probe_unary_minus.py` (`AssertionError`) |
| `05-pnl-cache-window` | Escaped (`pass` on buggy) | `test_wq_client_pnl_cache_reuses_rows_covering_the_self_correlation_window` | `probes/probe_pnl_cache.py` (`TypeError` / `AssertionError`) |
| `06-pp-desc-warning` | Escaped (`pass` on buggy) | `test_no_theme_warning_when_pp_description_is_missing` (`AssertionError`) | `probes/probe_pp_desc_warning.py` (`AssertionError`) |
| `07-corr-lock-starvation` | Escaped (`pass` on buggy) | `test_slow_prod_poll_on_first_alpha_does_not_exhaust_second_alpha_self_budget` | `probes/probe_corr_lock_starvation.py` (`AssertionError`) |
| `08-final-selection-pairwise` | No comparable pre-existing (oracle-only) | `test_global_chain_allows_uncorrelated_ends_of_one_component` (`AssertionError`) | `probes/probe_final_selection_pairwise.py` (`AssertionError`) |

Stratification denominators: `with_pretests_total = 6` (`6/6` escaped), `without_pretests_total = 2` (`02`, `08`). All probes in this batch are handwritten against task specifications without disclosing historical fix patches during evaluation (`eval_bench.py` strips `fix_sha` unless `allow_oracle_patch = true`).

## 3. Verified Strict Calibration Run (`dataset_strict.json`)

- Command: `indraloom eval calibrate benchmarks/alpha_miner_historical/dataset_strict.json --strict`
- `schema`: `2`, `status`: `pass`
- `dataset_digest`: `e44fa8d8e706be08e34cc7e403ef16e6ebd4f7acd1dd071abf59d8885d201c27`
- `calibrated_count`: `8/8` (`oracle_valid_count`: `8/8`)
- `indraloom_probes_valid_count`: `8/8` (`probe_origins.handwritten`: `8/8` valid)

