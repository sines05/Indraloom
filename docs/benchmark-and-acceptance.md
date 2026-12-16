# Verification hardening — 2.3.3

## Local measurements (Linux x86-64, CPython 3.12.13, 8 workers)

Run `make bench-test` with dependencies installed, Node 22.23.2, Java 21, the pinned TLC jar, Lean 4.16.0, Z3 4.16.0 and Chrome. Verification-result caching is disabled in the runner. These observations are not CI timeouts or guaranteed speedups.

| Workload | Local measurement |
| --- | --- |
| Fast, 158 tests (one warmup then three runs) | 8.501, 8.852, 8.641 s; median 8.641 s |
| Full, 107 modules before the final HTTP-only assertion regression | 525 tests, 0 skipped, 95.008 s |
| CLI route / start / next / status / verify (warm medians) | 0.162 / 0.180 / 0.170 / 0.215 / 0.210 s |

The earlier 584.09 s baseline for `0526872` was reported for a smaller suite (427 tests). It was not independently remeasured under identical load. Check `tests/test_inventory.txt` for the final test IDs; run `make test-inventory` and review the diff after intentionally adding or removing tests. The full runner rejects missing or duplicate IDs, skips and unexpected successes. Portable CI does not substitute for the provisioned full release job.

## Reproduction and limits

- `scripts/smoke_workflow.py`: CLI from unborn Git through red/green verification, pre-commit index isolation, blocked premature finish, patch-ready receipt and stale audit rejection. This calls hooks directly, not a live agent host.
- `tests/test_v232_hardening_bootstrap.py`: real offline npm workspace links, cold and warm snapshots; a failed provision must not launch the command. `tests/test_v232_hardening_cache_runner.py` checks replacing an external verifier. Only pure source-anchor checks may reuse an opt-in cached result.
- `tests/test_v231_delegation_spec_review.py` and `tests/test_v232_hardening_risk_authority.py`: actor labels do not authorize a checkpoint; grants and answers are bound to context. Keep signer credentials outside the agent’s control. Processes sharing a user account do not provide cryptographic isolation.
- `tests/test_v232_hardening_review_repair.py`: a replacement review cannot erase open blockers. Host callbacks are trusted integrations, not a sandbox. `tests/test_v233_runner_evidence.py` checks invalid evidence in flat and nested requirements, including GET-only and status-only interactions.
- `tests/test_v232_formal_marketplace.py`: TLC reachable-state graph vs. TypeScript/SQLite implementation, including disabled actions. The bounded marketplace traces cover 25 steps; removing either refund guard creates a mismatch. Budget and lease replay are separate bounded examples. No proof of arbitrary application code is implied.
- `examples/ts_verification/README.md`: local Vitest/fast-check/Stryker exercise, 100 properties, 100 sequences, 482 transitions, 13 of 13 mutants killed. A deliberately unasserted field produced a survivor. See [stack smoke tests](stack-smoke.md) for the more limited Java, Go and Rust checks.
- [Setup and recovery](setup.md): a Python package install alone does not install system tools. `indraloom setup --apply` defaults to full readiness. A missing capability is not an exemption.
