# Governance, attestation, and sandboxing

## Attestations (`attest` & `audit`)

Generate a tamper-evident attestation binding a fresh full passing `report.json` to its policy hash, subject hash, and optional Git `HEAD`:

```sh
indraloom attest .indraloom/runs/<run>/report.json --out .indraloom/attestations/release.json
INDRALOOM_ATTEST_KEY="..." indraloom attest .indraloom/runs/<run>/report.json --key-env INDRALOOM_ATTEST_KEY --out .indraloom/attestations/release.json
```

Verify freshness, policy pins, and optional HMAC-SHA256 signatures:

```sh
indraloom audit .indraloom/runs/<run>/report.json --policy-pin <POLICY_SHA256> --attestation .indraloom/attestations/release.json --key-env INDRALOOM_ATTEST_KEY
```

## Optional command sandboxing

`command` and `junit` checks support `sandbox = "bwrap"` (Bubblewrap read-only root bind + `--unshare-net`) or `sandbox = "env"` (`INDRALOOM_SANDBOX_CMD` prefix). Requested sandboxes always fail closed if unavailable.

## Completion receipts, external storage & troubleshooting limits (v2.3.1)

- `indraloom task finish [TASK_ID]` issues `indraloom.completion_receipt/v1` binding `(repo_id, worktree_id, task_id, attempt, policy_digest, subject_digest, binding_digest, stage_digests)` outside the checkout under `store://`. `indraloom task audit <receipt-ref>` rejects stale snapshots, cross-worktree/cross-repo replays, and invalidated attempts/decisions.
- External overlays (`worktree_storage_root(root) / "config.toml"`) combine monotonically with team `indraloom.toml` policies (`storage.merge_configs_monotone`) and cannot weaken `version = 2` or `mode = "enforce"`.
- **Self-attestation & certification boundary:** Local/external runs without a trusted external CI runner and protected HMAC signing key (`--key-env` held outside agent control) provide deterministic structural integrity and drift detection, not independent third-party release certification. When release profiles (`--profile release` or `scripts/release_verify.py`) verify multi-job gates, `verify_bound_job_receipts` binds every required release job receipt `(commit_oid, target_digest, worker_name, passed)` cleanly.
- **Troubleshooting common blocks:**
  - `unbound_required_obligations`: Run `indraloom obligations --task-id <id>` or follow generated `write_checker` `work_items`, bind real checks (with valid negative controls) into `assurance/manifest.json`, and rerun `verify`.
  - `awaiting_user`: List open multi-part items with `indraloom task questions <id>` and supply complete answers via `indraloom task answer <id> --question <qid> --answer "..."`.
  - `revalidate_required` after `indraloom migrate`: Re-run `indraloom verify --task-id <id>` and re-complete invalidated review checkpoints instead of promoting unverified legacy receipts.
