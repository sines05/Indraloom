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
