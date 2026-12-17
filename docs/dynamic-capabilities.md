# Dynamic capabilities: discover, then verify

A discovery capability adds proposed obligations to the external ledger for the
current worktree. It does not create checks, satisfy obligations, or change
policy. Indraloom does not run analyzers while loading, planning, or verifying.

## Register and run an analyzer

For example, put this manifest at `tools/bounds/capability.json` and the analyzer
at `tools/bounds/analyzer.py`:

```json
{
  "schema": "indraloom.capability/v1",
  "id": "bounds",
  "argv": ["python", "analyzer.py"],
  "inputs": ["app.py"]
}
```

From the project root (or with `--root <project>` before `capability`):

```sh
indraloom capability register tools/bounds/capability.json
indraloom capability validate bounds
indraloom capability run bounds
indraloom capability list
```

- `register` records the manifest without executing it. The manifest path is
  relative to the project root.
- `validate` checks configuration and digests without executing anything. It is
  not a security review or approval to run the analyzer.
- `run` executes the analyzer in a temporary copy of the project. The script
  path in `argv` is relative to the manifest directory; the process working
  directory and `inputs` paths are relative to the copied project root.
- `list` reads the worktree ledger without running analyzers or changing state.

The analyzer reads one JSON object on stdin:

```json
{"schema":"indraloom.discovery_request/v1","id":"bounds","inputs":["app.py"]}
```

It writes one JSON object to stdout. For example:

```json
{
  "schema": "indraloom.discovery/v1",
  "proposals": [
    {
      "id": "O-BOUND",
      "invariant_id": "INV-BOUND",
      "claim": "clamp returns an integer in [0, 100] for each integer input from -200 through 200",
      "check": "bound-proof"
    }
  ]
}
```

Running a capability requires assurance v2 in `enforce` mode. The entire
proposal batch is recorded or rejected together. Use a new obligation ID and a
new invariant ID for each new proposal; neither may collide with the policy.
An analyzer cannot report a passing verdict. An identical proposal is safe to
repeat, but an existing proposal ID cannot change its invariant, claim, or
check binding. Rerun after declared inputs change to refresh discovery coverage.
If the analyzer changes, re-register the same ID and manifest path first.
Omission on rerun does not delete obligations.

## Bind independent evidence

A proposed obligation without a valid check binding blocks a full pass. In the
active policy, define `bound-proof` as an ordinary custom check:

```toml
[[checks]]
id = "bound-proof"
kind = "custom"
method = "custom:bounds"
artifact = "checks/bounds/artifact.json"
positive = "checks/bounds/positive.json"
negative = "checks/bounds/negative.json"

[checks.declaration]
claim = "clamp returns an integer in [0, 100] for each integer input from -200 through 200"
assumptions = ["integer inputs in the declared range"]
observables = ["bounded_integer_result"]
independent_checker = "checks/bounds/checker.py"
positive_controls = ["known implementation respects both bounds"]
negative_controls = ["known implementation exceeds a bound"]
scope = "app.py"
uncovered_limits = ["inputs outside the declared range"]
artifact_kind = "bounds_case_set"
exit_criteria = "all 401 inputs return integers in range"
```

The declaration's `claim` must match the proposal. Write a separate Python
checker and add its project-relative path to `assurance.trust_policy.trusted_verifiers`.
The host operator must review the checker and pin its SHA-256 in
`INDRALOOM_TRUSTED_CHECKER_SHA256`. The checker must use the actual subject
source and distinguish known-good from known-bad controls. For this example,
it could test the same bounded input domain on the real implementation and on
distinct control implementations. An analyzer's assertion, a precomputed
verdict, or a fixture label is not evidence. See the
[custom check protocol](v24-adaptive-verification.md#5-evidence-protocols).

Use `indraloom obligations` to inspect bindings and gaps, then run
`indraloom verify` for a full verification decision. Existing policy obligations
still apply.

## Try the end-to-end fixture

From the source checkout, run `uv run --no-sync python -m unittest tests.test_dynamic_flow`.
The fixture creates a temporary project with an allocator, analyzer and checker.
It exercises `task finish` and `task audit`, then changes one boundary in the
allocator. The ordinary unit case stays green; the discovered check rejects the
regression. See [the fixture](../tests/test_dynamic_flow.py) for the actual protocol.

## Trust limits

The registry is local to this worktree and Indraloom state directory. A new
checkout or CI worker must register and run discovery separately; do not treat
it as a portable policy. A run is additive: review the analyzer before running
it. Discovery has a 30-second timeout and a 1 MiB limit per output stream.
Include all relevant source files in `inputs`; imports and host tools are not
automatically pinned. The registry is capped at 2 MiB.


Only run code you trust. The temporary copy keeps ordinary writes out of the
checkout; it is not an OS security boundary. Analyzer output is a candidate
obligation, not trusted evidence or proof that the analyzer found every relevant
obligation. The separate, host-pinned checker is a trust dependency, and a passing
bounded check establishes only its declared claim and bounds.
