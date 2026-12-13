# Python mutation checks

The [example](../examples/mutation) tests an age threshold and a membership requirement.
From that directory run `indraloom run`. The three changes are `>=` to `>`, `18` to `19`,
and `and` to `or`. The test should catch all three.

```toml
version = 1

[[checks]]
id = "eligibility"
kind = "python_mutation"
source = "policy.py"
include = ["test_policy.py"]
argv = ["python3", "-m", "unittest", "test_policy"]
fingerprint = "FAIL: test_eligibility"
limit = 10
```

`source` is automatically included. Set `include` to a list of project-relative paths
(`[]` is allowed). Directories contribute Python files recursively. List `.txt`, `.csv`
or `.json` fixtures individually. Use only reviewed inputs without secrets. Hidden paths,
common credential names, caches, `venv` and `node_modules` are excluded from directory
scans. Symlinks are rejected. Names alone cannot identify all secrets.

Each `argv` runs in a fresh temporary copy with `PYTHONPATH` set to that copy. Use
relative test paths and ensure imports resolve to the copy, not an installed package.
The command is trusted, **not sandboxed**: it inherits other environment variables and
can still read or modify files elsewhere. `timeout` applies per invocation (default 60 s).

The baseline must exit zero without the literal `fingerprint` on either stream.
Each mutant changes one token in source order: `<` ↔ `<=`, `>` ↔ `>=`, `==` ↔ `!=`,
`True` ↔ `False`, `and` ↔ `or`, or a plain decimal integer incremented by one.
Strings and comments are not searched. `limit` selects the first N sites (default 20).
`details.available` reports the total. A pass covers only attempted mutants, not every
possible bug. Different changes can have equivalent behavior.

- **Killed:** exit 1–255 with the fingerprint. Choose a specific assertion failure,
  not text common to unrelated errors.
- **Survived:** exit zero without the fingerprint. Any survivor fails the check.
- **Error:** other outcomes, including timeouts and truncated logs. Without survivors,
  errors, unusable baselines and empty site sets are inconclusive.

`count` counts attempted mutants, not the baseline. `details.mutants` records the
one-based line, zero-based column, tokens, exit evidence and outcome in run order.
Process logs are under `baseline` and `mutant-N` in the check output directory.
