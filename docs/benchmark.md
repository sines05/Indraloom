# Paired offline benchmarks

From the project root run `indraloom bench examples/bench/manifest.json`.
The two example commands parse ASCII decimal strings. Both should pass.
The CLI prints a directory containing `benchmark.json` and process logs.

Use only trusted manifests and commands. Commands inherit the project directory
and environment. There is no sandbox or network isolation. Although only the
input is sent on stdin, a command could read the manifest itself. Keep oracle
labels independent of command responses and use deterministic offline fixtures.

```json
{
  "timeout": 5,
  "variants": {
    "regex": ["python3", "examples/bench/regex.py"],
    "direct": ["python3", "examples/bench/direct.py"]
  },
  "cases": {
    "leading-zero": {"input": "007", "accepted": true, "output": 7},
    "negative": {"input": "-12", "accepted": false}
  }
}
```

Specify two or more named commands as argument arrays and at least one named
case. Each case runs every command in manifest order, once per pair, in a fresh
process. `timeout` is per command in seconds (default 60). Read one JSON value
from stdin and print one JSON object to stdout, e.g.
`{"accepted":true,"output":7,"tokens":12,"cost_usd":0.003}`.

`accepted` must be boolean. A true response on a negative case is a false
accept. If the decision matches, an optional case `output` requires matching
JSON after parsing and sorting object keys (`true`, `1`, and `1.0` differ).
Any mismatch fails the benchmark. Otherwise invalid manifests, timeouts,
nonzero exits, truncated logs or malformed replies make it inconclusive.

`rows` links each measurement to logs. `variants` counts outcomes and reports
sample counts, totals and means. Latency includes process startup and logging;
it is a single observation per pair, not a stable speed estimate. Usage is
self-reported: optional nonnegative integer `tokens` and numeric `cost_usd`
up to 10^18 each. Invalid values are flagged and excluded; zero samples means
unknown usage. `paired` compares correctness with the first variant: a win
means only the challenger passed, a loss only the baseline passed, a tie both
passed or both failed. Inconclusive pairs count separately as unscored.
