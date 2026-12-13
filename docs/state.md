# Exploration drivers

See the runnable [checks](../examples/exploration/indraloom.toml) and [driver](../examples/exploration/driver.py).
Use one `[[checks]]` table per experiment. Set `id`, `kind`, and `driver` (a `.py` file relative to and inside the project). Each case runs in a new Python process using Indraloom’s interpreter, with the project root as working directory. This is **trusted code**, not a sandbox. Reset any shared files or databases in the driver.

- `property`: `domains` maps input names to nonempty lists of JSON values. Choose independently and uniformly by list position, with replacement, in sorted field order. `seed` defaults to 0 (0 through 2^63−1); `cases` defaults to 32 (positive). Duplicates count. Request example: `{"kind":"property","index":0,"seed":0,"inputs":{"x":3}}`.
- `stateful`: `actions` lists distinct nonblank names. Visit every sequence from the empty sequence through `depth` (default 3, range 1–64), shortest first, in declared action order within each length. Replay from fresh state and compare to a reference model. Request example: `{"kind":"stateful","index":1,"actions":["push"]}`.
- `fault`: `faults` lists distinct nonblank names. Run each once in order. Request example: `{"kind":"fault","index":0,"fault":"timeout"}`. The driver must inject the named condition into a real call path, e.g. by substituting a failing reader. Record `witness.injected` at the injection site; it must equal the requested name. This is driver testimony, not external verification of injection.

All kinds require nonempty domains or label lists. `max_cases` defaults to 256 (1–10000). Larger plans are rejected before execution, not sampled. `timeout` defaults to 60 seconds shared across all invocations.

Read one JSON object from stdin. Exit zero and write only one JSON object to stdout, even on an invariant violation. Include boolean `ok` and a nonempty `witness` object with concrete observations, e.g. `{"ok":false,"witness":{"expected":3,"actual":4}}`. Send diagnostics to stderr. Crashes, timeouts, truncated logs and invalid evidence are inconclusive, not counterexamples. Count includes only witnessed cases. The first witnessed violation stops execution; `details.counterexample` contains the request and `details.witness` the observation.

Each case saves its input in `case-NNNN/request.json` under the check output directory. Replay from the same project root and environment with the same interpreter, for example:

```sh
python driver.py < /path/to/check-output/case-0003/request.json
```

Use exact saved requests rather than relying on seed stability across Python versions. A pass covers only the tried inputs and specified bounds, not arbitrary executions.
