# Exploration checks

Each case runs a trusted project-relative Python driver in a fresh interpreter, with the project root as working directory. This resets process memory, not files, services or databases. Use disposable test resources and reset them in the driver.

```toml
version = 1

[[checks]]
id = "roundtrip"
kind = "property"
driver = "roundtrip.py"
domains = { text = ["", "hello", "雪"], encoding = ["utf-8", "utf-16"] }
cases = 8
seed = 13
max_cases = 32
timeout = 15
```

`roundtrip.py`:

```python
import json
import sys

request = json.load(sys.stdin)
text = request["inputs"]["text"]
encoding = request["inputs"]["encoding"]
data = text.encode(encoding)
print(json.dumps({"ok": data.decode(encoding) == text,
                  "witness": {"encoded_hex": data.hex()}}))
```

The driver receives one JSON object on stdin with `kind`, zero-based `index` and the following fields:

- `property`: `inputs` and `seed`. Each field is sampled independently with replacement from its nonempty domain, in sorted field-name order. `seed` defaults to 0 (0 through 2⁶³−1). `cases` defaults to 32 and must be between 1 and `max_cases`. Repeated samples count; this is not exhaustive.
- `stateful`: `actions`, a sequence drawn from configured labels, e.g. `actions = ["open", "close"]`. The driver must execute the whole sequence from the initial state. The plan includes the empty sequence and every sequence through `depth` (1–64, default 3), shortest first. Two labels at depth 3 produce 15 cases.
- `fault`: `fault`, one configured label per case, e.g. `faults = ["offline", "timeout"]`. The driver must actually introduce the fault, check the response and include the exact label as `witness.injected`. Indraloom checks the reported label, not the underlying injection.

Action and fault lists must contain distinct nonblank strings and cannot be empty. Plans exceeding `max_cases` (default 256, range 1–10000) are rejected rather than sampled down. `timeout` (default 60 seconds) covers the entire check, not each invocation.

Exit zero and print only a JSON object with boolean `ok` and a nonempty `witness` object. Use stderr for diagnostics. A valid `false` stops the check and records the counterexample and witness. Invalid responses, crashes, truncated output or timeouts are inconclusive. The count includes only valid responses, including a failing case.

To replay, run the same driver from the project root with the saved `case-NNNN/request.json` redirected to stdin. Inspect the process logs in that case folder. Do not include secrets in inputs or logs.
