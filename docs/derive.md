# From requirements to executable examples

From this checkout:

```sh
uv run indraloom derive examples/derive/fees.py
uv run indraloom derive examples/derive/fees.py --requirements examples/derive/requirements.json --out drafts/fees
uv run indraloom --root drafts/fees verify
```

The first command parses Python without importing it. It finds top-level public functions, explicit raises, suggested verification methods and candidate integer boundary values. These are hints, not inferred business rules. In this example inspect 9, 10 and 11 around the free-shipping boundary. A human-supplied oracle provides the independent observations:

```json
[{"id":"shipping","function":"handling_fee","expect":"Free from ten items, reject negatives.",
  "examples":[{"args":[-1],"raises":"ValueError"},{"args":[9],"returns":2},{"args":[10],"returns":0}]}]
```

The second command creates a **new** draft directory with a source snapshot, normalized examples, generated unittest file and runnable TOML. It never changes existing policy. Review before running; verification imports and executes trusted Python. Use standalone synchronous functions with positional JSON arguments and JSON-serializable returns. Comparisons use sorted JSON; exceptions match a simple class name. No async, package-relative imports, custom fixtures, natural-language interpretation or automatic formalization. The `expect` text is a description, not the oracle. One command runs per rule; the count is not the number of individual examples. A draft is a snapshot: do not use it to certify a changed live module. Port reviewed tests into the owning project or regenerate in another directory.
