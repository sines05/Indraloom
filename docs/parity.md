# Lexical JSON parity

Run `uv run indraloom --root examples/parity verify` with Node 22.23.2 or compatible `--experimental-strip-types` support. See [configuration](../examples/parity/indraloom.toml) and [source provenance](../THIRD_PARTY.md). No npm packages required.

`kind = "json_parity"` compares pairs of **JSON strings** in `cases`, each with `id`, `reference`, `candidate`. Token whitespace is ignored; order, string escapes, number spelling and large IDs matter. This is not semantic equality. Optional `tolerances` name an exact case or cases, a JSON pointer, an `abs` and/or `rel` bound, a reason of at least ten characters, and optional quoted ISO `expires` date. `*` matches a whole array index. Expired or overlapping rules and malformed inputs cannot pass. `details.cases` records used tolerances and first differences. Inputs are fixed examples, not freshly captured process output. Use differential checks for two live commands.
