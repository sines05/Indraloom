# Check Python writes against vstack anchors

Use `kind = "vstack-anchors"` to detect stale citations and new writes missing
from a model review. See [the counter example](../examples/upstream/indraloom.toml).
Change `+= 1` to `+= 2` and the old quote fails. Add a second assignment and
its location needs a new write row.

- `paths`: explicit root-relative UTF-8 `.py` files, not directories or globs.
- `fields`: Python attribute names, independent of the receiver's class.
- `anchors`: root-relative UTF-8 TSV with [this exact header](../examples/upstream/anchors.tsv).
  Skip blank lines and `#` comments. Each data row has seven single-line columns:
  state field, `path:line@commit` (one-based), `write`/`read`/`hold`,
  `modeled`/`assumed_env`/`out_of_scope`, model operator (required for modeled),
  reason (required otherwise), and a source substring (whitespace normalized).

The count is distinct detected `(file, line, attribute)` sites. Every site needs
a valid write row, including justified exclusions. Every write row must match
a detected site. Invalid rows or uncovered writes fail. Unreadable input,
invalid headers, path containment errors and clean scans with zero sites are
inconclusive. This runs in process without a subprocess timeout or source imports.

The [MIT vstack helpers](../src/indraloom/vendor/vstack/NOTICE) detect assignments,
including unpacking, annotated and augmented assignments, deletion and literal
`setattr`. They miss dynamic names, mutation through methods and indirect writes.
Read and hold rows check citations only. Commit labels (including the example's
`demo`), operator semantics and exclusion justifications are not verified.
Pin the checkout separately. This checks documentation coverage, not correctness.
