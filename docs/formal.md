# Formal checks

Copy these tables into `indraloom.toml` in a project containing `examples/formal/`.
Install the relevant external tools separately. No solver comes bundled.

```toml
[[checks]]
id = "toggle"
kind = "tlc"
file = "examples/formal/Toggle.tla"
cfg = "examples/formal/Toggle.cfg"
# jar = "tools/tla2tools.jar"
timeout = 60

[[checks]]
id = "identity"
kind = "lean"
file = "examples/formal/Identity.lean"
theorem = "identityNat"

[[checks]]
id = "bounds"
kind = "z3"
file = "examples/formal/bounds.smt2"
expected = "unsat"
```

`file`, `cfg` and `jar` must resolve inside the project. Each check accepts
`executable` (one command name or path, no flags) and `timeout` (seconds,
default 60). Run only trusted files and tools: Lean can execute code, and
tool transcripts are evidence, not tamper-proof certificates.

- **TLC:** `tlc` on PATH, or `java -cp <jar> tlc2.TLC` when `jar` is set.
  `executable` replaces Java in the latter case. Use uppercase cfg directives
  starting on separate lines: `SPECIFICATION` or `INIT` plus `NEXT`, and
  at least one invariant or temporal property. The check requires the English
  breadth-first model-checking banner, successful completion, positive final
  state counts, an empty queue and the finish line. Simulation does not count.
  `count` is the number of distinct states. This covers only the configured
  model, including its bounds and constraints, subject to TLC fingerprint risk.
- **Lean 4:** `lean --stdin` checks the source followed by `#print` and
  `#print axioms` for a simple, optionally qualified theorem name. Use a
  self-contained file or configure imports in the environment. The printed
  declaration must be a theorem. Only `propext`, `Classical.choice` and
  `Quot.sound` are allowed as dependencies; `sorry` warnings also fail.
  This checks the named theorem, not whether it expresses the intended claim
  or originates in this file. Avoid duplicate print commands.
- **Z3:** `z3 -smt2 -in` receives the SMT-LIB source. Use one `(check-sat)`
  and set `expected` to `sat` or `unsat`. The example asks for an integer
  strictly between zero and one. Use plain identifiers and no strings, echo,
  include, exit or additional queries. Only a single definitive answer counts;
  `unknown` is inconclusive. A contrary answer fails.

Lean and Z3 count one verified theorem or definitive answer, respectively.
A nonzero tool exit fails. Missing tools, timeouts, truncated logs, invalid
adapter inputs, unexpected stderr on success and unrecognized success formats
are inconclusive. Inspect the process logs for diagnostics. The unit tests use
fake transcripts; run the examples with your installed versions before relying
on the output format.
