# TypeScript verification through the Indraloom plugin protocol

Run this trusted fixture in a **temporary copy**, not in the checkout. From the
repository root, with `indraloom` on PATH, Node 22 and npm 10 (POSIX shell):

```sh
work=$(mktemp -d)
cp examples/ts_verification/* "$work/"
cd "$work"
npm install --no-audit --no-fund
indraloom --json verify
```

Direct versions are pinned in `package.json`. npm resolves transitive versions
and writes a lockfile in the temporary directory; keep it to repeat with `npm ci`.
The CLI invokes `verify.mjs` once per check. Inspect `.indraloom/runs/<run>/`
for Vitest JSON, fast-check counts, Stryker's full mutation report and stderr.
The two Vitest invocations each select **one** named test; the other is skipped
by design. The plugin checks the selected test result and actual run counts.

- **property:** starting from zero, a stock change succeeds exactly for integer
  deltas 0 through 5 and leaves the expected balance. Inputs range from −8 to 8.
- **stateful:** `fc.commands` generates sequences of up to 20 changes. After
  every command, `fc.modelRun` compares acceptance and balance with an array
  model, including unchanged state on rejection.
- **mutation:** Stryker runs both tests, then mutates only `stock.ts`. The plugin
  requires a green baseline and a nonempty report with *every* mutant killed.
  Survivors, uncovered mutants, timeouts and runner errors cannot count as kills.

Expected: exit 0, seed 233, 100 property cases and 100 model sequences (482
transitions), 13 mutants killed, none surviving or uncovered. This measures the
fixture only, not line coverage, type checking, or a proof of correctness.

## Negative controls

In the temporary directory, run each command separately (each verification
should exit 1). First break the upper bound. Both properties fail and Stryker
rejects the baseline; this is not a mutant kill.

```sh
cp stock.ts original.txt
sed 's/next > 5/next >= 5/' original.txt > stock.ts
indraloom --json verify
```

Next, add a counter updated on acceptance but never asserted. The original
properties still pass; mutation alone must fail: 13 killed and 1 survivor
(ID 12, `this.changes -= 1`).

```sh
sed 's/units = 0;/units = 0; changes = 0;/; s/this.units = next;/this.changes += 1; this.units = next;/' original.txt > stock.ts
indraloom --json verify
mv original.txt stock.ts
```

After inspecting results, leave the temporary directory and delete that copy.
