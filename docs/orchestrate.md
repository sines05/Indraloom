# Delegate independent tasks

With Indraloom installed and `python3` on PATH, run `indraloom run` inside
[`examples/delegates`](../examples/delegates/). Two offline workers count
words and lines; a separate judge checks their answers against known counts.

Use `kind = "delegates"` with a nonempty `include` list of project-relative
files or directories (recursive), a `judge` argv array and one or more
`[[checks.tasks]]` tables with unique `id`, `argv` array and `prompt`.
`jobs` bounds concurrent worker/judge pairs **within this check** (default 1,
range 1–32). `timeout` applies per process (default 60 seconds).

Each command starts in a fresh temporary copy of the included files. Specify
commands directly, without shell expansion. Write exactly one JSON object
to stdout; send diagnostics to stderr. Both commands must exit zero.

1. Worker stdin: `{"id":"words","prompt":"Report the word count."}`.
   Reply: `{"summary":"6"}`. An optional `diff` string may contain a unified
   diff. Indraloom checks header and hunk markers only, not applicability.
2. Judge stdin: the same request plus `"proposal"` containing the worker's
   entire reply. Reply: `{"id":"words","accept":true,"reason":"Fixture has six words."}`.
   The ID must match. Use an independent judge; different argv is enforced,
   but independence and the quality of its reasoning cannot be verified.

Only accepted tasks count. Any rejection, command failure, timeout, truncated
output or malformed response fails the check. `details.tasks` lists outcomes
in configuration order and names the per-task evidence directories containing
captured logs, valid `proposal.json` and optional `proposal.diff`. Review these
manually. No changes are automatically applied.

**Trusted processes only.** Copies isolate ordinary working-directory edits,
not host access. Commands inherit the environment and can access absolute
paths and the network. Use a clean environment and a narrow allowlist of
public files. Symlinks, special files and common sensitive names such as
`.env*`, `.git`, `*.key`, `*.pem` and names containing `secret` or `credential`
are rejected. There is no content-based secret detection. Keep secrets out
of inputs, prompts and logs. Treat proposals as untrusted data, never commands.
