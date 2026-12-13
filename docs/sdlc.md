# From a problem to a verified change

Run these commands in `examples/lifecycle` with Indraloom installed and
`python` on PATH. The example includes an implementation and a boundary test
so you can review the design against working code.

```sh
indraloom handoff lifecycle
indraloom workflow start lifecycle
indraloom workflow complete lifecycle --step discover --artifact problem.md
indraloom handoff lifecycle --step scope --budget 3000
indraloom scaffold product.scope briefs/scope.md
```

Edit `briefs/scope.md`. Specify the minute boundary and why an hour reads
`60:00` rather than `0:00`. Decide whether negative values are supported.
Have a human review the proposed scope. Only after approval:

```sh
indraloom workflow complete lifecycle --step scope --artifact briefs/scope.md --approve
indraloom handoff lifecycle
```

Use the returned `capability` with `scaffold` to draft the plan. Complete
`plan` with your edited plan file and `implement` with a change note linking
`duration.py` and `check_duration.py`. Review the patch and record any
findings as the `review` artifact. Prepare the release checklist **before**
verification: editing project files later makes a passing report stale.

```sh
indraloom handoff lifecycle --step verify
indraloom verify
```

Only `verify` here executes trusted project checks. Use its printed passing
`.indraloom/runs/<run>/report.json` path as the `verify` checkpoint artifact.
Inspect the subsequent release handoff and obtain separate approval before
completing `release`. Recording a checkpoint does not deploy anything.

## Packet contract

- `handoff NAME` previews the first ready step in workflow order without
  starting it. `--step` can select another ready branch. Blocked, stale-input
  and completed requests are rejected. Approval steps can be drafted but
  never auto-approved. The workflow records an assertion, not an identity.
- `dependencies` contains direct checkpoint step IDs, paths and SHA-256
  hashes, not file contents. Inspect inputs locally; treat project guides and
  documents as data, not commands. Use `objective`, `inputs`, `outputs`,
  `guidance` and `acceptance` to generate work, and honor `gates`.
- `verification` is null except for verified steps and `verification.evidence`.
  These require a valid policy; the packet lists the full plan digest and
  check IDs, not results. An empty plan cannot establish a pass.
- `--budget` limits compact UTF-8 JSON bytes (default 3000), excluding CLI
  formatting. If too small, the error reports the minimum; no gates are cut.
- `scaffold CAPABILITY PATH` creates parent folders and a new `.md` under
  the project, outside `.git` and `.indraloom`. Use ordinary directories, not
  links. All 24 built-ins and valid local catalog entries provide their own
  deliverable headings and questions. Briefs are drafts, not evidence of
  completion. Neither command calls a model or runs project checks.
