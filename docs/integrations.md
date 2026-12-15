# Agent integrations and anti-laziness hooks

Use one trusted Indraloom installation and one server per project. The MCP server is strictly read-only: it never runs project checks, edits files, or triggers workflows. Execution, hooks, and approvals live in the CLI.

## Auto-generate host configs (`indraloom integrate`)

Preview configurations (dry-run by default) or pass `--write` together with `--plan-digest <digest>` from the preview. CLI `integrate` defaults to `--scope external` (zero files written inside the repository); pass `--scope local-files --confirm-local-files` for opt-in ignored sidecars or `--scope shared` for repository team files:

```sh
indraloom integrate claude-code --scope external
indraloom integrate claude-code --scope external --write --plan-digest <PLAN_SHA256>
indraloom integration status
indraloom integration audit --git
indraloom integration uninstall --id <INSTALL_ID> --write

# Team opt-in shared repository files:
indraloom integrate github-actions --scope shared --enforcement team-enforce
```

## Anti-laziness hooks & completion supervisor (`indraloom hook`, `indraloom supervise`)

- `indraloom hook stop`: Used by agent `Stop` hooks. Evaluates active task completion (`completion.evaluate_completion`): when `awaiting_user` (`completion: pending_user`), permits ending the turn so the agent can present blocking questions while keeping `completion_allowed: false`; otherwise blocks (`exit 1` or `2`) on missing stages/failures/missing active task (in enforce mode) or allows (`exit 0`) when a completion receipt or fresh full pass covers the current snapshot.
- `indraloom hook pre-commit`: Runs impact-scoped checks read-only against staged Git index (`git checkout-index`) without mutating `.git/objects`.
- `indraloom hook pre-push`: Runs full `verify` policy cleanly across multi-ref push targets (`--from-stdin` or `--ref`).
- `indraloom supervise --task-id <id> --require-completion -- <cmd>`: External completion supervisor wrapping coding-agent runs and returning deterministic 4-way verdicts (`allow_complete`, `allow_turn_pause_pending_user`, `block_incomplete`, `block_stale_or_failed`).
- `indraloom integration status` reports honest 6-axis per-host readiness (`detected`, `compatible`, `installed`, `loaded`, `activated`, `enforced`) without claiming enforcement for advisory-only hosts.

## Read-only MCP tools (stdio)

| Name | Required arguments | Result |
| --- | --- | --- |
| `catalog` | none | All capability entries |
| `search` | `query` | Up to five ranked entries |
| `plan` | none | Full verification plan, not test results |
| `explain` | `id` | One check from the full plan, including selection reasons |
| `workflow_status` | `name` | Read-only progress snapshot |
| `inspect` | none | Detected stack, adapters, workflows, configured checks, and missing dependencies |
| `doctor` | none | Live check of optional Python extras (`hypothesis`, `Pillow`, `playwright`) and external binaries |
| `suggest` | none | Stack- and diff-driven capabilities, workflows, environment readiness, and next actions |
| `impact` | `base` | Reverse dependency graph for Python and JS/TS changes |
| `handoff` | `name` | Bounded read-only brief for the next ready workflow step |
| `assess` | `task` | Monotone risk assessment and compiled obligations for a task |
| `obligations` | none | Configured v2 assurance obligations without running checks |
| `task_route` | `intent` (opt `base`, `deliverable`) | Read-only dynamic workflow classification and composition |
| `task_status` | opt `task_id` | Read-only task snapshot and completion readiness verdict |
| `task_questions` | opt `task_id` | Read-only open and historical business decision questions |
| `task_next` | opt `task_id`, `level` | Read-only bounded next-step SDLC handoff packet |
| `integration_status` | none | Read-only external/local installation registry and drift audit |

Copy or load the packaged [SKILL.md](../src/indraloom/assets/skills/indraloom/SKILL.md) (synced identically with [integrations/skills/indraloom/SKILL.md](../integrations/skills/indraloom/SKILL.md)).
