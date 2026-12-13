# Agent integrations and anti-laziness hooks

Use one trusted Indraloom installation and one server per project. The MCP server is strictly read-only: it never runs project checks, edits files, or triggers workflows. Execution, hooks, and approvals live in the CLI.

## Auto-generate host configs (`indraloom integrate`)

Preview configurations (dry-run by default) or pass `--write` to merge safely into existing files:

```sh
indraloom integrate claude-code        # .mcp.json + .claude/settings.json (Stop hook)
indraloom integrate cursor             # .cursor/mcp.json + .cursor/rules/indraloom.mdc
indraloom integrate codex              # .codex/indraloom.toml snippet
indraloom integrate gemini-cli         # .gemini/settings.json
indraloom integrate opencode           # opencode.json
indraloom integrate prime-agent        # .agents/skills/indraloom/SKILL.md + .prime/indraloom-mcp.json
indraloom integrate git-hooks          # .git/hooks/pre-commit & pre-push (# managed-by: indraloom)
indraloom integrate github-actions     # .github/workflows/indraloom.yml with --policy-pin
```

## Anti-laziness hooks (`indraloom hook`)

- `indraloom hook stop`: Used by agent `Stop` hooks. Immediately allows (`exit 0`, `reused: true`) if a fresh full passing report already matches the current project tree and policy; otherwise runs scoped verification (`HEAD`) and blocks (`exit 1` or `2`) with concise failure details so the agent cannot claim completion without evidence.
- `indraloom hook pre-commit`: Runs impact-scoped checks against `HEAD`.
- `indraloom hook pre-push`: Runs full `verify` policy.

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

Copy [SKILL.md](../integrations/skills/indraloom/SKILL.md) into your host's skills directory if desired.
