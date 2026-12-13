# Project workflows

A workflow tracks evidence for a set of dependent steps. Capability names are
hints for choosing guidance; this API never runs tools or publishes releases.
A step with `verified = true` (including `lifecycle.verify`) requires the relative
path of a full passing `.indraloom/runs/<run>/report.json`. It recomputes the
plan and evaluates the evidence when restoring progress. Run `indraloom verify`
after preparing review and release artifacts: changing any project input,
including a new release note, makes a prior verification stale. This checks
consistency, not authorship or consent. `--approve` is a local acknowledgement. Two workflows are available without configuration:

- `lifecycle`: discover → scope (approval) → plan → implement → review and verify → release (approval).
- `design`: brief → review and accessibility → signoff (approval).

## Define a workflow

Add a table to `indraloom.toml`. A table with a built-in name replaces it.

```toml
[workflows.change]
steps = [
  { id = "plan", capability = "planning.slices" },
  { id = "build", capability = "implementation.change", needs = ["plan"] },
  { id = "verify", capability = "verification.evidence", needs = ["build"], verified = true },
  { id = "review", capability = "review.diff", needs = ["build"] },
  { id = "ship", capability = "delivery.release", needs = ["verify", "review"], approval = true },
]
```

Names and step IDs use 1–100 ASCII letters, digits, dots, underscores or hyphens,
starting with a letter or digit. Each step requires a unique `id` and a nonblank
`capability` string. `needs` defaults to `[]` and must reference distinct IDs
in the same workflow. Forward references are fine; cycles are not. `approval`
defaults to `false`.

## Track progress

```python
from pathlib import Path
from indraloom.workflow import workflow

root = Path.cwd()
workflow(root, "start", "change")
# After writing plan.md in the project:
report = workflow(root, "complete", "change", step="plan", artifact="plan.md")
print(report["ready"])  # ['build']
# After completing build, verify and review and reviewing release.md:
workflow(root, "complete", "change", step="ship", artifact="release.md", approve=True)
```

- `start` initializes a run or resumes it. `reset` discards the run, not its files.
- `status` and `next` report progress; neither reserves a step. Both persist
  invalidations. For a read-only, unlocked snapshot use `workflow_preview(root, name)`
  from `indraloom.workflow`; this only reports invalidations.
- `complete` accepts only a ready step in a started run. Supply `approve=True`
  only for a step requiring approval. This records a local assertion, not a
  signature, identity check, or permission to take an external action.

Every report includes `name`, `status` (`not_started`, `active`, `complete`),
`steps` in dependency order, `completed` keyed by ID, `ready` IDs, and `next`
(first ready ID or null). Before starting, ready steps are a preview.

## Evidence and storage

Each checkpoint records the project-relative artifact path, SHA-256 content
hash and approval flag. Use a regular file inside the project, without `..`
or an absolute path, outside `.indraloom/state`. Keep separate evidence files
for independent steps. Editing a shared file can invalidate several steps.

Progress is local to `.indraloom/state/workflows/NAME.json`. Writers take a
project lock and atomically replace the file. This does not lock the artifacts:
finish writing them first. On recheck, changed, missing or unreadable evidence
invalidates that step and all its dependents. `stale` lists IDs invalidated
on that call. Restoring a file after invalidation does not restore approvals.
Reset after changing the step definitions. The state is not tamper-proof;
use trusted local projects and independent review for sensitive work.
