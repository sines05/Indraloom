# ADR 0002: Indraloom v2.3 Agent-Native SDLC Runtime & External Company-Repo Isolation

- **Status:** Accepted
- **Scope:** Task sessions (`S01`), adaptive SDLC router (`S02`), human decision gate (`S03`), checkpoints (`S04`), completion gate (`S05`), external zero-footprint installation and storage (`L01–L04`).

## 1. Recorded Baseline Snapshot (v2.2.1 Working Tree)

- **Git `HEAD`:** `2f1ea09f625e5ee0da97c8b223f4848c18857a29` (`v2.2.0` committed base; `v2.2.1` implementation active in working tree)
- **Tag `v2.0.0`:** `e5080cd92cbd87fb2dafd4d22ccfbba19541dafe` (preserved unmodified)
- **Inventory scope:** `src/`, `tests/`, `scripts/`, `schemas/`, `docs/`, `examples/`, `integrations/`, `assurance/`, plus root `pyproject.toml`, `uv.lock`, `indraloom.toml`, `CONTRIBUTING.md`, `README.md`, `CHANGELOG.md`, `.gitignore` (excluding caches/logs/DBs/secrets)
- **File count:** `299` files
- **Baseline inventory SHA-256:** `f67ed0edcacc4b3cb05c9edfb8715b387adf730b794762fe7ee006171f4edfc1`

### Baseline Gaps Recorded at A0

1. `scripts/release_verify.py` used `PR_BUDGET` and `seeds=[7]` instead of `RELEASE_BUDGET` (`min_per_class: {valid: 15, malformed_structure: 6, semantic_contradiction: 6}`, fixed + fresh seeds) and non-seed-unique malformed/contradiction fixtures.
2. `workflows` in `workflow.py` keyed state strictly by workflow name inside `<root>/.indraloom/state/workflows/`, blocking concurrent independent task instances and external zero-trace usage.
3. `integrations/skills/indraloom/SKILL.md` lived outside packaged `src/indraloom/`, focused primarily on assurance rather than the 5-step SDLC runtime loop, and `integrate` wrote `.mcp.json` / `.claude/` / `.gemini/` directly inside the repo without `external` isolation or transactional `--plan-digest`.
4. Completion enforcement had no unified task-scoped evaluator separating `technical_verdict`, `workflow_status`, `completion`, and `release_authorization`, and no human decision (`question/v1` / `decision/v1`) gate.

## 2. Threat Model & Trust Boundaries

- **Independent Four-Way Verdict Model:**
  - `technical_verdict`: M0–M4 evidence evaluation over checks/obligations (`core.py` + `assurance/`). Passing tests alone grants `technical_verdict=pass`, never task completion.
  - `workflow_status`: Task-scoped DAG progression, artifact quality gates, unresolved questions, and stage approvals.
  - `completion`: `evaluate_completion()` decision minting a snapshot-bound `indraloom.completion_receipt/v1`; requires mandatory stages, fresh artifacts, resolved decisions, independence constraints, and right-scoped `technical_verdict` (`not_applicable` permitted only when routed without verification from inception).
  - `release_authorization`: Separate gated scope for release readiness (`RELEASE_BUDGET`, pinned tools, M3 provenance, release policy). `project` pass never auto-grants `release_authorization`.
- **Untrusted Inputs & Non-Bypass Guarantees:**
  - Repo files, `README.md`, diffs, tool outputs, CLI `--actor user`, and `workflow --approve` never establish authoritative human decision or approval identity.
  - Agent prompt text, `--no-optional-locks` worktree probes, and MCP read-only previews cannot mutate state, create approvals, run project subprocesses, or bypass `local-enforce`/`team-enforce` gates.
  - Under `external` storage (default for new installs), zero tracked files, Git index entries, Git hooks, `.gitignore`, or `.indraloom/` paths may be modified or created in the checkout; repo policy, external overrides, and host capabilities compose monotonically without silently dropping repo rules or using `skip-worktree` / `assume-unchanged`.

## 3. State Machines & Storage Separation

- **Task Lifecycle (`indraloom.task/v1`):** `planned -> active <-> awaiting_user | blocked -> ready_to_finish -> completed`, plus `cancelled` (non-terminal wrt completion). Post-completion input mutation invalidates the prior receipt for the new state, opens `attempt + 1`, and preserves append-only `events.jsonl` history.
- **Content-Addressed Artifacts (`store://<opaque-id>`):** Stored under OS private state/data directories (`INDRALOOM_HOME` / XDG, `0o700` dirs, `0o600` files), bound to `(repo_id, worktree_id, task_id, sha256)` via domain separation `indraloom.store.v1`, never bypassing `core.require_pass` path traversal guards for arbitrary host paths.
- **Enforcement Levels:** `advisory` (report gaps cleanly), `local-enforce` (enforced via task launcher & local hooks), `team-enforce` (protected CI outside patch without reading user HOME).
