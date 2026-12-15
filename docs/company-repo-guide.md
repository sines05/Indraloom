# Company Repo External Guide & CI Team Runbook (v2.3.1)

Use Indraloom v2.3.1 on any personal or company Git repository **without adding `indraloom.toml`, `.indraloom/`, rules, hooks, or agent traces to Git history or `origin`**.

## 5-Minute Personal Setup (`external` default)

1. **Install outside your project venv** (e.g., from a verified wheel via `uv tool` or an isolated tool env):
   ```sh
   uv tool install /path/to/indraloom-2.3.1-py3-none-any.whl
   ```
2. **Preview host integration in your company checkout (read-only)**:
   ```sh
   cd /path/to/company-repo
   indraloom integrate claude-code --scope external
   ```
   Inspect the output `plan_digest`, launcher path (under `~/.local/state/indraloom/`), and `host_capability` level (`loaded`, `manual_required`, or `unsupported`). Nothing is written to the repository.
3. **Apply external integration with explicit digest confirmation**:
   ```sh
   indraloom integrate claude-code --scope external --write --plan-digest <plan_digest>
   ```
   For hosts without external session-prompt flags (such as `gemini-cli` when installed without polluting global `~/.gemini/GEMINI.md`), Indraloom returns `manual_required` and writes a private instruction packet outside the checkout instead of modifying repo files.
4. **Configure personal checks externally (optional when team `indraloom.toml` is absent)**:
   Write your personal `config.toml` under the external worktree storage directory (`worktree_storage_root(root) / "config.toml"`) or let Indraloom run `indraloom lab ...` and `indraloom task ...` using out-of-tree storage (`store://<opaque-id>`).
5. **Execute the SDLC task loop & push clean commits**:
   ```sh
   indraloom task route --intent "Fix edge case in pricing"
   indraloom task start --intent "Fix edge case in pricing"
   indraloom task rules <task-id> --rules rules.json
   indraloom task next <task-id>
   indraloom task questions <task-id>
   indraloom workflow complete bugfix --task-id <task-id> --step reproduce --artifact store://<id>
   indraloom obligations --task-id <task-id>
   indraloom verify --task-id <task-id>
   indraloom supervise --task-id <task-id> --require-completion -- <host-agent-command>
   indraloom task finish <task-id>
   indraloom integration audit --git
   ```

6. **Inspect or roll back external runtime migrations safely**:
   ```sh
   indraloom migrate --dry-run
   indraloom migrate
   ```
   Run `git status --porcelain=v2 --ignored -uall`: only your intended source/test deliverables appear. Indraloom never uses `git update-index --skip-worktree` or `--assume-unchanged`.

## Opt-In `local-files` Scope (When Explicit Host Sidecars Are Desired)

If you explicitly want repo-local ignored sidecar instructions (and accept local `info/exclude` entries):

```sh
indraloom integrate claude-code --scope local-files
indraloom integrate claude-code --scope local-files --write --plan-digest <plan_digest> --confirm-local-files
```

Safety invariants enforced automatically:
- Tracked `CLAUDE.md`, `GEMINI.md`, `AGENTS.md`, or settings are **never modified or untracked**.
- Linked worktrees, submodules, bare repos, read-only `.git/info/exclude`, or overridden `.gitignore` negations automatically abort or fall back cleanly to `external`.
- `indraloom integration audit --git` flags any accidentally force-staged sidecar (`sidecar_force_staged`) with recovery commands without silently mutating your Git index.
- `indraloom integration uninstall --id <id> --write` removes only verified Indraloom-owned blocks/sidecars while preserving user edits and pre-existing `info/exclude` rules. Use `indraloom integration purge --confirm` only if you want to erase external state/evidence.

## CI Team Opt-In Runbook (`shared` scope)

Teams ready to adopt Indraloom as a shared CI/repository gate opt in explicitly via `--scope shared`:

1. Run `indraloom init --version 2 --mode enforce` to create `indraloom.toml` and `assurance/manifest.json`.
2. Preview & write team hooks / GitHub Actions with pinned `--policy-pin`:
   ```sh
   indraloom integrate github-actions --scope shared --enforcement team-enforce
   indraloom integrate github-actions --scope shared --enforcement team-enforce --write --plan-digest <plan_digest>
   ```
3. In CI, verify against the pinned policy and `assurance/manifest.json` (`indraloom verify -j 2 --policy-pin <POLICY_SHA256>`, and `scripts/release_verify.py` for release candidates). Personal external configs can tighten local checks via monotonic merge (`storage.merge_configs_monotone`) but can never weaken `version = 2` / `enforce` obligations.
