# Runtime reference · schema 1

A guide is optional advice. A check executes a trusted program or compares data. A contract groups checks under an observable expectation. Workflow steps track files. Only `verified = true` workflow steps require fresh verification. A workflow approval is a local action, not authentication.

## Minimal project

Run `indraloom init` in an existing directory. It creates `indraloom.toml` exclusively. Empty configurations are **inconclusive**, by design. Example for a project with a formatter and pytest on PATH:

```toml
version = 1

[[checks]]
id = "lint"
kind = "command"
argv = ["ruff", "check", "src"]

[[checks]]
id = "parse"
kind = "junit"
needs = ["lint"]
argv = ["python", "-m", "pytest", "tests/test_parser.py", "--junitxml={junit}"]
expected_ids = ["tests.test_parser.test_invalid_input"]
min_count = 2
timeout = 90

[[contracts]]
id = "invalid-input"
expect = "Reject malformed input without altering stored state."
source = "requirements.md#invalid-input"
paths = ["src/parser/*", "tests/test_parser.py"]
require = ["parse"]
assumptions = ["Fresh SQLite database per test"]
excludes = ["Multi-process races"]
```

`expect`, `source`, `assumptions` and `excludes` document intent; they are not compiled to assertions. Reviewers must independently check the oracle and ensure the named test actually checks stored state. `require` lists check IDs; `needs` lists checks to finish successfully first. IDs are case sensitive, start alphanumeric and allow ASCII letters, digits, dot, underscore and hyphen, up to 96 characters. Use IDs distinct even under case folding for portable filesystems. Unknown check or contract fields, duplicate IDs, cycles and dangling dependencies are errors. Planning validates the graph and basic fields; individual adapter inputs are checked at execution.

## Execution and scope

- `indraloom --root PATH --json plan` reads configuration, hashes the subject and selects all checks. `run` and `verify` execute the full plan by default. Optional `-j N` requests 1–32 workers (default 1). Dependency waves share **one working directory**. All checks in a wave must be independent. A failed or inconclusive prerequisite blocks its dependents. There is no automatic retry or waiver.
- `plan --base REV` and `run --base REV` opt into a local shortcut from the Git root. Compare working tree with the given commit, including untracked files not ignored by Git. For branch comparisons supply a merge-base commit. Pattern matching uses Python `fnmatchcase` on project paths (`*` crosses directories). Each matching contract adds all its checks and dependencies. Unbound checks are unconditional. An empty diff, unmatched file or changed policy/root `.indraloom` configuration triggers the full plan. Python changes also expand through [static imports](impact.md); a flagged uncertain graph triggers full verification. Keep mappings conservative. Use **verify** for CI. A selected run cannot satisfy `verified = true`.
- Each adapter produces a summary, count, status and details. `min_count` defaults to 1. A generic command counts one invocation, not the number of tests inside it. For test IDs and skipped tests use JUnit or a dedicated plugin. The default timeout is 60 seconds per process except exploration (shared across cases). See each adapter for exact semantics. Out-of-process does not mean sandboxed.
- `pass`: all required checks succeeded for this scope. `fail`: at least one check failed. `inconclusive`: evidence missing, stale, invalid or insufficient without a definite failure. Exit codes 0/1/2 respectively. Configuration and command-line errors also use 2. A nonzero command can mean a broken harness rather than a product bug. Check logs before attributing a failure. Non-verification commands like `explain` report whether retrieval worked, not whether the old result was positive.
- `indraloom explain CHECK [--run ID]` reads the last run by timestamp or a named one. `indraloom replay CHECK [--run ID] [--case INDEX]` feeds one saved exploration request to the **current** driver (default last attempted case). This can run code. A replay never replaces the full evidence; rerun `verify` after fixing a bug.

## Artifacts, trust and scope limits

`.indraloom/runs/<id>/report.json` is published via atomic rename. Each check has its own subdirectory with process logs and adapter-specific files. Store workflow state, formal Lean build logs, DRT corpora, and benchmark reports separately. Ignore `**/.indraloom/{runs,state,bench,lab,attestations,formal_lean_build,drt}/` and `.lifecycle.lock` in version control (write separate Git ignore lines as in this repository), while keeping approved policies, approved invariants, and crystallized regression corpora committed. Do not commit logs, benchmark inputs with secrets or private customer data.

The SHA-256 subject fingerprint scans files including untracked files, not a Git tree ID. It covers path, mode and content or symlink target string, **not** referents outside the tree. It skips `.env` and `.env.*`, bytecode, `.coverage`, dependency/build/cache directories and `.indraloom` output directories (see `_inputs` in [core.py](../src/indraloom/core.py)). It does not pin tool binaries, external dependencies, environment, system clock, external baselines or files in excluded directories. Changes during execution may invalidate a run. A pass is not proof against malicious edits, hidden dependencies or changes reverted between scans.

**Run only trusted projects and commands.** Processes inherit environment and filesystem permissions. Use clean disposable environments without secrets; isolate networking and writes externally. The local policy and reports are writable. A hash does not authenticate the author, runner or oracle. For release assurance use a protected external CI definition, require independent review of policy, adapters, baseline and assertion changes, and bind results to the merge revision. This repository's CI is a working example for testing Indraloom, not a hardened untrusted-code service. Nothing deploys or grants permission to deploy.

## Evidence pins

`indraloom --json plan` exposes a `policy` digest of the parsed checks and contracts, not the workflow or source. Record the approved value outside the proposed patch. `indraloom verify --policy-pin <digest>` refuses a mismatch before launching checks. This does not protect a changed script behind an unchanged command. Keep the runner, environment, oracle and scripts independently protected. Do not derive the expected digest from an unreviewed checkout in the same job.

`indraloom audit .indraloom/runs/<id>/report.json [--sha256 <trusted-report-digest>]` recomputes the current full plan, rechecks the evidence decision and compares saved artifact hashes. The same snapshot exclusions apply to logs as to source inputs. A fresh successful audit emits the SHA-256 of the report bytes. For provenance, use a digest from an independent prior trusted run on that same artifact, not from an agent's own submission. An unsigned self-consistent report can be forged. This does not re-execute tools. Use the same file permissions and contents when auditing. `explain` only checks source freshness, not artifact integrity.

## Plugin protocol

`kind = "plugin"` accepts an `argv` array and optional `options` table. Run from the project root. Read one JSON object from stdin until EOF: `{"version":1,"check":{...},"out":"absolute path"}`. Write one UTF-8 JSON object on stdout. Example for a check with ID `inventory`:

```json
{"id":"inventory","status":"pass","count":3,"summary":"All endpoints have owners","details":{"unowned":[]}}
```

Return process exit 0 for a transported result **including a reported fail**. Nonzero process status, malformed JSON, incorrect ID, zero-count pass, truncation or timeout do not pass. Use stderr for diagnostics. Store artifacts only under `out`. The checker must be trusted; a plugin can lie. See [a working plugin](../scripts/audit_guides.py). New languages only need stdin/stdout support.

## Python interface

```python
from pathlib import Path
from indraloom.core import plan, run, require_pass

root = Path.cwd()
preview = plan(root)
report = run(root, jobs=2)  # replans before executing
assert report["plan"]["digest"] == preview["digest"]
require_pass(root, f".indraloom/runs/{report['run']}/report.json")
```

`decide(plan_dict, evidence_list, subject_digest)` is a structural evaluator. It checks result identity, minimum counts, scope binding and required IDs. It cannot establish provenance.

## Compatibility and rollback procedure

- **Frozen v1 surface (`version = 1`, `schema = 1`):** Existing `[[checks]]`, `[[contracts]]`, and `[workflows.*]` configurations without an opt-in `[assurance]` table retain their exact v1 semantics (`require` for contract checks, `needs` for execution dependency order, `requires` for environment capability checks).
- **Exit codes & metadata reads:** `pass` exits `0`, `fail` exits `1`, and `inconclusive`, config errors, or CLI errors exit `2`. Metadata and discovery commands (`inspect`, `search`, `show`, `plan`, and read-only `mcp` tools) must never execute check commands or untrusted project code.
- **v2 opt-in isolation & v2.3.1 external runtime:** Any Indraloom 2.0+ assurance artifacts are enabled explicitly via `version = 2` and `[assurance]` manifests. Legacy v1 manifests never silently opt into or drop assurance obligations. Personal installations via `indraloom integrate --scope external` keep all task state, `store://` artifacts, launchers, and runs in OS-private directories outside the repository (`0o700`/`0o600`), never writing `.indraloom/` into tracked working trees.
- **Migration & rollback (`indraloom migrate`):** Existing v2.2/v2.3 external or legacy `.indraloom/` states can be audited with `indraloom migrate --dry-run`, snapshotted atomically with `indraloom migrate`, and restored byte-for-byte with `indraloom migrate --rollback <manifest.json>`. Legacy artifacts with missing provenance or policy/binding mismatches are marked `revalidate_required` without silent promotion or evidence deletion.
- **Rollback procedure (before any schema upgrade):**
  1. Pin and record the last known good `git` commit or installed wheel version plus the active `policy` SHA-256 (`indraloom --json plan`).
  2. Keep any existing v1 `indraloom.toml` and `.indraloom/regressions/` files unmodified in version control; stage v2 changes behind an opt-in branch or staging copy without rewriting v1 evidence bundles in place.
  3. If verification degrades or fails after a runtime or schema change, clear derived `.indraloom/runs/`, `.indraloom/lab/`, and `.indraloom/state/` outputs, reinstall the pinned package (`pip install --force-reinstall indraloom==<pinned-version>`), and verify `indraloom verify` passes against the pinned `indraloom.toml` policy digest before resuming work.
