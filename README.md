# Indraloom

**Let intelligence create. Let evidence decide.**

Indraloom is a local-first engineering runtime for coding agents and humans covering persistent SDLC task lifecycles (`task route|start|next|questions|ask|answer|rules|finish|audit`), external host supervision (`supervise`), external zero-repo-trace personal installation (`--scope external`), state migration (`migrate`), UI/design verification, 8-layer testing and formal verification (V1–V8, M0–M5), and boundary governance. No LLM, server, or API key required. Python 3.11+, MIT, v2.5.0-alpha.2 (prerelease).

Named after Indra's net in Huayan Buddhism: each jewel reflects the others. Intelligence stays dynamic and free while evidence at the boundary remains objective, replayable, and tamper-evident.

## Quick start

```sh
uv sync --locked --all-extras
uv run --no-sync indraloom setup --apply   # full; installs missing user-scoped tools
uv run --no-sync indraloom doctor --deep
uv run --no-sync indraloom inspect
uv run --no-sync indraloom suggest
uv run --no-sync indraloom show design.layout-responsive --level assisted
uv run --no-sync indraloom lab ui examples/design_system/index.html
uv run --no-sync indraloom verify -j 2
```

For ad-hoc experimentation without an `indraloom.toml` policy, use `indraloom lab` (`ui`, `mutate`, `fuzz`, `diff`, `check`) and lock discovered failures into `.indraloom/regressions/` with `indraloom crystallize`. For project-wide enforcement, configure `indraloom.toml` via `indraloom init` and run `indraloom verify`. Checks that depend on optional extras inside custom plugins can declare `requires = ["property", "visual", "browser"]` so `indraloom doctor` and `indraloom verify` agree on readiness.

To install the **full** verification toolchain (recommended default):

```sh
python -m pip install '.[full]'          # or: uv tool install '.[full]'
indraloom setup --full --apply           # idempotent user-scoped bootstrap (Playwright Chromium, SHA-256 TLC, etc.)
indraloom doctor --deep                  # read-only executable probes across all 24 adapters
```

See [full setup and recovery](docs/setup.md) and [benchmarks and test scope](docs/benchmark-and-acceptance.md).

For restricted/offline environments, use explicit minimal mode (`python -m pip install '.[minimal]'` or `indraloom setup --minimal`; `indraloom setup --full --offline --cache-dir <dir>` uses a local cache without silently downgrading). Core uses the Python standard library exclusively; coding agents remain responsible for authoring domain invariants, test oracles, drivers, and formal models.

## Choose a surface

| Need | Interface |
|---|---|
| Detect stack, suggest guides, and load progressive guidance | `inspect`, `suggest`, `show --level native\|assisted\|guided` · [Capability packs](docs/packs.md) |
| Discover and verify invariants during implementation | [Invariant-driven development](docs/invariant-driven-development.md) · `invariants scan`, `invariants register`, `obligations`, `verify` |
| Add worktree obligations from a project analyzer (v2 enforce) | [Dynamic discovery](docs/dynamic-capabilities.md) · `capability register`, `validate`, `run`, `list` |
| Run dynamic lab checks on-the-fly without a policy file | [On-the-fly lab](docs/lab.md) (`lab ui`, `lab mutate`, `lab fuzz`, `lab diff`) |
| Evaluate M2 invariant coverage, M3 build provenance & M4 DRT | `coverage show\|diff`, `provenance build\|verify`, `drt replay\|crystallize\|replay-corpus` · [Assurance contracts](docs/assurance-spec-v2.md) |
| Crystallize counterexamples into permanent executable regressions | [Regression corpus](docs/regressions.md) (`crystallize`, `kind = "regression"`) |
| Install cleanly on company repos with zero Git/origin traces (`external` default, `local-files`, `shared`) | [Company repo external guide](docs/company-repo-guide.md) (`integrate --scope external`, `integration status\|audit\|uninstall\|purge`) |
| Drive persistent SDLC task lifecycles, human decision gates & host supervision | [Living Specification](docs/living-spec.md) · [Workflows](docs/workflow.md) · [SDLC handoff & scaffold](docs/sdlc.md) (`task route\|start\|next\|questions\|ask\|answer\|rules\|finish\|audit`, `supervise`) |
| Lint, test, run plugins, or isolate commands in a sandbox | [Process & JUnit](docs/process.md) · [Runtime policy](docs/runtime.md) |
| Differential, golden, metamorphic, two-process alignment, Hypothesis & mutation | [Behavior](docs/behavior.md) · [Hypothesis](docs/hypothesis.md) · [Mutation](docs/mutation.md) · [Exploration](docs/exploration.md) |
| Audit UI layout, overlap, AA contrast, design tokens, journeys & visual baselines | [Design & visual](docs/design.md) · [Browser journeys](docs/browser.md) · [Design system example](examples/design_system/README.md) |
| Calibrate oracles, Z3 spec quality, TLC, Lean 4 receipts, or VStack anchors | [Calibration](docs/calibration.md) · [Formal methods](docs/formal.md) · [Formal tools eval](docs/formal-tools-eval.md) · [Upstream anchors](docs/upstream.md) |
| Orchestrate parallel workers in snapshots or git worktrees | [Multi-agent delegation](docs/orchestrate.md) |
| Wire anti-laziness hooks, 17 read-only MCP tools, trust boundaries & CI attestations | [Agent integrations & hooks](docs/integrations.md) · [Governance & attestation](docs/governance.md) |
| Migrate opt-in `version = 2` / `v2.3.1` state & rollback cleanly | [Migration & rollback guide](docs/migration-v2.md) (`indraloom migrate`) |
| Compare variants, strict B02 calibration & E02 paired ablation offline | [Paired benchmarks](docs/benchmark.md) · [Historical bug eval](docs/eval.md) |
| Architecture and upstream attribution | [Architecture](docs/architecture.md) |

## Enforcement & anti-laziness gates

- `plan` computes obligations and dependency impact (Python and JS/TS) without running checks.
- `run --base REV` runs impact-scoped checks; `verify` runs the full configured policy (`0` = pass, `1` = fail, `2` = inconclusive). Profiles: `--profile portable` (smoke without formal toolchains, explicitly marks unchecked external tools), `--profile project`, `--profile release` (requires pinned Lean/Lake `4.16.0`, TLC, Z3, Node `22.23.2`, Playwright Chromium, and verified provenance).
- `hook stop` / `pre-commit` / `pre-push`, `supervise --task-id <id> --require-completion`, and `integrate <host>` prevent agents from claiming completion or committing without fresh evidence.
- `--policy-pin`, `attest`, `provenance`, `obligations`, `migrate`, and `audit` protect policies and bind passing reports to immutable digests and optional HMAC signatures (external CI secrets required for release provenance; MCP remains strictly read-only). Note: external self-hosted or local runs without trusted remote CI secrets provide structural tamper-evidence rather than independent third-party release certification.

**Use trusted projects only.** Check commands, drivers, browser pages, formal inputs, and benchmark variants execute with your privileges unless isolated externally (or via `sandbox = "bwrap"`/`"env"`).

## Develop

```sh
make test-fast                           # offline core logic & P0 regressions (<=30s, 8 workers)
make test                                # standard suite with explicit exclusion report (<=120s)
make test-full                           # complete suite incl. formal, browser & E2E (zero skips)
make test-changed                        # git-diff affected test modules
make bench-test                          # warm median fast + full + runtime CLI latency benchmark
uvx ruff@0.17.7 check --config pyproject.toml src tests scripts examples
uvx ruff@0.17.7 format --config pyproject.toml --check src tests scripts examples
uv build
```

See [CONTRIBUTING](CONTRIBUTING.md) and [LICENSE](LICENSE).
