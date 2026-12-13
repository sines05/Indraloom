# Indraloom

**Let intelligence create. Let evidence decide.**

Indraloom is a local-first engineering runtime for coding agents and humans covering the full SDLC, UI/design verification, 8-layer testing and formal verification (V1–V8), and boundary governance. No LLM, server, or API key required. Python 3.11+, MIT, v1.0.1.

Named after Indra's net in Huayan Buddhism: each jewel reflects the others. Intelligence stays dynamic and free while evidence at the boundary remains objective, replayable, and tamper-evident.

## Quick start

```sh
uv sync --locked --all-extras   # omit --all-extras for stdlib core only
uv run --no-sync indraloom doctor --deep
uv run --no-sync indraloom inspect
uv run --no-sync indraloom suggest
uv run --no-sync indraloom show design.layout-responsive --level assisted
uv run --no-sync indraloom lab ui examples/design_system/index.html
uv run --no-sync indraloom verify -j 2
```

For ad-hoc experimentation without an `indraloom.toml` policy, use `indraloom lab` (`ui`, `mutate`, `fuzz`, `diff`, `check`) and lock discovered failures into `.indraloom/regressions/` with `indraloom crystallize`. For project-wide enforcement, configure `indraloom.toml` via `indraloom init` and run `indraloom verify`. Checks that depend on optional extras inside custom plugins can declare `requires = ["property", "visual", "browser"]` so `indraloom doctor` and `indraloom verify` agree on readiness.

To install locally use `uv tool install .` or `python -m pip install .` (add `[property,visual,browser]` extras for Hypothesis, Pillow, and Playwright, or run `indraloom doctor` and `indraloom setup --for-project --apply` to inspect and install missing extras into the active environment). Core uses the Python standard library exclusively; coding agents still remain responsible for authoring domain invariants, test oracles, drivers, and formal models.

## Choose a surface

| Need | Interface |
|---|---|
| Detect stack, suggest guides, and load progressive guidance | `inspect`, `suggest`, `show --level native\|assisted\|guided` · [Capability packs](docs/packs.md) |
| Run dynamic lab checks on-the-fly without a policy file | [On-the-fly lab](docs/lab.md) (`lab ui`, `lab mutate`, `lab fuzz`, `lab diff`) |
| Crystallize counterexamples into permanent executable regressions | [Regression corpus](docs/regressions.md) (`crystallize`, `kind = "regression"`) |
| Track composable SDLC, design, or assurance workflows (`assurance`, `bugfix`, `refactor`, `feature`, `design-sprint`, `lifecycle`, `design`) | [Workflows](docs/workflow.md) · [SDLC handoff & scaffold](docs/sdlc.md) |
| Lint, test, run plugins, or isolate commands in a sandbox | [Process & JUnit](docs/process.md) · [Runtime policy](docs/runtime.md) |
| Differential, golden, metamorphic, two-process alignment, Hypothesis & mutation | [Behavior](docs/behavior.md) · [Hypothesis](docs/hypothesis.md) · [Mutation](docs/mutation.md) · [Exploration](docs/exploration.md) |
| Audit UI layout, overlap, AA contrast, design tokens, journeys & visual baselines | [Design & visual](docs/design.md) · [Browser journeys](docs/browser.md) · [Design system example](examples/design_system/README.md) |
| Calibrate oracles, Z3 spec quality, TLC, Lean 4 receipts, or VStack anchors | [Calibration](docs/calibration.md) · [Formal methods](docs/formal.md) · [Formal tools eval](docs/formal-tools-eval.md) · [Upstream anchors](docs/upstream.md) |
| Orchestrate parallel workers in snapshots or git worktrees | [Multi-agent delegation](docs/orchestrate.md) |
| Wire anti-laziness hooks, 12 MCP tools, trust boundaries & CI attestations | [Agent integrations & hooks](docs/integrations.md) · [Governance & attestation](docs/governance.md) |
| Migrate opt-in `version = 2` manifests & rollback cleanly | [v1 → v2 migration guide](docs/migration-v2.md) |
| Compare variants, strict B02 calibration & E02 paired ablation offline | [Paired benchmarks](docs/benchmark.md) · [Historical bug eval](docs/eval.md) |
| Architecture and upstream attribution | [Architecture](docs/architecture.md) |

## Enforcement & anti-laziness gates

- `plan` computes obligations and dependency impact (Python and JS/TS) without running checks.
- `run --base REV` runs impact-scoped checks; `verify` runs the full configured policy (`0` = pass, `1` = fail, `2` = inconclusive).
- `hook stop` / `pre-commit` / `pre-push` and `integrate <host>` prevent agents from claiming completion or committing without fresh evidence.
- `--policy-pin`, `attest`, and `audit` protect policies and bind passing reports to immutable digests and optional HMAC signatures.

**Use trusted projects only.** Check commands, drivers, browser pages, formal inputs, and benchmark variants execute with your privileges unless isolated externally (or via `sandbox = "bwrap"`/`"env"`).

## Develop

```sh
uv run --no-sync python -m unittest discover -s tests -v
uvx ruff check --config pyproject.toml src tests scripts examples
uvx ruff format --config pyproject.toml --check src tests scripts examples
uv build
```

See [CONTRIBUTING](CONTRIBUTING.md) and [LICENSE](LICENSE).
