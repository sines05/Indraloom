# How Indraloom fits together

Indraloom separates **dynamic intelligence** (agents exploring, designing, and proposing solutions) from **deterministic evidence** (reproducible lab feedback, boundary gates, and regressions).

```text
CLI / SDK ─┬── doctor / setup             → inspect missing optional extras/binaries and install Python/Playwright deps
           ├── detect / suggest / catalog → stack detection + 36 built-in capabilities (native/assisted/guided)
           ├── lab                        → on-the-fly UI, mutation, fuzz, differential checks without indraloom.toml
           ├── crystallize / regressions  → lock discovered counterexamples into executable corpus
           ├── workflow / handoff         → composable DAGs (bugfix, refactor, feature, design-sprint, lifecycle, design)
           ├── plan / run / verify        → Python+JS/TS impact → dependency waves → 22 adapters → decide (0/1/2)
           ├── delegates                  → snapshot or git worktree isolation + independent verifier + judge
           ├── integrate / hook           → anti-laziness Stop/Git/CI gates + host configuration generator
           ├── attest / audit             → SHA-256 + optional HMAC-SHA256 verification attestations
           └── bench                      → paired command outcomes & guidance cost evaluation
MCP ────────── 10 read-only tools (catalog, search, plan, explain, workflow_status, inspect, doctor, suggest, impact, handoff)
```

## Verification Architecture (V1–V8 + Meta-Verification + Design)

- **V1 Static & Impact:** `command`, AST/regex `impact` (Python + JS/TS).
- **V2 Example-Based:** `junit`, `command`.
- **V3 Behavioral & Regressions:** `differential`, `golden`, `json_parity`, `regression` corpus.
- **V4 Property-Based:** `property`, `hypothesis`.
- **V5 Stateful:** `stateful`.
- **V6 Fault Injection:** `fault`.
- **V7 Model Checking:** `tlc` (TLA+), `z3` (SMT-LIB).
- **V8 Theorem Proving:** `lean` (Lean 4, optional `forbid_trivial`).
- **Meta-Verification & Alignment:** `mutation`, `python_mutation`, `calibration` (positive + negative control), `vstack-anchors`, `attest`/`audit`/`--policy-pin`.
- **Design & Accessibility:** `visual`, `browser` (overflow, interactive overlap, WCAG AA contrast, positive tabindex, design tokens, console/page errors, visual baseline comparison), `journey` (`expect_no_overflow`, `expect_accessible_name`, `audit`).

## Upstream attribution

Indraloom vendors MIT-licensed utilities from [gstack](https://github.com/garrytan/gstack) (`src/indraloom/vendor/gstack`) and [VStack](https://github.com/hao-ai-lab/vstack) (`src/indraloom/vendor/vstack`), and draws architectural ideas from Superpowers, Spec Kit, Matt Pocock Skills, GSD, ECC, SDLC Harness, Trail of Bits Skills, and Liquid Spec. This is an architectural crosswalk, not a claim of feature parity.
