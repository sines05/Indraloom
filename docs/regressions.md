# Regression corpus and crystallization

Instead of lengthening agent prompts when bugs appear, crystallize failing counterexamples into executable JSON records under `.indraloom/regressions/`:

```sh
indraloom crystallize --run <run_id> --check <check_id> --name <slug>
indraloom crystallize --lab latest --name <slug>
```

Configure `kind = "regression"` in `indraloom.toml` (default `corpus = ".indraloom/regressions"`) so `indraloom verify` replays every crystallized `property`, `stateful`, `fault`, `hypothesis`, and `journey` case. Empty or missing corpora return `inconclusive`. See [examples/regressions](../examples/regressions/).
