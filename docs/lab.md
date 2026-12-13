# On-the-fly lab (`indraloom lab`)

Run verification primitives dynamically during exploration or design iteration without editing `indraloom.toml`. Ephemeral evidence and logs are saved under `.indraloom/lab/<run>/`.

```sh
indraloom lab ui index.html --widths 375,1280 --tokens tokens.json
indraloom lab mutate src/pricing.py --fingerprint AssertionError --include tests/test_pricing.py -- pytest
indraloom lab fuzz driver.py --domains '{"x":{"min":0,"max":100}}' --cases 100 --seed 7
indraloom lab diff --ref '["python","old.py"]' --cand '["python","new.py"]' --cases '[{"stdin":"1\n"}]'
indraloom lab check --spec '{"kind":"command","argv":["ruff","check","src"]}'
```

Lab runs return the same `pass`/`fail`/`inconclusive` exit codes (`0/1/2`) as `verify`, but do not satisfy `verified = true` workflow gates. Run `indraloom verify` before release.
