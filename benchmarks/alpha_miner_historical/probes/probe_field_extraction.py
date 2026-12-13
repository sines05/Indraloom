"""Domain invariant probe for FastExpr field extraction (keyword args, strings, kernel enums)."""

from itertools import product

from alpha_factory.expression.compiler import analyze_expression

FIELDS = ["close", "open", "volume", "returns", "cap"]
KWARGS = ["std", "filter", "rettype", "factor", "sigma", "k", "lag"]
STRINGS = ['"gaussian"', "'cauchy'", '"0,1,0.1"']
ENUMS = ["gaussian", "cauchy", "uniform"]

for field, kw, lit, enum in product(FIELDS, KWARGS, STRINGS, ENUMS):
    expr = f"ts_kernel({field}, 5, {kw}={enum}, range={lit}, lag=0)"
    extracted = set(analyze_expression(expr).fields)
    if extracted != {field}:
        raise SystemExit(f"COUNTEREXAMPLE: {expr!r} -> {sorted(extracted)}")
print("OK: field extraction invariant held (315 combinations)")
