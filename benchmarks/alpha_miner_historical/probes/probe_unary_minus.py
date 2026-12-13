"""Domain invariant probe for WQ unary minus operator counting."""

from alpha_factory.expression.compiler import analyze_expression

pos_unary = analyze_expression("-rank(close)").operator_count
base = analyze_expression("rank(close)").operator_count
assert pos_unary == base + 1, f"Expected -rank(close) operator_count={base + 1}, got {pos_unary}"

lit_unary = analyze_expression("add(close, -1)").operator_count
lit_base = analyze_expression("add(close, 1)").operator_count
assert lit_unary == lit_base, (
    f"Expected numeric literal -1 not to add operator count: {lit_unary} vs {lit_base}"
)
print("OK: unary minus operator count invariant held")
