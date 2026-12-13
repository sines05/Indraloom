"""Domain invariant probe for Power Pool missing description theme warning."""

from alpha_factory.policies.pp_themes import wq_theme_match

checks = [
    {
        "name": "MATCHES_THEMES",
        "result": "WARNING",
        "themes": [{"id": "t1", "multiplier": 1.0, "name": "ASI/D1 Power Pool Dec`26"}],
    },
    {"name": "POWER_POOL_DESCRIPTION_LENGTH", "result": "WARNING", "value": 0, "limit": 100},
]
match = wq_theme_match(checks)
assert match.match is None, f"Expected description-caused WARNING to yield unknown match=None, got {match}"
print("OK: PP missing-description theme invariant held")
