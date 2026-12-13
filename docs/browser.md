# Offline browser journeys

Use `browser` for a single-page smoke check. Use `journey` to verify what happens
after an interaction. Both need the `browser` extra and a Chromium installation
for the same Python environment (`python -m playwright install chromium`).

```toml
version = 1

[[checks]]
id = "keyboard-entry"
kind = "journey"
path = "index.html"
widths = [375, 1280]
timeout = 60
steps = [
  { action = "press", key = "Tab" },
  { action = "expect_focus", selector = "#email" },
  { action = "fill", selector = "#email", value = "reader@example.org" },
  { action = "press", key = "Enter" },
  { action = "expect_text", selector = "#message", value = "Subscribed: reader@example.org" },
  { action = "expect_visible", selector = "#message" },
]
```

See [the full sign-up and reset example](../examples/journey/indraloom.toml).
`path` must resolve to a file inside the project. Each width (distinct integers
1–4096, defaults above) starts a fresh offline Chromium context, 800 pixels tall,
with reduced motion and service workers blocked. The page loads from a `file:` URL,
not a server. Use trusted static projects only: offline mode is not a sandbox.
Use synthetic data; screenshots, errors and configuration can reveal entered values.

Each step takes an `action` and a Playwright `selector` (CSS recommended),
except that `press` may omit `selector`. Finish with an assertion.

| Action | Behavior |
| --- | --- |
| `press` | Send `key` (e.g. `Tab`, `Shift+Tab`, `Enter`) at current focus. With a selector, focus that target first. |
| `click` | Click the target. |
| `fill` | Replace input with the string `value`. |
| `expect_focus` | Check actual focus without moving it. |
| `expect_visible` | Require a visible target. |
| `expect_hidden` | Require hidden or absent; verify visibility first if absence alone is insufficient. |
| `expect_text` | Match full text against `value` with normalized whitespace. This does not imply visibility. |
| `expect_value` | Match the form control’s value against `value`, including an empty string. |

Locator actions and assertions wait up to five seconds each. A failed action or
assertion stops that width, not the other widths. Each `details.views` entry records
the width, last attempted one-based `step`, `action`, PNG viewport screenshot filename
and any `error`. `count` counts assertions attempted across widths, not actions.
Missing dependencies, incomplete evidence or exceeding the whole-check `timeout`
(default 60 seconds) produce `inconclusive`, not a pass.
