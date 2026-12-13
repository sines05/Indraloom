# Design checks

Add either table to a version 1 `indraloom.toml`. Paths resolve inside the project root.

```toml
[[checks]]
id = "poster"
kind = "visual"
expected = "approved.png"
candidate = "capture.png"
threshold = 0.001

[[checks]]
id = "studio"
kind = "browser"
path = "index.html"
widths = [375, 1280]
height = 800
timeout = 60
```

## Compare two saved images

`expected` and `candidate` are required. `threshold` defaults to zero. It is the maximum **fraction of changed pixels**, inclusive, not a per-channel tolerance. One differing RGB channel counts as one changed pixel. Different dimensions always fail. Each comparison counts once. Details include sizes and, for equal dimensions, pixel counts and fraction. When equal-sized inputs differ, `diff.ppm` marks changed pixels red on black even within tolerance.

Use `.ppm` (P3 ASCII or P6 binary, simple comment-free header within 4096 bytes, max value 255, one raster) without dependencies. For static PNG install the `visual` extra (`uv sync --extra visual`). PNG is composited on white. Limit: 16,777,216 pixels per input. Missing or unreadable files are inconclusive. Compare trusted artifacts only; this in-process operation is not subject to the subprocess timeout.

The check reads existing files, not the DOM. Regenerate candidates before running. Pin browser version, OS, fonts, viewport and page data; review diffs before replacing baselines. Matching pixels cannot prove usability or freshness.

## Inspect local HTML

Install with `uv sync --extra browser` then `uv run --no-sync playwright install chromium`. Select both extras together if using both checks. Only run trusted pages; offline mode is not a security sandbox. `path` is required. All other browser fields above show defaults. Use nonempty distinct widths and a height in 1..4096 CSS pixels. The timeout in seconds covers the whole worker. Missing dependencies, navigation errors or timeout are inconclusive.

Each viewport counts once. Chromium loads the file offline in a fresh context with reduced motion and waits for fonts. Inspect `viewport-WIDTH.png` (visible area only) and `views.json`. Any finding fails: horizontal document overflow, missing title, language or h1, images missing alt or detected as broken, and unnamed buttons, links or textboxes by Playwright role. This assumes a static document with one primary heading expected. It does not test interaction, contrast, all accessible names, assistive technology, or WCAG compliance. Inspect intermediate widths and keyboard navigation manually.
