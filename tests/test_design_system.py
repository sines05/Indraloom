import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

from indraloom._browser import _launch_browser
from indraloom.core import run
from indraloom.design import design, promote_baseline


def _chromium_available():
    if not importlib.util.find_spec("playwright"):
        return False
    from playwright.sync_api import sync_playwright

    try:
        with sync_playwright() as pw:
            b = _launch_browser(pw)
            b.close()
        return True
    except Exception:
        return False


_HAS_CHROMIUM = _chromium_available()


@unittest.skipUnless(_HAS_CHROMIUM, "needs playwright chromium")
class DesignSystemChromiumTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.out = self.root / "out"
        self.out.mkdir()

    def test_detects_overflow_overlap_contrast_and_tokens(self):
        (self.root / "tokens.json").write_text(
            json.dumps({"min_font_px": 14, "required_css_vars": ["--brand"]}), encoding="utf-8"
        )
        (self.root / "bad.html").write_text(
            """<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Bad</title>
            <style>
              body { margin: 0; background: #ffffff; font-size: 11px; }
              .wide { width: 900px; height: 20px; }
              #low { color: #dddddd; background: #ffffff; }
              #a, #b { position: fixed; top: 10px; left: 10px; width: 100px; height: 40px; }
            </style></head><body>
              <h1>Demo</h1>
              <div class="wide"></div>
              <p id="low">Faint text</p>
              <button id="a">One</button><button id="b">Two</button>
            </body></html>""",
            encoding="utf-8",
        )
        res = design(
            {"kind": "browser", "path": "bad.html", "widths": [375], "tokens": "tokens.json"},
            self.root,
            self.out,
        )
        self.assertEqual(res["status"], "fail", res)
        issues = "\n".join(res["details"]["views"][0]["issues"])
        self.assertIn("Horizontal overflow", issues)
        self.assertIn("Interactive overlap", issues)
        self.assertIn("Low contrast", issues)
        self.assertIn("Missing CSS variable: --brand", issues)
        self.assertIn("below token min", issues)

    def test_baseline_promote_and_compare(self):
        (self.root / "page.html").write_text(
            """<!doctype html><html lang="en"><head><meta charset="utf-8"><title>OK</title>
            <style>:root{--brand:#112233} body{background:#fff;color:#111;font:16px system-ui}</style>
            </head><body><h1>Good page</h1><button id="go">Go</button></body></html>""",
            encoding="utf-8",
        )
        (self.root / "indraloom.toml").write_text(
            'version=1\n[[checks]]\nid="ui"\nkind="browser"\npath="page.html"\nwidths=[375]\n',
            encoding="utf-8",
        )
        first = run(self.root)
        self.assertEqual(first["decision"]["status"], "pass", first)
        promo = promote_baseline(self.root, "ui", "baselines", first["run"])
        self.assertEqual(promo["files"], ["viewport-375.png"])

        res = design(
            {"kind": "browser", "path": "page.html", "widths": [375], "baseline_dir": "baselines"},
            self.root,
            self.out,
        )
        self.assertEqual(res["status"], "pass", res)

        (self.root / "page.html").write_text(
            (self.root / "page.html").read_text().replace("Good page", "Changed heading"),
            encoding="utf-8",
        )
        drift = design(
            {"kind": "browser", "path": "page.html", "widths": [375], "baseline_dir": "baselines"},
            self.root,
            self.out,
        )
        self.assertEqual(drift["status"], "fail", drift)
        self.assertIn("Visual baseline drift", drift["details"]["views"][0]["issues"][0])
