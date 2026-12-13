import json
from pathlib import Path
import tempfile
import tomllib
import unittest
from unittest.mock import Mock, patch

from indraloom._journey import perform
from indraloom.journey import journey


class JourneyTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.out = Path(temp.name)
        self.root = Path(__file__).resolve().parents[1] / "examples" / "journey"
        config = tomllib.loads((self.root / "indraloom.toml").read_text())
        self.check = config["checks"][0]
        self.views = []
        for width in self.check["widths"]:
            self.views.append(
                dict(width=width, step=len(self.check["steps"]), screenshot=f"journey-{width}.png")
            )

    def run_report(self, **changes):
        result = dict(code=0, timed_out=False, truncated=False, error=None, stdout=json.dumps(self.views))
        result.update(changes)
        with patch("indraloom.journey.execute", return_value=result) as execute:
            report = journey(self.check, self.root, self.out)
        execute.assert_called_once()
        widths, steps = json.loads(execute.call_args.kwargs["stdin"])
        self.assertEqual((widths, steps), (self.check["widths"], self.check["steps"]))
        return report

    def shots(self):
        for view in self.views:
            (self.out / view["screenshot"]).write_bytes(b"\x89PNG\r\n\x1a\n")

    def test_counts_assertions_per_width(self):
        self.shots()
        report = self.run_report()
        self.assertEqual((report["status"], report["count"]), ("pass", 16))
        self.views[0].update(step=2, error="focus missing")
        report = self.run_report()
        self.assertEqual((report["status"], report["count"]), ("fail", 9))
        self.assertEqual(report["details"]["views"], self.views)

    def test_incomplete_evidence(self):
        self.assertEqual(self.run_report()["status"], "inconclusive")
        self.shots()
        self.assertEqual(self.run_report(timed_out=True)["status"], "inconclusive")
        self.views[0]["step"] = 2
        self.assertEqual(self.run_report()["status"], "inconclusive")
        self.views.pop(0)
        self.assertEqual(self.run_report()["status"], "inconclusive")

    @patch("indraloom.journey.execute")
    def test_invalid_input_never_launches(self, execute):
        for changes in (
            dict(path=__file__),
            dict(widths=[320, 320]),
            dict(widths=[True]),
            dict(steps=[]),
            dict(steps=[dict(action="press", key="Enter")]),
            dict(steps=[dict(action="expect_text", selector="button")]),
        ):
            with self.subTest(changes=changes):
                report = journey(self.check | changes, self.root, self.out)
                self.assertEqual(report["status"], "inconclusive")
        execute.assert_not_called()

    def test_keyboard_does_not_refocus(self):
        page, expect = Mock(), Mock()
        for step in self.check["steps"][:2]:
            perform(page, step, expect)
        page.keyboard.press.assert_called_once_with("Tab")
        page.locator.assert_called_once_with("#email")
        expect.assert_called_once_with(page.locator.return_value)
        expect.return_value.to_be_focused.assert_called_once_with()
