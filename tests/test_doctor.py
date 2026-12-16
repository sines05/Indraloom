import contextlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from indraloom.cli import main
from indraloom.config import load
from indraloom.detect import suggest
from indraloom.doctor import doctor, setup_env


class DoctorAndSetupTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def cli(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main(["--json", "--root", str(self.root), *args])
        return code, json.loads(out.getvalue())

    def test_doctor_detects_missing_project_deps_and_suggest_surfaces_setup(self):
        (self.root / "indraloom.toml").write_text(
            "version = 1\n"
            '[[checks]]\nid = "prop"\nkind = "hypothesis"\ndriver = "d.py"\ndomains = {x = [1]}\n'
            '[[checks]]\nid = "ui"\nkind = "journey"\npath = "index.html"\n'
            'steps = [{action = "expect_no_overflow"}]\n'
            '[[checks]]\nid = "proof"\nkind = "lean"\nfile = "Id.lean"\ntheorem = "idNat"\n',
            encoding="utf-8",
        )
        with (
            patch("importlib.util.find_spec", return_value=None),
            patch("shutil.which", side_effect=lambda name: "/usr/bin/uv" if name == "uv" else None),
            patch("indraloom.doctor._has_chromium", return_value=(False, None)),
        ):
            code, rep = self.cli("doctor")
            self.assertEqual(code, 2)
            self.assertFalse(rep["ready_for_project"])
            self.assertEqual(rep["missing_for_project"], ["property", "browser", "formal-lean"])
            self.assertEqual(rep["recommended_command"], "indraloom setup --for-project --apply")

            sug = suggest(self.root)
            self.assertEqual(
                sug["environment"]["missing_for_project"], ["property", "browser", "formal-lean"]
            )
            self.assertEqual(sug["next_actions"][0], "indraloom setup --for-project --apply")

    def test_setup_dry_run_and_aliases(self):
        (self.root / "indraloom.toml").write_text(
            'version = 1\n[[checks]]\nid = "j"\nkind = "journey"\npath = "a.html"\n'
            'steps = [{action = "expect_no_overflow"}]\n',
            encoding="utf-8",
        )
        with (
            patch("importlib.util.find_spec", return_value=None),
            patch("shutil.which", return_value=None),
            patch("indraloom.doctor._has_chromium", return_value=(False, None)),
        ):
            plan = setup_env(self.root, ["journey"], apply=False)
            self.assertEqual(plan["status"], "planned")
            self.assertEqual(plan["selected"], ["browser"])
            self.assertEqual(len(plan["planned_argv"]), 2)
            self.assertIn("playwright", " ".join(plan["planned_argv"][1]))

            proj_plan = setup_env(self.root, for_project=True, apply=False)
            self.assertEqual(proj_plan["selected"], ["browser"])

            all_plan = setup_env(self.root, all_python=True, apply=False)
            self.assertEqual(all_plan["selected"], ["property", "visual", "browser"])

        with self.assertRaises(ValueError):
            setup_env(self.root, ["unknown-target"])

    def test_setup_apply_runs_only_auto_installable_and_reports_manual(self):
        with (
            patch(
                "importlib.util.find_spec", side_effect=[None, object(), None, object(), object(), object()]
            ),
            patch("shutil.which", side_effect=lambda name: "/usr/bin/uv" if name == "uv" else None),
            patch("indraloom.doctor._has_chromium", return_value=(True, "/usr/bin/google-chrome")),
            patch("subprocess.run") as mock_run,
        ):
            mock_run.return_value = subprocess.CompletedProcess([], 0, stdout="ok", stderr="")
            res = setup_env(self.root, ["property", "lean"], apply=True)
            self.assertEqual(res["status"], "inconclusive")
            self.assertEqual(len(res["executed"]), 1)
            self.assertEqual(res["manual_required"][0]["id"], "formal-lean")
            self.assertNotIn("lean", res["executed"][0]["argv"])
            self.assertTrue(res["executed"][0]["argv"][-1].endswith("[property]"))

    def test_setup_apply_failure_returns_fail(self):
        with (
            patch("importlib.util.find_spec", return_value=None),
            patch("shutil.which", return_value=None),
            patch("indraloom.doctor._has_chromium", return_value=(True, "/usr/bin/google-chrome")),
            patch("subprocess.run") as mock_run,
        ):
            mock_run.return_value = subprocess.CompletedProcess([], 1, stdout="", stderr="network error")
            res = setup_env(self.root, ["property"], apply=True)
            self.assertEqual(res["status"], "fail")

    def test_doctor_passes_when_project_deps_present(self):
        (self.root / "indraloom.toml").write_text(
            'version = 1\n[[checks]]\nid = "prop"\nkind = "hypothesis"\ndriver = "d.py"\ndomains = {x = [1]}\n',
            encoding="utf-8",
        )
        with (
            patch("importlib.util.find_spec", return_value=object()),
            patch("shutil.which", return_value="/usr/bin/tool"),
            patch("indraloom.doctor._has_chromium", return_value=(True, "/usr/bin/google-chrome")),
        ):
            code, rep = self.cli("doctor")
            self.assertEqual(code, 0)
            self.assertTrue(rep["ready_for_project"])
            self.assertEqual(doctor(self.root)["missing_for_project"], [])

    def test_plugin_requires_propagates_to_doctor_and_validates(self):
        (self.root / "indraloom.toml").write_text(
            'version = 1\n[[checks]]\nid = "unit"\nkind = "plugin"\nargv = ["python", "s.py"]\n'
            'requires = ["property", "browser"]\n',
            encoding="utf-8",
        )
        with (
            patch("importlib.util.find_spec", return_value=None),
            patch("shutil.which", return_value=None),
            patch("indraloom.doctor._has_chromium", return_value=(False, None)),
        ):
            rep = doctor(self.root)
            self.assertFalse(rep["ready_for_project"])
            self.assertEqual(rep["missing_for_project"], ["property", "browser"])

        (self.root / "indraloom.toml").write_text(
            'version = 1\n[[checks]]\nid = "unit"\nkind = "plugin"\nargv = ["python", "s.py"]\n'
            'requires = ["nonexistent"]\n',
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ValueError, "Unknown capability"):
            load(self.root)

    def test_doctor_deep_probe_states(self):
        with (
            patch("importlib.util.find_spec", return_value=object()),
            patch("shutil.which", return_value="/usr/bin/tool"),
            patch("indraloom.doctor._has_chromium", return_value=(True, "/usr/bin/google-chrome")),
            patch("indraloom.doctor.probe_browser_operational", return_value={"ok": True}),
        ):
            ok_rep = doctor(self.root, deep=True)
            browser = next(c for c in ok_rep["capabilities"] if c["id"] == "browser")
            self.assertEqual(browser["state"], "OPERATIONAL")
            self.assertTrue(browser["available"])

        with (
            patch("importlib.util.find_spec", return_value=object()),
            patch("shutil.which", return_value="/usr/bin/tool"),
            patch("indraloom.doctor._has_chromium", return_value=(True, "/usr/bin/google-chrome")),
            patch(
                "indraloom.doctor.probe_browser_operational",
                return_value={"ok": False, "error": "Protocol error", "remediation": "Reinstall Chromium"},
            ),
        ):
            bad_rep = doctor(self.root, deep=True)
            browser = next(c for c in bad_rep["capabilities"] if c["id"] == "browser")
            self.assertEqual(browser["state"], "BROKEN")
            self.assertFalse(browser["available"])
            self.assertIn("probe:Protocol error", browser["missing"])
