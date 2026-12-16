"""Setup must verify current tools, not trust previous installation attempts."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from indraloom.cli import dispatch, parser
from indraloom.setup import plan_setup, run_setup


class SetupReadinessTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_default_cli_full_and_offline_env(self):
        with patch.dict(os.environ, INDRALOOM_OFFLINE="1"):
            result = dispatch(parser().parse_args(["--root", str(self.root), "setup"]))
        self.assertEqual(result["profile"], "full")
        self.assertTrue(result["offline"])
        self.assertTrue(result["dry_run"])
        self.assertEqual(list(self.root.iterdir()), [])

    def test_resolved_jar_still_requires_verification(self):
        jar = self.root / "tla2tools.jar"
        jar.write_bytes(b"bad jar")
        cmd = ["java", "-cp", str(jar), "tlc2.TLC"]
        with patch("indraloom.setup.resolve_tlc_command", return_value=cmd):
            plan = plan_setup(self.root, tools_dir=self.root)
        self.assertIn("binary:tla2tools", [s["step_id"] for s in plan["planned_steps"]])

    def test_missing_mutation_control_prevents_success_even_without_planned_steps(self):
        plan = plan_setup(self.root, tools_dir=self.root)
        plan.update(manual_required=[], planned_steps=[])
        report = plan["doctor"]
        report.update(ready_for_project=True, probes={"mutation": {"ok": False}})
        with (
            patch("indraloom.setup.plan_setup", return_value=plan),
            patch("indraloom.setup.doctor", return_value=report) as inspect,
        ):
            result = run_setup(self.root, apply=True)
        self.assertNotEqual(result["status"], "pass")
        self.assertTrue(inspect.call_args.kwargs["deep"])
        self.assertIn("mutation", result["unverified"])

    def test_targeted_setup_cannot_ignore_offline(self):
        with (
            patch("indraloom.doctor._has_chromium", return_value=(False, None)),
            patch("subprocess.run", return_value=subprocess.CompletedProcess([], 0, "", "")) as run,
        ):
            result = dispatch(
                parser().parse_args(["--root", str(self.root), "setup", "browser", "--offline", "--apply"])
            )
        self.assertEqual(result["status"], "blocked")
        run.assert_not_called()

    def test_offline_bootstrap_verifies_before_unpack(self):
        from indraloom.setup import PINNED_ARTIFACTS, _install_artifact

        for name in ("java", "elan"):
            cached = self.root / PINNED_ARTIFACTS[name]["filename"]
            cached.write_bytes(b"corrupt")
            with patch("tarfile.open") as unpack:
                rec = _install_artifact(name, self.root / "tools", offline=True, cache_dir=self.root)
                self.assertEqual(rec["error_kind"], "checksum_mismatch")
                unpack.assert_not_called()

    def test_linux_bootstrap_when_java_and_elan_absent(self):
        with (
            patch("shutil.which", return_value=None),
            patch("indraloom.doctor.resolve_lean_tool", return_value=None),
            patch("platform.machine", return_value="x86_64"),
            patch("platform.system", return_value="Linux"),
        ):
            plan = plan_setup(self.root, offline=True, tools_dir=self.root)
        steps = {s["step_id"]: s for s in plan["planned_steps"]}
        for name in ("binary:elan", "binary:java", "binary:lean"):
            self.assertTrue(steps[name]["blocked_if_offline"])
