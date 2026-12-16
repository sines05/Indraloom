"""Regression tests for Section 4: capability matrix, executable probes, and full/resumable setup."""

from __future__ import annotations

import hashlib
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch

from indraloom.core import KINDS
from indraloom.doctor import (
    _has_chromium,
    capability_matrix,
    classify_browser_error,
    clear_probe_cache,
    doctor,
    probe_browser_operational,
    probe_lean_proof_check,
    probe_mutation_kill,
    probe_node_parity,
    probe_property_hypothesis,
    probe_tlc_model_check,
    probe_visual_pillow,
    probe_z3_sat_unsat,
    setup_env,
)
from indraloom.formal import resolve_tlc_command
from indraloom.setup import (
    PINNED_ARTIFACTS,
    _assert_safe_argv,
    detect_stack_tools,
    manual_remediation,
    plan_setup,
    run_setup,
    verify_sha256,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


class CapabilityMatrixAndPyprojectTests(unittest.TestCase):
    def test_capability_matrix_covers_all_core_kinds_with_required_fields(self):
        matrix = capability_matrix()
        covered = {adapter for row in matrix for adapter in row["adapters"]}
        self.assertEqual(covered, set(KINDS.keys()))

        required_fields = {
            "capability",
            "adapters",
            "tools",
            "pinned_version",
            "supported_os",
            "supported_stacks",
            "install_command",
            "executable_probe",
            "evidence_format",
            "fallback_behavior",
            "common_errors",
        }
        for row in matrix:
            self.assertTrue(required_fields <= set(row.keys()), row)
            self.assertTrue(row["adapters"])
            self.assertTrue(row["tools"])
            self.assertTrue(row["common_errors"])

    def test_pyproject_has_full_and_minimal_extras_with_zero_core_deps(self):
        pyproj = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(pyproj["project"]["dependencies"], [])
        extras = pyproj["project"]["optional-dependencies"]
        self.assertIn("full", extras)
        self.assertIn("minimal", extras)
        self.assertEqual(extras["minimal"], [])
        full_joined = " ".join(extras["full"]).lower()
        for pkg in ("hypothesis", "pillow", "playwright", "z3-solver"):
            self.assertIn(pkg, full_joined)


class ReadOnlyDoctorTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def test_doctor_and_doctor_deep_are_strictly_read_only(self):
        (self.root / "indraloom.toml").write_text("version = 1\n", encoding="utf-8")
        before_entries = sorted(p.relative_to(self.root).as_posix() for p in self.root.rglob("*"))

        rep_fast = doctor(self.root, deep=False)
        self.assertFalse(rep_fast["deep"])
        self.assertEqual(
            sorted(p.relative_to(self.root).as_posix() for p in self.root.rglob("*")),
            before_entries,
        )

        # Mock heavy browser probe to keep test fast while still running real property/mutation probes
        with patch("indraloom.doctor.probe_browser_operational", return_value={"ok": True}):
            rep_deep = doctor(self.root, deep=True)
        self.assertTrue(rep_deep["deep"])
        self.assertIn("capability_matrix", rep_deep)
        self.assertIn("probes", rep_deep)
        self.assertIn("mutation", rep_deep["probes"])
        self.assertEqual(
            sorted(p.relative_to(self.root).as_posix() for p in self.root.rglob("*")),
            before_entries,
        )
        self.assertFalse((self.root / ".hypothesis").exists())
        self.assertFalse((self.root / ".indraloom").exists())


class ExecutableProbeTests(unittest.TestCase):
    def setUp(self):
        clear_probe_cache()

    def test_property_hypothesis_probe_positive_and_counterexample(self):
        res = probe_property_hypothesis()
        self.assertTrue(res["ok"], res)
        self.assertTrue(res["positive_passed"])
        self.assertTrue(res["negative_caught"])
        self.assertEqual(res["counterexample"], 10)

    def test_mutation_probe_kills_seeded_mutant(self):
        res = probe_mutation_kill()
        self.assertTrue(res["ok"], res)
        self.assertTrue(res["baseline_passed"])
        self.assertTrue(res["mutant_killed"])
        self.assertEqual(res["mutant_operator"], "> -> >=")

    def test_visual_pillow_probe_roundtrip(self):
        res = probe_visual_pillow()
        self.assertTrue(res["ok"], res)

    def test_z3_probe_sat_and_unsat_controls(self):
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            # Good fake z3 binary: returns sat for 1 assert, unsat for 2 asserts
            good_z3 = td_path / "z3_good.py"
            good_z3.write_text(
                f"#!{sys.executable}\n"
                "import sys\n"
                "src = sys.stdin.read()\n"
                "print('unsat' if '(< x 0)' in src else 'sat')\n",
                encoding="utf-8",
            )
            good_z3.chmod(good_z3.stat().st_mode | stat.S_IEXEC)
            ok_res = probe_z3_sat_unsat(str(good_z3), use_cache=False)
            self.assertTrue(ok_res["ok"], ok_res)
            self.assertTrue(ok_res["sat_ok"])
            self.assertTrue(ok_res["unsat_ok"])
            self.assertEqual(ok_res["backend"], "cli")

            # Broken fake z3 binary: always returns sat (fails negative/UNSAT control!)
            bad_z3 = td_path / "z3_bad.py"
            bad_z3.write_text(f"#!{sys.executable}\nprint('sat')\n", encoding="utf-8")
            bad_z3.chmod(bad_z3.stat().st_mode | stat.S_IEXEC)
            bad_res = probe_z3_sat_unsat(str(bad_z3), use_cache=False)
            self.assertFalse(bad_res["ok"])
            self.assertTrue(bad_res["sat_ok"])
            self.assertFalse(bad_res["unsat_ok"])

    def test_tlc_probe_valid_and_invalid_spec_when_available(self):
        tlc_cmd = resolve_tlc_command()
        if tlc_cmd is None:
            self.skipTest("TLC not available in environment")
        res = probe_tlc_model_check(tlc_cmd, use_cache=False)
        self.assertTrue(res["ok"], res)
        self.assertTrue(res["valid_passed"])
        self.assertTrue(res["invalid_rejected"])

    def test_lean_probe_valid_and_invalid_proof_when_available(self):
        lean_bin = shutil.which("lean")
        if not lean_bin:
            cand = Path.home() / ".elan" / "bin" / "lean"
            if cand.is_file():
                lean_bin = str(cand)
        if not lean_bin:
            self.skipTest("Lean not available in environment")
        res = probe_lean_proof_check(lean_bin, use_cache=False)
        self.assertTrue(res["ok"], res)
        self.assertTrue(res["valid_passed"])
        self.assertTrue(res["invalid_rejected"])

    def test_browser_probe_dom_interaction_and_screenshot_when_available(self):
        has_chrome, _ = _has_chromium()
        if not has_chrome:
            self.skipTest("Chromium not available in environment")
        res = probe_browser_operational()
        self.assertTrue(res["ok"], res)
        self.assertTrue(res["dom_interaction_ok"])
        self.assertTrue(res["screenshot_ok"])

    def test_node_parity_probe_when_available(self):
        if not shutil.which("node"):
            self.skipTest("Node.js not available in environment")
        res = probe_node_parity()
        self.assertTrue(res["ok"], res)

    def test_browser_error_classification(self):
        cases = [
            ("browserType.launch: Executable doesn't exist at /tmp/chrome", "missing_browser_binary"),
            ("Failed to move to new namespace: No usable sandbox!", "sandbox_error"),
            (
                "error while loading shared libraries: libnss3.so: cannot open shared object file",
                "missing_os_libs",
            ),
            ("Permission denied: /home/user/.cache/ms-playwright/chrome", "permission_error"),
            ("connectOverCDP: ECONNREFUSED ws://127.0.0.1:9222/devtools/browser", "debug_endpoint_error"),
            ("Some unexpected crash", "unknown_browser_error"),
        ]
        for msg, expected_kind in cases:
            kind, remediation = classify_browser_error(msg)
            self.assertEqual(kind, expected_kind, msg)
            self.assertTrue(remediation)


class SetupResumableAndOfflineTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name).resolve()
        self.root = self.tmp / "proj"
        self.root.mkdir()
        self.tools_dir = self.tmp / "tools"
        self.cache_dir = self.tmp / "cache"
        self.state_path = self.tools_dir / "setup-state.json"

    def test_setup_dry_run_is_read_only_and_supports_full_and_minimal(self):
        with (
            patch("importlib.util.find_spec", return_value=None),
            patch("shutil.which", return_value=None),
            patch("indraloom.doctor._has_chromium", return_value=(False, None)),
            patch("indraloom.setup._has_chromium", return_value=(False, None)),
            patch("indraloom.setup.resolve_tlc_command", return_value=None),
            patch("indraloom.setup.resolve_z3_executable", return_value=None),
        ):
            plan = plan_setup(self.root, profile="full", tools_dir=self.tools_dir)
            self.assertTrue(plan["dry_run"])
            self.assertFalse(plan["applied"])
            self.assertEqual(plan["profile"], "full")
            self.assertFalse(plan["downgraded"])
            self.assertEqual(plan["status"], "planned")
            step_ids = [s["step_id"] for s in plan["planned_steps"]]
            self.assertIn("python:full", step_ids)
            self.assertIn("binary:chromium", step_ids)
            self.assertIn("binary:tla2tools", step_ids)
            self.assertFalse(self.tools_dir.exists())
            self.assertFalse(self.state_path.exists())

            minimal = setup_env(self.root, profile="minimal", apply=False, tools_dir=self.tools_dir)
            self.assertEqual(minimal["profile"], "minimal")
            self.assertEqual(minimal["status"], "pass")
            self.assertEqual(minimal["planned_steps"], [])
            self.assertFalse(minimal["downgraded"])

    def test_setup_idempotency_and_resume_after_partial_failure(self):
        calls: list[list[str]] = []

        def flaky_runner(argv: list[str], cwd: Path, timeout: float) -> subprocess.CompletedProcess:
            calls.append(list(argv))
            if "playwright" in argv and len(calls) == 2:
                return subprocess.CompletedProcess(argv, 1, stdout="", stderr="transient download error")
            return subprocess.CompletedProcess(argv, 0, stdout="ok", stderr="")

        fake_jar_bytes = b"fake-tla2tools-content-for-test"
        fake_sha = hashlib.sha256(fake_jar_bytes).hexdigest()

        def fake_downloader(url: str, dest: Path) -> None:
            dest.write_bytes(fake_jar_bytes)

        patched_artifacts = {
            **PINNED_ARTIFACTS,
            "tla2tools": {**PINNED_ARTIFACTS["tla2tools"], "sha256": fake_sha},
        }

        with (
            patch.dict("indraloom.setup.PINNED_ARTIFACTS", patched_artifacts, clear=True),
            patch("importlib.util.find_spec", return_value=None) as modules,
            patch("shutil.which", side_effect=lambda name: "/usr/bin/java" if name == "java" else None),
            patch("indraloom.doctor._has_chromium", return_value=(False, None)) as chrome,
            patch("indraloom.setup._has_chromium", chrome),
            patch("indraloom.setup.resolve_tlc_command", return_value=None),
            patch("indraloom.setup.resolve_z3_executable", return_value="/usr/bin/z3"),
            patch("indraloom.doctor.resolve_lean_tool", return_value="/fake/lean"),
            patch("indraloom.formal.resolve_tlc_command", return_value=None),
            patch("indraloom.doctor.probe_browser_operational", return_value={"ok": True}),
        ):
            # First run: python:full succeeds, binary:chromium fails mid-way
            r1 = run_setup(
                self.root,
                profile="full",
                apply=True,
                resume=True,
                tools_dir=self.tools_dir,
                state_path=self.state_path,
                runner=flaky_runner,
                downloader=fake_downloader,
            )
            self.assertEqual(r1["status"], "fail")
            self.assertEqual(r1["profile"], "full")
            self.assertFalse(r1["downgraded"])
            self.assertEqual([e["step_id"] for e in r1["executed"]], ["python:full", "binary:chromium"])
            self.assertTrue(r1["executed"][0]["ok"])
            self.assertFalse(r1["executed"][1]["ok"])

            # The runner reported success but modules are absent; stale state must not skip reinstallation.
            r2 = run_setup(
                self.root,
                profile="full",
                apply=True,
                resume=True,
                tools_dir=self.tools_dir,
                state_path=self.state_path,
                runner=flaky_runner,
                downloader=fake_downloader,
            )
            self.assertEqual(r2["status"], "inconclusive")
            self.assertEqual(r2["executed"][0]["step_id"], "python:full")
            self.assertEqual(r2["executed"][0]["status"], "completed")
            self.assertEqual(calls[0], calls[2])
            self.assertTrue(r2["executed"][1]["ok"])
            self.assertTrue((self.tools_dir / "tla2tools.jar").is_file())
            ok_sha, _ = verify_sha256(self.tools_dir / "tla2tools.jar", fake_sha)
            self.assertTrue(ok_sha)

            # Once the modules and Chromium actually exist there must be no extra installs.
            modules.return_value = object()
            chrome.return_value = (True, "/fake/chromium")
            calls_before = len(calls)
            r3 = run_setup(
                self.root,
                profile="full",
                apply=True,
                resume=True,
                tools_dir=self.tools_dir,
                state_path=self.state_path,
                runner=flaky_runner,
                downloader=fake_downloader,
            )
            self.assertEqual(len(calls), calls_before)
            self.assertEqual(r3["executed"], [])

    def test_offline_with_cache_succeeds_and_without_cache_blocks_without_downgrade(self):
        fake_jar_bytes = b"verified-offline-tla2tools-jar"
        fake_sha = hashlib.sha256(fake_jar_bytes).hexdigest()
        patched_artifacts = {
            **PINNED_ARTIFACTS,
            "tla2tools": {**PINNED_ARTIFACTS["tla2tools"], "sha256": fake_sha},
        }

        with (
            patch.dict("indraloom.setup.PINNED_ARTIFACTS", patched_artifacts, clear=True),
            patch("importlib.util.find_spec", return_value=object()),
            patch("indraloom.setup._has_python_module", return_value=True),
            patch("shutil.which", side_effect=lambda name: "/usr/bin/java" if name == "java" else None),
            patch("indraloom.doctor._has_chromium", return_value=(True, "/usr/bin/chromium")),
            patch("indraloom.setup._has_chromium", return_value=(True, "/usr/bin/chromium")),
            patch("indraloom.setup.resolve_tlc_command", return_value=None),
            patch("indraloom.setup.resolve_z3_executable", return_value="/usr/bin/z3"),
            patch("indraloom.doctor.probe_browser_operational", return_value={"ok": True}),
            patch("indraloom.doctor.resolve_lean_tool", return_value="/fake/lean"),
            patch("indraloom.formal.resolve_tlc_command", return_value=None),
        ):
            # 1) Offline WITHOUT cache -> blocked, never silently downgraded to minimal
            # Isolate TLC from the separate missing-Lean bootstrap scenario.
            blocked = run_setup(
                self.root,
                profile="full",
                apply=True,
                offline=True,
                cache_dir=self.cache_dir,
                tools_dir=self.tools_dir,
                state_path=self.state_path,
            )
            self.assertEqual(blocked["status"], "blocked")
            self.assertEqual(blocked["profile"], "full")
            self.assertFalse(blocked["downgraded"])
            self.assertEqual(blocked["executed"][0]["error_kind"], "offline_cache_miss")

            # 2) Offline WITH corrupt cache -> fails with checksum_mismatch
            self.cache_dir.mkdir(parents=True, exist_ok=True)
            (self.cache_dir / "tla2tools.jar").write_bytes(b"corrupted-bytes")
            corrupt = run_setup(
                self.root,
                profile="full",
                apply=True,
                offline=True,
                resume=False,
                cache_dir=self.cache_dir,
                tools_dir=self.tools_dir,
                state_path=self.state_path,
            )
            self.assertEqual(corrupt["status"], "fail")
            self.assertEqual(corrupt["executed"][0]["error_kind"], "checksum_mismatch")
            self.assertFalse((self.tools_dir / "tla2tools.jar").exists())

            # 3) Offline WITH verified cache -> installs cleanly from cache
            (self.cache_dir / "tla2tools.jar").write_bytes(fake_jar_bytes)
            cached_ok = run_setup(
                self.root,
                profile="full",
                apply=True,
                offline=True,
                resume=False,
                cache_dir=self.cache_dir,
                tools_dir=self.tools_dir,
                state_path=self.state_path,
            )
            self.assertIn(cached_ok["status"], ("pass", "inconclusive"))
            self.assertEqual(cached_ok["executed"][0]["source"], "cache")
            self.assertTrue((self.tools_dir / "tla2tools.jar").is_file())

    def test_no_sudo_and_os_specific_remediation_and_stack_on_demand(self):
        with self.assertRaises(PermissionError):
            _assert_safe_argv(["sudo", "apt-get", "install", "-y", "z3"])
        with self.assertRaises(PermissionError):
            _assert_safe_argv(["env", "sudo", "z3"])

        for os_name in ("linux", "macos", "windows"):
            rem = manual_remediation("formal-tlc", os_name=os_name)
            self.assertEqual(rem["os"], os_name)
            self.assertTrue(rem["commands"])

        self.assertEqual(detect_stack_tools(self.root), [])
        (self.root / "package.json").write_text('{"name":"demo"}\n', encoding="utf-8")
        ts_recs = detect_stack_tools(self.root)
        self.assertTrue(any(r["stack"] == "typescript/javascript" for r in ts_recs))


if __name__ == "__main__":
    unittest.main()
