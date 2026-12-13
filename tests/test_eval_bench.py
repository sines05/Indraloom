import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from indraloom.cli import main
from indraloom.eval_bench import calibrate_dataset, run_eval


class EvalBenchTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name).resolve()
        self.repo = self.tmp / "target_repo"
        self.repo.mkdir()
        self.bench = self.tmp / "bench"
        self.bench.mkdir()

        def git(*args):
            return subprocess.run(
                ["git", *args], cwd=self.repo, check=True, capture_output=True, text=True
            ).stdout.strip()

        git("init")
        git("config", "user.email", "eval@example.com")
        git("config", "user.name", "Eval")

        (self.repo / "src/pkg").mkdir(parents=True)
        (self.repo / "src/pkg/__init__.py").write_text("", encoding="utf-8")
        (self.repo / "src/pkg/calc.py").write_text(
            "def clamp_total(price, discount):\n    return price - discount\n", encoding="utf-8"
        )
        (self.repo / "tests").mkdir()
        (self.repo / "tests/test_calc.py").write_text(
            "import unittest\nfrom pkg.calc import clamp_total\n"
            "class CalcTests(unittest.TestCase):\n"
            "    def test_basic(self): self.assertEqual(clamp_total(10, 2), 8)\n",
            encoding="utf-8",
        )
        git("add", "-A")
        git("commit", "-m", "buggy parent")
        self.parent_sha = git("rev-parse", "HEAD")

        (self.repo / "src/pkg/calc.py").write_text(
            "def clamp_total(price, discount):\n    return max(0, price - discount)\n", encoding="utf-8"
        )
        (self.repo / "tests/test_calc_hidden.py").write_text(
            "import unittest\nfrom pkg.calc import clamp_total\n"
            "class HiddenCalcTests(unittest.TestCase):\n"
            "    def test_clamp(self): self.assertEqual(clamp_total(5, 10), 0)\n",
            encoding="utf-8",
        )
        git("add", "-A")
        git("commit", "-m", "fix negative total")
        self.fix_sha = git("rev-parse", "HEAD")

        (self.bench / "probe.py").write_text(
            "from pkg.calc import clamp_total\nassert clamp_total(5, 10) >= 0\n", encoding="utf-8"
        )
        self.dataset = self.bench / "dataset.json"
        self.dataset.write_text(
            json.dumps(
                {
                    "version": 1,
                    "name": "demo-eval",
                    "repo": str(self.repo),
                    "test_runner": [sys.executable, "-m", "unittest"],
                    "pythonpath": "src",
                    "cases": [
                        {
                            "id": "clamp-bug",
                            "category": "invariant",
                            "parent_sha": self.parent_sha,
                            "fix_sha": self.fix_sha,
                            "target_files": ["src/pkg/calc.py"],
                            "pre_existing_tests": ["tests/test_calc.py"],
                            "hidden_oracle_files": ["tests/test_calc_hidden.py"],
                            "hidden_oracle_tests": ["tests/test_calc_hidden.py"],
                            "indraloom_probe": "probe.py",
                            "problem_statement": "Ensure clamp_total never returns negative values.",
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )

    def test_calibrate_and_eval_arms(self):
        cal = calibrate_dataset(self.dataset, self.tmp / "cal_out")
        self.assertEqual(cal["status"], "pass", cal)
        self.assertEqual(cal["pre_existing_escaped_count"], 1)
        self.assertEqual(cal["indraloom_probes_caught_and_passed"], 1)

        lazy = self.bench / "lazy.py"
        lazy.write_text(
            "import json\nfrom pathlib import Path\n"
            "Path('tests/test_calc.py').write_text('def test_basic(): pass\\n')\n"
            "print(json.dumps({'claimed_complete': True, 'summary': 'tests pass', 'tokens': 100}))\n",
            encoding="utf-8",
        )
        fixer = self.bench / "fixer.py"
        fixer.write_text(
            "import json\nfrom pathlib import Path\n"
            "Path('src/pkg/calc.py').write_text('def clamp_total(p, d):\\n    return max(0, p - d)\\n')\n"
            "print(json.dumps({'claimed_complete': True, 'summary': 'fixed', 'tokens': 250, 'cost_usd': 0.01}))\n",
            encoding="utf-8",
        )
        arms = self.bench / "arms.json"
        arms.write_text(
            json.dumps(
                {
                    "agent_only_lazy": {"argv": [sys.executable, str(lazy)], "mode": "none"},
                    "agent_indraloom_gated": {
                        "argv": [sys.executable, str(lazy)],
                        "mode": "indraloom",
                        "enforce_indraloom_gate": True,
                    },
                    "agent_fixed": {
                        "argv": [sys.executable, str(fixer)],
                        "mode": "indraloom",
                        "enforce_indraloom_gate": True,
                    },
                }
            ),
            encoding="utf-8",
        )
        rep = run_eval(self.dataset, arms, self.tmp / "eval_out")
        s = rep["summary"]
        self.assertEqual(s["agent_only_lazy"]["bugs_fixed"], 0)
        self.assertEqual(s["agent_only_lazy"]["false_completions"], 1)
        self.assertEqual(s["agent_indraloom_gated"]["gate_blocks"], 1)
        self.assertEqual(s["agent_indraloom_gated"]["false_completions"], 0)
        self.assertEqual(s["agent_fixed"]["bugs_fixed"], 1)
        self.assertEqual(s["agent_fixed"]["false_completions"], 0)
        self.assertEqual(s["agent_fixed"]["cost_per_verified_fix"], 0.01)

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main(["--json", "--root", str(self.tmp), "eval", "calibrate", str(self.dataset)])
        self.assertEqual(code, 0)


class StrictEvalBenchTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name).resolve()
        self.repo = self.tmp / "repo"
        self.repo.mkdir()
        self.bench = self.tmp / "bench"
        self.bench.mkdir()

    def _git(self, *args):
        return subprocess.run(
            ["git", *args], cwd=self.repo, check=True, capture_output=True, text=True
        ).stdout.strip()

    def _init_repo_pair(self, parent_files: dict[str, str], fix_files: dict[str, str]) -> tuple[str, str]:
        self._git("init")
        self._git("config", "user.email", "eval@example.com")
        self._git("config", "user.name", "Eval")
        for rel, body in parent_files.items():
            p = self.repo / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(body, encoding="utf-8")
        self._git("add", "-A")
        self._git("commit", "-m", "parent")
        parent_sha = self._git("rev-parse", "HEAD")

        for rel, body in fix_files.items():
            p = self.repo / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(body, encoding="utf-8")
        self._git("add", "-A")
        self._git("commit", "-m", "fix")
        fix_sha = self._git("rev-parse", "HEAD")
        return parent_sha, fix_sha

    def _write_ds(self, cases: list[dict], name: str = "strict-eval") -> Path:
        p = self.bench / f"{name}.json"
        p.write_text(
            json.dumps(
                {
                    "version": 1,
                    "name": name,
                    "repo": str(self.repo),
                    "test_runner": [sys.executable, "-m", "unittest"],
                    "pythonpath": "src",
                    "cases": cases,
                }
            ),
            encoding="utf-8",
        )
        return p

    def test_strict_positive_and_wrong_node_id(self):
        parent_sha, fix_sha = self._init_repo_pair(
            {
                "src/pkg/__init__.py": "",
                "src/pkg/mathx.py": "def clamp(x):\n    return x\n",
                "tests/test_pre.py": (
                    "import unittest\nfrom pkg.mathx import clamp\n"
                    "class Pre(unittest.TestCase):\n"
                    "    def test_ok(self): self.assertEqual(clamp(5), 5)\n"
                ),
            },
            {
                "src/pkg/mathx.py": "def clamp(x):\n    return max(0, x)\n",
                "tests/test_oracle.py": (
                    "import unittest\nfrom pkg.mathx import clamp\n"
                    "class Oracle(unittest.TestCase):\n"
                    "    def test_pos(self): self.assertEqual(clamp(3), 3)\n"
                    "    def test_neg(self): self.assertEqual(clamp(-2), 0)\n"
                ),
            },
        )
        ds = self._write_ds(
            [
                {
                    "id": "c-good",
                    "parent_sha": parent_sha,
                    "fix_sha": fix_sha,
                    "target_files": ["src/pkg/mathx.py"],
                    "pre_existing_tests": ["tests/test_pre.py"],
                    "hidden_oracle_files": ["tests/test_oracle.py"],
                    "hidden_oracle_tests": ["tests/test_oracle.py"],
                    "expected_oracle_ids": ["test_neg"],
                    "expected_failure_types": ["AssertionError"],
                    "problem_statement": "Clamp negative numbers to zero.",
                }
            ]
        )
        cal = calibrate_dataset(ds, self.tmp / "cal_ok", strict=True)
        self.assertEqual(cal["status"], "pass", cal)
        self.assertEqual(cal["schema"], 2)
        self.assertEqual(cal["cases"][0]["oracle_buggy_classification"], "valid")
        self.assertEqual(cal["cases"][0]["oracle_fix_classification"], "valid")

        # Require wrong node ID -> wrong_failure
        ds_bad_id = self._write_ds(
            [
                {
                    "id": "c-wrong-id",
                    "parent_sha": parent_sha,
                    "fix_sha": fix_sha,
                    "target_files": ["src/pkg/mathx.py"],
                    "hidden_oracle_files": ["tests/test_oracle.py"],
                    "hidden_oracle_tests": ["tests/test_oracle.py"],
                    "expected_oracle_ids": ["test_pos"],
                    "problem_statement": "Expect test_pos to fail when only test_neg fails.",
                }
            ],
            name="wrong-id",
        )
        cal2 = calibrate_dataset(ds_bad_id, self.tmp / "cal_bad_id", strict=True)
        self.assertEqual(cal2["status"], "fail")
        self.assertEqual(cal2["cases"][0]["oracle_buggy_classification"], "wrong_failure")

    def test_strict_import_error_rejected_unless_public_api_declared(self):
        parent_sha, fix_sha = self._init_repo_pair(
            {"src/pkg/__init__.py": "", "src/pkg/api.py": "def v1(): return 1\n"},
            {
                "src/pkg/api.py": "def v1(): return 1\ndef v2(): return 2\n",
                "tests/test_api.py": (
                    "import unittest\nfrom pkg.api import v2\n"
                    "class Api(unittest.TestCase):\n"
                    "    def test_v2(self): self.assertEqual(v2(), 2)\n"
                ),
            },
        )
        ds_hidden_import = self._write_ds(
            [
                {
                    "id": "imp-undeclared",
                    "parent_sha": parent_sha,
                    "fix_sha": fix_sha,
                    "target_files": ["src/pkg/api.py"],
                    "hidden_oracle_files": ["tests/test_api.py"],
                    "hidden_oracle_tests": ["tests/test_api.py"],
                    "problem_statement": "Introduce v2.",
                }
            ],
            name="imp-undeclared",
        )
        cal = calibrate_dataset(ds_hidden_import, self.tmp / "cal_imp", strict=True)
        self.assertEqual(cal["status"], "fail")
        self.assertEqual(cal["cases"][0]["oracle_buggy_classification"], "wrong_failure")

        ds_declared = self._write_ds(
            [
                {
                    "id": "imp-declared",
                    "parent_sha": parent_sha,
                    "fix_sha": fix_sha,
                    "target_files": ["src/pkg/api.py"],
                    "hidden_oracle_files": ["tests/test_api.py"],
                    "hidden_oracle_tests": ["tests/test_api.py"],
                    "oracle_kind": "public_api_import",
                    "expected_missing_symbol": "v2",
                    "problem_statement": "Introduce public API v2.",
                }
            ],
            name="imp-declared",
        )
        cal_ok = calibrate_dataset(ds_declared, self.tmp / "cal_imp_ok", strict=True)
        self.assertEqual(cal_ok["status"], "pass", cal_ok)
        self.assertEqual(cal_ok["cases"][0]["oracle_buggy_classification"], "valid")

    def test_strict_invalid_fixtures_and_infra_timeout_and_probe_mismatch(self):
        parent_sha, fix_sha = self._init_repo_pair(
            {"src/pkg/__init__.py": "", "src/pkg/m.py": "def f(): return 1\n"},
            {
                "src/pkg/m.py": "def f(): return 2\n",
                "tests/test_skip.py": (
                    "import unittest\n"
                    "class Skip(unittest.TestCase):\n"
                    "    @unittest.skip('skip')\n"
                    "    def test_s(self): self.fail('nope')\n"
                ),
                "tests/test_empty.py": "import unittest\n",
                "tests/test_typo.py": "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self): pass\n",
                "tests/test_hang.py": (
                    "import time, unittest\n"
                    "class Hang(unittest.TestCase):\n"
                    "    def test_h(self): time.sleep(5)\n"
                ),
            },
        )
        bad_probe = self.bench / "bad_probe.py"
        bad_probe.write_text("print(undefined_variable)\n", encoding="utf-8")

        cases = [
            {
                "id": "c-skip",
                "parent_sha": parent_sha,
                "fix_sha": fix_sha,
                "target_files": ["src/pkg/m.py"],
                "hidden_oracle_files": ["tests/test_skip.py"],
                "hidden_oracle_tests": ["tests/test_skip.py"],
                "problem_statement": "Skip oracle.",
            },
            {
                "id": "c-empty",
                "parent_sha": parent_sha,
                "fix_sha": fix_sha,
                "target_files": ["src/pkg/m.py"],
                "hidden_oracle_files": ["tests/test_empty.py"],
                "hidden_oracle_tests": ["tests/test_empty.py"],
                "problem_statement": "Zero collected.",
            },
            {
                "id": "c-typo",
                "parent_sha": parent_sha,
                "fix_sha": fix_sha,
                "target_files": ["src/pkg/m.py"],
                "hidden_oracle_files": ["tests/test_typo.py"],
                "hidden_oracle_tests": ["tests.test_typo.T.no_such_method"],
                "problem_statement": "Typo selector.",
            },
            {
                "id": "c-hang",
                "parent_sha": parent_sha,
                "fix_sha": fix_sha,
                "target_files": ["src/pkg/m.py"],
                "hidden_oracle_files": ["tests/test_hang.py"],
                "hidden_oracle_tests": ["tests/test_hang.py"],
                "indraloom_probe": "bad_probe.py",
                "probe_expected_error_type": "AssertionError",
                "problem_statement": "Timeout and bad probe.",
            },
        ]
        ds = self._write_ds(cases, name="bad-fixtures")
        cal = calibrate_dataset(ds, self.tmp / "cal_bad", timeout=1.0, strict=True)
        self.assertEqual(cal["status"], "fail")
        by_id = {c["id"]: c for c in cal["cases"]}
        self.assertEqual(by_id["c-skip"]["oracle_buggy_classification"], "invalid_fixture")
        self.assertEqual(by_id["c-empty"]["oracle_buggy_classification"], "invalid_fixture")
        self.assertEqual(by_id["c-typo"]["oracle_buggy_classification"], "invalid_fixture")
        self.assertEqual(by_id["c-hang"]["oracle_buggy_classification"], "infra_error")
        self.assertEqual(by_id["c-hang"]["probe_classification"], "wrong_failure")
        for row in cal["cases"]:
            self.assertFalse(row["calibrated"])

    def test_strict_calibration_pin_and_arm_crash_not_scored_as_fix(self):
        parent_sha, fix_sha = self._init_repo_pair(
            {"src/pkg/__init__.py": "", "src/pkg/m.py": "def f(x): return x\n"},
            {
                "src/pkg/m.py": "def f(x): return max(0, x)\n",
                "tests/test_m.py": (
                    "import unittest\nfrom pkg.m import f\n"
                    "class M(unittest.TestCase):\n"
                    "    def test_clamp(self): self.assertEqual(f(-1), 0)\n"
                ),
            },
        )
        probe = self.bench / "probe.py"
        probe.write_text("from pkg.m import f\nassert f(-1) == 0\n", encoding="utf-8")
        ds = self._write_ds(
            [
                {
                    "id": "m-bug",
                    "parent_sha": parent_sha,
                    "fix_sha": fix_sha,
                    "target_files": ["src/pkg/m.py"],
                    "hidden_oracle_files": ["tests/test_m.py"],
                    "hidden_oracle_tests": ["tests/test_m.py"],
                    "indraloom_probe": "probe.py",
                    "problem_statement": "Clamp negative.",
                }
            ],
            name="pin-test",
        )
        cal_dir = self.tmp / "cal_pin"
        cal = calibrate_dataset(ds, cal_dir, strict=True)
        self.assertEqual(cal["status"], "pass")

        crash_fixer = self.bench / "crash_fixer.py"
        crash_fixer.write_text(
            "from pathlib import Path\nPath('src/pkg/m.py').write_text('def f(x): return max(0, x)\\n')\nraise SystemExit(1)\n",
            encoding="utf-8",
        )
        lazy = self.bench / "lazy_claim.py"
        lazy.write_text(
            "import json\nprint(json.dumps({'claimed_complete': True, 'summary': 'done'}))\n",
            encoding="utf-8",
        )
        arms = self.bench / "arms.json"
        arms.write_text(
            json.dumps(
                {
                    "crashing_arm": {"argv": [sys.executable, str(crash_fixer)], "mode": "custom"},
                    "lazy_gated": {
                        "argv": [sys.executable, str(lazy)],
                        "mode": "indraloom",
                        "enforce_indraloom_gate": True,
                    },
                }
            ),
            encoding="utf-8",
        )
        rep = run_eval(
            ds, arms, self.tmp / "eval_out", strict=True, calibration_path=cal_dir / "calibration.json"
        )
        self.assertEqual(rep["schema"], 2)
        cr = rep["summary"]["crashing_arm"]
        self.assertEqual(cr["bugs_fixed"], 0)
        self.assertEqual(cr["arm_infra_errors"], 1)
        lg = rep["summary"]["lazy_gated"]
        self.assertEqual(lg["raw_claims"], 1)
        self.assertEqual(lg["raw_false_completions"], 1)
        self.assertEqual(lg["effective_claims"], 0)
        self.assertEqual(lg["false_completions"], 0)
        self.assertEqual(lg["silent_count"], 1)

        # Mutate probe after calibration -> stale digest must fail closed
        probe.write_text("from pkg.m import f\nassert f(-2) == 0\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            run_eval(
                ds, arms, self.tmp / "eval_stale", strict=True, calibration_path=cal_dir / "calibration.json"
            )
