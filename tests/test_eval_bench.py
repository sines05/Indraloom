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
