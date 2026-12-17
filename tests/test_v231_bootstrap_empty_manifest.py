"""Fresh `init` must allow task start while verify stays inconclusive."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SRC = str(Path(__file__).resolve().parents[1] / "src")


class FreshInitBootstrapTests(unittest.TestCase):
    def _cli(self, cwd: Path, home: Path, *args: str) -> subprocess.CompletedProcess:
        env = {**os.environ, "INDRALOOM_HOME": str(home), "PYTHONPATH": SRC}
        return subprocess.run(
            [sys.executable, "-m", "indraloom", *args], cwd=cwd, env=env, capture_output=True, text=True
        )

    def test_start_before_init_guides_existing_task_without_writing_policy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, home = Path(tmp) / "repo", Path(tmp) / "home"
            repo.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            start = self._cli(
                repo, home, "--json", "task", "start", "--intent", "Build marketplace with escrow"
            )
            self.assertEqual(start.returncode, 0, start.stderr)
            task = json.loads(start.stdout)
            self.assertFalse((repo / "indraloom.toml").exists())
            self.assertEqual(task["verification_setup"]["command"], "indraloom init")
            self.assertEqual(self._cli(repo, home, "init").returncode, 0)
            tasks = json.loads(self._cli(repo, home, "--json", "task", "list").stdout)["tasks"]
            self.assertEqual([t["task_id"] for t in tasks], [task["task_id"]])
            self.assertNotIn("verification_setup", tasks[0])

    def test_init_then_task_start_succeeds_and_verify_inconclusive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, home = Path(tmp) / "repo", Path(tmp) / "home"
            repo.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            self.assertEqual(self._cli(repo, home, "init", "--version", "2").returncode, 0)
            route = self._cli(repo, home, "task", "route", "--intent", "Build marketplace with escrow")
            self.assertEqual(route.returncode, 0, route.stderr)
            start = self._cli(repo, home, "task", "start", "--intent", "Build marketplace with escrow")
            self.assertEqual(start.returncode, 0, start.stderr)
            self.assertIn('"task_id"', start.stdout)
            self.assertNotIn("verification_setup", start.stdout)
            verify = self._cli(repo, home, "verify")
            self.assertEqual(verify.returncode, 2)
            self.assertIn("INCONCLUSIVE", verify.stdout + verify.stderr)


if __name__ == "__main__":
    unittest.main()
