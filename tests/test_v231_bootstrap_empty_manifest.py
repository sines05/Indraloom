"""Fresh `init` must allow task start while verify stays inconclusive."""

from __future__ import annotations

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
            verify = self._cli(repo, home, "verify")
            self.assertEqual(verify.returncode, 2)
            self.assertIn("INCONCLUSIVE", verify.stdout + verify.stderr)


if __name__ == "__main__":
    unittest.main()
