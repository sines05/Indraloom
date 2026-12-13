import json
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
import unittest

from indraloom.delegation import delegate


class Delegates(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.out = self.root / "out"
        self.out.mkdir()
        (self.root / "data").write_text("before")
        self.diff = "--- data\n+++ data\n@@ -1 +1 @@\n-before\n+after\n"
        worker = f"""
import json
from pathlib import Path
assert Path('data').read_text() == 'before'
Path('data').write_text('after')
print(json.dumps(dict(summary='replace data', diff={self.diff!r})))
"""
        judge = """
import json, sys
from pathlib import Path
assert Path('data').read_text() == 'before'
r = json.load(sys.stdin)
print(json.dumps(dict(id=r['id'], accept='after' in r['proposal']['diff'], reason=r['prompt'])))
"""
        self.check = dict(
            include=["data"],
            jobs=2,
            judge=[sys.executable, "-c", judge],
            tasks=[dict(id=i, prompt=i, argv=[sys.executable, "-c", worker]) for i in ("a", "b")],
        )

    def test_clean_copies_and_saved_diffs(self):
        result = delegate(self.check, self.root, self.out)
        self.assertEqual(result["count"], 2, result)
        self.assertEqual((self.root / "data").read_text(), "before")
        for row in result["details"]["tasks"]:
            self.assertEqual((self.out / row["evidence"] / "proposal.diff").read_text(), self.diff)

    def test_invalid_configuration(self):
        (self.root / ".env").write_text("private")
        (self.root / "link").symlink_to("data")
        for override in [dict(include=[x]) for x in (".env", "../data", "link")] + [
            dict(jobs=0),
            dict(tasks=[]),
            dict(judge=[]),
            dict(judge=self.check["tasks"][0]["argv"]),
        ]:
            result = delegate({**self.check, **override}, self.root, self.out)
            self.assertEqual(result["status"], "fail", override)
        self.assertFalse(list(self.out.iterdir()))

    def test_fail_closed(self):
        self.check["tasks"] = self.check["tasks"][:1]
        for answer in [False, "true", 1]:
            response = json.dumps(dict(id="a", accept=answer, reason="test"))
            self.check["judge"] = [sys.executable, "-c", f"print({response!r})"]
            self.assertEqual(delegate(self.check, self.root, self.out)["status"], "fail")
        self.check["tasks"][0]["argv"] = [sys.executable, "-c", "print('bad')"]
        result = delegate(self.check, self.root, self.out)
        self.assertIn("worker", result["details"]["tasks"][0]["error"])

    def test_example(self):
        root = Path(__file__).resolve().parents[1] / "examples/delegates"
        check = tomllib.loads((root / "indraloom.toml").read_text())["checks"][0]
        result = delegate(check, root, self.out)
        self.assertEqual(result["status"], "pass", result)

    def test_worktree_mode_with_independent_verifier(self):
        repo = self.root / "repo"
        repo.mkdir()

        def git(*args):
            subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True)

        git("init")
        git("config", "user.email", "test@example.com")
        git("config", "user.name", "Test")
        (repo / "val.txt").write_text("old\n", encoding="utf-8")
        git("add", "val.txt")
        git("commit", "-m", "init")

        worker = (
            "import json\nfrom pathlib import Path\n"
            "Path('val.txt').write_text('new\\n')\n"
            "print(json.dumps({'summary': 'updated val.txt'}))\n"
        )
        judge = (
            "import json, sys\nr = json.load(sys.stdin)\n"
            "ok = r['verification']['passed'] and '+new' in r['proposal'].get('diff', '')\n"
            "print(json.dumps({'id': r['id'], 'accept': ok, 'reason': 'verified'}))\n"
        )
        check = {
            "mode": "worktree",
            "include": [],
            "verify_argv": [
                sys.executable,
                "-c",
                "from pathlib import Path; assert Path('val.txt').read_text() == 'new\\n'",
            ],
            "judge": [sys.executable, "-c", judge],
            "tasks": [{"id": "t1", "prompt": "update val", "argv": [sys.executable, "-c", worker]}],
        }
        res = delegate(check, repo, self.out)
        self.assertEqual(res["status"], "pass", res)
        self.assertEqual((repo / "val.txt").read_text(), "old\n")
        ev = self.out / res["details"]["tasks"][0]["evidence"]
        self.assertTrue((ev / "proposal.diff").is_file())
        self.assertTrue(json.loads((ev / "verify.json").read_text())["passed"])
