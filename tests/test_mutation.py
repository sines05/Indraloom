import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

from indraloom.mutants import mutate


class MutationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.out = self.root / "out"
        self.out.mkdir()
        self.source = self.root / "subject.py"
        self.source.write_text("ok = True  # False\n")
        self.check = dict(source="subject.py", include=[], fingerprint="BAD")

    def run_code(self, code):
        self.check["argv"] = [sys.executable, "-c", "from subject import ok\n" + code]
        return mutate(self.check, self.root, self.out)

    def test_example(self):
        demo = Path(__file__).resolve().parents[1] / "examples/mutation"
        check = tomllib.loads((demo / "indraloom.toml").read_text())["checks"][0]
        check["argv"][0] = sys.executable
        result = mutate(check, demo, self.out)
        self.assertEqual((result["status"], result["count"]), ("pass", 3), result)

    def test_isolation(self):
        tests = self.root / "suite"
        tests.mkdir()
        for name in (".env", "secrets.py", "keys.pem", "helper.py"):
            (tests / name).touch()
        self.check["include"] = ["suite"]
        result = self.run_code("""from pathlib import Path
assert list(Path('suite').iterdir()) == [Path('suite/helper.py')]
Path('marker').touch(exist_ok=False)
assert ok, 'BAD'
""")
        self.assertEqual(result["status"], "pass", result)
        self.assertEqual(result["count"], 1)
        self.assertFalse((self.root / "marker").exists())
        self.assertEqual(self.source.read_text(), "ok = True  # False\n")

    def test_survivor_and_error(self):
        result = self.run_code("pass")
        self.assertEqual(result["status"], "fail")
        self.assertEqual(result["details"]["survived"], 1)
        result = self.run_code("if not ok: raise RuntimeError('unrelated')")
        self.assertEqual(result["status"], "inconclusive")
        self.assertEqual(result["details"]["errors"], 1)

    def test_baseline_and_limit(self):
        self.source.write_text("ok = True and True")
        self.assertEqual(self.run_code("print('BAD')")["count"], 0)
        self.check["limit"] = 1
        result = self.run_code("assert ok, 'BAD'")
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["details"]["available"], 3)

    def test_invalid_inputs(self):
        (self.root / "link.py").symlink_to(self.source)
        for name in ("../subject.py", str(self.source), "link.py", ".env"):
            self.check["include"] = [name]
            self.assertEqual(self.run_code("pass")["status"], "inconclusive")
