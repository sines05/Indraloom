from pathlib import Path
import sys
import tempfile
import unittest

from indraloom.process import execute, LOG_LIMIT
from indraloom.tools import tool


class ProcessTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def invoke(self, source, **opts):
        return execute([sys.executable, "-c", source], self.root, self.root, **opts)

    def test_io(self):
        result = self.invoke(
            'import os; print(input(), os.environ["VAR"])', stdin="hello", env={"VAR": "world"}
        )
        self.assertEqual(result["stdout"].strip(), "hello world")
        self.assertTrue(execute(["no-such-tool-54947"], self.root, self.root)["error"])
        self.assertEqual(len(list(self.root.glob("*/stdout.log"))), 2)

    def test_limit(self):
        result = self.invoke('import sys; print("a"*2000000); print("b"*2000000,file=sys.stderr)')
        self.assertTrue(result["truncated"])
        for name in ("stdout", "stderr"):
            self.assertEqual(len(result[name]), LOG_LIMIT)
            self.assertEqual(next(self.root.glob(f"*/{name}.log")).stat().st_size, LOG_LIMIT)

    def test_timeout(self):
        result = self.invoke(
            "import subprocess,sys,time; "
            'subprocess.Popen([sys.executable,"-c","import time; time.sleep(9)"]); '
            "time.sleep(9)",
            timeout=0.3,
        )
        self.assertTrue(result["timed_out"])
        self.assertNotEqual(result["code"], 0)

    def test_require(self):
        check = dict(kind="command", argv=[sys.executable, "-c", "print(12)"])
        for pattern, status in [("12", "pass"), ("21", "fail"), ("^", "inconclusive")]:
            check["require"] = pattern
            self.assertEqual(tool(check, self.root, self.root)["status"], status)

    def test_junit(self):
        source = "import sys,pathlib; pathlib.Path(sys.argv[1]).write_text(sys.stdin.read())"
        check = dict(kind="junit", argv=[sys.executable, "-c", source, "{junit}"])
        case = '<testcase classname="C" name="test">{}</testcase>'
        for index, (body, expected, status, count) in enumerate(
            [
                ("", [], "inconclusive", 0),
                (case.format("<skipped/>"), [], "inconclusive", 0),
                (case.format("<error/>"), [], "fail", 1),
                (case.format(""), ["C.test"], "pass", 1),
                (case.format(""), ["C.other"], "inconclusive", 1),
            ]
        ):
            out = self.root / str(index)
            out.mkdir()
            check.update(expected_ids=expected, stdin=f"<testsuite>{body}</testsuite>")
            result = tool(check, self.root, out)
            self.assertEqual((result["status"], result["count"]), (status, count))
