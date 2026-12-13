import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from indraloom.behavior import behavior


def cmd(source):
    return [sys.executable, "-c", source]


ECHO = cmd("import sys; sys.stdout.write(sys.stdin.read())")
BAD = cmd("import sys; sys.stderr.write('wrong answer'); sys.exit(2)")


class BehaviorTests(unittest.TestCase):
    def check(self, kind, **kwargs):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            return behavior(dict(kind=kind, **kwargs), root, root)

    def test_golden(self):
        result = self.check(
            "golden", argv=ECHO, cases=[{"stdin": "abc", "stdout": "abc"}, {"stdin": "", "stdout": " "}]
        )
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["status"], "fail")
        self.assertEqual(result["details"]["cases"][0]["status"], "pass")
        result = self.check(
            "golden", argv=BAD, cases=[{"stdin": "", "stdout": "", "stderr": "wrong answer", "code": 2}]
        )
        self.assertEqual(result["status"], "pass")

    def test_invalid_cases_never_pass(self):
        for cases in ([], [{"stdin": ""}], [{"stdin": "", "stdout": "", "code": False}]):
            result = self.check("golden", argv=ECHO, cases=cases)
            self.assertEqual(result["status"], "inconclusive")
            self.assertEqual(result["count"], 0)

    def test_differential(self):
        for reference, candidate, expected in [
            (ECHO, ECHO, "pass"),
            (BAD, BAD, "fail"),
            (ECHO, BAD, "fail"),
            (ECHO, cmd("pass"), "fail"),
            (ECHO, ["./missing"], "inconclusive"),
        ]:
            result = self.check(
                "differential", reference=reference, candidate=candidate, cases=[{"stdin": "sample"}]
            )
            self.assertEqual(result["status"], expected)

    def test_mutation(self):
        for baseline, mutated, fingerprint, expected in [
            (ECHO, BAD, "wrong answer", "pass"),
            (BAD, BAD, "wrong answer", "fail"),
            (ECHO, BAD, "unrelated", "fail"),
            (ECHO, ECHO, "wrong answer", "fail"),
            (cmd("print('wrong answer')"), BAD, "wrong answer", "fail"),
            (ECHO, BAD, "", "inconclusive"),
        ]:
            result = self.check("mutation", baseline=baseline, mutated=mutated, fingerprint=fingerprint)
            self.assertEqual(result["status"], expected)
