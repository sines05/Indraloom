import shutil
import tempfile
import tomllib
import unittest
from pathlib import Path

from indraloom.upstream import upstream


class AnchorTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "project"
        shutil.copytree(Path(__file__).resolve().parents[1] / "examples/upstream", self.root)
        self.check = tomllib.loads((self.root / "indraloom.toml").read_text())["checks"][0]
        self.source = self.root / "counter.py"

    def verify(self):
        return upstream(self.check, self.root, self.root)

    def test_example(self):
        result = self.verify()
        self.assertEqual(result["status"], "pass")
        self.assertEqual(result["count"], 2)

    def test_new_write(self):
        with self.source.open("a") as stream:
            stream.write('        setattr(self, "value", 0)\n')
        result = self.verify()
        self.assertEqual(result["status"], "fail")
        self.assertEqual(result["count"], 3)

    def test_stale_quote(self):
        self.source.write_text(self.source.read_text().replace("+= 1", "+= 2"))
        self.assertEqual(self.verify()["status"], "fail")

    def test_escaped_source(self):
        self.check["paths"] = ["../counter.py"]
        self.assertEqual(self.verify()["status"], "inconclusive")

    def test_no_writes(self):
        table = self.root / "anchors.tsv"
        table.write_text(table.read_text().splitlines()[0])
        self.source.write_text("raise RuntimeError()")
        self.assertEqual(self.verify()["status"], "inconclusive")
