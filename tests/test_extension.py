import hashlib
import io
import json
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from indraloom.cli import main
from indraloom.core import plan, run, require_pass
from indraloom.derive import derive


class Extensions(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.policy = self.root / "indraloom.toml"

    def cli(self, *args):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["--json", "--root", str(self.root), *args])
        return code, json.loads(out.getvalue())

    def test_derive(self):
        src = Path("fees.py")
        req = Path("requirements.json")
        for p in (src, req):
            shutil.copy(Path(__file__).resolve().parents[1] / "examples/derive" / p, self.root / p)
        out = Path("draft")
        doc = derive(self.root, src, req, out)
        self.assertEqual(doc["functions"][0]["integer_probes"], [-1, 0, 1, 9, 10, 11])
        with self.assertRaises(FileExistsError):
            derive(self.root, src, req, out)
        self.assertEqual(run(self.root / out)["decision"]["status"], "pass")
        path = self.root / out / src
        path.write_text(path.read_text().replace(">= 10", "> 10"))
        self.assertEqual(run(self.root / out)["decision"]["status"], "fail")

    def test_no_code_executed_during_derivation(self):
        (self.root / "model.py").write_text("raise SystemExit(4)\ndef foo(x):return x")
        self.assertEqual(self.cli("derive", "model.py")[0], 0)
        self.assertEqual(self.cli("derive", "model.py", "--out", "generated")[0], 2)
        self.assertFalse((self.root / "generated").exists())

    def test_pin_and_audit(self):
        argv = json.dumps([sys.executable, "-c", "print(123)"])
        self.policy.write_text('version=1\n[[checks]]\nid="A"\nkind="command"\nargv=' + argv)
        pin = plan(self.root)["policy"]
        self.assertEqual(self.cli("verify", "--policy-pin", "wrong")[0], 2)
        self.assertFalse((self.root / ".indraloom").exists())
        status, r = self.cli("verify", "--policy-pin", pin)
        self.assertEqual(status, 0)
        rel = f".indraloom/runs/{r['run']}/report.json"
        file = self.root / rel
        sha = hashlib.sha256(file.read_bytes()).hexdigest()
        self.assertEqual(self.cli("audit", rel, "--sha256", sha)[0], 0)
        self.assertEqual(self.cli("audit", rel, "--sha256", "wrong")[0], 2)
        next(file.parent.rglob("stdout.log")).unlink()
        with self.assertRaisesRegex(ValueError, "artifacts"):
            require_pass(self.root, rel)

    def test_python_impact_plan(self):
        from unittest.mock import patch

        (self.root / "a.py").touch()
        (self.root / "b.py").write_text("import a")
        (self.root / "c.py").touch()
        self.policy.write_text(
            "version=1\n"
            + "".join(
                f'[[checks]]\nid="{n}"\nkind="command"\nargv=["true"]\n[[contracts]]\nid="{n}"\nexpect="test"\nrequire=["{n}"]\npaths=["{n}.py"]\n'
                for n in "abc"
            )
        )
        with patch("indraloom.core.changes", return_value=["a.py"]):
            self.assertEqual(plan(self.root, "HEAD")["contracts"], ["a", "b"])
            (self.root / "c.py").write_text("__import__(name)")
            self.assertEqual(plan(self.root, "HEAD")["scope"], "full")

    def test_json_parity(self):
        if not shutil.which("node"):
            self.policy.write_text(
                'version=1\n[[checks]]\nid="P"\nkind="json_parity"\ncases=[{id="x",reference="1",candidate="1"}]'
            )
            self.assertEqual(self.cli("verify")[0], 2)
            return
        src = Path(__file__).resolve().parents[1] / "examples/parity/indraloom.toml"
        raw = src.read_text()
        self.policy.write_text(raw)
        self.assertEqual(self.cli("verify")[0], 0)
        self.policy.write_text(raw.replace("9007199254740993", "9007199254740992", 1))
        self.assertEqual(self.cli("verify")[0], 1)
        self.policy.write_text(raw.replace("abs=", 'expires="2000-01-01", abs='))
        self.assertEqual(self.cli("verify")[0], 2)
