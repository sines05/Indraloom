import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from indraloom.cli import main
from indraloom.core import run, plan, decide, explain, require_pass
from indraloom.workflow import workflow


def cmd(name="smoke", program="print(123)", kind="command", other=""):
    return f'[[checks]]\nid="{name}"\nkind="{kind}"\nargv={json.dumps([sys.executable, "-c", program])}\n{other}\n'


class Runtime(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.config = self.root / "indraloom.toml"

    def configure(self, body):
        self.config.write_text("version=1\n" + body)

    def cli(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main(["--json", "--root", str(self.root), *args])
        return code, json.loads(out.getvalue())

    def test_empty_and_overwrite(self):
        code, init_res = self.cli("init")
        self.assertEqual(code, 0, init_res)
        self.assertEqual(init_res["version"], 2)
        self.assertEqual(init_res["mode"], "enforce")
        self.assertTrue((self.root / "assurance/manifest.json").is_file())
        ins_code, ins_res = self.cli("inspect")
        self.assertEqual(ins_code, 0, ins_res)
        self.assertNotIn("policy_error", ins_res)
        self.assertEqual(self.cli("init")[0], 2)
        self.assertEqual(self.cli("verify")[0], 2)
        self.configure(cmd(program="raise SystemExit(1)"))
        self.assertEqual(self.cli("verify")[0], 1)

    def test_init_v1_option(self):
        code, res = self.cli("init", "--version", "1")
        self.assertEqual(code, 0, res)
        self.assertEqual(res["version"], 1)
        self.assertIn("version = 1", (self.root / "indraloom.toml").read_text(encoding="utf-8"))
        self.assertFalse((self.root / "assurance/manifest.json").exists())

    def test_dependency_blocking_and_minimum(self):
        self.configure(
            cmd("broken", other="min_count=2") + cmd("slow", other='needs=["broken"]') + cmd("healthy")
        )
        report = run(self.root, jobs=2)
        self.assertEqual(report["decision"]["status"], "inconclusive")
        self.assertEqual([r["status"] for r in report["evidence"]], ["inconclusive", "inconclusive", "pass"])
        self.assertNotIn("seconds", report["evidence"][1])

    def test_evidence_identity(self):
        self.configure(cmd())
        code, r = self.cli("verify")
        self.assertEqual(code, 0, r)
        p = r["plan"]
        rec = r["evidence"][0]
        for rows in (
            [],
            [rec, rec],
            [dict(rec, plan="other")],
            [dict(rec, count=0)],
            [None],
            [dict(rec, id="x")],
        ):
            self.assertEqual(decide(p, rows, p["subject"])["status"], "inconclusive")
        self.assertTrue(explain(self.root, "smoke")["fresh_tree"])
        (self.root / "config.ini").write_text("changed")
        self.assertFalse(explain(self.root, "smoke", r["run"])["fresh_tree"])

    def test_source_change_during_check(self):
        self.configure(cmd(program="open('generated.txt','w').close()"))
        result = run(self.root)
        self.assertEqual(result["decision"]["status"], "inconclusive")

    def test_plugin(self):
        prog = 'import json,sys; c=json.load(sys.stdin)["check"]; print(json.dumps(dict(id=c["id"],status="pass",count=1,summary="OK")))'
        self.configure(cmd("external", prog, "plugin"))
        self.assertEqual(self.cli("verify")[0], 0)
        self.configure(cmd("external", prog.replace('id=c["id"]', 'id="wrong"'), "plugin"))
        self.assertEqual(self.cli("verify")[0], 2)

    def test_policy_errors(self):
        for policy in (
            cmd() + cmd(),
            cmd(other='needs=["smoke"]'),
            cmd(other='need=["other"]'),
            cmd("../escape"),
            cmd(other="min_count=0"),
        ):
            self.configure(policy)
            with self.assertRaises(ValueError):
                plan(self.root)

    def test_select(self):
        def git(*args):
            subprocess.run(["git", *args], cwd=self.root, check=True, capture_output=True)

        git("init")
        self.configure(
            cmd("a")
            + cmd("b")
            + cmd("base")
            + "\n".join(
                f'[[contracts]]\nid="{c}"\nexpect="valid"\npaths=["{c}.txt"]\nrequire=["{c}"]' for c in "ab"
            )
        )
        git("add", "indraloom.toml")
        git("-c", "user.name=Tests", "-c", "user.email=test@example.com", "commit", "-m", "base")
        (self.root / "a.txt").touch()
        self.assertEqual([c["id"] for c in plan(self.root, "HEAD")["checks"]], ["a", "base"])
        (self.root / "other").touch()
        self.assertEqual(plan(self.root, "HEAD")["scope"], "full")
        self.assertEqual(len(plan(self.root, "HEAD")["checks"]), 3)

    def test_replay_on_changed_tree(self):
        self.configure('[[checks]]\nid="s"\nkind="stateful"\ndriver="d.py"\nactions=["add"]\ndepth=1')
        driver = self.root / "d.py"
        source = "import json,sys; x=json.load(sys.stdin); print(json.dumps(dict(ok=False,witness=x)))"
        driver.write_text(source)
        self.assertEqual(self.cli("verify")[0], 1)
        self.assertEqual(self.cli("replay", "s")[0], 1)
        driver.write_text(source.replace("False", "True"))
        code, replayed = self.cli("replay", "s")
        self.assertEqual(code, 0)
        self.assertFalse(replayed["original_tree"])
        self.assertEqual(replayed["request"]["actions"], [])
        self.assertEqual(self.cli("replay", "s", "--case", "999")[0], 2)

    def test_verified_checkpoint(self):
        self.configure(
            cmd() + '[workflows.release]\nsteps=[{id="qa",capability="verification.evidence",verified=true}]'
        )
        workflow(self.root, "start", "release")
        with self.assertRaises(ValueError):
            workflow(self.root, "complete", "release", "qa", "indraloom.toml")
        report = run(self.root)
        rel = f".indraloom/runs/{report['run']}/report.json"
        state = workflow(self.root, "complete", "release", "qa", rel)
        self.assertEqual(state["status"], "complete")
        (self.root / "new.py").touch()
        self.assertEqual(workflow(self.root, "next", "release")["stale"], ["qa"])
        with self.assertRaises(ValueError):
            require_pass(self.root, rel)
