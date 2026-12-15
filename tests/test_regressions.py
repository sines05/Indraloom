import contextlib
import importlib.util
import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from indraloom.cli import main
from indraloom.core import plan, run
from indraloom.regressions import crystallize, regression


class RegressionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def cli(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main(["--json", "--root", str(self.root), *args])
        return code, json.loads(out.getvalue())

    def test_empty_corpus_is_inconclusive(self):
        res = regression({"id": "r", "kind": "regression"}, self.root, self.root / "out")
        self.assertEqual(res["status"], "inconclusive")

    @unittest.skipUnless(importlib.util.find_spec("hypothesis"), "needs property extra")
    def test_crystallize_from_lab_and_replay_fix(self):
        drv = self.root / "drv.py"
        drv.write_text("def property(data):\n    return data['x'] < 10\n", encoding="utf-8")
        code, lab_out = self.cli(
            "lab",
            "fuzz",
            "drv.py",
            "--domains",
            json.dumps({"x": {"min": 0, "max": 50}}),
            "--cases",
            "80",
            "--seed",
            "3",
        )
        self.assertEqual(code, 1, lab_out)
        cryst = crystallize(self.root, lab_id=lab_out["run"], name="bound-x")
        self.assertEqual(cryst["id"], "bound-x")

        (self.root / "indraloom.toml").write_text(
            'version = 1\n[[checks]]\nid = "reg"\nkind = "regression"\n', encoding="utf-8"
        )
        self.assertEqual(run(self.root)["decision"]["status"], "fail")

        drv.write_text("def property(data):\n    return data['x'] <= 50\n", encoding="utf-8")
        self.assertEqual(run(self.root)["decision"]["status"], "pass")

    def test_crystallize_from_exploration_run_and_cli(self):
        drv = self.root / "state_drv.py"
        drv.write_text(
            "import json, sys\nreq = json.load(sys.stdin)\n"
            "ok = len(req['actions']) == 0\n"
            "print(json.dumps({'ok': ok, 'witness': req}))\n",
            encoding="utf-8",
        )
        (self.root / "indraloom.toml").write_text(
            'version = 1\n[[checks]]\nid = "s"\nkind = "stateful"\ndriver = "state_drv.py"\n'
            'actions = ["push"]\ndepth = 1\n',
            encoding="utf-8",
        )
        code, rep = self.cli("verify")
        self.assertEqual(code, 1, rep)
        c_code, c_res = self.cli("crystallize", "--run", rep["run"], "--check", "s", "--name", "state-bug")
        self.assertEqual(c_code, 0, c_res)
        self.assertTrue((self.root / ".indraloom/regressions/state-bug.json").is_file())

    def test_example_project_and_early_config_validation(self):
        demo_src = Path(__file__).resolve().parents[1] / "examples" / "regressions"
        demo = self.root / "regressions_demo"
        shutil.copytree(demo_src, demo)
        self.assertEqual(run(demo)["decision"]["status"], "pass")
        (self.root / "indraloom.toml").write_text(
            'version = 1\n[[checks]]\nid = "j"\nkind = "journey"\npath = "index.html"\nsteps = []\n',
            encoding="utf-8",
        )
        with self.assertRaises(ValueError):
            plan(self.root)
