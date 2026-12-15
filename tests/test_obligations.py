"""Tests for I04 opt-in v2 obligations, vertical slice recovery, witness checks, negative controls, and pins."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

from indraloom.cli import main
from indraloom.core import plan, run

REPO_ROOT = Path(__file__).resolve().parents[1]
RECOVERY_EXAMPLE = REPO_ROOT / "examples" / "assurance" / "recovery"


class ObligationsTests(unittest.TestCase):
    def _cli(self, root: Path, *args: str) -> tuple[int, dict]:
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(["--json", "--root", str(root), *args])
        return code, json.loads(out.getvalue())

    def test_recovery_vertical_slice_passes_end_to_end_and_rejects_weakened_policy_pin(self):
        from indraloom.formal import resolve_tlc_command

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve() / "recovery"
            shutil.copytree(RECOVERY_EXAMPLE, root)
            pin = plan(root)["policy"]
            if resolve_tlc_command() is not None:
                code, rep = self._cli(root, "verify", "--policy-pin", pin)
                self.assertEqual(code, 0, rep)
                self.assertEqual(rep["decision"]["status"], "pass")
                self.assertEqual(rep["decision"]["assurance"]["status"], "pass")
            else:
                code_inc, rep_inc = self._cli(root, "verify", "--policy-pin", pin)
                self.assertEqual(code_inc, 2, rep_inc)
                code_p, rep_p = self._cli(root, "verify", "--profile", "portable")
                self.assertEqual(code_p, 0, rep_p)
                self.assertIn("tlc", rep_p["decision"]["unverified_tools"])
                self.assertFalse(rep_p["decision"]["release_eligible"])

            # Downgrading enforce -> observe or weakening manifest changes policy digest -> blocked by --policy-pin
            toml_text = (
                (root / "indraloom.toml")
                .read_text(encoding="utf-8")
                .replace('mode = "enforce"', 'mode = "observe"')
            )
            (root / "indraloom.toml").write_text(toml_text, encoding="utf-8")
            code_bad, err_bad = self._cli(root, "verify", "--policy-pin", pin)
            self.assertEqual(code_bad, 2)
            self.assertIn("Policy pin mismatch", err_bad["error"])

    def test_missing_witness_inconclusive_and_surviving_negative_control_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "assurance").mkdir()
            unit_code = (
                "import json,sys; c=json.load(sys.stdin)['check']; "
                "print(json.dumps({'id':c['id'],'status':'pass','count':1,'summary':'ok','details':{'witnesses':[]}}))"
            )
            neg_code = (
                "import json,sys; c=json.load(sys.stdin)['check']; "
                "print(json.dumps({'id':c['id'],'status':'pass','count':1,'summary':'caught'}))"
            )
            (root / "indraloom.toml").write_text(
                "version = 2\n"
                "[assurance]\n"
                'manifest = "assurance/manifest.json"\n'
                'mode = "enforce"\n'
                "[[checks]]\n"
                'id = "unit_ok"\nkind = "plugin"\n'
                f"argv = {json.dumps([sys.executable, '-c', unit_code])}\n"
                "[[checks]]\n"
                'id = "neg_ctrl"\nkind = "plugin"\n'
                f"argv = {json.dumps([sys.executable, '-c', neg_code])}\n",
                encoding="utf-8",
            )
            (root / "assurance" / "manifest.json").write_text(
                json.dumps(
                    {
                        "schema": "indraloom.assurance.manifest/v2",
                        "requirements": ["REQ-1"],
                        "invariants": ["INV-1"],
                        "obligations": [
                            {
                                "id": "OBL-1",
                                "invariant_id": "INV-1",
                                "checks": ["unit_ok"],
                                "witnesses": ["reconcile-entered"],
                                "negative_controls": ["neg_ctrl"],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            # Even though unit_ok passed, missing witness -> exit 2 (inconclusive)!
            code, rep = self._cli(root, "verify")
            self.assertEqual(code, 2, rep)
            self.assertEqual(rep["decision"]["assurance"]["status"], "inconclusive")

            # Observe mode does not fail v1 decision, but surfaces unmet obligation
            (root / "indraloom.toml").write_text(
                (root / "indraloom.toml")
                .read_text(encoding="utf-8")
                .replace('mode = "enforce"', 'mode = "observe"'),
                encoding="utf-8",
            )
            code_obs, rep_obs = self._cli(root, "verify")
            self.assertEqual(code_obs, 0, rep_obs)
            self.assertEqual(rep_obs["decision"]["assurance"]["status"], "inconclusive")

            # Back to enforce + surviving negative control -> exit 1 (fail)!
            (root / "indraloom.toml").write_text(
                (root / "indraloom.toml")
                .read_text(encoding="utf-8")
                .replace('mode = "observe"', 'mode = "enforce"')
                .replace(
                    "'status':'pass','count':1,'summary':'caught'",
                    "'status':'fail','count':1,'summary':'escaped'",
                ),
                encoding="utf-8",
            )
            code_fail, rep_fail = self._cli(root, "verify")
            self.assertEqual(code_fail, 1, rep_fail)
            self.assertIn("OBL-1", rep_fail["decision"]["failed"])

    def test_v1_without_assurance_still_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "indraloom.toml").write_text(
                f'version = 1\n[[checks]]\nid = "ok"\nkind = "command"\nargv = {json.dumps([sys.executable, "-c", "print(1)"])}\n',
                encoding="utf-8",
            )
            rep = run(root)
            self.assertEqual(rep["decision"]["status"], "pass")
            self.assertNotIn("assurance", rep["plan"])
            self.assertNotIn("assurance", rep["decision"])


if __name__ == "__main__":
    unittest.main()
