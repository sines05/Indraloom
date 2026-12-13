import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from indraloom.cli import main
from indraloom.core import plan, run
from indraloom.governance import attest, verify_attestation
from indraloom.process import execute


class GovernanceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        (self.root / "indraloom.toml").write_text(
            f'version = 1\n[[checks]]\nid = "ok"\nkind = "command"\nargv = {json.dumps([sys.executable, "-c", "print(1)"])}\n',
            encoding="utf-8",
        )

    def test_attest_and_verify_hmac(self):
        rep = run(self.root)
        rel = f".indraloom/runs/{rep['run']}/report.json"
        att_path = Path(".indraloom/attestations/attest.json")
        with patch.dict(os.environ, {"INDRALOOM_TEST_KEY": "super-secret-key"}):
            rec = attest(self.root, rel, key_env="INDRALOOM_TEST_KEY", out=att_path)
            self.assertEqual(rec["signature"]["alg"], "hmac-sha256")
            self.assertNotIn("super-secret-key", (self.root / att_path).read_text())

            pin = plan(self.root)["policy"]
            res = verify_attestation(self.root, att_path, key_env="INDRALOOM_TEST_KEY", policy_pin=pin)
            self.assertEqual(res["status"], "pass")
            self.assertTrue(res["signed"])

            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = main(
                    [
                        "--json",
                        "--root",
                        str(self.root),
                        "audit",
                        rel,
                        "--policy-pin",
                        pin,
                        "--attestation",
                        str(att_path),
                        "--key-env",
                        "INDRALOOM_TEST_KEY",
                    ]
                )
            self.assertEqual(code, 0)

        with patch.dict(os.environ, {"INDRALOOM_TEST_KEY": "wrong-key"}):
            with self.assertRaisesRegex(ValueError, "HMAC"):
                verify_attestation(self.root, att_path, key_env="INDRALOOM_TEST_KEY")

        with self.assertRaisesRegex(ValueError, "policy_sha256"):
            verify_attestation(self.root, att_path, policy_pin="deadbeef")

        (self.root / "new.py").touch()
        with self.assertRaises(ValueError):
            verify_attestation(self.root, att_path, require_fresh=True)

    def test_attestation_cannot_validate_different_report(self):
        rep_a = run(self.root)
        rep_b = run(self.root)
        rel_a = f".indraloom/runs/{rep_a['run']}/report.json"
        rel_b = f".indraloom/runs/{rep_b['run']}/report.json"
        att_path = Path(".indraloom/attestations/attest_a.json")
        with patch.dict(os.environ, {"INDRALOOM_TEST_KEY": "super-secret-key"}):
            attest(self.root, rel_a, key_env="INDRALOOM_TEST_KEY", out=att_path)
            with self.assertRaisesRegex(ValueError, "does not match"):
                verify_attestation(self.root, att_path, expected_report=rel_b, key_env="INDRALOOM_TEST_KEY")
            out = io.StringIO()
            err = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = main(
                    [
                        "--json",
                        "--root",
                        str(self.root),
                        "audit",
                        rel_b,
                        "--attestation",
                        str(att_path),
                        "--key-env",
                        "INDRALOOM_TEST_KEY",
                    ]
                )
            self.assertEqual(code, 2)
            self.assertIn("does not match", json.loads(out.getvalue())["error"])

    def test_missing_signing_secret_fails_closed(self):
        rep = run(self.root)
        rel = f".indraloom/runs/{rep['run']}/report.json"
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(ValueError, "Signing secret missing"):
                attest(self.root, rel, key_env="MISSING_SECRET_VAR")

    def test_sandbox_fails_closed_when_unavailable(self):
        out = self.root / "proc_out"
        out.mkdir()
        res = execute([sys.executable, "-c", "print(1)"], self.root, out, sandbox="unknown")
        self.assertIsNotNone(res["error"])
        with patch.dict(os.environ, {}, clear=True):
            res2 = execute([sys.executable, "-c", "print(1)"], self.root, out, sandbox="env")
            self.assertIn("INDRALOOM_SANDBOX_CMD", res2["error"])
