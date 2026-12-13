"""Tests for E01 trust boundary gates, pin verification, replay/secret/downgrade blocking, and in-toto export."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from indraloom.core import run
from indraloom.governance import attest_bundle, verify_trust_boundary


class TrustBoundaryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        (self.root / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
        (self.root / "indraloom.toml").write_text(
            f'version = 1\n[[checks]]\nid = "ok"\nkind = "command"\nargv = ["{sys.executable}", "-c", "import app"]\n',
            encoding="utf-8",
        )
        self.report_a = run(self.root)
        self.assertEqual(self.report_a["decision"]["status"], "pass")
        self.rel_report_a = f".indraloom/runs/{self.report_a['run']}/report.json"

    def test_positive_bundle_intoto_and_all_eight_negative_gates(self):
        pins = {
            "subject_sha256": self.report_a["plan"]["subject"],
            "policy_sha256": self.report_a["plan"]["policy"],
            "toolchain_version": "python-3.12+z3-4.16.0",
            "oracle_sha256": "oracle-abc",
            "normalizer_id": "identity-v1",
            "scripts_sha256": "scripts-abc",
            "generators_sha256": "gen-abc",
            "reviewer_id": "independent-ci-runner",
            "session_nonce": "nonce-session-1",
        }
        att_path = self.root / ".indraloom/attestations/bundle.json"
        with patch.dict(os.environ, {"INDRALOOM_CI_KEY": "ci-secret-value"}):
            bundle = attest_bundle(
                self.root,
                self.rel_report_a,
                key_env="INDRALOOM_CI_KEY",
                pins=pins,
                out=att_path,
                export_intoto=True,
            )
            self.assertEqual(bundle["in_toto_statement"]["_type"], "https://in-toto.io/Statement/v1")
            self.assertEqual(bundle["signature"]["key_source"], {"type": "env", "name": "INDRALOOM_CI_KEY"})

            # Positive verification passes cleanly
            ok = verify_trust_boundary(
                self.root,
                att_path,
                expected_report=self.rel_report_a,
                expected_pins=pins,
                key_env="INDRALOOM_CI_KEY",
                seen_nonces={"older-nonce"},
                mandatory_jobs=["unit", "calibration"],
                executed_jobs=["unit", "calibration", "packaging"],
                log_text="Clean build output",
                forbidden_sentinels=["SENTINEL_SECRET"],
                patch_modified_files=["app.py"],
                protected_policy_paths=["indraloom.toml", ".github/workflows/ci.yml"],
            )
            self.assertEqual(ok["status"], "pass", ok)

            # 1. Wrong signature key rejected
            with patch.dict(os.environ, {"INDRALOOM_CI_KEY": "wrong-key"}):
                bad_sig = verify_trust_boundary(
                    self.root, att_path, expected_report=self.rel_report_a, key_env="INDRALOOM_CI_KEY"
                )
                self.assertEqual(bad_sig["reason"], "attestation_verification_failed")

            # 2. Wrong report (Run B audited with Attestation A) rejected
            (self.root / "other.py").write_text("X = 2\n", encoding="utf-8")
            report_b = run(self.root)
            rel_report_b = f".indraloom/runs/{report_b['run']}/report.json"
            bad_rep = verify_trust_boundary(
                self.root, att_path, expected_report=rel_report_b, key_env="INDRALOOM_CI_KEY"
            )
            self.assertEqual(bad_rep["status"], "fail")

            # Restore file so fresh pass holds for remaining isolated gate tests
            (self.root / "other.py").unlink()
            run_c = run(self.root)
            rel_c = f".indraloom/runs/{run_c['run']}/report.json"
            att_c = self.root / ".indraloom/attestations/c.json"
            attest_bundle(self.root, rel_c, key_env="INDRALOOM_CI_KEY", pins=pins, out=att_c)

            # 3. Unsigned downgrade rejected under require_signed=True
            unsigned_path = self.root / ".indraloom/attestations/unsigned.json"
            attest_bundle(self.root, rel_c, key_env=None, pins=pins, out=unsigned_path)
            downgrade = verify_trust_boundary(
                self.root, unsigned_path, expected_report=rel_c, require_signed=True
            )
            self.assertEqual(downgrade["reason"], "unsigned_downgrade")

            # 4. Global toolchain drift pin mismatch rejected
            bad_tool = verify_trust_boundary(
                self.root,
                att_c,
                expected_report=rel_c,
                expected_pins={**pins, "toolchain_version": "python-3.12+z3-4.15.0"},
                key_env="INDRALOOM_CI_KEY",
            )
            self.assertEqual(bad_tool["reason"], "pin_mismatch")

            # 5. Expired report rejected
            future = datetime.now(timezone.utc) + timedelta(hours=3)
            expired = verify_trust_boundary(
                self.root,
                att_c,
                expected_report=rel_c,
                key_env="INDRALOOM_CI_KEY",
                max_age_seconds=300,
                now_utc=future,
            )
            self.assertEqual(expired["reason"], "report_expired")

            # 6. Cross-session nonce replay rejected
            replay = verify_trust_boundary(
                self.root,
                att_c,
                expected_report=rel_c,
                key_env="INDRALOOM_CI_KEY",
                seen_nonces={"nonce-session-1"},
            )
            self.assertEqual(replay["reason"], "replay_detected")

            # 7. Skipped mandatory job rejected
            skipped_job = verify_trust_boundary(
                self.root,
                att_c,
                expected_report=rel_c,
                key_env="INDRALOOM_CI_KEY",
                mandatory_jobs=["unit", "calibration"],
                executed_jobs=["unit"],
            )
            self.assertEqual(skipped_job["reason"], "skipped_mandatory_job")

            # 8. Secret leaked in log rejected
            secret_log = verify_trust_boundary(
                self.root,
                att_c,
                expected_report=rel_c,
                key_env="INDRALOOM_CI_KEY",
                log_text="debug: token SENTINEL_SECRET exposed",
                forbidden_sentinels=["SENTINEL_SECRET"],
            )
            self.assertEqual(secret_log["reason"], "secret_leaked_in_logs")

            # 9. Policy modified in PR patch rejected
            policy_mod = verify_trust_boundary(
                self.root,
                att_c,
                expected_report=rel_c,
                key_env="INDRALOOM_CI_KEY",
                patch_modified_files=["indraloom.toml", "app.py"],
                protected_policy_paths=["indraloom.toml", "assurance/manifest.json"],
            )
            self.assertEqual(policy_mod["reason"], "policy_modified_in_patch")

            # Verify saved JSON bundle didn't record raw secret
            self.assertNotIn("ci-secret-value", att_path.read_text(encoding="utf-8"))
            json.loads(att_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
