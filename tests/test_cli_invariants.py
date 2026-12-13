"""Tests for complete protocol.md invariants CLI surface (discover/list/show/propose/review/challenge/formalize/verify)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _cli(root: Path, *argv: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "indraloom.cli", "--root", str(root), *argv],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=30,
    )


class InvariantsCliTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.proj = Path(tmp.name).resolve()
        (self.proj / "app.py").write_text("X = 1\n", encoding="utf-8")
        (self.proj / "indraloom.toml").write_text(
            f'version = 1\n[[checks]]\nid = "ok"\nkind = "command"\nargv = ["{sys.executable}", "-c", "import app"]\n',
            encoding="utf-8",
        )

    def test_help_for_assess_and_all_invariants_subcommands(self):
        for cmd_args in (
            ("assess", "--help"),
            ("invariants", "--help"),
            ("invariants", "discover", "--help"),
            ("invariants", "list", "--help"),
            ("invariants", "show", "--help"),
            ("invariants", "propose", "--help"),
            ("invariants", "review", "--help"),
            ("invariants", "challenge", "--help"),
            ("invariants", "formalize", "--help"),
            ("invariants", "verify", "--help"),
        ):
            proc = _cli(self.proj, *cmd_args)
            self.assertEqual(proc.returncode, 0, f"{cmd_args}: {proc.stderr}")

    def test_propose_review_challenge_formalize_and_verify_lifecycle(self):
        # 1. Propose preview then --write
        preview = _cli(
            self.proj,
            "--json",
            "invariants",
            "propose",
            "--id",
            "INV-BUD-1",
            "--scope",
            "budget",
            "--predicate",
            "used + reserved <= limit",
            "--derived-from",
            "REQ-BUD-1",
            "--owner",
            "budget-maintainers",
            "--author",
            "worker-agent",
        )
        self.assertEqual(preview.returncode, 0, preview.stderr)
        self.assertEqual(json.loads(preview.stdout)["status"], "preview")
        self.assertFalse((self.proj / ".indraloom/lab/candidates/INV-BUD-1.json").exists())

        written = _cli(
            self.proj,
            "--json",
            "invariants",
            "propose",
            "--id",
            "INV-BUD-1",
            "--scope",
            "budget",
            "--predicate",
            "used + reserved <= limit",
            "--derived-from",
            "REQ-BUD-1",
            "--owner",
            "budget-maintainers",
            "--author",
            "worker-agent",
            "--write",
        )
        self.assertEqual(written.returncode, 0, written.stderr)
        cand_rel = json.loads(written.stdout)["path"]
        self.assertTrue((self.proj / cand_rel).is_file())

        # 2. Self-review (reviewer == author) is rejected; distinct reviewer succeeds
        self_rev = _cli(
            self.proj,
            "--json",
            "invariants",
            "review",
            "--candidate",
            cand_rel,
            "--reviewer",
            "worker-agent",
            "--decision",
            "approve",
            "--rationale",
            "self-rubber-stamp",
        )
        self.assertNotEqual(self_rev.returncode, 0)

        ext_rev = _cli(
            self.proj,
            "--json",
            "invariants",
            "review",
            "--candidate",
            cand_rel,
            "--reviewer",
            "senior-reviewer",
            "--decision",
            "approve",
            "--rationale",
            "Checked conservation scope and assumptions",
            "--write",
        )
        self.assertEqual(ext_rev.returncode, 0, ext_rev.stderr)
        rev_data = json.loads(ext_rev.stdout)
        self.assertEqual(rev_data["record"]["body"]["state"], "reviewed")
        self.assertEqual(rev_data["record"]["revision"], 2)

        # 3. Formalize deterministic skeleton (no LLM) for Lean and TLC
        for backend, out_rel in (("lean", "sketches/inv.lean"), ("tlc", "sketches/inv.tla")):
            form_res = _cli(
                self.proj,
                "--json",
                "invariants",
                "formalize",
                "--id",
                "INV-BUD-1",
                "--backend",
                backend,
                "--out",
                out_rel,
                "--write",
            )
            self.assertEqual(form_res.returncode, 0, form_res.stderr)
            payload = json.loads(form_res.stdout)
            self.assertFalse(payload["llm_called"])
            self.assertTrue((self.proj / out_rel).is_file())

        # 4. Challenge rejects trivial True spec via exit code 1
        (self.proj / "bad_spec.json").write_text(
            json.dumps(
                {
                    "name": "trivial",
                    "variables": {"x": "Nat"},
                    "preconditions": [],
                    "assumptions": [],
                    "invariant": {"const": True},
                }
            ),
            encoding="utf-8",
        )
        chal = _cli(self.proj, "--json", "invariants", "challenge", "--spec", "bad_spec.json")
        self.assertEqual(chal.returncode, 1, chal.stdout + chal.stderr)
        self.assertEqual(json.loads(chal.stdout)["finding"], "trivial_true_constant")

        # 5. `invariants verify` delegates cleanly to core.run
        ver = _cli(self.proj, "--json", "invariants", "verify")
        self.assertEqual(ver.returncode, 0, ver.stdout + ver.stderr)
        self.assertEqual(json.loads(ver.stdout)["decision"]["status"], "pass")


if __name__ == "__main__":
    unittest.main()
