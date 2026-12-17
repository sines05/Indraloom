"""Tests for v2.4 W08 legacy compatibility, cache key soundness, packs, dual SKILL.md parity, and docs."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile
import unittest

from indraloom.assurance.obligations import evaluate_obligations
from indraloom.check_cache import compute_check_cache_key
from indraloom.cli import main as cli_main
from indraloom.cli import parser as cli_parser
from indraloom.vendor.vstack import anchors


REPO_ROOT = Path(__file__).resolve().parents[1]


class W08CompatMigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="indraloom-v24-w08-")
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.prev_home = os.environ.get("INDRALOOM_HOME")
        self.prev_user_home = os.environ.get("HOME")
        os.environ["INDRALOOM_HOME"] = str(self.base / "indraloom-home")
        os.environ["HOME"] = str(self.base / "user-home")
        (self.base / "user-home").mkdir(parents=True, exist_ok=True)
        self.addCleanup(self._restore_env)

    def _restore_env(self) -> None:
        if self.prev_home is None:
            os.environ.pop("INDRALOOM_HOME", None)
        else:
            os.environ["INDRALOOM_HOME"] = self.prev_home
        if self.prev_user_home is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = self.prev_user_home

    def _cli(self, repo: Path, *args: str) -> tuple[int, dict]:
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = cli_main(["--json", "--root", str(repo), *args])
            except SystemExit as exc:
                code = int(exc.code or 0)
        txt = out.getvalue().strip()
        return code, json.loads(txt) if txt else {"stderr": err.getvalue()}

    def test_legacy_v23_readonly_status_and_selective_replay_insufficient_for_new_claim(self) -> None:
        repo = self.base / "legacy-v23-repo"
        repo.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "init", str(repo)], check=True, capture_output=True)
        subprocess.run(
            ["git", "config", "user.email", "t@example.com"], cwd=repo, check=True, capture_output=True
        )
        subprocess.run(["git", "config", "user.name", "Tester"], cwd=repo, check=True, capture_output=True)
        (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)

        # Create real task then inspect read-only dry-run migration & status without mutating files
        rc_s, out_s = self._cli(repo, "task", "start", "--intent", "add pure formatting helper")
        self.assertEqual(rc_s, 0, out_s)
        tid = out_s["task_id"]

        rc_m, out_m = self._cli(repo, "migrate", "--dry-run")
        self.assertIn(rc_m, (0, 2), out_m)
        self.assertIn(out_m["status"], ("dry_run", "migrated", "pass"))

        ext_tasks = Path(os.environ["INDRALOOM_HOME"])
        before_hashes = {
            str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in ext_tasks.rglob("*") if p.is_file()
        }
        rc_st, out_st = self._cli(repo, "task", "status", tid)
        self.assertEqual(rc_st, 0, out_st)
        after_hashes = {
            str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in ext_tasks.rglob("*") if p.is_file()
        }
        self.assertEqual(before_hashes, after_hashes)

        # Legacy v2.3 passing evidence lacking v2.4 property observations -> insufficient_for_new_claim
        plan_digest = "sha256:" + ("a" * 64)
        res = evaluate_obligations(
            {
                "obligations": [
                    {
                        "id": "OBL-PROP",
                        "invariant_id": "INV-1",
                        "method": "property",
                        "checks": ["legacy-prop"],
                    }
                ]
            },
            {
                "legacy-prop": {
                    "id": "legacy-prop",
                    "kind": "plugin",
                    "schema_version": "2.3",
                    "status": "pass",
                    "count": 10,
                    "plan": plan_digest,
                    "summary": "Legacy pass without executed_cases/cases/witnesses",
                    "details": {"legacy_v23": True, "evidence_type": "unit"},
                }
            },
            plan_digest=plan_digest,
            scope="full",
        )
        self.assertNotEqual(res["status"], "pass")
        self.assertIn("insufficient_for_new_claim", res["reason_codes"])

    def test_cache_key_soundness_covers_all_v24_factors(self) -> None:
        base_kwargs = {
            "subject": "subj-1",
            "policy": "pol-1",
            "scope": "full",
            "profile": "project",
            "check_cfg": {"id": "anchors", "kind": "vstack-anchors", "files": ["a.py"]},
            "lockfile_digest": "lock-1",
            "adapter_fn": anchors,
            "extra_spec_digest": "spec-1",
            "mapping_digest": "map-1",
            "model_digest": "mod-1",
            "oracle_digest": "ora-1",
            "fixtures_digest": "fix-1",
            "seed": 42,
            "env_digest": "env-1",
        }
        k_base = compute_check_cache_key(**base_kwargs)
        self.assertIsNotNone(k_base)

        for field, mutated in (
            ("mapping_digest", "map-2"),
            ("model_digest", "mod-2"),
            ("oracle_digest", "ora-2"),
            ("fixtures_digest", "fix-2"),
            ("seed", 43),
            ("env_digest", "env-2"),
            ("extra_spec_digest", "spec-2"),
            ("lockfile_digest", "lock-2"),
            ("subject", "subj-2"),
            ("policy", "pol-2"),
        ):
            k_mut = compute_check_cache_key(**{**base_kwargs, field: mutated})
            self.assertNotEqual(k_base, k_mut, f"Cache key failed to invalidate on {field!r}")

    def test_packs_skill_parity_cli_commands_and_docs_links(self) -> None:
        packs_data = json.loads((REPO_ROOT / "src/indraloom/packs/build.json").read_text(encoding="utf-8"))
        by_id = {g["id"]: g for g in packs_data}
        ts_text = json.dumps(by_id["testing.strategy"])
        ve_text = json.dumps(by_id["verification.evidence"])
        self.assertIn("custom:*", ts_text)
        self.assertIn("oracle_insufficient", ts_text)
        self.assertIn("--level native", ve_text)
        self.assertIn("oracle_insufficient", ve_text)

        pkg_skill = REPO_ROOT / "src/indraloom/assets/skills/indraloom/SKILL.md"
        repo_skill = REPO_ROOT / "integrations/skills/indraloom/SKILL.md"
        self.assertEqual(pkg_skill.read_bytes(), repo_skill.read_bytes())
        text = pkg_skill.read_text(encoding="utf-8")
        self.assertLessEqual(len(text.splitlines()), 45)
        self.assertIn("oracle_insufficient", text)
        self.assertIn("custom:*", text)
        cli = cli_parser()
        for cmd in re.findall(r"`indraloom ([^`]+)`", text):
            cli.parse_args(shlex.split(cmd))

        arch_doc = (REPO_ROOT / "docs/architecture.md").read_text(encoding="utf-8")
        spec_doc = (REPO_ROOT / "docs/assurance-spec-v2.md").read_text(encoding="utf-8")
        self.assertIn("v24-adaptive-verification.md", arch_doc)
        self.assertIn("v24-adaptive-verification.md", spec_doc)


if __name__ == "__main__":
    unittest.main()
