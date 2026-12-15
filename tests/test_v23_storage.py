"""Milestone A1 verification: L01-L02 repository identity, external storage, store:// refs, and zero in-tree writes."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from indraloom.core import explain, plan, require_pass, run as core_run
from indraloom.governance import attest, verify_attestation
from indraloom.lab import run_lab
from indraloom.regressions import crystallize
from indraloom.storage import (
    ExternalArtifactStore,
    active_storage_mode,
    export_artifact_to_project,
    is_external_runtime,
    merge_configs_monotone,
    resolve_repo_identity,
    runtime_subdir,
    write_external_config,
)
from indraloom.workflow import workflow, workflow_preview


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


def _init_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init")
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "config", "user.email", "test@example.invalid")
    (repo / "app.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    (repo / "CLAUDE.md").write_text("# Company rules\n", encoding="utf-8")
    (repo / "sub").mkdir()
    (repo / "sub" / "mod.py").write_text("X = 1\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "initial")


class V23ExternalStorageTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="indraloom-a1-")
        self.addCleanup(self._tmp.cleanup)
        self.td = Path(self._tmp.name).resolve()
        self._prev_home = os.environ.get("INDRALOOM_HOME")
        self._prev_mode = os.environ.get("INDRALOOM_STORAGE_MODE")
        os.environ["INDRALOOM_HOME"] = str(self.td / "indraloom_home")
        os.environ.pop("INDRALOOM_STORAGE_MODE", None)

    def tearDown(self) -> None:
        if self._prev_home is None:
            os.environ.pop("INDRALOOM_HOME", None)
        else:
            os.environ["INDRALOOM_HOME"] = self._prev_home
        if self._prev_mode is None:
            os.environ.pop("INDRALOOM_STORAGE_MODE", None)
        else:
            os.environ["INDRALOOM_STORAGE_MODE"] = self._prev_mode

    def test_repo_worktree_clone_subdir_bare_symlink_and_nongit_identities(self) -> None:
        repo_a = self.td / "clone_a"
        repo_b = self.td / "clone_b"
        _init_repo(repo_a)
        _git(self.td, "clone", str(repo_a), str(repo_b))

        wt_link = self.td / "wt_a"
        _git(repo_a, "worktree", "add", "-b", "feat/x", str(wt_link))

        sym_a = self.td / "sym_clone_a"
        os.symlink(repo_a, sym_a)

        bare = self.td / "bare.git"
        _git(self.td, "init", "--bare", str(bare))

        nongit = self.td / "nongit_dir"
        nongit.mkdir()

        id_a = resolve_repo_identity(repo_a)
        id_b = resolve_repo_identity(repo_b)
        id_wt = resolve_repo_identity(wt_link)
        id_sub = resolve_repo_identity(repo_a / "sub")
        id_sym = resolve_repo_identity(sym_a)
        id_bare = resolve_repo_identity(bare)
        id_nongit = resolve_repo_identity(nongit)

        self.assertEqual(id_a["git_kind"], "main")
        self.assertEqual(id_wt["git_kind"], "linked_worktree")
        self.assertTrue((wt_link / ".git").is_file())
        self.assertEqual(id_bare["git_kind"], "bare")
        self.assertEqual(id_nongit["git_kind"], "non_git")
        self.assertIsNone(id_nongit["head"])
        # Clones have distinct repo_ids; linked worktree shares repo_id but distinct worktree_id
        self.assertNotEqual(id_a["repo_id"], id_b["repo_id"])
        self.assertEqual(id_a["repo_id"], id_wt["repo_id"])
        self.assertNotEqual(id_a["worktree_id"], id_wt["worktree_id"])
        # Subdir does not silently collide with parent worktree
        self.assertTrue(id_sub["is_subdir"])
        self.assertNotEqual(id_a["worktree_id"], id_sub["worktree_id"])
        # Symlink resolves canonically
        self.assertTrue(id_sym["is_symlink_root"])
        self.assertEqual(id_sym["worktree_id"], id_a["worktree_id"])
        # Detached HEAD detection
        head_sha = id_a["head"]
        _git(repo_b, "checkout", "--detach", "HEAD")
        id_det = resolve_repo_identity(repo_b)
        self.assertTrue(id_det["is_detached_head"])
        self.assertEqual(id_det["head"], head_sha)

    def test_external_mode_company_repo_writes_zero_repo_files_through_verify_lab_wf_attest(self) -> None:
        corp = self.td / "company_repo"
        _init_repo(corp)
        # No indraloom.toml or .indraloom anywhere in corp!
        os.environ["INDRALOOM_STORAGE_MODE"] = "external"
        self.assertTrue(is_external_runtime(corp))
        self.assertEqual(active_storage_mode(corp), "external")

        # Write external policy + command check (even creating __pycache__ inside isolated snapshot, never in corp)
        toml_cfg = (
            "version = 1\n"
            "[[checks]]\n"
            'id = "unit"\n'
            'kind = "command"\n'
            f"argv = {json.dumps([sys.executable, '-c', 'import app; assert app.add(2, 3) == 5'])}\n"
        )
        write_external_config(corp, toml_cfg)

        p = plan(corp)
        self.assertEqual(p["checks"][0]["id"], "unit")

        rep = core_run(corp)
        self.assertEqual(rep["decision"]["status"], "pass")
        run_rel = f".indraloom/runs/{rep['run']}/report.json"
        require_pass(corp, run_rel)
        exp = explain(corp, "unit")
        self.assertTrue(exp["fresh_tree"])

        # Lab check in external mode
        lab_res = run_lab(
            corp, {"kind": "command", "argv": [sys.executable, "-c", "import app; print(app.add(1, 2))"]}
        )
        self.assertEqual(lab_res["result"]["status"], "pass")

        # Store artifact bound to repo/worktree/task + workflow checkpoint + verify step
        store = ExternalArtifactStore(corp)
        art = store.put(task_id="t-100", kind="note", name="scope.md", data="# Scope\nApprove daily limit.\n")
        self.assertTrue(art["ref"].startswith("store://"))

        # Read-only preview writes nothing
        prev = workflow_preview(corp, "lifecycle", task_id="t-100")
        self.assertEqual(prev["status"], "not_started")

        workflow(corp, "start", "lifecycle", task_id="t-100")
        workflow(corp, "complete", "lifecycle", step="discover", artifact=art["ref"], task_id="t-100")
        # Task-2 in same repo & workflow must be isolated from t-100
        t2 = workflow_preview(corp, "lifecycle", task_id="t-200")
        self.assertEqual(t2["status"], "not_started")

        # Cross-task / arbitrary absolute path rejection still enforced
        with self.assertRaises(ValueError):
            store.resolve(art["ref"], expected_task_id="t-200")
        with self.assertRaises(ValueError):
            require_pass(corp, str((runtime_subdir(corp, "runs") / rep["run"] / "report.json")))
        with self.assertRaises(ValueError):
            workflow(
                corp,
                "complete",
                "lifecycle",
                step="scope",
                artifact="/etc/passwd",
                approve=True,
                task_id="t-100",
            )

        # Attest & audit in external mode
        os.environ["INDRALOOM_EXT_KEY"] = "k-ext-1"
        try:
            att = attest(
                corp, run_rel, key_env="INDRALOOM_EXT_KEY", out=Path(".indraloom/attestations/rel.json")
            )
            self.assertIn("signature", att)
            ver = verify_attestation(
                corp,
                Path(".indraloom/attestations/rel.json"),
                expected_report=run_rel,
                key_env="INDRALOOM_EXT_KEY",
            )
            self.assertTrue(ver["signed"])
        finally:
            os.environ.pop("INDRALOOM_EXT_KEY", None)

        # Manual crystallize & export preview vs confirm
        cryst = crystallize(
            corp,
            manual={
                "kind": "hypothesis",
                "driver": "app.py",
                "request": {"x": 1},
            },
            name="edge-1",
        )
        self.assertEqual(cryst["id"], "edge-1")
        exp_prev = export_artifact_to_project(
            corp, art["ref"], "docs/scope_out.md", preview_only=True, task_id="t-100"
        )
        self.assertFalse(exp_prev["written"])
        self.assertFalse((corp / "docs").exists())

        # CRITICAL ASSERTION (L01/L02): ZERO untracked/ignored/modified files inside company repo!
        self.assertFalse((corp / ".indraloom").exists())
        self.assertFalse((corp / "__pycache__").exists())
        porcelain = subprocess.run(
            ["git", "--no-optional-locks", "status", "--porcelain=v2", "--ignored", "-uall"],
            cwd=corp,
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        self.assertEqual(porcelain, "", f"Unexpected dirty/ignored files in external mode:\n{porcelain}")

        # Verify external directory permissions (0o700 dir)
        wt_dir = runtime_subdir(corp, "state").parent
        self.assertEqual(wt_dir.stat().st_mode & 0o777, 0o700)

    def test_monotone_config_merge_blocks_weakening_and_nongit_external_works(self) -> None:
        nongit = self.td / "plain_dir"
        nongit.mkdir()
        (nongit / "hello.py").write_text("VALUE = 42\n", encoding="utf-8")
        os.environ["INDRALOOM_STORAGE_MODE"] = "external"
        write_external_config(
            nongit,
            f'version = 1\n[[checks]]\nid = "ok"\nkind = "command"\nargv = {json.dumps([sys.executable, "-c", "import hello; assert hello.VALUE == 42"])}\n',
        )
        rep = core_run(nongit)
        self.assertEqual(rep["decision"]["status"], "pass")
        self.assertFalse((nongit / ".indraloom").exists())
        self.assertIsNone(resolve_repo_identity(nongit)["head"])

        # Monotone overlay cannot downgrade enforce -> observe or replace repo checks
        repo_cfg = {
            "version": 2,
            "checks": [{"id": "c1", "kind": "command", "argv": ["true"]}],
            "assurance": {"manifest": "m.json", "mode": "enforce"},
        }
        with self.assertRaises(ValueError):
            merge_configs_monotone(
                repo_cfg, {"version": 2, "assurance": {"manifest": "m.json", "mode": "observe"}}
            )
        with self.assertRaises(ValueError):
            merge_configs_monotone(
                repo_cfg, {"version": 1, "checks": [{"id": "c1", "kind": "command", "argv": ["false"]}]}
            )
        merged = merge_configs_monotone(
            repo_cfg, {"version": 2, "checks": [{"id": "c2", "kind": "command", "argv": ["true"]}]}
        )
        self.assertEqual({c["id"] for c in merged["checks"]}, {"c1", "c2"})
        self.assertEqual(merged["assurance"]["mode"], "enforce")


if __name__ == "__main__":
    unittest.main()
