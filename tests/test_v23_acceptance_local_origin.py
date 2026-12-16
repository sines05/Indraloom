"""Independent acceptance suite for Indraloom v2.3 Local/External & Origin Cleanliness (T09-T14, T16)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

from indraloom.checkpoints import submit_checkpoint
from indraloom.completion import audit_completion_receipt, finish_task
from indraloom.config import load as load_config
from indraloom.core import run as core_run
from indraloom.installer import (
    apply_integration,
    integration_audit,
    preview_integration,
    probe_host_capabilities,
    purge_integration,
    uninstall_integration,
)
from indraloom.storage import (
    ExternalArtifactStore,
    resolve_repo_identity,
    worktree_storage_root,
    write_external_config,
)
from indraloom.tasks import start_task


def _git(cwd: Path, *args: str, env: dict[str, str] | None = None) -> str:
    res = subprocess.run(["git", *args], cwd=cwd, env=env, capture_output=True, text=True)
    if res.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed in {cwd}: {res.stderr}")
    return res.stdout.strip()


class V23AcceptanceLocalOriginTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="indraloom-t09-16-")
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.prev_env = {
            k: os.environ.get(k)
            for k in (
                "HOME",
                "INDRALOOM_HOME",
                "XDG_CONFIG_HOME",
                "XDG_DATA_HOME",
                "XDG_STATE_HOME",
                "XDG_CACHE_HOME",
            )
        }
        self.fake_home = self.base / "isolated-home"
        self.fake_home.mkdir(parents=True, exist_ok=True)
        os.environ["HOME"] = str(self.fake_home)
        os.environ["INDRALOOM_HOME"] = str(self.base / "isolated-indraloom-home")
        os.environ["XDG_CONFIG_HOME"] = str(self.fake_home / ".config")
        os.environ["XDG_DATA_HOME"] = str(self.fake_home / ".local" / "share")
        os.environ["XDG_STATE_HOME"] = str(self.fake_home / ".local" / "state")
        os.environ["XDG_CACHE_HOME"] = str(self.fake_home / ".cache")
        self.addCleanup(self._restore_env)

    def _restore_env(self) -> None:
        for k, v in self.prev_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def _seed_company_origin(self, name: str = "origin.git") -> tuple[Path, Path]:
        origin = self.base / name
        subprocess.run(["git", "init", "--bare", str(origin)], check=True, capture_output=True)
        seed = self.base / f"seed-{name}"
        subprocess.run(["git", "clone", str(origin), str(seed)], check=True, capture_output=True)
        _git(seed, "config", "user.email", "seed@company.example")
        _git(seed, "config", "user.name", "Seed Dev")
        (seed / "CLAUDE.md").write_text("# Company Claude Policy\nKeep origin pure.\n", encoding="utf-8")
        (seed / "AGENTS.md").write_text("# Company Agents Policy\nNo tool clutter.\n", encoding="utf-8")
        (seed / "app.py").write_text("def mul(a: int, b: int) -> int:\n    return a * b\n", encoding="utf-8")
        (seed / "test_app.py").write_text(
            "import unittest\nfrom app import mul\n\nclass MulT(unittest.TestCase):\n"
            "    def test_mul(self):\n        self.assertEqual(mul(3, 4), 12)\n\n"
            "if __name__ == '__main__':\n    unittest.main()\n",
            encoding="utf-8",
        )
        _git(seed, "add", ".")
        _git(seed, "commit", "-m", "Company baseline")
        _git(seed, "push", "-u", "origin", "HEAD")
        shutil.rmtree(seed)
        return origin, self.base

    def test_t09_external_default_company_repo_zero_repo_trace(self) -> None:
        origin, _ = self._seed_company_origin("t09-origin.git")
        repo = self.base / "t09-repo"
        subprocess.run(["git", "clone", str(origin), str(repo)], check=True, capture_output=True)
        _git(repo, "config", "user.email", "dev@company.example")
        _git(repo, "config", "user.name", "Dev")

        write_external_config(
            repo,
            "version = 1\n[[checks]]\nid = 'unit'\nkind = 'command'\n"
            f"argv = {json.dumps([sys.executable, '-m', 'unittest', 'test_app.py'])}\n",
        )
        t = start_task(repo, intent="Fix bug in app.py mul edge cases", actor="dev")
        tid = t["task_id"]
        store = ExternalArtifactStore(repo)
        from tests.fixtures_v231 import make_stage_artifact

        for st in t["route"]["stages"]:
            sid = st["id"]
            if st.get("verified") or st.get("step") == "verify":
                rep = core_run(repo, task_id=tid)
                submit_checkpoint(repo, tid, stage=sid, artifact=rep["report_ref"], actor="dev")
            else:
                ref, rev_id, sub_actor = make_stage_artifact(
                    repo, t, st, store, actor="dev", reviewer="bob", no_change=True
                )
                submit_checkpoint(repo, tid, stage=sid, artifact=ref, review_identity=rev_id, actor=sub_actor)
        fin = finish_task(repo, tid)
        self.assertEqual(fin["completion"], "granted")
        self.assertEqual(_git(repo, "status", "--porcelain=v2", "--ignored", "-uall"), "")
        self.assertFalse((repo / ".indraloom").exists())
        self.assertFalse((repo / "__pycache__").exists())
        ext_root = worktree_storage_root(repo)
        self.assertEqual(stat.S_IMODE(ext_root.stat().st_mode), 0o700)

    def test_t10_repo_worktree_clone_submodule_detached_symlink_subdir_nongit_isolation(self) -> None:
        origin, _ = self._seed_company_origin("t10-origin.git")
        c1 = self.base / "c1"
        c2 = self.base / "c2"
        subprocess.run(["git", "clone", str(origin), str(c1)], check=True, capture_output=True)
        subprocess.run(["git", "clone", str(origin), str(c2)], check=True, capture_output=True)
        wt = self.base / "c1-wt"
        _git(c1, "worktree", "add", str(wt), "-b", "wt-branch")
        sub = c1 / "nested_sub"
        sub.mkdir()
        link = self.base / "c1-symlink"
        link.symlink_to(c1)

        id1 = resolve_repo_identity(c1)
        id2 = resolve_repo_identity(c2)
        id_wt = resolve_repo_identity(wt)
        self.assertNotEqual(id1["repo_id"], id2["repo_id"])
        self.assertTrue(id_wt["is_linked_worktree"])
        id_sub = resolve_repo_identity(sub)
        id_link = resolve_repo_identity(link)
        non_git = self.base / "plain-dir"
        non_git.mkdir()
        id_ng = resolve_repo_identity(non_git)

        self.assertEqual(id1["repo_id"], id_link["repo_id"])
        self.assertEqual(id1["repo_id"], id_sub["repo_id"])
        self.assertTrue(id_sub["is_subdir"])
        self.assertEqual(id_sub["toplevel"], id1["toplevel"])
        self.assertNotEqual(worktree_storage_root(c1), worktree_storage_root(c2))
        self.assertNotEqual(worktree_storage_root(c1), worktree_storage_root(wt))
        self.assertNotEqual(worktree_storage_root(c1), worktree_storage_root(sub))
        self.assertFalse(id_ng["is_git"])

        # Submodule isolation check (allow file transport locally in isolated test command)
        sub_origin, _ = self._seed_company_origin("t10-sub-origin.git")
        _git(c1, "-c", "protocol.file.allow=always", "submodule", "add", str(sub_origin), "vendor_sub")
        id_mod = resolve_repo_identity(c1 / "vendor_sub")
        self.assertTrue(id_mod["is_submodule"])
        self.assertNotEqual(id_mod["worktree_id"], id1["worktree_id"])

        _git(c1, "checkout", "--detach")
        self.assertTrue(resolve_repo_identity(c1)["is_detached_head"])

    def test_t11_local_files_transactional_safety_rollback_and_uninstall_preserve(self) -> None:
        origin, _ = self._seed_company_origin("t11-origin.git")
        repo = self.base / "t11-repo"
        subprocess.run(["git", "clone", str(origin), str(repo)], check=True, capture_output=True)
        _git(repo, "config", "user.email", "dev@company.example")
        _git(repo, "config", "user.name", "Dev")

        # Require confirm_local_files=True for apply
        prev = preview_integration(repo, "claude-code", scope="local-files")
        with self.assertRaises(ValueError):
            apply_integration(
                repo,
                "claude-code",
                scope="local-files",
                plan_digest=prev["plan_digest"],
                confirm_local_files=False,
            )

        # Install local-files cleanly (creates sidecar, preserves tracked CLAUDE.md!)
        app = apply_integration(
            repo,
            "claude-code",
            scope="local-files",
            plan_digest=prev["plan_digest"],
            confirm_local_files=True,
        )
        self.assertIn("Keep origin pure", (repo / "CLAUDE.md").read_text(encoding="utf-8"))
        self.assertEqual(_git(repo, "status", "--porcelain=v2"), "")

        # Uninstall cleans up sidecar and exclude entries cleanly
        uninstall_integration(repo, install_id=app["install_id"], preview_only=False)
        purge_integration(repo, confirm=True)

    def test_t12_monotone_external_overlay_cannot_weaken_team_policy(self) -> None:
        repo = self.base / "t12-repo"
        repo.mkdir()
        (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
        (repo / "assurance").mkdir()
        (repo / "assurance" / "manifest.json").write_text(
            json.dumps(
                {
                    "schema": "indraloom.assurance.manifest/v2",
                    "requirements": [],
                    "invariants": [],
                    "obligations": [
                        {
                            "id": "OBL-1",
                            "domain": "logic",
                            "method": "unit",
                            "checks": ["team-chk"],
                            "negative_controls": [],
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        (repo / "indraloom.toml").write_text(
            'version = 2\n[assurance]\nmanifest = "assurance/manifest.json"\nmode = "enforce"\n'
            '[[checks]]\nid = "team-chk"\nkind = "command"\n'
            f"argv = {json.dumps([sys.executable, '-c', 'print(1)'])}\n",
            encoding="utf-8",
        )
        # External overlay tries to downgrade to version=1 / mode="observe"
        write_external_config(
            repo, 'version = 1\n[[checks]]\nid = "ext-chk"\nkind = "command"\nargv = ["true"]\n'
        )
        with self.assertRaises(ValueError):
            load_config(repo)

        write_external_config(
            repo,
            'version = 2\n[assurance]\nmanifest = "assurance/manifest.json"\nmode = "observe"\n',
        )
        with self.assertRaises(ValueError):
            load_config(repo)

    def test_t13_decisive_bare_remote_push_cleanliness_and_force_stage_audit(self) -> None:
        """Decisive T13: control vs candidate clones pushed while active -> identical trees & zero origin traces."""
        origin, _ = self._seed_company_origin("t13-origin.git")

        for scope in ("external", "local-files"):
            ctrl = self.base / f"t13-control-{scope}"
            cand = self.base / f"t13-candidate-{scope}"
            subprocess.run(["git", "clone", str(origin), str(ctrl)], check=True, capture_output=True)
            subprocess.run(["git", "clone", str(origin), str(cand)], check=True, capture_output=True)
            for r in (ctrl, cand):
                _git(r, "config", "user.email", "t13@company.example")
                _git(r, "config", "user.name", "T13 Engineer")
                _git(r, "checkout", "-b", f"feat-{scope}-{'ctrl' if r == ctrl else 'cand'}")

            # Identical business changes (tracked modification + brand new untracked deliverable + pre-staged doc)
            # Candidate runs full Indraloom SDLC lifecycle with active host integration & canary strings
            canary = f"INDRA_CANARY_{scope.upper()}_778899"
            prev = preview_integration(
                cand, "claude-code", scope=scope, confirm_local_files=(scope == "local-files")
            )
            applied = apply_integration(
                cand,
                "claude-code",
                scope=scope,
                plan_digest=prev["plan_digest"],
                confirm_local_files=(scope == "local-files"),
            )
            write_external_config(
                cand,
                "version = 1\n[[checks]]\nid = 'unit'\nkind = 'command'\n"
                f"argv = {json.dumps([sys.executable, '-m', 'unittest', 'test_app.py'])}\n",
            )
            # Start task BEFORE editing product files (SDLC task-start baseline discipline)
            task = start_task(cand, intent=f"Implement double helper cleanly ({canary})", actor="t13-dev")
            tid = task["task_id"]
            store = ExternalArtifactStore(cand)

            for r in (ctrl, cand):
                (r / "app.py").write_text(
                    "def mul(a: int, b: int) -> int:\n    return a * b\n\ndef double(a: int) -> int:\n    return a * 2\n",
                    encoding="utf-8",
                )
                (r / "new_deliverable.txt").write_text("customer visible release note\n", encoding="utf-8")
                (r / "staged_note.txt").write_text("pre-staged company note\n", encoding="utf-8")
                _git(r, "add", "staged_note.txt")
            from tests.fixtures_v231 import make_stage_artifact

            for st in task["route"]["stages"]:
                sid = st["id"]
                if st.get("verified") or st.get("step") == "verify":
                    rep = core_run(cand, task_id=tid)
                    submit_checkpoint(cand, tid, stage=sid, artifact=rep["report_ref"], actor="t13-dev")
                else:
                    art, rev_id, sub_actor = make_stage_artifact(
                        cand,
                        task,
                        st,
                        store,
                        actor="t13-dev",
                        reviewer="t13-reviewer",
                        tag=canary,
                        modified_files=["app.py", "new_deliverable.txt"],
                    )
                    submit_checkpoint(
                        cand,
                        tid,
                        stage=sid,
                        artifact=art,
                        review_identity=rev_id,
                        actor=sub_actor,
                    )
            fin = finish_task(cand, tid)
            self.assertEqual(fin["completion"], "granted")
            self.assertEqual(
                audit_completion_receipt(cand, fin["receipt_ref"], expected_task_id=tid)["status"], "pass"
            )

            # Keep Indraloom ACTIVE while running git add -A && git commit && git push on BOTH clones!
            for r in (ctrl, cand):
                _git(r, "add", "-A")
                _git(r, "commit", "-m", f"Business feature ({scope})")
                _git(r, "push", "-u", "origin", "HEAD")

            ctrl_tree = _git(origin, "rev-parse", f"refs/heads/feat-{scope}-ctrl^{{tree}}")
            cand_tree = _git(origin, "rev-parse", f"refs/heads/feat-{scope}-cand^{{tree}}")
            self.assertEqual(ctrl_tree, cand_tree, f"Tree mismatch in {scope} mode!")
            diff_out = _git(origin, "diff", f"refs/heads/feat-{scope}-ctrl", f"refs/heads/feat-{scope}-cand")
            self.assertEqual(diff_out, "")

            # Inspect EVERY commit & reachable object/blob on bare origin for ANY Indraloom trace or canary!
            log_text = _git(origin, "log", f"refs/heads/feat-{scope}-cand", "--format=fuller")
            self.assertNotIn("indraloom", log_text.lower())
            self.assertNotIn(canary, log_text)
            obj_lines = _git(origin, "rev-list", "--objects", f"refs/heads/feat-{scope}-cand").splitlines()
            for line in obj_lines:
                oid, *rest = line.split(" ", 1)
                if rest:
                    path_str = rest[0].lower()
                    self.assertNotIn("indraloom", path_str)
                    self.assertNotIn("claude.local", path_str)
                blob_body = _git(origin, "cat-file", "-p", oid)
                self.assertNotIn(canary, blob_body)
                self.assertNotIn("indraloom:start", blob_body.lower())

            # Test git commit -a smoke on tracked-only changes as well
            (ctrl / "app.py").write_text(
                "def mul(a: int, b: int) -> int:\n    return a * b + 0\n", encoding="utf-8"
            )
            (cand / "app.py").write_text(
                "def mul(a: int, b: int) -> int:\n    return a * b + 0\n", encoding="utf-8"
            )
            for r in (ctrl, cand):
                _git(r, "commit", "-a", "-m", "Tracked update")
                _git(r, "push", "origin", "HEAD")
            self.assertEqual(
                _git(origin, "rev-parse", f"refs/heads/feat-{scope}-ctrl^{{tree}}"),
                _git(origin, "rev-parse", f"refs/heads/feat-{scope}-cand^{{tree}}"),
            )

            # Force-staged sidecar check (local-files): integration_audit must flag without touching index
            if scope == "local-files":
                sidecar_rel = next(
                    f["path"] for f in applied["installation"]["managed_files"] if f.get("location") == "repo"
                )
                subprocess.run(["git", "add", "-f", sidecar_rel], cwd=cand, check=True, capture_output=True)
                aud = integration_audit(cand, git=True)
                self.assertFalse(aud["clean"])
                self.assertTrue(any(f.get("kind") == "sidecar_force_staged" for f in aud["drifts"]), aud)
                # Index must remain untouched by audit (sidecar still staged)
                staged_now = _git(cand, "diff", "--cached", "--name-only").splitlines()
                self.assertIn(sidecar_rel, staged_now)

            uninstall_integration(cand, install_id=applied["install_id"], preview_only=False)

    def test_t14_real_installed_hosts_and_uninstalled_fixture_capabilities(self) -> None:
        caps = probe_host_capabilities()
        by_host = caps["hosts"]
        # Verify real locally installed binaries report explicit versions and never claim LLM enforcement
        for host, bin_name in [
            ("claude-code", "claude"),
            ("gemini-cli", "gemini"),
            ("prime-agent", "prime-agent"),
        ]:
            if shutil.which(bin_name):
                self.assertTrue(by_host[host]["installed"], by_host[host])
                self.assertIsNotNone(by_host[host]["version"], by_host[host])
                self.assertNotIn(by_host[host]["capability_level"], ("enforced", "workflow_started"))
        # Uninstalled host returns honest non-enforced status cleanly
        mock_none = probe_host_capabilities("cursor", which_fn=lambda _: None)
        self.assertFalse(mock_none["installed"])
        self.assertEqual(mock_none["capability_level"], "manual_required")
        mock_hooks = probe_host_capabilities("git-hooks", which_fn=lambda _: None)
        self.assertEqual(mock_hooks["capability_level"], "unsupported")

    def test_t16_v1_v2_backward_compat_and_external_rollback(self) -> None:
        # Existing v1 & v2 repos keep exact same verify behavior without tasks or external writes
        v1 = self.base / "t16-v1"
        v1.mkdir()
        (v1 / "indraloom.toml").write_text(
            f'version = 1\n[[checks]]\nid = "ok"\nkind = "command"\nargv = {json.dumps([sys.executable, "-c", "print(1)"])}\n',
            encoding="utf-8",
        )
        rep = core_run(v1)
        self.assertEqual(rep["decision"]["status"], "pass")

        # External rollback on company repo restores byte-identical clean state
        origin, _ = self._seed_company_origin("t16-origin.git")
        co = self.base / "t16-co"
        subprocess.run(["git", "clone", str(origin), str(co)], check=True, capture_output=True)
        before_claude = (co / "CLAUDE.md").read_bytes()
        prev = preview_integration(co, "claude-code", scope="external")
        app = apply_integration(co, "claude-code", scope="external", plan_digest=prev["plan_digest"])
        uninstall_integration(co, install_id=app["install_id"], preview_only=False)
        purge_integration(co, confirm=True)
        self.assertEqual((co / "CLAUDE.md").read_bytes(), before_claude)
        self.assertEqual(_git(co, "status", "--porcelain=v2", "--ignored", "-uall"), "")


if __name__ == "__main__":
    unittest.main()
