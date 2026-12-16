"""Comprehensive regression and acceptance tests for Section 2: bootstrap, Git, snapshot, and scaffold parity."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from indraloom.assurance.obligations import load_assurance_manifest
from indraloom.checkpoints import (
    ARCHITECTURE_PLAN_REQUIRED_SECTIONS,
    _resolve_stage_spec,
    submit_checkpoint,
    validate_stage_quality,
)
from indraloom.core import _inputs, changes, digest, git_empty_tree, git_repo_state, run
from indraloom.handoff import scaffold
from indraloom.integrate import hook_run, integrate
from indraloom.process import (
    collect_local_bin_dirs,
    detect_package_manager,
    execute,
    provision_node_dependencies,
)
from indraloom.storage import ExternalArtifactStore
from indraloom.tasks import start_task
from tests.fixtures_v231 import verification_plan

SRC = str(Path(__file__).resolve().parents[1] / "src")


def _git(cwd: Path, *args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    merged_env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test Author",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test Committer",
        "GIT_COMMITTER_EMAIL": "test@example.com",
        **(env or {}),
    }
    return subprocess.run(["git", *args], cwd=cwd, env=merged_env, capture_output=True, text=True)


def _cli(cwd: Path, home: Path, *args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    merged = {**os.environ, "INDRALOOM_HOME": str(home), "PYTHONPATH": SRC, **(env or {})}
    return subprocess.run(
        [sys.executable, "-m", "indraloom", *args],
        cwd=cwd,
        env=merged,
        capture_output=True,
        text=True,
    )


class UnbornGitAndBaselineTests(unittest.TestCase):
    def test_unborn_branch_dynamic_empty_tree_sha1_and_sha256(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sha1_repo = Path(tmp) / "sha1_repo"
            sha1_repo.mkdir()
            self.assertEqual(_git(sha1_repo, "init", "-q").returncode, 0)
            st1 = git_repo_state(sha1_repo)
            self.assertEqual(st1["state"], "unborn")
            self.assertTrue(st1["is_git"])
            self.assertIsNone(st1["head"])
            self.assertEqual(st1["empty_tree"], git_empty_tree(sha1_repo))
            self.assertEqual(len(str(st1["empty_tree"])), 40)

            # Verify SHA-256 object format computes dynamic 64-hex empty tree (never hard-coded SHA-1)
            sha256_repo = Path(tmp) / "sha256_repo"
            sha256_repo.mkdir()
            init256 = _git(sha256_repo, "init", "-q", "--object-format=sha256")
            if init256.returncode == 0:
                st256 = git_repo_state(sha256_repo)
                self.assertEqual(st256["state"], "unborn")
                self.assertEqual(len(str(st256["empty_tree"])), 64)
                self.assertNotEqual(st256["empty_tree"], st1["empty_tree"])
                (sha256_repo / "app.py").write_text("x = 1\n", encoding="utf-8")
                self.assertEqual(changes(sha256_repo, "HEAD"), ["app.py"])

    def test_unborn_never_confused_with_git_errors_missing_base_or_shallow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # 1. Missing base ref in normal repo -> ValueError (not unborn)
            repo = Path(tmp) / "repo"
            repo.mkdir()
            _git(repo, "init", "-q")
            (repo / "a.py").write_text("a = 1\n", encoding="utf-8")
            _git(repo, "add", "a.py")
            self.assertEqual(_git(repo, "commit", "-q", "-m", "init").returncode, 0)
            with self.assertRaises(ValueError):
                changes(repo, "nonexistent-ref-xyz")

            # 2. Missing base ref in unborn repo -> ValueError (only HEAD falls back to empty tree)
            unborn = Path(tmp) / "unborn"
            unborn.mkdir()
            _git(unborn, "init", "-q")
            with self.assertRaises(ValueError):
                changes(unborn, "origin/main")

            # 3. Corrupted .git/HEAD -> state == "error", changes("HEAD") raises ValueError
            corrupt = Path(tmp) / "corrupt"
            corrupt.mkdir()
            _git(corrupt, "init", "-q")
            (corrupt / ".git" / "HEAD").write_text("not-a-valid-ref\n", encoding="utf-8")
            st_corrupt = git_repo_state(corrupt)
            self.assertEqual(st_corrupt["state"], "error")
            with self.assertRaises(ValueError):
                changes(corrupt, "HEAD")

            # 4. Shallow repo missing parent commit -> ValueError (not unborn)
            (repo / "b.py").write_text("b = 2\n", encoding="utf-8")
            _git(repo, "add", "b.py")
            self.assertEqual(_git(repo, "commit", "-q", "-m", "second").returncode, 0)
            shallow = Path(tmp) / "shallow"
            clone = _git(Path(tmp), "clone", "--depth=1", f"file://{repo}", str(shallow))
            self.assertEqual(clone.returncode, 0, clone.stderr)
            self.assertEqual(git_repo_state(shallow)["state"], "has_head")
            with self.assertRaises(ValueError):
                changes(shallow, "HEAD~1")

    def test_unborn_branch_implementation_and_author_see_new_code_diff(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, home = Path(tmp) / "repo", Path(tmp) / "home"
            repo.mkdir()
            old_home = os.environ.get("INDRALOOM_HOME")
            os.environ["INDRALOOM_HOME"] = str(home)
            try:
                _git(repo, "init", "-q")
                t = start_task(repo, intent="Build escrow ledger payment service", actor="agent")
                (repo / "src").mkdir()
                (repo / "src" / "ledger.py").write_text("def balance(): return 0\n", encoding="utf-8")
                (repo / "impl.md").write_text("# Implementation\n\nAdded src/ledger.py balance helper.\n")

                for stage_name in ("lifecycle:implement", "assurance:author"):
                    _, spec = _resolve_stage_spec(t, stage_name)
                    verdict, reasons = validate_stage_quality(repo, t, spec, ["impl.md"], actor="agent")
                    self.assertEqual(verdict, "pass", f"{stage_name} failed: {reasons}")
            finally:
                if old_home is None:
                    os.environ.pop("INDRALOOM_HOME", None)
                else:
                    os.environ["INDRALOOM_HOME"] = old_home

    def test_preexisting_files_in_unborn_and_dirty_repo_not_counted_as_agent_edits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            old_home = os.environ.get("INDRALOOM_HOME")
            os.environ["INDRALOOM_HOME"] = str(Path(tmp) / "home")
            try:
                # Case A: Unborn repo with pre-existing code file before start_task
                unborn = Path(tmp) / "unborn"
                unborn.mkdir()
                _git(unborn, "init", "-q")
                (unborn / "src").mkdir()
                (unborn / "src" / "existing.py").write_text("X = 1\n", encoding="utf-8")
                t_unborn = start_task(unborn, intent="Build escrow ledger payment service", actor="agent")
                (unborn / "impl.md").write_text("# Impl\n\nNo code edits performed.\n")
                # impl.md itself is a new doc file, so put artifact in external store to test true zero-diff no-op!
                store = ExternalArtifactStore(unborn)
                art_meta = store.put(
                    task_id=t_unborn["task_id"],
                    kind="artifact",
                    name="impl.md",
                    data="# Implementation\n\nChecked existing files, made no edits.\n",
                )
                (unborn / "impl.md").unlink()
                for st_name in ("lifecycle:implement", "assurance:author"):
                    _, spec = _resolve_stage_spec(t_unborn, st_name)
                    verdict, reasons = validate_stage_quality(
                        unborn, t_unborn, spec, [art_meta["ref"]], actor="agent"
                    )
                    self.assertEqual(verdict, "fail")
                    self.assertIn("implementation_requires_code_diff_or_no_change_rationale", reasons)

                # Now edit src/existing.py -> passes!
                (unborn / "src" / "existing.py").write_text("X = 2\n", encoding="utf-8")
                _, spec = _resolve_stage_spec(t_unborn, "lifecycle:implement")
                verdict2, reasons2 = validate_stage_quality(
                    unborn, t_unborn, spec, [art_meta["ref"]], actor="agent"
                )
                self.assertEqual(verdict2, "pass", reasons2)

                # Case B: Dirty normal repo with uncommitted modification BEFORE start_task -> no-op still fails!
                dirty = Path(tmp) / "dirty"
                dirty.mkdir()
                _git(dirty, "init", "-q")
                (dirty / "src").mkdir()
                (dirty / "src" / "mod.py").write_text("V = 1\n", encoding="utf-8")
                _git(dirty, "add", "src/mod.py")
                _git(dirty, "commit", "-q", "-m", "initial")
                (dirty / "src" / "mod.py").write_text("V = 2  # pre-existing dirty edit\n", encoding="utf-8")
                t_dirty = start_task(dirty, intent="Build escrow ledger payment service", actor="agent")
                art_dirty = ExternalArtifactStore(dirty).put(
                    task_id=t_dirty["task_id"],
                    kind="artifact",
                    name="impl.md",
                    data="# Implementation\n\nNo new changes after task start.\n",
                )
                _, spec_d = _resolve_stage_spec(t_dirty, "lifecycle:implement")
                vd, rd = validate_stage_quality(dirty, t_dirty, spec_d, [art_dirty["ref"]], actor="agent")
                self.assertEqual(vd, "fail")
                self.assertIn("implementation_requires_code_diff_or_no_change_rationale", rd)
            finally:
                if old_home is None:
                    os.environ.pop("INDRALOOM_HOME", None)
                else:
                    os.environ["INDRALOOM_HOME"] = old_home

    def test_linked_worktree_and_non_git_directory_support(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            old_home = os.environ.get("INDRALOOM_HOME")
            os.environ["INDRALOOM_HOME"] = str(Path(tmp) / "home")
            try:
                # 1. Linked Git worktree
                main_repo = Path(tmp) / "main_repo"
                main_repo.mkdir()
                _git(main_repo, "init", "-q")
                (main_repo / "src").mkdir()
                (main_repo / "src" / "base.py").write_text("A = 1\n", encoding="utf-8")
                _git(main_repo, "add", ".")
                self.assertEqual(_git(main_repo, "commit", "-q", "-m", "base").returncode, 0)
                wt = Path(tmp) / "linked_wt"
                self.assertEqual(
                    _git(main_repo, "worktree", "add", "-q", "-b", "feat/wt", str(wt)).returncode, 0
                )
                self.assertTrue((wt / ".git").is_file())
                t_wt = start_task(wt, intent="Build escrow ledger payment service", actor="agent")
                art_wt = ExternalArtifactStore(wt).put(
                    task_id=t_wt["task_id"],
                    kind="artifact",
                    name="impl.md",
                    data="# Impl\n\nUpdated src/base.py in linked worktree.\n",
                )
                _, spec_wt = _resolve_stage_spec(t_wt, "lifecycle:implement")
                v0, r0 = validate_stage_quality(wt, t_wt, spec_wt, [art_wt["ref"]], actor="agent")
                self.assertEqual(v0, "fail")
                self.assertIn("implementation_requires_code_diff_or_no_change_rationale", r0)
                (wt / "src" / "base.py").write_text("A = 2\n", encoding="utf-8")
                v1, r1 = validate_stage_quality(wt, t_wt, spec_wt, [art_wt["ref"]], actor="agent")
                self.assertEqual(v1, "pass", r1)

                # 2. Non-Git directory
                nongit = Path(tmp) / "nongit"
                nongit.mkdir()
                (nongit / "src").mkdir()
                (nongit / "src" / "pre.py").write_text("P = 1\n", encoding="utf-8")
                t_ng = start_task(nongit, intent="Build escrow ledger payment service", actor="agent")
                art_ng = ExternalArtifactStore(nongit).put(
                    task_id=t_ng["task_id"],
                    kind="artifact",
                    name="impl.md",
                    data="# Impl\n\nAdded new function in non-git dir.\n",
                )
                _, spec_ng = _resolve_stage_spec(t_ng, "lifecycle:implement")
                vn0, rn0 = validate_stage_quality(nongit, t_ng, spec_ng, [art_ng["ref"]], actor="agent")
                self.assertEqual(vn0, "fail")
                self.assertIn("implementation_requires_code_diff_or_no_change_rationale", rn0)
                (nongit / "src" / "new_util.py").write_text("def f(): return 42\n", encoding="utf-8")
                vn1, rn1 = validate_stage_quality(nongit, t_ng, spec_ng, [art_ng["ref"]], actor="agent")
                self.assertEqual(vn1, "pass", rn1)
            finally:
                if old_home is None:
                    os.environ.pop("INDRALOOM_HOME", None)
                else:
                    os.environ["INDRALOOM_HOME"] = old_home

    def test_precommit_hook_unborn_branch_partial_staging_and_full_first_commit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, home = Path(tmp) / "repo", Path(tmp) / "home"
            repo.mkdir()
            self.assertEqual(_git(repo, "init", "-q").returncode, 0)

            # 1. Start task BEFORE indraloom init (decoupled bootstrap)
            r_start = _cli(repo, home, "task", "start", "--intent", "Add calculator module")
            self.assertEqual(r_start.returncode, 0, r_start.stderr)
            task_id = json.loads(r_start.stdout)["task_id"]

            # 2. Init + configure real check + create code & test
            (repo / "src").mkdir()
            (repo / "src" / "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
            (repo / "tests").mkdir()
            (repo / "tests" / "test_calc.py").write_text(
                "import unittest\nfrom src.calc import add\n"
                "class T(unittest.TestCase):\n"
                "    def test_add(self): self.assertEqual(add(2, 3), 5)\n",
                encoding="utf-8",
            )
            (repo / "indraloom.toml").write_text(
                "version = 1\n"
                "[[checks]]\n"
                'id = "unit"\n'
                'kind = "command"\n'
                f'argv = ["{sys.executable}", "-m", "unittest", "discover", "-s", "tests"]\n',
                encoding="utf-8",
            )

            # 3. Verify passes on unborn repo
            r_ver = _cli(repo, home, "verify", "--task-id", task_id)
            self.assertEqual(r_ver.returncode, 0, r_ver.stdout + r_ver.stderr)

            # 4. Install real Indraloom pre-commit hook
            old_home = os.environ.get("INDRALOOM_HOME")
            os.environ["INDRALOOM_HOME"] = str(home)
            try:
                integrate(repo, "git-hooks")
                # Stage valid code + tests + indraloom.toml
                self.assertEqual(
                    _git(repo, "add", "src/calc.py", "tests/test_calc.py", "indraloom.toml").returncode, 0
                )
                # Introduce UNSTAGED broken edit in working tree: hook MUST only see the real Git index!
                (repo / "src" / "calc.py").write_text(
                    "def add(a, b):\n    return a - b  # BROKEN UNSTAGED\n", encoding="utf-8"
                )

                res_hook = hook_run(repo, "pre-commit")
                self.assertEqual(res_hook["status"], "pass", res_hook)
                self.assertEqual(res_hook["action"], "allow")

                # Real first git commit with pre-commit hook enabled (NO dummy commit, NO --no-verify!)
                commit_env = {"INDRALOOM_HOME": str(home), "PYTHONPATH": SRC}
                c_res = _git(repo, "commit", "-m", "First commit with hook enabled", env=commit_env)
                self.assertEqual(c_res.returncode, 0, f"stdout={c_res.stdout}\nstderr={c_res.stderr}")
                self.assertEqual(git_repo_state(repo)["state"], "has_head")
            finally:
                if old_home is None:
                    os.environ.pop("INDRALOOM_HOME", None)
                else:
                    os.environ["INDRALOOM_HOME"] = old_home


class SnapshotBinaryAndDependencyTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("npm") and shutil.which("node"), "requires npm and node")
    def test_real_npm_workspace_links_follow_only_the_current_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            source = base / "workspace source"
            cache = base / "cache"
            env = {**os.environ, "npm_config_cache": str(base / "npm-cache")}
            for folder, name in (("a", "sub-a"), ("b", "@example/sub-b")):
                member = source / "packages" / folder
                member.mkdir(parents=True)
                (member / "package.json").write_text(json.dumps({"name": name, "version": "1.0.0"}))
                (member / "index.js").write_text("module.exports = 'source'")
            (source / "package.json").write_text(
                json.dumps({"name": "mono", "private": True, "workspaces": ["packages/*"]})
            )
            subprocess.run(
                [
                    "npm",
                    "install",
                    "--offline",
                    "--package-lock-only",
                    "--ignore-scripts",
                    "--no-audit",
                    "--no-fund",
                ],
                cwd=source,
                env=env,
                capture_output=True,
                check=True,
            )
            for snapshot in ("cold", "warm"):
                root = shutil.copytree(source, base / snapshot)
                (root / "packages/a/index.js").write_text(f"module.exports = '{snapshot}'")
                result = provision_node_dependencies(root, cache_dir=cache, env=env, offline=True)
                self.assertTrue(result["ok"], result)
                self.assertEqual(result["cache_hit"], snapshot == "warm")
                modules = root / "node_modules"
                self.assertEqual((modules / "sub-a").resolve(strict=True), root / "packages/a")
                self.assertEqual((modules / "@example/sub-b").resolve(strict=True), root / "packages/b")
                output = subprocess.check_output(
                    ["node", "-p", "require('sub-a')"], cwd=root, text=True, env=env
                )
                self.assertEqual(output.strip(), snapshot)
            self.assertEqual((source / "packages/a/index.js").read_text(), "module.exports = 'source'")

    def test_failed_provision_stops_command_and_rejects_undeclared_links(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            member = root / "packages/a"
            member.mkdir(parents=True)
            (member / "package.json").write_text('{"name":"sub-a"}')
            (root / "package.json").write_text('{"workspaces":["packages/*"]}')
            (root / "package-lock.json").write_text("{}")
            npm = root / "npm"
            npm.write_text(
                "#!/bin/sh\n"
                'if [ "$1" != ci ]; then touch launched; exit 0; fi\n'
                "mkdir node_modules\n"
                "ln -s ../packages/other node_modules/sub-a\n"
            )
            npm.chmod(0o755)
            env = {"PATH": f"{root}{os.pathsep}{os.environ['PATH']}"}
            with patch.dict(os.environ, {"INDRALOOM_DEP_CACHE_DIR": str(root / "cache")}):
                result = execute(["npm", "test"], root, root, env=env)
            self.assertIsNone(result["code"], result)
            self.assertIn("dependency_provision_error", result["error"])
            self.assertFalse((root / "launched").exists())
            self.assertFalse((root / "node_modules").exists())

    def test_detect_package_manager_workspaces_and_local_bins(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "monorepo with spaces"
            root.mkdir()
            (root / "package.json").write_text(
                json.dumps(
                    {
                        "name": "mono",
                        "private": True,
                        "packageManager": "pnpm@9.1.0",
                        "workspaces": ["packages/*"],
                    }
                ),
                encoding="utf-8",
            )
            (root / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'\n", encoding="utf-8")
            (root / "packages" / "web").mkdir(parents=True)
            (root / "packages" / "web" / "package.json").write_text(
                json.dumps({"name": "@mono/web", "version": "1.0.0"}), encoding="utf-8"
            )
            # Create local binaries in root node_modules/.bin, workspace node_modules/.bin, and .venv/bin
            for rel_bin, tool_name in (
                ("node_modules/.bin", "vitest"),
                ("packages/web/node_modules/.bin", "tsc"),
                (".venv/bin", "pytool"),
            ):
                bdir = root / rel_bin
                bdir.mkdir(parents=True)
                tool = bdir / tool_name
                tool.write_text(f"#!/bin/sh\necho ran-{tool_name}\nexit 0\n", encoding="utf-8")
                tool.chmod(0o755)

            info = detect_package_manager(root)
            self.assertEqual(info["manager"], "pnpm")
            self.assertEqual(info["lockfile"], "pnpm-lock.yaml")
            self.assertEqual(info["workspaces"], ["packages/web"])
            self.assertIsNotNone(info["env_digest"])

            bins = collect_local_bin_dirs(root)
            bin_strs = {str(b) for b in bins}
            self.assertIn(str((root / "node_modules" / ".bin").resolve()), bin_strs)
            self.assertIn(str((root / "packages" / "web" / "node_modules" / ".bin").resolve()), bin_strs)
            self.assertIn(str((root / ".venv" / "bin").resolve()), bin_strs)

            # Execute works cleanly with paths containing spaces and no absolute paths in argv
            out_dir = Path(tmp) / "out"
            out_dir.mkdir()
            for tool_name in ("vitest", "tsc", "pytool"):
                res = execute([tool_name], root, out_dir)
                self.assertEqual(res["code"], 0, res)
                self.assertIn(f"ran-{tool_name}", res["stdout"])

            # Missing tool produces FileNotFoundError witness
            res_missing = execute(["definitely_missing_binary_xyz"], root, out_dir)
            self.assertIsNone(res_missing["code"])
            self.assertEqual(res_missing["witness"]["error_type"], "FileNotFoundError")

    def test_build_outputs_db_cache_excluded_from_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "proj"
            root.mkdir()
            (root / "src").mkdir()
            (root / "src" / "index.ts").write_text("export const x = 1;\n", encoding="utf-8")
            before = digest(dict(_inputs(root)))

            # Create build outputs, DBs, caches, and nested node_modules
            for rel in (
                "dist/index.js",
                "build/bundle.js",
                ".next/server/app.js",
                "packages/api/.next/server.js",
                "packages/api/node_modules/pkg/index.js",
                "data/app.db",
                "data/app.sqlite",
                "data/app.sqlite-wal",
                "src/__pycache__/mod.cpython-312.pyc",
                "tsconfig.tsbuildinfo",
            ):
                p = root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("generated\n", encoding="utf-8")

            after = digest(dict(_inputs(root)))
            self.assertEqual(before, after)

    def test_isolated_lockfile_provisioning_integrity_offline_scripts_and_ts_fixture(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            fake_bin = base / "fake_bin"
            fake_bin.mkdir()
            cache_dir = base / "dep_cache"
            marker_file = base / "scripts_ran.marker"

            # Fake deterministic npm that validates --ignore-scripts / --offline and materializes
            # a real runnable vitest + tsc binary using node (no network needed!)
            fake_npm = fake_bin / "npm"
            fake_npm.write_text(
                "#!/bin/sh\n"
                "set -e\n"
                "HAS_IGNORE=0\n"
                "HAS_OFFLINE=0\n"
                'for arg in "$@"; do\n'
                '  if [ "$arg" = "--ignore-scripts" ]; then HAS_IGNORE=1; fi\n'
                '  if [ "$arg" = "--offline" ]; then HAS_OFFLINE=1; fi\n'
                "done\n"
                'if [ "$HAS_OFFLINE" = "1" ]; then\n'
                "  echo 'offline cache miss' >&2\n"
                "  exit 1\n"
                "fi\n"
                'if [ "$HAS_IGNORE" = "0" ]; then\n'
                f"  echo 'ran' > '{marker_file}'\n"
                "fi\n"
                "mkdir -p node_modules/.bin node_modules/demo-pkg\n"
                'echo \'{"name":"demo-pkg","version":"1.0.0"}\' > node_modules/demo-pkg/package.json\n'
                "echo 'module.exports = { ok: true };' > node_modules/demo-pkg/index.js\n"
                "cat > node_modules/.bin/vitest << 'EOF'\n"
                "#!/bin/sh\n"
                "node -e \"const p = require('./node_modules/demo-pkg'); if (!p.ok) process.exit(1); console.log('vitest-pass');\"\n"
                "EOF\n"
                "cat > node_modules/.bin/tsc << 'EOF'\n"
                "#!/bin/sh\n"
                "test -f tsconfig.json && test -f src/index.ts && echo 'tsc-pass'\n"
                "EOF\n"
                "chmod +x node_modules/.bin/vitest node_modules/.bin/tsc\n",
                encoding="utf-8",
            )
            fake_npm.chmod(0o755)

            # Real minimal TS/Node workspace fixture (with spaces in directory name!)
            proj = base / "ts workspace fixture"
            proj.mkdir()
            (proj / "src").mkdir()
            (proj / "src" / "index.ts").write_text(
                "export const sum = (a: number, b: number): number => a + b;\n"
            )
            (proj / "tsconfig.json").write_text(
                json.dumps({"compilerOptions": {"noEmit": True, "strict": True}})
            )
            (proj / "package.json").write_text(
                json.dumps(
                    {"name": "ts-fixture", "version": "1.0.0", "devDependencies": {"demo-pkg": "1.0.0"}}
                )
            )
            (proj / "package-lock.json").write_text(
                json.dumps(
                    {"name": "ts-fixture", "lockfileVersion": 3, "packages": {"": {"version": "1.0.0"}}}
                )
            )
            (proj / "indraloom.toml").write_text(
                "version = 1\n"
                "[[checks]]\n"
                'id = "typecheck"\n'
                'kind = "command"\n'
                'argv = ["tsc", "--noEmit"]\n'
                "[[checks]]\n"
                'id = "unit"\n'
                'kind = "command"\n'
                'argv = ["vitest", "run"]\n',
                encoding="utf-8",
            )

            env_with_fake_npm = {
                **os.environ,
                "PATH": f"{fake_bin}{os.pathsep}{os.environ.get('PATH', '')}",
                "INDRALOOM_DEP_CACHE_DIR": str(cache_dir),
            }

            # 1. Offline mode on cold cache fails closed
            snap1 = base / "snap1"
            snap1.mkdir()
            for f in ("package.json", "package-lock.json", "tsconfig.json"):
                (snap1 / f).write_bytes((proj / f).read_bytes())
            off_miss = provision_node_dependencies(
                snap1, env=env_with_fake_npm, cache_dir=cache_dir, offline=True
            )
            self.assertFalse(off_miss["ok"])
            self.assertEqual(off_miss["reason"], "offline_dependency_provision_failed")

            # 2. Provision online with default allow_scripts=False -> scripts did NOT run!
            prov1 = provision_node_dependencies(
                snap1, env=env_with_fake_npm, cache_dir=cache_dir, offline=False
            )
            self.assertTrue(prov1["ok"], prov1)
            self.assertFalse(prov1["cache_hit"])
            self.assertFalse(marker_file.exists(), "Install scripts must not run by default")
            self.assertTrue((snap1 / "node_modules").is_dir())
            self.assertFalse((snap1 / "node_modules").is_symlink(), "Must not symlink back to cache/project")

            # 3. Offline mode on warm cache SUCCEEDS with integrity check!
            snap2 = base / "snap2"
            snap2.mkdir()
            for f in ("package.json", "package-lock.json", "tsconfig.json"):
                (snap2 / f).write_bytes((proj / f).read_bytes())
            prov2 = provision_node_dependencies(
                snap2, env=env_with_fake_npm, cache_dir=cache_dir, offline=True
            )
            self.assertTrue(prov2["ok"], prov2)
            self.assertTrue(prov2["cache_hit"])

            # 4. Run full isolated Indraloom verification on TS/Node fixture using warm offline cache!
            old_env = {
                k: os.environ.get(k)
                for k in ("INDRALOOM_HOME", "INDRALOOM_DEP_CACHE_DIR", "INDRALOOM_OFFLINE", "PATH")
            }
            try:
                os.environ["INDRALOOM_HOME"] = str(base / "indraloom_home")
                os.environ["INDRALOOM_DEP_CACHE_DIR"] = str(cache_dir)
                os.environ["INDRALOOM_OFFLINE"] = "1"
                os.environ["PATH"] = env_with_fake_npm["PATH"]
                rep = run(proj)
                self.assertEqual(rep["decision"]["status"], "pass", rep)
            finally:
                for k, v in old_env.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v

            # 5. Tamper with a package inside cached node_modules -> offline integrity check FAILS!
            cached_entries = [p for p in cache_dir.iterdir() if p.is_dir() and p.name.startswith("node-")]
            self.assertEqual(len(cached_entries), 1)
            (cached_entries[0] / "node_modules" / "demo-pkg" / "index.js").write_text(
                "module.exports = { ok: false };\n"
            )
            snap3 = base / "snap3"
            snap3.mkdir()
            for f in ("package.json", "package-lock.json"):
                (snap3 / f).write_bytes((proj / f).read_bytes())
            prov_tampered = provision_node_dependencies(
                snap3, env=env_with_fake_npm, cache_dir=cache_dir, offline=True
            )
            self.assertFalse(prov_tampered["ok"])
            self.assertEqual(prov_tampered["reason"], "cache_integrity_mismatch")

            # 6. Changed lockfile invalidates cache key (new env_digest)
            (snap3 / "package-lock.json").write_text(
                json.dumps(
                    {"name": "ts-fixture", "lockfileVersion": 3, "packages": {"": {"version": "2.0.0"}}}
                )
            )
            prov_changed = provision_node_dependencies(
                snap3, env=env_with_fake_npm, cache_dir=cache_dir, offline=False
            )
            self.assertTrue(prov_changed["ok"], prov_changed)
            self.assertFalse(prov_changed["cache_hit"])
            self.assertNotEqual(prov_changed["env_digest"], prov1["env_digest"])

            # 7. Explicit allow_scripts=True allows install scripts
            prov_scripts = provision_node_dependencies(
                snap3, env=env_with_fake_npm, cache_dir=cache_dir, offline=False, allow_scripts=True
            )
            self.assertTrue(prov_scripts["ok"], prov_scripts)
            self.assertTrue(marker_file.exists(), "Install scripts should run when trust policy allows")


class ScaffoldAndValidatorParityTests(unittest.TestCase):
    def test_plan_requires_structured_verification_and_separate_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            task = {"task_id": "plan-test", "route": {"required_evidence": ["OBL-1"]}}
            spec = {"id": "lifecycle:plan", "step": "plan"}
            plan = {
                "alternatives": ["clamp", "raise"],
                "assumptions": ["signed integers"],
                "invariants": ["nonnegative results"],
                "rollback": "revert migration",
            }

            def check() -> tuple[str, list[str]]:
                (repo / "plan.json").write_text(json.dumps(plan), encoding="utf-8")
                return validate_stage_quality(repo, task, spec, ["plan.json"], actor="agent")

            self.assertIn("missing_section:verification_plan", check()[1])
            plan["verification_plan"] = verification_plan(task)
            self.assertEqual(check()[0], "pass")
            del plan["rollback"]
            self.assertIn("missing_section:rollback_plan", check()[1])
            plan["rollback_plan"] = "restore snapshot"
            for field in ("independent_oracle", "positive_controls", "negative_controls", "obligation_ids"):
                with self.subTest(field=field):
                    vp = verification_plan(task)
                    del vp["entries"][0][field]
                    plan["verification_plan"] = vp
                    verdict, reasons = check()
                    self.assertEqual(verdict, "fail")
                    expected = field if field != "obligation_ids" else "mandatory_obligation_dropped:OBL-1"
                    self.assertIn(expected, " ".join(reasons))

    def test_scaffold_and_validator_parity_empty_fails_filled_passes_and_errors_are_actionable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, home = Path(tmp) / "repo", Path(tmp) / "home"
            repo.mkdir()
            old_home = os.environ.get("INDRALOOM_HOME")
            os.environ["INDRALOOM_HOME"] = str(home)
            try:
                _git(repo, "init", "-q")
                t = start_task(repo, intent="Build escrow ledger payment service", actor="agent")
                tid = t["task_id"]

                # 1. External store:// scaffold has exact required_sections schema and NEVER passes unfilled
                sc_store = scaffold(
                    repo, "architecture.decision", "briefs/arch_store.md", external_draft=True, task_id=tid
                )
                self.assertEqual(sc_store["storage"], "external")
                self.assertTrue(sc_store["ref"].startswith("store://"))
                self.assertEqual(
                    [s["id"] for s in sc_store["required_sections"]],
                    [s["id"] for s in ARCHITECTURE_PLAN_REQUIRED_SECTIONS],
                )
                _, plan_spec = _resolve_stage_spec(t, "lifecycle:plan")
                v_empty, r_empty = validate_stage_quality(
                    repo, t, plan_spec, [sc_store["ref"]], actor="agent"
                )
                self.assertEqual(v_empty, "fail")
                self.assertIn("placeholder_or_todo_marker", r_empty)

                # 2. Exported scaffold (--export-to-repo) also never passes unfilled, and passes on FIRST try once filled!
                sc_exp = scaffold(
                    repo, "architecture.decision", "briefs/arch_exp.md", export_consent=True, task_id=tid
                )
                self.assertEqual(sc_exp["storage"], "project")
                v_exp_empty, _ = validate_stage_quality(repo, t, plan_spec, [sc_exp["path"]], actor="agent")
                self.assertEqual(v_exp_empty, "fail")

                raw = (repo / sc_exp["path"]).read_text(encoding="utf-8")
                import re

                filled = re.sub(r"<fill:[^>]+>", "Concrete verified engineering decision details.", raw)
                filled = filled.replace(
                    "## Verification Plan\n\nConcrete verified engineering decision details.",
                    "## Verification Plan\n\n```json\n" + json.dumps(verification_plan(t)) + "\n```",
                )
                (repo / sc_exp["path"]).write_text(filled, encoding="utf-8")
                v_filled, r_filled = validate_stage_quality(
                    repo, t, plan_spec, [sc_exp["path"]], actor="agent"
                )
                self.assertEqual(v_filled, "pass", r_filled)

                example = sc_store["minimal_example"]
                (repo / "example.md").write_text(example, encoding="utf-8")
                example_task = {**t, "route": {**t["route"], "required_evidence": ["verification_report"]}}
                verdict, reasons = validate_stage_quality(repo, example_task, plan_spec, ["example.md"])
                self.assertEqual(verdict, "pass", reasons)

                # 3. Missing sections error reports exact missing sections, minimal example, and next action
                (repo / "briefs" / "partial.md").write_text(
                    "# Plan\n\n## Alternatives and tradeoffs\n- Chose SQLite over memory map.\n",
                    encoding="utf-8",
                )
                v_part, r_part = validate_stage_quality(
                    repo, t, plan_spec, ["briefs/partial.md"], actor="agent"
                )
                self.assertEqual(v_part, "fail")
                self.assertIn("architecture_plan_missing_required_sections", r_part)
                self.assertIn("missing_section:assumptions", r_part)
                self.assertIn("missing_section:invariants", r_part)
                self.assertIn("missing_section:verification_plan", r_part)
                self.assertNotIn("missing_section:alternatives", r_part)

                from indraloom.checkpoints import format_checkpoint_rejection_help

                help_msg = format_checkpoint_rejection_help(
                    "lifecycle:plan", r_part, artifact="briefs/partial.md", task_id=tid, is_json=False
                )
                self.assertIn("assumptions", help_msg)
                self.assertIn("Valid minimal example:", help_msg)
                self.assertIn("Next action:", help_msg)
            finally:
                if old_home is None:
                    os.environ.pop("INDRALOOM_HOME", None)
                else:
                    os.environ["INDRALOOM_HOME"] = old_home

    def test_checkpoint_artifact_refs_and_manifest_invariant_id(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, home = Path(tmp) / "repo", Path(tmp) / "home"
            repo.mkdir()
            old_home = os.environ.get("INDRALOOM_HOME")
            os.environ["INDRALOOM_HOME"] = str(home)
            try:
                _git(repo, "init", "-q")
                t = start_task(repo, intent="Small utility script", actor="agent")
                tid = t["task_id"]
                (repo / "notes1.md").write_text(
                    "# Discovery\n\n## Sources\n- Inspected repo layout.\n\n## Scope\n- Add small utility.\n",
                    encoding="utf-8",
                )
                (repo / "notes2.md").write_text(
                    "# Appendix\n\nExtra context for discovery.\n", encoding="utf-8"
                )

                # Empty ref error
                with self.assertRaises(ValueError) as ctx_empty:
                    submit_checkpoint(repo, tid, stage="lifecycle:discover", artifact="", artifacts=None)
                self.assertIn("Missing artifact reference", str(ctx_empty.exception))

                with self.assertRaises(ValueError) as ctx_empty2:
                    submit_checkpoint(
                        repo, tid, stage="lifecycle:discover", artifact="notes1.md", artifacts=[""]
                    )
                self.assertIn("Empty artifact reference", str(ctx_empty2.exception))

                # Path outside root rejected
                outside = Path(tmp) / "outside.md"
                outside.write_text("# Outside\n\nShould not be accepted.\n", encoding="utf-8")
                with self.assertRaises(ValueError):
                    submit_checkpoint(repo, tid, stage="lifecycle:discover", artifact="../outside.md")
                with self.assertRaises(ValueError):
                    submit_checkpoint(repo, tid, stage="lifecycle:discover", artifact=str(outside))

                # --artifacts without --artifact AND multiple refs accepted & digested
                res = submit_checkpoint(
                    repo,
                    tid,
                    stage="lifecycle:discover",
                    artifact="",
                    artifacts=["notes1.md", "notes2.md"],
                )
                cp = res["checkpoint"]
                self.assertEqual(cp["artifact_refs"], ["notes1.md", "notes2.md"])
                self.assertIn("notes1.md", cp["artifact_digests"])
                self.assertIn("notes2.md", cp["artifact_digests"])

                # Manifest invariant_id validation
                bad_man = repo / "bad_manifest.json"
                bad_man.write_text(
                    json.dumps(
                        {
                            "schema": "indraloom.assurance.manifest/v2",
                            "invariants": [{"id": "INV-1", "statement": "Balance >= 0"}],
                            "obligations": [{"id": "OBL-1", "checks": ["unit"]}],
                        }
                    ),
                    encoding="utf-8",
                )
                with self.assertRaises(ValueError) as ctx_inv:
                    load_assurance_manifest(repo, "bad_manifest.json")
                self.assertIn("invariant_id", str(ctx_inv.exception))

                good_man = repo / "good_manifest.json"
                good_man.write_text(
                    json.dumps(
                        {
                            "schema": "indraloom.assurance.manifest/v2",
                            "invariants": [{"id": "INV-1", "statement": "Balance >= 0"}],
                            "obligations": [{"id": "OBL-1", "invariant_id": "INV-1", "checks": ["unit"]}],
                        }
                    ),
                    encoding="utf-8",
                )
                loaded = load_assurance_manifest(repo, "good_manifest.json")
                self.assertEqual(loaded["obligations"][0]["invariant_id"], "INV-1")
            finally:
                if old_home is None:
                    os.environ.pop("INDRALOOM_HOME", None)
                else:
                    os.environ["INDRALOOM_HOME"] = old_home


if __name__ == "__main__":
    unittest.main()
