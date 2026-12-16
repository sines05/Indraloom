"""Milestone A2 Track 2B tests: L03-L04 transactional host installer, safety matrix, audit, and real CLI probes."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import unittest

from indraloom.installer import (
    IntegrationError,
    apply_integration,
    integration_audit,
    integration_status,
    preview_integration,
    probe_host_capabilities,
    purge_integration,
    recover_pending_transactions,
    uninstall_integration,
    update_integration,
)
from indraloom.storage import (
    external_registry_path,
    external_roots,
    resolve_repo_identity,
    worktree_storage_root,
)


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


def _init_repo(repo: Path, *, with_host_docs: bool = True) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init")
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "config", "user.email", "test@example.invalid")
    (repo / "app.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    if with_host_docs:
        (repo / "CLAUDE.md").write_text("# Company Claude Rules\nDo not modify.\n", encoding="utf-8")
        (repo / "GEMINI.md").write_text("# Company Gemini Rules\nDo not modify.\n", encoding="utf-8")
        (repo / "AGENTS.md").write_text("# Company Agents Rules\nDo not modify.\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "initial")


def _porcelain(repo: Path) -> str:
    return subprocess.run(
        [
            "git",
            "--no-optional-locks",
            "-c",
            "core.quotePath=false",
            "status",
            "--porcelain=v2",
            "--ignored",
            "-uall",
        ],
        cwd=repo,
        capture_output=True,
        text=True,
        check=True,
    ).stdout


def _assert_matches_installation_schema(tc: unittest.TestCase, rec: dict) -> None:
    schema_path = Path(__file__).resolve().parents[1] / "schemas" / "sdlc" / "installation.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    for req in schema["required"]:
        tc.assertIn(req, rec, f"Missing required field {req!r}")
    tc.assertEqual(rec["schema"], "indraloom.installation/v1")
    tc.assertIn(rec["scope"], ("external", "local-files", "shared"))
    tc.assertIn(rec["status"], ("active", "uninstalled", "drifted", "manual_required"))
    tc.assertRegex(rec["plan_digest"], r"^[0-9a-f]{64}$")
    tc.assertIsInstance(rec["managed_files"], list)
    tc.assertIsInstance(rec["managed_blocks"], list)
    tc.assertIsInstance(rec["exclude_entries"], list)


class V23InstallerHostsTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="indraloom-2b-")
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

    def test_packaged_and_integrations_skill_identical_and_covers_5_behaviors(self) -> None:
        root = Path(__file__).resolve().parents[1]
        pkg_skill = root / "src" / "indraloom" / "assets" / "skills" / "indraloom" / "SKILL.md"
        int_skill = root / "integrations" / "skills" / "indraloom" / "SKILL.md"
        self.assertTrue(pkg_skill.is_file())
        self.assertTrue(int_skill.is_file())
        text = pkg_skill.read_text(encoding="utf-8")
        self.assertEqual(pkg_skill.read_bytes(), int_skill.read_bytes())
        self.assertLessEqual(len(text.splitlines()), 45)
        for phrase in (
            "Choose",
            "Start / Resume",
            "Next / Handoff",
            "Complete Checkpoint",
            "Status & Finish",
            "S03 Human Decision Gate",
            "awaiting_user",
            "M0–M5",
            "store://",
            "External Zero-Repo-Trace",
            "No Gate Bypass or Git History Mutation",
        ):
            self.assertIn(phrase, text)

    def test_external_scope_zero_repo_trace_with_and_without_tracked_docs(self) -> None:
        for with_docs in (True, False):
            name = "corp_with_docs" if with_docs else "corp_plain"
            repo = self.td / name
            _init_repo(repo, with_host_docs=with_docs)
            before_files = sorted(
                p.relative_to(repo).as_posix() for p in repo.rglob("*") if ".git" not in p.parts
            )
            # Pre-existing dirty staged file must remain untouched
            (repo / "feature.py").write_text("X = 1\n", encoding="utf-8")
            _git(repo, "add", "feature.py")
            before_porcelain = _porcelain(repo)

            # Read-only preview writes NOTHING to repo or INDRALOOM_HOME
            reg_before = external_registry_path().read_bytes() if external_registry_path().exists() else None
            prev = preview_integration(repo, "claude-code", scope="external")
            self.assertTrue(prev["read_only"])
            self.assertEqual(prev["scope"], "external")
            reg_after = external_registry_path().read_bytes() if external_registry_path().exists() else None
            self.assertEqual(reg_after, reg_before)
            self.assertFalse(worktree_storage_root(repo).exists())

            res = apply_integration(repo, "claude-code", scope="external", plan_digest=prev["plan_digest"])
            _assert_matches_installation_schema(self, res["installation"])
            launcher = Path(res["launcher_path"])
            self.assertTrue(launcher.is_file())
            self.assertEqual(launcher.stat().st_mode & 0o777, 0o700)
            sh_text = launcher.read_text(encoding="utf-8")
            self.assertIn("--append-system-prompt-file", sh_text)
            self.assertIn("--mcp-config", sh_text)

            # Prime-agent external launcher
            p_prime = preview_integration(repo, "prime-agent", scope="external")
            r_prime = apply_integration(
                repo, "prime-agent", scope="external", plan_digest=p_prime["plan_digest"]
            )
            prime_sh = Path(r_prime["launcher_path"]).read_text(encoding="utf-8")
            self.assertIn("--skill", prime_sh)
            self.assertIn("--cwd", prime_sh)

            # Gemini-cli external honestly reports manual_required with copyable packet
            p_gem = preview_integration(repo, "gemini-cli", scope="external")
            self.assertEqual(p_gem["host_capability"], "manual_required")
            self.assertIsNotNone(p_gem["manual_packet"])
            r_gem = apply_integration(repo, "gemini-cli", scope="external", plan_digest=p_gem["plan_digest"])
            self.assertEqual(r_gem["installation"]["status"], "manual_required")

            # Repo files completely untouched (only pre-existing staged feature.py)
            after_files = sorted(
                p.relative_to(repo).as_posix() for p in repo.rglob("*") if ".git" not in p.parts
            )
            self.assertEqual(after_files, sorted([*before_files, "feature.py"]))
            self.assertEqual(_porcelain(repo), before_porcelain)
            if with_docs:
                self.assertIn("Do not modify.", (repo / "CLAUDE.md").read_text(encoding="utf-8"))
                self.assertIn("Do not modify.", (repo / "GEMINI.md").read_text(encoding="utf-8"))
                self.assertIn("Do not modify.", (repo / "AGENTS.md").read_text(encoding="utf-8"))

            # Evidence dir created separately persists across uninstall unless purge(confirm=True)
            ev_dir = worktree_storage_root(repo) / "runs"
            ev_dir.mkdir(parents=True, exist_ok=True)
            (ev_dir / "evidence.json").write_text('{"ok": true}\n', encoding="utf-8")

            un_prev = uninstall_integration(repo, preview_only=True)
            self.assertTrue(un_prev["preview"])
            self.assertTrue(launcher.exists())
            un_res = uninstall_integration(repo, preview_only=False)
            self.assertTrue(un_res["evidence_preserved"])
            self.assertFalse(launcher.exists())
            self.assertTrue((ev_dir / "evidence.json").is_file())
            self.assertEqual(_porcelain(repo), before_porcelain)

            purge_prev = purge_integration(repo, confirm=False)
            self.assertFalse(purge_prev["purged"])
            self.assertTrue((ev_dir / "evidence.json").is_file())
            purge_done = purge_integration(repo, confirm=True)
            self.assertTrue(purge_done["purged"])
            self.assertFalse(worktree_storage_root(repo).exists())

    def test_team_only_hosts_forbidden_in_external_and_local_files(self) -> None:
        repo = self.td / "team_scope_guard"
        _init_repo(repo)
        for host in ("git-hooks", "github-actions"):
            for scope in ("external", "local-files"):
                with self.assertRaises(IntegrationError):
                    preview_integration(repo, host, scope=scope)
        # Allowed in shared scope, and preserves existing unmanaged hook
        (repo / ".git" / "hooks" / "pre-commit").write_text("#!/bin/sh\necho custom\n", encoding="utf-8")
        prev = preview_integration(repo, "git-hooks", scope="shared")
        self.assertTrue(any(c["kind"] == "unmanaged_hook" for c in prev["conflicts"]))
        with self.assertRaises(IntegrationError):
            apply_integration(repo, "git-hooks", scope="shared", plan_digest=prev["plan_digest"])

    def test_local_files_negation_gitignore_aborts_and_rolls_back_exclude(self) -> None:
        repo = self.td / "negation_repo"
        _init_repo(repo)
        (repo / ".gitignore").write_text("!*.md\n", encoding="utf-8")
        _git(repo, "add", ".gitignore")
        _git(repo, "commit", "-m", "negate md")
        excl_path = repo / ".git" / "info" / "exclude"
        orig_excl = excl_path.read_bytes()

        prev = preview_integration(repo, "claude-code", scope="local-files")
        self.assertTrue(any(c["kind"] == "gitignore_negation" for c in prev["conflicts"]))
        with self.assertRaises(IntegrationError):
            apply_integration(
                repo,
                "claude-code",
                scope="local-files",
                plan_digest=prev["plan_digest"],
                confirm_local_files=True,
            )
        self.assertFalse((repo / "CLAUDE.local.md").exists())
        self.assertEqual(excl_path.read_bytes(), orig_excl)
        self.assertEqual(_porcelain(repo), "")

    def test_local_files_linked_worktree_gitfile_submodule_bare_and_readonly_fallback(self) -> None:
        # 1. Linked worktree -> shared_exclude_worktree_fallback on both main and linked!
        main_repo = self.td / "wt_main"
        _init_repo(main_repo)
        linked = self.td / "wt_linked"
        _git(main_repo, "worktree", "add", "-b", "feat/wt", str(linked))
        self.assertTrue((linked / ".git").is_file())
        common_excl = main_repo / ".git" / "info" / "exclude"
        orig_excl = common_excl.read_bytes()

        p_linked = preview_integration(linked, "claude-code", scope="local-files")
        self.assertEqual(p_linked["scope"], "external")
        self.assertEqual(p_linked["fallback_reason"], "shared_exclude_worktree_fallback")
        apply_integration(linked, "claude-code", scope="local-files", plan_digest=p_linked["plan_digest"])
        self.assertEqual(common_excl.read_bytes(), orig_excl)
        self.assertEqual(_porcelain(linked), "")

        p_main = preview_integration(main_repo, "claude-code", scope="local-files")
        self.assertEqual(p_main["scope"], "external")
        self.assertEqual(p_main["fallback_reason"], "shared_exclude_worktree_fallback")

        # 2. Submodule (.git as file pointing to parent .git/modules/sub) -> fallback to external
        parent = self.td / "sub_parent"
        sub_src = self.td / "sub_src"
        _init_repo(parent)
        _init_repo(sub_src)
        subprocess.run(
            ["git", "-c", "protocol.file.allow=always", "submodule", "add", str(sub_src), "vendor/sub"],
            cwd=parent,
            check=True,
            capture_output=True,
        )
        sub_wt = parent / "vendor" / "sub"
        self.assertTrue((sub_wt / ".git").is_file())
        p_sub = preview_integration(sub_wt, "claude-code", scope="local-files")
        self.assertEqual(p_sub["scope"], "external")
        self.assertIn(p_sub["fallback_reason"], ("submodule_fallback", "shared_exclude_worktree_fallback"))

        # 3. Bare repo -> fallback to external
        bare = self.td / "bare.git"
        _git(self.td, "init", "--bare", str(bare))
        p_bare = preview_integration(bare, "claude-code", scope="local-files")
        self.assertEqual(p_bare["scope"], "external")
        self.assertEqual(p_bare["fallback_reason"], "bare_repo_fallback")

        # 4. Read-only info/exclude -> fallback to external
        ro_repo = self.td / "ro_exclude"
        _init_repo(ro_repo)
        ro_excl = ro_repo / ".git" / "info" / "exclude"
        os.chmod(ro_excl, 0o444)
        self.addCleanup(lambda: os.chmod(ro_excl, 0o644) if ro_excl.exists() else None)
        p_ro = preview_integration(ro_repo, "claude-code", scope="local-files")
        self.assertEqual(p_ro["scope"], "external")
        self.assertEqual(p_ro["fallback_reason"], "exclude_not_writable_fallback")

    def test_local_files_spaces_unicode_glob_chars_and_no_broad_excludes(self) -> None:
        repo = self.td / "repo [foo] tiếng việt"
        _init_repo(repo)
        sibling = repo / "docs [foo]" / "company.md"
        sibling.parent.mkdir(parents=True)
        sibling.write_text("company\n", encoding="utf-8")

        sidecar = "docs [foo]/tiếng việt/indraloom note.md"
        prev = preview_integration(repo, "claude-code", scope="local-files", sidecar_path=sidecar)
        self.assertEqual(prev["scope"], "local-files")
        self.assertEqual(prev["exclude_patterns"], [r"/docs \[foo\]/tiếng việt/indraloom note.md"])

        # Missing confirm_local_files=True must reject
        with self.assertRaises(IntegrationError):
            apply_integration(
                repo,
                "claude-code",
                scope="local-files",
                plan_digest=prev["plan_digest"],
                confirm_local_files=False,
                sidecar_path=sidecar,
            )

        res = apply_integration(
            repo,
            "claude-code",
            scope="local-files",
            plan_digest=prev["plan_digest"],
            confirm_local_files=True,
            sidecar_path=sidecar,
        )
        _assert_matches_installation_schema(self, res["installation"])
        excl_text = (repo / ".git" / "info" / "exclude").read_text(encoding="utf-8")
        self.assertNotIn("*.md", excl_text)
        self.assertNotIn("docs [foo]/\n", excl_text)
        self.assertIn(r"/docs \[foo\]/tiếng việt/indraloom note.md", excl_text)

        # Sibling company file MUST still appear as untracked, while sidecar is ignored!
        porc = _porcelain(repo)
        self.assertIn('? "docs [foo]/company.md"' if '"' in porc else "? docs [foo]/company.md", porc)
        self.assertNotIn("? docs [foo]/tiếng việt/indraloom note.md", porc)
        self.assertIn("! docs [foo]/tiếng việt/indraloom note.md", porc)

        audit = integration_audit(repo, git=True)
        self.assertEqual(audit["status"], "ok")
        self.assertEqual(audit["drifts"], [])

        un_res = uninstall_integration(repo, preview_only=False)
        self.assertFalse((repo / sidecar).exists())
        self.assertIn(r"/docs \[foo\]/tiếng việt/indraloom note.md", un_res["removed_excludes"])

    def test_local_files_safety_matrix_staged_delete_intent_sparse_case_symlink_untracked(self) -> None:
        # 1. Existing untracked company CLAUDE.local.md -> never touched or hidden; uses sidecar
        r1 = self.td / "untracked_local"
        _init_repo(r1)
        (r1 / "CLAUDE.local.md").write_text("company local draft\n", encoding="utf-8")
        p1 = preview_integration(r1, "claude-code", scope="local-files")
        self.assertEqual(p1["inspected_paths"]["CLAUDE.local.md"]["status"], "untracked_user_file")
        self.assertEqual(p1["host_capability"], "manual_required")
        apply_integration(
            r1, "claude-code", scope="local-files", plan_digest=p1["plan_digest"], confirm_local_files=True
        )
        self.assertEqual((r1 / "CLAUDE.local.md").read_text(encoding="utf-8"), "company local draft\n")
        self.assertIn("? CLAUDE.local.md", _porcelain(r1))

        # 2. Staged delete of CLAUDE.local.md -> never recreated!
        r2 = self.td / "staged_delete"
        _init_repo(r2)
        (r2 / "CLAUDE.local.md").write_text("old\n", encoding="utf-8")
        _git(r2, "add", "CLAUDE.local.md")
        _git(r2, "commit", "-m", "track local")
        _git(r2, "rm", "CLAUDE.local.md")
        p2 = preview_integration(r2, "claude-code", scope="local-files")
        self.assertEqual(p2["inspected_paths"]["CLAUDE.local.md"]["status"], "staged_delete")
        apply_integration(
            r2, "claude-code", scope="local-files", plan_digest=p2["plan_digest"], confirm_local_files=True
        )
        self.assertFalse((r2 / "CLAUDE.local.md").exists())
        self.assertTrue((r2 / "INDRALOOM.claude.local.md").is_file())

        # 3. Intent-to-add (git add -N) -> never touched or excluded!
        r3 = self.td / "intent_to_add"
        _init_repo(r3)
        (r3 / "CLAUDE.local.md").write_text("", encoding="utf-8")
        _git(r3, "add", "-N", "CLAUDE.local.md")
        p3 = preview_integration(r3, "claude-code", scope="local-files")
        self.assertEqual(p3["inspected_paths"]["CLAUDE.local.md"]["status"], "intent_to_add")

        # 4. Sparse / skip-worktree (absent on disk, tracked with skip-worktree) -> never touched!
        r4 = self.td / "sparse_skip"
        _init_repo(r4)
        (r4 / "CLAUDE.local.md").write_text("sparse tracked\n", encoding="utf-8")
        _git(r4, "add", "CLAUDE.local.md")
        _git(r4, "commit", "-m", "add claude local")
        _git(r4, "update-index", "--skip-worktree", "CLAUDE.local.md")
        (r4 / "CLAUDE.local.md").unlink()
        p4 = preview_integration(r4, "claude-code", scope="local-files")
        self.assertEqual(p4["inspected_paths"]["CLAUDE.local.md"]["status"], "sparse_skip_worktree")

        # 5. Case collision (claude.local.md on disk) -> never creates CLAUDE.local.md!
        r5 = self.td / "case_collision"
        _init_repo(r5)
        (r5 / "claude.local.md").write_text("lowercase\n", encoding="utf-8")
        p5 = preview_integration(r5, "claude-code", scope="local-files")
        self.assertEqual(p5["inspected_paths"]["CLAUDE.local.md"]["status"], "case_collision")

        # 6. Symlink hazard (dangling symlink CLAUDE.local.md) -> never follows!
        r6 = self.td / "symlink_hazard"
        _init_repo(r6)
        os.symlink(self.td / "outside.md", r6 / "CLAUDE.local.md")
        p6 = preview_integration(r6, "claude-code", scope="local-files")
        self.assertEqual(p6["inspected_paths"]["CLAUDE.local.md"]["status"], "symlink_hazard")

        # 7. Symlink info/exclude -> fallback to external!
        r7 = self.td / "symlink_exclude"
        _init_repo(r7)
        excl7 = r7 / ".git" / "info" / "exclude"
        excl7.unlink()
        os.symlink(self.td / "external_exclude", excl7)
        p7 = preview_integration(r7, "claude-code", scope="local-files")
        self.assertEqual(p7["scope"], "external")
        self.assertEqual(p7["fallback_reason"], "symlink_exclude_fallback")

    def test_precondition_drift_and_crash_rollback_recovery(self) -> None:
        repo = self.td / "drift_and_crash"
        _init_repo(repo)
        excl_path = repo / ".git" / "info" / "exclude"
        orig_excl = excl_path.read_bytes()

        # 1. Precondition drift between preview and apply
        prev = preview_integration(repo, "claude-code", scope="local-files")
        (repo / "CLAUDE.local.md").write_text("created concurrently!\n", encoding="utf-8")
        with self.assertRaisesRegex(IntegrationError, "Precondition drift"):
            apply_integration(
                repo,
                "claude-code",
                scope="local-files",
                plan_digest=prev["plan_digest"],
                confirm_local_files=True,
            )
        self.assertEqual(excl_path.read_bytes(), orig_excl)
        (repo / "CLAUDE.local.md").unlink()

        # 2. Mid-apply crash rolls back info/exclude and sidecar completely
        prev2 = preview_integration(repo, "claude-code", scope="local-files")

        def _boom(stage: str) -> None:
            if stage == "after_repo":
                raise RuntimeError("Simulated power loss")

        with self.assertRaises(RuntimeError):
            apply_integration(
                repo,
                "claude-code",
                scope="local-files",
                plan_digest=prev2["plan_digest"],
                confirm_local_files=True,
                _mid_apply_hook=_boom,
            )
        self.assertFalse((repo / "CLAUDE.local.md").exists())
        self.assertEqual(excl_path.read_bytes(), orig_excl)

        # 3. Leftover pending journal recovery
        j_dir = external_roots()["data"] / "installations" / "journal"
        j_dir.mkdir(parents=True, exist_ok=True)
        orphan = repo / "orphan.local.md"
        orphan.write_text("partial", encoding="utf-8")
        (j_dir / "op-crashed.json").write_text(
            json.dumps(
                {
                    "op_id": "op-crashed",
                    "state": "in_progress",
                    "root_path": str(resolve_repo_identity(repo)["canonical_root"]),
                    "backups": [{"path": str(orphan), "existed": False, "mode": None, "content_b64": None}],
                }
            ),
            encoding="utf-8",
        )
        recov = recover_pending_transactions(repo)
        self.assertEqual(len(recov), 1)
        self.assertFalse(orphan.exists())

    def test_bom_crlf_permissions_user_edits_preexisting_exclude_and_force_staged_audit(self) -> None:
        repo = self.td / "lifecycle_matrix"
        _init_repo(repo)
        excl_path = repo / ".git" / "info" / "exclude"
        # Pre-existing user exclude rule for CLAUDE.local.md
        orig_excl = excl_path.read_text(encoding="utf-8") + "\n/CLAUDE.local.md\n"
        excl_path.write_text(orig_excl, encoding="utf-8")

        # Existing ignored file with UTF-8 BOM, CRLF, custom permissions 0o640
        local_md = repo / "CLAUDE.local.md"
        user_header = "# My Personal Notes\r\nKeep this intact.\r\n"
        local_md.write_bytes(b"\xef\xbb\xbf" + user_header.encode("utf-8"))
        os.chmod(local_md, 0o640)

        prev = preview_integration(repo, "claude-code", scope="local-files", confirm_local_files=True)
        self.assertIn("/CLAUDE.local.md", prev["pre_existing_excludes"])
        self.assertEqual(prev["exclude_patterns"], [])
        res = apply_integration(
            repo,
            "claude-code",
            scope="local-files",
            plan_digest=prev["plan_digest"],
            confirm_local_files=True,
        )
        inst_id = res["install_id"]

        # Verify BOM, CRLF, permissions, and user content preserved
        raw_after = local_md.read_bytes()
        self.assertTrue(raw_after.startswith(b"\xef\xbb\xbf"))
        self.assertIn(b"\r\n", raw_after)
        self.assertIn(b"My Personal Notes\r\nKeep this intact.\r\n", raw_after)
        self.assertIn(b"<!-- indraloom:start v=1 sha256=", raw_after)
        self.assertEqual(stat.S_IMODE(local_md.stat().st_mode), 0o640)

        # Idempotent update preserves install_id & user content
        upd_prev = update_integration(repo, inst_id)
        upd_res = update_integration(repo, inst_id, plan_digest=upd_prev["preview"]["plan_digest"])
        self.assertEqual(upd_res["install_id"], inst_id)

        # Audit detects force-staged sidecar WITHOUT mutating Git index
        subprocess.run(["git", "add", "-f", "CLAUDE.local.md"], cwd=repo, check=True, capture_output=True)
        audit_staged = integration_audit(repo, git=True)
        self.assertEqual(audit_staged["status"], "drifted")
        kinds = {d["kind"] for d in audit_staged["drifts"]}
        self.assertIn("sidecar_force_staged", kinds)
        staged_drift = next(d for d in audit_staged["drifts"] if d["kind"] == "sidecar_force_staged")
        self.assertIn("git rm --cached", staged_drift["recovery_guidance"])
        # Git index was NOT touched by audit
        ls_out = _git(repo, "ls-files", "--", "CLAUDE.local.md")
        self.assertEqual(ls_out, "CLAUDE.local.md")
        subprocess.run(
            ["git", "rm", "--cached", "CLAUDE.local.md"], cwd=repo, check=True, capture_output=True
        )

        # Uninstall removes only managed block, preserves BOM/CRLF/perms/user content & pre-existing exclude
        uninstall_integration(repo, install_id=inst_id, preview_only=False)
        final_bytes = local_md.read_bytes()
        self.assertTrue(final_bytes.startswith(b"\xef\xbb\xbf"))
        self.assertEqual(final_bytes[3:].decode("utf-8"), user_header)
        self.assertEqual(stat.S_IMODE(local_md.stat().st_mode), 0o640)
        self.assertIn("/CLAUDE.local.md", excl_path.read_text(encoding="utf-8"))

        # Now test: newly created sidecar edited by user -> uninstall preserves file AND keeps exclude rule!
        repo2 = self.td / "user_edit_uninstall"
        _init_repo(repo2)
        p2 = preview_integration(repo2, "claude-code", scope="local-files")
        apply_integration(
            repo2, "claude-code", scope="local-files", plan_digest=p2["plan_digest"], confirm_local_files=True
        )
        sidecar2 = repo2 / "CLAUDE.local.md"
        # User edits inside the managed block
        sidecar2.write_text(
            sidecar2.read_text(encoding="utf-8").replace("5-Behavior", "CUSTOM-EDIT"), encoding="utf-8"
        )
        aud2 = integration_audit(repo2, git=True)
        self.assertIn("user_edited_managed_block", {d["kind"] for d in aud2["drifts"]})
        with self.assertRaises(IntegrationError):
            upd2 = update_integration(repo2, aud2["installations"][0]["install_id"])
            update_integration(
                repo2, aud2["installations"][0]["install_id"], plan_digest=upd2["preview"]["plan_digest"]
            )
        un2 = uninstall_integration(repo2, preview_only=False)
        self.assertTrue(sidecar2.exists())
        self.assertIn("CUSTOM-EDIT", sidecar2.read_text(encoding="utf-8"))
        self.assertIn("/CLAUDE.local.md", (repo2 / ".git" / "info" / "exclude").read_text(encoding="utf-8"))
        self.assertTrue(any(p["pattern"] == "/CLAUDE.local.md" for p in un2["preserved_excludes"]))
        self.assertNotIn("? CLAUDE.local.md", _porcelain(repo2))

    def test_real_host_cli_probe_and_launcher_smoke_plus_mock_uninstalled(self) -> None:
        # Check real host detection, including missing clients on clean CI runners.
        real = probe_host_capabilities()
        self.assertEqual(real["schema"], "indraloom.host_capabilities/v1")
        cli_dir = self.td / "host-clis"
        cli_dir.mkdir()
        for host, binary, flags in (
            ("claude-code", "claude", "--append-system-prompt-file --mcp-config --settings"),
            ("gemini-cli", "gemini", "--help"),
            ("prime-agent", "prime-agent", "--skill --cwd"),
        ):
            if shutil.which(binary):
                self.assertTrue(real["hosts"][host]["installed"])
                continue
            self.assertFalse(real["hosts"][host]["installed"])
            self.assertEqual(real["hosts"][host]["capability_level"], "manual_required")
            # Exercise launcher argument forwarding without installing third-party clients.
            path = cli_dir / binary
            path.write_text(
                '#!/bin/sh\ncase " $* " in\n'
                f'  *" --help "*) echo "{flags}" ;;\n'
                '  *" --version "*) echo "fixture 1.0.0" ;;\n'
                "  *) exit 64 ;;\nesac\n"
            )
            path.chmod(0o700)
        old_path = os.environ["PATH"]
        self.addCleanup(os.environ.__setitem__, "PATH", old_path)
        os.environ["PATH"] = os.pathsep.join([str(cli_dir), old_path])
        caps = probe_host_capabilities()

        for host_name, binary in (
            ("claude-code", "claude"),
            ("gemini-cli", "gemini"),
            ("prime-agent", "prime-agent"),
        ):
            found = shutil.which(binary)
            self.assertIsNotNone(found, f"Missing host or launcher fixture: {binary}")
            hc = caps["hosts"][host_name]
            self.assertTrue(hc["installed"])
            self.assertTrue(hc["version"])

        self.assertEqual(caps["hosts"]["claude-code"]["capability_level"], "installed")
        self.assertTrue(caps["hosts"]["claude-code"]["supports_external_autoload"])
        self.assertEqual(caps["hosts"]["prime-agent"]["capability_level"], "installed")
        self.assertTrue(caps["hosts"]["prime-agent"]["supports_external_autoload"])
        self.assertEqual(caps["hosts"]["gemini-cli"]["capability_level"], "manual_required")
        self.assertFalse(caps["hosts"]["gemini-cli"]["supports_external_autoload"])

        # Smoke test generated launchers with --version in isolated HOME (zero paid API calls!)
        repo = self.td / "smoke_repo"
        _init_repo(repo)
        p_c = preview_integration(repo, "claude-code", scope="external")
        r_c = apply_integration(repo, "claude-code", scope="external", plan_digest=p_c["plan_digest"])
        p_p = preview_integration(repo, "prime-agent", scope="external")
        r_p = apply_integration(repo, "prime-agent", scope="external", plan_digest=p_p["plan_digest"])

        iso_home = self.td / "iso_smoke_home"
        iso_home.mkdir()
        env = {**os.environ, "HOME": str(iso_home)}
        c_proc = subprocess.run(
            [r_c["launcher_path"], "--version"], env=env, capture_output=True, text=True, timeout=10
        )
        self.assertEqual(c_proc.returncode, 0, c_proc.stderr)
        self.assertRegex(c_proc.stdout, re.compile(r"\d+\.\d+"))

        p_proc = subprocess.run(
            [r_p["launcher_path"], "--version"], env=env, capture_output=True, text=True, timeout=10
        )
        self.assertEqual(p_proc.returncode, 0, p_proc.stderr)
        self.assertRegex(p_proc.stdout, re.compile(r"\d+\.\d+"))

        # Status check
        st = integration_status(repo)
        self.assertEqual(st["storage_mode"], "external")
        self.assertTrue(st["git_clean"])
        self.assertEqual(len(st["installations"]), 2)

        # Mocked uninstalled host cleanly reports manual_required
        missing = probe_host_capabilities("claude-code", which_fn=lambda _: None)
        self.assertFalse(missing["installed"])
        self.assertEqual(missing["capability_level"], "manual_required")
        p_miss = preview_integration(
            repo,
            "claude-code",
            scope="external",
            probe_fn=lambda h: probe_host_capabilities(h, which_fn=lambda _: None),
        )
        self.assertEqual(p_miss["host_capability"], "manual_required")
        self.assertIsNotNone(p_miss["manual_packet"])


if __name__ == "__main__":
    unittest.main()
