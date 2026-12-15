"""H01, H02, and H08 tests for src/indraloom/installer.py."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest

from indraloom.installer import (
    ALL_HOSTS,
    IntegrationError,
    _check_git_ignore,
    _git_exclude_path,
    _git_index_and_tree_state,
    _inspect_candidate_path,
    _list_worktrees,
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
    _read_registry,
    external_roots,
    resolve_repo_identity,
    worktree_storage_root,
)

EXPECTED_AXES = ("detected", "compatible", "installed", "loaded", "activated", "enforced")
VALID_AXIS_VALUES = {"verified", "unverified", "unsupported", "unknown"}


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
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "initial")


def _fake_runner_for(
    *,
    rc_v: int = 0,
    out_v: str = "1.2.3\n",
    err_v: str = "",
    rc_h: int = 0,
    out_h: str = "",
    err_h: str = "",
):
    def _runner(argv: list[str]) -> tuple[int, str, str]:
        if "--version" in argv:
            return rc_v, out_v, err_v
        if "--help" in argv:
            return rc_h, out_h, err_h
        return 1, "", "unexpected arg"

    return _runner


class V231H01InstallerTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="indraloom-h01-")
        self.addCleanup(self._tmp.cleanup)
        self.td = Path(self._tmp.name).resolve()
        self._prev_home = os.environ.get("INDRALOOM_HOME")
        os.environ["INDRALOOM_HOME"] = str(self.td / "indraloom_home")

    def tearDown(self) -> None:
        if self._prev_home is None:
            os.environ.pop("INDRALOOM_HOME", None)
        else:
            os.environ["INDRALOOM_HOME"] = self._prev_home

    def test_h01_three_way_git_probes_and_unknown_blocks_local_files(self) -> None:
        repo = self.td / "probe_repo"
        _init_repo(repo)
        (repo / "draft.md").write_text("draft\n", encoding="utf-8")

        ident = resolve_repo_identity(repo)
        wt = _list_worktrees(repo)
        self.assertEqual(wt["status"], "ok")
        self.assertIsNone(wt["probe_error"])
        self.assertEqual(len(wt["worktrees"]), 1)

        excl_p = _git_exclude_path(repo)
        self.assertEqual(excl_p["status"], "ok")
        self.assertIsNone(excl_p["probe_error"])

        ig = _check_git_ignore(repo, ["app.py", "draft.md"])
        self.assertEqual(ig["status"], "ok")
        self.assertIsNone(ig["probe_error"])
        self.assertFalse(ig["paths"]["app.py"]["ignored"])

        gs = _git_index_and_tree_state(ident)
        assert gs is not None
        self.assertEqual(gs["status"], "ok")
        self.assertEqual(gs["probe_errors"], [])
        self.assertEqual(_inspect_candidate_path(repo, "app.py", gs)["git_state"], "tracked")
        self.assertEqual(_inspect_candidate_path(repo, "draft.md", gs)["git_state"], "untracked")

        # 1. Corrupt .git/index -> unknown + probe_error + local-files refused
        orig_index = (repo / ".git" / "index").read_bytes()
        (repo / ".git" / "index").write_bytes(b"NOT_A_GIT_INDEX")
        gs_corrupt = _git_index_and_tree_state(resolve_repo_identity(repo))
        assert gs_corrupt is not None
        self.assertEqual(gs_corrupt["status"], "unknown")
        self.assertTrue(gs_corrupt["probe_error"])
        self.assertTrue(gs_corrupt["probe_errors"])
        cand_unknown = _inspect_candidate_path(repo, "CLAUDE.local.md", gs_corrupt)
        self.assertEqual(cand_unknown["git_state"], "unknown")
        self.assertFalse(cand_unknown["safe_to_create"])

        prev_corrupt = preview_integration(repo, "claude-code", scope="local-files")
        self.assertIn(prev_corrupt["scope"], ("external", "blocked"))
        self.assertEqual(prev_corrupt["fallback_reason"], "git_state_unknown_fallback")
        self.assertEqual(prev_corrupt["git_state_status"], "unknown")
        self.assertTrue(prev_corrupt["probe_error"])
        self.assertFalse(
            any(a["kind"] in ("write_repo_file", "update_git_exclude") for a in prev_corrupt["actions"])
        )
        (repo / ".git" / "index").write_bytes(orig_index)

        # 2. Missing HEAD in repo with existing refs/index -> unknown + local-files refused
        head_file = repo / ".git" / "HEAD"
        orig_head = head_file.read_bytes()
        head_file.unlink()
        gs_no_head = _git_index_and_tree_state(resolve_repo_identity(repo))
        assert gs_no_head is not None
        self.assertEqual(gs_no_head["status"], "unknown")
        self.assertTrue(gs_no_head["probe_error"])
        prev_no_head = preview_integration(repo, "claude-code", scope="local-files")
        self.assertIn(prev_no_head["scope"], ("external", "blocked"))
        self.assertEqual(prev_no_head["fallback_reason"], "git_state_unknown_fallback")
        head_file.write_bytes(orig_head)

        # 3. Unreadable .git/index (chmod 0o000) -> unknown (skip only if running as root)
        if os.geteuid() != 0:
            idx_path = repo / ".git" / "index"
            os.chmod(idx_path, 0o000)
            self.addCleanup(lambda: os.chmod(idx_path, 0o644) if idx_path.exists() else None)
            gs_perm = _git_index_and_tree_state(resolve_repo_identity(repo))
            assert gs_perm is not None
            self.assertEqual(gs_perm["status"], "unknown")
            self.assertTrue(gs_perm["probe_error"])
            os.chmod(idx_path, 0o644)

        # 4. check-ignore rc!=0/1 on missing dir -> status="unknown"
        bad_ig = _check_git_ignore(self.td / "nonexistent_dir_xyz", ["a.txt"])
        self.assertEqual(bad_ig["status"], "unknown")
        self.assertTrue(bad_ig["probe_error"])

        # 5. Changing scope invalidates prior plan_digest
        p_ext = preview_integration(repo, "claude-code", scope="external")
        p_lf = preview_integration(repo, "claude-code", scope="local-files")
        self.assertNotEqual(p_ext["plan_digest"], p_lf["plan_digest"])
        with self.assertRaisesRegex(IntegrationError, "plan_digest mismatch"):
            apply_integration(
                repo,
                "claude-code",
                scope="local-files",
                plan_digest=p_ext["plan_digest"],
                confirm_local_files=True,
            )

    def test_h01_ignored_unowned_never_overwritten_and_cursor_mdc_format_and_negation(self) -> None:
        repo = self.td / "ownership_repo"
        _init_repo(repo)
        (repo / ".gitignore").write_text("old.md\n.cursor/\n.agents/\nAGENTS.md\n", encoding="utf-8")
        _git(repo, "add", ".gitignore")
        _git(repo, "commit", "-m", "ignore targets")

        # Ignored old.md containing "mine" MUST classify as ignored_unowned
        old_md = repo / "old.md"
        old_md.write_text("mine\n", encoding="utf-8")
        gs = _git_index_and_tree_state(resolve_repo_identity(repo))
        assert gs is not None
        insp = _inspect_candidate_path(repo, "old.md", gs)
        self.assertEqual(insp["status"], "ignored_unowned")
        self.assertEqual(insp["git_state"], "untracked")
        self.assertFalse(insp["safe_to_overwrite_whole_file"])

        # Fail closed on cursor, prime-agent, antigravity, codex when ignored old.md exists
        for host in ("cursor", "prime-agent", "antigravity", "codex"):
            prev = preview_integration(repo, host, scope="local-files", sidecar_path="old.md")
            self.assertTrue(
                any(c["kind"] == "unsafe_target_path" for c in prev["conflicts"]),
                f"Expected unsafe_target_path conflict for {host}: {prev['conflicts']}",
            )
            with self.assertRaises(IntegrationError):
                apply_integration(
                    repo,
                    host,
                    scope="local-files",
                    plan_digest=prev["plan_digest"],
                    confirm_local_files=True,
                    sidecar_path="old.md",
                )
            self.assertEqual(old_md.read_text(encoding="utf-8"), "mine\n")

        # Also fail closed on default target paths if they already exist
        (repo / ".cursor" / "rules").mkdir(parents=True)
        (repo / ".cursor" / "rules" / "indraloom.mdc").write_text("user cursor rule\n", encoding="utf-8")
        prev_c_exist = preview_integration(repo, "cursor", scope="local-files")
        with self.assertRaises(IntegrationError):
            apply_integration(
                repo,
                "cursor",
                scope="local-files",
                plan_digest=prev_c_exist["plan_digest"],
                confirm_local_files=True,
            )
        self.assertEqual(
            (repo / ".cursor" / "rules" / "indraloom.mdc").read_text(encoding="utf-8"),
            "user cursor rule\n",
        )

        # Clean cursor local-files install MUST write .mdc frontmatter rule_text (not raw SKILL.md)
        repo_cursor = self.td / "cursor_mdc_repo"
        _init_repo(repo_cursor)
        prev_cur = preview_integration(repo_cursor, "cursor", scope="local-files")
        apply_integration(
            repo_cursor,
            "cursor",
            scope="local-files",
            plan_digest=prev_cur["plan_digest"],
            confirm_local_files=True,
        )
        mdc_text = (repo_cursor / ".cursor" / "rules" / "indraloom.mdc").read_text(encoding="utf-8")
        self.assertTrue(mdc_text.startswith("---\ndescription:"))
        self.assertIn("alwaysApply: true", mdc_text)
        self.assertIn("# Indraloom Host Integration (cursor)", mdc_text)

        # Negated .gitignore rule blocks target admission in _plan_local_files_targets
        repo_neg = self.td / "negated_repo"
        _init_repo(repo_neg)
        (repo_neg / ".gitignore").write_text("!CLAUDE.local.md\n", encoding="utf-8")
        _git(repo_neg, "add", ".gitignore")
        _git(repo_neg, "commit", "-m", "negate claude local")
        prev_neg = preview_integration(repo_neg, "claude-code", scope="local-files")
        self.assertTrue(any(c["kind"] == "gitignore_negation" for c in prev_neg["conflicts"]))
        self.assertFalse(any(a["kind"] == "write_repo_file" for a in prev_neg["actions"]))
        self.assertFalse(any(a["kind"] == "update_git_exclude" for a in prev_neg["actions"]))
        self.assertEqual(prev_neg["host_capability"], "manual_required")

    def test_h01_bom_crlf_mode_non_utf8_rejection_on_exclude_and_sidecar(self) -> None:
        repo = self.td / "bom_excl_repo"
        _init_repo(repo)
        excl = repo / ".git" / "info" / "exclude"
        orig_excl_text = "# Header\r\n*.tmp\r\n"
        excl.write_bytes(b"\xef\xbb\xbf" + orig_excl_text.encode("utf-8"))
        os.chmod(excl, 0o640)

        prev = preview_integration(repo, "claude-code", scope="local-files")
        apply_integration(
            repo,
            "claude-code",
            scope="local-files",
            plan_digest=prev["plan_digest"],
            confirm_local_files=True,
        )
        raw_excl = excl.read_bytes()
        self.assertTrue(raw_excl.startswith(b"\xef\xbb\xbf"))
        self.assertIn(b"\r\n", raw_excl)
        self.assertNotIn(b"\r\n" * 0 + b"# indraloom:start v=1\n", raw_excl)
        self.assertEqual(stat.S_IMODE(excl.stat().st_mode), 0o640)

        uninstall_integration(repo, preview_only=False)
        self.assertEqual(excl.read_bytes(), b"\xef\xbb\xbf" + orig_excl_text.encode("utf-8"))
        self.assertEqual(stat.S_IMODE(excl.stat().st_mode), 0o640)

        # Non-UTF-8 sidecar rejected
        excl.write_text("/CLAUDE.local.md\n", encoding="utf-8")
        (repo / "CLAUDE.local.md").write_bytes(b"\xff\xfe\x00bad")
        prev_bin = preview_integration(repo, "claude-code", scope="local-files")
        self.assertEqual(prev_bin["inspected_paths"]["CLAUDE.local.md"]["status"], "non_utf8_file")
        with self.assertRaises(IntegrationError):
            apply_integration(
                repo,
                "claude-code",
                scope="local-files",
                plan_digest=prev_bin["plan_digest"],
                confirm_local_files=True,
                sidecar_path="CLAUDE.local.md",
            )

        # Non-UTF-8 info/exclude rejected
        excl.write_bytes(b"\xff\xfe\x00bad-exclude")
        with self.assertRaises(IntegrationError):
            preview_integration(repo, "claude-code", scope="local-files")

    def test_h01_race_after_exclude_and_uncommitted_crash_recovery_preserve_files_and_exclude(self) -> None:
        # 1. Another actor creates race.md during after_exclude -> PRESERVE race.md & DO NOT remove info/exclude!
        repo = self.td / "race_repo"
        _init_repo(repo)
        excl = repo / ".git" / "info" / "exclude"

        prev = preview_integration(repo, "claude-code", scope="local-files", sidecar_path="race.md")

        def _create_race(stage: str) -> None:
            if stage == "after_exclude":
                (repo / "race.md").write_text("created by another actor\n", encoding="utf-8")

        with self.assertRaises(IntegrationError) as ctx:
            apply_integration(
                repo,
                "claude-code",
                scope="local-files",
                plan_digest=prev["plan_digest"],
                confirm_local_files=True,
                sidecar_path="race.md",
                _mid_apply_hook=_create_race,
            )
        self.assertIn("rollback conflicts preserved", str(ctx.exception))
        self.assertTrue((repo / "race.md").is_file())
        self.assertEqual((repo / "race.md").read_text(encoding="utf-8"), "created by another actor\n")
        self.assertIn("/race.md", excl.read_text(encoding="utf-8"))

        # Verify journal recorded conflict + recovery guidance
        j_files = list((external_roots()["data"] / "installations" / "journal").glob("*.json"))
        self.assertTrue(j_files)
        j_data = json.loads(j_files[0].read_text(encoding="utf-8"))
        self.assertEqual(j_data["state"], "conflict")
        self.assertTrue(j_data.get("conflicts"))
        self.assertTrue(j_data.get("recovery_guidance"))

        # 2. Crash mid-write in recover_pending_transactions without committed proof -> PRESERVE + keep exclude
        repo2 = self.td / "crash_uncommitted"
        _init_repo(repo2)
        excl2 = repo2 / ".git" / "info" / "exclude"
        orig_excl2 = excl2.read_bytes()
        new_excl2 = orig_excl2 + b"\n# indraloom:start v=1\n/partial.md\n# indraloom:end\n"
        excl2.write_bytes(new_excl2)
        partial = repo2 / "partial.md"
        partial.write_text("actor or partial\n", encoding="utf-8")

        j_dir = external_roots()["data"] / "installations" / "journal"
        j_dir.mkdir(parents=True, exist_ok=True)
        root2 = str(resolve_repo_identity(repo2)["canonical_root"])
        (j_dir / "op-midwrite.json").write_text(
            json.dumps(
                {
                    "schema": "indraloom.install_journal/v1",
                    "op_id": "op-midwrite",
                    "state": "in_progress",
                    "root_path": root2,
                    "toplevel": root2,
                    "exclude_path": str(excl2),
                    "planned_repo_paths": ["partial.md"],
                    "backups": [
                        {
                            "path": str(excl2),
                            "existed": True,
                            "mode": 0o644,
                            "content_b64": __import__("base64").b64encode(orig_excl2).decode("ascii"),
                            "sha256": hashlib.sha256(orig_excl2).hexdigest(),
                        },
                        {
                            "path": str(partial),
                            "existed": False,
                            "mode": None,
                            "content_b64": None,
                            "sha256": None,
                        },
                    ],
                    "steps": [
                        {
                            "step_index": 0,
                            "path": str(excl2),
                            "rel_path": None,
                            "location": "exclude",
                            "intent": "update",
                            "status": "committed",
                            "preimage_sha256": hashlib.sha256(orig_excl2).hexdigest(),
                            "expected_postimage_sha256": hashlib.sha256(new_excl2).hexdigest(),
                            "actual_action": "updated",
                        },
                        {
                            "step_index": 1,
                            "path": str(partial),
                            "rel_path": "partial.md",
                            "location": "repo",
                            "intent": "create",
                            "status": "intent",
                            "preimage_sha256": None,
                            "expected_postimage_sha256": hashlib.sha256(b"expected\n").hexdigest(),
                            "actual_action": None,
                        },
                    ],
                }
            ),
            encoding="utf-8",
        )
        recov = recover_pending_transactions(repo2)
        self.assertEqual(len(recov), 1)
        self.assertEqual(recov[0]["state"], "conflict")
        self.assertTrue(recov[0]["conflicts"])
        self.assertTrue(recov[0]["recovery_guidance"])
        self.assertTrue(partial.exists())
        self.assertIn("/partial.md", excl2.read_text(encoding="utf-8"))

        # 3. Committed step where external actor later modified the file -> SHA-256 mismatch preserves file!
        repo3 = self.td / "crash_sha_mismatch"
        _init_repo(repo3)
        ext_mod = repo3 / "mod.md"
        ext_mod.write_text("modified by human\n", encoding="utf-8")
        root3 = str(resolve_repo_identity(repo3)["canonical_root"])
        (j_dir / "op-sha-mismatch.json").write_text(
            json.dumps(
                {
                    "schema": "indraloom.install_journal/v1",
                    "op_id": "op-sha-mismatch",
                    "state": "in_progress",
                    "root_path": root3,
                    "toplevel": root3,
                    "backups": [
                        {
                            "path": str(ext_mod),
                            "existed": False,
                            "mode": None,
                            "content_b64": None,
                            "sha256": None,
                        }
                    ],
                    "steps": [
                        {
                            "step_index": 0,
                            "path": str(ext_mod),
                            "rel_path": "mod.md",
                            "location": "repo",
                            "intent": "create",
                            "status": "committed",
                            "preimage_sha256": None,
                            "expected_postimage_sha256": hashlib.sha256(b"installer-written\n").hexdigest(),
                            "actual_action": "created",
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        recov3 = recover_pending_transactions(repo3)
        self.assertEqual(recov3[0]["state"], "conflict")
        self.assertTrue(ext_mod.exists())
        self.assertEqual(ext_mod.read_text(encoding="utf-8"), "modified by human\n")

    def test_h01_sidecar_persisted_update_whole_file_edit_uninstall_and_purge_abort(self) -> None:
        # 1. sidecar_path persisted & passed in update_integration
        repo = self.td / "sidecar_update_repo"
        _init_repo(repo)
        custom_sc = "docs/custom-claude.local.md"
        prev = preview_integration(repo, "claude-code", scope="local-files", sidecar_path=custom_sc)
        res = apply_integration(
            repo,
            "claude-code",
            scope="local-files",
            plan_digest=prev["plan_digest"],
            confirm_local_files=True,
            sidecar_path=custom_sc,
        )
        self.assertEqual(res["installation"]["sidecar_path"], custom_sc)
        upd_prev = update_integration(repo, res["install_id"])
        self.assertEqual(upd_prev["preview"]["actions"][-1]["path"], custom_sc)
        upd_res = update_integration(repo, res["install_id"], plan_digest=upd_prev["preview"]["plan_digest"])
        self.assertEqual(upd_res["installation"]["sidecar_path"], custom_sc)
        self.assertFalse((repo / "CLAUDE.local.md").exists())

        # Update keeps installer ownership of files it created, so uninstall still removes them.
        created = {mf["abs_path"] for mf in res["installation"]["managed_files"] if not mf["existed_before"]}
        after = {
            mf["abs_path"] for mf in upd_res["installation"]["managed_files"] if not mf["existed_before"]
        }
        self.assertTrue(created)
        self.assertEqual(created, after)
        un_prev = uninstall_integration(repo, install_id=res["install_id"])
        self.assertEqual(un_prev["conflicts"], [])
        un = uninstall_integration(repo, install_id=res["install_id"], preview_only=False)
        self.assertEqual(un["conflicts"], [])
        self.assertFalse(any(Path(p).exists() for p in created))

        # 2. Whole-file edit blocks update_integration, uninstall preserves file, and purge aborts on conflict
        repo_cur = self.td / "cursor_purge_abort"
        _init_repo(repo_cur)
        ev_dir = worktree_storage_root(repo_cur) / "runs"
        ev_dir.mkdir(parents=True, exist_ok=True)
        (ev_dir / "keep.json").write_text("{}\n", encoding="utf-8")

        p_cur = preview_integration(repo_cur, "cursor", scope="local-files")
        r_cur = apply_integration(
            repo_cur,
            "cursor",
            scope="local-files",
            plan_digest=p_cur["plan_digest"],
            confirm_local_files=True,
        )
        mdc = repo_cur / ".cursor" / "rules" / "indraloom.mdc"
        # Unmodified whole-file updates cleanly
        u_ok_prev = update_integration(repo_cur, r_cur["install_id"])
        update_integration(repo_cur, r_cur["install_id"], plan_digest=u_ok_prev["preview"]["plan_digest"])

        # User edits whole-file managed_files -> update fails closed, uninstall preserves, purge aborts!
        mdc.write_text(mdc.read_text(encoding="utf-8") + "\n# custom rule\n", encoding="utf-8")
        with self.assertRaisesRegex(IntegrationError, "managed file was edited by user"):
            u_bad = update_integration(repo_cur, r_cur["install_id"])
            update_integration(repo_cur, r_cur["install_id"], plan_digest=u_bad["preview"]["plan_digest"])

        purge_aborted = purge_integration(repo_cur, confirm=True)
        self.assertFalse(purge_aborted["purged"])
        self.assertTrue(purge_aborted.get("conflicts"))
        self.assertTrue(mdc.is_file())
        self.assertTrue((ev_dir / "keep.json").is_file())
        self.assertIn(r_cur["install_id"], _read_registry().get("installs", {}))

        # 3. Uninstall preserves pre-existing duplicate exclude rule added outside Indraloom block
        repo_dup = self.td / "dup_exclude_repo"
        _init_repo(repo_dup)
        excl_dup = repo_dup / ".git" / "info" / "exclude"
        p_dup = preview_integration(repo_dup, "claude-code", scope="local-files")
        apply_integration(
            repo_dup,
            "claude-code",
            scope="local-files",
            plan_digest=p_dup["plan_digest"],
            confirm_local_files=True,
        )
        # User also adds /CLAUDE.local.md outside the Indraloom block
        excl_dup.write_text("/CLAUDE.local.md\n" + excl_dup.read_text(encoding="utf-8"), encoding="utf-8")
        un_dup = uninstall_integration(repo_dup, preview_only=False)
        self.assertTrue(any(p["pattern"] == "/CLAUDE.local.md" for p in un_dup["preserved_excludes"]))
        self.assertIn("/CLAUDE.local.md", excl_dup.read_text(encoding="utf-8"))

    def test_h02_integration_audit_scans_working_tree_and_index_across_scopes(self) -> None:
        for scope in ("external", "local-files"):
            repo = self.td / f"audit_{scope}"
            _init_repo(repo)
            prev = preview_integration(
                repo, "claude-code", scope=scope, confirm_local_files=(scope == "local-files")
            )
            apply_integration(
                repo,
                "claude-code",
                scope=scope,
                plan_digest=prev["plan_digest"],
                confirm_local_files=(scope == "local-files"),
            )

            # Ordinary dirty product code keeps privacy_clean=True while git_clean=False
            (repo / "app.py").write_text("def add(a, b):\n    return a + b + 0\n", encoding="utf-8")
            (repo / "notes_product.txt").write_text("normal product notes\n", encoding="utf-8")
            aud_dirty = integration_audit(repo, git=True)
            self.assertTrue(aud_dirty["clean"])
            self.assertTrue(aud_dirty["privacy_clean"])
            self.assertFalse(aud_dirty["git_clean"])
            self.assertEqual(aud_dirty["leaked_paths"], [])
            self.assertEqual(aud_dirty["exit_code"], 0)

            # Leaked .indraloom/ artifact + store meta staged in Git index
            (repo / ".indraloom" / "state").mkdir(parents=True)
            (repo / ".indraloom" / "state" / "task.json").write_text(
                '{"schema": "indraloom.task/v1"}\n', encoding="utf-8"
            )
            (repo / "leaked_meta.json").write_text(
                '{"schema": "indraloom.store.meta/v1", "id": "art-123"}\n', encoding="utf-8"
            )
            _git(repo, "add", "-f", ".indraloom/state/task.json", "leaked_meta.json")

            aud_leak = integration_audit(repo, git=True)
            self.assertFalse(aud_leak["clean"])
            self.assertFalse(aud_leak["privacy_clean"])
            self.assertEqual(aud_leak["exit_code"], 1)
            self.assertIn(".indraloom/state/task.json", aud_leak["leaked_paths"])
            self.assertIn("leaked_meta.json", aud_leak["leaked_paths"])
            # Audit NEVER auto-unstages!
            staged = _git(repo, "diff", "--cached", "--name-only").splitlines()
            self.assertIn(".indraloom/state/task.json", staged)
            self.assertIn("leaked_meta.json", staged)

    def test_h08_honest_six_axis_capabilities_and_probe_failure_handling(self) -> None:
        # 1. All hosts expose all 6 axes with allowed values and evidence
        caps = probe_host_capabilities(
            runner=_fake_runner_for(
                rc_v=0,
                out_v="2.0.0\n",
                rc_h=0,
                out_h="--append-system-prompt-file --mcp-config --settings --cwd --skill",
            ),
            which_fn=lambda name: f"/usr/bin/{name}",
        )
        for h in ALL_HOSTS:
            axes = caps["hosts"][h]["capability_axes"]
            self.assertEqual(set(axes.keys()), set(EXPECTED_AXES))
            for ax_name, ax in axes.items():
                self.assertIn(ax["value"], VALID_AXIS_VALUES, f"{h}.{ax_name}: {ax}")
                self.assertTrue(isinstance(ax["evidence"], str) and ax["evidence"])

        # 2. Claude with failing --version even when --help succeeds
        repo = self.td / "h08_repo"
        _init_repo(repo)
        claude_bad_v = probe_host_capabilities(
            "claude-code",
            runner=_fake_runner_for(
                rc_v=1,
                out_v="",
                err_v="version check failed",
                rc_h=0,
                out_h="--append-system-prompt-file --mcp-config --settings",
            ),
            which_fn=lambda _: "/fake/bin/claude",
        )
        self.assertIn("version check failed", claude_bad_v["probe_error"])
        self.assertFalse(claude_bad_v["installed"])
        self.assertNotEqual(claude_bad_v["capability_axes"]["compatible"]["value"], "verified")
        self.assertEqual(claude_bad_v["capability_axes"]["compatible"]["value"], "unknown")
        prev_bad_claude = preview_integration(
            repo,
            "claude-code",
            scope="external",
            enforcement="local-enforce",
            probe_fn=lambda _: claude_bad_v,
        )
        self.assertNotEqual(prev_bad_claude["host_capability"], "enforced")
        self.assertEqual(prev_bad_claude["host_capability"], "manual_required")
        self.assertIsNotNone(prev_bad_claude["manual_packet"])

        # 3. Gemini probe failure -> compatible="unknown", installed="unknown", manual_required packet returned
        gemini_fail = probe_host_capabilities(
            "gemini-cli",
            runner=_fake_runner_for(rc_v=1, err_v="boom", rc_h=1, err_h="help boom"),
            which_fn=lambda _: "/fake/bin/gemini",
        )
        self.assertFalse(gemini_fail["installed"])
        self.assertEqual(gemini_fail["capability_axes"]["compatible"]["value"], "unknown")
        self.assertEqual(gemini_fail["capability_axes"]["installed"]["value"], "unknown")
        self.assertTrue(gemini_fail["probe_error"])
        prev_gem = preview_integration(repo, "gemini-cli", scope="external", probe_fn=lambda _: gemini_fail)
        self.assertEqual(prev_gem["host_capability"], "manual_required")
        self.assertIsNotNone(prev_gem["manual_packet"])

        # 4. Prime with only --cwd --skill -> capability_level != "enforced" and enforced == "unsupported"
        prime_ok = probe_host_capabilities(
            "prime-agent",
            runner=_fake_runner_for(
                rc_v=0, out_v="0.9.1\n", rc_h=0, out_h="Usage: prime-agent --cwd --skill"
            ),
            which_fn=lambda _: "/fake/bin/prime-agent",
        )
        self.assertNotEqual(prime_ok["capability_level"], "enforced")
        self.assertEqual(prime_ok["capability_axes"]["enforced"]["value"], "unsupported")
        prev_prime = preview_integration(
            repo, "prime-agent", scope="external", enforcement="local-enforce", probe_fn=lambda _: prime_ok
        )
        self.assertNotEqual(prev_prime["host_capability"], "enforced")
        app_prime = apply_integration(
            repo,
            "prime-agent",
            scope="external",
            enforcement="local-enforce",
            plan_digest=prev_prime["plan_digest"],
            probe_fn=lambda _: prime_ok,
        )
        st = integration_status(repo, probe_fn=lambda _: prime_ok)
        self.assertIn("prime-agent", st["capability_axes"])
        self.assertEqual(st["capability_axes"]["prime-agent"]["enforced"]["value"], "unsupported")
        self.assertEqual(st["capability_axes"]["prime-agent"]["installed"]["value"], "verified")
        self.assertEqual(app_prime["installation"]["host_capability"], "installed")


if __name__ == "__main__":
    unittest.main()
