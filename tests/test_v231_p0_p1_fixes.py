"""Comprehensive regression & production CLI E2E tests for v2.3.1 P0-01, P0-02, and P1-01."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest

from indraloom.checkpoints import (
    check_checkpoints_freshness,
    sign_review_approval,
    submit_checkpoint,
    validate_independent_review,
    validate_stage_quality,
)
from indraloom.completion import audit_completion_receipt
from indraloom.decisions import get_task_readiness
from indraloom.installer import (
    IntegrationError,
    _ManagedPathHazard,
    _restore_from_backups,
    _safe_unlink_confined_file,
    apply_integration,
    integration_status,
    preview_integration,
    purge_integration,
    recover_pending_transactions,
    uninstall_integration,
    update_integration,
)
from indraloom.repair import (
    attempt_repair_step,
    build_repair_work_items,
    compute_env_digest,
    compute_retry_key,
    evaluate_retry_budget,
    start_repair_attempt,
)
from indraloom.storage import ExternalArtifactStore
from indraloom.tasks import load_task, start_task
from tests.fixtures_v231 import delegate_test_stages, make_blank_repo


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _cli(
    repo: Path,
    args: list[str],
    *,
    env: dict[str, str],
    check: bool = False,
) -> tuple[int, dict, str]:
    proc = subprocess.run(
        [sys.executable, "-m", "indraloom.cli", "--root", str(repo), "--json", *args],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    parsed = {}
    if proc.stdout.strip():
        try:
            parsed = json.loads(proc.stdout)
        except ValueError:
            parsed = {"raw_stdout": proc.stdout}
    if check and proc.returncode != 0:
        raise AssertionError(
            f"CLI failed ({proc.returncode}): {' '.join(args)}\nSTDOUT: {proc.stdout}\nSTDERR: {proc.stderr}"
        )
    return proc.returncode, parsed, proc.stderr


class P001InstallerSymlinkSafetyTests(unittest.TestCase):
    """Mandatory regression matrix for P0-01 (H01): confined dir_fd + TOCTOU safety."""

    def _setup_repo_and_home(self, tmp: Path) -> tuple[Path, Path, dict[str, str]]:
        repo = make_blank_repo(tmp, "repo")
        home = tmp / "home"
        home.mkdir(parents=True, exist_ok=True)
        prev = os.environ.get("INDRALOOM_HOME")
        os.environ["INDRALOOM_HOME"] = str(home)
        return repo, home, {"prev_home": prev or ""}

    def _restore_env(self, saved: dict[str, str]) -> None:
        if saved["prev_home"]:
            os.environ["INDRALOOM_HOME"] = saved["prev_home"]
        else:
            os.environ.pop("INDRALOOM_HOME", None)

    def _install_cursor_local(self, repo: Path) -> dict:
        prev = preview_integration(
            repo, "cursor", scope="local-files", enforcement="advisory", confirm_local_files=True
        )
        return apply_integration(
            repo,
            "cursor",
            scope="local-files",
            enforcement="advisory",
            plan_digest=prev["plan_digest"],
            confirm_local_files=True,
        )

    def test_normal_managed_uninstall_succeeds(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo, _home, saved = self._setup_repo_and_home(Path(td))
            try:
                res = self._install_cursor_local(repo)
                rule_file = repo / ".cursor/rules/indraloom.mdc"
                self.assertTrue(rule_file.is_file())
                pre = uninstall_integration(repo, install_id=res["install_id"], preview_only=True)
                self.assertEqual(pre["conflicts"], [])
                un = uninstall_integration(repo, install_id=res["install_id"], preview_only=False)
                self.assertEqual(un["conflicts"], [])
                self.assertTrue(un["removed_files"])
                self.assertFalse(rule_file.exists())
            finally:
                self._restore_env(saved)

    def test_leaf_symlink_refused_and_external_preserved(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo, _home, saved = self._setup_repo_and_home(root)
            try:
                res = self._install_cursor_local(repo)
                rule_file = repo / ".cursor/rules/indraloom.mdc"
                data = rule_file.read_bytes()
                ext_target = root / "external_same_leaf.mdc"
                ext_target.write_bytes(data)
                rule_file.unlink()
                rule_file.symlink_to(ext_target)

                pre_leaf = uninstall_integration(repo, install_id=res["install_id"], preview_only=True)
                self.assertTrue(pre_leaf["conflicts"])
                self.assertEqual(pre_leaf["conflicts"][0]["kind"], "symlink_hazard")
                un = uninstall_integration(repo, install_id=res["install_id"], preview_only=False)
                self.assertTrue(un["conflicts"])
                self.assertNotIn(str(rule_file), un["removed_files"])
                self.assertTrue(ext_target.exists())
                self.assertEqual(ext_target.read_bytes(), data)
            finally:
                self._restore_env(saved)

    def test_parent_dir_and_nested_ancestor_symlink_same_and_diff_sha_preserved(self) -> None:
        for same_sha in (True, False):
            for nest_level in ("parent", "ancestor"):
                with tempfile.TemporaryDirectory() as td:
                    root = Path(td)
                    repo, _home, saved = self._setup_repo_and_home(root)
                    try:
                        res = self._install_cursor_local(repo)
                        rules_dir = repo / ".cursor/rules"
                        rule_file = rules_dir / "indraloom.mdc"
                        data = rule_file.read_bytes()

                        ext_base = root / "external_victim"
                        if nest_level == "parent":
                            ext_dir = ext_base
                            ext_dir.mkdir(parents=True, exist_ok=True)
                            ext_file = ext_dir / "indraloom.mdc"
                            ext_file.write_bytes(data if same_sha else b"different-content\n")
                            rule_file.unlink()
                            rules_dir.rmdir()
                            rules_dir.symlink_to(ext_dir)
                        else:
                            cursor_root = repo / ".cursor"
                            ext_sub = ext_base / "rules"
                            ext_sub.mkdir(parents=True, exist_ok=True)
                            ext_file = ext_sub / "indraloom.mdc"
                            ext_file.write_bytes(data if same_sha else b"different-content\n")
                            rule_file.unlink()
                            rules_dir.rmdir()
                            cursor_root.rmdir()
                            cursor_root.symlink_to(ext_base)

                        un = uninstall_integration(repo, install_id=res["install_id"], preview_only=False)
                        self.assertTrue(un["conflicts"])
                        self.assertNotIn(str(rule_file), un["removed_files"])
                        self.assertTrue(
                            ext_file.is_file(), f"external file deleted ({same_sha}, {nest_level})"
                        )
                    finally:
                        self._restore_env(saved)

    def test_toctou_parent_swap_between_planning_and_uninstall(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo, _home, saved = self._setup_repo_and_home(root)
            try:
                res = self._install_cursor_local(repo)
                rules_dir = repo / ".cursor/rules"
                rule_file = rules_dir / "indraloom.mdc"
                data = rule_file.read_bytes()
                ext_dir = root / "victim_swap"
                ext_dir.mkdir(parents=True, exist_ok=True)
                ext_file = ext_dir / "indraloom.mdc"
                ext_file.write_bytes(data)

                swapped = {"done": False}

                def _swap(_stage: str) -> None:
                    if swapped["done"]:
                        return
                    swapped["done"] = True
                    rule_file.unlink()
                    rules_dir.rmdir()
                    rules_dir.symlink_to(ext_dir)

                un = uninstall_integration(
                    repo, install_id=res["install_id"], preview_only=False, _mid_uninstall_hook=_swap
                )
                self.assertTrue(un["conflicts"])
                self.assertNotIn(str(rule_file), un["removed_files"])
                self.assertTrue(
                    any("race" in c["reason"] or "symlink" in c["reason"] for c in un["conflicts"])
                )
                self.assertTrue(ext_file.is_file())
                self.assertEqual(ext_file.read_bytes(), data)

                # 2. Direct pre_unlink_hook TOCTOU race inside _safe_unlink_confined_file (immediately before os.unlink)
                if rules_dir.is_symlink():
                    rules_dir.unlink()
                res_bu = self._install_cursor_local(repo)
                rules_dir2 = repo / ".cursor/rules"
                rule_file2 = rules_dir2 / "indraloom.mdc"

                def _swap_right_before_unlink() -> None:
                    rule_file2.unlink()
                    rules_dir2.rmdir()
                    rules_dir2.symlink_to(ext_dir)

                with self.assertRaises(_ManagedPathHazard) as ctx_bu:
                    _safe_unlink_confined_file(
                        repo,
                        rule_file2,
                        expected_sha256=_sha256_bytes(data),
                        pre_unlink_hook=_swap_right_before_unlink,
                    )
                self.assertEqual(ctx_bu.exception.kind, "symlink_hazard")
                self.assertTrue(ext_file.is_file())
                self.assertEqual(ext_file.read_bytes(), data)
                if rules_dir2.is_symlink():
                    rules_dir2.unlink()
                uninstall_integration(repo, install_id=res_bu["install_id"], preview_only=False)
            finally:
                self._restore_env(saved)

    def test_update_and_rollback_symlink_race_and_recovery_purge(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo, _home, saved = self._setup_repo_and_home(root)
            try:
                res = self._install_cursor_local(repo)
                rules_dir = repo / ".cursor/rules"
                rule_file = rules_dir / "indraloom.mdc"
                orig_data = rule_file.read_bytes()
                ext_dir = root / "victim_update_rollback"
                ext_dir.mkdir(parents=True, exist_ok=True)
                ext_file = ext_dir / "indraloom.mdc"
                ext_file.write_bytes(orig_data)

                # Update fails closed if parent becomes symlink before apply
                rule_file.unlink()
                rules_dir.rmdir()
                rules_dir.symlink_to(ext_dir)
                with self.assertRaises(IntegrationError):
                    update_integration(repo, res["install_id"], confirm_local_files=True)
                self.assertEqual(ext_file.read_bytes(), orig_data)

                # Restore normal dir + uninstall cleanly with missing file
                rules_dir.unlink()
                rules_dir.mkdir(parents=True, exist_ok=True)
                un_missing = uninstall_integration(repo, install_id=res["install_id"], preview_only=False)
                self.assertEqual(un_missing["conflicts"], [])

                # Interrupted transaction + symlink hazard during _restore_from_backups race must fail closed
                ext_rb2 = root / "victim_rb2"
                ext_rb2.mkdir(parents=True, exist_ok=True)
                (ext_rb2 / "indraloom.mdc").write_bytes(orig_data)

                prev2 = preview_integration(
                    repo, "cursor", scope="local-files", enforcement="advisory", confirm_local_files=True
                )
                res2 = apply_integration(
                    repo,
                    "cursor",
                    scope="local-files",
                    enforcement="advisory",
                    plan_digest=prev2["plan_digest"],
                    confirm_local_files=True,
                )
                self.assertTrue((repo / ".cursor/rules/indraloom.mdc").is_file())

                rb_done = {"done": False}

                def _swap_during_rb() -> None:
                    if rb_done["done"]:
                        return
                    rb_done["done"] = True
                    f = repo / ".cursor/rules/indraloom.mdc"
                    d = repo / ".cursor/rules"
                    if f.exists() or f.is_symlink():
                        f.unlink()
                    if d.exists():
                        d.rmdir()
                    d.symlink_to(ext_rb2)

                rb_conflicts = _restore_from_backups(
                    [
                        {
                            "path": str(repo / ".cursor/rules/indraloom.mdc"),
                            "existed": False,
                            "sha256": None,
                            "content_b64": None,
                        }
                    ],
                    toplevel=repo,
                    _mid_rollback_hook=_swap_during_rb,
                )
                self.assertTrue(rb_conflicts)
                self.assertEqual((ext_rb2 / "indraloom.mdc").read_bytes(), orig_data)
                if (repo / ".cursor/rules").is_symlink():
                    (repo / ".cursor/rules").unlink()
                uninstall_integration(repo, install_id=res2["install_id"], preview_only=False)

                # Also verify recovery/purge succeed safely on real directory
                self.assertEqual(recover_pending_transactions(repo), [])
                self.assertTrue(purge_integration(repo, confirm=True)["purged"])
                self.assertEqual(integration_status(repo)["installations"], [])
            finally:
                self._restore_env(saved)


class P002IndependentReviewBypassTests(unittest.TestCase):
    """Mandatory regression matrix for P0-02 (H03): provenance-bound independent reviews."""

    def _init_review_task(
        self, tmp: Path, *, with_unit_check: bool = False
    ) -> tuple[Path, Path, dict, dict[str, str]]:
        root = tmp
        repo = make_blank_repo(root, "repo")
        home = root / "home"
        home.mkdir(parents=True, exist_ok=True)
        prev_home = os.environ.get("INDRALOOM_HOME")
        prev_key = os.environ.get("INDRALOOM_REVIEW_SIGNING_KEY")
        os.environ["INDRALOOM_HOME"] = str(home)
        os.environ["INDRALOOM_REVIEW_SIGNING_KEY"] = "p002-review-secret"
        if with_unit_check:
            (repo / "tests").mkdir(exist_ok=True)
            (repo / "tests" / "test_app.py").write_text(
                "import unittest\nfrom app import add\nclass T(unittest.TestCase):\n    def test_add(self):\n        self.assertEqual(add(1, 2), 3)\n",
                encoding="utf-8",
            )
            (repo / "indraloom.toml").write_text(
                'version = 1\n\n[[checks]]\nid = "unit"\nkind = "command"\nargv = ["python", "-m", "unittest", "discover", "-s", "tests"]\n',
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "add unit"], cwd=repo, check=True, capture_output=True)
        task = start_task(
            repo,
            intent="Implement ledger fee validation with independent code review",
            actor="alice",
        )
        delegate_test_stages(repo, task["task_id"])
        return repo, home, task, {"prev_home": prev_home or "", "prev_key": prev_key or ""}

    def _restore(self, saved: dict[str, str]) -> None:
        if saved["prev_home"]:
            os.environ["INDRALOOM_HOME"] = saved["prev_home"]
        else:
            os.environ.pop("INDRALOOM_HOME", None)
        if saved["prev_key"]:
            os.environ["INDRALOOM_REVIEW_SIGNING_KEY"] = saved["prev_key"]
        else:
            os.environ.pop("INDRALOOM_REVIEW_SIGNING_KEY", None)

    def test_alice_counterexample_and_all_bypass_vectors_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo, _home, task, saved = self._init_review_task(Path(td))
            try:
                tid = task["task_id"]
                store = ExternalArtifactStore(repo)
                impl_stage = next(s["id"] for s in task["route"]["stages"] if s.get("step") == "implement")
                rev_stage = next(
                    (
                        s["id"]
                        for s in task["route"]["stages"]
                        if s.get("workflow") == "lifecycle" and s.get("step") == "review"
                    ),
                    next(
                        (s["id"] for s in task["route"]["stages"] if s.get("step") == "review"),
                        "lifecycle:review",
                    ),
                )

                # 1. Exact Alice no_change_implementation counterexample (self-declared author + reviewer)
                alice_artifact = {
                    "no_change_rationale": "Existing compute_fee already clamps negative amounts safely.",
                    "independent_review": {
                        "author": "other-person",
                        "reviewer": "alice",
                    },
                }
                alice_ref = store.put(
                    task_id=tid, kind="artifact", name="alice_nc.json", data=json.dumps(alice_artifact)
                )["ref"]
                v_status, v_issues = validate_stage_quality(
                    repo,
                    task,
                    {"id": impl_stage, "step": "implement", "capability": "code.implement"},
                    [alice_ref],
                    actor="alice",
                )
                self.assertNotEqual(v_status, "pass")
                self.assertTrue(v_issues)

                # Advance stages in topological order up to implement + submit valid implementation
                from tests.fixtures_v231 import make_stage_artifact

                while True:
                    ready = get_task_readiness(repo, tid)["ready"]
                    if not ready or impl_stage in ready:
                        break
                    sid = ready[0]
                    st_spec = next(s for s in task["route"]["stages"] if s["id"] == sid)
                    art_r, rev_id, actor_s = make_stage_artifact(
                        repo,
                        load_task(repo, tid),
                        st_spec,
                        store,
                        actor="alice",
                        reviewer="bob",
                        tag=sid.replace(":", "-"),
                        no_change=True,
                    )
                    submit_checkpoint(
                        repo,
                        tid,
                        stage=sid,
                        artifact=art_r,
                        actor=actor_s,
                        approve=bool(st_spec.get("approval")),
                        review_identity=rev_id,
                    )

                (repo / "app.py").write_text(
                    "def add(a: int, b: int) -> int:\n    return max(0, a + b)\n", encoding="utf-8"
                )
                ref_ok = store.put(
                    task_id=tid,
                    kind="artifact",
                    name="impl.json",
                    data=json.dumps({"modified_files": ["app.py"], "summary": "Clamp add safely"}),
                )["ref"]
                submit_checkpoint(repo, tid, stage=impl_stage, artifact=ref_ok, actor="alice")
                live_task = load_task(repo, tid)
                rev_stage_spec = next(s for s in live_task["route"]["stages"] if s["id"] == rev_stage)
                rev_art = {
                    "stage": rev_stage,
                    "stage_role": "code_review",
                    "author": "alice",
                    "reviewer": "bob",
                    "authority": "maintainer",
                    "trust_level": "trusted",
                    "decision": "approve",
                    "approved": True,
                    "findings": [],
                }
                rev_bytes = json.dumps(rev_art)
                rev_stored = store.put(task_id=tid, kind="artifact", name="rev.json", data=rev_bytes)
                rev_ref = rev_stored["ref"]
                rev_sha = rev_stored["sha256"]
                alice_sha = _sha256_bytes(json.dumps(alice_artifact).encode("utf-8"))

                # Sign genuine token bound automatically to real target & artifact digest
                valid_tok = sign_review_approval(
                    repo,
                    tid,
                    stage=rev_stage,
                    reviewer="bob",
                    authority="maintainer",
                    decision="approve",
                    artifact=rev_ref,
                )
                targets_dig = valid_tok["target_digest"]

                def _chk(
                    tok: dict | None,
                    *,
                    spec: dict = rev_stage_spec,
                    p_sha: str = rev_sha,
                    p_json: dict = rev_art,
                    scope: str = "code_review",
                    sub_actor: str | None = None,
                ) -> tuple[str, list[str]]:
                    st_v, iss_v, _ = validate_independent_review(
                        repo,
                        live_task,
                        spec,
                        primary_sha=p_sha,
                        primary_json=p_json,
                        review_identity=tok,
                        review_scope=scope,
                        submitting_actor=sub_actor,
                    )
                    return st_v, iss_v

                # 2. Same author & reviewer rejected both at signing time and at validation time
                with self.assertRaises(ValueError):
                    sign_review_approval(
                        repo,
                        tid,
                        stage=rev_stage,
                        reviewer="alice",
                        authority="maintainer",
                        decision="approve",
                        artifact=rev_ref,
                        target_digest=targets_dig,
                    )
                st_self, _ = _chk({**valid_tok, "reviewer": "alice"})
                self.assertNotEqual(st_self, "pass")

                # 3. Spoofed author in artifact alone rejected (even with valid reviewer token)
                st_spoof, iss_spoof = _chk(valid_tok, p_json={**rev_art, "author": "other-person"})
                self.assertEqual(st_spoof, "fail")
                self.assertIn("spoofed_author_forbidden", iss_spoof)
                st_spoof2, _ = _chk(
                    None,
                    spec={"id": impl_stage, "step": "implement", "capability": "code.implement"},
                    p_sha=alice_sha,
                    p_json=alice_artifact,
                    scope="no_change_implementation",
                    sub_actor="alice",
                )
                self.assertNotEqual(st_spoof2, "pass")

                # 4. Reviewer identity only in artifact (no trusted review_identity) -> rejected/inconclusive
                st_no_ch, _ = _chk(None)
                self.assertNotEqual(st_no_ch, "pass")

                # 5 & 6. Missing approval & empty approval
                for bad_dec in (None, "", "   "):
                    tok_miss = (
                        {**valid_tok, "decision": bad_dec}
                        if bad_dec is not None
                        else {k: v for k, v in valid_tok.items() if k != "decision"}
                    )
                    st_m, iss_m = _chk(tok_miss)
                    self.assertNotEqual(st_m, "pass")
                    self.assertIn("missing_explicit_review_approval", iss_m)
                st_empty, _ = _chk({})
                self.assertNotEqual(st_empty, "pass")

                # 7. Generic reviewer rejected both at signing time and at validation time
                for gen in ("reviewer", "bot", "agent", "self", "unknown", "user"):
                    with self.assertRaises(ValueError):
                        sign_review_approval(
                            repo,
                            tid,
                            stage=rev_stage,
                            reviewer=gen,
                            authority="maintainer",
                            decision="approve",
                            artifact=rev_ref,
                            target_digest=targets_dig,
                        )
                    st_g, _ = _chk({**valid_tok, "reviewer": gen})
                    self.assertNotEqual(st_g, "pass", f"generic reviewer {gen} passed!")

                # 8. Self-declared authority without HMAC / with insufficient authority
                st_wa, _ = _chk({**valid_tok, "authority": "agent"})
                self.assertNotEqual(st_wa, "pass")

                # 9. Approval from another task
                other_task = start_task(
                    repo,
                    intent="Implement another ledger fee validation with independent code review",
                    actor="alice",
                )
                other_rev_ref = store.put(
                    task_id=other_task["task_id"], kind="artifact", name="rev.json", data=rev_bytes
                )["ref"]
                tok_other = sign_review_approval(
                    repo,
                    other_task["task_id"],
                    stage=rev_stage,
                    reviewer="bob",
                    authority="maintainer",
                    decision="approve",
                    artifact=other_rev_ref,
                )
                st_ot, _ = _chk(tok_other)
                self.assertNotEqual(st_ot, "pass")

                # 10. Approval from old attempt
                st_oa, _ = _chk({**valid_tok, "attempt": 99})
                self.assertNotEqual(st_oa, "pass")

                # 11. Approval with mismatched subject digest
                st_sd, _ = _chk({**valid_tok, "subject_digest": "0" * 64})
                self.assertNotEqual(st_sd, "pass")

                # 12. Valid trusted HMAC approval PASSES
                st_ok, iss_ok = _chk(valid_tok)
                self.assertEqual((st_ok, iss_ok), ("pass", []))
            finally:
                self._restore(saved)

    def test_post_verification_modification_and_cli_e2e_review_completion(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo, home, task, saved = self._init_review_task(Path(td), with_unit_check=True)
            try:
                tid = task["task_id"]
                env = {
                    **os.environ,
                    "INDRALOOM_HOME": str(home),
                    "INDRALOOM_REVIEW_SIGNING_KEY": "p002-review-secret",
                }

                from tests.fixtures_v231 import make_stage_artifact

                # Make the implementation change once up front so all downstream stages stay fresh
                (repo / "app.py").write_text(
                    "def add(a: int, b: int) -> int:\n    return a + b + 0\n", encoding="utf-8"
                )
                store = ExternalArtifactStore(repo)
                live = load_task(repo, tid)
                stages = live["route"]["stages"]
                by_id = {s["id"]: s for s in stages}
                while True:
                    ready = get_task_readiness(repo, tid)["ready"]
                    if not ready:
                        break
                    sid = ready[0]
                    st = by_id[sid]
                    step = st.get("step")
                    if step in ("verify", "readiness"):
                        _cli(repo, ["verify", "--task-id", tid], env=env, check=True)
                        ver_ref = load_task(repo, tid)["last_verification"]["report_ref"]
                        _cli(
                            repo,
                            [
                                "workflow",
                                "complete",
                                st["workflow"],
                                "--task-id",
                                tid,
                                "--step",
                                sid,
                                "--artifact",
                                ver_ref,
                                "--actor",
                                "alice",
                            ],
                            env=env,
                            check=True,
                        )
                    elif step == "review":
                        rev_ref = store.put(
                            task_id=tid,
                            kind="artifact",
                            name="code_review.json",
                            data=json.dumps({"stage": sid, "stage_role": "code_review", "findings": []}),
                        )["ref"]
                        rc_sign, signed_tok, _ = _cli(
                            repo,
                            [
                                "review",
                                "sign",
                                "--task-id",
                                tid,
                                "--stage",
                                sid,
                                "--artifact",
                                rev_ref,
                                "--reviewer",
                                "bob",
                                "--authority",
                                "maintainer",
                            ],
                            env=env,
                            check=True,
                        )
                        self.assertEqual(rc_sign, 0)
                        tok_p = Path(td) / "tok.json"
                        tok_p.write_text(json.dumps(signed_tok), encoding="utf-8")
                        tampered_ref = store.put(
                            task_id=tid,
                            kind="artifact",
                            name="tampered.json",
                            data=json.dumps(
                                {"stage": sid, "stage_role": "code_review", "findings": ["extra"], "extra": 1}
                            ),
                        )["ref"]
                        rc_bad, _, _ = _cli(
                            repo,
                            [
                                "workflow",
                                "complete",
                                st["workflow"],
                                "--task-id",
                                tid,
                                "--step",
                                sid,
                                "--artifact",
                                tampered_ref,
                                "--review-approval",
                                str(tok_p),
                                "--actor",
                                "alice",
                            ],
                            env=env,
                            check=False,
                        )
                        self.assertNotEqual(rc_bad, 0)
                        _cli(
                            repo,
                            [
                                "workflow",
                                "complete",
                                st["workflow"],
                                "--task-id",
                                tid,
                                "--step",
                                sid,
                                "--artifact",
                                rev_ref,
                                "--review-approval",
                                str(tok_p),
                                "--actor",
                                "alice",
                                *(["--approve"] if st.get("approval") else []),
                            ],
                            env=env,
                            check=True,
                        )
                    else:
                        art_r, rev_id, actor_s = make_stage_artifact(
                            repo,
                            load_task(repo, tid),
                            st,
                            store,
                            actor="alice",
                            reviewer="bob",
                            tag=sid.replace(":", "-"),
                            no_change=True,
                        )
                        submit_checkpoint(
                            repo,
                            tid,
                            stage=sid,
                            artifact=art_r,
                            actor=actor_s,
                            approve=bool(st.get("approval")),
                            review_identity=rev_id,
                        )

                fresh = check_checkpoints_freshness(repo, tid)
                self.assertEqual(fresh["stale_checkpoints"], {})
                rc_fin, fin_out, _ = _cli(repo, ["task", "finish", tid], env=env, check=True)
                self.assertEqual(rc_fin, 0)
                self.assertEqual(fin_out["completion"], "granted")
                receipt_ref = fin_out["receipt_ref"]
                self.assertEqual(audit_completion_receipt(repo, receipt_ref)["status"], "pass")

                # Modify app.py after verification/completion -> audit & freshness fail closed
                (repo / "app.py").write_text(
                    "def add(a: int, b: int) -> int:\n    return a - b\n", encoding="utf-8"
                )
                with self.assertRaises(ValueError):
                    audit_completion_receipt(repo, receipt_ref)
                self.assertTrue(check_checkpoints_freshness(repo, tid)["stale_checkpoints"])
            finally:
                self._restore(saved)

    def test_no_change_implementation_cli_e2e_trusted_approval_required_and_passes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo, home, task, saved = self._init_review_task(Path(td), with_unit_check=True)
            try:
                tid = task["task_id"]
                env = {
                    **os.environ,
                    "INDRALOOM_HOME": str(home),
                    "INDRALOOM_REVIEW_SIGNING_KEY": "p002-review-secret",
                }

                from tests.fixtures_v231 import make_stage_artifact

                store = ExternalArtifactStore(repo)
                live = load_task(repo, tid)
                impl_st = next(s for s in live["route"]["stages"] if s.get("step") == "implement")
                while True:
                    ready = get_task_readiness(repo, tid)["ready"]
                    if not ready or impl_st["id"] in ready:
                        break
                    sid = ready[0]
                    st_spec = next(s for s in live["route"]["stages"] if s["id"] == sid)
                    art_r, rev_id, actor_s = make_stage_artifact(
                        repo,
                        load_task(repo, tid),
                        st_spec,
                        store,
                        actor="alice",
                        reviewer="bob",
                        tag=sid.replace(":", "-"),
                        no_change=True,
                    )
                    submit_checkpoint(
                        repo,
                        tid,
                        stage=sid,
                        artifact=art_r,
                        actor=actor_s,
                        approve=bool(st_spec.get("approval")),
                        review_identity=rev_id,
                    )

                nc_spoof_ref = store.put(
                    task_id=tid,
                    kind="artifact",
                    name="no_change_spoof.json",
                    data=json.dumps(
                        {
                            "no_change_rationale": "Existing add implementation already satisfies the fee specification safely.",
                            "independent_review": {"author": "other-person", "reviewer": "alice"},
                        }
                    ),
                )["ref"]
                # Without trusted review approval, CLI workflow complete MUST fail
                rc_bad, _, _ = _cli(
                    repo,
                    [
                        "workflow",
                        "complete",
                        impl_st["workflow"],
                        "--task-id",
                        tid,
                        "--step",
                        impl_st["id"],
                        "--artifact",
                        nc_spoof_ref,
                        "--actor",
                        "alice",
                    ],
                    env=env,
                    check=False,
                )
                self.assertNotEqual(rc_bad, 0)

                # Honest no_change artifact signed by independent reviewer bob passes via CLI
                nc_honest_ref = store.put(
                    task_id=tid,
                    kind="artifact",
                    name="no_change_honest.json",
                    data=json.dumps(
                        {
                            "no_change_rationale": "Existing add implementation already satisfies the fee specification safely.",
                        }
                    ),
                )["ref"]
                _, signed_nc, _ = _cli(
                    repo,
                    [
                        "review",
                        "sign",
                        "--task-id",
                        tid,
                        "--stage",
                        impl_st["id"],
                        "--artifact",
                        nc_honest_ref,
                        "--reviewer",
                        "bob",
                        "--authority",
                        "maintainer",
                    ],
                    env=env,
                    check=True,
                )
                tok_nc_p = Path(td) / "tok_nc.json"
                tok_nc_p.write_text(json.dumps(signed_nc), encoding="utf-8")
                rc_ok, out_ok, _ = _cli(
                    repo,
                    [
                        "workflow",
                        "complete",
                        impl_st["workflow"],
                        "--task-id",
                        tid,
                        "--step",
                        impl_st["id"],
                        "--artifact",
                        nc_honest_ref,
                        "--review-approval",
                        str(tok_nc_p),
                        "--actor",
                        "alice",
                    ],
                    env=env,
                    check=True,
                )
                self.assertEqual(rc_ok, 0)
                self.assertTrue(out_ok)
                self.assertIn(impl_st["id"], load_task(repo, tid)["stage_states"])
            finally:
                self._restore(saved)


class P101RepairCoordinatorTests(unittest.TestCase):
    """Mandatory regression & pure-CLI E2E journeys for P1-01 (H07)."""

    def _setup_broken_repo(
        self, tmp: Path, *, with_unbound_obligation: bool = False
    ) -> tuple[Path, Path, dict[str, str]]:
        repo = make_blank_repo(tmp, "repo")
        home = tmp / "home"
        home.mkdir(parents=True, exist_ok=True)
        prev_home = os.environ.get("INDRALOOM_HOME")
        os.environ["INDRALOOM_HOME"] = str(home)
        (repo / "tests").mkdir(exist_ok=True)
        (repo / "app.py").write_text("def calc(x: int) -> int:\n    return x - 1\n", encoding="utf-8")
        (repo / "tests" / "test_calc.py").write_text(
            'import unittest\nfrom app import calc\n\nclass T(unittest.TestCase):\n    def test_calc(self):\n        self.assertTrue(calc(2) == 3, "calc contract violated")\n',
            encoding="utf-8",
        )
        toml_body = (
            'version = 1\n\n[[checks]]\nid = "unit"\nkind = "command"\n'
            f"argv = {json.dumps([sys.executable, '-m', 'unittest', 'discover', '-s', 'tests'])}\n"
        )
        if with_unbound_obligation:
            (repo / "assurance").mkdir(exist_ok=True)
            (repo / "assurance" / "manifest.json").write_text(
                json.dumps(
                    {
                        "schema": "indraloom.assurance.manifest/v2",
                        "invariants": [
                            {
                                "id": "INV-LEDGER",
                                "category": "safety",
                                "severity": "critical",
                                "scope": "ledger.py",
                                "predicate": "requests.post bounded",
                                "owner": "maintainer",
                                "derived_from": "spec",
                                "harm": "unbounded network mutation",
                            }
                        ],
                        "obligations": [
                            {
                                "id": "OBL-UNIT",
                                "invariant_id": "INV-LEDGER",
                                "severity": "critical",
                                "checks": ["unit"],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            toml_body = (
                'version = 2\n\n[assurance]\nmanifest = "assurance/manifest.json"\nmode = "enforce"\n\n'
                '[[checks]]\nid = "unit"\nkind = "command"\n'
                f"argv = {json.dumps([sys.executable, '-m', 'unittest', 'discover', '-s', 'tests'])}\n"
            )
            (repo / "ledger.py").write_text(
                "import requests\n\ndef pay(url: str) -> None:\n    requests.post(url)\n", encoding="utf-8"
            )
        (repo / "indraloom.toml").write_text(toml_body, encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "broken initial"], cwd=repo, check=True, capture_output=True)
        return repo, home, {"prev_home": prev_home or ""}

    def _restore_env(self, saved: dict[str, str]) -> None:
        if saved["prev_home"]:
            os.environ["INDRALOOM_HOME"] = saved["prev_home"]
        else:
            os.environ.pop("INDRALOOM_HOME", None)

    def test_repair_work_items_readonly_queries_no_progress_and_budgets(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo, home, saved = self._setup_broken_repo(Path(td))
            env = {**os.environ, "INDRALOOM_HOME": str(home)}
            try:
                rc, started, _ = _cli(
                    repo, ["task", "start", "--intent", "Fix calc unit bug"], env=env, check=True
                )
                self.assertEqual(rc, 0)
                tid = started["task_id"]

                # Initial failure creates enriched repair work item
                rc_v, rep1, _ = _cli(repo, ["verify", "--task-id", tid], env=env, check=False)
                self.assertEqual(rc_v, 1)
                self.assertEqual(rep1["repair"]["action"], "repair_work_items_created")
                items = rep1["repair"]["work_items"]
                fail_wi = next(i for i in items if i["failure_fingerprint"])
                for field in (
                    "failure_classification",
                    "failure_fingerprint",
                    "evidence",
                    "stage",
                    "next_action",
                    "required_permissions",
                    "exit_criteria",
                    "budget",
                    "targeted_command",
                ):
                    self.assertIn(field, fail_wi)

                # Read-only commands MUST NOT mutate state or consume retry budget
                before_rev = load_task(repo, tid)["revision"]
                for ro_args in (
                    ["task", "status", tid],
                    ["task", "next", tid],
                    ["task", "repair", tid, "--list"],
                ):
                    rc_ro, _, _ = _cli(repo, ro_args, env=env, check=True)
                    self.assertEqual(rc_ro, 0)
                after_task = load_task(repo, tid)
                self.assertEqual(after_task["revision"], before_rev)
                self.assertEqual(after_task["repair_budget_state"]["total_attempts"], 0)

                # Start repair attempt #1 via CLI (--cost 1.5, --max-attempts-per-fp 2, --max-cost 3.0)
                rc_r1, r1, _ = _cli(
                    repo,
                    [
                        "task",
                        "repair",
                        tid,
                        "--work-item",
                        fail_wi["work_item_id"],
                        "--cost",
                        "1.5",
                        "--max-attempts-per-fp",
                        "2",
                        "--max-cost",
                        "3.0",
                        "--actor",
                        "agent-1",
                    ],
                    env=env,
                    check=True,
                )
                self.assertEqual(rc_r1, 0)
                self.assertTrue(r1["allowed"])
                self.assertEqual(r1["budget"]["fingerprint_attempts"], 1)
                self.assertEqual(r1["budget"]["remaining_fingerprint_attempts"], 1)

                # Concurrent agent-2 racing for same work_item gets lease conflict WITHOUT draining budget
                rc_conc, r_conc, _ = _cli(
                    repo,
                    ["task", "repair", tid, "--work-item", fail_wi["work_item_id"], "--actor", "agent-2"],
                    env=env,
                    check=False,
                )
                self.assertNotEqual(rc_conc, 0)
                self.assertEqual(r_conc["blocked_reason"], "repair_work_item_locked")
                self.assertEqual(load_task(repo, tid)["repair_budget_state"]["total_attempts"], 1)

                # Close attempt 1 without changing source -> identical retry detected on next attempt
                _cli(
                    repo,
                    [
                        "task",
                        "repair",
                        tid,
                        "--work-item",
                        fail_wi["work_item_id"],
                        "--complete",
                        "--actor",
                        "agent-1",
                    ],
                    env=env,
                    check=True,
                )
                rc_noprog, r_np, _ = _cli(
                    repo,
                    [
                        "task",
                        "repair",
                        tid,
                        "--work-item",
                        fail_wi["work_item_id"],
                        "--max-attempts-per-fp",
                        "2",
                        "--actor",
                        "agent-1",
                    ],
                    env=env,
                    check=False,
                )
                self.assertNotEqual(rc_noprog, 0)
                self.assertEqual(r_np["blocked_reason"], "no_progress_identical_retry")
                self.assertEqual(r_np["budget"]["fingerprint_attempts"], 2)  # AT threshold 2/2

                # Verify valid environment change unblocks identical retry (with fresh max-attempts headroom)
                fp_e = "envfp987654321"
                e1 = compute_env_digest(
                    effective_interpreter="python3.12",
                    runtime_versions={"python": "3.12"},
                    sanitized_command=["pytest"],
                )
                e2 = compute_env_digest(
                    effective_interpreter="python3.13",
                    runtime_versions={"python": "3.13"},
                    sanitized_command=["pytest"],
                )
                t_env = start_task(repo, intent="Env repair check", task_id="env-unblock-task")
                a_e1 = attempt_repair_step(
                    repo,
                    t_env["task_id"],
                    failure_fingerprint=fp_e,
                    retry_key=compute_retry_key(fingerprint=fp_e, input_digest="same-src", env_digest=e1),
                    error_kind="environment_setup_error",
                )
                self.assertTrue(a_e1["allowed"])
                a_e2 = attempt_repair_step(
                    repo,
                    t_env["task_id"],
                    failure_fingerprint=fp_e,
                    retry_key=compute_retry_key(fingerprint=fp_e, input_digest="same-src", env_digest=e2),
                    error_kind="environment_setup_error",
                )
                self.assertTrue(a_e2["allowed"])
            finally:
                self._restore_env(saved)

    def test_concurrent_threads_crash_resume_and_time_cost_budgets(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo, _home, saved = self._setup_broken_repo(Path(td))
            try:
                task = start_task(repo, intent="Bugfix with budget guards")
                tid = task["task_id"]
                fp = "deadbeef12345678"
                env_d = compute_env_digest(
                    effective_interpreter="python3",
                    runtime_versions={"python": "3.13"},
                    sanitized_command=["pytest"],
                )
                t0 = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)

                # Threaded contention on start_repair_attempt for same work_item_id
                from indraloom.core import run as core_run

                core_run(repo, base="HEAD", task_id=tid, task=task["intent"])
                items = build_repair_work_items(repo, tid)
                wi_id = next(i["work_item_id"] for i in items if i["failure_fingerprint"])
                results: list[dict] = []
                lock = threading.Lock()

                def _worker(name: str) -> None:
                    res = start_repair_attempt(repo, tid, work_item_id=wi_id, actor=name, now_utc=t0)
                    with lock:
                        results.append(res)

                th1 = threading.Thread(target=_worker, args=("agent-A",))
                th2 = threading.Thread(target=_worker, args=("agent-B",))
                th1.start()
                th2.start()
                th1.join()
                th2.join()
                self.assertEqual(sum(1 for r in results if r["allowed"]), 1)
                self.assertEqual(
                    sum(1 for r in results if r.get("blocked_reason") == "repair_work_item_locked"), 1
                )
                self.assertEqual(load_task(repo, tid)["repair_budget_state"]["total_attempts"], 1)

                # Wall-clock rollback + tampered snapshot.json + session restart cannot reset elapsed/cost/count
                snap_file = Path(os.environ["INDRALOOM_HOME"]) / "repos"
                for p in snap_file.rglob("snapshot.json"):
                    tampered = json.loads(p.read_text(encoding="utf-8"))
                    tampered["repair_attempts"] = {}
                    tampered["repair_history"] = []
                    tampered["repair_budget_state"] = {"total_attempts": 0}
                    p.write_text(json.dumps(tampered), encoding="utf-8")

                t_future = t0 + timedelta(seconds=25)
                r_cost = attempt_repair_step(
                    repo,
                    tid,
                    failure_fingerprint=fp,
                    retry_key=compute_retry_key(fingerprint=fp, input_digest="s1", env_digest=env_d),
                    error_kind="failed_check",
                    cost=2.0,
                    max_cost=5.0,
                    max_seconds=30.0,
                    now_utc=t_future,
                )
                self.assertTrue(r_cost["allowed"])

                # Attempt with rolled-back timestamp (earlier than t_future) still sees monotonic 25s elapsed
                r_rollback = evaluate_retry_budget(
                    load_task(repo, tid),
                    failure_fingerprint=fp,
                    retry_key=compute_retry_key(fingerprint=fp, input_digest="s2", env_digest=env_d),
                    error_kind="failed_check",
                    max_seconds=20.0,
                    now_utc=t0,
                )
                self.assertFalse(r_rollback["allowed"])
                self.assertTrue(r_rollback["escalated"])
                self.assertEqual(r_rollback["blocked_reason"], "repair_time_budget_exceeded")

                # Cost budget exceeded -> escalated
                r_over_cost = evaluate_retry_budget(
                    load_task(repo, tid),
                    failure_fingerprint=fp,
                    retry_key=compute_retry_key(fingerprint=fp, input_digest="s2", env_digest=env_d),
                    error_kind="failed_check",
                    pending_cost=4.0,
                    max_cost=5.0,
                    now_utc=t_future,
                )
                self.assertFalse(r_over_cost["allowed"])
                self.assertTrue(r_over_cost["escalated"])
                self.assertEqual(r_over_cost["blocked_reason"], "repair_cost_budget_exceeded")
            finally:
                self._restore_env(saved)

    def test_env_failure_fixed_still_blocked_by_unbound_obligation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo, home, saved = self._setup_broken_repo(Path(td), with_unbound_obligation=True)
            env = {**os.environ, "INDRALOOM_HOME": str(home)}
            try:
                _, st, _ = _cli(
                    repo, ["task", "start", "--intent", "Fix calc with ledger post"], env=env, check=True
                )
                tid = st["task_id"]
                _cli(repo, ["verify", "--task-id", tid], env=env, check=False)
                _cli(repo, ["task", "repair", tid], env=env, check=True)
                # Fix app.py so all unit tests pass, yet ledger.py still has requests.post -> unbound obligation!
                (repo / "app.py").write_text("def calc(x: int) -> int:\n    return x + 1\n", encoding="utf-8")
                _cli(repo, ["verify", "--task-id", tid], env=env, check=False)
                rc_fin, fin, _ = _cli(repo, ["task", "finish", tid], env=env, check=False)
                self.assertNotEqual(rc_fin, 0)
                self.assertNotEqual(fin["completion"], "granted")
                self.assertIsNone(fin.get("receipt_ref"))
            finally:
                self._restore_env(saved)

    def test_e2e_cli_positive_journey_fail_repair_reverify_pass_completion(self) -> None:
        """Pure-CLI E2E: FAIL -> REPAIR -> REVERIFY -> PASS -> COMPLETION."""
        with tempfile.TemporaryDirectory() as td:
            repo, home, saved = self._setup_broken_repo(Path(td))
            env = {**os.environ, "INDRALOOM_HOME": str(home)}
            try:
                # 1. Start task
                rc, started, _ = _cli(
                    repo, ["task", "start", "--intent", "Fix calc off-by-two defect"], env=env, check=True
                )
                self.assertEqual(rc, 0)
                tid = started["task_id"]

                # 2. Initial FAIL
                rc_f1, rep_f1, _ = _cli(repo, ["verify", "--task-id", tid], env=env, check=False)
                self.assertEqual(rc_f1, 1)
                self.assertEqual(rep_f1["decision"]["status"], "fail")

                # 3. Inspect repair backlog + task next
                _, ro_list, _ = _cli(repo, ["task", "repair", tid, "--list"], env=env, check=True)
                self.assertTrue(ro_list["work_items"])
                wid = next(w["work_item_id"] for w in ro_list["work_items"] if w["failure_fingerprint"])

                # 4. Acquire repair attempt via CLI
                rc_rep, rep_step, _ = _cli(
                    repo, ["task", "repair", tid, "--work-item", wid], env=env, check=True
                )
                self.assertEqual(rc_rep, 0)
                self.assertTrue(rep_step["allowed"])

                # 5. Fix product code
                (repo / "app.py").write_text("def calc(x: int) -> int:\n    return x + 1\n", encoding="utf-8")

                # 6. REVERIFY -> PASS
                rc_p, rep_p, _ = _cli(repo, ["verify", "--task-id", tid], env=env, check=True)
                self.assertEqual(rc_p, 0)
                self.assertEqual(rep_p["decision"]["status"], "pass")
                self.assertEqual(rep_p["repair"]["action"], "attempt_resolved")
                ver_ref = rep_p["report_ref"]

                # Complete all required bugfix workflow stages in dependency order via pure CLI
                store = ExternalArtifactStore(repo)
                live = load_task(repo, tid)
                by_id = {s["id"]: s for s in live["route"]["stages"]}
                while True:
                    _, nxt, _ = _cli(repo, ["task", "next", tid], env=env, check=True)
                    ready = list(nxt.get("ready") or [])
                    if not ready:
                        break
                    sid = ready[0]
                    st = by_id[sid]
                    step = st.get("step")
                    if step in ("verify", "readiness"):
                        art_arg = ver_ref
                    elif step == "reproduce":
                        art_arg = store.put(
                            task_id=tid,
                            kind="artifact",
                            name="reproduce.json",
                            data=json.dumps(
                                {
                                    "stage": sid,
                                    "summary": "Reproduced off-by-one bug in calc",
                                    "sources": ["app.py", "tests/test_calc.py"],
                                    "acceptance_criteria": ["calc(2) == 3 passes"],
                                    "evidence_refs": [rep_f1["report_ref"]],
                                }
                            ),
                        )["ref"]
                    else:
                        art_arg = store.put(
                            task_id=tid,
                            kind="artifact",
                            name=f"{sid.replace(':', '_')}.json",
                            data=json.dumps(
                                {
                                    "stage": sid,
                                    "summary": "Fixed off-by-one calculation in calc",
                                    "modified_files": ["app.py"],
                                }
                            ),
                        )["ref"]
                    _cli(
                        repo,
                        [
                            "workflow",
                            "complete",
                            st["workflow"],
                            "--task-id",
                            tid,
                            "--step",
                            sid,
                            "--artifact",
                            art_arg,
                        ],
                        env=env,
                        check=True,
                    )

                # 7. COMPLETION
                rc_fin, fin, _ = _cli(repo, ["task", "finish", tid], env=env, check=True)
                self.assertEqual(rc_fin, 0)
                self.assertEqual(fin["completion"], "granted")
                self.assertTrue(fin.get("receipt_ref"))
                self.assertEqual(load_task(repo, tid)["status"], "completed")
            finally:
                self._restore_env(saved)

    def test_e2e_cli_negative_journey_budget_exhausted_escalation_blocked(self) -> None:
        """Pure-CLI E2E: FAIL -> REPEATED FAILURE -> BUDGET EXHAUSTED -> ESCALATION -> COMPLETION BLOCKED."""
        with tempfile.TemporaryDirectory() as td:
            repo, home, saved = self._setup_broken_repo(Path(td))
            env = {**os.environ, "INDRALOOM_HOME": str(home)}
            try:
                _, started, _ = _cli(
                    repo,
                    ["task", "start", "--intent", "Fix calc defect under strict budget"],
                    env=env,
                    check=True,
                )
                tid = started["task_id"]

                # 1. Initial FAIL (0/2 used)
                rc1, _, _ = _cli(repo, ["verify", "--task-id", tid], env=env, check=False)
                self.assertEqual(rc1, 1)

                # 2. Repair attempt #1 (1/2) + bad edit + failed verify
                rc_r1, r1, _ = _cli(
                    repo, ["task", "repair", tid, "--max-attempts-per-fp", "2"], env=env, check=True
                )
                self.assertEqual(rc_r1, 0)
                self.assertEqual(r1["budget"]["remaining_fingerprint_attempts"], 1)
                (repo / "app.py").write_text("def calc(x: int) -> int:\n    return x - 2\n", encoding="utf-8")
                rc2, rep2, _ = _cli(repo, ["verify", "--task-id", tid], env=env, check=False)
                self.assertEqual(rc2, 1)
                self.assertEqual(rep2["repair"]["action"], "attempt_failed")

                # 3. Repair attempt #2 (2/2, AT threshold) + bad edit + failed verify -> ESCALATES!
                rc_r2, r2, _ = _cli(
                    repo, ["task", "repair", tid, "--max-attempts-per-fp", "2"], env=env, check=True
                )
                self.assertEqual(rc_r2, 0)
                self.assertEqual(r2["budget"]["remaining_fingerprint_attempts"], 0)
                (repo / "app.py").write_text("def calc(x: int) -> int:\n    return x - 3\n", encoding="utf-8")
                rc3, rep3, _ = _cli(repo, ["verify", "--task-id", tid], env=env, check=False)
                self.assertEqual(rc3, 1)
                self.assertEqual(rep3["repair"]["action"], "escalated")
                self.assertTrue(rep3["repair"]["escalated"])
                self.assertEqual(rep3["repair"]["task_status"], "blocked")

                # 4. Further repair calls stay blocked/escalated
                rc_r3, r3, _ = _cli(
                    repo, ["task", "repair", tid, "--max-attempts-per-fp", "2"], env=env, check=False
                )
                self.assertNotEqual(rc_r3, 0)
                self.assertTrue(r3["escalated"])
                self.assertEqual(r3["task_status"], "blocked")

                # 4b. A further failed verify MUST keep task in blocked/escalated (not reset to repair_required)
                (repo / "app.py").write_text("def calc(x: int) -> int:\n    return x - 4\n", encoding="utf-8")
                _cli(repo, ["verify", "--task-id", tid], env=env, check=False)
                self.assertEqual(load_task(repo, tid)["status"], "blocked")

                # 5. Even if someone later edits code to pass verify, escalated task stays blocked & finish refuses receipt!
                (repo / "app.py").write_text("def calc(x: int) -> int:\n    return x + 1\n", encoding="utf-8")
                _cli(repo, ["verify", "--task-id", tid], env=env, check=False)
                self.assertEqual(load_task(repo, tid)["status"], "blocked")
                rc_fin, fin, _ = _cli(repo, ["task", "finish", tid], env=env, check=False)
                self.assertNotEqual(rc_fin, 0)
                self.assertNotEqual(fin["completion"], "granted")
                self.assertIsNone(fin.get("receipt_ref"))
                self.assertIn("task_status_blocked", fin["reasons"])
            finally:
                self._restore_env(saved)


if __name__ == "__main__":
    unittest.main()
