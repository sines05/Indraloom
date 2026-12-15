"""W4-B compatibility tests for v2.2/v2.3 -> v2.3.1 migration and digest-verified rollback."""

from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest

from indraloom.completion import audit_completion_receipt
from indraloom.contracts import canon_digest
from indraloom.governance import sign_record_payload
from indraloom.installer import apply_integration, preview_integration, uninstall_integration
from indraloom.migration import MIGRATION_SCHEMA, run_migration
from indraloom.storage import (
    ExternalArtifactStore,
    active_enforcement_mode,
    locked_dir,
    set_external_enforcement,
    worktree_storage_root,
    write_external_config,
)
from indraloom.tasks import _task_dir, start_task

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from tests.fixtures_v231 import make_v1_v2_green_repo  # noqa: E402


def _tree_sha256_map(base: Path) -> dict[str, str]:
    if not base.exists():
        return {}
    out: dict[str, str] = {}
    for p in sorted(base.rglob("*")):
        if p.is_file() and p.name != ".lock":
            out[p.relative_to(base).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


class MigrationV231CompatTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="indraloom-mig-v231-")
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.prev_home = os.environ.get("INDRALOOM_HOME")
        os.environ["INDRALOOM_HOME"] = str(self.base / "indraloom-home")
        self.addCleanup(self._restore_home)

    def _restore_home(self) -> None:
        if self.prev_home is None:
            os.environ.pop("INDRALOOM_HOME", None)
        else:
            os.environ["INDRALOOM_HOME"] = self.prev_home

    def _init_repo_with_state(self, name: str = "mig-repo", *, v2: bool = False) -> Path:
        repo = make_v1_v2_green_repo(self.base, name, v2=v2)
        set_external_enforcement(repo, "local-enforce")
        # Write legacy pre-migration policy.json without migrated_to marker
        ext_root = worktree_storage_root(repo, create=True)
        (ext_root / "config" / "policy.json").write_text(
            json.dumps({"enforcement": "local-enforce"}) + "\n",
            encoding="utf-8",
        )
        # Create valid task + store + attestation state
        task = start_task(repo, intent="Fix fee bug in app.py", actor="alice")
        store = ExternalArtifactStore(repo)
        store.put(task_id=task["task_id"], kind="artifact", name="note.txt", data="evidence note\n")
        att_dir = ext_root / "attestations"
        att_dir.mkdir(parents=True, exist_ok=True)
        (att_dir / "hist_signed.json").write_text(
            json.dumps(
                {
                    "schema": "indraloom.attestation/v1",
                    "issuer": "ci-signer",
                    "provenance": {"builder": "github-actions"},
                    "signature": {"alg": "hmac-sha256", "sig": "abcd1234"},
                }
            )
            + "\n",
            encoding="utf-8",
        )
        return repo

    def test_dry_run_manifest_generation_without_mutating_state(self) -> None:
        repo = self._init_repo_with_state("dry-run")
        ext_root = worktree_storage_root(repo, create=False)
        leg_dir = repo / ".indraloom" / "runs" / "r1"
        leg_dir.mkdir(parents=True, exist_ok=True)
        (leg_dir / "report.json").write_text('{"status": "pass"}\n', encoding="utf-8")

        ext_before = _tree_sha256_map(ext_root)
        leg_before = _tree_sha256_map(repo / ".indraloom")

        res = run_migration(repo, dry_run=True)
        self.assertEqual(res["schema"], MIGRATION_SCHEMA)
        self.assertEqual(res["status"], "dry_run")
        self.assertTrue(res["enforcement_preserved"])
        self.assertEqual(res["enforcement_before"]["mode"], "local-enforce")
        self.assertIsNone(res["manifest_path"])
        self.assertFalse((ext_root / "migration").exists())
        self.assertEqual(_tree_sha256_map(ext_root), ext_before)
        self.assertEqual(_tree_sha256_map(repo / ".indraloom"), leg_before)

        inv_paths = {
            (row["location"], row["rel_path"]): row["sha256"] for row in res["manifest"]["before_inventory"]
        }
        self.assertEqual(inv_paths[("external", "config/policy.json")], ext_before["config/policy.json"])
        self.assertEqual(
            inv_paths[("legacy_indraloom", "runs/r1/report.json")], leg_before["runs/r1/report.json"]
        )

        # Dry-run with explicit --out writes manifest to out only, without mutating runtime state
        dry_out = self.base / "dry_manifest.json"
        res_out = run_migration(repo, dry_run=True, out=dry_out)
        self.assertTrue(dry_out.is_file())
        self.assertEqual(res_out["manifest_path"], str(dry_out))
        self.assertFalse((ext_root / "migration").exists())
        self.assertEqual(_tree_sha256_map(ext_root), ext_before)
        self.assertEqual(_tree_sha256_map(repo / ".indraloom"), leg_before)

    def test_legacy_v23_records_flagged_revalidate_required_and_never_promoted(self) -> None:
        repo = self._init_repo_with_state("legacy-flags")
        ext_root = worktree_storage_root(repo, create=True)

        # 1. Legacy .indraloom task missing events.jsonl / provenance + attestation missing provenance
        leg_task_dir = repo / ".indraloom" / "tasks" / "task-legacy-noprov"
        leg_task_dir.mkdir(parents=True, exist_ok=True)
        leg_snap_bytes = (
            json.dumps(
                {
                    "schema": "indraloom.task/v1",
                    "task_id": "task-legacy-noprov",
                    "status": "completed",
                    "provenance": None,
                }
            )
            + "\n"
        ).encode("utf-8")
        (leg_task_dir / "snapshot.json").write_bytes(leg_snap_bytes)

        leg_att_dir = repo / ".indraloom" / "attestations"
        leg_att_dir.mkdir(parents=True, exist_ok=True)
        leg_att_bytes = (
            json.dumps({"schema": "indraloom.attestation/v1", "status": "approved"}) + "\n"
        ).encode("utf-8")
        (leg_att_dir / "unsigned_legacy.json").write_bytes(leg_att_bytes)

        # 2. Task with conflicting review_policy (independent=True vs independent_required=False)
        t_conflict = start_task(repo, intent="Refactor app.py helper", actor="alice")
        t_conf_dir = _task_dir(repo, t_conflict["task_id"], create=False)
        conf_snap = json.loads((t_conf_dir / "snapshot.json").read_text(encoding="utf-8"))
        conf_snap["route"]["review_policy"] = {
            "schema": "indraloom.review_policy/v1",
            "independent": True,
            "independent_required": False,
        }
        (t_conf_dir / "snapshot.json").write_text(json.dumps(conf_snap, indent=2) + "\n", encoding="utf-8")

        # 3. Release-scoped task holding a wrong-scope (patch_ready) + mismatched-digest receipt
        t_rel = start_task(
            repo, intent="Prepare release of app.py", deliverable="release_ready", actor="alice"
        )
        t_rel_dir = _task_dir(repo, t_rel["task_id"], create=False)
        rcpt_dir = t_rel_dir / "receipts"
        rcpt_dir.mkdir(parents=True, exist_ok=True)
        wrong_body = {
            "schema": "indraloom.completion_receipt/v1",
            "receipt_id": "rcpt-legacy-wrongscope",
            "task_id": t_rel["task_id"],
            "repo_id": t_rel["repo_id"],
            "worktree_id": t_rel["worktree_id"],
            "attempt": 1,
            "workflow_revision": 1,
            "policy_digest": "0" * 64,
            "context_digest": t_rel["context_digest"],
            "subject_digest": "f" * 64,
            "stage_digests": {},
            "evidence_digests": {},
            "decision_refs": [],
            "technical_verdict": "pass",
            "workflow_status": "completed",
            "completion": "granted",
            "release_authorization": "not_requested",
            "scope": "patch_ready",
            "issued_at": "2026-01-01T00:00:00Z",
            "issuer": "legacy-v23",
            "validity": "valid",
        }
        wrong_rcpt = {
            **wrong_body,
            "receipt_digest": canon_digest("indraloom.completion_receipt/v1", wrong_body),
        }
        wrong_rcpt_bytes = (json.dumps(wrong_rcpt, indent=2) + "\n").encode("utf-8")
        wrong_rcpt_path = rcpt_dir / "rcpt-legacy-wrongscope.json"
        wrong_rcpt_path.write_bytes(wrong_rcpt_bytes)

        res = run_migration(repo)
        self.assertEqual(res["status"], "migrated")
        self.assertTrue(res["enforcement_preserved"])

        items = res["revalidate_required_items"]
        self.assertTrue(items)
        for item in items:
            self.assertEqual(item["status"], "revalidate_required")
            self.assertFalse(item["promoted_to_approval"])

        by_id = {item["id"]: item for item in items}
        self.assertIn("task-legacy-noprov", by_id)
        self.assertTrue(any("missing_provenance" in r for r in by_id["task-legacy-noprov"]["reasons"]))

        self.assertIn("unsigned_legacy", by_id)
        self.assertTrue(any("missing_provenance" in r for r in by_id["unsigned_legacy"]["reasons"]))

        self.assertIn(t_conflict["task_id"], by_id)
        self.assertTrue(
            any("schema_conflict:review_policy" in r for r in by_id[t_conflict["task_id"]]["reasons"])
        )

        self.assertIn("rcpt-legacy-wrongscope", by_id)
        rcpt_reasons = by_id["rcpt-legacy-wrongscope"]["reasons"]
        self.assertTrue(any("scope_mismatch" in r for r in rcpt_reasons), rcpt_reasons)
        self.assertIn("subject_digest_mismatch", rcpt_reasons)
        self.assertIn("policy_digest_mismatch", rcpt_reasons)
        self.assertTrue(any("binding_digest" in r for r in rcpt_reasons), rcpt_reasons)

        # Signed/historical artifacts and legacy records were NEVER rewritten or deleted
        self.assertEqual((leg_task_dir / "snapshot.json").read_bytes(), leg_snap_bytes)
        self.assertEqual((leg_att_dir / "unsigned_legacy.json").read_bytes(), leg_att_bytes)
        self.assertEqual(wrong_rcpt_path.read_bytes(), wrong_rcpt_bytes)
        self.assertTrue((ext_root / "attestations" / "hist_signed.json").is_file())

        # Wrong-scope receipt was NOT promoted to a valid completion approval
        with self.assertRaises(ValueError):
            audit_completion_receipt(repo, str(wrong_rcpt_path), expected_task_id=t_rel["task_id"])

    def test_writer_lock_concurrent_safety_and_enforcement_preservation(self) -> None:
        # 1. Verify lock exclusion when migration lock is held
        repo = self._init_repo_with_state("lock-safe", v2=True)
        set_external_enforcement(repo, "team-enforce")
        ext_root = worktree_storage_root(repo, create=True)
        mig_lock_dir = ext_root / "migration"

        entered = threading.Event()
        release = threading.Event()
        holder_done = threading.Event()
        worker_res: dict[str, object] = {}

        def _hold_lock() -> None:
            with locked_dir(mig_lock_dir):
                entered.set()
                release.wait(timeout=5.0)
            holder_done.set()

        def _migrate_worker() -> None:
            worker_res["res"] = run_migration(repo)
            worker_res["finished_after_holder"] = holder_done.is_set()

        t_hold = threading.Thread(target=_hold_lock)
        t_hold.start()
        self.assertTrue(entered.wait(timeout=3.0))

        t_mig = threading.Thread(target=_migrate_worker)
        t_mig.start()
        time.sleep(0.15)
        self.assertNotIn("res", worker_res, "Migration bypassed migration locked_dir!")
        release.set()
        t_hold.join(timeout=5.0)
        t_mig.join(timeout=5.0)

        res = worker_res["res"]
        assert isinstance(res, dict)
        self.assertTrue(worker_res["finished_after_holder"])
        self.assertEqual(res["status"], "migrated")
        self.assertTrue(res["enforcement_preserved"])
        self.assertEqual(active_enforcement_mode(repo), "team-enforce")
        self.assertEqual(res["enforcement_after"]["mode"], "team-enforce")
        self.assertEqual(res["enforcement_after"]["v2_assurance_mode"], "enforce")

        # 2. Verify concurrent writers serialize cleanly
        results: list[dict] = []
        errors: list[Exception] = []

        def _concurrent_mig() -> None:
            try:
                results.append(run_migration(repo))
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        threads = [threading.Thread(target=_concurrent_mig) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10.0)
        self.assertEqual(errors, [])
        self.assertEqual(len(results), 4)
        self.assertTrue(all(r["status"] == "migrated" and r["enforcement_preserved"] for r in results))

        # 3. Verify external overlay attempting v2 enforce -> observe downgrade is blocked, never downgraded
        write_external_config(
            repo,
            'version = 2\n[assurance]\nmanifest = "assurance/manifest.json"\nmode = "observe"\n',
        )
        blocked = run_migration(repo)
        self.assertEqual(blocked["status"], "blocked")
        self.assertFalse(blocked["enforcement_preserved"])

    def test_digest_verified_rollback_tamper_downgrade_and_uninstall_preserves_evidence(self) -> None:
        repo = self._init_repo_with_state("rollback-drill")
        write_external_config(
            repo,
            'version = 1\n[[checks]]\nid = "unit"\nkind = "command"\n'
            f"argv = {json.dumps([sys.executable, '-m', 'unittest', 'test_app.py'])}\n",
        )
        ext_task = start_task(repo, intent="External evidence task", actor="alice")
        ExternalArtifactStore(repo).put(
            task_id=ext_task["task_id"], kind="artifact", name="ext_note.txt", data="external evidence\n"
        )
        ext_root = worktree_storage_root(repo, create=True)
        pol_path = ext_root / "config" / "policy.json"
        pre_pol_bytes = pol_path.read_bytes()
        pre_store = _tree_sha256_map(ext_root / "store")
        pre_tasks = _tree_sha256_map(ext_root / "state" / "tasks")
        pre_att = _tree_sha256_map(ext_root / "attestations")
        self.assertTrue(pre_store)
        self.assertTrue(pre_tasks)
        self.assertTrue(pre_att)

        manifest_out = self.base / "mig_manifest.json"
        res = run_migration(repo, out=manifest_out)
        self.assertEqual(res["status"], "migrated")
        self.assertTrue(manifest_out.is_file())
        self.assertTrue((ext_root / "migration" / "v2.3.1" / "state_snapshot.json").is_file())
        post_pol_bytes = pol_path.read_bytes()
        self.assertNotEqual(post_pol_bytes, pre_pol_bytes)

        # 1. Tampered rollback manifest is rejected
        tampered = copy.deepcopy(res["manifest"])
        tampered["from_version"] = "2.0"
        tampered_path = self.base / "tampered_manifest.json"
        tampered_path.write_text(json.dumps(tampered, indent=2) + "\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            run_migration(repo, rollback=tampered_path)
        self.assertEqual(pol_path.read_bytes(), post_pol_bytes)

        # 2. Tampered postimage on disk is rejected by digest verification
        pol_path.write_text('{"enforcement": "advisory"}\n', encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Postimage SHA-256 mismatch"):
            run_migration(repo, rollback=manifest_out)
        pol_path.write_bytes(post_pol_bytes)

        # 3. Silent enforcement downgrade during rollback is refused without signed override
        set_external_enforcement(repo, "team-enforce")
        with self.assertRaisesRegex(ValueError, "enforcement downgrade"):
            run_migration(repo, rollback=manifest_out)
        # Restore postimage policy.json back to local-enforce postimage
        pol_path.write_bytes(post_pol_bytes)

        # 4. Valid digest-verified rollback restores exact pre-migration bytes & preserves evidence
        rb = run_migration(repo, rollback=manifest_out)
        self.assertEqual(rb["status"], "rolled_back")
        self.assertTrue(rb["enforcement_preserved"])
        self.assertEqual(pol_path.read_bytes(), pre_pol_bytes)
        self.assertFalse((ext_root / "migration" / "v2.3.1" / "state_snapshot.json").exists())
        self.assertEqual(_tree_sha256_map(ext_root / "store"), pre_store)
        self.assertEqual(_tree_sha256_map(ext_root / "state" / "tasks"), pre_tasks)
        self.assertEqual(_tree_sha256_map(ext_root / "attestations"), pre_att)

        # 5. Uninstall integration NEVER deletes personal evidence state (store/, tasks/, attestations/)
        prev = preview_integration(repo, "claude-code", scope="local-files")
        applied = apply_integration(
            repo,
            "claude-code",
            scope="local-files",
            plan_digest=prev["plan_digest"],
            confirm_local_files=True,
        )
        un = uninstall_integration(repo, install_id=applied["install_id"], preview_only=False)
        self.assertTrue(un["evidence_preserved"])
        self.assertEqual(_tree_sha256_map(ext_root / "store"), pre_store)
        self.assertEqual(_tree_sha256_map(ext_root / "state" / "tasks"), pre_tasks)
        self.assertEqual(_tree_sha256_map(ext_root / "attestations"), pre_att)

        # 6. Signed downgrade override allows explicit authorized rollback even if enforcement drops
        prev_key = os.environ.get("INDRALOOM_MIG_KEY")
        os.environ["INDRALOOM_MIG_KEY"] = "mig-override-secret"
        try:
            # Upgrade policy to local-enforce, migrate, then test signed override when repo has team-enforce?
            # Actually: start with advisory policy.json, migrate, then set team-enforce in external policy? No,
            # postimage must match! So create a manifest whose preimage was advisory and postimage is local-enforce:
            set_external_enforcement(repo, "advisory")
            pre_adv = (ext_root / "config" / "policy.json").read_bytes()
            res_adv = run_migration(repo, out=manifest_out)
            self.assertEqual(res_adv["status"], "migrated")
            # Now simulate current enforcement elevated via env INDRALOOM_ENFORCEMENT=team-enforce
            prev_enf = os.environ.get("INDRALOOM_ENFORCEMENT")
            os.environ["INDRALOOM_ENFORCEMENT"] = "team-enforce"
            try:
                # Unsigned rollback refuses downgrade (team-enforce -> advisory)
                with self.assertRaisesRegex(ValueError, "enforcement downgrade"):
                    run_migration(repo, rollback=manifest_out)

                # Attach valid signed downgrade override -> rollback succeeds
                man_signed = copy.deepcopy(res_adv["manifest"])
                man_signed["signed_downgrade_override"] = {
                    "key_env": "INDRALOOM_MIG_KEY",
                    "signature": sign_record_payload(
                        {
                            "action": "migration_rollback_enforcement_downgrade",
                            "manifest_digest": man_signed["manifest_digest"],
                            "target_enforcement": "advisory",
                            "canonical_root": str(repo),
                        },
                        "INDRALOOM_MIG_KEY",
                    ),
                }
                signed_path = self.base / "signed_rollback_manifest.json"
                signed_path.write_text(json.dumps(man_signed, indent=2) + "\n", encoding="utf-8")
                rb_signed = run_migration(repo, rollback=signed_path)
                self.assertEqual(rb_signed["status"], "rolled_back")
                self.assertEqual((ext_root / "config" / "policy.json").read_bytes(), pre_adv)
            finally:
                if prev_enf is None:
                    os.environ.pop("INDRALOOM_ENFORCEMENT", None)
                else:
                    os.environ["INDRALOOM_ENFORCEMENT"] = prev_enf
        finally:
            if prev_key is None:
                os.environ.pop("INDRALOOM_MIG_KEY", None)
            else:
                os.environ["INDRALOOM_MIG_KEY"] = prev_key


if __name__ == "__main__":
    unittest.main()
