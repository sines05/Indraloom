"""H02/H03/H05 verification: strict external store, writer routing, workspace isolation, task binding, and anti-evasion."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from indraloom.assurance.context import _is_ignored_runtime_rel, build_verification_context
from indraloom.assurance.lifecycle import approve_invariant
from indraloom.assurance.records import SCHEMA_VERSION
from indraloom.assurance.store import AssuranceStore, compute_freshness
from indraloom.calibration import build_red_team_packet, run_red_team_challenge
from indraloom.core import _inputs, plan, require_pass, resolve_report_path, run as core_run
from indraloom.derive import derive
from indraloom.design import promote_baseline
from indraloom.formal import formal
from indraloom.governance import attest, default_nonce_store_path, verify_attestation, verify_trust_boundary
from indraloom.lab import run_lab
from indraloom.mutants import MutationSpec
from indraloom.regressions import crystallize
from indraloom.storage import (
    ExternalArtifactStore,
    copy_clean_inputs_to_snapshot,
    resolve_write_target,
    run_in_isolated_workspace,
    write_external_config,
)
from indraloom.workflow import list_workflows, workflow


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


class H02H05ExternalHardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="indraloom-h02-")
        self.addCleanup(self._tmp.cleanup)
        self.td = Path(self._tmp.name).resolve()
        self.caller_home = self.td / "caller_home"
        self.caller_home.mkdir()
        self._env_patch = patch.dict(
            os.environ,
            {
                "HOME": str(self.caller_home),
                "INDRALOOM_HOME": str(self.td / "indraloom_home"),
                "INDRALOOM_STORAGE_MODE": "external",
            },
        )
        self._env_patch.start()
        self.addCleanup(self._env_patch.stop)

    def test_h02_strict_external_artifact_store_recomputes_opaque_id(self) -> None:
        repo = self.td / "repo_store"
        _init_repo(repo)
        store = ExternalArtifactStore(repo)
        art = store.put(task_id="t-1", kind="report", name="r.json", data='{"ok":true}')
        oid = art["id"]

        # Valid resolve with expected_sha256=None works
        blob_path, meta = store.resolve(art["ref"], expected_task_id="t-1")
        self.assertEqual(meta["id"], oid)
        self.assertTrue(blob_path.is_file())

        # Tampering metadata task_id (or kind/name) while keeping matching sha256 fails opaque_id check
        meta_file = store.meta_dir / f"{oid}.json"
        tampered = json.loads(meta_file.read_text(encoding="utf-8"))
        tampered["name"] = "evil.json"
        meta_file.write_text(json.dumps(tampered), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "opaque_id_binding_mismatch"):
            store.resolve(art["ref"])

        # Even swapping both blob and metadata sha256 fails opaque_id recomputation
        evil_bytes = b'{"ok":false}'
        evil_sha = subprocess.run(
            [
                sys.executable,
                "-c",
                "import hashlib,sys;print(hashlib.sha256(sys.argv[1].encode()).hexdigest())",
                '{"ok":false}',
            ],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        (store.blobs_dir / evil_sha).write_bytes(evil_bytes)
        tampered["name"] = "r.json"
        tampered["sha256"] = evil_sha
        meta_file.write_text(json.dumps(tampered), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "opaque_id_binding_mismatch"):
            store.resolve(art["ref"], expected_sha256=None)

    def test_h02_resolve_write_target_and_writer_routing(self) -> None:
        repo = self.td / "repo_writers"
        _init_repo(repo)

        # Internal/scratch resolve outside checkout and never inside .git
        p_int = resolve_write_target(repo, category="runs", rel_path="r1/report.json", write_class="internal")
        p_scr = resolve_write_target(repo, category="tmp", rel_path="scratch.txt", write_class="scratch")
        self.assertFalse(p_int.is_relative_to(repo))
        self.assertFalse(p_scr.is_relative_to(repo))
        with self.assertRaises(ValueError):
            resolve_write_target(
                repo, category="state", rel_path=".git/hooks/pre-commit", write_class="internal"
            )

        # explicit_deliverable refuses without export_consent=True
        with self.assertRaises(ValueError):
            resolve_write_target(
                repo, category="deliverable", rel_path="docs/out.md", write_class="explicit_deliverable"
            )
        p_exp = resolve_write_target(
            repo,
            category="deliverable",
            rel_path="docs/out.md",
            write_class="explicit_deliverable",
            export_consent=True,
        )
        self.assertEqual(p_exp, repo / "docs/out.md")

        # AssuranceStore: load_run_records works on external runs; publish_approved enforces consent & external lock
        store = AssuranceStore(repo)
        req_rec = {
            "schema": SCHEMA_VERSION,
            "type": "requirement",
            "id": "REQ-1",
            "revision": 1,
            "subject": "demo",
            "producer": {"name": "tester", "version": "1.0"},
            "source_refs": [],
            "body": {
                "text": "nonnegative",
                "origin": "spec.md",
                "owner": "team",
                "acceptance_examples": [],
                "constraint": "x >= 0",
                "authority": "owner",
            },
            "links": [],
        }
        run_rec_path = store.publish_run_record("run-ext-1", req_rec)
        self.assertFalse(run_rec_path.is_relative_to(repo))
        loaded = store.load_run_records("run-ext-1")
        self.assertEqual(len(loaded), 1)
        self.assertEqual(loaded[0]["id"], "REQ-1")

        with self.assertRaises(ValueError):
            store.publish_approved("requirements", req_rec)
        approved_path = store.publish_approved("requirements", req_rec, export_consent=True)
        self.assertTrue(approved_path.is_file())
        self.assertFalse((approved_path.parent / ".store.lock").exists())

        # lifecycle.py: .lifecycle.lock uses external lock path in external mode
        inv_cand = {
            "schema": SCHEMA_VERSION,
            "type": "invariant",
            "id": "INV-1",
            "revision": 1,
            "subject": "demo",
            "producer": {"name": "author", "version": "2.0.0"},
            "source_refs": [],
            "body": {
                "category": "safety",
                "severity": "high",
                "variables": ["x"],
                "transitions": ["step"],
                "predicate_ref": "x >= 0",
                "assumptions": ["x is int"],
                "scope": "demo",
                "excludes": [],
                "harm": "neg",
                "owner": "team",
                "state": "reviewed",
            },
            "links": [],
        }
        app_dir = repo / "assurance" / "approvals"
        approve_invariant(
            inv_cand,
            approver="reviewer",
            authority="maintainer",
            reason="ok",
            expiry="2099-01-01T00:00:00Z",
            approvals_dir=app_dir,
        )
        self.assertFalse((app_dir / ".lifecycle.lock").exists())

        # derive & promote_baseline refuse in-repo deliverables without export_consent=True
        (repo / "reqs.json").write_text(
            json.dumps(
                [
                    {
                        "id": "R1",
                        "function": "add",
                        "expect": "adds",
                        "examples": [{"args": [1, 2], "returns": 3}],
                    }
                ]
            ),
            encoding="utf-8",
        )
        with self.assertRaises(ValueError):
            derive(repo, Path("app.py"), Path("reqs.json"), Path("draft_out"))
        self.assertFalse((repo / "draft_out").exists())
        with self.assertRaises(ValueError):
            promote_baseline(repo, "ui", "baselines")

        # lab, regressions, calibration return store:// or honest external refs (never fake .indraloom/...)
        write_external_config(
            repo,
            "version = 1\n"
            "[[checks]]\n"
            'id = "unit"\nkind = "command"\n'
            f"argv = {json.dumps([sys.executable, '-c', 'import app; assert app.add(1, 2) == 3'])}\n",
        )
        lab_res = run_lab(
            repo, {"kind": "command", "argv": [sys.executable, "-c", "import app; print(app.add(2, 3))"]}
        )
        self.assertFalse(lab_res["directory"].startswith(".indraloom/"))
        self.assertTrue(lab_res["report_ref"].startswith("store://"))
        self.assertTrue(Path(lab_res["directory"]).is_dir())

        cryst = crystallize(
            repo, manual={"kind": "hypothesis", "driver": "app.py", "request": {"x": 1}}, name="c1"
        )
        self.assertTrue(cryst["path"].startswith("store://"))
        self.assertFalse(cryst["external_path"].startswith(".indraloom/"))
        self.assertTrue(Path(cryst["external_path"]).is_file())

        packet = build_red_team_packet(repo, ["app.py"], ["reqs.json"], budget={"max_mutants": 1})
        chal = run_red_team_challenge(
            repo,
            packet,
            lambda: "o1",
            lambda: {"status": "pass"},
            [
                MutationSpec(
                    id="m1",
                    target_kind="spec",
                    clause_id="R1",
                    expectation="must_kill",
                    runner=lambda: {"status": "fail"},
                )
            ],
            challenge_id="h02-chal",
        )
        self.assertTrue(chal["report_ref"].startswith("store://"))
        self.assertFalse(Path(chal["report_path"]).is_relative_to(repo))

        # governance.py: _safe_out & nonce_store_path + .lock route outside checkout in external mode
        rep = core_run(repo, task_id="task-gov")
        with patch.dict(os.environ, {"INDRALOOM_GOV_KEY": "k-gov"}):
            with self.assertRaises(ValueError):
                attest(repo, rep["report_ref"], key_env="INDRALOOM_GOV_KEY", out=Path("deliverable.json"))
            att_rel = Path(".indraloom/attestations/ext_gov.json")
            att = attest(repo, rep["report_ref"], key_env="INDRALOOM_GOV_KEY", out=att_rel)
            self.assertFalse(Path(att["written_to"]).is_relative_to(repo))
            ver = verify_attestation(
                repo, att_rel, expected_report=rep["report_ref"], key_env="INDRALOOM_GOV_KEY"
            )
            self.assertEqual(ver["status"], "pass")

            # Add session_nonce and test relative nonce_store_path + default_nonce_store_path
            from indraloom.governance import attest_bundle

            bundle_rel = Path(".indraloom/attestations/bundle_gov.json")
            attest_bundle(
                repo,
                rep["report_ref"],
                key_env="INDRALOOM_GOV_KEY",
                pins={"session_nonce": "n-ext-1"},
                out=bundle_rel,
            )
            def_nonce = default_nonce_store_path(repo)
            self.assertFalse(def_nonce.is_relative_to(repo))
            vtb1 = verify_trust_boundary(
                repo,
                bundle_rel,
                expected_report=rep["report_ref"],
                expected_pins={"session_nonce": "n-ext-1"},
                key_env="INDRALOOM_GOV_KEY",
                nonce_store_path=Path(".indraloom/state/nonces.json"),
            )
            self.assertEqual(vtb1["status"], "pass", vtb1)
            vtb2 = verify_trust_boundary(
                repo,
                bundle_rel,
                expected_report=rep["report_ref"],
                expected_pins={"session_nonce": "n-ext-1"},
                key_env="INDRALOOM_GOV_KEY",
                nonce_store_path=Path(".indraloom/state/nonces.json"),
            )
            self.assertEqual(vtb2["reason"], "replay_detected")

        # workflow.py & assurance/context.py consult external_config_file
        write_external_config(
            repo,
            "version = 1\n"
            "[[checks]]\n"
            'id = "unit"\nkind = "command"\n'
            f"argv = {json.dumps([sys.executable, '-c', 'import app; assert app.add(1, 2) == 3'])}\n"
            '[workflows.custom_ext]\nsteps=[{id="step1",capability="planning.slices"}]\n',
        )
        wfs = {w["name"]: w for w in list_workflows(repo)}
        self.assertIn("custom_ext", wfs)
        ctx = build_verification_context(repo)
        self.assertIsNotNone(ctx["policy"])
        self.assertFalse((repo / ".indraloom").exists())

    def test_h02_symlink_rejection_and_isolated_env_propagation(self) -> None:
        repo = self.td / "repo_iso"
        _init_repo(repo)
        outside = self.td / "outside_secret.txt"
        outside.write_text("SECRET\n", encoding="utf-8")

        # 1. Symlink escaping root via chained relative link (no '..' directly on outer link) rejected
        (repo / "sub").mkdir()
        (repo / "sub" / "hop").symlink_to(Path("..") / ".." / "outside_secret.txt")
        with self.assertRaisesRegex(ValueError, r"\.\.|escaping"):
            copy_clean_inputs_to_snapshot(repo, self.td / "snap1")
        (repo / "sub" / "hop").unlink()
        (repo / "sub").rmdir()

        # 1b. Absolute symlink escaping root rejected
        (repo / "esc_link.txt").symlink_to(outside)
        with self.assertRaisesRegex(ValueError, "absolute symlink"):
            copy_clean_inputs_to_snapshot(repo, self.td / "snap1b")
        (repo / "esc_link.txt").unlink()

        # 2. Absolute symlink pointing back inside real repo root rejected
        (repo / "abs_in_link.py").symlink_to(repo / "app.py")
        with self.assertRaisesRegex(ValueError, "absolute symlink"):
            copy_clean_inputs_to_snapshot(repo, self.td / "snap2")
        (repo / "abs_in_link.py").unlink()

        # 3. '..' traversal symlink rejected
        (repo / "sub").mkdir()
        (repo / "sub" / "dotdot_link.py").symlink_to(Path("..") / "app.py")
        with self.assertRaisesRegex(ValueError, r"\.\."):
            copy_clean_inputs_to_snapshot(repo, self.td / "snap3")
        (repo / "sub" / "dotdot_link.py").unlink()
        (repo / "sub").rmdir()

        # 4. Strong isolation unavailable fails closed
        with patch("indraloom.storage.shutil.which", return_value=None):
            with self.assertRaisesRegex(ValueError, "inconclusive: strong_isolation_unavailable"):
                run_in_isolated_workspace(repo, lambda ws: None, require_strong_isolation=True)

        # 5. Isolated env propagation without mutating os.environ (core.run, lab, formal)
        os.environ.pop("PYTHONDONTWRITEBYTECODE", None)
        marker_script = (
            "import os, pathlib; "
            "assert os.environ.get('PYTHONDONTWRITEBYTECODE') == '1'; "
            "assert os.environ['HOME'] != %r; "
            "pathlib.Path(os.environ['HOME'], 'marker.txt').write_text('x'); "
            "pathlib.Path(os.environ['XDG_CACHE_HOME'], 'c.txt').write_text('x'); "
            "import app; assert app.add(1, 1) == 2" % str(self.caller_home)
        )
        write_external_config(
            repo,
            "version = 1\n"
            "[[checks]]\n"
            'id = "iso_cmd"\nkind = "command"\n'
            f"argv = {json.dumps([sys.executable, '-c', marker_script])}\n",
        )
        rep = core_run(repo)
        self.assertEqual(rep["decision"]["status"], "pass", rep)
        self.assertNotIn("PYTHONDONTWRITEBYTECODE", os.environ)
        self.assertEqual(os.environ["HOME"], str(self.caller_home))
        self.assertEqual(list(self.caller_home.iterdir()), [])
        self.assertFalse((repo / "__pycache__").exists())

        # Lab isolated env check
        lab_res = run_lab(repo, {"kind": "command", "argv": [sys.executable, "-c", marker_script]})
        self.assertEqual(lab_res["result"]["status"], "pass", lab_res)
        self.assertEqual(list(self.caller_home.iterdir()), [])

        # Formal runner isolated env check (mocking execute to inspect passed env)
        (repo / "m.smt2").write_text("(check-sat)\n", encoding="utf-8")
        out_dir = self.td / "formal_out"
        out_dir.mkdir()
        captured_envs: list[dict] = []

        def _fake_exec(argv, r, o, timeout=60, env=None, stdin=None, **kw):
            captured_envs.append(dict(env or {}))
            return {
                "code": 0,
                "stdout": "sat\n",
                "stderr": "",
                "timed_out": False,
                "error": None,
                "truncated": False,
            }

        with patch("indraloom.formal.execute", side_effect=_fake_exec):
            fres = formal({"id": "z", "kind": "z3", "file": "m.smt2", "expected": "sat"}, repo, out_dir)
        self.assertEqual(fres["status"], "pass")
        self.assertEqual(len(captured_envs), 1)
        for key in ("HOME", "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "TMPDIR"):
            self.assertIn(key, captured_envs[0])
        self.assertEqual(captured_envs[0]["PYTHONDONTWRITEBYTECODE"], "1")
        self.assertNotEqual(captured_envs[0]["HOME"], str(self.caller_home))

    def test_h03_cross_task_report_reuse_rejected(self) -> None:
        repo = self.td / "repo_h03"
        _init_repo(repo)
        write_external_config(
            repo,
            "version = 1\n"
            "[[checks]]\n"
            'id = "ok"\nkind = "command"\n'
            f"argv = {json.dumps([sys.executable, '-c', 'print(1)'])}\n",
        )
        rep_a = core_run(repo, task_id="task-alpha")
        run_rel = f".indraloom/runs/{rep_a['run']}/report.json"

        # Same task succeeds for both store:// ref and run_rel
        require_pass(repo, rep_a["report_ref"], task_id="task-alpha")
        require_pass(repo, run_rel, task_id="task-alpha")

        # Cross-task fails for BOTH store:// ref AND run_rel
        with self.assertRaises(ValueError):
            resolve_report_path(repo, run_rel, task_id="task-beta")
        with self.assertRaises(ValueError):
            require_pass(repo, run_rel, task_id="task-beta")
        with self.assertRaises(ValueError):
            require_pass(repo, rep_a["report_ref"], task_id="task-beta")

        # Report without task_id cannot satisfy a task-bound require_pass
        rep_untagged = core_run(repo)
        untagged_rel = f".indraloom/runs/{rep_untagged['run']}/report.json"
        with self.assertRaises(ValueError):
            require_pass(repo, untagged_rel, task_id="task-alpha")

    def test_h05_anti_hash_evasion_freshness_and_readonly_workflow_status(self) -> None:
        repo = self.td / "repo_h05"
        os.environ["INDRALOOM_STORAGE_MODE"] = "shared"
        _init_repo(repo)
        (repo / "indraloom.toml").write_text(
            "version = 1\n"
            "[[checks]]\n"
            'id = "ok"\nkind = "command"\n'
            f"argv = {json.dumps([sys.executable, '-c', 'print(1)'])}\n",
            encoding="utf-8",
        )

        # Nested src/build/app.py, src/dist/app.py, and src/.indraloom/runs/evil.py MUST be in subject digest
        (repo / "src" / "build").mkdir(parents=True)
        (repo / "src" / "dist").mkdir(parents=True)
        (repo / "src" / ".indraloom" / "runs").mkdir(parents=True)
        (repo / "src" / "build" / "app.py").write_text("V = 1\n", encoding="utf-8")
        (repo / "src" / "dist" / "app.py").write_text("D = 1\n", encoding="utf-8")
        (repo / "src" / ".indraloom" / "runs" / "evil.py").write_text("E = 1\n", encoding="utf-8")

        inputs_1 = dict(_inputs(repo))
        self.assertIn("src/build/app.py", inputs_1)
        self.assertIn("src/dist/app.py", inputs_1)
        self.assertIn("src/.indraloom/runs/evil.py", inputs_1)
        self.assertFalse(_is_ignored_runtime_rel("src/build/app.py"))
        self.assertFalse(_is_ignored_runtime_rel("src/dist/app.py"))
        self.assertFalse(_is_ignored_runtime_rel("src/.indraloom/runs/evil.py"))
        self.assertTrue(_is_ignored_runtime_rel(".indraloom/runs/r1/report.json"))

        sub_1 = plan(repo)["subject"]
        (repo / "src" / "build" / "app.py").write_text("V = 2\n", encoding="utf-8")
        sub_2 = plan(repo)["subject"]
        self.assertNotEqual(sub_1, sub_2)

        (repo / "src" / ".indraloom" / "runs" / "evil.py").write_text("E = 2\n", encoding="utf-8")
        sub_3 = plan(repo)["subject"]
        self.assertNotEqual(sub_2, sub_3)

        # compute_freshness: blob_sha256=None and target_revision=None must NOT be silently skipped/fresh
        req = {
            "schema": SCHEMA_VERSION,
            "type": "requirement",
            "id": "REQ-1",
            "revision": 1,
            "subject": "demo",
            "producer": {"name": "t", "version": "1.0"},
            "source_refs": [
                {"path": "app.py", "blob_sha256": None, "symbol": "add", "start_line": 1, "end_line": 2}
            ],
            "body": {
                "text": "x",
                "origin": "s",
                "owner": "o",
                "acceptance_examples": [],
                "constraint": "true",
                "authority": "a",
            },
            "links": [],
        }
        req_missing_file = {
            **req,
            "id": "REQ-MISS",
            "source_refs": [
                {
                    "path": "does_not_exist.py",
                    "blob_sha256": None,
                    "symbol": "x",
                    "start_line": 1,
                    "end_line": 1,
                }
            ],
        }
        inv_unpinned_link = {
            "schema": SCHEMA_VERSION,
            "type": "invariant",
            "id": "INV-1",
            "revision": 1,
            "subject": "demo",
            "producer": {"name": "t", "version": "1.0"},
            "source_refs": [],
            "body": {
                "category": "safety",
                "severity": "high",
                "variables": ["x"],
                "transitions": ["t"],
                "predicate_ref": "x>=0",
                "assumptions": [],
                "scope": "s",
                "excludes": [],
                "harm": "h",
                "owner": "o",
            },
            "links": [
                {"edge": "derived_from", "target_id": "REQ-1", "target_revision": None, "target_digest": None}
            ],
        }
        fresh_res = compute_freshness(repo, [req, req_missing_file, inv_unpinned_link])
        self.assertEqual(fresh_res["records"]["REQ-1@1"]["status"], "stale")
        self.assertEqual(fresh_res["records"]["REQ-MISS@1"]["status"], "stale")
        self.assertEqual(fresh_res["records"]["INV-1@1"]["status"], "stale")

        # workflow(root, "status"|"next") is read-only by default (creates zero dirs/locks/files)
        st = workflow(repo, "status", "design")
        nx = workflow(repo, "next", "design")
        self.assertEqual(st["status"], "not_started")
        self.assertEqual(nx["status"], "not_started")
        self.assertFalse((repo / ".indraloom").exists())

        # Start and complete a step, then remove artifact: status/next must report stale WITHOUT rewriting file
        (repo / "brief.md").write_text("brief\n", encoding="utf-8")
        workflow(repo, "start", "design")
        workflow(repo, "complete", "design", step="brief", artifact="brief.md")
        wf_file = repo / ".indraloom" / "state" / "workflows" / "design.json"
        before_bytes = wf_file.read_bytes()
        (repo / "brief.md").unlink()
        st_stale = workflow(repo, "status", "design")
        nx_stale = workflow(repo, "next", "design")
        self.assertEqual(st_stale["stale"], ["brief"])
        self.assertEqual(nx_stale["stale"], ["brief"])
        self.assertEqual(wf_file.read_bytes(), before_bytes)


if __name__ == "__main__":
    unittest.main()
