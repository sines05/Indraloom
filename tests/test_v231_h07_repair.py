"""H07 Execution Receipts, Actual Process Observation, Failure Classification, and Repair Coordinator Tests."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from indraloom.completion import evaluate_completion
from indraloom.contracts import validate_execution_receipt
from indraloom.core import run as core_run
from indraloom.decisions import raise_question
from indraloom.process import execute
from indraloom.repair import (
    attempt_repair_step,
    build_repair_work_items,
    classify_check_evidence,
    compute_env_digest,
    compute_failure_fingerprint,
    compute_retry_key,
    suggest_invariant_repair_cegis,
)
from indraloom.tasks import load_task, start_task


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True)


class H07RepairTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="indraloom-h07-")
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.prev_home = os.environ.get("INDRALOOM_HOME")
        os.environ["INDRALOOM_HOME"] = str(self.base / "home")
        self.addCleanup(self._restore_home)

    def _restore_home(self) -> None:
        if self.prev_home is None:
            os.environ.pop("INDRALOOM_HOME", None)
        else:
            os.environ["INDRALOOM_HOME"] = self.prev_home

    def _init_repo(self, name: str = "repo") -> Path:
        repo = self.base / name
        repo.mkdir(parents=True, exist_ok=True)
        _git(repo, "init")
        _git(repo, "config", "user.email", "h07@example.com")
        _git(repo, "config", "user.name", "H07 Tester")
        (repo / "uv.lock").write_text("version = 1\n", encoding="utf-8")
        (repo / "app.py").write_text(
            "import sqlite3\n\ndef add(a: int, b: int) -> int:\n    return a + b\n",
            encoding="utf-8",
        )
        (repo / "test_app.py").write_text(
            "import unittest\nfrom app import add\n\nclass AppTests(unittest.TestCase):\n"
            "    def test_1(self): self.assertEqual(add(1, 2), 3)\n"
            "    def test_2(self): self.assertEqual(add(0, 0), 0)\n"
            "    def test_3(self): self.assertEqual(add(-1, 1), 0)\n"
            "    def test_4(self): self.assertEqual(add(5, 5), 10)\n",
            encoding="utf-8",
        )
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "init")
        return repo

    def test_process_observes_actual_target_interpreter_and_redacts_secrets(self) -> None:
        repo = self._init_repo("proc-obs")
        out = self.base / "out"
        out.mkdir()
        # Missing binary must NOT guess Indraloom's own sys.executable!
        missing_res = execute(
            ["definitely-missing-bin-99881", "--token", "super-secret-tok-123"],
            repo,
            out,
        )
        self.assertIsNone(missing_res["effective_interpreter"])
        self.assertEqual(missing_res["runtime_versions"], {})
        self.assertEqual(
            missing_res["sanitized_command"], ["definitely-missing-bin-99881", "--token", "[REDACTED]"]
        )
        self.assertTrue(missing_res["lockfile_digest"])
        self.assertEqual(missing_res["witness"]["error_type"], "FileNotFoundError")

        # Alternate wrapper python path (distinct string from Indraloom's sys.executable)
        bin_dir = self.base / "custom-bin"
        bin_dir.mkdir()
        wrapper = bin_dir / "python3"
        wrapper.write_text(f'#!/usr/bin/env sh\nexec {sys.executable!r} "$@"\n', encoding="utf-8")
        wrapper.chmod(0o755)
        res = execute(
            ["python3", "-c", "print('ok')", "--api-key=sk-secretvalue123456"],
            repo,
            out,
            env={"PATH": f"{bin_dir}:{os.environ.get('PATH', '')}"},
        )
        self.assertEqual(res["code"], 0)
        self.assertTrue(res["runtime_versions"].get("python"))
        self.assertTrue(res["runtime_versions"].get("sqlite"))
        self.assertEqual(res["sanitized_command"][-1], "--api-key=[REDACTED]")
        self.assertIn("stdout_sha256", res["log_digests"])
        self.assertIn("stderr_sha256", res["log_digests"])

    def test_clean_env_setup_defect_repro_fix_still_blocked_by_unbound_obligations(self) -> None:
        repo = self._init_repo("env-repro")
        (repo / "assurance").mkdir()
        (repo / "assurance" / "manifest.json").write_text(
            json.dumps(
                {
                    "schema": "indraloom.assurance.manifest/v2",
                    "requirements": ["REQ-CORE"],
                    "invariants": ["INV-CORE"],
                    "obligations": [
                        {
                            "id": "OBL-UNIT",
                            "invariant_id": "INV-CORE",
                            "severity": "critical",
                            "checks": ["unit"],
                        },
                    ],
                }
            ),
            encoding="utf-8",
        )

        # Simulated clean interpreter missing pytest (ModuleNotFoundError at collection/bootstrap)
        # AND simulated SQLite syntax incompatibility before test assertions run.
        clean_py = self.base / "clean_python.sh"
        clean_py.write_text(
            "#!/usr/bin/env sh\n"
            'if [ "$1" = "-c" ]; then\n'
            f'  exec {sys.executable!r} "$@"\n'
            "fi\n"
            'echo "/clean/bin/python: No module named pytest" >&2\n'
            "exit 1\n",
            encoding="utf-8",
        )
        clean_py.chmod(0o755)
        (repo / "indraloom.toml").write_text(
            'version = 2\n[assurance]\nmanifest = "assurance/manifest.json"\nmode = "enforce"\n'
            '[[checks]]\nid = "unit"\nkind = "command"\n'
            f"argv = {json.dumps([str(clean_py), '-m', 'pytest'])}\n",
            encoding="utf-8",
        )
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "add policy")

        t = start_task(
            repo,
            intent="Implement sqlite persistence and state machine transition lifecycle with concurrency checks",
        )
        tid = t["task_id"]

        # Unrelated repo-wide run without task_id must NEVER be grabbed for tid
        core_run(repo, base="HEAD")
        ev_before = evaluate_completion(repo, tid)
        self.assertIn("missing_verification_report", ev_before["reasons"])
        self.assertIsNone(ev_before["last_verification"])

        # Task-bound failing run -> execution receipt + task event log + repair_required + real failure surfaced
        rep_fail = core_run(repo, base="HEAD", task_id=tid, task=t["intent"])
        self.assertEqual(len(rep_fail["execution_receipts"]), 1)
        validate_execution_receipt(rep_fail["execution_receipts"][0])
        self.assertEqual(rep_fail["execution_receipts"][0]["result"], "fail")

        t_after_fail = load_task(repo, tid)
        self.assertEqual(t_after_fail["status"], "repair_required")
        self.assertEqual(len(t_after_fail["verification_runs"]), 1)
        self.assertEqual(t_after_fail["last_verification"]["status"], "fail")

        ev_fail = evaluate_completion(repo, tid)
        self.assertEqual(ev_fail["status"], "fail")
        self.assertEqual(ev_fail["technical_verdict"], "fail")
        self.assertNotIn("missing_verification_report", ev_fail["reasons"])
        self.assertIn("unit", ev_fail["failed_checks"])
        self.assertEqual(ev_fail["failure_classifications"][0]["error_kind"], "environment_setup_error")

        # Also verify SQLite syntax incompatibility before assertions classifies as environment_setup_error
        sqlite_cls = classify_check_evidence(
            {
                "id": "unit",
                "status": "fail",
                "summary": "Command exited with 1",
                "details": {
                    "error_type": "sqlite3.OperationalError",
                    "traceback_tail": 'sqlite3.OperationalError: near "RETURNING": syntax error',
                    "runtime_versions": {"python": "3.11.0", "sqlite": "3.31.1"},
                },
            }
        )
        self.assertEqual(sqlite_cls["error_kind"], "environment_setup_error")

        # Fix check command to working interpreter + parameterized query (4/4 pass)
        (repo / "app.py").write_text(
            "import sqlite3\n\n"
            "def query_val(conn, k: str):\n"
            "    return conn.execute('SELECT ? AS v', (k,)).fetchone()[0]\n\n"
            "def add(a: int, b: int) -> int:\n    return a + b\n",
            encoding="utf-8",
        )
        (repo / "indraloom.toml").write_text(
            'version = 2\n[assurance]\nmanifest = "assurance/manifest.json"\nmode = "enforce"\n'
            '[[checks]]\nid = "unit"\nkind = "command"\n'
            f"argv = {json.dumps([sys.executable, '-m', 'unittest', 'test_app.py'])}\n",
            encoding="utf-8",
        )
        rep_pass_unit = core_run(repo, base="HEAD", task_id=tid, task=t["intent"])
        self.assertEqual(rep_pass_unit["evidence"][0]["status"], "pass")
        self.assertEqual(rep_pass_unit["decision"]["status"], "inconclusive")

        # 4/4 tests pass, YET remaining unbound obligations STILL block completion!
        ev_still_blocked = evaluate_completion(repo, tid)
        self.assertNotEqual(ev_still_blocked["completion"], "granted")
        self.assertEqual(load_task(repo, tid)["status"], "active")
        items = build_repair_work_items(repo, tid)
        self.assertTrue(any(w["reason_code"] == "unbound_obligation" for w in items))

    def test_guard_product_assertion_error_never_classified_as_env_setup_error(self) -> None:
        for err_type, tb in [
            ("AssertionError", "Traceback...\nAssertionError: 1 != 2"),
            ("ValueError", "Traceback...\nValueError: negative amount"),
            ("KeyError", "Traceback...\nKeyError: 'balance'"),
        ]:
            cls = classify_check_evidence(
                {
                    "id": "unit",
                    "status": "fail",
                    "summary": "Command exited with 1",
                    "details": {
                        "error_type": err_type,
                        "traceback_tail": tb,
                        "runtime_versions": {"python": "3.12.0", "sqlite": "3.45.0"},
                    },
                }
            )
            self.assertEqual(cls["error_kind"], "failed_check", err_type)

        # Even if AssertionError mentions ModuleNotFoundError in message, guard wins!
        mixed = classify_check_evidence(
            {
                "id": "unit",
                "status": "fail",
                "summary": "AssertionError: expected ModuleNotFoundError",
                "details": {
                    "error_type": "AssertionError",
                    "traceback_tail": "AssertionError: expected ModuleNotFoundError",
                },
            }
        )
        self.assertEqual(mixed["error_kind"], "failed_check")

    def test_awaiting_user_never_auto_flipped_on_failed_verify(self) -> None:
        repo = self._init_repo("await-guard")
        (repo / "indraloom.toml").write_text(
            'version = 1\n[[checks]]\nid = "unit"\nkind = "command"\n'
            f"argv = {json.dumps([sys.executable, '-c', 'raise SystemExit(1)'])}\n",
            encoding="utf-8",
        )
        t = start_task(repo, intent="Fix fee calculation")
        tid = t["task_id"]
        raise_question(
            repo,
            tid,
            stage="fix",
            decision_key="rounding",
            problem="Confirm rounding rule",
            evidence_refs=["app.py"],
            unknown="Spec silent",
            options=[{"id": "a", "label": "A", "tradeoff": "t"}],
            recommendation="a",
            recommendation_reason="reason",
            severity="critical",
        )
        self.assertEqual(load_task(repo, tid)["status"], "awaiting_user")
        core_run(repo, base="HEAD", task_id=tid, task=t["intent"])
        after = load_task(repo, tid)
        self.assertEqual(after["status"], "awaiting_user")
        self.assertEqual(len(after["verification_runs"]), 1)

    def test_identical_retry_block_budget_escalation_and_priority_ordering(self) -> None:
        repo = self._init_repo("budget-prio")
        (repo / "assurance").mkdir()
        (repo / "assurance" / "manifest.json").write_text(
            json.dumps(
                {
                    "schema": "indraloom.assurance.manifest/v2",
                    "requirements": ["REQ-1"],
                    "invariants": ["INV-1"],
                    "obligations": [
                        {
                            "id": "OBL-1",
                            "invariant_id": "INV-1",
                            "severity": "critical",
                            "checks": ["base_env"],
                        },
                    ],
                }
            ),
            encoding="utf-8",
        )
        (repo / "indraloom.toml").write_text(
            'version = 2\n[assurance]\nmanifest = "assurance/manifest.json"\nmode = "enforce"\n'
            '[[checks]]\nid = "base_env"\nkind = "command"\n'
            f"argv = {json.dumps([sys.executable, '-m', 'nonexistent_mod_xyz'])}\n"
            '[[checks]]\nid = "leaf"\nkind = "command"\nneeds = ["base_env"]\n'
            f"argv = {json.dumps([sys.executable, '-c', 'print(1)'])}\n",
            encoding="utf-8",
        )
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "policy")

        t = start_task(repo, intent="Implement sqlite persistence and state machine transitions")
        tid = t["task_id"]
        core_run(repo, base="HEAD", task_id=tid, task=t["intent"])

        # Priority ordering by unlocks_count (highest first, priority=1)
        items = build_repair_work_items(repo, tid)
        self.assertGreaterEqual(len(items), 2)
        unlocks = [w["unlocks_count"] for w in items]
        self.assertEqual(unlocks, sorted(unlocks, reverse=True))
        self.assertEqual([w["priority"] for w in items], list(range(1, len(items) + 1)))
        self.assertEqual(items[0]["reason_code"], "environment_setup_error")
        self.assertTrue(any("indraloom verify --task-id" in ec for ec in items[0]["exit_criteria"]))

        # Fingerprint stability across timestamps/temp paths/PIDs
        fp1 = compute_failure_fingerprint(
            error_kind="environment_setup_error",
            stage="verify",
            check_id="base_env",
            witness_text="2026-12-14T10:00:00Z /tmp/process-abc123 pid=4411 No module named xyz",
        )
        fp2 = compute_failure_fingerprint(
            error_kind="environment_setup_error",
            stage="verify",
            check_id="base_env",
            witness_text="2026-12-14T11:22:33Z /tmp/process-zzz999 pid=9982 No module named xyz",
        )
        self.assertEqual(fp1, fp2)

        env_dig = compute_env_digest(effective_interpreter="/bin/py", runtime_versions={"python": "3.12"})
        rkey1 = compute_retry_key(fingerprint=fp1, input_digest="in-1", env_digest=env_dig)

        # Attempt 1 allowed
        a1 = attempt_repair_step(
            repo, tid, failure_fingerprint=fp1, retry_key=rkey1, error_kind="environment_setup_error"
        )
        self.assertTrue(a1["allowed"])

        # Identical retry without input/env/transient change -> blocked
        a_dup = attempt_repair_step(
            repo, tid, failure_fingerprint=fp1, retry_key=rkey1, error_kind="environment_setup_error"
        )
        self.assertFalse(a_dup["allowed"])
        self.assertEqual(a_dup["blocked_reason"], "no_progress_identical_retry")

        # Attempts 2 and 3 with changed input digest -> allowed, then 4th exceeds budget of 3 and escalates!
        rkey2 = compute_retry_key(fingerprint=fp1, input_digest="in-2", env_digest=env_dig)
        rkey3 = compute_retry_key(fingerprint=fp1, input_digest="in-3", env_digest=env_dig)
        a2 = attempt_repair_step(
            repo, tid, failure_fingerprint=fp1, retry_key=rkey2, error_kind="environment_setup_error"
        )
        self.assertTrue(a2["allowed"])
        # Note: a_dup recorded a blocked attempt too so count is 3 already; check escalation!
        a4 = attempt_repair_step(
            repo, tid, failure_fingerprint=fp1, retry_key=rkey3, error_kind="environment_setup_error"
        )
        self.assertFalse(a4["allowed"])
        self.assertTrue(a4["escalated"])
        self.assertEqual(a4["blocked_reason"], "repair_budget_exhausted")
        self.assertEqual(load_task(repo, tid)["status"], "blocked")
        # Must NOT drop any obligation when escalating!
        self.assertTrue(any(w["reason_code"] == "unbound_obligation" for w in a4["work_items"]))

    def test_cegis_invariant_repair_helper_integration(self) -> None:
        repo = self._init_repo("cegis")

        def proposer(round_num: int, counterexamples: list[dict], _attempts: list[dict]) -> dict:
            if round_num == 1 or not counterexamples:
                return {"candidate": {"limit": 16}}
            max_x = max(int(ce["x"]) for ce in counterexamples)
            if max_x == 17:
                return {"candidate": {"limit": 17}}
            return {"candidate": {"limit": 100}}

        res = suggest_invariant_repair_cegis(
            repo,
            proposer=proposer,
            corpus_verifier=lambda cand, ces: (
                {"passed": True}
                if all(ce["x"] <= cand["limit"] for ce in ces)
                else {"passed": False, "counterexample": next(ce for ce in ces if ce["x"] > cand["limit"])}
            ),
            generator_verifier=lambda cand: (
                {"passed": False, "counterexample": {"x": cand["limit"] + 1}}
                if cand["limit"] < 18
                else {"passed": True}
            ),
            max_rounds=5,
        )
        self.assertEqual(res["status"], "pass")
        self.assertFalse(res["proved"])


if __name__ == "__main__":
    unittest.main()
