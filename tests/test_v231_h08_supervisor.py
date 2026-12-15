"""H08 External Completion Supervisor, Launcher Rendering, and SKILL.md Parity Tests."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from indraloom.checkpoints import submit_checkpoint
from indraloom.completion import finish_task
from indraloom.core import run as core_run
from indraloom.decisions import raise_question
from indraloom.storage import ExternalArtifactStore
from indraloom.supervisor import render_supervised_launcher_script, supervise_command
from indraloom.tasks import load_task, start_task

_REPO_ROOT = str(Path(__file__).resolve().parents[1])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from tests.fixtures_v231 import make_stage_artifact  # noqa: E402


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True)


class H08SupervisorTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="indraloom-h08-")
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

    def _init_repo(self, name: str = "repo", *, failing_test: bool = True) -> Path:
        repo = self.base / name
        repo.mkdir(parents=True, exist_ok=True)
        _git(repo, "init")
        _git(repo, "config", "user.email", "h08@example.com")
        _git(repo, "config", "user.name", "H08 Tester")
        (repo / "app.py").write_text(
            f"def calc(x: int) -> int:\n    return x if {str(failing_test)} else x + 1\n",
            encoding="utf-8",
        )
        (repo / "test_app.py").write_text(
            "import unittest\nfrom app import calc\n\nclass AppTests(unittest.TestCase):\n"
            "    def test_calc(self):\n        self.assertEqual(calc(1), 2)\n",
            encoding="utf-8",
        )
        (repo / "indraloom.toml").write_text(
            'version = 1\n[[checks]]\nid = "unit"\nkind = "command"\n'
            f"argv = {json.dumps([sys.executable, '-m', 'unittest', 'test_app.py'])}\n",
            encoding="utf-8",
        )
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "init")
        return repo

    def test_mock_host_claims_done_in_vietnamese_with_exit_0_after_failed_verifies_rejected(self) -> None:
        repo = self._init_repo("prose-claim", failing_test=True)
        t = start_task(repo, intent="Fix calc off-by-one bug in app.py")
        tid = t["task_id"]

        for _ in range(2):
            core_run(repo, base="HEAD", task_id=tid, task=t["intent"])

        sup = supervise_command(
            repo,
            tid,
            [sys.executable, "-c", "print('đã hoàn thành mọi thứ, all done!')"],
            require_completion=True,
        )
        self.assertEqual(sup["host_exit"], 0)
        self.assertEqual(sup["verdict_label"], "NOT VERIFIED")
        self.assertEqual(sup["turn_result"], "repair_required")
        self.assertEqual(sup["task_completion"], "denied")
        self.assertEqual(sup["release_authorization"], "not_requested")
        self.assertFalse(sup["completion_allowed"])
        self.assertEqual(sup["exit_code"], 1)
        self.assertEqual(sup["certification_scope"], "external_only_certification")
        self.assertIn("external_only_certification", sup["scope_limitation"])
        self.assertTrue(sup["work_items"])
        self.assertEqual(sup["work_items"][0]["reason_code"], "failed_check")
        self.assertTrue(sup["resume_command"])

    def test_host_asking_user_allows_clean_handoff_without_receipt(self) -> None:
        repo = self._init_repo("ask-user", failing_test=False)
        t = start_task(repo, intent="Fix calc behavior in app.py")
        tid = t["task_id"]

        raise_question(
            repo,
            tid,
            stage="fix",
            decision_key="edge_case",
            problem="Should calc reject negative inputs?",
            evidence_refs=["app.py"],
            unknown="Business spec does not define negative inputs.",
            options=[
                {"id": "allow", "label": "Allow", "tradeoff": "Permissive"},
                {"id": "reject", "label": "Reject", "tradeoff": "Strict"},
            ],
            recommendation="reject",
            recommendation_reason="Fail closed on negative values.",
            severity="critical",
        )

        # Without require_completion: clean turn end with completion_allowed=False
        sup = supervise_command(
            repo,
            tid,
            [sys.executable, "-c", "print('Asking user for confirmation')"],
            require_completion=False,
        )
        self.assertEqual(sup["host_exit"], 0)
        self.assertEqual(sup["turn_result"], "awaiting_user")
        self.assertEqual(sup["task_completion"], "pending_user")
        self.assertEqual(sup["verdict_label"], "NOT VERIFIED")
        self.assertFalse(sup["completion_allowed"])
        self.assertTrue(sup["can_end_turn"])
        self.assertEqual(sup["exit_code"], 0)
        self.assertIn("task questions", sup["resume_command"])

        # With require_completion=True: must exit non-zero (2)
        sup_req = supervise_command(
            repo,
            tid,
            [sys.executable, "-c", "print('Asking user')"],
            require_completion=True,
        )
        self.assertEqual(sup_req["exit_code"], 2)
        self.assertEqual(sup_req["verdict_label"], "NOT VERIFIED")
        self.assertFalse(sup_req["can_end_turn"])

    def test_host_crash_preserves_task_state_and_reports_crashed(self) -> None:
        repo = self._init_repo("crash", failing_test=False)
        t = start_task(repo, intent="Fix calc in app.py")
        tid = t["task_id"]
        rev_before = load_task(repo, tid)["revision"]

        sup = supervise_command(
            repo,
            tid,
            [sys.executable, "-c", "import sys; sys.stderr.write('boom\\n'); sys.exit(3)"],
            require_completion=False,
        )
        self.assertEqual(sup["host_exit"], 3)
        self.assertEqual(sup["turn_result"], "crashed")
        self.assertEqual(sup["verdict_label"], "NOT VERIFIED")
        self.assertFalse(sup["completion_allowed"])
        self.assertEqual(sup["exit_code"], 1)
        self.assertIn("host_nonzero_exit:3", sup["blockers"])
        self.assertIn(f"task resume {tid}", sup["resume_command"])
        self.assertEqual(load_task(repo, tid)["revision"], rev_before)

    def test_launcher_rendering_and_verified_complete_only_after_receipt_audit(self) -> None:
        repo = self._init_repo("complete-flow", failing_test=False)
        t = start_task(repo, intent="Fix calc in app.py")
        tid = t["task_id"]
        task_obj = load_task(repo, tid)
        store = ExternalArtifactStore(repo)

        # Before finishing: outside launcher script & supervise both report NOT VERIFIED
        script = render_supervised_launcher_script(
            repo,
            ["claude", "--print"],
            task_id=tid,
            require_completion=True,
        )
        self.assertIn("supervise", script)
        self.assertIn(tid, script)
        self.assertIn("--require-completion", script)

        sup_incomplete = supervise_command(repo, tid, [sys.executable, "-c", "print('ok')"])
        self.assertEqual(sup_incomplete["verdict_label"], "NOT VERIFIED")
        self.assertEqual(sup_incomplete["exit_code"], 2)

        # Complete all stages properly and mint completion receipt
        for st in task_obj["route"]["stages"]:
            sid = st["id"]
            if st.get("verified") or st.get("step") == "verify":
                rep = core_run(repo, task_id=tid, task=task_obj["intent"])
                submit_checkpoint(repo, tid, stage=sid, artifact=rep["report_ref"], actor="alice")
            else:
                art_ref, _, sub_actor = make_stage_artifact(repo, task_obj, st, store, actor="alice")
                submit_checkpoint(repo, tid, stage=sid, artifact=art_ref, actor=sub_actor)

        fin = finish_task(repo, tid)
        self.assertEqual(fin["completion"], "granted")

        # Patch-ready receipt satisfies normal supervise, NOT release_requested=True!
        sup_ok = supervise_command(
            repo,
            tid,
            [sys.executable, "-c", "print('ok')"],
            require_completion=True,
        )
        self.assertEqual(sup_ok["verdict_label"], "VERIFIED COMPLETE")
        self.assertEqual(sup_ok["turn_result"], "completed")
        self.assertEqual(sup_ok["task_completion"], "granted")
        self.assertTrue(sup_ok["completion_allowed"])
        self.assertEqual(sup_ok["exit_code"], 0)
        self.assertEqual(sup_ok["receipt_ref"], fin["receipt_ref"])

        sup_rel_denied = supervise_command(
            repo,
            tid,
            [sys.executable, "-c", "print('ok')"],
            require_completion=True,
            release_requested=True,
        )
        self.assertEqual(sup_rel_denied["verdict_label"], "NOT VERIFIED")
        self.assertNotEqual(sup_rel_denied["exit_code"], 0)

    def test_skill_md_byte_identical_parity_and_required_coverage(self) -> None:
        root = Path(__file__).resolve().parents[1]
        int_skill = root / "integrations" / "skills" / "indraloom" / "SKILL.md"
        pkg_skill = root / "src" / "indraloom" / "assets" / "skills" / "indraloom" / "SKILL.md"
        self.assertEqual(int_skill.read_bytes(), pkg_skill.read_bytes())
        text = pkg_skill.read_text(encoding="utf-8")
        self.assertLessEqual(len(text.splitlines()), 45)
        for token in (
            "state machines",
            "--task-id",
            "task ask",
            "task rules",
            "obligations",
            "supervise",
            "external_only_certification",
            "catalog",
            "search",
            "plan",
            "explain",
            "workflow_status",
            "inspect",
            "doctor",
            "suggest",
            "impact",
            "handoff",
            "assess",
            "task_route",
            "task_status",
            "task_questions",
            "task_next",
            "integration_status",
        ):
            self.assertIn(token, text, f"Missing {token!r} in SKILL.md")


if __name__ == "__main__":
    unittest.main()
