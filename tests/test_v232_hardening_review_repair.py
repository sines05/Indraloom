"""Section 7 (P0) Hardening Tests: Independent Review, Findings-to-Repair Loop, and Distinct Verdicts."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest

from indraloom.checkpoints import check_checkpoints_freshness, submit_checkpoint
from indraloom.completion import (
    audit_completion_receipt,
    classify_verdict_dimensions,
    describe_host_enforcement_boundary,
    evaluate_completion,
    finish_task,
)
from indraloom.core import run as core_run
from indraloom.governance import sign_record_payload
from indraloom.repair import (
    build_finding_repair_work_items,
    build_repair_work_items,
    execute_finding_repair_cycle,
)
from indraloom.review import (
    REVIEW_DOMAINS,
    build_review_finding,
    invalidate_stale_reviews,
    list_open_review_findings,
    plan_independent_review,
    resolve_review_config,
    run_independent_review,
    satisfies_independent_review_obligation,
    update_finding_status,
)
from indraloom.storage import ExternalArtifactStore, atomic_write_json, runtime_subdir
from indraloom.tasks import start_task


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
    )
    return proc.stdout.strip()


def _make_git_project(base: Path, *, review_toml: str = "") -> Path:
    repo = base / "proj"
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init")
    _git(repo, "config", "user.email", "dev@example.com")
    _git(repo, "config", "user.name", "Dev")

    (repo / "app.py").write_text(
        "def add_capped(limit: int, current: int, req: int) -> int:\n    return current + req\n",
        encoding="utf-8",
    )
    (repo / "tests").mkdir()
    (repo / "tests" / "test_app.py").write_text(
        "import unittest\n"
        "from app import add_capped\n"
        "class T(unittest.TestCase):\n"
        "    def test_basic(self):\n"
        "        self.assertEqual(add_capped(100, 0, 20), 20)\n",
        encoding="utf-8",
    )
    py_exe = sys.executable.replace("\\", "\\\\")
    cfg_text = (
        "version = 1\n\n"
        "[[checks]]\n"
        'id = "unit"\n'
        'kind = "command"\n'
        f'argv = ["{py_exe}", "-m", "unittest", "discover", "-s", "tests"]\n'
    )
    if review_toml:
        cfg_text += "\n" + review_toml.strip() + "\n"
    (repo / "indraloom.toml").write_text(cfg_text, encoding="utf-8")

    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init")
    return repo


class IndependentReviewOrchestrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_auto_non_blocking_review_plan_and_six_domains_and_scope_separation(self) -> None:
        repo = _make_git_project(self.base)
        task = start_task(
            repo,
            intent="Fix payment escrow refund concurrency auth race and checkout UX modal with formal oracle",
            actor="alice",
        )
        tid = task["task_id"]

        plan_code = plan_independent_review(
            repo,
            tid,
            review_scope="code_review",
            changed_files=["app.py", "auth/rbac.py", "ui/checkout.tsx", "tests/test_app.py"],
        )
        self.assertEqual(plan_code["mode"], "auto")
        self.assertTrue(plan_code["automatic"])
        self.assertFalse(plan_code["requires_human_reviewer"])
        self.assertTrue(plan_code["non_blocking"])
        self.assertTrue(plan_code["read_only"])
        self.assertEqual(set(plan_code["domains"]), set(REVIEW_DOMAINS))
        for role in plan_code["roles"]:
            self.assertTrue(role["read_only"])
            self.assertEqual(role["permissions"], ["workspace_read"])
            self.assertTrue(role["non_blocking"])
            self.assertEqual(role["review_scope"], "code_review")

        # Separate spec_review from code_review
        spec_rec = run_independent_review(
            repo,
            tid,
            review_scope="spec_review",
            domains=["spec", "oracle_formal"],
            reviewer_id="spec-reviewer-1",
            findings=[],
        )
        self.assertEqual(spec_rec["review_scope"], "spec_review")
        self.assertEqual(spec_rec["review_basis"], "self_review")
        self.assertEqual(spec_rec["roles"], [])
        self.assertFalse(spec_rec["satisfies_independent_review"])

        # A spec_review record MUST NOT satisfy a code_review obligation
        ok_code, reasons_code = satisfies_independent_review_obligation(
            spec_rec,
            expected_scope="code_review",
            independent_required=True,
        )
        self.assertFalse(ok_code)
        self.assertTrue(any("review_scope_mismatch" in r for r in reasons_code))

    def test_parallel_read_only_runners_and_finding_schema_validation(self) -> None:
        repo = _make_git_project(self.base)
        task = start_task(repo, intent="Fix payment refund and auth checks", actor="alice")
        tid = task["task_id"]

        seen_threads: set[int] = set()
        lock = threading.Lock()

        def _make_runner(dom: str, sev: str):
            def _run(role_spec: dict) -> list[dict]:
                self.assertTrue(role_spec["read_only"])
                with lock:
                    seen_threads.add(threading.get_ident())
                return [
                    {
                        "id": f"F-{dom}-1",
                        "domain": dom,
                        "severity": sev,
                        "summary": f"{dom} counterexample found",
                        "repro": f"Call add_capped(100, 80, 50) -> returns 130 > 100 ({dom})",
                    }
                ]

            return _run

        rec = run_independent_review(
            repo,
            tid,
            review_scope="code_review",
            domains=["data_money", "auth"],
            reviewer_runners={
                "data_money": _make_runner("data_money", "critical"),
                "auth": _make_runner("auth", "high"),
            },
            reviewer_id="subagent-reviewer",
        )
        self.assertEqual(rec["review_basis"], "independent_agent_review")
        self.assertEqual(rec["open_blocking_count"], 2)
        self.assertFalse(rec["satisfies_independent_review"])
        self.assertEqual(len(rec["findings"]), 2)
        for f in rec["findings"]:
            self.assertEqual(f["diff_sha256"], rec["diff_sha256"])
            self.assertEqual(f["subject_digest"], rec["subject_digest"])
            self.assertEqual(f["status"], "open")
            self.assertTrue(f["repro"])

        # Critical/high finding without repro MUST be rejected
        with self.assertRaisesRegex(ValueError, "repro / counterexample"):
            build_review_finding(
                domain="data_money",
                severity="critical",
                repro="",
                summary="Missing repro",
                diff_sha256=rec["diff_sha256"],
                subject_digest=rec["subject_digest"],
            )

    def test_honest_self_review_never_satisfies_independent_review_obligation(self) -> None:
        repo = _make_git_project(self.base)
        task = start_task(repo, intent="Fix payment ledger escrow validation", actor="alice")
        tid = task["task_id"]

        # Host without subagent support -> honestly records review_basis='self_review'
        self_rec = run_independent_review(
            repo,
            tid,
            review_scope="code_review",
            host_supports_subagents=False,
            findings=[],
        )
        self.assertEqual(self_rec["review_basis"], "self_review")
        self.assertFalse(self_rec["release_eligible"])

        ok, reasons = satisfies_independent_review_obligation(
            self_rec,
            expected_scope="code_review",
            expected_diff_sha256=self_rec["diff_sha256"],
            expected_subject_digest=self_rec["subject_digest"],
            independent_required=True,
        )
        self.assertFalse(ok)
        self.assertIn("self_review_cannot_satisfy_independent_review", reasons)

        # Even if caller tries to claim review_basis='independent_agent_review' when reviewer==author or no subagents:
        spoof_rec = run_independent_review(
            repo,
            tid,
            review_scope="code_review",
            host_supports_subagents=True,
            reviewer_id="alice",  # same as task author!
            review_basis="independent_agent_review",
            findings=[],
        )
        self.assertEqual(spoof_rec["review_basis"], "self_review")
        self.assertTrue(spoof_rec["self_declared_independent"])
        ok2, reasons2 = satisfies_independent_review_obligation(spoof_rec, independent_required=True)
        self.assertFalse(ok2)
        self.assertIn("self_review_cannot_satisfy_independent_review", reasons2)

    def test_cannot_silently_turn_review_off_and_waiver_authority_enforced(self) -> None:
        repo = _make_git_project(self.base)
        # Default is 'auto'
        cfg = resolve_review_config(repo)
        self.assertEqual(cfg["mode"], "auto")
        self.assertFalse(cfg["waived"])

        # Attempting to turn review 'off' without config or authorized waiver MUST fail
        with self.assertRaisesRegex(ValueError, "cannot_disable_review_without_authorized_waiver"):
            resolve_review_config(repo, requested_mode="off")

        # Agent self-waiver MUST fail
        with self.assertRaisesRegex(ValueError, "Unauthorized waiver authority|cannot be self-approved"):
            resolve_review_config(
                repo,
                requested_mode="off",
                waiver={"reason": "skip review", "authority": "agent", "approved_by": "agent"},
            )

        # Bare unverified maintainer waiver dict MUST be rejected fail-closed
        with self.assertRaisesRegex(ValueError, "verified authority channel"):
            resolve_review_config(
                repo,
                requested_mode="off",
                waiver={"reason": "Emergency hotfix waiver", "authority": "maintainer", "approved_by": "bob"},
            )

        with self.assertRaises(ValueError):
            resolve_review_config(
                repo,
                requested_mode="off",
                waiver={
                    "reason": "skip",
                    "authority": "maintainer",
                    "approved_by": "bob",
                    "channel_verified": True,
                },
            )
        from unittest.mock import patch

        self.enterContext(patch.dict(os.environ, INDRALOOM_REVIEW_WAIVER_KEY="test-only"))

        def signed(binding, reason, actor):
            waiver = {"reason": reason, "authority": "maintainer", "approved_by": actor}
            payload = {"schema": "indraloom.review_waiver/v1", **binding, **waiver}
            return {**waiver, "signature": sign_record_payload(payload, "INDRALOOM_REVIEW_WAIVER_KEY")}

        waived_cfg = resolve_review_config(
            repo,
            requested_mode="off",
            waiver=signed({"root": str(repo.resolve())}, "Emergency hotfix waiver", "bob"),
        )
        self.assertEqual(waived_cfg["mode"], "off")
        self.assertTrue(waived_cfg["waived"])
        self.assertFalse(waived_cfg["release_eligible"])

        # Explicit [review] mode = "human" cannot be silently weakened to "auto"
        repo_human = _make_git_project(self.base / "human_proj", review_toml='[review]\nmode = "human"')
        with self.assertRaisesRegex(ValueError, "cannot_weaken_human_review_config"):
            resolve_review_config(repo_human, requested_mode="auto")

        # Finding waiver also requires authorized authority
        task = start_task(repo, intent="Fix refund", actor="alice")
        tid = task["task_id"]
        rec = run_independent_review(
            repo,
            tid,
            review_scope="code_review",
            reviewer_id="bob-reviewer",
            findings=[
                {
                    "id": "F-WAIVE-1",
                    "domain": "data_money",
                    "severity": "high",
                    "summary": "Rounding discrepancy",
                    "repro": "add_capped(101, 0, 50)",
                }
            ],
        )
        with self.assertRaises(ValueError):
            update_finding_status(
                repo,
                tid,
                "F-WAIVE-1",
                status="waived",
                waiver={"reason": "trust me", "authority": "agent", "approved_by": "agent"},
            )
        waived = update_finding_status(
            repo,
            tid,
            "F-WAIVE-1",
            status="waived",
            waiver=signed({"task_id": tid, "finding": rec["findings"][0]}, "Accepted by maintainer", "carol"),
        )
        self.assertEqual(waived["finding"]["status"], "waived")
        self.assertFalse(waived["record"]["release_eligible"])
        self.assertEqual(rec["diff_sha256"], waived["record"]["diff_sha256"])


class FindingsToRepairLoopTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_finding_bound_repair_cycle_enforces_steps_invalidation_and_re_review(self) -> None:
        repo = _make_git_project(self.base)
        task = start_task(repo, intent="Fix refund over-refund bug", actor="alice")
        tid = task["task_id"]

        rec = run_independent_review(
            repo,
            tid,
            review_scope="code_review",
            domains=["data_money"],
            reviewer_id="reviewer-bot-1",
            findings=[
                {
                    "id": "F-OVERREFUND",
                    "domain": "data_money",
                    "severity": "critical",
                    "summary": "add_capped() allows total refunded to exceed paid amount",
                    "repro": "add_capped(limit=100, current=80, req=50) returns 130 > 100",
                }
            ],
        )
        old_diff = rec["diff_sha256"]

        # Work item is created, bound to exact diff/subject, assigned to agent (NOT human)
        f_items = build_finding_repair_work_items(repo, tid)
        self.assertEqual(len(f_items), 1)
        wi = f_items[0]
        self.assertEqual(wi["work_item_id"], "wi-review-finding-F-OVERREFUND")
        self.assertEqual(wi["required_authority"], "agent")
        self.assertEqual(wi["evidence"]["diff_sha256"], old_diff)
        self.assertEqual(wi["evidence"]["subject_digest"], rec["subject_digest"])
        self.assertIn("red_regression_test", wi["evidence"]["required_steps"])
        self.assertIn("re_review", wi["evidence"]["required_steps"])
        self.assertIn("invalidate_stale_reviews", wi["evidence"]["required_steps"])
        self.assertIsNotNone(wi["failure_fingerprint"])

        # Attempting to resolve WITHOUT red regression test or code change MUST fail
        bad_cycle = execute_finding_repair_cycle(
            repo,
            tid,
            finding_id="F-OVERREFUND",
            regression_test_failed=False,
            fix_applied=False,
            verify_passed=True,
            reviewer_id="reviewer-bot-2",
        )
        self.assertEqual(bad_cycle["status"], "fail")
        self.assertFalse(bad_cycle["resolved"])
        self.assertIn("red_regression_test", bad_cycle["missing_steps"])
        self.assertIn("fix", bad_cycle["missing_steps"])

        # Identical retry without changing code/diff MUST be blocked by no-progress detection!
        no_prog = execute_finding_repair_cycle(
            repo,
            tid,
            finding_id="F-OVERREFUND",
            regression_test_failed=True,
            fix_applied=True,
            verify_passed=True,
            reviewer_id="reviewer-bot-2",
        )
        self.assertFalse(no_prog["resolved"])
        self.assertEqual(no_prog["blocked_reason"], "no_progress_identical_retry")

        # Now apply real red regression test + fix so diff_sha256 changes!
        (repo / "tests" / "test_app.py").write_text(
            "import unittest\n"
            "from app import add_capped\n"
            "class T(unittest.TestCase):\n"
            "    def test_basic(self):\n"
            "        self.assertEqual(add_capped(100, 0, 20), 20)\n"
            "    def test_regression_over_add_capped(self):\n"
            '        with self.assertRaises(ValueError, msg="F-OVERREFUND"):\n'
            "            add_capped(100, 80, 50)\n",
            encoding="utf-8",
        )
        red = core_run(repo, task_id=tid, task=task["intent"])
        self.assertEqual(red["decision"]["status"], "fail")
        (repo / "app.py").write_text(
            "def add_capped(limit: int, current: int, req: int) -> int:\n"
            "    if req < 0 or current + req > limit:\n"
            "        raise ValueError('limit exceeded')\n"
            "    return current + req\n",
            encoding="utf-8",
        )
        rep = core_run(repo, task_id=tid, task=task["intent"], review_runners={"data_money": lambda role: []})
        self.assertEqual(rep["decision"]["status"], "pass")
        ok_cycle = rep["review"]
        self.assertEqual(ok_cycle["status"], "pass")
        self.assertTrue(ok_cycle["resolved"])
        self.assertNotEqual(ok_cycle["new_diff_sha256"], old_diff)
        self.assertIn("code_review", ok_cycle["invalidated_reviews"])
        self.assertEqual(ok_cycle["re_review_record"]["open_blocking_count"], 0)
        self.assertEqual(list_open_review_findings(repo, tid, blocking_only=True), [])

    def test_rereview_cannot_drop_findings_or_claim_repairs_from_flags(self) -> None:
        repo = _make_git_project(self.base)
        task = start_task(repo, intent="Fix refund guard", actor="alice")
        tid = task["task_id"]
        finding = {
            "id": "F-1",
            "domain": "auth",
            "severity": "critical",
            "summary": "Missing guard",
            "repro": "anonymous refund",
        }
        rec = run_independent_review(repo, tid, findings=[finding])
        with self.assertRaises(ValueError):
            run_independent_review(repo, tid, findings=[dict(finding, status="resolved")])
        with self.assertRaises(ValueError):
            run_independent_review(repo, tid, findings=[dict(finding, severity="low")])
        (repo / "app.py").write_text("# unrelated change")
        again = run_independent_review(
            repo, tid, domains=["auth", "ux"], reviewer_runners={"ux": lambda role: []}
        )
        self.assertEqual(again["review_basis"], "self_review")
        self.assertEqual([r["domain"] for r in again["roles"]], ["ux"])
        self.assertEqual(again["findings"], rec["findings"])
        self.assertTrue(list_open_review_findings(repo, tid)[0]["stale"])
        result = execute_finding_repair_cycle(
            repo,
            tid,
            finding_id="F-1",
            regression_test_failed=True,
            fix_applied=True,
            verify_passed=True,
            re_review_runners={"auth": lambda role: []},
        )
        self.assertFalse(result["resolved"])
        self.assertIn("red_regression_test", result["missing_steps"])

    def test_finding_repair_budget_exhaustion_prevents_infinite_loop(self) -> None:
        repo = _make_git_project(self.base)
        task = start_task(repo, intent="Fix auth bypass", actor="alice")
        tid = task["task_id"]

        run_independent_review(
            repo,
            tid,
            review_scope="code_review",
            domains=["auth"],
            reviewer_id="reviewer-auth-1",
            findings=[
                {
                    "id": "F-AUTH-1",
                    "domain": "auth",
                    "severity": "critical",
                    "summary": "Frozen account can still invoke payout",
                    "repro": "POST /payout with frozen user token returns 200",
                }
            ],
        )

        # Exhaust max_attempts_per_fingerprint=2 by making different edits that still fail verify
        for idx in range(2):
            (repo / "app.py").write_text(f"# attempt {idx}\n", encoding="utf-8")
            res = execute_finding_repair_cycle(
                repo,
                tid,
                finding_id="F-AUTH-1",
                regression_test_failed=True,
                fix_applied=True,
                verify_passed=False,
                max_attempts_per_fingerprint=2,
            )
            self.assertFalse(res["resolved"])

        # 3rd attempt MUST escalate cleanly rather than looping infinitely
        (repo / "app.py").write_text("# attempt 3\n", encoding="utf-8")
        esc = execute_finding_repair_cycle(
            repo,
            tid,
            finding_id="F-AUTH-1",
            regression_test_failed=True,
            fix_applied=True,
            verify_passed=False,
            max_attempts_per_fingerprint=2,
        )
        self.assertTrue(esc["escalated"])
        self.assertEqual(esc["blocked_reason"], "repair_budget_exhausted")

        # Work item now reflects escalation to human owner
        items = build_repair_work_items(repo, tid, max_attempts_per_fingerprint=2)
        f_wi = next(it for it in items if it["work_item_id"] == "wi-review-finding-F-AUTH-1")
        self.assertEqual(f_wi["reason_code"], "repair_budget_exhausted")
        self.assertEqual(f_wi["required_authority"], "human_user")


class DistinctVerdictsAndCompletionGatingTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self._old_key = os.environ.get("INDRALOOM_REVIEW_SIGNING_KEY")
        os.environ["INDRALOOM_REVIEW_SIGNING_KEY"] = "test-review-secret-key-v232"

    def tearDown(self) -> None:
        if self._old_key is None:
            os.environ.pop("INDRALOOM_REVIEW_SIGNING_KEY", None)
        else:
            os.environ["INDRALOOM_REVIEW_SIGNING_KEY"] = self._old_key
        self._tmp.cleanup()

    def test_verdict_dimension_mapping_fail_inconclusive_blocked_na_and_waived(self) -> None:
        v_fail = classify_verdict_dimensions(
            technical_verdict="fail",
            completion="denied",
            workflow_status="repair_required",
            release_authorization="denied",
        )
        self.assertEqual(v_fail["technical_classification"], "FAIL")
        self.assertEqual(v_fail["workflow_completion"], "incomplete")
        self.assertEqual(v_fail["release_authorization"], "not_authorized")

        v_inc = classify_verdict_dimensions(
            technical_verdict="inconclusive",
            completion="blocked",
            workflow_status="incomplete",
            release_authorization="not_requested",
        )
        self.assertEqual(v_inc["technical_classification"], "INCONCLUSIVE")
        self.assertEqual(v_inc["workflow_completion"], "incomplete")
        self.assertEqual(v_inc["release_authorization"], "not_authorized")

        v_blk = classify_verdict_dimensions(
            technical_verdict="inconclusive",
            completion="blocked",
            workflow_status="blocked",
            release_authorization="not_requested",
            has_external_blocker=True,
        )
        self.assertEqual(v_blk["technical_classification"], "BLOCKED")
        self.assertEqual(v_blk["workflow_completion"], "blocked")

        v_na = classify_verdict_dimensions(
            technical_verdict="not_applicable",
            completion="granted",
            workflow_status="completed",
            release_authorization="not_requested",
        )
        self.assertEqual(v_na["technical_classification"], "N/A")
        self.assertEqual(v_na["workflow_completion"], "granted")
        self.assertEqual(v_na["release_authorization"], "not_authorized")

        v_waived = classify_verdict_dimensions(
            technical_verdict="pass",
            completion="granted",
            workflow_status="completed",
            release_authorization="not_requested",
            review_waived=True,
        )
        self.assertEqual(v_waived["release_authorization"], "waived_not_release_eligible")

        v_auth = classify_verdict_dimensions(
            technical_verdict="pass",
            completion="granted",
            workflow_status="completed",
            release_authorization="granted",
        )
        self.assertEqual(v_auth["release_authorization"], "authorized")

    def test_completion_refuses_open_critical_finding_and_stale_review_and_self_review(self) -> None:
        repo = _make_git_project(self.base)
        task = start_task(repo, intent="Fix small bug in helper guard", actor="alice")
        tid = task["task_id"]
        store = ExternalArtifactStore(repo)

        # Complete bugfix workflow stages
        repro_ref = store.put(
            task_id=tid,
            kind="artifact",
            name="repro.json",
            data=json.dumps(
                {
                    "reproduction": "add_capped(100, 80, 50)",
                    "root_cause": "missing cap",
                    "sources": ["app.py"],
                    "acceptance_criteria": ["refund never exceeds paid"],
                }
            ),
        )["ref"]
        submit_checkpoint(repo, tid, stage="bugfix:reproduce", artifact=repro_ref, actor="alice")

        (repo / "app.py").write_text(
            "def add_capped(limit: int, current: int, req: int) -> int:\n"
            "    if current + req > limit:\n"
            "        raise ValueError('cap exceeded')\n"
            "    return current + req\n",
            encoding="utf-8",
        )
        fix_ref = store.put(
            task_id=tid,
            kind="artifact",
            name="fix.json",
            data=json.dumps({"modified_files": ["app.py"], "summary": "Add cap check"}),
        )["ref"]
        submit_checkpoint(repo, tid, stage="bugfix:fix", artifact=fix_ref, actor="alice")

        rep = core_run(repo, task_id=tid, task=task["intent"])
        self.assertEqual(rep["decision"]["status"], "pass")
        submit_checkpoint(repo, tid, stage="bugfix:verify", artifact=rep["report_ref"], actor="alice")

        # 1. Record an open critical finding -> completion MUST be refused and finding MUST NOT disappear!
        run_independent_review(
            repo,
            tid,
            review_scope="code_review",
            domains=["data_money"],
            reviewer_id="reviewer-1",
            findings=[
                {
                    "id": "F-NEG-REQ",
                    "domain": "data_money",
                    "severity": "critical",
                    "summary": "Negative req bypasses cap check",
                    "repro": "add_capped(100, 80, -50) returns 30",
                }
            ],
        )
        ev_open = evaluate_completion(repo, tid)
        self.assertNotEqual(ev_open["completion"], "granted")
        self.assertEqual(ev_open["workflow_completion"], "incomplete")
        self.assertEqual(len(ev_open["open_review_findings"]), 1)
        self.assertEqual(ev_open["open_review_findings"][0]["id"], "F-NEG-REQ")
        self.assertIn("open_review_finding:critical:F-NEG-REQ", ev_open["reasons"])

        fin_blocked = finish_task(repo, tid)
        self.assertIsNone(fin_blocked["receipt"])
        self.assertEqual(len(fin_blocked["open_review_findings"]), 1)

        empty = run_independent_review(repo, tid, reviewer_id="reviewer-2", findings=[])
        self.assertEqual(empty["roles"], [])
        self.assertEqual(empty["open_blocking_count"], 1)
        self.assertIsNone(finish_task(repo, tid)["receipt"])
        with self.assertRaises(ValueError):
            update_finding_status(
                repo, tid, "F-NEG-REQ", status="resolved", resolution_evidence={"pass": True}
            )
        # 2. Fix and run clean independent review -> completion granted with distinct verdicts + host boundary!
        with (repo / "tests/test_app.py").open("a") as test:
            test.write(
                '    def test_negative(self):\n        with self.assertRaises(ValueError, msg="F-NEG-REQ"):\n            add_capped(100, 80, -50)\n'
            )
        red = core_run(repo, task_id=tid, task=task["intent"])
        self.assertEqual(red["decision"]["status"], "fail")
        (repo / "app.py").write_text(
            "def add_capped(limit: int, current: int, req: int) -> int:\n"
            "    if req < 0 or current + req > limit:\n"
            "        raise ValueError('invalid amount')\n"
            "    return current + req\n",
            encoding="utf-8",
        )
        check_checkpoints_freshness(repo, tid, persist_invalidation=True)
        fix2_ref = store.put(
            task_id=tid,
            kind="artifact",
            name="fix2.json",
            data=json.dumps({"modified_files": ["app.py"], "summary": "Reject negative req and cap"}),
        )["ref"]
        submit_checkpoint(repo, tid, stage="bugfix:fix", artifact=fix2_ref, actor="alice")
        rep2 = core_run(repo, task_id=tid, task=task["intent"])
        submit_checkpoint(repo, tid, stage="bugfix:verify", artifact=rep2["report_ref"], actor="alice")
        invalidate_stale_reviews(repo, tid)
        run_independent_review(repo, tid, domains=["data_money"], reviewer_id="reviewer-2", findings=[])
        self.assertIsNone(finish_task(repo, tid)["receipt"])
        cycle = execute_finding_repair_cycle(
            repo, tid, finding_id="F-NEG-REQ", re_review_runners={"data_money": lambda role: []}
        )
        self.assertTrue(cycle["resolved"], cycle)

        fin_ok = finish_task(repo, tid)
        self.assertEqual(fin_ok["completion"], "granted", fin_ok.get("reasons"))
        self.assertEqual(fin_ok["workflow_completion"], "granted")
        self.assertEqual(fin_ok["technical_verdict"], "pass")
        self.assertEqual(fin_ok["release_authorization"], "not_requested")
        self.assertEqual(fin_ok["release_authorization_status"], "not_authorized")
        self.assertEqual(fin_ok["verdicts"]["technical_classification"], "PASS")
        self.assertEqual(fin_ok["verdicts"]["workflow_completion"], "granted")
        self.assertEqual(fin_ok["verdicts"]["release_authorization"], "not_authorized")
        self.assertEqual(fin_ok["host_enforcement_boundary"]["mechanism"], "local_files_only")
        self.assertFalse(fin_ok["host_enforcement_boundary"]["can_prevent_premature_host_exit"])
        self.assertIsNotNone(fin_ok["host_enforcement_boundary"]["limitation"])

        # Audit passes on current snapshot
        aud = audit_completion_receipt(repo, fin_ok["receipt_ref"], expected_task_id=tid)
        self.assertTrue(aud["valid"])
        self.assertEqual(aud["workflow_completion"], "granted")

        # 3. If a new open critical finding is recorded on the same snapshot, audit MUST reject the receipt!
        run_independent_review(
            repo,
            tid,
            review_scope="code_review",
            domains=["auth"],
            reviewer_id="reviewer-3",
            findings=[
                {
                    "id": "F-POST-1",
                    "domain": "auth",
                    "severity": "high",
                    "summary": "Missing caller role check",
                    "repro": "unauthenticated user invokes add_capped()",
                }
            ],
        )
        with self.assertRaisesRegex(ValueError, "open critical/high review findings"):
            audit_completion_receipt(repo, fin_ok["receipt_ref"], expected_task_id=tid)

    def test_completion_refuses_self_review_for_high_risk_independent_obligation(self) -> None:
        repo = _make_git_project(self.base)
        task = start_task(repo, intent="Fix payment escrow refund conservation", actor="alice")
        tid = task["task_id"]
        self.assertTrue(task["route"]["review_policy"]["independent_required"])

        # Host without subagent support records honest self_review -> completion gate MUST refuse!
        rec = run_independent_review(
            repo,
            tid,
            review_scope="code_review",
            host_supports_subagents=False,
            findings=[],
        )
        self.assertEqual(rec["review_basis"], "self_review")

        ev = evaluate_completion(repo, tid)
        self.assertNotEqual(ev["completion"], "granted")
        self.assertIn("self_review_cannot_satisfy_independent_review:code_review", ev["reasons"])
        self.assertEqual(ev["release_authorization_status"], "waived_not_release_eligible")

    def test_waived_review_marks_waived_not_release_eligible(self) -> None:
        repo = _make_git_project(
            self.base,
            review_toml='[review]\nmode = "off"\nreason = "Solo spike waiver"',
        )
        task = start_task(repo, intent="Fix small bug in helper clamp", actor="alice")
        tid = task["task_id"]
        store = ExternalArtifactStore(repo)

        repro_ref = store.put(
            task_id=tid,
            kind="artifact",
            name="repro.json",
            data=json.dumps(
                {
                    "reproduction": "add_capped(100, 0, -1)",
                    "root_cause": "negative",
                    "sources": ["app.py"],
                    "acceptance_criteria": ["refund never negative"],
                }
            ),
        )["ref"]
        submit_checkpoint(repo, tid, stage="bugfix:reproduce", artifact=repro_ref, actor="alice")
        (repo / "app.py").write_text(
            "def add_capped(limit: int, current: int, req: int) -> int:\n    return max(0, current + req)\n",
            encoding="utf-8",
        )
        fix_ref = store.put(
            task_id=tid,
            kind="artifact",
            name="fix.json",
            data=json.dumps({"modified_files": ["app.py"], "summary": "Clamp negative"}),
        )["ref"]
        submit_checkpoint(repo, tid, stage="bugfix:fix", artifact=fix_ref, actor="alice")
        rep = core_run(repo, task_id=tid, task=task["intent"])
        submit_checkpoint(repo, tid, stage="bugfix:verify", artifact=rep["report_ref"], actor="alice")

        fin_patch = finish_task(repo, tid)
        self.assertEqual(fin_patch["completion"], "granted")
        self.assertEqual(fin_patch["release_authorization_status"], "waived_not_release_eligible")
        self.assertEqual(fin_patch["verdicts"]["release_authorization"], "waived_not_release_eligible")

        # Requesting release on a waived review MUST be denied!
        fin_rel = finish_task(repo, tid, release_requested=True)
        self.assertNotEqual(fin_rel["completion"], "granted")
        self.assertEqual(fin_rel["release_authorization"], "denied")
        self.assertEqual(fin_rel["release_authorization_status"], "waived_not_release_eligible")
        self.assertIn("waived_review_not_release_eligible", fin_rel["reasons"])

    def test_host_enforcement_boundary_distinguishes_hook_vs_local_files_only(self) -> None:
        repo = _make_git_project(self.base)
        b_local = describe_host_enforcement_boundary(repo, enforcement="local-enforce")
        self.assertEqual(b_local["mechanism"], "local_files_only")
        self.assertFalse(b_local["host_hook_enforced"])
        self.assertFalse(b_local["can_prevent_premature_host_exit"])
        self.assertIn("Local-files-only", b_local["limitation"])

        # Simulate an enforced host hook installation record
        inst_dir = runtime_subdir(repo, "state", create=True) / "installations"
        inst_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_json(
            inst_dir / "claude-code.json",
            {"host": "claude-code", "enforcement": "local-enforce", "host_capability": "enforced"},
        )
        b_hook = describe_host_enforcement_boundary(repo, enforcement="local-enforce")
        self.assertEqual(b_hook["mechanism"], "hook_and_runtime")
        self.assertTrue(b_hook["host_hook_enforced"])
        self.assertTrue(b_hook["can_prevent_premature_host_exit"])
        self.assertIsNone(b_hook["limitation"])

        # In advisory mode even with hook installed, host hook is not enforced
        b_adv = describe_host_enforcement_boundary(repo, enforcement="advisory")
        self.assertEqual(b_adv["mechanism"], "local_files_only")
        self.assertFalse(b_adv["host_hook_enforced"])


if __name__ == "__main__":
    unittest.main()
