"""Milestone A2 Track 2A tests: S01 Task Sessions, S02 Adaptive SDLC Router, S03 Human Decisions."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from indraloom.decisions import (
    get_question,
    get_task_readiness,
    list_decisions,
    list_questions,
    raise_question,
    record_decision,
    summarize_question_packet,
)
from indraloom.governance import sign_record_payload
from indraloom.router import compose_workflows, override_route, reclassify_task, route_task
from indraloom.tasks import (
    RevisionConflictError,
    TaskDisambiguationError,
    acquire_step_lease,
    append_task_event,
    bump_attempt_on_input_change,
    cancel_task,
    check_rebind,
    create_task,
    list_tasks,
    load_task,
    override_task_route,
    pause_task,
    rebind_task,
    reclassify_task_session,
    record_task_checkpoint,
    release_step_lease,
    resolve_task,
    resume_task,
    start_task,
)
from indraloom.workflow import BUILTINS, list_workflows, workflow, workflow_preview

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMAS_DIR = REPO_ROOT / "schemas" / "sdlc"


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
    (repo / "README.md").write_text("# Sample Project\n\nPlain docs.\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "initial")


def _assert_matches_schema(testcase: unittest.TestCase, obj: dict, schema_name: str) -> None:
    schema = json.loads((SCHEMAS_DIR / schema_name).read_text(encoding="utf-8"))
    for req in schema["required"]:
        testcase.assertIn(req, obj, f"{schema_name} missing required key {req!r}")
    props = schema["properties"]
    for key, spec in props.items():
        if key not in obj:
            continue
        val = obj[key]
        if "const" in spec:
            testcase.assertEqual(val, spec["const"], f"{schema_name}.{key}")
        if "enum" in spec:
            testcase.assertIn(val, spec["enum"], f"{schema_name}.{key}")
        if "pattern" in spec and isinstance(val, str):
            testcase.assertRegex(val, spec["pattern"], f"{schema_name}.{key}")
        if spec.get("type") == "integer":
            testcase.assertIs(type(val), int, f"{schema_name}.{key}")
            if "minimum" in spec:
                testcase.assertGreaterEqual(val, spec["minimum"], f"{schema_name}.{key}")
        elif spec.get("type") == "string":
            testcase.assertIsInstance(val, str, f"{schema_name}.{key}")
            if "minLength" in spec:
                testcase.assertGreaterEqual(len(val), spec["minLength"], f"{schema_name}.{key}")
        elif spec.get("type") == "array":
            testcase.assertIsInstance(val, list, f"{schema_name}.{key}")
        elif spec.get("type") == "boolean":
            testcase.assertIs(type(val), bool, f"{schema_name}.{key}")


class V23TasksRouterDecisionsTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="indraloom-a2-")
        self.addCleanup(self._tmp.cleanup)
        self.td = Path(self._tmp.name).resolve()
        self._prev_home = os.environ.get("INDRALOOM_HOME")
        self._prev_mode = os.environ.get("INDRALOOM_STORAGE_MODE")
        os.environ["INDRALOOM_HOME"] = str(self.td / "indraloom_home")
        os.environ["INDRALOOM_STORAGE_MODE"] = "external"

        self.repo = self.td / "company_repo"
        _init_repo(self.repo)

    def tearDown(self) -> None:
        if self._prev_home is None:
            os.environ.pop("INDRALOOM_HOME", None)
        else:
            os.environ["INDRALOOM_HOME"] = self._prev_home
        if self._prev_mode is None:
            os.environ.pop("INDRALOOM_STORAGE_MODE", None)
        else:
            os.environ["INDRALOOM_STORAGE_MODE"] = self._prev_mode

    def test_builtin_workflows_include_new_templates_and_preserve_existing(self) -> None:
        expected = {
            "lifecycle",
            "design",
            "bugfix",
            "refactor",
            "feature",
            "design-sprint",
            "assurance",
            "research",
            "trivial-docs",
            "migration",
            "release",
            "incident",
        }
        self.assertEqual(set(BUILTINS), expected)
        listed = {w["name"]: w for w in list_workflows(self.repo)}
        self.assertTrue(expected.issubset(listed.keys()))
        for name in ("research", "trivial-docs", "migration", "release", "incident"):
            prev = workflow_preview(self.repo, name)
            self.assertEqual(prev["status"], "not_started")
            self.assertTrue(prev["ready"])

    def test_s02_router_classification_parity_and_composition(self) -> None:
        # 1. Read-only research query (repo has NO indraloom.toml)
        r_read = route_task(self.repo, intent="Explain how add() works in app.py?")
        _assert_matches_schema(self, r_read, "route.schema.json")
        self.assertEqual(r_read["workflows"], ["research"])
        self.assertEqual(r_read["risk"], "read_only")
        self.assertEqual(r_read["deliverable"], "answer_only")
        self.assertEqual(r_read["verification_applicability"], "not_applicable")
        self.assertTrue(r_read["verification_applicability_reasons"])

        # Same-input route parity
        r_read_2 = route_task(self.repo, intent="Explain how add() works in app.py?")
        self.assertEqual(r_read["route_digest"], r_read_2["route_digest"])
        self.assertEqual(r_read, r_read_2)

        # Read-only query with explicit code deliverable must NOT stay read_only
        r_read_code = route_task(
            self.repo,
            intent="Explain how add() works in app.py",
            deliverable="patch_ready",
        )
        self.assertNotEqual(r_read_code["risk"], "read_only")
        self.assertNotEqual(r_read_code["workflows"], ["research"])

        # 2. Low-risk typo/docs (no formal/lifecycle bloat)
        r_typo = route_task(
            self.repo,
            intent="Fix typo in README.md",
            changed_override=["README.md"],
        )
        _assert_matches_schema(self, r_typo, "route.schema.json")
        self.assertEqual(r_typo["workflows"], ["trivial-docs"])
        self.assertEqual(r_typo["risk"], "low")
        self.assertEqual(r_typo["verification_applicability"], "not_applicable")

        # 3. Docs containing financial/policy rules escalate!
        (self.repo / "docs").mkdir()
        (self.repo / "docs" / "billing_rules.md").write_text(
            "# Rules\nREQ-BUDGET-1: Daily budget limit MUST reset at 00:00 UTC and never allow overdraft.\n",
            encoding="utf-8",
        )
        r_policy_doc = route_task(
            self.repo,
            intent="Update docs/billing_rules.md",
            changed_override=["docs/billing_rules.md"],
        )
        self.assertEqual(r_policy_doc["workflows"], ["lifecycle", "assurance"])
        self.assertIn(r_policy_doc["risk"], ("high", "critical"))
        self.assertEqual(r_policy_doc["verification_applicability"], "required")

        # 4. Bugfix, Refactor, Feature
        r_bug = route_task(self.repo, intent="Fix crash when input is empty", changed_override=["app.py"])
        self.assertEqual(r_bug["workflows"], ["bugfix"])
        self.assertEqual(r_bug["risk"], "medium")
        self.assertEqual(r_bug["verification_applicability"], "required")

        r_ref = route_task(
            self.repo, intent="Refactor helper functions in app.py", changed_override=["app.py"]
        )
        self.assertEqual(r_ref["workflows"], ["refactor"])
        self.assertEqual(r_ref["risk"], "medium")

        r_feat = route_task(self.repo, intent="Add CSV export command", changed_override=["app.py"])
        self.assertEqual(r_feat["workflows"], ["feature"])
        self.assertEqual(r_feat["risk"], "medium")

        # 5. UI/UX + implementation composition
        r_ui = route_task(
            self.repo,
            intent="Build responsive dashboard screen with keyboard accessibility",
            changed_override=["ui/dashboard.tsx"],
        )
        _assert_matches_schema(self, r_ui, "route.schema.json")
        self.assertEqual(r_ui["workflows"], ["design", "feature"])
        self.assertTrue(any(sid.startswith("design:") for sid in r_ui["required_stages"]))
        self.assertTrue(any(sid.startswith("feature:") for sid in r_ui["required_stages"]))
        self.assertTrue(r_ui["parallel_groups"])

        # 6. High-risk domains: budget, recovery, migration, concurrency, ledger, payment, auth
        for domain_intent in (
            "Add daily budget limits",
            "Fix crash recovery reconciliation",
            "Add concurrency lock lease",
            "Implement ledger payment settlement",
            "Add RBAC auth middleware",
        ):
            r_hr = route_task(self.repo, intent=domain_intent)
            _assert_matches_schema(self, r_hr, "route.schema.json")
            self.assertIn("lifecycle", r_hr["workflows"])
            self.assertIn("assurance", r_hr["workflows"])
            self.assertIn(r_hr["risk"], ("high", "critical"))
            self.assertTrue(r_hr["review_policy"]["independent_required"])

        # Migration with SQL touched
        r_mig = route_task(
            self.repo,
            intent="Add budget ledger schema migration",
            changed_override=["migrations/001_budget.sql"],
        )
        self.assertEqual(r_mig["workflows"], ["lifecycle", "assurance", "migration"])
        self.assertEqual(r_mig["risk"], "critical")

        # 7. Release & Incident
        r_rel = route_task(
            self.repo,
            intent="Prepare production release v2.3",
            deliverable="release_ready",
        )
        self.assertIn("release", r_rel["workflows"])
        self.assertEqual(r_rel["deliverable"], "release_ready")
        self.assertTrue(any("release" in s for s in r_rel["required_stages"]))

        r_inc = route_task(self.repo, intent="Mitigate SEV1 production outage in worker")
        self.assertIn("incident", r_inc["workflows"])
        self.assertIn(r_inc["risk"], ("high", "critical"))

        # 8. Unclear intent on clean tree defaults conservative (never trivial)
        r_ambig = route_task(self.repo, intent="Handle the update", changed_override=[])
        self.assertNotEqual(r_ambig["workflows"], ["trivial-docs"])
        self.assertEqual(r_ambig["workflows"], ["lifecycle"])
        self.assertEqual(r_ambig["verification_applicability"], "required")

        # 9. Deterministic risk floor: agent_hints can escalate, never weaken
        r_hints = route_task(
            self.repo,
            intent="Add daily budget limits",
            deliverable="release_ready",
            agent_hints={
                "risk": "low",
                "deliverable": "answer_only",
                "verification_applicability": "not_applicable",
                "skip_stages": ["assurance:review", "lifecycle:release"],
                "workflows": ["migration"],
            },
        )
        self.assertIn(r_hints["risk"], ("high", "critical"))
        self.assertEqual(r_hints["deliverable"], "release_ready")
        self.assertEqual(r_hints["verification_applicability"], "required")
        self.assertIn("migration", r_hints["workflows"])
        self.assertIn("assurance:review", r_hints["required_stages"])
        self.assertIn("lifecycle:release", r_hints["required_stages"])
        self.assertTrue(r_hints["agent_hints_applied"]["rejected"])

        # 10. Cycle detection in multi-workflow composition
        with self.assertRaises(ValueError):
            compose_workflows(
                self.repo,
                ["bugfix", "feature"],
                extra_edges=[("bugfix:reproduce", "feature:review"), ("feature:plan", "bugfix:verify")],
            )

    def test_s02_midflight_reclassification_and_override_guards(self) -> None:
        snap = start_task(
            self.repo,
            task_id="typo-to-sql",
            intent="Fix typo in currency label in README.md",
            changed_override=["README.md"],
        )
        self.assertEqual(snap["route"]["workflows"], ["trivial-docs"])
        self.assertEqual(snap["risk"], "low")

        # Mid-flight: touches SQL migration file -> auto-escalates to lifecycle + assurance + migration
        reclassified = reclassify_task_session(
            self.repo,
            "typo-to-sql",
            changed_override=["README.md", "migrations/002_currency_label.sql"],
        )
        self.assertEqual(
            reclassified["route"]["workflows"],
            ["trivial-docs", "lifecycle", "assurance", "migration"],
        )
        self.assertIn(reclassified["risk"], ("high", "critical"))
        self.assertEqual(reclassified["route"]["verification_applicability"], "required")
        self.assertTrue(reclassified["route"]["stop_sensitive_changes"])
        self.assertEqual(
            reclassified["route"]["preserved_obligations"],
            snap["route"]["required_stages"],
        )
        # Task-scoped workflows started for newly added workflows
        self.assertEqual(workflow_preview(self.repo, "migration", task_id="typo-to-sql")["status"], "active")

        # Weak overrides MUST be blocked
        for bad_kwargs in (
            {
                "skip_stages": ["assurance:review"],
                "rationale": "skip it",
                "authority": "maintainer",
                "trust_level": "interactive_user",
            },
            {
                "skip_stages": ["assurance:review"],
                "rationale": "Valid length rationale here",
                "authority": "agent",
                "trust_level": "interactive_user",
            },
            {
                "skip_stages": ["assurance:review"],
                "rationale": "Valid length rationale here",
                "authority": "maintainer",
                "trust_level": "proposal",
            },
            {
                "skip_stages": ["assurance:review"],
                "rationale": "Valid length rationale here",
                "authority": "user",
                "trust_level": "interactive_user",
            },
        ):
            with self.assertRaises(ValueError):
                override_route(self.repo, reclassified, **bad_kwargs)

        # Cannot skip mandatory release stage on release_ready task
        rel_snap = create_task(
            self.repo,
            task_id="rel-01",
            intent="Release v2.3",
            deliverable="release_ready",
        )
        _assert_matches_schema(self, rel_snap, "task.schema.json")
        # Direct reclassify_task with checkpoint_event preserves old obligations
        re_direct = reclassify_task(
            self.repo,
            snap,
            checkpoint_event={"changed": ["migrations/003.sql"]},
        )
        self.assertIn("migration", re_direct["workflows"])
        with self.assertRaises(ValueError):
            override_task_route(
                self.repo,
                "rel-01",
                skip_stages=["release:operator_approval"],
                rationale="Trying to skip release approval even with maintainer",
                authority="maintainer",
                trust_level="interactive_user",
            )

        # Legitimate authorized maintainer override on non-release stage succeeds
        ok_override = override_task_route(
            self.repo,
            "typo-to-sql",
            skip_stages=["lifecycle:discover"],
            rationale="Discovery already captured in linked incident postmortem #42",
            authority="maintainer",
            trust_level="interactive_user",
        )
        self.assertNotIn("lifecycle:discover", ok_override["required_stages"])
        self.assertIn("assurance:review", ok_override["required_stages"])

    def test_s01_concurrent_isolation_cas_idempotency_crash_recovery_leases_rebind_attempt_redaction(
        self,
    ) -> None:
        # 1. Create two concurrent tasks on the SAME workflow ("bugfix")
        t1 = start_task(
            self.repo,
            task_id="bug-alpha",
            intent="Fix bug for user alice@example.com with token=sk-secret1234567890",
            changed_override=["app.py"],
        )
        _assert_matches_schema(self, t1, "task.schema.json")
        # Redaction check on persisted intent
        self.assertNotIn("alice@example.com", t1["intent"])
        self.assertNotIn("sk-secret1234567890", t1["intent"])

        t2 = start_task(
            self.repo,
            task_id="bug-beta",
            intent="Fix bug in formatting",
            changed_override=["app.py"],
        )
        self.assertEqual(t1["route"]["workflows"], ["bugfix"])
        self.assertEqual(t2["route"]["workflows"], ["bugfix"])

        # Complete step in bug-alpha's task-scoped workflow -> bug-beta must remain untouched
        (self.repo / "repro.txt").write_text("repro\n", encoding="utf-8")
        workflow(self.repo, "complete", "bugfix", step="reproduce", artifact="repro.txt", task_id="bug-alpha")
        self.assertEqual(workflow_preview(self.repo, "bugfix", task_id="bug-alpha")["next"], "fix")
        self.assertEqual(workflow_preview(self.repo, "bugfix", task_id="bug-beta")["next"], "reproduce")

        # Ambiguous active tasks -> resolve_task(None) MUST raise TaskDisambiguationError, never auto-pick last
        with self.assertRaises(TaskDisambiguationError):
            resolve_task(self.repo)
        self.assertEqual(len(list_tasks(self.repo, active_only=True)), 2)

        # 2. CAS expected_revision & idempotent request_id
        ev_snap = append_task_event(
            self.repo,
            "bug-alpha",
            event_type="status_changed",
            payload={"status": "active", "reason": "Confirmed triage"},
            expected_revision=t1["revision"],
            request_id="req-100",
        )
        self.assertEqual(ev_snap["revision"], t1["revision"] + 1)
        # Idempotent retry with same request_id returns without incrementing revision
        ev_retry = append_task_event(
            self.repo,
            "bug-alpha",
            event_type="status_changed",
            payload={"status": "active", "reason": "Confirmed triage"},
            expected_revision=t1["revision"],
            request_id="req-100",
        )
        self.assertEqual(ev_retry["revision"], ev_snap["revision"])

        # Stale expected_revision fails with RevisionConflictError
        with self.assertRaises(RevisionConflictError):
            append_task_event(
                self.repo,
                "bug-alpha",
                event_type="status_changed",
                payload={"status": "paused", "reason": "stale"},
                expected_revision=t1["revision"],
                request_id="req-101",
            )

        # 3. Raw chat omission & secret redaction in events
        chat_snap = append_task_event(
            self.repo,
            "bug-alpha",
            event_type="note_added",
            payload={
                "note": "Authorization: Bearer my-secret-jwt-token and user@corp.example",
                "raw_chat": [{"role": "user", "text": "giant private chat dump"}],
            },
            request_id="req-redact",
        )
        tdir = Path(os.environ["INDRALOOM_HOME"]) / "state" / "worktrees"
        events_files = list(tdir.glob("*/state/tasks/bug-alpha/events.jsonl"))
        self.assertEqual(len(events_files), 1)
        raw_log = events_files[0].read_text(encoding="utf-8")
        self.assertNotIn("my-secret-jwt-token", raw_log)
        self.assertNotIn("user@corp.example", raw_log)
        self.assertNotIn("giant private chat dump", raw_log)
        self.assertIn("[OMITTED_RAW_CHAT]", raw_log)

        # 4. Crash recovery: remove snapshot.json and verify load_task recovers exact revision from events.jsonl
        snap_file = events_files[0].parent / "snapshot.json"
        snap_file.unlink()
        recovered = load_task(self.repo, "bug-alpha")
        self.assertEqual(recovered["revision"], chat_snap["revision"])
        self.assertFalse(snap_file.exists(), "load_task must be read-only")

        # 5. Subagent step lease contention, TTL expiry, and non-approval authority
        t0 = datetime(2026, 12, 13, 12, 0, 0, tzinfo=timezone.utc)
        leased = acquire_step_lease(
            self.repo,
            "bug-alpha",
            stage="bugfix:fix",
            holder="subagent-1",
            ttl_seconds=60,
            now_utc=t0,
        )
        self.assertFalse(leased["leases"]["bugfix:fix"]["approval_authority"])
        self.assertFalse(leased["leases"]["bugfix:fix"]["can_approve"])
        with self.assertRaises(ValueError):
            acquire_step_lease(
                self.repo,
                "bug-alpha",
                stage="bugfix:fix",
                holder="subagent-2",
                ttl_seconds=60,
                now_utc=t0 + timedelta(seconds=30),
            )
        # Expired lease can be claimed by subagent-2
        leased2 = acquire_step_lease(
            self.repo,
            "bug-alpha",
            stage="bugfix:fix",
            holder="subagent-2",
            ttl_seconds=60,
            now_utc=t0 + timedelta(seconds=61),
        )
        self.assertEqual(leased2["leases"]["bugfix:fix"]["holder"], "subagent-2")
        released = release_step_lease(
            self.repo,
            "bug-alpha",
            stage="bugfix:fix",
            holder="subagent-2",
            now_utc=t0 + timedelta(seconds=70),
        )
        self.assertEqual(released["leases"]["bugfix:fix"]["status"], "released")

        # 6. Pause, cancel (not completed), and post-completion attempt + 1
        paused = pause_task(self.repo, "bug-beta", reason="Waiting on external info")
        self.assertEqual(paused["status"], "paused")
        resumed = resume_task(self.repo, "bug-beta")
        self.assertEqual(resumed["status"], "active")
        cancelled = cancel_task(self.repo, "bug-beta", reason="Duplicate")
        self.assertEqual(cancelled["status"], "cancelled")

        # Complete bug-alpha then bump attempt on input change
        record_task_checkpoint(
            self.repo,
            "bug-alpha",
            stage="bugfix:fix",
            checkpoint_id="cp-1",
            artifact="app.py",
            sha256="a" * 64,
        )
        append_task_event(
            self.repo,
            "bug-alpha",
            event_type="task_completed",
            payload={"status": "completed", "reason": "Finished attempt 1"},
        )
        bumped = bump_attempt_on_input_change(
            self.repo,
            "bug-alpha",
            new_intent="Fix bug for negative numbers too",
            prior_receipt_ref="rcpt-attempt-1",
            reason="Scope expanded post-completion",
        )
        self.assertEqual(bumped["attempt"], 2)
        self.assertEqual(bumped["intent_revision"], 2)
        self.assertEqual(bumped["status"], "active")
        self.assertEqual(bumped["invalidated_receipts"][0]["validity"], "invalid")
        self.assertIn("bugfix:fix", bumped["stale_checkpoints"])
        # Full history preserved in events.jsonl
        self.assertGreaterEqual(len(events_files[0].read_text(encoding="utf-8").splitlines()), 8)

        # 7. Branch / HEAD / worktree drift detection & explicit rebind
        _git(self.repo, "checkout", "-b", "feat/other")
        (self.repo / "extra.py").write_text("Z = 9\n", encoding="utf-8")
        _git(self.repo, "add", "extra.py")
        _git(self.repo, "commit", "-m", "branch change")
        drift = check_rebind(self.repo, "bug-alpha")
        self.assertTrue(drift["rebind_required"])
        self.assertIn("branch", drift["drifted_fields"])
        self.assertIn("head", drift["drifted_fields"])

        with self.assertRaises(ValueError):
            resume_task(self.repo, "bug-alpha")
        with self.assertRaises(ValueError):
            rebind_task(self.repo, "bug-alpha", confirm=False)

        rebound = rebind_task(self.repo, "bug-alpha", confirm=True, reason="Confirmed switch to feat/other")
        self.assertEqual(rebound["branch"], "feat/other")
        self.assertFalse(check_rebind(self.repo, "bug-alpha")["rebind_required"])

        # Linked worktree drift & repo_id clone drift
        wt_dir = self.td / "linked_wt"
        _git(self.repo, "worktree", "add", "-b", "wt/branch", str(wt_dir))
        wt_drift = check_rebind(wt_dir, "bug-alpha")
        self.assertTrue(wt_drift["rebind_required"])
        self.assertIn("worktree_id", wt_drift["drifted_fields"])
        with self.assertRaises(ValueError):
            load_task(wt_dir, "bug-alpha")
        wt_rebound = rebind_task(wt_dir, "bug-alpha", confirm=True, reason="Moved to linked worktree")
        self.assertEqual(wt_rebound["branch"], "wt/branch")
        self.assertFalse(check_rebind(wt_dir, "bug-alpha")["rebind_required"])

        clone_b = self.td / "clone_b"
        _git(self.td, "clone", str(self.repo), str(clone_b))
        clone_drift = check_rebind(clone_b, rebound)
        self.assertTrue(clone_drift["rebind_required"])
        self.assertIn("repo_id", clone_drift["drifted_fields"])

        # 8. CRITICAL: Zero files written under <repo>/.indraloom/ in external mode!
        self.assertFalse((self.repo / ".indraloom").exists())

    def test_s03_daily_budget_partial_revision_and_spoof_rejection(self) -> None:
        task = start_task(
            self.repo,
            task_id="daily-01",
            intent="Add daily budget limits",
        )
        self.assertEqual(task["route"]["workflows"], ["lifecycle", "assurance"])

        # Raise blocking question on lifecycle:scope with 2 sub-decisions (timezone & overnight_settlement)
        # Before lifecycle:discover is done, lifecycle:discover is an independent ready stage!
        q1 = raise_question(
            self.repo,
            "daily-01",
            stage="lifecycle:scope",
            decision_key="daily_budget_reset_and_hold_rule",
            problem="Daily budget reset boundary and overnight pending-hold attribution are unspecified.",
            evidence_refs=["app.py"],
            unknown="Timezone for 00:00 reset and which day pending hold at 23:59 -> settle 00:01 charges",
            options=[
                {
                    "id": "account_tz_booking_day",
                    "label": "Reset at account timezone midnight; attribute hold to booking day",
                    "tradeoff": "Prevents double-charging across midnight; requires storing account timezone",
                },
                {
                    "id": "utc_settlement_day",
                    "label": "Reset at 00:00 UTC; attribute to settlement day",
                    "tradeoff": "Simpler clock, but needs rollover rule if hold crosses UTC midnight",
                },
            ],
            recommendation="account_tz_booking_day",
            recommendation_reason="Prevents double-charging a user across midnight boundaries",
            severity="blocking",
            blocked_nodes=["lifecycle:scope"],
            required_authority="user",
            sub_decisions=["timezone", "overnight_settlement"],
        )
        _assert_matches_schema(self, q1, "question.schema.json")

        # Independent non-blocked stage (lifecycle:discover) remains ready!
        readiness_1 = get_task_readiness(self.repo, "daily-01")
        self.assertIn("lifecycle:discover", readiness_1["ready"])
        self.assertTrue(any(b["stage"] == "lifecycle:scope" for b in readiness_1["blocked"]))
        self.assertFalse(readiness_1["completion_allowed"])

        # When discover is completed and only blocked scope remains, raising another blocking question transitions to awaiting_user
        record_task_checkpoint(
            self.repo,
            "daily-01",
            stage="lifecycle:discover",
            checkpoint_id="cp-disc",
            artifact="app.py",
            sha256="b" * 64,
        )
        # Also test explicit block_task=True transitions status to awaiting_user
        q2 = raise_question(
            self.repo,
            "daily-01",
            stage="assurance:discover",
            decision_key="currency_rounding_mode",
            problem="Rounding rule for fractional currency amounts is unspecified.",
            evidence_refs=["app.py"],
            unknown="Half-even vs floor vs ceiling",
            options=[{"id": "half_even", "label": "Banker's rounding", "tradeoff": "Unbiased"}],
            recommendation="half_even",
            recommendation_reason="Standard accounting convention",
            severity="blocking",
            blocked_nodes=["assurance:discover"],
            block_task=True,
        )
        self.assertEqual(load_task(self.repo, "daily-01")["status"], "awaiting_user")

        packet = summarize_question_packet(self.repo, "daily-01", max_questions=3)
        self.assertEqual(packet["included_count"], 2)
        self.assertTrue(packet["can_end_turn"])
        self.assertTrue(all(q["allow_custom_or_decline"] for q in packet["questions"]))

        # Answer Q002 cleanly first
        d_q2 = record_decision(
            self.repo,
            "daily-01",
            question_id=q2["question_id"],
            answer="half_even",
            source="interactive_user",
            actor="alice",
            role="user",
            trust_level="interactive_user",
        )
        _assert_matches_schema(self, d_q2, "decision.schema.json")
        self.assertEqual(d_q2["validity"], "valid")

        # SPOOF VECTORS against Q001 (must NEVER earn 'valid' or unblock lifecycle:scope!)
        for spoof_source, spoof_role, spoof_trust, strict in (
            ("agent_paraphrase", "user", "interactive_user", False),
            ("repo_file", "user", "interactive_user", False),
            ("prompt_injection", "user", "interactive_user", False),
            ("cli_approve_flag", "user", "interactive_user", False),
            ("cli", "user", "interactive_user", True),
            ("interactive_user", "agent", "interactive_user", False),
        ):
            bad_dec = record_decision(
                self.repo,
                "daily-01",
                question_id=q1["question_id"],
                answer={"timezone": "UTC", "overnight_settlement": "booking_day"},
                source=spoof_source,
                actor="spoof",
                role=spoof_role,
                trust_level=spoof_trust,
                require_trusted_authority=strict,
            )
            _assert_matches_schema(self, bad_dec, "decision.schema.json")
            self.assertEqual(bad_dec["trust_level"], "proposal")
            self.assertIn(bad_dec["validity"], ("untrusted", "needs_confirmation"))
            self.assertEqual(get_question(self.repo, "daily-01", q1["question_id"])["status"], "open")

        # Partial answer: user answers ONLY timezone, leaving overnight_settlement open -> stays open & blocked!
        partial_dec = record_decision(
            self.repo,
            "daily-01",
            question_id=q1["question_id"],
            answer={"timezone": "America/New_York"},
            source="interactive_user",
            actor="alice",
            role="user",
            trust_level="interactive_user",
        )
        _assert_matches_schema(self, partial_dec, "decision.schema.json")
        self.assertEqual(partial_dec["validity"], "partial")
        self.assertEqual(get_question(self.repo, "daily-01", q1["question_id"])["status"], "open")
        with self.assertRaises(ValueError):
            record_task_checkpoint(
                self.repo,
                "daily-01",
                stage="lifecycle:scope",
                checkpoint_id="cp-scope",
                artifact="app.py",
                sha256="c" * 64,
            )

        # Complete answer via signed external decision
        os.environ["INDRALOOM_DECISION_KEY"] = "secret-signing-key-1"
        try:
            q1_digest = get_question(self.repo, "daily-01", q1["question_id"])["question_digest"]
            full_answer = {"timezone": "America/New_York", "overnight_settlement": "charge_booking_day"}
            sig = sign_record_payload(
                {
                    "task_id": "daily-01",
                    "question_ref": q1["question_id"],
                    "question_digest": q1_digest,
                    "normalized_answer": full_answer,
                    "actor": "alice",
                    "role": "user",
                    "scope": "task",
                },
                "INDRALOOM_DECISION_KEY",
            )
            valid_dec = record_decision(
                self.repo,
                "daily-01",
                question_id=q1["question_id"],
                answer=full_answer,
                source="signed_external",
                actor="alice",
                role="user",
                trust_level="signed_external",
                key_env="INDRALOOM_DECISION_KEY",
                signature=sig,
                affected_requirements=["REQ-BUDGET-TZ", "REQ-BUDGET-HOLD"],
                affected_tests=["test_midnight_hold_booking_day"],
                request_id="dec-q1-complete",
            )
            self.assertEqual(valid_dec["validity"], "valid")
            self.assertEqual(get_question(self.repo, "daily-01", q1["question_id"])["status"], "answered")
            self.assertEqual(load_task(self.repo, "daily-01")["status"], "active")
        finally:
            os.environ.pop("INDRALOOM_DECISION_KEY", None)

        # Complete downstream checkpoints on task & task_workflow
        record_task_checkpoint(
            self.repo,
            "daily-01",
            stage="lifecycle:scope",
            checkpoint_id="cp-scope",
            artifact="app.py",
            sha256="c" * 64,
        )
        record_task_checkpoint(
            self.repo,
            "daily-01",
            stage="lifecycle:plan",
            checkpoint_id="cp-plan",
            artifact="app.py",
            sha256="d" * 64,
        )

        # Revise the decision after work/review -> old decision superseded, downstream checkpoints & receipts stale!
        revised_dec = record_decision(
            self.repo,
            "daily-01",
            question_id=q1["question_id"],
            answer={"timezone": "UTC", "overnight_settlement": "charge_settlement_day"},
            source="interactive_user",
            actor="alice",
            role="user",
            trust_level="interactive_user",
            supersedes=valid_dec["decision_id"],
            affected_requirements=["REQ-BUDGET-TZ"],
            affected_tests=["test_midnight_hold_settlement_day"],
            affected_assumptions=["ASSUMP-ROLLOVER"],
        )
        self.assertEqual(revised_dec["validity"], "valid")
        self.assertEqual(revised_dec["supersedes"], valid_dec["decision_id"])
        decs = {d["decision_id"]: d for d in list_decisions(self.repo, "daily-01")}
        self.assertEqual(decs[valid_dec["decision_id"]]["validity"], "superseded")

        after_rev = load_task(self.repo, "daily-01")
        self.assertIn("lifecycle:scope", after_rev["stale_checkpoints"])
        self.assertIn("lifecycle:plan", after_rev["stale_checkpoints"])
        self.assertIn("lifecycle:verify", after_rev["stale_checkpoints"])
        self.assertTrue(after_rev["invalidated_receipts"])

        # Explicit user decline flow
        q3 = raise_question(
            self.repo,
            "daily-01",
            stage="lifecycle:release",
            decision_key="prod_cutover",
            problem="Confirm production rollout window.",
            evidence_refs=["app.py"],
            unknown="Approve or decline release",
            options=[{"id": "approve", "label": "Approve", "tradeoff": "Goes live"}],
            recommendation="approve",
            recommendation_reason="Readiness complete",
            severity="blocking",
            required_authority="release_owner",
        )
        dec_decline = record_decision(
            self.repo,
            "daily-01",
            question_id=q3["question_id"],
            answer="Decline production rollout for now",
            source="interactive_user",
            actor="rel_mgr",
            role="release_owner",
            trust_level="interactive_user",
            declined=True,
            decline_action="cancel",
        )
        self.assertEqual(dec_decline["validity"], "declined")
        self.assertEqual(get_question(self.repo, "daily-01", q3["question_id"])["status"], "declined")
        self.assertEqual(load_task(self.repo, "daily-01")["status"], "cancelled")
        self.assertFalse(list_questions(self.repo, "daily-01", include_closed=False))


if __name__ == "__main__":
    unittest.main()
