"""Section 3 hardening tests: semantic/structural risk, open spec discovery, batched questions & /goal, cryptographic approval authority."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from indraloom.assurance.assess import assess_risk
from indraloom.contracts import canon_digest
from indraloom.decisions import (
    APPROVAL_BASIS_AGENT_RELAY_UNVERIFIED,
    APPROVAL_BASIS_DELEGATION_VERIFIED,
    APPROVAL_BASIS_INDEPENDENT_REVIEW,
    APPROVAL_BASIS_INTERACTIVE_USER_VERIFIED,
    APPROVAL_BASIS_SELF_REVIEW,
    DEFAULT_DELEGATION_KEY_ENV,
    DEFAULT_HOST_CHANNEL_KEY_ENV,
    OS_TRUST_BOUNDARY_NOTE,
    SPEC_CHALLENGE_DIMENSIONS,
    build_spec_discovery_checklist,
    check_rule_provenance_gate,
    classify_review_basis,
    delegation_covering,
    issue_host_challenge,
    raise_question,
    record_decision,
    record_delegation,
    record_rule_provenance,
    revoke_delegation,
    sign_delegation_artifact,
    sign_host_challenge_response,
    summarize_question_packet,
    validate_default_acceptance,
    validate_important_rule_spec,
    validate_spec_discovery_record,
    verify_approval_authority,
    verify_delegation,
)
from indraloom.router import override_route, reclassify_task, route_task
from indraloom.tasks import load_task, start_task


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
    (repo / "README.md").write_text(
        "# Sample Project\n\nExample about payment flow for illustration only.\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "initial")


class HardeningRiskAndAuthorityTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="indraloom-s3-")
        self.addCleanup(tmp.cleanup)
        self.td = Path(tmp.name).resolve()
        self._saved_env = {
            k: os.environ.get(k)
            for k in (
                "INDRALOOM_HOME",
                "INDRALOOM_STORAGE_MODE",
                DEFAULT_DELEGATION_KEY_ENV,
                DEFAULT_HOST_CHANNEL_KEY_ENV,
                "INDRALOOM_DECISION_SIGNING_KEY",
            )
        }
        self.addCleanup(self._restore_env)
        os.environ["INDRALOOM_HOME"] = str(self.td / "home")
        os.environ["INDRALOOM_STORAGE_MODE"] = "external"
        os.environ[DEFAULT_DELEGATION_KEY_ENV] = "test-delegation-hmac-secret-v232"
        os.environ[DEFAULT_HOST_CHANNEL_KEY_ENV] = "test-host-channel-hmac-secret-v232"
        os.environ["INDRALOOM_DECISION_SIGNING_KEY"] = "test-decision-hmac-secret-v232"

        self.repo = self.td / "repo"
        _init_repo(self.repo)

    def _restore_env(self) -> None:
        for k, v in self._saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    # ------------------------------------------------------------------
    # 1. Semantic & structural risk assessment
    # ------------------------------------------------------------------

    def test_vietnamese_and_paraphrased_high_risk_without_english_keywords(self) -> None:
        # Combined Vietnamese prompt with NO English payment/refund/ledger keywords
        r_vn = route_task(
            self.repo,
            intent="Xây dựng hệ thống ví, ký quỹ, chi trả, xử lý tranh chấp và đấu giá",
        )
        self.assertIn(r_vn["risk"], ("high", "critical"))
        self.assertIn("lifecycle", r_vn["workflows"])
        self.assertIn("assurance", r_vn["workflows"])
        self.assertTrue(r_vn["risk_reasons"])
        self.assertTrue(r_vn["risk_signals"])

        # Each individual Vietnamese domain concept triggers high risk without English keywords
        for vn_prompt in (
            "Thiết kế ví điện tử cho người dùng",
            "Thêm luồng ký quỹ cho đơn hàng",
            "Xây dựng chức năng chi trả cho người bán",
            "Xây dựng quy trình xử lý tranh chấp giữa người mua và người bán",
            "Tạo hệ thống đấu giá trực tuyến có giữ chỗ",
        ):
            r = route_task(self.repo, intent=vn_prompt)
            self.assertIn(r["risk"], ("high", "critical"), vn_prompt)
            self.assertIn("assurance", r["workflows"], vn_prompt)
            self.assertTrue(r["risk_signals"], vn_prompt)

        # English paraphrases without payment/refund/ledger
        r_en = route_task(
            self.repo,
            intent="Build user wallet with escrow hold, seller payout, buyer dispute arbitration, and timed auction",
        )
        self.assertIn(r_en["risk"], ("high", "critical"))
        self.assertIn("assurance", r_en["workflows"])

    def test_doc_typo_mentioning_payment_example_stays_low_while_policy_doc_escalates(self) -> None:
        r_doc_with_file = route_task(
            self.repo,
            intent="Fix typo in docs/README example about payment",
            changed_override=["README.md"],
        )
        self.assertEqual(r_doc_with_file["risk"], "low")
        self.assertEqual(r_doc_with_file["workflows"], ["trivial-docs"])
        self.assertTrue(r_doc_with_file["doc_example_suppressed"])
        self.assertTrue(any(s["category"] == "doc_example_context" for s in r_doc_with_file["risk_signals"]))

        # Even without changed_override, doc typo mentioning payment example does not auto-become high
        r_doc_no_file = route_task(
            self.repo,
            intent="Fix typo in docs/README example about payment",
        )
        self.assertEqual(r_doc_no_file["risk"], "low")
        self.assertEqual(r_doc_no_file["workflows"], ["trivial-docs"])

        # Vietnamese doc typo mentioning example about payment/wallet stays low
        r_vn_doc = route_task(
            self.repo,
            intent="Sửa lỗi chính tả trong README ví dụ về thanh toán và ví",
            changed_override=["README.md"],
        )
        self.assertEqual(r_vn_doc["risk"], "low")
        self.assertEqual(r_vn_doc["workflows"], ["trivial-docs"])

        # Contrast: a doc file that actually contains financial/policy rules MUST still escalate
        (self.repo / "docs").mkdir(exist_ok=True)
        (self.repo / "docs" / "escrow_policy.md").write_text(
            "# Escrow Rules\nREQ-ESCROW-1: Escrow balance MUST never be negative and settlement shall be atomic.\n",
            encoding="utf-8",
        )
        r_policy = route_task(
            self.repo,
            intent="Update docs/escrow_policy.md",
            changed_override=["docs/escrow_policy.md"],
        )
        self.assertIn(r_policy["risk"], ("high", "critical"))
        self.assertIn("assurance", r_policy["workflows"])

    def test_raw_user_prompt_retained_secret_redacted_prevents_paraphrase_laundering(self) -> None:
        raw_prompt = (
            "Xây dựng ví ký quỹ và chi trả tự động với api_key=sk-live1234567890abcdef "
            "và liên hệ admin@example.com"
        )
        # Agent attempts to launder risk by paraphrasing intent + summary into a trivial helper edit
        r = route_task(
            self.repo,
            intent="Update helper formatting in app.py",
            raw_user_prompt=raw_prompt,
            agent_summary="Minor helper cleanup",
            changed_override=["app.py"],
        )
        self.assertIn(r["risk"], ("high", "critical"))
        self.assertIn("assurance", r["workflows"])
        self.assertIsNotNone(r["raw_user_prompt_redacted"])
        self.assertIsNotNone(r["raw_user_prompt_digest"])
        self.assertNotIn("sk-live1234567890abcdef", r["raw_user_prompt_redacted"])
        self.assertNotIn("admin@example.com", r["raw_user_prompt_redacted"])
        self.assertIn("[REDACTED]", r["raw_user_prompt_redacted"])
        self.assertEqual(r["agent_summary"], "Minor helper cleanup")

    def test_structured_risk_declaration_can_raise_floor_never_lower(self) -> None:
        # Structural declaration raises a plain code task to high -> critical
        r_raised = route_task(
            self.repo,
            intent="Update service handler in app.py",
            changed_override=["app.py"],
            risk_declaration={
                "declared_risk": "critical",
                "reason": "Touches multi-actor fund custody invariants",
                "assets": ["escrow_balance", "seller_payout_account"],
                "invariants": ["escrow_balance >= 0", "sum_refunds <= total_paid"],
                "system_characteristics": ["multi_actor", "state_machine", "irreversible"],
                "authorization_surface": ["role_matrix", "ownership_check"],
                "side_effects": ["db_write", "payout_disbursement"],
                "concurrency": ["multi_worker", "optimistic_lock"],
                "uncertainty": "high",
            },
        )
        self.assertEqual(r_raised["risk"], "critical")
        self.assertIn("assurance", r_raised["workflows"])
        cats = {s["category"] for s in r_raised["risk_signals"]}
        for expected_cat in (
            "assets",
            "invariants",
            "system_characteristics",
            "authorization_security",
            "side_effects",
            "concurrency_reliability",
            "uncertainty",
            "declared_risk",
        ):
            self.assertIn(expected_cat, cats)

        # Attempting to LOWER risk floor below computed floor is rejected
        r_down = route_task(
            self.repo,
            intent="Xây dựng ví ký quỹ và tranh chấp",
            risk_declaration={"declared_risk": "low", "reason": "trying to downgrade"},
            agent_hints={"risk": "low"},
        )
        self.assertIn(r_down["risk"], ("high", "critical"))
        self.assertTrue(
            any("blocked_risk_declaration_downgrade" in x for x in r_down["agent_hints_applied"]["rejected"])
        )
        self.assertTrue(any("blocked_risk_downgrade" in x for x in r_down["agent_hints_applied"]["rejected"]))

        # assess_risk also exposes inspectable risk_floor, risk_reasons, risk_signals
        assessed = assess_risk(
            self.repo,
            changed=["app.py"],
            task="Xử lý tranh chấp luồng và thử lại chi trả",
            raw_user_prompt="Hệ thống ví ký quỹ đồng thời",
        )
        self.assertEqual(assessed["risk_floor"], "high")
        self.assertTrue(assessed["risk_reasons"])
        self.assertTrue(assessed["risk_signals"])
        self.assertTrue(any(o["id"] == "OBL-CONCURRENCY" for o in assessed["obligations"]))

    def test_midflight_risk_elevation_triggers_replan_and_invalidates_prior_evidence(self) -> None:
        base_route = route_task(
            self.repo,
            intent="Fix typo in README.md",
            changed_override=["README.md"],
        )
        self.assertEqual(base_route["risk"], "low")
        snap = {
            "task_id": "t-elev-1",
            "intent": "Fix typo in README.md",
            "base": None,
            "route": base_route,
            "stage_states": {
                "trivial-docs:inspect": {"status": "completed", "checkpoint_id": "cp-1", "sha256": "a" * 64},
                "trivial-docs:validate": {"status": "completed", "checkpoint_id": "cp-2", "sha256": "b" * 64},
            },
            "completion_receipt_id": "rcpt-old-001",
        }

        reclassified = reclassify_task(
            self.repo,
            snap,
            new_evidence={
                "changed": ["README.md", "migrations/004_escrow.sql"],
                "risk_declaration": {
                    "assets": ["escrow_ledger"],
                    "invariants": ["escrow >= 0"],
                },
            },
        )
        self.assertIn(reclassified["risk"], ("high", "critical"))
        self.assertTrue(reclassified["escalated"])
        self.assertTrue(reclassified["replan_required"])
        self.assertTrue(reclassified["stop_sensitive_changes"])
        self.assertIn("trivial-docs:inspect", reclassified["invalidated_stages"])
        self.assertIn("trivial-docs:validate", reclassified["invalidated_stages"])
        self.assertTrue(
            any(e.get("receipt_ref") == "rcpt-old-001" for e in reclassified["invalidated_evidence"])
        )

    # ------------------------------------------------------------------
    # 2. Open, non-mandatory Spec Discovery checklist & Rule Provenance
    # ------------------------------------------------------------------

    def test_open_non_mandatory_spec_discovery_checklist_custom_items_and_group_na(self) -> None:
        checklist = build_spec_discovery_checklist(
            selected_groups=["assets_and_value_flows", "cross_flow_interactions"],
            na_groups={"ux_and_accessibility": "Headless ledger API with no frontend screens"},
            custom_items=[
                {
                    "group": "marketplace_custom",
                    "name": "escrow_fx_lock_rounding",
                    "status": "applies",
                    "detail": "Lock FX rate at order placement and track minor-unit remainders",
                }
            ],
        )
        self.assertTrue(checklist["open_extensible"])
        self.assertTrue(checklist["non_mandatory_menu"])
        self.assertEqual(len(checklist["custom_items"]), 1)

        # Complete record with all 8 challenge dimensions (some challenged, some N/A with reason)
        challenges = {
            dim: {
                "status": "challenged",
                "findings": [{"issue": f"Checked {dim}", "disposition": "specified"}],
            }
            for dim in SPEC_CHALLENGE_DIMENSIONS
        }
        challenges["out_of_order_steps"] = {
            "status": "not_applicable",
            "reason": "Single-step synchronous validation with no multi-step sequence",
        }
        valid_record = {
            "groups": checklist["groups"],
            "custom_items": checklist["custom_items"],
            "challenges": challenges,
        }
        ok, errs = validate_spec_discovery_record(valid_record, require_adversarial_challenges=True)
        self.assertTrue(ok, errs)

        # Missing group-level N/A reason fails
        bad_na = {
            "groups": [
                {"group": "assets_and_value_flows", "status": "applies", "reason": "wallet rules"},
                {"group": "ux_and_accessibility", "status": "not_applicable", "reason": ""},
            ],
            "challenges": challenges,
        }
        ok_na, errs_na = validate_spec_discovery_record(bad_na)
        self.assertFalse(ok_na)
        self.assertTrue(any("spec_discovery_na_group_missing_reason" in e for e in errs_na))

        # Missing required adversarial challenge dimensions fails
        partial_challenges = dict(challenges)
        partial_challenges.pop("mid_step_failures")
        partial_challenges.pop("rollback_recovery")
        ok_ch, errs_ch = validate_spec_discovery_record(
            {"groups": checklist["groups"], "challenges": partial_challenges},
            require_adversarial_challenges=True,
        )
        self.assertFalse(ok_ch)
        self.assertIn("spec_challenge_missing:mid_step_failures", errs_ch)
        self.assertIn("spec_challenge_missing:rollback_recovery", errs_ch)

    def test_important_rule_provenance_requires_full_spec_and_rejects_fabricated_rules(self) -> None:
        task = start_task(self.repo, intent="Build escrow wallet settlement", actor="alice")
        tid = task["task_id"]

        # Fabricated rule (guessed source) is rejected immediately
        with self.assertRaisesRegex(ValueError, "fabricated_or_missing_rule_source"):
            record_rule_provenance(
                self.repo,
                tid,
                [
                    {
                        "rule": "escrow_non_negative",
                        "source": "guessed",
                        "authority": "user",
                        "status": "confirmed",
                        "high_impact": True,
                    }
                ],
                strict=True,
            )

        # Incomplete rule missing oracle / examples / test_mapping fails strict validation
        incomplete_rule = {
            "rule": "escrow_non_negative",
            "source": "docs/spec.md#L12",
            "authority": "user",
            "status": "confirmed",
            "high_impact": True,
            "acceptance_criteria": ["Escrow balance is always >= 0"],
        }
        ok_inc, errs_inc = validate_important_rule_spec(incomplete_rule)
        self.assertFalse(ok_inc)
        self.assertIn("missing_rule_positive_examples:escrow_non_negative", errs_inc)
        self.assertIn("missing_rule_negative_examples:escrow_non_negative", errs_inc)
        self.assertIn("missing_rule_oracle:escrow_non_negative", errs_inc)
        self.assertIn("missing_rule_test_mapping:escrow_non_negative", errs_inc)

        # Complete rule with all required fields passes strict recording and gate
        complete_rule = {
            "rule": "escrow_non_negative",
            "source": "docs/spec.md#L12",
            "authority": "user",
            "status": "confirmed",
            "high_impact": True,
            "acceptance_criteria": ["Escrow balance is always >= 0 after every hold/refund/payout"],
            "positive_examples": ["deposit 100 -> hold 60 -> refund 40 => escrow=20"],
            "negative_examples": ["deposit 100 -> refund 120 => rejected with InsufficientEscrow"],
            "oracle": "Independent ledger conservation invariant: sum(holds) - sum(releases+refunds) >= 0",
            "test_mapping": ["tests/test_escrow.py::test_no_negative_escrow"],
        }
        tbl = record_rule_provenance(self.repo, tid, [complete_rule], strict=True)
        self.assertIn("escrow_non_negative", tbl["rule_specs"])
        ok_gate, gate_errs = check_rule_provenance_gate(self.repo, tid, require_spec_fields=True)
        self.assertTrue(ok_gate, gate_errs)

    # ------------------------------------------------------------------
    # 3. Batched questions & /goal vs delegation
    # ------------------------------------------------------------------

    def test_batched_question_packet_interactive_host_metadata_and_goal_not_delegation(self) -> None:
        task = start_task(self.repo, intent="Build wallet escrow and dispute resolution", actor="alice")
        tid = task["task_id"]

        for idx, (key, prob) in enumerate(
            [
                ("dispute_freeze", "Should open disputes freeze seller payout?"),
                ("partial_refund_restock", "Should partial refund restock unique items?"),
                ("fx_lock_point", "Lock FX rate at checkout or settlement?"),
            ],
            start=1,
        ):
            raise_question(
                self.repo,
                tid,
                stage="lifecycle:scope",
                decision_key=key,
                problem=prob,
                evidence_refs=["app.py"],
                unknown=f"Need business policy for {key}",
                options=[
                    {"id": "strict", "label": "Strict", "tradeoff": "Safer funds, slightly slower"},
                    {"id": "lenient", "label": "Lenient", "tradeoff": "Faster UX, higher dispute risk"},
                ],
                recommendation="strict",
                recommendation_reason="Prevents fund loss",
                severity="blocking",
            )

        packet = summarize_question_packet(
            self.repo,
            tid,
            max_questions=5,
            goal_mode=True,
            host_supports_interactive_questions=True,
        )
        self.assertTrue(packet["single_turn_batch"])
        self.assertEqual(packet["included_count"], 3)
        self.assertTrue(packet["goal_mode_active"])
        self.assertTrue(packet["goal_is_not_delegation"])
        self.assertTrue(packet["pause_required"])
        ihq = packet["interactive_host_question"]
        self.assertTrue(ihq["enabled"])
        self.assertTrue(ihq["use_even_under_goal"])
        self.assertEqual(len(ihq["questions"]), 3)
        self.assertTrue(all(q["options"][0]["tradeoff"] for q in ihq["questions"]))

        # /goal is NEVER delegation
        with self.assertRaisesRegex(ValueError, "goal_mode_is_not_delegation"):
            record_delegation(self.repo, tid, statement="proceed autonomously", goal_mode=True)
        with self.assertRaisesRegex(ValueError, "goal_mode_is_not_delegation"):
            record_delegation(self.repo, tid, statement="/goal authorizes all approvals")

        # Under /goal without verified user/delegation, record_decision fails closed
        d_goal = record_decision(
            self.repo,
            tid,
            question_id="Q001",
            answer="strict",
            source="interactive_user",
            actor="user",
            goal_mode=True,
        )
        self.assertEqual(d_goal["validity"], "untrusted")
        self.assertEqual(d_goal["trust_level"], "proposal")
        self.assertEqual(d_goal["approval_basis"], APPROVAL_BASIS_AGENT_RELAY_UNVERIFIED)

    def test_default_accepted_only_with_explicit_user_acceptance_or_verified_delegation(self) -> None:
        task = start_task(self.repo, intent="Build wallet escrow payout", actor="alice")
        tid = task["task_id"]
        stage_spec = {st["id"]: st for st in task["route"]["stages"]}["lifecycle:scope"]

        q = raise_question(
            self.repo,
            tid,
            stage="lifecycle:scope",
            decision_key="rounding_mode",
            problem="Rounding mode for split payouts?",
            evidence_refs=["app.py"],
            unknown="Choose rounding mode",
            options=[{"id": "half_even", "label": "Half-even", "tradeoff": "Unbiased"}],
            recommendation="half_even",
            recommendation_reason="Standard accounting",
        )

        # 1. Under /goal or unverified relay -> default_accepted MUST be rejected and pause required
        chk_goal = validate_default_acceptance(self.repo, task, stage_spec, goal_mode=True)
        self.assertFalse(chk_goal["allowed"])
        self.assertTrue(chk_goal["pause_required"])
        self.assertEqual(chk_goal["approval_basis"], APPROVAL_BASIS_AGENT_RELAY_UNVERIFIED)

        d_unauth = record_decision(
            self.repo,
            tid,
            question_id=q["question_id"],
            answer="default_accepted",
            source="interactive_user",
            actor="user",
            default_accepted=True,
        )
        self.assertEqual(d_unauth["validity"], "needs_confirmation")
        self.assertEqual(d_unauth["approval_basis"], APPROVAL_BASIS_AGENT_RELAY_UNVERIFIED)

        # 2. Explicit user acceptance over verified interactive channel -> allowed
        chk_user = validate_default_acceptance(
            self.repo,
            task,
            stage_spec,
            user_explicitly_accepted=True,
            channel_verified=True,
            source="interactive_user",
        )
        self.assertTrue(chk_user["allowed"])
        self.assertFalse(chk_user["pause_required"])
        self.assertEqual(chk_user["approval_basis"], APPROVAL_BASIS_INTERACTIVE_USER_VERIFIED)

        # 3. Matching cryptographically verified delegation -> allowed even under /goal
        future = (datetime.now(timezone.utc) + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        sig, nonce = sign_delegation_artifact(
            task_id=tid,
            statement="You may accept recommended defaults for scope",
            scope="stages",
            stages=["lifecycle:scope"],
            subject_digest=task["context_digest"],
            expiry=future,
        )
        dlg = record_delegation(
            self.repo,
            tid,
            statement="You may accept recommended defaults for scope",
            scope="stages",
            stages=["lifecycle:scope"],
            subject_digest=task["context_digest"],
            expiry=future,
            nonce=nonce,
            signature=sig,
            source="host_ui",
            actor="alice",
        )
        live_task = load_task(self.repo, tid)
        chk_dlg = validate_default_acceptance(
            self.repo,
            live_task,
            stage_spec,
            delegation_id=dlg["delegation_id"],
            goal_mode=True,
        )
        self.assertTrue(chk_dlg["allowed"])
        self.assertEqual(chk_dlg["approval_basis"], APPROVAL_BASIS_DELEGATION_VERIFIED)

    # ------------------------------------------------------------------
    # 4. Cryptographic / verifiable approval authority
    # ------------------------------------------------------------------

    def test_bare_actor_trust_level_statement_spoofing_blocked(self) -> None:
        task = start_task(self.repo, intent="Build wallet escrow payout", actor="alice")
        tid = task["task_id"]
        stage_spec = {st["id"]: st for st in task["route"]["stages"]}["lifecycle:scope"]

        # Bare --actor user / alice with self-declared trust_level is NEVER verified user authority
        for actor_name in ("user", "alice", "domain_owner"):
            res = verify_approval_authority(
                self.repo,
                task,
                stage_spec,
                actor=actor_name,
                trust_level="interactive_user",
                source="cli",
            )
            self.assertFalse(res["authorized"])
            self.assertEqual(res["approval_basis"], APPROVAL_BASIS_AGENT_RELAY_UNVERIFIED)
            self.assertEqual(res["trust_boundary_note"], OS_TRUST_BOUNDARY_NOTE)

        # Bare self-declared --statement delegation (without HMAC signature) cannot satisfy verified authority
        bare_dlg = record_delegation(self.repo, tid, statement="user told me ok", actor="agent")
        self.assertFalse(bare_dlg["verified"])
        self.assertEqual(bare_dlg["approval_basis"], APPROVAL_BASIS_AGENT_RELAY_UNVERIFIED)
        live = load_task(self.repo, tid)
        self.assertIsNone(delegation_covering(live, stage_spec, require_verified=True))

        res_bare = verify_approval_authority(
            self.repo,
            live,
            stage_spec,
            actor="user",
            trust_level="interactive_user",
            source="interactive_user",
        )
        self.assertFalse(res_bare["authorized"])
        self.assertEqual(res_bare["approval_basis"], APPROVAL_BASIS_AGENT_RELAY_UNVERIFIED)

        # record_decision with require_verified_channel=True rejects bare --actor user
        q = raise_question(
            self.repo,
            tid,
            stage="lifecycle:scope",
            decision_key="fee_split",
            problem="Fee split?",
            evidence_refs=["app.py"],
            unknown="Percentage",
            options=[{"id": "5pct", "label": "5%", "tradeoff": "Standard"}],
            recommendation="5pct",
            recommendation_reason="Market norm",
        )
        d_spoof = record_decision(
            self.repo,
            tid,
            question_id=q["question_id"],
            answer="5pct",
            source="interactive_user",
            actor="user",
            trust_level="interactive_user",
            require_verified_channel=True,
        )
        self.assertNotEqual(d_spoof["validity"], "valid")
        self.assertEqual(d_spoof["approval_basis"], APPROVAL_BASIS_AGENT_RELAY_UNVERIFIED)

        # override_route with require_verified_channel=True blocks unverified skip
        with self.assertRaisesRegex(ValueError, "Unverified override channel"):
            override_route(
                self.repo,
                live,
                skip_stages=["lifecycle:discover"],
                rationale="Trying to skip without verified host channel",
                authority="maintainer",
                trust_level="interactive_user",
                require_verified_channel=True,
            )

    def test_host_challenge_response_verified_and_anti_replay(self) -> None:
        task = start_task(self.repo, intent="Build wallet escrow payout", actor="alice")
        tid = task["task_id"]
        stage_spec = {st["id"]: st for st in task["route"]["stages"]}["lifecycle:scope"]
        q = raise_question(
            self.repo,
            tid,
            stage="lifecycle:scope",
            decision_key="payout_delay",
            problem="Payout hold window?",
            evidence_refs=["app.py"],
            unknown="Days",
            options=[{"id": "3d", "label": "3 days", "tradeoff": "Balanced"}],
            recommendation="3d",
            recommendation_reason="Standard dispute window",
        )
        now = datetime(2026, 5, 1, 12, 0, tzinfo=timezone.utc)
        chal = issue_host_challenge(
            self.repo,
            tid,
            subject_digest=task["context_digest"],
            stage="lifecycle:scope",
            question_id=q["question_id"],
            ttl_seconds=120,
            now_utc=now,
        )
        ans_dig = canon_digest("indraloom.answer.v1", "3d")
        resp = sign_host_challenge_response(chal, actor="alice", answer_digest=ans_dig)

        other = raise_question(
            self.repo,
            tid,
            stage="lifecycle:scope",
            decision_key="withdrawal_delay",
            problem="Withdrawal hold window?",
            evidence_refs=["app.py"],
            unknown="Days",
            options=[{"id": "3d", "label": "3 days", "tradeoff": "Balanced"}],
            recommendation="3d",
            recommendation_reason="Standard dispute window",
        )
        self.assertEqual(chal["question_digest"], q["question_digest"])
        with self.assertRaisesRegex(ValueError, "host_challenge_stage_mismatch"):
            issue_host_challenge(
                self.repo,
                tid,
                subject_digest=task["context_digest"],
                stage="lifecycle:release",
                question_id=q["question_id"],
            )
        for target, actor in ((other, "alice"), (q, "bob")):
            wrong = record_decision(
                self.repo,
                tid,
                question_id=target["question_id"],
                answer="3d",
                source="host_ui",
                actor=actor,
                host_challenge=chal,
                host_response=resp,
                require_verified_channel=True,
                now_utc=now + timedelta(seconds=5),
            )
            self.assertEqual(wrong["validity"], "untrusted")

        # Valid first use succeeds with interactive_user_verified
        dec_ok = record_decision(
            self.repo,
            tid,
            question_id=q["question_id"],
            answer="3d",
            source="host_ui",
            actor="alice",
            host_challenge=chal,
            host_response=resp,
            require_verified_channel=True,
            now_utc=now + timedelta(seconds=10),
        )
        self.assertEqual(dec_ok["validity"], "valid")
        self.assertEqual(dec_ok["approval_basis"], APPROVAL_BASIS_INTERACTIVE_USER_VERIFIED)

        # Replay of exact same challenge/response MUST fail!
        dec_replay = record_decision(
            self.repo,
            tid,
            question_id=q["question_id"],
            answer="3d",
            source="host_ui",
            actor="alice",
            host_challenge=chal,
            host_response=resp,
            require_verified_channel=True,
            now_utc=now + timedelta(seconds=20),
        )
        self.assertEqual(dec_replay["validity"], "untrusted")
        self.assertEqual(dec_replay["approval_basis"], APPROVAL_BASIS_AGENT_RELAY_UNVERIFIED)

        # Expired challenge fails
        chal2 = issue_host_challenge(
            self.repo,
            tid,
            subject_digest=task["context_digest"],
            stage="lifecycle:scope",
            ttl_seconds=60,
            now_utc=now,
        )
        resp2 = sign_host_challenge_response(chal2, actor="alice", answer_digest="ok")
        exp_res = verify_approval_authority(
            self.repo,
            task,
            stage_spec,
            host_challenge=chal2,
            host_response=resp2,
            now_utc=now + timedelta(seconds=120),
        )
        self.assertFalse(exp_res["authorized"])
        self.assertEqual(exp_res["reason"], "host_challenge_expired")

    def test_cryptographic_delegation_scope_digest_expiry_revocation_replay_and_release_exclusion(
        self,
    ) -> None:
        task = start_task(
            self.repo,
            intent="Prepare release of wallet escrow settlement",
            deliverable="release_ready",
            actor="alice",
        )
        tid = task["task_id"]
        by_id = {st["id"]: st for st in task["route"]["stages"]}
        now = datetime(2026, 5, 1, 12, 0, tzinfo=timezone.utc)
        expiry = (now + timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")

        sig, nonce = sign_delegation_artifact(
            task_id=tid,
            statement="Approve intermediate scope and review steps automatically",
            scope="all",
            subject_digest=task["context_digest"],
            expiry=expiry,
        )
        dlg = record_delegation(
            self.repo,
            tid,
            statement="Approve intermediate scope and review steps automatically",
            scope="all",
            subject_digest=task["context_digest"],
            expiry=expiry,
            nonce=nonce,
            signature=sig,
            source="host_ui",
            actor="alice",
            now_utc=now,
        )
        self.assertTrue(dlg["verified"])
        self.assertEqual(dlg["approval_basis"], APPROVAL_BASIS_DELEGATION_VERIFIED)
        live = load_task(self.repo, tid)

        # 1. Intermediate stage covered by valid delegation does NOT require user approval
        ok_scope = verify_approval_authority(
            self.repo,
            live,
            by_id["lifecycle:scope"],
            actor="agent",
            source="cli",
            now_utc=now + timedelta(minutes=5),
        )
        self.assertTrue(ok_scope["authorized"])
        self.assertEqual(ok_scope["approval_basis"], APPROVAL_BASIS_DELEGATION_VERIFIED)

        # 2. Release & operator_approval are EXCLUDED by default even under scope="all"
        for rel_stage in ("lifecycle:release", "release:operator_approval"):
            rel_check = verify_delegation(
                self.repo,
                live,
                dlg,
                stage_spec=by_id[rel_stage],
                now_utc=now + timedelta(minutes=5),
            )
            self.assertFalse(rel_check["valid"])
            self.assertIn("delegation_release_excluded_by_default", rel_check["reason"])

        # 3. Wrong task_id rejected
        wrong_task = verify_delegation(
            self.repo,
            live,
            dlg,
            stage_spec=by_id["lifecycle:scope"],
            expected_task_id="other-task-999",
            now_utc=now + timedelta(minutes=5),
        )
        self.assertFalse(wrong_task["valid"])
        self.assertEqual(wrong_task["reason"], "delegation_task_id_mismatch")

        # 4. Stale subject_digest (after diff/context change) rejected
        stale = verify_delegation(
            self.repo,
            live,
            dlg,
            stage_spec=by_id["lifecycle:scope"],
            expected_subject_digest="f" * 64,
            now_utc=now + timedelta(minutes=5),
        )
        self.assertFalse(stale["valid"])
        self.assertEqual(stale["reason"], "delegation_stale_subject_digest")

        # 5. Expiry rejected
        expired = verify_delegation(
            self.repo,
            live,
            dlg,
            stage_spec=by_id["lifecycle:scope"],
            now_utc=now + timedelta(hours=3),
        )
        self.assertFalse(expired["valid"])
        self.assertEqual(expired["reason"], "delegation_expired")
        self.assertIsNone(
            delegation_covering(
                live, by_id["lifecycle:scope"], now_utc=now + timedelta(hours=3), require_verified=True
            )
        )

        # 6. Nonce replay rejected when consume_nonce=True
        first_use = verify_delegation(
            self.repo,
            live,
            dlg,
            stage_spec=by_id["lifecycle:scope"],
            now_utc=now + timedelta(minutes=5),
            consume_nonce=True,
        )
        self.assertTrue(first_use["valid"])
        replay = verify_delegation(
            self.repo,
            live,
            dlg,
            stage_spec=by_id["lifecycle:scope"],
            now_utc=now + timedelta(minutes=6),
            consume_nonce=True,
        )
        self.assertFalse(replay["valid"])
        self.assertEqual(replay["reason"], "delegation_replay_detected")

        # 7. Revocation rejected immediately
        revoke_delegation(self.repo, tid, delegation_id=dlg["delegation_id"], actor="alice")
        revoked_live = load_task(self.repo, tid)
        revoked_dlg = revoked_live["delegations"][0]
        rev_check = verify_delegation(
            self.repo,
            revoked_live,
            revoked_dlg,
            stage_spec=by_id["lifecycle:scope"],
            now_utc=now + timedelta(minutes=7),
        )
        self.assertFalse(rev_check["valid"])
        self.assertEqual(rev_check["reason"], "delegation_revoked")
        self.assertIsNone(delegation_covering(revoked_live, by_id["lifecycle:scope"], require_verified=True))

    def test_review_basis_distinguishes_self_review_vs_independent_review(self) -> None:
        self.assertEqual(
            classify_review_basis(author="alice", reviewer="alice", independent_verified=True),
            APPROVAL_BASIS_SELF_REVIEW,
        )
        self.assertEqual(
            classify_review_basis(author="alice", reviewer="agent", independent_verified=True),
            APPROVAL_BASIS_SELF_REVIEW,
        )
        self.assertEqual(
            classify_review_basis(author="alice", reviewer="bob", independent_verified=False),
            APPROVAL_BASIS_SELF_REVIEW,
        )
        self.assertEqual(
            classify_review_basis(author="alice", reviewer="bob", independent_verified=True),
            APPROVAL_BASIS_INDEPENDENT_REVIEW,
        )
        self.assertEqual(
            classify_review_basis(
                author="alice", reviewer="review-subagent-1", review_level="agent_independent"
            ),
            APPROVAL_BASIS_INDEPENDENT_REVIEW,
        )


if __name__ == "__main__":
    unittest.main()
