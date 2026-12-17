"""Tests for W02: intent rule decomposition, consequence invariant families, and cross-action interactions."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from indraloom.assurance.assess import assess_risk
from indraloom.assurance.discover import (
    INVARIANT_PATTERN_FAMILIES,
    decompose_intent_rules,
    discover_invariants,
    match_invariant_families,
    register_invariant_pattern_family,
)
from indraloom.assurance.interactions import (
    ActionSpec,
    build_resource_index,
    detect_interactions,
    evaluate_exclusions,
    extract_action_specs,
    register_interaction_exclusion,
    synthesize_interaction_sequences,
    verify_por_soundness_small_domain,
)
from indraloom.assurance.records import validate_graph
from indraloom.catalog import catalog, render_guidance
from indraloom.contracts import (
    EXCLUSION_RECORD_SCHEMA,
    INTERACTION_MODEL_SCHEMA,
    build_exclusion_record,
    build_interaction_model,
    validate_exclusion_record,
    validate_interaction_model,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


class IntentRuleDecompositionAndFamiliesTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()

    def test_stable_rule_ids_independent_of_order_and_formatting(self) -> None:
        intent_a = (
            "Use Python and SQLite.\n"
            "- Refunds must not exceed the captured amount per transaction, unless an authorized adjustment applies.\n"
            "- Revoked grants cannot be reactivated by prior offers.\n"
        )
        intent_b = (
            "1. Revoked grants cannot be reactivated by prior offers.\n"
            "2. Refunds must not exceed the captured amount per transaction, unless an authorized adjustment applies.\n"
            "Stack: Python, SQLite.\n"
        )
        res_a = decompose_intent_rules(intent_a)
        res_b = decompose_intent_rules(intent_b)

        ids_a = [(r["id"], r["rule_digest"], r["accepted_behavior"]) for r in res_a["rules"]]
        ids_b = [(r["id"], r["rule_digest"], r["accepted_behavior"]) for r in res_b["rules"]]
        self.assertEqual(ids_a, ids_b)

        # Tech stack already decided -> never asked back in decision_bundle
        self.assertIn("python", res_a["decided_tech_stack"])
        self.assertIn("sqlite", res_a["decided_tech_stack"])
        q_texts = " ".join(it["question"].lower() for it in res_a["decision_bundle"]["items"])
        self.assertNotIn("python", q_texts)
        self.assertNotIn("sqlite", q_texts)

        # Exceptions extracted cleanly
        refund_rule = next(r for r in res_a["rules"] if "refunds" in (r["accepted_behavior"] or "").lower())
        self.assertEqual(refund_rule["classification"], "explicit")
        self.assertTrue(refund_rule["exceptions"])
        self.assertIn("origin_span", refund_rule)

    def test_unconfirmed_assumptions_grouped_once_and_never_promoted_to_oracles(self) -> None:
        intent = {
            "tech_stack": ["TypeScript", "Postgres"],
            "raw_prompt": (
                "Process customer refunds and currency conversions.\n"
                "Assume duplicate retries within 5 minutes are ignored?\n"
                "Heuristic: inferred from legacy handler that negative fee is zeroed.\n"
            ),
            "assumptions": [
                {
                    "topic": "partial_refund_cap",
                    "question": "Can multiple partial refunds sum up to captured total?",
                }
            ],
        }
        res = decompose_intent_rules(intent)
        by_cls = {r["classification"] for r in res["rules"]}
        self.assertIn("unresolved_assumption", by_cls)
        self.assertIn("inferred", by_cls)

        # Unconfirmed assumptions and inferences MUST NOT become accepted oracles
        for rule in res["rules"]:
            if rule["classification"] in ("unresolved_assumption", "inferred"):
                self.assertIsNone(rule["accepted_behavior"])
                self.assertFalse(rule["is_oracle"])
                self.assertTrue(rule["proposed_behavior"])

        # Grouped into ONE consolidated decision bundle with options, default, and trade-offs
        bundle = res["decision_bundle"]
        self.assertTrue(bundle["requires_user_decision"])
        self.assertGreaterEqual(len(bundle["items"]), 2)
        for item in bundle["items"]:
            self.assertTrue(item["options"])
            self.assertTrue(item["recommended_default"])
            self.assertTrue(item["trade_offs"])

        # Supplying decisions resolves assumptions as approved_default / explicit
        settled = decompose_intent_rules(
            intent,
            decisions=[
                {
                    "id": "DEC-10",
                    "topic": "partial_refund_cap",
                    "decision": "Multiple partial refunds allowed up to captured amount per currency",
                    "source": "default",
                },
                {
                    "id": "DEC-11",
                    "topic": "rate_snapshot_policy",
                    "decision": "Pin rate snapshot at purchase creation",
                    "source": "user",
                },
            ],
        )
        decided_rules = [r for r in settled["rules"] if "DEC-10" in r["decision_refs"]]
        self.assertEqual(len(decided_rules), 1)
        self.assertEqual(decided_rules[0]["classification"], "approved_default")
        self.assertTrue(decided_rules[0]["is_oracle"])
        self.assertEqual(decided_rules[0]["status"], "accepted")

    def test_detects_model_vs_spec_and_hypothesis_vs_rule_conflicts(self) -> None:
        spec = {
            "rules": [
                {
                    "id": "R1",
                    "text": "Revoked entitlement cannot be reactivated by prior offer",
                    "scope": "entitlement",
                },
                {"id": "R2", "text": "Fee rate uses pinned snapshot at creation time", "scope": "pricing"},
            ],
            "model": {
                "transitions": [
                    {
                        "id": "M-accept",
                        "text": "Allow accept_old to reactivate revoked entitlement",
                        "scope": "entitlement",
                    },
                    {"id": "M-fee", "text": "Compute fee rate from current live policy", "scope": "pricing"},
                ]
            },
            "hypotheses": [
                {
                    "id": "H-1",
                    "text": "Prior offer can always reactivate revoked entitlement",
                    "scope": "entitlement",
                }
            ],
        }
        res = decompose_intent_rules(spec)
        self.assertTrue(res["alignment_required"])
        kinds = {c["kind"] for c in res["conflicts"]}
        self.assertIn("model_vs_spec", kinds)
        self.assertIn("hypothesis_vs_rule", kinds)
        self.assertTrue(
            all(
                c["edge"] == "contradicts" and c["requires_alignment_before_implementation"]
                for c in res["conflicts"]
            )
        )
        self.assertTrue(any(r["status"] == "conflicted" and not r["is_oracle"] for r in res["rules"]))

    def test_consequence_families_registry_extensibility_and_discover_integration(self) -> None:
        expected_10 = {
            "conservation",
            "interval_exclusivity",
            "identity_vs_position",
            "ownership_authorization",
            "terminal_entitlement",
            "temporal_version_snapshot",
            "atomicity",
            "idempotency",
            "causality_recovery",
            "liveness_fairness",
        }
        self.assertTrue(expected_10.issubset(set(INVARIANT_PATTERN_FAMILIES.keys())))
        for name in expected_10:
            fam = INVARIANT_PATTERN_FAMILIES[name]
            for field in (
                "signals",
                "challenge_questions",
                "proof_methods",
                "exception_shapes",
                "negative_controls",
            ):
                self.assertTrue(fam[field], f"{name}.{field} must be non-empty")

        # liveness_fairness only triggers when explicit progress assumptions are supplied
        no_live = match_invariant_families("Queue worker processes jobs with eventual retry")
        self.assertNotIn("liveness_fairness", {m["family"] for m in no_live})
        with_live = match_invariant_families(
            "Queue worker processes jobs",
            progress_assumptions=["Fair scheduler executes every enabled runnable job within bounded steps"],
        )
        self.assertIn("liveness_fairness", {m["family"] for m in with_live})

        # Plain trivial doc task does not get forced into a 15-box form
        self.assertEqual(match_invariant_families("Fix typo in README heading"), [])

        # Extensibility without modifying router.py
        custom_name = "test_w02_custom_quorum"
        try:
            register_invariant_pattern_family(
                custom_name,
                {
                    "description": "Quorum majority preserved across membership reconfiguration.",
                    "signals": {"keywords": ["quorum_epoch", "ballot_round"]},
                    "challenge_questions": ["Can overlapping epochs create split-brain majorities?"],
                    "proof_methods": ["tlc", "stateful"],
                    "exception_shapes": ["Explicit single-member maintenance mode with lock"],
                    "negative_controls": ["Mutant accepting stale ballot_round from prior quorum_epoch"],
                },
            )
            matched = match_invariant_families("Ensure quorum_epoch checks ballot_round on commit")
            self.assertIn(custom_name, {m["family"] for m in matched})
        finally:
            INVARIANT_PATTERN_FAMILIES.pop(custom_name, None)

        # Raw-prompt discover_invariants integration produces valid closed graph
        disc = discover_invariants(
            self.root,
            "Preserve balance per owner and currency. Revoked pass cannot be accepted via old offer. Retry with same idempotency_key.",
        )
        self.assertTrue(disc["rules"])
        fam_names = {m["family"] for m in disc["matched_families"]}
        self.assertTrue({"conservation", "terminal_entitlement", "idempotency"}.issubset(fam_names))
        validate_graph(disc["requirements"] + disc["hypotheses"] + disc["invariants"], require_closed=True)

    def test_no_domain_fixture_hardcoding_in_src(self) -> None:
        forbidden = ("aurelia", "velora", "av01", "vr01")
        for py_file in (REPO_ROOT / "src" / "indraloom").rglob("*.py"):
            content = py_file.read_text(encoding="utf-8", errors="ignore").lower()
            for tok in forbidden:
                self.assertNotIn(tok, content, f"Forbidden benchmark token {tok!r} in {py_file}")


class ActionIndexAndInteractionSynthesisTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()

    def test_unknown_reads_writes_never_empty_and_ast_plus_declared_extraction(self) -> None:
        (self.root / "svc.py").write_text(
            "import sqlite3\n"
            "def opaque_step(callback, arg):\n"
            "    return callback(arg)\n\n"
            "def update_quota(db_path, acct_id):\n"
            "    conn = sqlite3.connect(db_path)\n"
            "    conn.execute('UPDATE quotas SET used = used + 1 WHERE acct_id = ?', (acct_id,))\n"
            "    conn.commit()\n",
            encoding="utf-8",
        )
        actions = extract_action_specs(
            self.root,
            files=["svc.py"],
            declared_actions=[
                {
                    "id": "ts_remote_call",
                    "actor": "worker",
                    # reads & writes omitted -> must be 'unknown', NEVER []
                    "external_effects": ["webhook:notify"],
                    "source_ref": {"path": "worker.ts", "start_line": 10},
                }
            ],
            changed=["worker.ts"],
        )
        by_id = {a.id: a for a in actions}
        self.assertEqual(by_id["opaque_step"].reads, "unknown")
        self.assertEqual(by_id["opaque_step"].writes, "unknown")
        self.assertTrue(by_id["opaque_step"].unknown_reads_writes)

        self.assertEqual(by_id["ts_remote_call"].reads, "unknown")
        self.assertEqual(by_id["ts_remote_call"].writes, "unknown")
        self.assertTrue(by_id["ts_remote_call"].unknown_reads_writes)
        self.assertTrue(by_id["ts_remote_call"].diff_recent)

        self.assertIn("table.quotas", by_id["update_quota"].writes)

    def test_distinct_keys_with_witness_emit_zero_spurious_interactions_while_unknown_alias_fails_closed(
        self,
    ) -> None:
        disjoint_actions = [
            ActionSpec.from_dict(
                {
                    "id": "debit_shard_a",
                    "actor": "worker_a",
                    "resources": [
                        {
                            "resource_type": "ledger",
                            "resource_key": "shard-a",
                            "key_kind": "literal",
                            "access": "write",
                            "key_disjoint_witness": "shard-a != shard-b",
                        }
                    ],
                    "reads": ["ledger:shard-a"],
                    "writes": ["ledger:shard-a"],
                }
            ),
            ActionSpec.from_dict(
                {
                    "id": "debit_shard_b",
                    "actor": "worker_b",
                    "resources": [
                        {
                            "resource_type": "ledger",
                            "resource_key": "shard-b",
                            "key_kind": "literal",
                            "access": "write",
                            "key_disjoint_witness": "shard-a != shard-b",
                        }
                    ],
                    "reads": ["ledger:shard-b"],
                    "writes": ["ledger:shard-b"],
                }
            ),
        ]
        idx = build_resource_index(disjoint_actions)
        self.assertTrue(all(p["classification"] == "distinct_key" for p in idx["pair_classifications"]))
        det = detect_interactions(disjoint_actions, resource_index=idx)
        self.assertEqual(det["interactions"], [])

        # Symbolic keys without disjointness proof -> unknown_alias (fail-closed)
        ambig_actions = [
            {
                "id": "op_x",
                "resources": [{"resource_type": "ledger", "resource_key": "src_id", "access": "write"}],
                "reads": ["ledger.src_id"],
                "writes": ["ledger.src_id"],
            },
            {
                "id": "op_y",
                "resources": [{"resource_type": "ledger", "resource_key": "dst_id", "access": "read"}],
                "reads": ["ledger.dst_id"],
                "writes": [],
            },
        ]
        ambig_idx = build_resource_index(ambig_actions)
        self.assertEqual(ambig_idx["pair_classifications"][0]["classification"], "unknown_alias")
        ambig_det = detect_interactions(ambig_actions, resource_index=ambig_idx)
        self.assertEqual(len(ambig_det["interactions"]), 1)
        self.assertEqual(ambig_det["interactions"][0]["alias_status"], "unknown_alias")

    def test_detects_all_seven_hazards_across_separated_services_and_synthesizes_3plus_step_chains(
        self,
    ) -> None:
        # Domain-neutral separated services operating on shared records/offers/holdings/payouts
        actions = [
            {
                "id": "create_item",
                "service": "orders_svc.py",
                "actor": "customer",
                "resources": [
                    {
                        "resource_type": "record",
                        "resource_key": "rec_id",
                        "access": "write",
                        "table": "records",
                    }
                ],
                "reads": ["records.id"],
                "writes": ["records.status", "records.version"],
                "effects": ["status=ACTIVE", "version=1"],
                "entitlements": ["entitlement:rec_id"],
                "version_refs": ["records.version"],
                "workflow_refs": ["wf-lifecycle"],
                "consequence_severity": "high",
            },
            {
                "id": "propose_change",
                "service": "proposals_svc.py",
                "actor": "operator",
                "prerequisites": ["create_item"],
                "resources": [
                    {
                        "resource_type": "record",
                        "resource_key": "rec_id",
                        "access": "read",
                        "table": "records",
                    },
                    {
                        "resource_type": "proposal",
                        "resource_key": "rec_id",
                        "access": "write",
                        "table": "proposals",
                        "entitlement_ref": "entitlement:rec_id",
                    },
                ],
                "reads": ["records.status", "records.version"],
                "writes": ["proposals.source_version", "proposals.status"],
                "guards": ["status == ACTIVE"],
                "effects": ["proposal=PENDING"],
                "entitlements": ["entitlement:rec_id"],
                "version_refs": ["records.version", "proposals.source_version"],
                "workflow_refs": ["wf-lifecycle"],
                "consequence_severity": "high",
            },
            {
                "id": "revoke_item",
                "service": "cancellations_svc.py",
                "actor": "customer",
                "prerequisites": ["create_item"],
                "resources": [
                    {
                        "resource_type": "record",
                        "resource_key": "rec_id",
                        "access": "write",
                        "table": "records",
                        "entitlement_ref": "entitlement:rec_id",
                    },
                ],
                "reads": ["records.status", "records.version"],
                "writes": ["records.status", "records.version"],
                "effects": ["status=REVOKED", "version=version+1"],
                "external_effects": ["settlement_gateway:refund"],
                "entitlements": ["entitlement:rec_id"],
                "version_refs": ["records.version"],
                "workflow_refs": ["wf-lifecycle", "wf-refund"],
                "rule_refs": ["R7"],
                "consequence_severity": "critical",
                "is_terminal": True,
                "irreversible": True,
                "diff_recent": True,
            },
            {
                "id": "accept_old_proposal",
                "service": "fulfillment_svc.py",
                "actor": "customer",
                "prerequisites": ["propose_change"],
                "resources": [
                    {
                        "resource_type": "proposal",
                        "resource_key": "rec_id",
                        "access": "write",
                        "table": "proposals",
                        "entitlement_ref": "entitlement:rec_id",
                    },
                    {
                        "resource_type": "allocation",
                        "resource_key": "rec_id",
                        "access": "write",
                        "table": "allocations",
                        "entitlement_ref": "entitlement:rec_id",
                    },
                ],
                "reads": ["records.status", "records.version", "proposals.source_version"],
                "writes": ["allocations.active", "proposals.status"],
                "guards": ["status == ACTIVE", "proposals.source_version == records.version"],
                "effects": ["allocations=1"],
                "rejected_effects": [],
                "external_effects": ["settlement_gateway:refund"],
                "entitlements": ["entitlement:rec_id"],
                "version_refs": ["records.version", "proposals.source_version"],
                "workflow_refs": ["wf-lifecycle"],
                "rule_refs": ["R7"],
                "consequence_severity": "critical",
            },
        ]
        rules = [
            {
                "id": "R7",
                "accepted_behavior": "Once revoke_item executes, accept_old_proposal must be rejected",
                "actions": ["revoke_item", "accept_old_proposal"],
            }
        ]
        det = detect_interactions(actions, rules=rules)
        all_hazards = {h for it in det["interactions"] for h in it["hazard_types"]}
        self.assertTrue(
            {
                "write_read",
                "write_write",
                "guard_invalidation",
                "stale_reference_or_version",
                "shared_external_effect",
                "shared_entitlement_cross_table",
                "rule_linked_dependency",
            }.issubset(all_hazards),
            all_hazards,
        )

        # Synthesize >=3-step chains
        syn = synthesize_interaction_sequences(det, actions, max_depth=4, max_sequences=64, seed=7)
        self.assertEqual(syn["status"], "complete_within_bounds")
        self.assertFalse(syn["exhaustive"])
        self.assertEqual(syn["max_depth"], 4)
        self.assertEqual(syn["seed"], 7)

        patterns = {s["pattern"] for s in syn["sequences"]}
        self.assertTrue(
            {
                "A->B",
                "B->A",
                "repeat_retry",
                "timeout_before_commit",
                "timeout_after_commit",
                "cross_actor",
            }.issubset(patterns)
        )
        # Verify >=3-step chain with revoke -> accept_old rejected & rejected_effects == []
        chains = [s for s in syn["sequences"] if s["depth"] >= 3]
        self.assertTrue(chains)
        revoke_accept_chains = [
            s
            for s in chains
            if "revoke_item" in s["steps"]
            and "accept_old_proposal" in s["steps"]
            and s["steps"].index("revoke_item") < s["steps"].index("accept_old_proposal")
        ]
        self.assertTrue(revoke_accept_chains, chains)
        self.assertTrue(
            any(
                g["action_id"] == "accept_old_proposal"
                and g["expected_decision"] == "rejected"
                and g["expected_rejected_effects"] == []
                for s in revoke_accept_chains
                for g in s["guard_expectations"]
            )
        )

        # Tight budget -> inconclusive + next_traces
        tight = synthesize_interaction_sequences(det, actions, max_depth=4, max_sequences=2, seed=7)
        self.assertEqual(tight["status"], "inconclusive")
        self.assertGreater(tight["unexplored"], 0)
        self.assertTrue(tight["next_traces"])

    def test_por_symmetry_preserve_axes_and_small_domain_soundness(self) -> None:
        # Distinct currencies/actors/versions must NOT be collapsed by symmetry
        acts = [
            ActionSpec.from_dict(
                {
                    "id": "pay_usd",
                    "actor": "buyer",
                    "reads": ["wallet.balance"],
                    "writes": ["wallet.balance"],
                    "axes": {"actor": "buyer", "currency": "USD", "version": 1, "clock": 10},
                }
            ),
            ActionSpec.from_dict(
                {
                    "id": "pay_eur",
                    "actor": "buyer",
                    "reads": ["wallet.balance"],
                    "writes": ["wallet.balance"],
                    "axes": {"actor": "buyer", "currency": "EUR", "version": 1, "clock": 10},
                }
            ),
        ]
        det = detect_interactions(acts)
        syn_sym = synthesize_interaction_sequences(
            det, acts, symmetry_groups=[["pay_usd", "pay_eur"]], max_depth=3
        )
        # Because currency differs (USD vs EUR), symmetry must NOT drop pay_eur!
        self.assertEqual(syn_sym["pruned_by_reason"]["symmetry_equivalent"], 0)

        # Small-domain POR soundness verification:
        # 1. Truly commutative independent counters -> sound=True, fewer traces
        def step_comm(state: tuple[int, int], aid: str) -> tuple[int, int]:
            x, y = state
            if aid == "inc_x":
                return (x + 1, y)
            if aid == "inc_y":
                return (x, y + 1)
            return state

        def inv_comm(state: tuple[int, int], _trace: list[str]) -> bool:
            return state[0] + state[1] <= 2

        sound_res = verify_por_soundness_small_domain(
            ["inc_x", "inc_y"],
            (0, 0),
            step_comm,
            inv_comm,
            max_depth=3,
            por_commutativity=[("inc_x", "inc_y")],
        )
        self.assertTrue(sound_res["sound"])
        self.assertEqual(sound_res["missed_violations"], [])
        self.assertLess(sound_res["por_traces"], sound_res["exhaustive_traces"])

        # 2. Unsound POR claim on non-commutative lifecycle (b -> a triggers bug, a -> b does not)
        def step_noncomm(state: str, aid: str) -> str:
            if state == "INIT" and aid == "b_revoke":
                return "REVOKED"
            if state == "REVOKED" and aid == "a_accept":
                return "RESURRECTED_BUG"
            if state == "INIT" and aid == "a_accept":
                return "ACTIVE"
            return state

        def inv_noncomm(state: str, _trace: list[str]) -> bool:
            return state != "RESURRECTED_BUG"

        unsound_res = verify_por_soundness_small_domain(
            ["a_accept", "b_revoke"],
            "INIT",
            step_noncomm,
            inv_noncomm,
            max_depth=2,
            por_commutativity=[("a_accept", "b_revoke")],
        )
        self.assertFalse(unsound_res["sound"])
        self.assertTrue(unsound_res["missed_violations"])

    def test_exclusions_reject_ungrounded_reasons_and_reopen_on_drift(self) -> None:
        for bad_reason in ("", "too_slow", "missing_tool", "weak_model"):
            with self.assertRaises(ValueError):
                register_interaction_exclusion(
                    "INT-1",
                    reason_kind=bad_reason,
                    assumptions=["single-writer"],
                    evidence_ref="proof.lean#L1",
                    decided_by="spec-owner",
                    reopen_conditions=["when multi-writer added"],
                    model_digest="a" * 64,
                )
        with self.assertRaises(ValueError):
            register_interaction_exclusion(
                "INT-1",
                reason_kind="unreachable_precondition",
                assumptions=["single-writer"],
                evidence_ref="review.md",
                decided_by="reviewer",
                reopen_conditions=["on model change"],
                model_digest="a" * 64,
                rationale="Skipped because too slow in CI",
            )

        excl = register_interaction_exclusion(
            "INT-1",
            reason_kind="unreachable_precondition",
            assumptions=["single-writer", "strict-guard"],
            evidence_ref="review/int1.md",
            decided_by="reviewer-1",
            reopen_conditions=["assumption changed", "model digest changed"],
            model_digest="a" * 64,
        )
        same_eval = evaluate_exclusions(
            [excl],
            current_assumptions=["single-writer", "strict-guard"],
            current_model_digest="a" * 64,
        )
        self.assertFalse(same_eval["has_reopened"])
        self.assertEqual(same_eval["active_ids"], ["INT-1"])

        drift_assump = evaluate_exclusions(
            [excl],
            current_assumptions=["multi-writer"],
            current_model_digest="a" * 64,
        )
        self.assertTrue(drift_assump["has_reopened"])
        self.assertEqual(drift_assump["reopened_ids"], ["INT-1"])
        self.assertEqual(drift_assump["exclusions"][0]["status"], "reopened")

        drift_digest = evaluate_exclusions(
            [excl],
            current_assumptions=["single-writer", "strict-guard"],
            current_model_digest="b" * 64,
        )
        self.assertTrue(drift_digest["has_reopened"])
        self.assertIn("model_digest_changed", drift_digest["exclusions"][0]["reopen_reasons"])

    def test_contracts_assess_wiring_and_define_pack_valid(self) -> None:
        # Contracts roundtrip + tamper rejection
        model = build_interaction_model(
            actions=[{"id": "a1"}, {"id": "a2"}],
            interactions=[{"interaction_id": "INT-1", "actions": ["a1", "a2"]}],
            sequences=[],
            rules=[],
        )
        self.assertEqual(model["schema"], INTERACTION_MODEL_SCHEMA)
        validate_interaction_model(json.loads(json.dumps(model)))
        with self.assertRaises(ValueError):
            validate_interaction_model({**model, "actions": []})

        er = build_exclusion_record(
            interaction_id="INT-1",
            reason_kind="distinct_key",
            assumptions=["disjoint shards"],
            evidence_ref="proof#1",
            decided_by="reviewer",
            reopen_conditions=["shard key changes"],
            model_digest=model["model_digest"],
        )
        self.assertEqual(er["schema"], EXCLUSION_RECORD_SCHEMA)
        validate_exclusion_record(json.loads(json.dumps(er)))
        with self.assertRaises(ValueError):
            validate_exclusion_record({**er, "evidence_ref": "tampered"})

        # assess_risk plain docs task stays light without interaction bloat
        (self.root / "README.md").write_text("# Docs\nFix typo.\n", encoding="utf-8")
        docs_res = assess_risk(self.root, changed=["README.md"], task="Fix typo in README.md")
        self.assertEqual(docs_res["interaction_summary"]["active_count"], 0)
        self.assertNotIn("OBL-CROSS-ACTION-INTERACTION", {o["id"] for o in docs_res["obligations"]})

        # assess_risk with cross-action model surfaces interaction obligation & reopened exclusions
        act_model = [
            {
                "id": "reserve_slot",
                "resources": [{"resource_type": "slot", "resource_key": "slot_id", "access": "write"}],
                "reads": ["slot.status"],
                "writes": ["slot.status"],
                "guards": ["status == FREE"],
            },
            {
                "id": "release_slot",
                "resources": [{"resource_type": "slot", "resource_key": "slot_id", "access": "write"}],
                "reads": ["slot.status"],
                "writes": ["slot.status"],
                "guards": ["status == RESERVED"],
                "is_terminal": True,
            },
        ]
        risk = assess_risk(
            self.root,
            task="Reserve and release slots concurrently",
            action_model=act_model,
            exclusions=[er],
            current_assumptions=["shared shards"],
            current_model_digest=model["model_digest"],
        )
        self.assertTrue(risk["discovered_rules"])
        self.assertGreaterEqual(risk["interaction_summary"]["active_count"], 1)
        self.assertEqual(risk["interaction_summary"]["reopened_exclusions"], ["INT-1"])
        self.assertIn("OBL-CROSS-ACTION-INTERACTION", {o["id"] for o in risk["obligations"]})
        self.assertIn(risk["risk_floor"], ("high", "critical"))

        # packs/define.json catalog validation
        entries = {e["id"]: e for e in catalog(self.root)}
        spec_guide = entries["requirements.spec-discovery"]
        guided = render_guidance(spec_guide, "guided")
        joined = " ".join(guided["steps"]).lower()
        self.assertIn("menu", guided["steps"][0].lower())
        self.assertIn("conservation", joined)
        self.assertIn("unknown_alias", joined)
        self.assertIn("grouped decision bundle", joined)


if __name__ == "__main__":
    unittest.main()
