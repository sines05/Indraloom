"""Tests for H09 Release Gate Integrity: DRT fresh seeds, semantic uniqueness, bound job receipts, and M3 provenance."""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from indraloom.assurance.drt import (
    PR_BUDGET,
    RELEASE_BUDGET,
    run_campaign,
    semantic_scenario_key,
    verify_drt_receipt,
)
from indraloom.assurance.provenance import build_and_attest, verify_build
from indraloom.core import digest, run as core_run
from indraloom.governance import attest_bundle, verify_bound_job_receipts, verify_trust_boundary

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import scripts.release_verify as rv  # noqa: E402


def _build_diverse_scenarios(n_valid: int, n_mal: int, n_con: int) -> list[dict]:
    cases: list[dict] = []
    for i in range(n_valid):
        cases.append(
            {
                "input_class": "valid",
                "input": {
                    "kind": "valid_case",
                    "boundary": i + 1,
                    "scope": "full" if i % 2 == 0 else "selected",
                },
                "expect_pass": True,
            }
        )
    for i in range(n_mal):
        cases.append(
            {
                "input_class": "malformed_structure",
                "input": {"kind": "malformed", "bad_code": i, "payload_type": f"t_{i}"},
            }
        )
    for i in range(n_con):
        cases.append(
            {
                "input_class": "semantic_contradiction",
                "input": {"kind": "contradiction", "conflict_val": i + 100},
            }
        )
    return cases


def _ok_side(inp: dict) -> dict:
    if inp.get("kind") in ("malformed", "contradiction"):
        return {"status": "inconclusive", "rejected": True}
    return {"status": "pass", "observation": (inp.get("boundary"), inp.get("scope"))}


def _valid_job_receipts(target_ctx: dict[str, str | None], drt_obs: dict) -> dict[str, dict]:
    return {
        "root_release_verify": rv._make_job_receipt(
            "root_release_verify",
            "pass",
            target_ctx,
            {"profile": "release", "release_eligible": True},
        ),
        "lean_proof_and_m3_drt": rv._make_job_receipt(
            "lean_proof_and_m3_drt",
            "pass",
            target_ctx,
            {
                "proof_receipt_digest": "a" * 64,
                "m3_verified": True,
                "drt_receipt": drt_obs,
            },
            attestation_mode="ephemeral_local_hmac",
            external_attestation=False,
        ),
        "tlc_recovery": rv._make_job_receipt(
            "tlc_recovery",
            "pass",
            target_ctx,
            {
                "configs": {
                    "Recovery.cfg": {"status": "pass", "distinct": 116},
                    "RecoveryTwoJobs.cfg": {"status": "pass", "distinct": 3608},
                }
            },
        ),
        "z3_smt_live": rv._make_job_receipt(
            "z3_smt_live",
            "pass",
            target_ctx,
            {"queries_executed": 2, "doctor_only": False},
        ),
        "vertical_slices": rv._make_job_receipt(
            "vertical_slices",
            "pass",
            target_ctx,
            {
                "slices": {
                    "budget": {"status": "pass", "profile": "release", "release_eligible": True},
                    "recovery": {"status": "pass", "profile": "release", "release_eligible": True},
                    "ports": {"status": "pass", "profile": "release", "release_eligible": True},
                }
            },
        ),
        "browser_and_mutation": rv._make_job_receipt(
            "browser_and_mutation",
            "pass",
            target_ctx,
            {"browser_verified": True, "journey_verified": True, "mutation_killed": 5},
        ),
        "packaging": rv._make_job_receipt(
            "packaging",
            "pass",
            target_ctx,
            {"wheel_built": True, "sdist_built": True},
        ),
        "policy_approvals": rv._make_job_receipt(
            "policy_approvals",
            "pass",
            target_ctx,
            {"policy_mode": "enforce", "unbound_required_obligations": []},
        ),
    }


class H09ReleaseGateTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="indraloom-h09-")
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name).resolve()

    def test_exact_below_above_quotas_and_double_crash(self) -> None:
        tgt = {"name": "quota_check", "reference": _ok_side, "candidate": _ok_side, "scope": "release"}

        # 1. Exact RELEASE_BUDGET (15/6/6) with fresh runner entropy passes
        res_exact = run_campaign(
            tgt,
            lambda **_kw: _build_diverse_scenarios(15, 6, 6),
            budget=RELEASE_BUDGET,
        )
        self.assertEqual(res_exact["status"], "pass", res_exact)
        self.assertFalse(res_exact["replay_mode"])
        self.assertTrue(res_exact["fresh_seed_policy_satisfied"])
        self.assertEqual(len(res_exact["fresh_seeds"]), 3)
        self.assertEqual(
            res_exact["observed_receipt"]["unique_by_class"],
            {"valid": 15, "malformed_structure": 6, "semantic_contradiction": 6},
        )
        ver_exact = verify_drt_receipt(RELEASE_BUDGET, res_exact["observed_receipt"])
        self.assertTrue(ver_exact["valid"], ver_exact)

        # 2. Above quota (18/8/8) passes
        res_above = run_campaign(
            tgt,
            lambda **_kw: _build_diverse_scenarios(18, 8, 8),
            budget=RELEASE_BUDGET,
        )
        self.assertEqual(res_above["status"], "pass", res_above)
        self.assertTrue(verify_drt_receipt(RELEASE_BUDGET, res_above["observed_receipt"])["valid"])

        # 3. Below quota in each class (14/6/6, 15/5/6, 15/6/5) fails closed
        for counts, missing_cls in (
            ((14, 6, 6), "valid"),
            ((15, 5, 6), "malformed_structure"),
            ((15, 6, 5), "semantic_contradiction"),
        ):
            res_short = run_campaign(
                tgt,
                lambda _c=counts, **_kw: _build_diverse_scenarios(*_c),
                budget=RELEASE_BUDGET,
            )
            self.assertEqual(res_short["status"], "inconclusive")
            self.assertTrue(any(f"quota_shortfall:{missing_cls}:" in q for q in res_short["quota_failures"]))
            ver_short = verify_drt_receipt(RELEASE_BUDGET, res_short["observed_receipt"])
            self.assertFalse(ver_short["valid"])
            self.assertTrue(any(f"quota_shortfall:{missing_cls}:" in r for r in ver_short["reasons"]))

        # 4. Double crash (both sides raising) -> infra_error / inconclusive / rejected by verify_drt_receipt
        def _boom(_inp: dict) -> dict:
            raise RuntimeError("runner_boom")

        res_crash = run_campaign(
            {"name": "double_crash", "reference": _boom, "candidate": _boom, "scope": "release"},
            lambda **_kw: _build_diverse_scenarios(15, 6, 6),
            budget=RELEASE_BUDGET,
        )
        self.assertEqual(res_crash["status"], "inconclusive")
        self.assertEqual(res_crash["stats"]["matched_valid"], 0)
        self.assertGreater(res_crash["stats"]["infra_error"], 0)
        ver_crash = verify_drt_receipt(RELEASE_BUDGET, res_crash["observed_receipt"])
        self.assertFalse(ver_crash["valid"])
        self.assertIn("drt_infra_errors_detected", ver_crash["reasons"])

    def test_pr_budget_mutant_rejected_even_with_sufficient_counts(self) -> None:
        tgt = {"name": "pr_vs_rel", "reference": _ok_side, "candidate": _ok_side}
        res_pr = run_campaign(
            tgt,
            lambda **_kw: _build_diverse_scenarios(16, 8, 8),
            budget=PR_BUDGET,
        )
        self.assertEqual(res_pr["status"], "pass")
        self.assertGreaterEqual(res_pr["observed_receipt"]["unique_by_class"]["valid"], 15)
        self.assertGreaterEqual(res_pr["observed_receipt"]["unique_by_class"]["malformed_structure"], 6)
        self.assertGreaterEqual(res_pr["observed_receipt"]["unique_by_class"]["semantic_contradiction"], 6)

        ver = verify_drt_receipt(RELEASE_BUDGET, res_pr["observed_receipt"])
        self.assertFalse(ver["valid"])
        self.assertTrue(any(r.startswith("budget_preset_mismatch:") for r in ver["reasons"]), ver)
        self.assertIn("budget_digest_mismatch", ver["reasons"])

        # Also verify forged budget_name="release" with PR budget_digest is caught
        forged = copy.deepcopy(res_pr["observed_receipt"])
        forged["budget_name"] = "release"
        ver_forged = verify_drt_receipt(RELEASE_BUDGET, forged)
        self.assertFalse(ver_forged["valid"])
        self.assertIn("budget_digest_mismatch", ver_forged["reasons"])

    def test_semantic_duplicate_inflation_caught_and_behavioral_distinctions_preserved(self) -> None:
        def _make_rel_payload(
            subj: str, act_subj: str, ev_plan_same: bool = True, scope: str = "full", min_c: int = 1
        ) -> dict:
            pc = {
                "schema": 1,
                "version": "2.2.1",
                "subject": subj,
                "policy": "rel-pol",
                "scope": scope,
                "checks": [
                    {"id": "c1", "kind": "command", "min_count": min_c, "needs": [], "reasons": [scope]}
                ],
            }
            pd = digest(pc)
            return {
                "plan": {**pc, "digest": pd},
                "computed_digest": pd,
                "actual_subject": act_subj,
                "approvals": [],
                "evidence": [
                    {
                        "id": "c1",
                        "kind": "command",
                        "plan": pd if ev_plan_same else "stale-digest-0",
                        "status": "pass",
                        "count": min_c,
                        "summary": "ok",
                        "details": {},
                    }
                ],
            }

        # Nonce/subject ID inflation ("rel-7-0" .. "rel-7-19") collapses to 1 semantic scenario!
        k0 = semantic_scenario_key("valid", _make_rel_payload("rel-7-0", "rel-7-0"))
        k1 = semantic_scenario_key("valid", _make_rel_payload("rel-19-4", "rel-19-4"))
        self.assertEqual(k0, k1)

        # Behavioral distinctions MUST NOT collapse
        k_subj_mismatch = semantic_scenario_key(
            "semantic_contradiction", _make_rel_payload("rel-7-0", "other-7-0")
        )
        k_subj_same = semantic_scenario_key("semantic_contradiction", _make_rel_payload("rel-7-0", "rel-7-0"))
        self.assertNotEqual(k_subj_mismatch, k_subj_same)

        k_stale = semantic_scenario_key(
            "semantic_contradiction", _make_rel_payload("rel-7-0", "rel-7-0", ev_plan_same=False)
        )
        self.assertNotEqual(k_stale, k_subj_same)

        k_scope = semantic_scenario_key("valid", _make_rel_payload("rel-7-0", "rel-7-0", scope="selected"))
        self.assertNotEqual(k0, k_scope)

        k_boundary = semantic_scenario_key("valid", _make_rel_payload("rel-7-0", "rel-7-0", min_c=2))
        self.assertNotEqual(k0, k_boundary)

        k_uni_nfc = semantic_scenario_key("valid", _make_rel_payload("caf\u00e9", "caf\u00e9"))
        k_uni_nfd = semantic_scenario_key("valid", _make_rel_payload("cafe\u0301", "cafe\u0301"))
        self.assertNotEqual(k_uni_nfc, k_uni_nfd)
        self.assertNotEqual(k0, k_uni_nfc)

        k_app_self = semantic_scenario_key(
            "semantic_contradiction", {"approvals": [{"author": "a1", "approver": "a1"}]}
        )
        k_app_indep = semantic_scenario_key(
            "semantic_contradiction", {"approvals": [{"author": "a1", "approver": "b2"}]}
        )
        self.assertNotEqual(k_app_self, k_app_indep)

        k_mal_int = semantic_scenario_key("malformed_structure", {"count": 1})
        k_mal_str = semantic_scenario_key("malformed_structure", {"count": "1"})
        k_mal_flt = semantic_scenario_key("malformed_structure", {"count": 1.0})
        self.assertEqual(len({k_mal_int, k_mal_str, k_mal_flt}), 3)

        # Inflation campaign with 20 valid payloads differing only in rel-<seed>-<i> collapses to 1
        def _inflated_gen(*, seed: int, **_kw) -> list[dict]:
            out = [
                {
                    "input_class": "valid",
                    "input": _make_rel_payload(f"rel-{seed}-{i}", f"rel-{seed}-{i}"),
                    "expect_pass": True,
                }
                for i in range(20)
            ]
            out.extend(
                {
                    "input_class": "malformed_structure",
                    "input": {"plan": {"digest": f"d-{seed}-{i}"}, "evidence": [{}]},
                }
                for i in range(6)
            )
            out.extend(
                {
                    "input_class": "semantic_contradiction",
                    "input": _make_rel_payload(f"st-{seed}-{i}", f"st-{seed}-{i}", ev_plan_same=False),
                }
                for i in range(6)
            )
            return out

        def _inf_side(p: dict) -> dict:
            if not p.get("computed_digest") or any(
                e.get("plan") != p.get("computed_digest")
                for e in p.get("evidence", [])
                if isinstance(e, dict)
            ):
                return {"status": "inconclusive", "verdict": "inconclusive", "rejected": True}
            return {"status": "pass", "verdict": "pass", "rejected": False}

        inf_res = run_campaign(
            {
                "name": "inflated",
                "reference": _inf_side,
                "candidate": _inf_side,
            },
            _inflated_gen,
            budget=RELEASE_BUDGET,
        )
        self.assertEqual(inf_res["status"], "inconclusive")
        self.assertEqual(inf_res["by_class"]["valid"]["unique_compared"], 1)
        self.assertEqual(inf_res["by_class"]["malformed_structure"]["unique_compared"], 1)
        self.assertEqual(inf_res["by_class"]["semantic_contradiction"]["unique_compared"], 1)

        # Real release_verify._drt_gen satisfies >= 15/6/6 semantically unique scenarios!
        seen_by_cls: dict[str, set[str]] = {
            "valid": set(),
            "malformed_structure": set(),
            "semantic_contradiction": set(),
        }
        for item in rv._drt_gen(seed=7, budget=RELEASE_BUDGET, uncovered_cells=[]):
            cls = item["input_class"]
            seen_by_cls[cls].add(semantic_scenario_key(cls, item["input"]))
        self.assertGreaterEqual(len(seen_by_cls["valid"]), 15)
        self.assertGreaterEqual(len(seen_by_cls["malformed_structure"]), 6)
        self.assertGreaterEqual(len(seen_by_cls["semantic_contradiction"]), 6)

    def test_fresh_entropy_seeds_and_replay_seeds_cannot_satisfy_release_policy(self) -> None:
        tgt = {"name": "seed_policy", "reference": _ok_side, "candidate": _ok_side, "scope": "release"}
        r1 = run_campaign(tgt, lambda **_kw: _build_diverse_scenarios(15, 6, 6), budget=RELEASE_BUDGET)
        r2 = run_campaign(tgt, lambda **_kw: _build_diverse_scenarios(15, 6, 6), budget=RELEASE_BUDGET)
        self.assertNotEqual(r1["fresh_seeds"], [101, 118, 135])
        self.assertNotEqual(r1["fresh_seeds"], r2["fresh_seeds"])
        self.assertTrue(all(s >= 1000 and s not in RELEASE_BUDGET["fixed_seeds"] for s in r1["fresh_seeds"]))

        # Deterministic replay using recorded fresh seeds works for reproduction, NEVER satisfies release policy
        replay_res = run_campaign(
            tgt,
            lambda **_kw: _build_diverse_scenarios(15, 6, 6),
            budget=RELEASE_BUDGET,
            replay_seeds=[*RELEASE_BUDGET["fixed_seeds"], *r1["fresh_seeds"]],
        )
        self.assertEqual(replay_res["status"], "pass")
        self.assertTrue(replay_res["replay_mode"])
        self.assertFalse(replay_res["fresh_seed_policy_satisfied"])
        ver_rep = verify_drt_receipt(RELEASE_BUDGET, replay_res["observed_receipt"])
        self.assertFalse(ver_rep["valid"])
        self.assertIn("replay_mode_forbidden_for_release", ver_rep["reasons"])
        self.assertIn("fresh_seed_policy_not_satisfied", ver_rep["reasons"])

        # Explicit seeds=[...] also cannot satisfy release policy (seed-swap defense)
        swap_res = run_campaign(
            tgt,
            lambda **_kw: _build_diverse_scenarios(15, 6, 6),
            budget=RELEASE_BUDGET,
            seeds=[7, 11, 29, 101, 118, 135],
        )
        ver_swap = verify_drt_receipt(RELEASE_BUDGET, swap_res["observed_receipt"])
        self.assertFalse(ver_swap["valid"])
        self.assertIn("replay_mode_forbidden_for_release", ver_swap["reasons"])

    def test_aggregator_and_trust_boundary_deny_mismatch_missing_jobs_and_doctor(self) -> None:
        tgt = {"name": "agg_drt", "reference": _ok_side, "candidate": _ok_side, "scope": "release"}
        drt_ok = run_campaign(tgt, lambda **_kw: _build_diverse_scenarios(15, 6, 6), budget=RELEASE_BUDGET)
        target_ctx = {
            "target_subject_digest": "s" * 64,
            "target_tree_digest": "t" * 64,
            "target_digest": digest({"target_subject_digest": "s" * 64, "target_tree_digest": "t" * 64}),
        }
        receipts = _valid_job_receipts(target_ctx, drt_ok["observed_receipt"])

        # 1. Valid complete bound job graph passes
        agg_ok = rv.aggregate_release_receipts(
            rv.DEFAULT_RELEASE_POLICY,
            receipts,
            target_digest=target_ctx["target_digest"],
            target_subject_digest=target_ctx["target_subject_digest"],
        )
        self.assertTrue(agg_ok["valid"], agg_ok)

        # 2. Target digest mismatch on one job denied
        bad_td = copy.deepcopy(receipts)
        bad_td["z3_smt_live"] = rv._make_job_receipt(
            "z3_smt_live",
            "pass",
            {
                "target_subject_digest": "s" * 64,
                "target_tree_digest": "f" * 64,
                "target_digest": "f" * 64,
            },
            {"queries_executed": 2, "doctor_only": False},
        )
        agg_td = rv.aggregate_release_receipts(
            rv.DEFAULT_RELEASE_POLICY,
            bad_td,
            target_digest=target_ctx["target_digest"],
            target_subject_digest=target_ctx["target_subject_digest"],
        )
        self.assertFalse(agg_td["valid"])
        self.assertEqual(agg_td["reason"], "target_digest_mismatch")

        # 3. Missing mandatory job z3_smt_live denied
        miss_z3 = {k: v for k, v in receipts.items() if k != "z3_smt_live"}
        agg_z3 = rv.aggregate_release_receipts(
            rv.DEFAULT_RELEASE_POLICY, miss_z3, target_digest=target_ctx["target_digest"]
        )
        self.assertFalse(agg_z3["valid"])
        self.assertEqual(agg_z3["reason"], "skipped_mandatory_job")
        self.assertEqual(agg_z3["missing_jobs"], ["z3_smt_live"])

        # 4. Missing ports slice in vertical_slices denied
        miss_ports = copy.deepcopy(receipts)
        del miss_ports["vertical_slices"]["evidence"]["slices"]["ports"]
        miss_ports["vertical_slices"]["receipt_digest"] = digest(
            {k: v for k, v in miss_ports["vertical_slices"].items() if k != "receipt_digest"}
        )
        agg_ports = rv.aggregate_release_receipts(
            rv.DEFAULT_RELEASE_POLICY, miss_ports, target_digest=target_ctx["target_digest"]
        )
        self.assertFalse(agg_ports["valid"])
        self.assertIn("vertical_slice_unverified:ports", agg_ports["reasons"])

        # 5. doctor masquerading as a receipt denied
        doc_fake = copy.deepcopy(receipts)
        doc_fake["doctor"] = {
            "job_id": "doctor",
            "kind": "doctor",
            "status": "pass",
            "target_digest": target_ctx["target_digest"],
        }
        agg_doc = rv.aggregate_release_receipts(
            rv.DEFAULT_RELEASE_POLICY, doc_fake, target_digest=target_ctx["target_digest"]
        )
        self.assertFalse(agg_doc["valid"])
        self.assertEqual(agg_doc["reason"], "doctor_not_a_release_receipt")

        # 6. verify_trust_boundary refuses bare executed_jobs when require_job_receipts=True
        (self.work / "app.py").write_text("X = 1\n", encoding="utf-8")
        (self.work / "indraloom.toml").write_text(
            f'version = 1\n[[checks]]\nid = "ok"\nkind = "command"\nargv = {json.dumps([sys.executable, "-c", "import app"])}\n',
            encoding="utf-8",
        )
        rep = core_run(self.work)
        rel_rep = f".indraloom/runs/{rep['run']}/report.json"
        att_path = self.work / ".indraloom" / "attestations" / "b.json"
        work_ctx = rv.compute_target_context(self.work)
        work_receipts = _valid_job_receipts(work_ctx, drt_ok["observed_receipt"])
        with patch.dict(os.environ, {"INDRALOOM_TB_KEY": "tb-secret"}):
            attest_bundle(
                self.work,
                rel_rep,
                key_env="INDRALOOM_TB_KEY",
                pins={"target_digest": work_ctx["target_digest"], "session_nonce": "h09-n1"},
                out=att_path,
            )
            no_rcpt = verify_trust_boundary(
                self.work,
                att_path,
                expected_report=rel_rep,
                key_env="INDRALOOM_TB_KEY",
                mandatory_jobs=list(rv.MANDATORY_RELEASE_JOBS),
                executed_jobs=list(rv.MANDATORY_RELEASE_JOBS),
                require_job_receipts=True,
                seen_nonces=set(),
            )
            self.assertEqual(no_rcpt["status"], "fail")
            self.assertEqual(no_rcpt["reason"], "missing_job_receipts")

            with_rcpt = verify_trust_boundary(
                self.work,
                att_path,
                expected_report=rel_rep,
                key_env="INDRALOOM_TB_KEY",
                expected_release_policy=rv.DEFAULT_RELEASE_POLICY,
                job_receipts=work_receipts,
                expected_target_digest=work_ctx["target_digest"],
                seen_nonces=set(),
            )
            self.assertEqual(with_rcpt["status"], "pass", with_rcpt)

        # 7. Refusal to silently claim external_attestation=True without configured HMAC signature
        unsigned_claim = copy.deepcopy(receipts)
        unsigned_claim["lean_proof_and_m3_drt"]["external_attestation"] = True
        unsigned_claim["lean_proof_and_m3_drt"]["receipt_digest"] = digest(
            {
                k: v
                for k, v in unsigned_claim["lean_proof_and_m3_drt"].items()
                if k not in ("receipt_digest", "signature")
            }
        )
        res_claim = verify_bound_job_receipts(
            rv.DEFAULT_RELEASE_POLICY,
            unsigned_claim,
            target_digest=target_ctx["target_digest"],
        )
        self.assertFalse(res_claim["valid"])
        self.assertEqual(res_claim["reason"], "unsigned_external_attestation_claim")

    def test_m3_provenance_proof_receipt_digest_binding_and_verify_release_receipt(self) -> None:
        # M3 build_and_attest + verify_build rejects wrong proof_receipt_digest & tampered product
        snap = self.work / "m3"
        snap.mkdir()
        (snap / "mod.py").write_text("print('v1')\n", encoding="utf-8")
        with patch.dict(os.environ, {"INDRALOOM_H09_M3_KEY": "m3-secret"}):
            built = build_and_attest(
                snap,
                {
                    "kind": "command",
                    "command": [
                        sys.executable,
                        "-c",
                        "from pathlib import Path; Path('prod.bin').write_bytes(b'ok')",
                    ],
                    "materials": ["mod.py"],
                    "products": ["prod.bin"],
                    "proof_receipt_digest": "1" * 64,
                },
                {"issuer": "h09-ci", "key_env": "INDRALOOM_H09_M3_KEY"},
                output_dir=self.work / "m3_out",
            )
            self.assertEqual(built["status"], "pass")
            st = built["statement"]
            prod = Path(built["product_paths"]["prod.bin"])
            ver_ok = verify_build(
                st,
                {**st["materials"], "proof_receipt_digest": "1" * 64},
                prod,
                {"allowed_issuers": ["h09-ci"], "key_env": "INDRALOOM_H09_M3_KEY"},
            )
            self.assertTrue(ver_ok["valid"], ver_ok)

            ver_bad_proof = verify_build(
                st,
                {**st["materials"], "proof_receipt_digest": "2" * 64},
                prod,
                {"allowed_issuers": ["h09-ci"], "key_env": "INDRALOOM_H09_M3_KEY"},
            )
            self.assertFalse(ver_bad_proof["valid"])
            self.assertEqual(ver_bad_proof["reason"], "proof_receipt_digest_mismatch")

        # verify_release_receipt validates complete receipt bound to repo and rejects stale/tampered receipts
        repo = self.work / "rel_repo"
        repo.mkdir()
        (repo / "app.py").write_text("V = 1\n", encoding="utf-8")
        ctx = rv.compute_target_context(repo)
        drt_ok = run_campaign(
            {"name": "rr", "reference": _ok_side, "candidate": _ok_side, "scope": "release"},
            lambda **_kw: _build_diverse_scenarios(15, 6, 6),
            budget=RELEASE_BUDGET,
        )
        receipts = _valid_job_receipts(ctx, drt_ok["observed_receipt"])
        body = {
            "schema": "indraloom.release_receipt/v1",
            "status": "pass",
            "release_eligible": True,
            "release_authorization": "granted",
            "target_subject_digest": ctx["target_subject_digest"],
            "target_tree_digest": ctx["target_tree_digest"],
            "target_digest": ctx["target_digest"],
            "job_receipts": receipts,
            "attestation_mode": "ephemeral_local_hmac",
            "external_attestation": False,
        }
        full_rcpt = {**body, "receipt_digest": digest(body)}
        v_ok = rv.verify_release_receipt(repo, full_rcpt)
        self.assertTrue(v_ok["valid"], v_ok)

        # Mutating repo file invalidates release receipt
        (repo / "app.py").write_text("V = 2\n", encoding="utf-8")
        v_stale = rv.verify_release_receipt(repo, full_rcpt)
        self.assertFalse(v_stale["valid"])
        self.assertIn("target_subject_digest_mismatch", v_stale["reasons"])


if __name__ == "__main__":
    unittest.main()
