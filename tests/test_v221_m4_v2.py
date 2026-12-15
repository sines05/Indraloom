"""Milestone C M4+V2 tests: Generalized DRT across Verifier, Budget, Recovery ITF, and Ports."""

from __future__ import annotations

import json
from pathlib import Path
import random
import shutil
import subprocess
import sys
import tempfile
import unittest

from indraloom.assurance.coverage import plan_coverage
from indraloom.assurance.drt import (
    DRT_CAMPAIGN_SCHEMA,
    PR_BUDGET,
    RELEASE_BUDGET,
    crystallize_drt_case,
    replay_case,
    replay_drt_corpus,
    run_campaign,
    run_drt_repair_loop,
)
from indraloom.assurance.refinement import check_refinement, import_itf_trace
from indraloom.core import decide, digest

ROOT = Path(__file__).resolve().parents[1]
VERIFIER_MODEL = ROOT / "examples" / "assurance" / "verifier" / "model"
BUDGET_DIR = ROOT / "examples" / "assurance" / "budget"
PORTS_DIR = ROOT / "examples" / "assurance" / "ports"


class M4GeneralizedDrtTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name).resolve()

    def test_m4_budget_quotas_boundaries_double_crash_and_both_reject(self) -> None:
        def gen(*, seed: int, budget: dict, uncovered_cells: list) -> list[dict]:
            rng = random.Random(seed)
            out: list[dict] = []
            for i in range(6):
                x = rng.randint(1, 50)
                out.append({"input_class": "valid", "input": {"x": x}, "expect_pass": True})
            for i in range(3):
                out.append({"input_class": "malformed_structure", "input": {"bad": i}})
            for i in range(3):
                out.append({"input_class": "semantic_contradiction", "input": {"contradict": i}})
            return out

        def good_side(inp: dict) -> dict:
            if "bad" in inp or "contradict" in inp:
                return {"status": "inconclusive", "rejected": True}
            return {"status": "pass", "observation": inp["x"] + 1}

        # 1. Exact PR_BUDGET passes (with single seed hitting 6 valid, 3 malformed, 3 contradiction)
        res_ok = run_campaign(
            {"name": "exact", "reference": good_side, "candidate": good_side},
            gen,
            budget=PR_BUDGET,
            seeds=[7],
        )
        self.assertEqual(res_ok["schema"], DRT_CAMPAIGN_SCHEMA)
        self.assertEqual(res_ok["status"], "pass", res_ok)
        self.assertFalse(res_ok["general_equivalence_proved"])
        self.assertEqual(res_ok["by_class"]["valid"]["unique_compared"], 6)
        self.assertEqual(res_ok["by_class"]["malformed_structure"]["unique_compared"], 3)
        self.assertEqual(res_ok["by_class"]["semantic_contradiction"]["unique_compared"], 3)

        # 2. Just below quota -> inconclusive
        tight = {**RELEASE_BUDGET}
        res_short = run_campaign(
            {"name": "short", "reference": good_side, "candidate": good_side},
            gen,
            budget=tight,
            seeds=[7],
        )
        self.assertEqual(res_short["status"], "inconclusive", res_short)
        self.assertTrue(any(q.startswith("quota_shortfall:") for q in res_short["quota_failures"]))

        # 3. Both sides crashing MUST NOT count as match -> inconclusive (infra_error)
        def crash_side(_inp: dict) -> dict:
            raise RuntimeError("boom")

        res_crash = run_campaign(
            {"name": "double_crash", "reference": crash_side, "candidate": crash_side},
            gen,
            budget=PR_BUDGET,
            seeds=[7],
        )
        self.assertEqual(res_crash["status"], "inconclusive", res_crash)
        self.assertEqual(res_crash["stats"]["matched_valid"], 0)
        self.assertGreater(res_crash["stats"]["infra_error"], 0)

        # 4. Both sides rejecting valid input -> diverged / fail (not matched_valid!)
        def reject_all_side(inp: dict) -> dict:
            return {"status": "fail", "rejected": True}

        res_both_rej = run_campaign(
            {"name": "both_reject_valid", "reference": reject_all_side, "candidate": reject_all_side},
            gen,
            budget=PR_BUDGET,
            seeds=[7],
        )
        self.assertEqual(res_both_rej["status"], "fail", res_both_rej)
        self.assertEqual(res_both_rej["by_class"]["valid"]["diverged"], 6)

    def test_m4_cegis_repair_loop_x17_catches_18_with_fresh_seeds(self) -> None:
        corpus = self.work / "cegis_corpus"

        def ref_oracle(inp: dict) -> dict:
            if "bad" in inp or "contradict" in inp:
                return {"status": "inconclusive", "rejected": True}
            return {"status": "pass", "observation": True}

        def make_cand(threshold: int, inclusive: bool):
            def _cand(inp: dict) -> dict:
                if "bad" in inp or "contradict" in inp:
                    return {"status": "inconclusive", "rejected": True}
                x = inp["x"]
                ok = (x <= threshold) if inclusive else (x < threshold)
                return {"status": "pass", "observation": ok}

            return _cand

        def gen(*, seed: int, budget: dict, uncovered_cells: list) -> list[dict]:
            rng = random.Random(seed)
            # Seed round 1 with threshold=17 (x < 17) -> finds 17; fresh seeds catch 18 after fix x <= 17
            hi = 17 if seed < 10 else 25
            cases = [
                {"input_class": "valid", "input": {"x": i}, "expect_pass": True} for i in range(12, hi + 1)
            ]
            for k in range(3):
                cases.append(
                    {
                        "input_class": "valid",
                        "input": {"x": rng.randint(15, 22) + k * 0 + (0 if seed < 10 else 20)},
                        "expect_pass": True,
                    }
                )
            cases.extend({"input_class": "malformed_structure", "input": {"bad": i}} for i in range(3))
            cases.extend(
                {"input_class": "semantic_contradiction", "input": {"contradict": i}} for i in range(3)
            )
            return cases

        def proposer(rnd: int, ces: list[dict], _attempts: list[dict]) -> dict:
            if rnd == 1:
                return {"candidate": ("lt17", 17, False)}
            if rnd == 2:
                return {"candidate": ("le17", 17, True)}
            return {"candidate": ("ok", 100, True)}

        res = run_drt_repair_loop(
            self.work,
            corpus_dir=corpus,
            proposer=proposer,
            targets_for_candidate=lambda c: {
                "name": c[0],
                "reference": ref_oracle,
                "candidate": make_cand(c[1], c[2]),
            },
            generator=gen,
            budget={
                **PR_BUDGET,
                "min_per_class": {"valid": 6, "malformed_structure": 3, "semantic_contradiction": 3},
            },
            fresh_seeds_fn=lambda r: [7] if r == 1 else [7 + r * 50],
            max_rounds=4,
        )
        self.assertEqual(res["status"], "pass", res)
        self.assertEqual(len(res["attempts"]), 3)
        # Round 2 candidate (x <= 17) passed crystallized corpus (17) yet failed fresh generation (caught >= 18!)
        self.assertTrue(res["attempts"][1]["corpus_passed"])
        self.assertFalse(res["attempts"][1]["generator_passed"])
        r2_xs = [c["minimized_input"]["x"] for c in res["counterexamples"] if c["minimized_input"]["x"] >= 18]
        self.assertTrue(
            r2_xs, f"Fresh generation after fixing x<17->x<=17 did not catch >=18: {res['counterexamples']}"
        )

    def test_m4_verifier_drt_finds_mutant_shrinks_crystallizes_and_replays(self) -> None:
        lean_bin = shutil.which("lean")
        lake_bin = shutil.which("lake")
        verifier_exe: Path | None = None
        if lean_bin and lake_bin:
            bdir = self.work / "ver_build"
            shutil.copytree(VERIFIER_MODEL, bdir)
            subprocess.run([lake_bin, "build"], cwd=bdir, capture_output=True, text=True, check=True)
            verifier_exe = bdir / ".lake" / "build" / "bin" / "verifier_ref"

        def make_scenario(
            *,
            subj: str = "subj-drt",
            stale: bool = False,
            empty_checks: bool = False,
            dup_fail_second: bool = False,
            req_int: bool = False,
        ) -> dict:
            chk = {"id": "c1", "kind": "command", "min_count": 1, "needs": [], "reasons": ["full"]}
            plan_core = {
                "schema": 1,
                "version": "2.2.0",
                "subject": subj,
                "policy": "pol-drt",
                "scope": "full",
                "checks": [] if empty_checks else [chk],
                "assurance": {
                    "mode": "enforce",
                    "requirements": ["REQ-1"],
                    "invariants": ["INV-1"],
                    "unbound_required_obligations": [],
                    "obligations": [
                        {
                            "id": "O-1",
                            "invariant_id": "INV-1",
                            "requirement_id": 123 if req_int else "REQ-1",
                            "method": "command",
                            "checks": ["c1"],
                            "negative_controls": [],
                            "witnesses": [],
                            "min_count": 1,
                            "critical": True,
                        }
                    ],
                },
            }
            p_dig = digest(plan_core)
            plan_obj = {**plan_core, "digest": p_dig}
            ev_plan = "old-digest" if stale else p_dig
            evs = [
                {
                    "id": "c1",
                    "kind": "command",
                    "plan": ev_plan,
                    "status": "pass",
                    "count": 1,
                    "summary": "ok",
                    "details": {"witnesses": []},
                }
            ]
            if dup_fail_second:
                evs.append(
                    {
                        "id": "c1",
                        "kind": "command",
                        "plan": p_dig,
                        "status": "fail",
                        "count": 1,
                        "summary": "fail",
                        "details": {},
                    }
                )
            return {
                "plan": plan_obj,
                "computed_digest": p_dig,
                "actual_subject": subj,
                "approvals": [],
                "evidence": evs,
            }

        def gen(*, seed: int, budget: dict, uncovered_cells: list) -> list[dict]:
            cases = []
            for i in range(6):
                checks = [
                    {"id": "c1", "kind": "command", "min_count": 1 + i, "needs": [], "reasons": ["full"]}
                ]
                if i >= 3:
                    checks.append(
                        {"id": "c2", "kind": "command", "min_count": 1, "needs": [], "reasons": ["full"]}
                    )
                plan_core = {
                    "schema": 1,
                    "version": "2.2.0",
                    "subject": f"subj-{seed}-{i}",
                    "policy": "pol-drt",
                    "scope": "full",
                    "checks": checks,
                    "assurance": {
                        "mode": "enforce",
                        "requirements": ["REQ-1"],
                        "invariants": ["INV-1"],
                        "unbound_required_obligations": [],
                        "obligations": [
                            {
                                "id": "O-1",
                                "invariant_id": "INV-1",
                                "requirement_id": "REQ-1",
                                "method": "command",
                                "checks": ["c1"],
                                "negative_controls": [],
                                "witnesses": [],
                                "min_count": 1 + i,
                                "critical": True,
                            }
                        ],
                    },
                }
                pd = digest(plan_core)
                evs = [
                    {
                        "id": c["id"],
                        "kind": "command",
                        "plan": pd,
                        "status": "pass",
                        "count": c["min_count"],
                        "summary": "ok",
                        "details": {"witnesses": []},
                    }
                    for c in checks
                ]
                cases.append(
                    {
                        "input_class": "valid",
                        "input": {
                            "plan": {**plan_core, "digest": pd},
                            "computed_digest": pd,
                            "actual_subject": f"subj-{seed}-{i}",
                            "approvals": [],
                            "evidence": evs,
                        },
                        "expect_pass": True,
                    }
                )
            # Unlisted seeded stale case + invalid cases
            cases.append(
                {
                    "input_class": "semantic_contradiction",
                    "input": make_scenario(stale=True),
                    "divergence_hint": "stale_accepted",
                }
            )
            cases.append({"input_class": "semantic_contradiction", "input": make_scenario(empty_checks=True)})
            cases.append(
                {"input_class": "semantic_contradiction", "input": make_scenario(dup_fail_second=True)}
            )
            cases.append({"input_class": "malformed_structure", "input": make_scenario(req_int=True)})
            cases.append(
                {
                    "input_class": "malformed_structure",
                    "input": {"plan": make_scenario()["plan"], "evidence": [{}]},
                }
            )
            cases.append(
                {
                    "input_class": "malformed_structure",
                    "input": {"plan": make_scenario()["plan"], "evidence": [None]},
                }
            )
            return cases

        def py_side(payload: dict, *, buggy_stale: bool = False) -> dict:
            evs = list(payload.get("evidence", []))
            if buggy_stale:
                pdig = payload["plan"]["digest"]
                evs = [{**e, "plan": pdig} if isinstance(e, dict) else e for e in evs]
            act_subj = payload.get("actual_subject")
            if act_subj is None and isinstance(payload.get("plan"), dict):
                act_subj = payload["plan"].get("subject", "subj-drt")
            dec = decide(payload["plan"], evs, act_subj or "subj-drt")
            return {"status": dec["status"], "verdict": dec["status"], "rejected": dec["status"] != "pass"}

        def lean_or_py_ref(payload: dict) -> dict:
            if verifier_exe is not None:
                proc = subprocess.run(
                    [str(verifier_exe)],
                    input=json.dumps(payload),
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=True,
                )
                v = json.loads(proc.stdout.strip())["verdict"]
                return {"status": v, "verdict": v, "rejected": v != "pass"}
            return py_side(payload, buggy_stale=False)

        # Clean run matches across ALL 3 classes
        clean_camp = run_campaign(
            {
                "name": "verifier",
                "reference": lean_or_py_ref,
                "candidate": lambda p: py_side(p, buggy_stale=False),
            },
            gen,
            budget=PR_BUDGET,
            seeds=[7],
        )
        self.assertEqual(clean_camp["status"], "pass", clean_camp)

        # Buggy mutant skipping stale-plan check is discovered automatically, crystallized & replayed!
        mut_camp = run_campaign(
            {
                "name": "verifier",
                "reference": lean_or_py_ref,
                "candidate": lambda p: py_side(p, buggy_stale=True),
            },
            gen,
            budget=PR_BUDGET,
            seeds=[7],
        )
        self.assertEqual(mut_camp["status"], "fail", mut_camp)
        self.assertTrue(mut_camp["counterexamples"])
        ce = mut_camp["counterexamples"][0]
        corpus_dir = self.work / "ver_corpus"
        cryst = crystallize_drt_case(corpus_dir, ce)
        repro = replay_case(
            Path(cryst["path"]),
            {"reference": lean_or_py_ref, "candidate": lambda p: py_side(p, buggy_stale=True)},
            mode="reproduce",
        )
        self.assertEqual(repro["status"], "reproduced")
        verified = replay_drt_corpus(
            corpus_dir,
            {"reference": lean_or_py_ref, "candidate": lambda p: py_side(p, buggy_stale=False)},
            mode="verify_fix",
        )
        self.assertEqual(verified["status"], "pass")

    def test_m4_budget_recovery_itf_and_ports_targets_with_m2_coverage(self) -> None:
        # 1. Budget target with M2 coverage (denominator stays frozen!)
        sys.path.insert(0, str(BUDGET_DIR))
        try:
            from budget import BudgetState, run_actions
        finally:
            sys.path.remove(str(BUDGET_DIR))

        cov_plan = plan_coverage(
            invariants=[{"id": "INV-BUD-1", "revision": 1, "critical": True}],
            transitions=[
                {"id": "reserve", "kind": "normal"},
                {"id": "commit", "kind": "normal"},
                {"id": "release", "kind": "normal"},
            ],
            faults=[],
            observer_specs=[{"id": "budget-obs", "seams": ["reserve", "commit", "release"]}],
            controls=["exact-fit", "replay-unicode"],
            bounds={"max_steps": 6},
        )
        frozen_denom = cov_plan["applicable_denominator"]

        def bud_gen(*, seed: int, budget: dict, uncovered_cells: list) -> list[dict]:
            rng = random.Random(seed)
            out = [
                {
                    "input_class": "valid",
                    "step_id": "s1",
                    "operation_id": "order 1 😀",
                    "input": {
                        "initial": {"limit": 100, "used": 10, "reserved": 0},
                        "actions": [
                            {"id": "order 1 😀", "op": "reserve", "amount": 90},
                            {"id": "order 1 😀", "op": "reserve", "amount": 90},
                            {"id": "s3", "op": "commit", "amount": 40},
                            {"id": "s4", "op": "release", "amount": 20},
                        ],
                    },
                    "expect_pass": True,
                }
            ]
            for i in range(5):
                amt = rng.randint(1, 50)
                out.append(
                    {
                        "input_class": "valid",
                        "input": {
                            "initial": {"limit": 100, "used": 0, "reserved": 0},
                            "actions": [{"id": f"op {i}", "op": "reserve", "amount": amt}],
                        },
                        "expect_pass": True,
                    }
                )
            for i in range(3):
                out.append(
                    {
                        "input_class": "malformed_structure",
                        "input": {"initial": {"limit": -(i + 1), "used": 0, "reserved": 0}, "actions": []},
                    }
                )
            for i in range(3):
                out.append(
                    {
                        "input_class": "semantic_contradiction",
                        "input": {
                            "initial": {"limit": 100 + i * 10, "used": 0, "reserved": 0},
                            "actions": [
                                {"id": f"conf {i}", "op": "reserve", "amount": 10 + i * 5},
                                {"id": f"conf {i}", "op": "reserve", "amount": 20 + i * 5},
                            ],
                        },
                    }
                )
            return out

        def bud_runner(payload: dict, *, buggy_no_replay: bool = False) -> dict:
            try:
                init = payload["initial"]
                st = BudgetState(limit=init["limit"], used=init["used"], reserved=init["reserved"])
                if buggy_no_replay:
                    acts = [{**a, "id": f"step-{i}"} for i, a in enumerate(payload["actions"])]
                else:
                    acts = payload["actions"]
                _, obs = run_actions(st, acts)
                # Verify conflicting same-id errors surface cleanly
                err = next((o["error"] for o in obs if o.get("error")), None)
                if err:
                    return {"status": "inconclusive", "rejected": True, "observation": err}
                return {"status": "pass", "observation": [(o["accepted"], o["state"]) for o in obs]}
            except ValueError as exc:
                return {"status": "inconclusive", "rejected": True, "observation": str(exc)}

        def cov_obs(spec: dict, _r: dict, _c: dict, _cmp: dict) -> list[dict]:
            return [
                {
                    "invariant_id": "INV-BUD-1",
                    "transition": tr,
                    "fault": "no_fault",
                    "observer": "budget-obs",
                    "control": ctrl,
                    "transition_entered": True,
                    "precondition_met": True,
                    "fault_triggered": True,
                    "observer_active": True,
                    "causal_evidence": True,
                    "assertion_passed": True,
                    "case_id": f"bud-{tr}-{ctrl}",
                    "trace_ref": "drt-bud",
                }
                for tr in ("reserve", "commit", "release")
                for ctrl in ("exact-fit", "replay-unicode")
            ]

        bud_clean = run_campaign(
            {
                "name": "budget",
                "reference": lambda p: bud_runner(p, buggy_no_replay=False),
                "candidate": lambda p: bud_runner(p, buggy_no_replay=False),
                "coverage_observer": cov_obs,
            },
            bud_gen,
            coverage_plan=cov_plan,
            budget=PR_BUDGET,
            seeds=[7],
        )
        self.assertEqual(bud_clean["status"], "pass", bud_clean)
        self.assertEqual(bud_clean["coverage_report"]["rates"]["overall"]["applicable"], frozen_denom)
        self.assertEqual(bud_clean["coverage_report"]["gate_status"], "pass")

        bud_buggy = run_campaign(
            {
                "name": "budget",
                "reference": lambda p: bud_runner(p, buggy_no_replay=False),
                "candidate": lambda p: bud_runner(p, buggy_no_replay=True),
            },
            bud_gen,
            budget=PR_BUDGET,
            seeds=[7],
        )
        self.assertEqual(bud_buggy["status"], "fail", bud_buggy)

        # 2. Recovery ITF + prefix-set nondeterministic refinement checks (missing mapping / finite liveness -> inconclusive)
        mapping = {
            "schema_version": 1,
            "model_version": "recovery/v1",
            "model_digest": "m-dig",
            "state_projection": ["owner", "receipt"],
            "actions": {"Claim": "claim", "Timeout": "release"},
        }
        itf_missing = import_itf_trace(
            {
                "#meta": {"format": "ITF"},
                "vars": ["owner", "receipt"],
                "states": [
                    {"owner": None, "receipt": "rcpt-1"},
                    {"action": "UnknownAction", "owner": "w1", "receipt": "rcpt-1"},
                ],
            },
            mapping=mapping,
            opt_in=True,
        )
        self.assertEqual(itf_missing["status"], "inconclusive")

        itf_ok = import_itf_trace(
            {
                "#meta": {"format": "ITF"},
                "vars": ["owner", "receipt"],
                "states": [
                    {"owner": None, "receipt": "rcpt-1"},
                    {"action": "Claim", "owner": "w1", "receipt": "rcpt-1"},
                    {"action": "Timeout", "owner": None, "receipt": "rcpt-1"},
                ],
            },
            mapping=mapping,
            opt_in=True,
        )
        self.assertEqual(itf_ok["status"], "ok")
        ref_live = check_refinement(
            itf_ok["trace"],
            initial_states=lambda obs: [obs],
            step_transitions=lambda st, act, _c: [{**st, "owner": "w1" if act["op"] == "claim" else None}],
            observe=lambda s: s,
            claim_liveness=True,
        )
        self.assertEqual(ref_live["status"], "inconclusive")
        self.assertFalse(ref_live["liveness_proved"])

        # 3. Cross-language Ports DRT: Python vs Node.js on shared protocol (bigint, Unicode, timezone, null/float)
        node_bin = shutil.which("node")
        if node_bin:

            def run_port(driver: list[str], payload: dict) -> dict:
                proc = subprocess.run(
                    driver,
                    cwd=PORTS_DIR,
                    input=json.dumps(payload),
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                if proc.returncode != 0:
                    return {"crashed": True, "error": proc.stderr}
                out = json.loads(proc.stdout)
                obs = out.get("observations", [])
                if any(o.get("error") for o in obs):
                    return {"status": "inconclusive", "rejected": True, "observation": out}
                return {"status": "pass", "observation": out}

            def ports_gen(*, seed: int, budget: dict, uncovered_cells: list) -> list[dict]:
                rng = random.Random(seed)
                out = [
                    {
                        "input_class": "valid",
                        "input": {
                            "case_id": f"ports-valid-{seed}-{i}",
                            "initial": {
                                "balance": {"$bigint": str(9007199254740993 + i)},
                                "tags": ["zeta", "alpha"],
                            },
                            "actions": [
                                {
                                    "id": f"c{i}",
                                    "op": "credit",
                                    "amount": {"$bigint": str(10000000000000000 + rng.randint(1, 999))},
                                    "label": "cafe\u0301",
                                    "ts": "2026-12-13T13:30:00+07:00",
                                    "tags": ["Tie\u0302\u0301ng Vie\u0323\u0302t"],
                                    "memo": None if i % 2 == 0 else "ok",
                                }
                            ],
                        },
                        "expect_pass": True,
                    }
                    for i in range(6)
                ]
                for i in range(3):
                    out.append(
                        {
                            "input_class": "malformed_structure",
                            "input": {
                                "case_id": f"ports-mal-{seed}-{i}",
                                "initial": {"balance": {"$bigint": str(100 + i * 10)}},
                                "actions": [
                                    {
                                        "id": f"bad{i}",
                                        "op": "credit",
                                        "amount": 12.34 + i,
                                        "ts": "2026-12-13T12:00:00Z",
                                    }
                                ],
                            },
                        }
                    )
                for i in range(3):
                    out.append(
                        {
                            "input_class": "semantic_contradiction",
                            "input": {
                                "case_id": f"ports-con-{seed}-{i}",
                                "initial": {"balance": {"$bigint": str(100 + i * 10)}},
                                "actions": [
                                    {
                                        "id": f"neg{i}",
                                        "op": "credit",
                                        "amount": -(5 + i),
                                        "ts": "2026-12-13T12:00:00Z",
                                    }
                                ],
                            },
                        }
                    )
                return out

            ports_ok = run_campaign(
                {
                    "name": "ports",
                    "reference": lambda p: run_port([sys.executable, "py_driver.py"], p),
                    "candidate": lambda p: run_port([node_bin, "js_driver.mjs"], p),
                },
                ports_gen,
                budget=PR_BUDGET,
                seeds=[11],
            )
            self.assertEqual(ports_ok["status"], "pass", ports_ok)

            # Buggy Node.js float precision loss mode caught!
            ports_float_bug = run_campaign(
                {
                    "name": "ports",
                    "reference": lambda p: run_port([sys.executable, "py_driver.py"], p),
                    "candidate": lambda p: run_port([node_bin, "js_driver.mjs", "--buggy-float"], p),
                },
                ports_gen,
                budget=PR_BUDGET,
                seeds=[11],
            )
            self.assertEqual(ports_float_bug["status"], "fail", ports_float_bug)
        else:
            res_missing_node = run_campaign(
                {
                    "name": "ports_missing_node",
                    "reference": lambda p: {"status": "pass", "observation": p},
                    "candidate": lambda _p: {"crashed": True, "error": "node_unavailable"},
                },
                lambda *, seed, budget, uncovered_cells: (
                    [{"input_class": "valid", "input": {"k": i}, "expect_pass": True} for i in range(6)]
                    + [{"input_class": "malformed_structure", "input": {"bad": i}} for i in range(3)]
                    + [{"input_class": "semantic_contradiction", "input": {"con": i}} for i in range(3)]
                ),
                budget=PR_BUDGET,
                seeds=[11],
            )
            self.assertEqual(res_missing_node["status"], "inconclusive")


if __name__ == "__main__":
    unittest.main()
