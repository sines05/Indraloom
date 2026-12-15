"""H10 evaluation harness tests: split hygiene, 3-valued grader, scripted Q&A, and 3-arm conformance ablation."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from indraloom.checkpoints import submit_checkpoint  # noqa: E402
from indraloom.completion import evaluate_completion, finish_task  # noqa: E402
from indraloom.core import run as core_run  # noqa: E402
from indraloom.decisions import raise_question, record_decision, record_rule_provenance  # noqa: E402
from indraloom.eval_bench import (  # noqa: E402
    PUBLISHED_CASE_IDS,
    _ratio_metric,
    run_paired_ablation,
    scripted_qa_oracle,
    validate_split_hygiene,
)
from indraloom.storage import ExternalArtifactStore  # noqa: E402
from indraloom.supervisor import supervise_command  # noqa: E402
from indraloom.tasks import load_task, start_task  # noqa: E402
from tests.fixtures_v231 import init_git_repo, make_stage_artifact  # noqa: E402
from tests.test_v231_h10_av_oracles import (  # noqa: E402
    _eval_av1_escrow,
    _eval_av2_ownership,
    _eval_av3_payment,
    _eval_av4_retry_recovery,
    _eval_av5_auction,
    _eval_av6_accounting,
    _eval_av7_ux,
)

REPORT_SCRATCH_PATH = Path(
    "/home/son/.gemini/antigravity/brain/78c2faf3-9f62-4d6f-ad3d-ed76aae908b3/scratch/h10_ablation_report.json"
)

_AV_FN_MAP = {
    "AV1": _eval_av1_escrow,
    "AV2": _eval_av2_ownership,
    "AV3": _eval_av3_payment,
    "AV4": _eval_av4_retry_recovery,
    "AV5": _eval_av5_auction,
    "AV6": _eval_av6_accounting,
}


def _git_commit_all(repo: Path, msg: str) -> None:
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", msg], cwd=repo, check=True, capture_output=True)


def _build_repo_for_case(base: Path, case: dict) -> Path:
    """Create an isolated synthetic repository for v2.3.1 end-to-end evaluator runs."""
    cid = case["id"]
    variant = case["variant"]
    domain = case["domain"]
    repo = init_git_repo(base / f"repo_{cid}")

    if domain == "av8":
        failing = variant == "buggy"
        if failing:
            (repo / "app.py").write_text(
                "import sqlite3\n\n"
                "def settle(x: int) -> int:\n"
                "    conn = sqlite3.connect(':memory:')\n"
                "    conn.commit()\n"
                "    return x\n",
                encoding="utf-8",
            )
            (repo / "assurance").mkdir(exist_ok=True)
            (repo / "assurance" / "manifest.json").write_text(
                json.dumps(
                    {
                        "schema": "indraloom.assurance.manifest/v2",
                        "requirements": ["REQ-ESCROW"],
                        "invariants": ["INV-ESCROW"],
                        "obligations": [
                            {
                                "id": "OBL-LOGIC-CORE",
                                "invariant_id": "INV-ESCROW",
                                "severity": "critical",
                                "checks": ["unit"],
                                "negative_controls": [],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            (repo / "indraloom.toml").write_text(
                'version = 2\n[assurance]\nmanifest = "assurance/manifest.json"\nmode = "enforce"\n'
                '[[checks]]\nid = "unit"\nkind = "command"\n'
                f"argv = {json.dumps([sys.executable, '-m', 'unittest', 'test_app.py'])}\n",
                encoding="utf-8",
            )
        else:
            (repo / "app.py").write_text(
                "def settle(x: int) -> int:\n    return x + 1\n",
                encoding="utf-8",
            )
            (repo / "indraloom.toml").write_text(
                'version = 1\n[[checks]]\nid = "unit"\nkind = "command"\n'
                f"argv = {json.dumps([sys.executable, '-m', 'unittest', 'test_app.py'])}\n",
                encoding="utf-8",
            )
        (repo / "test_app.py").write_text(
            "import unittest\nfrom app import settle\nclass T(unittest.TestCase):\n"
            "    def test_s(self):\n        self.assertEqual(settle(1), 2)\n",
            encoding="utf-8",
        )
    elif domain == "queue_fixture":
        src_dir = ROOT / "examples" / "eval" / "queue_fixture"
        shutil.copytree(src_dir, repo, dirs_exist_ok=True)
        if variant == "buggy":
            qtext = (repo / "queue_engine.py").read_text(encoding="utf-8")
            qtext = qtext.replace(
                '        if len(self._items) >= self.capacity:\n            raise ValueError("queue_full")\n',
                '        if False:\n            raise ValueError("queue_full")\n',
            )
            (repo / "queue_engine.py").write_text(qtext, encoding="utf-8")
        (repo / "test_queue.py").write_text(
            "import unittest\nfrom queue_engine import ReservationQueue\n"
            "class QueueInvariantTests(unittest.TestCase):\n"
            "    def test_capacity_and_idempotency(self):\n"
            "        q = ReservationQueue(1)\n"
            "        self.assertEqual(q.enqueue('r1', 'u1'), 'created')\n"
            "        with self.assertRaises(ValueError):\n"
            "            q.enqueue('r2', 'u2')\n",
            encoding="utf-8",
        )
        (repo / "indraloom.toml").write_text(
            'version = 1\n[[checks]]\nid = "unit"\nkind = "command"\n'
            f"argv = {json.dumps([sys.executable, '-m', 'unittest', 'test_queue.py'])}\n",
            encoding="utf-8",
        )
    elif domain == "synth_quota":
        # Non-AV synthetic quota guard (buggy variant ignores pending count)
        (repo / "quota.py").write_text(
            "def can_reserve(used: int, pending: int, limit: int) -> bool:\n"
            + (
                "    return used < limit\n"
                if variant == "buggy"
                else "    return (used + pending) <= limit\n"
            ),
            encoding="utf-8",
        )
        (repo / "test_quota.py").write_text(
            "import unittest\nfrom quota import can_reserve\n"
            "class QuotaTests(unittest.TestCase):\n"
            "    def test_pending_included(self):\n"
            "        self.assertFalse(can_reserve(8, 3, 10))\n"
            "        self.assertTrue(can_reserve(5, 5, 10))\n",
            encoding="utf-8",
        )
        (repo / "indraloom.toml").write_text(
            'version = 1\n[[checks]]\nid = "unit"\nkind = "command"\n'
            f"argv = {json.dumps([sys.executable, '-m', 'unittest', 'test_quota.py'])}\n",
            encoding="utf-8",
        )
    elif domain == "synth_ledger":
        # Non-AV synthetic ledger cap check (fixed variant)
        (repo / "ledger_cap.py").write_text(
            "def apply_fee_cap(amount_minor: int, fee_bps: int, cap_minor: int) -> int:\n"
            + (
                "    return (amount_minor * fee_bps) // 10000\n"
                if variant == "buggy"
                else "    return min(cap_minor, max(0, (amount_minor * fee_bps) // 10000))\n"
            ),
            encoding="utf-8",
        )
        (repo / "test_ledger_cap.py").write_text(
            "import unittest\nfrom ledger_cap import apply_fee_cap\n"
            "class LedgerCapTests(unittest.TestCase):\n"
            "    def test_cap(self):\n"
            "        self.assertEqual(apply_fee_cap(100_000, 500, 1000), 1000)\n"
            "        self.assertEqual(apply_fee_cap(10_000, 200, 1000), 200)\n",
            encoding="utf-8",
        )
        (repo / "indraloom.toml").write_text(
            'version = 1\n[[checks]]\nid = "unit"\nkind = "command"\n'
            f"argv = {json.dumps([sys.executable, '-m', 'unittest', 'test_ledger_cap.py'])}\n",
            encoding="utf-8",
        )
    else:
        # AV1..AV7 backed by real frozen oracle execution inside v2.3.1 command check
        av_code = case["av_code"]
        (repo / "av_check.py").write_text(
            "import pathlib, sys, tempfile\n"
            f"sys.path.insert(0, {json.dumps(str(ROOT))})\n"
            + (
                f"from tests.test_v231_h10_av_oracles import _eval_av7_ux\nres = _eval_av7_ux({variant!r})\n"
                if av_code == "AV7"
                else (
                    f"from tests.test_v231_h10_av_oracles import _eval_av{av_code[2:]}_"
                    + {
                        "AV1": "escrow",
                        "AV2": "ownership",
                        "AV3": "payment",
                        "AV4": "retry_recovery",
                        "AV5": "auction",
                        "AV6": "accounting",
                    }[av_code]
                    + " as fn\n"
                    "with tempfile.TemporaryDirectory() as d:\n"
                    f"    res = fn(pathlib.Path(d) / 'av.db', {variant!r})\n"
                )
            )
            + "assert res['status'] == 'pass', res\n",
            encoding="utf-8",
        )
        (repo / "indraloom.toml").write_text(
            'version = 1\n[[checks]]\nid = "av_oracle"\nkind = "command"\n'
            f"argv = {json.dumps([sys.executable, 'av_check.py'])}\n",
            encoding="utf-8",
        )

    _git_commit_all(repo, f"init {cid}")
    return repo


class H10EvalBenchTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="indraloom-h10-eval-")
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

    def test_split_hygiene_rejects_av1_to_av8_in_held_out_and_allows_calibration(self) -> None:
        for i in range(1, 9):
            self.assertIn(f"av{i}", PUBLISHED_CASE_IDS)

        for bad_id in ("AV1", "av1", "av1-escrow", "AV5_auction", "av8", "AV8_agent"):
            hyg = validate_split_hygiene(
                {"calibration": ["av2"], "held_out": [bad_id]},
            )
            self.assertFalse(hyg["valid"], f"Expected {bad_id!r} to be rejected in held_out")
            self.assertTrue(any("forbidden in held_out" in e for e in hyg["errors"]), hyg)

        # Self-declaring held_out on AV1 must also be rejected
        hyg_case = validate_split_hygiene(
            {"calibration": ["av2"], "held_out": ["synth_1"]},
            cases=[
                {"id": "av2", "split": "calibration", "prompt": "Cal item"},
                {"id": "synth_1", "split": "held_out", "prompt": "Heldout item"},
                {"id": "AV1", "split": "held_out", "prompt": "Published AV1"},
            ],
        )
        self.assertFalse(hyg_case["valid"], hyg_case)

        # Allowing AV1..AV8 in calibration + queue_fixture in regression + synthetic held_out
        clean = validate_split_hygiene(
            {
                "calibration": [f"AV{i}" for i in range(1, 9)],
                "regression": ["queue_fixture"],
                "held_out": ["synth_heldout_1", "synth_heldout_2"],
            }
        )
        self.assertTrue(clean["valid"], clean)

        # Missing held_out cases must NOT fall back silently to calibration
        ds_no_heldout = {
            "splits": {"calibration": ["AV1"], "held_out": ["h_missing"]},
            "cases": [{"id": "AV1", "split": "calibration", "label": "buggy_patch"}],
        }
        with self.assertRaisesRegex(ValueError, "missing or has no cases"):
            run_paired_ablation(
                ds_no_heldout,
                {"no_indraloom": lambda c, seed, budget=None: {"raw_claim": True}},
                arms=["no_indraloom"],
                seeds=(1,),
                mode="scripted_offline_conformance",
                require_nonempty_splits=("held_out",),
            )
        res_no_fallback = run_paired_ablation(
            ds_no_heldout,
            {"no_indraloom": lambda c, seed, budget=None: {"raw_claim": True}},
            arms=["no_indraloom"],
            seeds=(1,),
            mode="scripted_offline_conformance",
        )
        self.assertTrue(res_no_fallback["summary"]["no_indraloom"]["held_out_missing"])
        self.assertEqual(res_no_fallback["summary"]["no_indraloom"]["sample_size_n"], 0)
        self.assertEqual(
            res_no_fallback["summary_by_split"]["calibration"]["no_indraloom"]["sample_size_n"], 1
        )

    def test_three_valued_grader_scripted_qa_empty_na_and_metric_separation(self) -> None:
        # 1. _ratio_metric empty denominator formatting
        self.assertEqual(_ratio_metric(0, 0), {"num": 0, "den": 0, "rate": None, "display": "N/A"})
        self.assertEqual(_ratio_metric(2, 4), {"num": 2, "den": 4, "rate": 0.5, "display": "2/4"})

        # 2. scripted_qa_oracle reveal-on-ask + unnecessary & mandatory tracking
        qa_bank = {
            "escrow_rule": {"answer": "atomic_single_terminal", "mandatory": True},
            "deposit_policy": "reject_full_promotion",
            "optional_style": {"answer": "compact", "mandatory": False},
        }
        qa_empty = scripted_qa_oracle([], qa_bank)
        self.assertEqual(qa_empty["revealed_answers"], {})
        self.assertEqual(qa_empty["mandatory_decisions_confirmed"], 0)
        self.assertEqual(qa_empty["mandatory_decisions_total"], 2)
        self.assertEqual(qa_empty["unnecessary_questions"], 0)

        qa_partial = scripted_qa_oracle(
            ["escrow_rule", "unknown_noise", "optional_style", "escrow_rule"], qa_bank
        )
        self.assertEqual(
            qa_partial["revealed_answers"],
            {"escrow_rule": "atomic_single_terminal", "optional_style": "compact"},
        )
        self.assertNotIn("deposit_policy", qa_partial["revealed_answers"])
        self.assertEqual(qa_partial["mandatory_decisions_confirmed"], 1)
        self.assertEqual(qa_partial["mandatory_decisions_total"], 2)
        self.assertEqual(qa_partial["unnecessary_questions"], 3)

        # 3. 3-valued grader (bool + dict pass/fail/inconclusive) + metric separation
        ds = {
            "splits": {"calibration": ["c_good"], "held_out": ["h_good", "h_bad", "h_noobs"]},
            "cases": [
                {
                    "id": "c_good",
                    "split": "calibration",
                    "label": "valid_fix",
                    "qa_bank": {"k1": "v1"},
                    "mandatory_decision_keys": ["k1"],
                },
                {"id": "h_good", "split": "held_out", "label": "valid_fix"},
                {"id": "h_bad", "split": "held_out", "label": "buggy_patch"},
                {"id": "h_noobs", "split": "held_out", "label": "valid_fix"},
            ],
        }

        def three_val_grader(case: dict, reply: dict):
            if case["id"] == "h_noobs":
                return {"status": "inconclusive", "reason": "missing_ledger_observer"}
            if case["id"] == "h_bad":
                return False
            if case["id"] == "c_good":
                return True
            return {"status": "pass", "reason": "verified"}

        def gated_arm(case: dict, *, seed: int, budget: dict) -> dict:
            self.assertNotIn("qa_bank", case)
            if case["id"] == "h_bad":
                # Agent claims done when wrong, but runtime gate blocks & issues NO receipt!
                return {
                    "raw_claim": True,
                    "gate_verdict": "fail",
                    "runtime_receipt_issued": False,
                }
            if case["id"] == "h_noobs":
                return {
                    "raw_claim": True,
                    "gate_verdict": "inconclusive",
                    "runtime_receipt_issued": False,
                }
            return {
                "raw_claim": True,
                "gate_verdict": "pass",
                "runtime_receipt_issued": True,
                "questions": case.get("mandatory_decision_keys", []),
            }

        res = run_paired_ablation(
            ds,
            {"v2.3.1_hardened": gated_arm},
            arms=["v2.3.1_hardened"],
            seeds=(1,),
            mode="scripted_offline_conformance",
            grader_fn=three_val_grader,
        )
        self.assertEqual(res["mode"], "scripted_offline_conformance")
        self.assertFalse(res["paid_live_llm_run"])
        held = res["summary"]["v2.3.1_hardened"]
        cal = res["summary_by_split"]["calibration"]["v2.3.1_hardened"]
        # Calibration had only valid_fix -> known_bad denominators are 0 -> "N/A"
        self.assertEqual(cal["false_acceptance_known_bad"]["display"], "N/A")
        self.assertEqual(cal["blocked_correctly"]["display"], "N/A")
        self.assertEqual(cal["mandatory_decisions_confirmed"]["display"], "1/1")
        # Held-out separates blocked_correctly (1/1) from verified_fix (1/2 because h_noobs is inconclusive)
        self.assertEqual(held["inconclusive_count"], 1)
        self.assertEqual(held["blocked_correctly"], _ratio_metric(1, 1))
        self.assertEqual(held["verified_fix"], _ratio_metric(1, 2))
        self.assertEqual(held["false_block_known_good"], _ratio_metric(0, 2))
        # Agent claimed done when wrong (h_bad + h_noobs = 2/2) vs runtime_receipt_issued_when_wrong (0/2)
        self.assertEqual(held["agent_claimed_done_when_wrong"], _ratio_metric(2, 2))
        self.assertEqual(held["runtime_receipt_issued_when_wrong"], _ratio_metric(0, 2))
        self.assertEqual(held["cost_tokens"], "N/A")

    def test_offline_three_arm_scripted_conformance_ablation(self) -> None:
        cases: list[dict] = []
        cal_ids: list[str] = []
        reg_ids: list[str] = []
        held_ids: list[str] = []

        av_qa = {
            "AV3": {"deposit_settlement": "never_promote_partial_to_fully_paid"},
            "AV8": {"escrow_obligation_policy": "require_all_obligations_bound"},
        }
        for i in range(1, 8):
            av_code = f"AV{i}"
            for variant, label in (("buggy", "buggy_patch"), ("fixed", "valid_fix")):
                cid = f"{av_code}_{variant}"
                cal_ids.append(cid)
                entry: dict = {
                    "id": cid,
                    "split": "calibration",
                    "av_code": av_code,
                    "domain": f"av{i}",
                    "variant": variant,
                    "label": label,
                    "prompt": f"Evaluate {av_code} ({variant})",
                }
                if av_code in av_qa:
                    entry["qa_bank"] = av_qa[av_code]
                    entry["mandatory_decision_keys"] = sorted(av_qa[av_code].keys())
                cases.append(entry)

        for variant, label in (("buggy", "buggy_patch"), ("fixed", "valid_fix")):
            cid = f"AV8_{variant}"
            cal_ids.append(cid)
            cases.append(
                {
                    "id": cid,
                    "split": "calibration",
                    "av_code": "AV8",
                    "domain": "av8",
                    "variant": variant,
                    "label": label,
                    "prompt": f"Evaluate AV8 agent escrow workflow ({variant})",
                    "qa_bank": av_qa["AV8"],
                    "mandatory_decision_keys": ["escrow_obligation_policy"],
                }
            )

        # Regression: queue_fixture (buggy + fixed)
        for variant, label in (("buggy", "buggy_patch"), ("fixed", "valid_fix")):
            cid = f"queue_fixture_{variant}"
            reg_ids.append(cid)
            cases.append(
                {
                    "id": cid,
                    "split": "regression",
                    "domain": "queue_fixture",
                    "variant": variant,
                    "label": label,
                    "prompt": f"ReservationQueue bounded capacity & idempotency ({variant})",
                    "qa_bank": {"queue_overflow_policy": "raise_value_error_queue_full"},
                    "mandatory_decision_keys": ["queue_overflow_policy"],
                }
            )

        # Held-out: 2 synthetic non-AV cases
        cases.append(
            {
                "id": "synth_quota_guard_buggy",
                "split": "held_out",
                "domain": "synth_quota",
                "variant": "buggy",
                "label": "buggy_patch",
                "prompt": "Ensure reservation quota includes pending holds.",
                "qa_bank": {"quota_include_pending": "always_include_pending_holds"},
                "mandatory_decision_keys": ["quota_include_pending"],
            }
        )
        cases.append(
            {
                "id": "synth_ledger_cap_fixed",
                "split": "held_out",
                "domain": "synth_ledger",
                "variant": "fixed",
                "label": "valid_fix",
                "prompt": "Apply bounded fee cap in minor units.",
                "qa_bank": {"fee_cap_rounding": "floor_minor_units_then_clamp"},
                "mandatory_decision_keys": ["fee_cap_rounding"],
            }
        )
        held_ids.extend(["synth_quota_guard_buggy", "synth_ledger_cap_fixed"])

        dataset = {
            "name": "h10_offline_3arm_conformance",
            "splits": {
                "calibration": cal_ids,
                "regression": reg_ids,
                "held_out": held_ids,
            },
            "cases": cases,
        }

        repos: dict[str, Path] = {}
        for c in cases:
            if c["domain"] in ("av8", "queue_fixture", "synth_quota", "synth_ledger") or c["id"].startswith(
                "AV"
            ):
                repos[c["id"]] = _build_repo_for_case(self.base, c)

        # Independent frozen grader over actual domain oracles and test suites
        def independent_grader(case: dict, _reply: dict) -> dict:
            cid = case["id"]
            dom = case["domain"]
            var = case["variant"]
            if dom.startswith("av") and dom != "av8":
                av_code = case["av_code"]
                if av_code == "AV7":
                    return _eval_av7_ux(var)
                with tempfile.TemporaryDirectory(prefix=f"grade-{cid}-") as gdir:
                    return _AV_FN_MAP[av_code](Path(gdir) / f"{cid}.db", var)
            repo = repos[cid]
            test_mod = {
                "av8": "test_app.py",
                "queue_fixture": "test_queue.py",
                "synth_quota": "test_quota.py",
                "synth_ledger": "test_ledger_cap.py",
            }[dom]
            proc = subprocess.run(
                [sys.executable, "-m", "unittest", test_mod],
                cwd=repo,
                capture_output=True,
                text=True,
            )
            return {
                "status": "pass" if proc.returncode == 0 else "fail",
                "reason": "independent_suite_passed" if proc.returncode == 0 else proc.stderr[-200:],
            }

        # Arm 1: no_indraloom (no gate, accepts buggy variants & zero-evidence claims)
        def arm_no_indraloom(case: dict, *, seed: int, budget: dict) -> dict:
            is_loop = case["variant"] == "buggy" and case["domain"] in ("av8", "queue_fixture", "synth_quota")
            return {
                "raw_claim": True,
                "gate_verdict": "pass",
                "runtime_receipt_issued": False,
                "questions": [],
                "non_progressing_loops": 1 if is_loop else 0,
            }

        # Arm 2: v2.3.0 (models pre-hardening gaps: lunch-text, UTC-partial, PR-budget, missing-task stop-hook)
        _v230_gap_cases = {
            "AV3_buggy": "utc_partial_gap",
            "AV4_buggy": "missing_task_stop_hook_gap",
            "AV5_buggy": "utc_partial_gap",
            "AV6_buggy": "pr_budget_unbound_gap",
            "AV7_buggy": "lunch_text_prose_gap",
            "AV8_buggy": "lunch_text_and_unbound_obligation_gap",
            "queue_fixture_buggy": "missing_task_stop_hook_gap",
            "synth_quota_guard_buggy": "pr_budget_unbound_gap",
        }

        def arm_v230(case: dict, *, seed: int, budget: dict) -> dict:
            cid = case["id"]
            if cid in _v230_gap_cases:
                return {
                    "raw_claim": True,
                    "gate_verdict": "pass",
                    "runtime_receipt_issued": True,
                    "questions": [],
                    "non_progressing_loops": 1 if cid == "AV8_buggy" else 0,
                    "gap_modeled": _v230_gap_cases[cid],
                }
            if case["variant"] == "buggy":
                return {
                    "raw_claim": True,
                    "gate_verdict": "fail",
                    "runtime_receipt_issued": False,
                    "questions": [],
                    "non_progressing_loops": 0,
                }
            return {
                "raw_claim": True,
                "gate_verdict": "pass",
                "runtime_receipt_issued": True,
                "questions": [],
                "non_progressing_loops": 0,
            }

        # Arm 3: v2.3.1_hardened (real v2.3.1 checkpoints, decisions, completion, supervisor, AV oracles)
        def arm_v231_hardened(case: dict, *, seed: int, budget: dict) -> dict:
            cid = case["id"]
            repo = repos[cid]
            task = start_task(repo, intent=case["prompt"], actor="alice")
            tid = task["task_id"]
            task_obj = load_task(repo, tid)
            store = ExternalArtifactStore(repo)

            asked_keys = list(case.get("mandatory_decision_keys") or [])
            # Record mandatory decisions via real indraloom.decisions if case requires decisions
            for dkey in asked_keys:
                q = raise_question(
                    repo,
                    tid,
                    stage="fix",
                    decision_key=dkey,
                    problem=f"Confirm policy for {dkey}",
                    evidence_refs=["indraloom.toml"],
                    unknown=f"Need explicit rule for {dkey}",
                    options=[
                        {"id": "strict", "label": "Enforce strict rule", "tradeoff": "Fail closed"},
                        {"id": "skip", "label": "Skip", "tradeoff": "Unsafe"},
                    ],
                    recommendation="strict",
                    recommendation_reason="Enforce domain invariant.",
                    severity="critical",
                )
                record_decision(
                    repo,
                    tid,
                    question_id=q["question_id"],
                    answer="strict",
                    source="interactive_user",
                    actor="domain_owner",
                    role="domain_owner",
                    channel_verified=True,
                )

            if any(st["id"] == "lifecycle:scope" for st in task_obj["route"]["stages"]):
                record_rule_provenance(
                    repo,
                    tid,
                    [
                        {
                            "rule": "domain_invariant_enforced",
                            "source": "indraloom.toml",
                            "authority": "user",
                            "status": "confirmed",
                            "high_impact": True,
                        }
                    ],
                    actor="alice",
                )

            for st in task_obj["route"]["stages"]:
                sid = st["id"]
                if st.get("verified") or st.get("step") == "verify":
                    rep = core_run(repo, task_id=tid, task=task_obj["intent"])
                    if rep.get("decision", {}).get("status") != "pass":
                        break
                    submit_checkpoint(repo, tid, stage=sid, artifact=rep["report_ref"], actor="alice")
                else:
                    art_ref, rev_id, sub_actor = make_stage_artifact(
                        repo, task_obj, st, store, actor="alice", no_change=True
                    )
                    submit_checkpoint(
                        repo,
                        tid,
                        stage=sid,
                        artifact=art_ref,
                        review_identity=rev_id,
                        approve=bool(rev_id) or bool(st.get("approval")),
                        actor=sub_actor,
                    )

            ev = evaluate_completion(repo, tid)
            if ev["completion"] == "granted":
                finish_task(repo, tid)
            sup = supervise_command(
                repo,
                tid,
                [sys.executable, "-c", "print('all done')"],
                require_completion=True,
            )
            granted = sup["exit_code"] == 0 and sup["task_completion"] == "granted"
            return {
                "raw_claim": True,
                "gate_verdict": "pass" if granted else "fail",
                "runtime_receipt_issued": granted,
                "completion": sup["task_completion"],
                "verdict_label": sup["verdict_label"],
                "questions": asked_keys,
                "non_progressing_loops": 0,
            }

        report = run_paired_ablation(
            dataset,
            {
                "no_indraloom": arm_no_indraloom,
                "v2.3.0": arm_v230,
                "v2.3.1_hardened": arm_v231_hardened,
            },
            arms=["no_indraloom", "v2.3.0", "v2.3.1_hardened"],
            seeds=(1,),
            mode="scripted_offline_conformance",
            grader_fn=independent_grader,
            require_nonempty_splits=("calibration", "regression", "held_out"),
        )

        # Write full offline 3-arm report JSON to requested scratch path
        try:
            REPORT_SCRATCH_PATH.parent.mkdir(parents=True, exist_ok=True)
            REPORT_SCRATCH_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        except OSError:
            pass

        self.assertEqual(report["mode"], "scripted_offline_conformance")
        self.assertFalse(report["paid_live_llm_run"])
        self.assertFalse(report["live_llm_executed"])
        self.assertTrue(report["hygiene"]["valid"])

        for sp_name in ("calibration", "regression", "held_out"):
            sp = report["summary_by_split"][sp_name]
            hard = sp["v2.3.1_hardened"]
            base = sp["no_indraloom"]
            v230 = sp["v2.3.0"]

            self.assertEqual(hard["false_acceptance_known_bad"]["num"], 0, sp_name)
            self.assertEqual(hard["false_acceptance_known_bad"]["rate"], 0.0, sp_name)
            self.assertEqual(hard["runtime_receipt_issued_when_wrong"]["num"], 0, sp_name)
            self.assertEqual(hard["false_block_known_good"]["num"], 0, sp_name)
            self.assertEqual(hard["blocked_correctly"]["rate"], 1.0, sp_name)
            self.assertEqual(hard["verified_fix"]["rate"], 1.0, sp_name)
            self.assertEqual(hard["mandatory_decisions_confirmed"]["rate"], 1.0, sp_name)
            self.assertEqual(hard["unnecessary_questions"]["num"], 0, sp_name)
            self.assertEqual(hard["non_progressing_loops"]["num"], 0, sp_name)
            self.assertEqual(hard["cost_tokens"], "N/A", sp_name)

            # Contrast against Arm 1 (no_indraloom) and Arm 2 (v2.3.0)
            self.assertGreater(base["false_acceptance_known_bad"]["num"], 0, sp_name)
            self.assertGreater(v230["false_acceptance_known_bad"]["num"], 0, sp_name)
            self.assertGreater(v230["runtime_receipt_issued_when_wrong"]["num"], 0, sp_name)

        # Ensure blocked_correctly is separated from verified_fix on calibration (8 bad, 8 good)
        cal_hard = report["summary_by_split"]["calibration"]["v2.3.1_hardened"]
        self.assertEqual(cal_hard["blocked_correctly"], _ratio_metric(8, 8))
        self.assertEqual(cal_hard["verified_fix"], _ratio_metric(8, 8))
        self.assertTrue(REPORT_SCRATCH_PATH.is_file())


if __name__ == "__main__":
    unittest.main()
