"""Tests for v2.4 W06 review perspectives, persistent cross-diff findings, requirement coverage, and claim trace links."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from indraloom.assurance.evidence_types import trace_claim_graph
from indraloom.completion import evaluate_requirement_coverage
from indraloom.core import run as run_verify
from indraloom.review import (
    REVIEW_PERSPECTIVES,
    build_review_finding,
    compute_review_binding,
    evaluate_review_gate,
    finding_resolution_evidence,
    list_open_review_findings,
    load_findings_store,
    plan_independent_review,
    run_independent_review,
    update_finding_status,
)
from indraloom.tasks import load_task, start_task


class W06ReviewTraceabilityTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="indraloom-v24-w06-")
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.prev_home = os.environ.get("INDRALOOM_HOME")
        self.prev_user_home = os.environ.get("HOME")
        os.environ["INDRALOOM_HOME"] = str(self.base / "indraloom-home")
        os.environ["HOME"] = str(self.base / "user-home")
        (self.base / "user-home").mkdir(parents=True, exist_ok=True)
        self.addCleanup(self._restore_env)

    def _restore_env(self) -> None:
        if self.prev_home is None:
            os.environ.pop("INDRALOOM_HOME", None)
        else:
            os.environ["INDRALOOM_HOME"] = self.prev_home
        if self.prev_user_home is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = self.prev_user_home

    def _git_repo(self, name: str = "repo", *, with_verify: bool = False) -> Path:
        repo = self.base / name
        repo.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "init", str(repo)], check=True, capture_output=True)
        subprocess.run(
            ["git", "config", "user.email", "t@example.com"], cwd=repo, check=True, capture_output=True
        )
        subprocess.run(["git", "config", "user.name", "Tester"], cwd=repo, check=True, capture_output=True)
        (repo / "README.md").write_text("# App\n", encoding="utf-8")
        (repo / "app.py").write_text("def handle_write(x: int) -> int:\n    return x\n", encoding="utf-8")
        if with_verify:
            (repo / "test_app.py").write_text(
                "import unittest\nfrom app import handle_write\n"
                "class T(unittest.TestCase):\n"
                "    def test_F_GUARD_1(self):\n"
                "        self.assertGreaterEqual(handle_write(-5), 0, 'F-GUARD-1')\n",
                encoding="utf-8",
            )
            (repo / "assurance.json").write_text(
                json.dumps(
                    {
                        "schema": "indraloom.assurance.manifest/v2",
                        "invariants": ["INV-GUARD-1"],
                        "obligations": [
                            {
                                "id": "OBL-LOGIC-CORE",
                                "invariant_id": "INV-GUARD-1",
                                "method": "command",
                                "checks": ["unit"],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            (repo / "indraloom.toml").write_text(
                'version = 2\n\n[assurance]\nmode = "observe"\nmanifest = "assurance.json"\n\n'
                f'[[checks]]\nid = "unit"\nkind = "command"\nargv = [{json.dumps(sys.executable)}, "-m", "unittest", "test_app.py"]\n',
                encoding="utf-8",
            )
        subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)
        return repo

    def test_review_perspectives_cross_diff_fingerprint_reopen_and_no_erasure_cp02(self) -> None:
        self.assertEqual(REVIEW_PERSPECTIVES, ("spec", "domain", "verification", "product"))
        repo = self._git_repo("cp02-repo", with_verify=True)
        started = start_task(repo, intent="implement idempotent payment ledger transfer handler and ui form")
        tid = started["task_id"]

        plan_p = plan_independent_review(
            repo,
            tid,
            review_scope="code_review",
            perspectives=["spec", "domain", "verification", "product"],
        )
        self.assertEqual(plan_p["perspectives"], ["spec", "domain", "verification", "product"])
        self.assertTrue(all("perspective" in r for r in plan_p["roles"]))

        # Same defect across two different diff/subject hashes keeps identical cross-diff fingerprint
        f1 = build_review_finding(
            domain="data_money",
            perspective="domain",
            severity="high",
            repro="debit(acct, 10) succeeded without checking balance",
            summary="Missing balance guard on debit",
            location="app.py:handle_write",
            diff_sha256="1" * 64,
            subject_digest="a" * 64,
        )
        f2 = build_review_finding(
            domain="data_money",
            perspective="domain",
            severity="high",
            repro="debit(acct, 10) succeeded without checking balance",
            summary="Missing   balance guard  on debit",
            location="app.py:handle_write",
            diff_sha256="2" * 64,
            subject_digest="b" * 64,
        )
        self.assertEqual(f1["fingerprint"], f2["fingerprint"])

        # Run real independent review raising a high finding across all planned domains
        def _clean_runner(_role: dict) -> list[dict]:
            return []

        def _money_runner(role: dict) -> list[dict]:
            return [
                {
                    "id": "F-GUARD-1",
                    "severity": "high",
                    "domain": role["domain"],
                    "perspective": "domain",
                    "location": "app.py:handle_write",
                    "repro": "debit(10) on balance 5 overdrafts",
                    "summary": "Missing balance guard on debit",
                }
            ]

        runners = {
            r["domain"]: (_money_runner if r["domain"] == "data_money" else _clean_runner)
            for r in plan_p["roles"]
        }
        rec1 = run_independent_review(
            repo,
            tid,
            review_scope="code_review",
            reviewer_runners=runners,
            reviewer_id="independent-auditor",
        )
        self.assertEqual(rec1["open_blocking_count"], 1)
        fp_saved = rec1["findings"][0]["fingerprint"]

        # Unified findings.json exists and records finding
        store = load_findings_store(repo, tid)
        self.assertEqual(len(store["findings"]), 1)
        self.assertEqual(store["findings"][0]["status"], "open")

        # CP02: Red regression test on buggy code -> fix -> green full verify -> fresh review -> resolution_evidence
        red_rep = run_verify(repo, task=started["intent"], task_id=tid)
        self.assertEqual(red_rep["decision"]["status"], "fail")

        # Empty follow-up review after modifying code MUST NOT erase finding
        (repo / "app.py").write_text(
            "def handle_write(x: int) -> int:\n    return max(0, x)\n", encoding="utf-8"
        )
        empty_runners = {r["domain"]: _clean_runner for r in plan_p["roles"]}
        rec2 = run_independent_review(
            repo,
            tid,
            review_scope="code_review",
            reviewer_runners=empty_runners,
            reviewer_id="independent-auditor",
        )
        self.assertEqual(rec2["open_blocking_count"], 1)
        self.assertTrue(list_open_review_findings(repo, tid))
        gate_blocked = evaluate_review_gate(repo, tid)
        self.assertFalse(gate_blocked["release_eligible"])
        self.assertTrue(any("F-GUARD-1" in r for r in gate_blocked["reasons"]))

        # Downgrading severity of an open blocking finding forbidden
        with self.assertRaises(ValueError):
            run_independent_review(
                repo,
                tid,
                review_scope="code_review",
                reviewer_runners={
                    **empty_runners,
                    "data_money": lambda role: [
                        {
                            "id": "F-GUARD-1",
                            "severity": "medium",
                            "domain": "data_money",
                            "repro": "minor",
                            "summary": "Missing balance guard on debit",
                        }
                    ],
                },
                reviewer_id="independent-auditor",
            )

        # Green full verify after fix -> fresh independent review -> resolve via finding_resolution_evidence
        green_rep = run_verify(repo, task=started["intent"], task_id=tid)
        self.assertEqual(green_rep["decision"]["status"], "pass")
        live_now = compute_review_binding(repo, tid, review_scope="code_review")
        rec_clean = run_independent_review(
            repo,
            tid,
            review_scope="code_review",
            reviewer_runners=empty_runners,
            reviewer_id="independent-auditor",
        )
        t_after_v = load_task(repo, tid)
        open_f = [f for f in rec_clean["findings"] if f["id"] == "F-GUARD-1"][0]
        res_ev = finding_resolution_evidence(repo, t_after_v, open_f, live_now)
        self.assertIsNotNone(res_ev)
        update_finding_status(
            repo,
            tid,
            "F-GUARD-1",
            status="resolved",
            review_scope="code_review",
            resolution_evidence=res_ev,
        )
        self.assertEqual(list_open_review_findings(repo, tid), [])

        # CP02 Reopen: if the same defect fingerprint recurs in a later diff/review, it transitions to 'reopened'
        (repo / "app.py").write_text("def handle_write(x: int) -> int:\n    return x - 1\n", encoding="utf-8")
        reopen_runners = {
            **empty_runners,
            "data_money": lambda role: [
                {
                    "id": "F-GUARD-REGRESSION-2",
                    "severity": "high",
                    "domain": "data_money",
                    "perspective": "domain",
                    "location": "app.py:handle_write",
                    "repro": "regression overdraft repro",
                    "summary": "Missing balance guard on debit",
                }
            ],
        }
        rec_reopen = run_independent_review(
            repo,
            tid,
            review_scope="code_review",
            reviewer_runners=reopen_runners,
            reviewer_id="independent-auditor",
        )
        reopened_f = [f for f in rec_reopen["findings"] if f["id"] == "F-GUARD-REGRESSION-2"][0]
        self.assertEqual(reopened_f["fingerprint"], fp_saved)
        self.assertEqual(reopened_f["status"], "reopened")
        self.assertTrue(list_open_review_findings(repo, tid))
        self.assertFalse(evaluate_review_gate(repo, tid)["release_eligible"])

    def test_requirement_coverage_cp03_and_lightweight_docs_a06_and_claim_graph(self) -> None:
        # 1. A06: Docs-only task remains lightweight
        docs_repo = self._git_repo("docs-repo")
        t_docs = start_task(docs_repo, intent="fix typo in README header")
        cov_docs = evaluate_requirement_coverage(docs_repo, t_docs["task_id"])
        self.assertEqual(cov_docs["status"], "pass")
        self.assertTrue(cov_docs["skipped_lightweight"])

        # 2. CP03: Explicit write requirement fails on missing coverage & GET-only stub
        code_repo = self._git_repo("cp03-repo")
        t_code = start_task(code_repo, intent="add POST /items write endpoint and inventory update")
        tid = t_code["task_id"]
        task_with_req = {
            **load_task(code_repo, tid),
            "explicit_requirements": [
                {"id": "REQ-POST-ITEMS", "kind": "write", "method": "POST", "checks": ["ui-items"]}
            ],
        }

        # Missing report coverage -> inconclusive / missing_requirement_coverage
        cov_missing = evaluate_requirement_coverage(
            code_repo, tid, task=task_with_req, report={"evidence": [], "decision": {}, "plan": {}}
        )
        self.assertEqual(cov_missing["status"], "inconclusive")
        self.assertIn("missing_requirement_coverage:REQ-POST-ITEMS", cov_missing["reasons"])

        # GET-only / demo-only stub check -> blocked with stub_or_readonly_coverage
        stub_report = {
            "evidence": [
                {
                    "id": "ui-items",
                    "kind": "browser",
                    "status": "pass",
                    "details": {
                        "http_methods": ["GET"],
                        "demo_only": True,
                        "covers": ["REQ-POST-ITEMS"],
                    },
                }
            ],
            "decision": {"assurance": {"obligations": []}},
            "plan": {"assurance": {"requirements": [], "obligations": []}},
        }
        cov_stub = evaluate_requirement_coverage(code_repo, tid, task=task_with_req, report=stub_report)
        self.assertEqual(cov_stub["status"], "fail")
        self.assertIn("stub_or_readonly_coverage:REQ-POST-ITEMS", cov_stub["reasons"])

        # Real write verification passes
        real_report = {
            "evidence": [
                {
                    "id": "ui-items",
                    "kind": "journey",
                    "status": "pass",
                    "details": {
                        "http_methods": ["GET", "POST"],
                        "state_mutations": True,
                        "covers": ["REQ-POST-ITEMS"],
                    },
                }
            ],
            "decision": {"assurance": {"obligations": []}},
            "plan": {"assurance": {"requirements": [], "obligations": []}},
        }
        cov_ok = evaluate_requirement_coverage(code_repo, tid, task=task_with_req, report=real_report)
        self.assertEqual(cov_ok["status"], "pass")

        # 3. trace_claim_graph links requirement -> obligation -> evidence -> review -> finding
        report_for_graph = {
            "run": "r-w06",
            "plan": {
                "scope": "full",
                "assurance": {
                    "requirements": [{"id": "REQ-POST-ITEMS", "invariants": ["INV-ITEM-1"]}],
                    "invariants": ["INV-ITEM-1"],
                    "obligations": [
                        {
                            "id": "OBL-ITEMS",
                            "requirement_id": "REQ-POST-ITEMS",
                            "invariant_id": "INV-ITEM-1",
                            "checks": ["ui-items"],
                        }
                    ],
                },
                "checks": [{"id": "ui-items", "kind": "journey"}],
            },
            "evidence": real_report["evidence"],
            "decision": {
                "status": "pass",
                "assurance": {"obligations": [{"id": "OBL-ITEMS", "status": "pass"}]},
            },
        }
        f_sample = build_review_finding(
            finding_id="RF-GRAPH-1",
            domain="spec",
            severity="high",
            repro="missing idempotency header",
            summary="POST /items missing idempotency key",
            diff_sha256="3" * 64,
            subject_digest="4" * 64,
        )
        f_sample["requirement_id"] = "REQ-POST-ITEMS"
        f_sample["obligation_id"] = "OBL-ITEMS"
        rev_sample = {
            "review_id": "rev-graph-1",
            "obligation_ids": ["OBL-ITEMS"],
            "requirement_ids": ["REQ-POST-ITEMS"],
            "evidence_refs": ["ui-items"],
            "findings": [f_sample],
        }
        tr = trace_claim_graph(report_for_graph, "REQ-POST-ITEMS", reviews=[rev_sample])
        self.assertIn("rev-graph-1", tr["layers"]["reviews"])
        self.assertIn("RF-GRAPH-1", tr["layers"]["findings"])
        self.assertEqual(len(tr["reviews"]), 1)
        self.assertEqual(len(tr["findings"]), 1)


if __name__ == "__main__":
    unittest.main()
