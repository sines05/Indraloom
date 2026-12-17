"""Section 6 acceptance suite for EV01-EV05 (evidence integrity) and CP01-CP03 (checkpoint/review/coverage)."""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from indraloom.assurance.drt import run_differential_campaign
from indraloom.assurance.obligations import evaluate_obligations
from indraloom.checkpoints import (
    check_checkpoints_freshness,
    invalidate_task_checkpoints,
    submit_checkpoint,
)
from indraloom.cli import main as cli_main
from indraloom.completion import evaluate_completion, evaluate_requirement_coverage
from indraloom.formal import verify_model_to_code_replay
from indraloom.mutants import generate_claim_mutants, run_submitted_mutant_campaign
from indraloom.review import (
    evaluate_review_gate,
    list_open_review_findings,
    plan_independent_review,
    run_independent_review,
)
from indraloom.tasks import start_task


class AcceptanceEvCpTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="indraloom-v24-evcp-")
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

    def _cli(self, repo: Path, *args: str) -> tuple[int, dict]:
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = cli_main(["--json", "--root", str(repo), *args])
            except SystemExit as exc:
                code = int(exc.code or 0)
        txt = out.getvalue().strip()
        return code, json.loads(txt) if txt else {"stderr": err.getvalue()}

    def _init_git(self, name: str) -> Path:
        repo = self.base / name
        repo.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "init", str(repo)], check=True, capture_output=True)
        subprocess.run(
            ["git", "config", "user.email", "t@example.com"], cwd=repo, check=True, capture_output=True
        )
        subprocess.run(["git", "config", "user.name", "Tester"], cwd=repo, check=True, capture_output=True)
        (repo / "app.py").write_text("def op(x: int) -> int:\n    return max(0, x)\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)
        return repo

    def test_toy_plugin_and_ev03_through_ev05_rejection(self) -> None:
        # Toy command in CLI verify rejected under enforce mode
        r1 = self._init_git("ev01-repo")
        (r1 / "assurance.json").write_text(
            json.dumps(
                {
                    "schema": "indraloom.assurance.manifest/v2",
                    "invariants": ["INV-TOY"],
                    "obligations": [
                        {
                            "id": "OBL-LOGIC-CORE",
                            "invariant_id": "INV-TOY",
                            "method": "property",
                            "checks": ["toy"],
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        (r1 / "indraloom.toml").write_text(
            'version = 2\n\n[assurance]\nmode = "enforce"\nmanifest = "assurance.json"\n\n'
            f'[[checks]]\nid = "toy"\nkind = "command"\nargv = [{json.dumps(sys.executable)}, "-c", "assert 1 == 1"]\n',
            encoding="utf-8",
        )
        rc, out = self._cli(r1, "verify")
        self.assertNotEqual(rc, 0)
        self.assertEqual(out["decision"]["status"], "inconclusive")

        # Fake plugin pretending property via witnesses only rejected
        pd = "sha256:" + ("1" * 64)
        ev02 = evaluate_obligations(
            {
                "obligations": [
                    {"id": "OBL-PROP", "invariant_id": "INV-P", "method": "property", "checks": ["fake-plug"]}
                ]
            },
            {
                "fake-plug": {
                    "id": "fake-plug",
                    "kind": "plugin",
                    "status": "pass",
                    "count": 5,
                    "plan": pd,
                    "summary": "claimed property",
                    "details": {"witnesses": ["ok"]},
                }
            },
            plan_digest=pd,
            scope="full",
        )
        self.assertNotEqual(ev02["status"], "pass")

        # EV03: Self-referential differential script rejected
        r3 = self._init_git("ev03-repo")
        (r3 / "ref.py").write_text(
            "import json, sys; d=json.load(sys.stdin); print(json.dumps({'state':{'y':d['x']}}))\n",
            encoding="utf-8",
        )
        ev03 = run_differential_campaign(
            reference=[sys.executable, "ref.py"],
            candidate=[sys.executable, "ref.py"],
            cases=[{"input_class": "valid", "input": {"x": 1}}],
            root=r3,
        )
        self.assertEqual(ev03["status"], "fail")
        self.assertTrue(ev03["same_implementation"])

        # EV04: Constant replay driver rejected
        ev04 = verify_model_to_code_replay(
            model_digest="sha256:" + ("2" * 64),
            traces=[
                [{"action": "StepA", "expected_state": {"v": 1, "enabled": True}}],
                [{"action": "StepB", "expected_state": {"v": 2, "enabled": True}}],
            ],
            action_map={"StepA": "a", "StepB": "b"},
            code_runner=lambda _steps: [{"v": 99, "enabled": True}],
        )
        self.assertEqual(ev04["status"], "fail")
        self.assertEqual(ev04["reason"], "constant_replay_detected")

        # EV05: Weak oracle surviving critical semantic mutant blocked by oracle_insufficient
        (r3 / "guard.py").write_text(
            "def withdraw(bal: int, amt: int) -> int:\n"
            "    if amt <= 0:\n        raise ValueError('bad')\n"
            "    return bal - amt\n",
            encoding="utf-8",
        )
        (r3 / "test_weak.py").write_text(
            "import unittest\nfrom guard import withdraw\n"
            "class T(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(withdraw(5, 2), 3)\n",
            encoding="utf-8",
        )
        muts = generate_claim_mutants(
            (r3 / "guard.py").read_text(), claim_id="CLAIM-G", operators=["omit_guard"]
        )
        camp = run_submitted_mutant_campaign(
            r3,
            mode="oracle_calibration",
            source_rel="guard.py",
            mutants=muts,
            runner_cmd=[sys.executable, "-m", "unittest", "test_weak.py"],
        )
        self.assertEqual(camp["status"], "fail")
        self.assertTrue(camp["oracle_insufficient"])
        ob_ev05 = evaluate_obligations(
            {
                "obligations": [
                    {"id": "OBL-MUT", "invariant_id": "CLAIM-G", "method": "mutation", "checks": ["m1"]}
                ]
            },
            {"m1": {**camp, "id": "m1", "plan": pd}},
            plan_digest=pd,
            scope="full",
        )
        self.assertEqual(ob_ev05["status"], "fail")
        self.assertIn("oracle_insufficient", ob_ev05["reason_codes"])

    def test_cp01_cp02_cp03_end_to_end(self) -> None:
        # CP01: Staleness grouping
        repo = self._init_git("cp-repo")
        tid = start_task(repo, intent="implement idempotent ledger payment transfer")["task_id"]
        (repo / "d1.md").write_text("## Scope\nLedger.\n\n## Sources\n`app.py`.\n", encoding="utf-8")
        (repo / "d2.md").write_text(
            "## Rules\nConservation.\n\n## Checks\nNegative test.\n", encoding="utf-8"
        )
        submit_checkpoint(repo, tid, stage="lifecycle:discover", workflow_name="lifecycle", artifact="d1.md")
        submit_checkpoint(repo, tid, stage="assurance:discover", workflow_name="assurance", artifact="d2.md")
        invalidate_task_checkpoints(repo, tid, stages=["lifecycle:discover"], reason="scope_changed")
        fresh = check_checkpoints_freshness(repo, tid)
        self.assertEqual(
            [r["stage"] for r in fresh["staleness_report"]["root_causes"]], ["lifecycle:discover"]
        )
        self.assertEqual(
            fresh["staleness_report"]["parallel_ready_groups"],
            [["lifecycle:discover"], ["assurance:discover"]],
        )

        # CP02: Finding cannot be erased by empty follow-up review or severity relabel
        plan_rev = plan_independent_review(repo, tid, review_scope="code_review")
        run_independent_review(
            repo,
            tid,
            review_scope="code_review",
            reviewer_runners={
                r["domain"]: (
                    (
                        lambda role: [
                            {
                                "id": "CP02-F1",
                                "domain": role["domain"],
                                "severity": "critical",
                                "repro": "overdraft",
                                "summary": "Missing guard",
                            }
                        ]
                    )
                    if r["domain"] == "spec"
                    else (lambda _r: [])
                )
                for r in plan_rev["roles"]
            },
            reviewer_id="ind-cp02",
        )
        run_independent_review(
            repo,
            tid,
            review_scope="code_review",
            reviewer_runners={r["domain"]: (lambda _r: []) for r in plan_rev["roles"]},
            reviewer_id="ind-cp02",
        )
        self.assertTrue(list_open_review_findings(repo, tid))
        self.assertFalse(evaluate_review_gate(repo, tid)["release_eligible"])

        # CP03: Write requirement with GET-only stub rejected at completion evaluation
        comp = evaluate_completion(
            repo,
            tid,
            report=None,
        )
        self.assertNotEqual(comp["completion"], "granted")
        t_with_write = {
            **start_task(repo, intent="add POST /entry write handler"),
            "explicit_requirements": [
                {"id": "REQ-WRITE-ENTRY", "kind": "write", "method": "POST", "checks": ["ui-entry"]}
            ],
        }
        cov_bad = evaluate_requirement_coverage(
            repo,
            t_with_write["task_id"],
            task=t_with_write,
            report={
                "evidence": [
                    {
                        "id": "ui-entry",
                        "kind": "browser",
                        "status": "pass",
                        "details": {
                            "http_methods": ["GET"],
                            "demo_only": True,
                            "covers": ["REQ-WRITE-ENTRY"],
                        },
                    }
                ]
            },
        )
        self.assertEqual(cov_bad["status"], "fail")
        self.assertIn("stub_or_readonly_coverage:REQ-WRITE-ENTRY", cov_bad["reasons"])


if __name__ == "__main__":
    unittest.main()
