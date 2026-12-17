"""Exercise external discovery and independent v2 enforcement through the CLI."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import textwrap
import unittest
from unittest.mock import patch

from tests import test_v24_adaptive_a01_a08 as adaptive


_PROPOSAL = {
    "id": "O-BOUND",
    "invariant_id": "INV-BOUND",
    "claim": "The allocator rejects out-of-bounds requests and subtracts valid ones",
    "check": "bound-proof",
}

_ANALYZER = f"""import ast
import json
from pathlib import Path
import sys

request = json.load(sys.stdin)
assert request == {{'schema': 'indraloom.discovery_request/v1', 'id': 'bounds', 'inputs': ['app.py']}}
assert not Path('.git').exists(), 'expected an isolated copy rather than the worktree'
source = ast.parse(Path(request['inputs'][0]).read_text(encoding='utf-8'))
assert any(isinstance(node, ast.FunctionDef) and node.name == 'allocate' for node in source.body)
Path('analyzer-ran').write_text('only in the disposable copy', encoding='utf-8')
print(json.dumps({{'schema': 'indraloom.discovery/v1', 'proposals': [{_PROPOSAL!r}]}}))
"""

_CHECKER = """import json
from pathlib import Path
import sys

case = json.load(sys.stdin)
cap, req = case['capacity'], case['request']
source = Path('app.py').read_text(encoding='utf-8')
implementation = {}
exec(compile(source, 'app.py', 'exec'), implementation)
try:
    measured = implementation['allocate'](cap, req)
except ValueError:
    measured = None
expected = cap - req if 0 < req <= cap else None
print(json.dumps({
    'ok': measured == expected == case['expected'],
    'observables': ['allocation_boundary'],
}))
"""


class DynamicAssuranceFlowTests(unittest.TestCase):
    setUp = adaptive.AdaptiveA01ToA08AndHarnessTests.setUp
    _restore_env = adaptive.AdaptiveA01ToA08AndHarnessTests._restore_env
    _make_project = adaptive.AdaptiveA01ToA08AndHarnessTests._make_project

    def _cli(self, repo: Path, *args: str) -> tuple[int, dict]:
        return adaptive.AdaptiveA01ToA08AndHarnessTests._cli(self, repo, *args)

    def _ok(self, repo: Path, *args: str) -> dict:
        code, out = self._cli(repo, *args)
        self.assertEqual(code, 0, out.get("decision", out))
        return out

    @staticmethod
    def _json(path: Path, value: dict) -> None:
        path.write_text(json.dumps(value), encoding="utf-8")

    @staticmethod
    def _bound_obligation(report: dict) -> dict:
        return next(row for row in report["decision"]["assurance"]["obligations"] if row["id"] == "O-BOUND")

    def _assert_bound_report(self, report: dict) -> None:
        self.assertEqual(report["plan"]["scope"], "full")
        self.assertEqual(report["decision"]["status"], "pass")
        self.assertEqual(self._bound_obligation(report)["status"], "pass")
        evidence = {row["id"]: row for row in report["evidence"]}["bound-proof"]
        self.assertEqual(evidence["kind"], "custom")
        self.assertEqual(evidence["details"]["controls"], {"positive": "pass", "negative": "pass"})
        self.assertEqual(evidence["details"]["observables"], ["allocation_boundary"])

    def _add_baseline_checks(self, repo: Path) -> None:
        # Enforce mode also assesses the baseline code and verifier obligations.
        (repo / "test_service.py").write_text(
            "from app import allocate\nassert allocate(10, 4) == 6, 'WRONG_REMAINDER'\n",
            encoding="utf-8",
        )
        (repo / "property_driver.py").write_text(
            "import json, sys\nfrom app import allocate\n"
            "cap = json.load(sys.stdin)['inputs']['capacity']\n"
            "left = allocate(cap, 1)\n"
            "print(json.dumps({'ok': left + 1 == cap, 'witness': {'remaining': left}}))\n",
            encoding="utf-8",
        )
        (repo / "bad_app.py").write_text("def allocate(cap, req):\n    return cap + req\n", encoding="utf-8")
        (repo / "calibrate.py").write_text(
            "import runpy, sys\n"
            "sys.modules['app'] = type(sys)('app')\n"
            "sys.modules['app'].__dict__.update(runpy.run_path(sys.argv[1]))\n"
            "runpy.run_path('test_service.py')\n",
            encoding="utf-8",
        )
        (repo / "review_driver.py").write_text(
            "import ast, json, sys\nfrom pathlib import Path\n"
            "request = json.load(sys.stdin)\n"
            "tree = ast.parse(Path('app.py').read_text(encoding='utf-8'))\n"
            "calls = [ast.unparse(node.func) for node in ast.walk(tree) if isinstance(node, ast.Call)]\n"
            "safe = all(name == 'ValueError' for name in calls)\n"
            "print(json.dumps({'id': request['check']['id'], 'status': 'pass' if safe else 'fail', "
            "'count': len(calls), 'summary': 'Reviewed allocator call targets', "
            "'details': {'evidence_type': 'review', 'call_targets': calls}}))\n",
            encoding="utf-8",
        )
        config = repo / "indraloom.toml"
        config.write_text(
            config.read_text(encoding="utf-8").replace('"-m", "unittest", ', "")
            + textwrap.dedent(f"""

                [[checks]]
                id = "properties"
                kind = "property"
                driver = "property_driver.py"
                cases = 4
                domains = {{capacity = [4, 8, 10]}}

                [[checks]]
                id = "mutation-control"
                kind = "calibration"
                argv = [{json.dumps(sys.executable)}, "calibrate.py", "{{target}}"]
                positive = "app.py"
                negative = "bad_app.py"
                include = ["calibrate.py", "test_service.py"]
                fingerprint = "WRONG_REMAINDER"

                [[checks]]
                id = "call-review"
                kind = "plugin"
                argv = [{json.dumps(sys.executable)}, "review_driver.py"]
                """),
            encoding="utf-8",
        )
        manifest = repo / "assurance.json"
        data = json.loads(manifest.read_text(encoding="utf-8"))
        data["obligations"][0].update(checks=["unit", "properties", "mutation-control"])
        data["obligations"].append(
            {
                "id": "OBL-VERIFIER-CHALLENGE",
                "invariant_id": "INV-ALLOC-1",
                "method": "calibration+mutation_matrix",
                "checks": ["mutation-control"],
            }
        )
        data["obligations"].append(
            {
                "id": "OBL-RESOLVE-UNRESOLVED",
                "invariant_id": "INV-ALLOC-1",
                "method": "review",
                "checks": ["call-review"],
            }
        )
        data["obligations"].append(
            {
                "id": "OBL-ESCALATE-FULL-REVIEW",
                "invariant_id": "INV-ALLOC-1",
                "method": "full_verify+review",
                "checks": ["unit", "call-review"],
                "scope": "full",
            }
        )
        self._json(manifest, data)

    def test_discovery_to_independent_verification_and_completion(self) -> None:
        repo = self._make_project("dynamic", py_module="app.py")
        config = repo / "indraloom.toml"
        config.write_text(
            config.read_text(encoding="utf-8").replace(
                'mode = "observe"', 'mode = "enforce"\ntrust_policy = {trusted_verifiers=["checker.py"]}'
            ),
            encoding="utf-8",
        )
        self._add_baseline_checks(repo)
        tools = repo / "tools"
        tools.mkdir()
        (tools / "analyzer.py").write_text(_ANALYZER, encoding="utf-8")
        self._json(
            tools / "capability.json",
            {
                "schema": "indraloom.capability/v1",
                "id": "bounds",
                "argv": ["python", "analyzer.py"],
                "inputs": ["app.py"],
            },
        )
        os.environ["PATH"] = os.pathsep.join([str(Path(sys.executable).parent), os.environ["PATH"]])
        self._ok(repo, "capability", "register", "tools/capability.json")
        self.assertTrue(self._ok(repo, "capability", "validate", "bounds")["digest"])
        self.assertTrue(self._ok(repo, "capability", "list")["capabilities"])
        before_run = self._ok(repo, "verify")
        self.assertNotIn("O-BOUND", {x["id"] for x in before_run["decision"]["assurance"]["obligations"]})

        manifest = repo / "assurance.json"
        static_manifest = manifest.read_bytes()
        run = self._ok(repo, "capability", "run", "bounds")
        self.assertEqual(run["proposals"], [_PROPOSAL])
        self.assertEqual(manifest.read_bytes(), static_manifest)
        self.assertFalse((repo / "analyzer-ran").exists())
        code, report = self._cli(repo, "verify")
        self.assertNotEqual(code, 0, report)
        self.assertEqual(self._bound_obligation(report)["status"], "inconclusive")

        checker = repo / "checker.py"
        checker.write_text(_CHECKER, encoding="utf-8")
        os.environ["INDRALOOM_TRUSTED_CHECKER_SHA256"] = hashlib.sha256(checker.read_bytes()).hexdigest()

        case = {"capacity": 10, "request": 0, "expected": None}
        self._json(repo / "actual.json", case)
        self._json(repo / "valid.json", {"capacity": 10, "request": 4, "expected": 6})
        self._json(repo / "invalid.json", {"capacity": 10, "request": 5, "expected": -1})
        config.write_text(
            config.read_text(encoding="utf-8")
            + textwrap.dedent(f"""

                [[checks]]
                id = "bound-proof"
                kind = "custom"
                method = "custom:allocation-boundary"
                artifact = "actual.json"
                positive = "valid.json"
                negative = "invalid.json"
                [checks.declaration]
                claim = {json.dumps(_PROPOSAL["claim"])}
                assumptions = ["Integer capacities and requests"]
                observables = ["allocation_boundary"]
                independent_checker = "checker.py"
                positive_controls = ["allocate(10, 4) is 6"]
                negative_controls = ["allocate(10, 5) is not -1"]
                scope = "app.py"
                uncovered_limits = ["Non-integer capacities"]
                artifact_kind = "allocation_case"
                exit_criteria = "Observed allocation agrees with the independent arithmetic oracle"
                """),
            encoding="utf-8",
        )
        subprocess.run(["git", "add", "."], cwd=repo, check=True)
        subprocess.run(
            ["git", "commit", "-qm", "Add discovery and verification fixtures"], cwd=repo, check=True
        )
        passing = self._ok(repo, "verify")
        self._assert_bound_report(passing)
        # An otherwise recognized check cannot also be its own discovery authority.
        from indraloom.assurance.obligations import evaluate_obligations

        plan = passing["plan"]
        evidence = {item["id"]: item for item in passing["evidence"]}
        plan["assurance"]["discovery"]["O-BOUND"]["script_sha256"] = evidence["bound-proof"]["details"][
            "verifier_digest"
        ]
        rejected = evaluate_obligations(plan["assurance"], evidence, plan_digest=plan["digest"], root=repo)
        self.assertIn("discovery_requires_independent_checker", rejected["reason_codes"])

        real_cli = self._cli

        def verify_task(project: Path, *args: str) -> tuple[int, dict]:
            if args[0] == "verify":
                # The adaptive harness edits the declared input after starting the task.
                refreshed = self._ok(project, "capability", "run", "bounds")
                self.assertEqual(refreshed["proposals"], [_PROPOSAL])
                code, task_report = real_cli(project, *args)
                self.assertEqual(code, 0, task_report.get("decision", task_report))
                self._assert_bound_report(task_report)
                return code, task_report
            return real_cli(project, *args)

        def finish_task(project: Path, task_id: str) -> dict:
            return self._ok(project, "task", "finish", task_id)

        put = adaptive.ExternalArtifactStore.put

        def include_scope_evidence(store, **kwargs):
            if kwargs.get("name") == "art_lifecycle_scope.md":
                kwargs["data"] += (
                    "\n## Spec coverage\n- Allocation boundary: applies - `app.py` validates the request.\n"
                    "\n## Gap challenge\n- By: self\n"
                    "- Zero request must be rejected; disposition: covered-by-bound-proof\n"
                )
            return put(store, **kwargs)

        with (
            patch.object(self, "_cli", verify_task),
            patch.object(adaptive, "finish_task", finish_task),
            patch.object(adaptive.ExternalArtifactStore, "put", include_scope_evidence),
        ):
            completed = adaptive.AdaptiveA01ToA08AndHarnessTests._complete_task_flow(
                self,
                repo,
                profile="native_strong",
                submit_mode="batch",
                intent="optimize capacity allocator fast path",
                py_module="app.py",
            )
        self.assertEqual(completed["completion"], "granted", completed)
        self.assertEqual(completed["technical_verdict"], "pass", completed)
        self.assertTrue(completed["receipt"])
        task_id = completed["task_id"]
        receipt = adaptive.load_task(repo, task_id)["completion_receipt_ref"]
        self.assertTrue(self._ok(repo, "task", "audit", receipt, "--task-id", task_id)["valid"])

        self._json(repo / "actual.json", {**case, "expected": 10})
        code, report = self._cli(repo, "verify")
        self.assertEqual(code, 1, report)
        self.assertIn("bound-proof", report["decision"]["failed"])
        self._json(repo / "actual.json", case)

        with patch.dict(os.environ, {"INDRALOOM_TRUSTED_CHECKER_SHA256": ""}):
            code, report = self._cli(repo, "verify")
            self.assertNotEqual(code, 0, report)
            code, invalid_audit = self._cli(repo, "task", "audit", receipt, "--task-id", task_id)
            self.assertNotEqual(code, 0, invalid_audit)

        trusted_config = config.read_text(encoding="utf-8")
        config.write_text(
            trusted_config.replace("trusted_verifiers=", 'revoked_ids=["checker.py"],trusted_verifiers='),
            encoding="utf-8",
        )
        code, report = self._cli(repo, "verify")
        self.assertNotEqual(code, 0)
        self.assertIn("revoked", next(e["summary"] for e in report["evidence"] if e["id"] == "bound-proof"))
        config.write_text(trusted_config, encoding="utf-8")

        # The unchanged evidence artifact cannot prove a regression the ordinary test misses.
        source = repo / "app.py"
        source.write_text(source.read_text(encoding="utf-8").replace("req <= 0", "req < 0"), encoding="utf-8")
        code, stale_report = self._cli(repo, "verify")
        self.assertNotEqual(code, 0, stale_report.get("decision", stale_report))
        stale = stale_report["plan"]["assurance"]["discovery"]["O-BOUND"]
        self.assertTrue(stale["issue"].startswith("stale_discovery"), stale)

        self._ok(repo, "capability", "run", "bounds")
        code, report = self._cli(repo, "verify")
        self.assertEqual(code, 1, report.get("decision", report))
        self.assertEqual(self._bound_obligation(report)["status"], "fail")
        self.assertIn("bound-proof", report["decision"]["failed"])
        self.assertNotIn("unit", report["decision"]["failed"])
