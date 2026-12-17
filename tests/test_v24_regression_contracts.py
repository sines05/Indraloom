"""Counterexamples from independent 2.4 review. All application fixtures are disposable."""

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from indraloom.assurance.assess import assess_risk
from indraloom.assurance.compiler import compile_assurance_plan
from indraloom.assurance.context import verify_compiled_plan
from indraloom.assurance.drt import run_differential_campaign
from indraloom.assurance.schedule import check_history_consistency
from indraloom.completion import evaluate_requirement_coverage
from indraloom.core import run
from indraloom.formal import verify_model_to_code_replay
from indraloom.mutants import run_submitted_mutant_campaign
from indraloom.tasks import intent_requirements


class RegressionContracts(unittest.TestCase):
    def setUp(self):
        base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.root = base / "repo"
        self.root.mkdir()
        self.enterContext(patch.dict(os.environ, INDRALOOM_HOME=str(base / "state"), HOME=str(base)))

    def test_mapping_and_policy_discrimination(self):
        def ref(p):
            return {"amount": 100 if p["policy"] == "basic" else 200}

        def candidate(p):
            return {"amount": 100}

        report = run_differential_campaign(
            reference=ref, candidate=candidate, cases=[{"input": {"policy": p}} for p in ("basic", "premium")]
        )
        self.assertEqual(report["stats"]["compared"], 2)
        self.assertEqual(report["status"], "fail")

    def test_reject_cannot_mutate_unmentioned_projection(self):
        result = verify_model_to_code_replay(
            model_digest="sha256:" + "1" * 64,
            traces=[
                [dict(action="withdraw", initial_state={"balance": 100}, expected_state={"enabled": False})]
            ],
            action_map={"withdraw": "withdraw"},
            code_runner=lambda steps: [{"enabled": False, "balance": 0}],
        )
        self.assertEqual(result["status"], "fail")
        self.assertFalse(result["closes_implementation_obligation"])

    def test_exhausted_atomicity_search(self):
        ops = [
            dict(op_id=str(i), actor=str(i), action="inc", resource_key="x", invoke_ns=1, return_ns=2)
            for i in range(10)
        ]
        for limits in ({"max_states": 2}, {"max_ops": 4}):
            result = check_history_consistency(
                {"operations": ops, "final_durable_state": {"x": 99}},
                contract="atomicity",
                initial_state={"x": 0},
                step_fn=lambda s, o: ({"x": s["x"] + 1}, None),
                **limits,
            )
            self.assertEqual(result["status"], "unknown")

    def test_import_crash_and_partial_kill_do_not_pass(self):
        (self.root / "app.py").write_text("answer=42")
        (self.root / "run.py").write_text("import app; assert app.answer==42")
        for inputs in [["raise RuntimeError()"], ["answer=1", "answer="]]:
            report = run_submitted_mutant_campaign(
                self.root,
                mode="production_mutation",
                source_rel="app.py",
                mutants=[dict(mutated_source=m) for m in inputs],
                runner_cmd=[sys.executable, "run.py"],
            )
            self.assertEqual(report["status"], "inconclusive")
            self.assertEqual(report["counts"]["killed"], len(inputs) - 1)

    def test_action_identity_and_bound_model(self):
        for name in ("a.py", "b.py"):
            (self.root / name).write_text(
                'def save(db): db.execute("UPDATE ledger SET amount = 1 WHERE id = 1")'
            )
        summary = assess_risk(self.root, changed=["a.py", "b.py"])["interaction_summary"]
        self.assertEqual(json.loads(json.dumps(summary)), summary)
        self.assertEqual(summary["actions_count"], 2)
        self.assertGreater(summary["campaign"]["selected"], 0)
        self.assertEqual(summary["campaign"]["executed"], 0)
        model = [dict(id=i, reads=[], writes=["item:key"]) for i in ("alpha", "beta")]
        plan = compile_assurance_plan(self.root, changed=[], action_model=model)
        self.assertEqual(verify_compiled_plan(self.root, plan, changed_override=[])["digest"], plan["digest"])
        model[1]["writes"] = ["other:key"]
        for declared in (model, []):
            risk = assess_risk(self.root, changed=[], action_model=declared)
            self.assertNotIn("OBL-CROSS-ACTION-INTERACTION", [o["id"] for o in risk["obligations"]])

    def test_interaction_sequences_are_run_not_only_planned(self):
        (self.root / "manifest.json").write_text(
            json.dumps(
                {
                    "schema": "indraloom.assurance.manifest/v2",
                    "invariants": ["I"],
                    "action_model": [{"id": a, "reads": [], "writes": ["shared"]} for a in ("put", "remove")],
                    "obligations": [
                        {
                            "id": "OBL-CROSS-ACTION-INTERACTION",
                            "invariant_id": "I",
                            "method": "stateful+trace",
                            "checks": ["events"],
                        }
                    ],
                }
            )
        )
        (self.root / "driver.py").write_text(
            "import json,sys\nactions=json.load(sys.stdin)['actions']\ns=set()\nsteps=[]\nfor a in actions:\n    s.add(1) if a=='put' else s.discard(1)\n    steps.append(dict(action=a,count=len(s)))\nprint(json.dumps(dict(ok=True,witness=dict(steps=steps))))"
        )
        for enabled in (False, True):
            (self.root / "indraloom.toml").write_text(
                'version=2\n[assurance]\nmanifest="manifest.json"\nmode="enforce"\n[[checks]]\nid="events"\nkind="stateful"\ndriver="driver.py"\nactions=["put","remove"]\ndepth=1\ninclude_interactions='
                + str(enabled).lower()
            )
            report = run(self.root, changed_override=[])
            row = next(
                r
                for r in report["decision"]["assurance"]["obligations"]
                if r["id"] == "OBL-CROSS-ACTION-INTERACTION"
            )
            self.assertEqual(row["status"], "pass" if enabled else "inconclusive", row)
            if enabled:
                self.assertIn(["put", "remove"], report["evidence"][0]["details"]["executed_sequences"])
            else:
                self.assertTrue(any(r.startswith("unobserved_interaction:") for r in row["reasons"]))

    def test_cp03_intent_and_write_effect(self):
        reqs = intent_requirements("Fix allocator and implement export_csv() exporting all records.")
        self.assertEqual(len(reqs), 2)
        task = {"explicit_requirements": reqs}
        report = {
            "plan": {
                "assurance": {"requirement_specs": [{"id": "SAVE", "kind": "write", "checks": ["lint"]}]}
            },
            "evidence": [{"id": "lint", "kind": "command", "status": "pass"}],
        }
        result = evaluate_requirement_coverage(self.root, "task", task=task, report=report)
        self.assertIn("SAVE", result["stub_requirements"])
        self.assertEqual(set(result["missing_requirements"]), {r["id"] for r in reqs})

    def test_campaigns_via_real_verify(self):
        for module, expression in [("ref", "p['n']*2"), ("sut", "p['n']+p['n']")]:
            (self.root / (module + ".py")).write_text(
                "import json,sys\np=json.load(sys.stdin)\nprint(json.dumps({'amount':" + expression + "}))"
            )
        (self.root / "value.py").write_text("answer=42")
        (self.root / "oracle.py").write_text("import value;assert value.answer==42")
        history = {
            "operations": [
                dict(op_id="a", actor="w", action="inc", resource_key="x", invoke_ns=1, return_ns=2, result=1)
            ],
            "final_durable_state": {"x": 1},
        }
        (self.root / "history.py").write_text(f"print({json.dumps(history)!r})")
        (self.root / "indraloom.toml").write_text(f'''version=1
[[checks]]
id="compare"
kind="differential"
protocol="json"
reference=["{sys.executable}","ref.py"]
candidate=["{sys.executable}","sut.py"]
cases=[{{input={{n=3}}}},{{input={{n=4}}}}]
[[checks]]
id="mut"
kind="semantic_mutation"
source="value.py"
argv=["{sys.executable}","oracle.py"]
mutants=[{{mutated_source="answer=1"}}]
[[checks]]
id="linear"
kind="history"
contract="linearizability"
argv=["{sys.executable}","history.py"]
initial_state={{x=0}}
transitions=[{{before={{x=0}},action="inc",after={{x=1}},result=1}}]
''')
        good = run(self.root)
        self.assertEqual(good["decision"]["status"], "pass", good["evidence"])
        (self.root / "sut.py").write_text("print('0')")
        history["final_durable_state"] = {"x": 9}
        (self.root / "history.py").write_text(f"print({json.dumps(history)!r})")
        bad = run(self.root)
        self.assertEqual(set(bad["decision"]["failed"]), {"linear", "compare"}, bad["evidence"])

    def test_av01_av02_av03_and_vr02_vr03_vr04_independent_business_oracles(self):
        # Each mutant changes just one rule. Inputs include both prohibited and permitted paths.
        def reference(p):
            if p["rule"] == "refund":
                return {"allowed": sum(p["prior"]) + p["requested"] <= p["paid"]}
            if p["rule"] == "release":
                return {"allowed": p["dispute"] == "closed"}
            if p["rule"] == "balance":
                return {"allowed": all(value >= 0 for value in p["owners"])}
            if p["rule"] == "route":
                return {"allowed": p["from_to"] == p["new_from_to"]}
            if p["rule"] == "upgrade":
                return {"owed": 0 if p["waiver"] else p["new_price"] - p["paid"]}
            return {"refund": p["paid"] * p["sale_pct"] // 100}

        def implementation(p):
            match p["rule"]:
                case "refund":
                    left = p["paid"]
                    for value in p["prior"]:
                        left -= value
                    return {"allowed": left >= p["requested"]}
                case "release":
                    return {"allowed": p["dispute"] != "open"}
                case "balance":
                    return {"allowed": min(p["owners"]) >= 0}
                case "route":
                    return {
                        "allowed": all(x == y for x, y in zip(p["from_to"], p["new_from_to"], strict=True))
                    }
                case "upgrade":
                    return {"owed": (p["new_price"] - p["paid"]) * int(not p["waiver"])}
                case _:
                    return {"refund": divmod(p["sale_pct"] * p["paid"], 100)[0]}

        scenarios = [
            (
                "AV01",
                [{"rule": "refund", "prior": [70], "paid": 100, "requested": v} for v in [30, 40]],
                lambda p: {"allowed": p["requested"] <= p["paid"]},
            ),
            (
                "AV02",
                [{"rule": "release", "dispute": v} for v in ["closed", "open"]],
                lambda p: {"allowed": True},
            ),
            (
                "AV03",
                [{"rule": "balance", "owners": v} for v in [[40, 60], [-5, 105]]],
                lambda p: {"allowed": sum(p["owners"]) == 100},
            ),
            (
                "VR02",
                [
                    {"rule": "route", "from_to": ["A", "B"], "new_from_to": v, "indexes": [0, 1]}
                    for v in [["A", "B"], ["C", "D"]]
                ],
                lambda p: {"allowed": p["indexes"] == [0, 1]},
            ),
            (
                "VR03",
                [{"rule": "upgrade", "new_price": 160, "paid": 100, "waiver": v} for v in [True, False]],
                lambda p: {"owed": 0},
            ),
            (
                "VR04",
                [{"rule": "policy", "paid": 100, "sale_pct": 100, "current_pct": v} for v in [100, 50]],
                lambda p: {"refund": p["paid"] * p["current_pct"] // 100},
            ),
        ]
        for name, inputs, mutant in scenarios:
            with self.subTest(name=name):
                cases = [{"input": p} for p in inputs]
                for candidate, status in [(implementation, "pass"), (mutant, "fail")]:
                    result = run_differential_campaign(reference=reference, candidate=candidate, cases=cases)
                    self.assertEqual(result["status"], status, result)
                    self.assertEqual(result["stats"]["compared"], 2)
                    if status == "fail":
                        self.assertEqual(result["stats"]["diverged"], 1)
                        self.assertEqual(result["first_divergence"]["original_input"], inputs[1])

    def test_av04_duplicate_payout_after_lost_response(self):
        cfg = self.root / "indraloom.toml"
        cfg.write_text(
            'version=1\n[[checks]]\nid="lost"\nkind="fault"\nprotocol="sqlite_retry"\nfaults=["response_lost_after_commit"]\ndriver="pay.py"\nobserve_sql="SELECT count(*), sum(amount) FROM payments"\n'
        )
        for unique, verdict in [("PRIMARY KEY", "pass"), ("", "fail")]:
            (self.root / "pay.py").write_text(f"""import json,sqlite3,sys
r=json.load(sys.stdin)
with sqlite3.connect(r["database"]) as db:
    if r["op"]=="setup": db.execute("CREATE TABLE payments(id TEXT {unique}, amount INTEGER)")
    else: db.execute("INSERT OR IGNORE INTO payments VALUES (?,100)",(r["case_id"],))
print(json.dumps(dict(ok=True)))
""")
            result = run(self.root)
            self.assertEqual(result["decision"]["status"], verdict, result["evidence"])
            self.assertEqual(len(result["evidence"][0]["details"]["commit_observations"]), 1)
