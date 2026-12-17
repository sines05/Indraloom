"""W01 tests: Claim contract, orthogonal provenance levels, EV01-EV05, exploration & plugin integrity."""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from indraloom.assurance.evidence_types import (
    METHOD_REGISTRY,
    PROVENANCE_LEVELS,
    check_satisfies_method_token,
    classify_provenance_level,
    compile_requirements,
    is_toy_command_check,
    satisfies,
    validate_plugin_evidence_for_token,
)
from indraloom.assurance.obligations import evaluate_obligations
from indraloom.cli import main as cli_main
from indraloom.core import plan as core_plan
from indraloom.exploration import explore
from indraloom.plugin import import_native_report, plugin as run_plugin
from indraloom.verification_plan import (
    METHOD_CATALOG,
    validate_claim_observations,
)


def _git_init(repo: Path) -> None:
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "w01@example.test"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "W01 Test"], cwd=repo, check=True)


def _cli(repo: Path, *args: str) -> tuple[int, dict]:
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli_main(["--json", "--root", str(repo), *args])
    raw = out.getvalue().strip()
    return code, (json.loads(raw) if raw else {})


class W01ClaimsAndProvenanceTests(unittest.TestCase):
    def setUp(self) -> None:
        orig_jar = Path.home() / ".local" / "share" / "indraloom" / "tools" / "tla2tools.jar"
        self.enterContext(patch.dict(os.environ))
        os.environ.pop("CI", None)
        if orig_jar.is_file() and not os.environ.get("INDRALOOM_TLC_JAR"):
            os.environ["INDRALOOM_TLC_JAR"] = str(orig_jar)
        self.tmp = tempfile.TemporaryDirectory(prefix="indraloom-w01-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.home = self.root / "home"
        self.home.mkdir()
        os.environ["HOME"] = str(self.home)
        os.environ["INDRALOOM_HOME"] = str(self.home / ".indraloom")

    def test_method_registry_synced_and_provenance_levels_orthogonal(self) -> None:
        self.assertEqual(
            PROVENANCE_LEVELS,
            ("reported", "runner_observed", "independently_checked", "formal_with_mapping"),
        )
        for m in METHOD_CATALOG:
            self.assertIn(m, METHOD_REGISTRY, f"Missing catalog method {m!r} in METHOD_REGISTRY")

        # formal_with_mapping NEVER offsets missing runtime/concurrency/browser/negative-control observations
        req = compile_requirements(
            {
                "id": "O-ORTHO",
                "invariant_id": "I-1",
                "method": "tlc+concurrency+journey",
                "negative_controls": ["neg"],
            }
        )
        ev_formal = {
            "id": "tlc-1",
            "kind": "tlc",
            "plan": "p1",
            "status": "pass",
            "count": 5,
            "details": {"coverage_scope": "model_and_code", "closes_implementation_obligation": True},
        }
        self.assertEqual(classify_provenance_level(ev_formal), "formal_with_mapping")
        sat = satisfies(req, [ev_formal], {"plan_digest": "p1"})
        self.assertEqual(sat["verdict"], "inconclusive")
        self.assertEqual(sat["provenance_levels"], {"tlc-1": "formal_with_mapping"})
        self.assertEqual(sat["provenance_summary"], ["formal_with_mapping"])

        # Negative control missing still fails obligation even with formal_with_mapping
        ass = evaluate_obligations(
            {
                "mode": "enforce",
                "invariants": ["I-1"],
                "obligations": [
                    {
                        "id": "O-ORTHO",
                        "invariant_id": "I-1",
                        "method": "tlc",
                        "checks": ["tlc-1"],
                        "negative_controls": ["neg"],
                    }
                ],
            },
            {"tlc-1": ev_formal},
            plan_digest="p1",
        )
        self.assertEqual(ass["status"], "inconclusive")
        self.assertIn("missing_negative_control:neg", ass["reason_codes"])

    def test_toy_command_sanitized_command_and_plan_checks_config_wiring(self) -> None:
        for argv in (
            ["true"],
            [":"],
            ["echo", "ok", "now"],
            ["sh", "-c", "echo hi"],
            [sys.executable, "-c", "print(1)"],
        ):
            self.assertTrue(
                is_toy_command_check({"kind": "command", "details": {"sanitized_command": argv}}),
                argv,
            )

        repo = self.root / "toy_wiring"
        repo.mkdir()
        _git_init(repo)
        (repo / "assurance").mkdir()
        (repo / "assurance" / "manifest.json").write_text(
            json.dumps(
                {
                    "schema": "indraloom.assurance.manifest/v2",
                    "requirements": ["R1"],
                    "invariants": ["I1"],
                    "obligations": [
                        {
                            "id": "O-UNIT",
                            "requirement_id": "R1",
                            "invariant_id": "I1",
                            "method": "examples",
                            "checks": ["toy-echo"],
                            "scope": "full",
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        (repo / "indraloom.toml").write_text(
            "version = 2\n"
            '[assurance]\nmanifest = "assurance/manifest.json"\nmode = "enforce"\n'
            '[[checks]]\nid = "toy-echo"\nkind = "command"\n'
            'argv = ["python3", "-c", "print(1)"]\n',
            encoding="utf-8",
        )
        p = core_plan(repo)
        self.assertIn("checks_config", p["assurance"])
        self.assertIn("formal_selection", p["assurance"])
        self.assertIn("binding_plan", p["assurance"])
        self.assertEqual(p["assurance"]["checks_config"]["toy-echo"]["kind"], "command")

        code, rep = _cli(repo, "verify")
        self.assertEqual(code, 2, rep)
        self.assertEqual(rep["decision"]["status"], "inconclusive")
        self.assertIn("toy_command_rejected", rep["decision"]["assurance"]["reason_codes"])
        ob_unit = next(o for o in rep["decision"]["assurance"]["obligations"] if o["id"] == "O-UNIT")
        self.assertEqual(ob_unit["status"], "inconclusive")

        # Real test command passes O-UNIT
        (repo / "test_ok.py").write_text(
            "import unittest\nclass T(unittest.TestCase):\n    def test_x(self): self.assertEqual(2+2, 4)\n",
            encoding="utf-8",
        )
        (repo / "indraloom.toml").write_text(
            "version = 2\n"
            '[assurance]\nmanifest = "assurance/manifest.json"\nmode = "enforce"\n'
            '[[checks]]\nid = "toy-echo"\nkind = "command"\n'
            f"argv = {json.dumps([sys.executable, '-m', 'unittest', 'test_ok.py'])}\n",
            encoding="utf-8",
        )
        _, rep_ok = _cli(repo, "verify")
        ob_unit_ok = next(o for o in rep_ok["decision"]["assurance"]["obligations"] if o["id"] == "O-UNIT")
        self.assertEqual(ob_unit_ok["status"], "pass", ob_unit_ok)

    def test_ev01_label_only_fault_rejected_and_preserves_concurrency_credit(self) -> None:
        repo = self.root / "ev01"
        repo.mkdir()
        _git_init(repo)
        (repo / "fault_fake.py").write_text(
            'import json, sys\nr = json.load(sys.stdin)\nprint(json.dumps({"ok": True, "witness": {"injected": r["fault"]}}))\n',
            encoding="utf-8",
        )
        (repo / "fault_real.py").write_text(
            "import json, sys\nr = json.load(sys.stdin)\n"
            'print(json.dumps({"ok": True, "witness": {"injected": r["fault"], "fault_site": "db.commit", "fault_reached_sut": True, "state_before": {"bal": 100}, "state_after": {"bal": 100}, "durable_effect": {"rows": 1}}}))\n',
            encoding="utf-8",
        )
        (repo / "assurance").mkdir()
        (repo / "assurance" / "manifest.json").write_text(
            json.dumps(
                {
                    "schema": "indraloom.assurance.manifest/v2",
                    "requirements": ["R1"],
                    "invariants": ["I1"],
                    "obligations": [
                        {
                            "id": "O-EV01",
                            "requirement_id": "R1",
                            "invariant_id": "I1",
                            "method": "fault",
                            "checks": ["f-chk"],
                            "scope": "full",
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        (repo / "indraloom.toml").write_text(
            'version = 2\n[assurance]\nmanifest = "assurance/manifest.json"\nmode = "enforce"\n'
            '[[checks]]\nid = "f-chk"\nkind = "fault"\ndriver = "fault_fake.py"\nfaults = ["timeout"]\n',
            encoding="utf-8",
        )
        code_red, rep_red = _cli(repo, "verify")
        self.assertEqual(code_red, 2, rep_red)
        self.assertIn(
            "method_evidence_mismatch:fault_label_only_rejected",
            rep_red["decision"]["assurance"]["reason_codes"],
        )

        # Even a plausible driver-written observation is not a runtime fault.

        (repo / "indraloom.toml").write_text(
            'version = 2\n[assurance]\nmanifest = "assurance/manifest.json"\nmode = "enforce"\n'
            '[[checks]]\nid = "f-chk"\nkind = "fault"\ndriver = "fault_real.py"\nfaults = ["timeout"]\n',
            encoding="utf-8",
        )
        _, reported = _cli(repo, "verify")
        self.assertIn(
            "method_evidence_mismatch:fault_not_observed", reported["decision"]["assurance"]["reason_codes"]
        )
        (repo / "retry.py").write_text(
            "import json, sqlite3, sys\nreq=json.load(sys.stdin)\nwith sqlite3.connect(req['database']) as db:\n    if req['op']=='setup':\n        db.execute('CREATE TABLE effects(id TEXT PRIMARY KEY)')\n    else:\n        db.execute('INSERT OR IGNORE INTO effects VALUES (?)',(req['case_id'],))\nprint(json.dumps({'ok':True}))\n"
        )
        cfg = repo / "indraloom.toml"
        cfg.write_text(
            cfg.read_text()
            .replace('driver = "fault_real.py"', 'driver = "retry.py"')
            .replace(
                'faults = ["timeout"]',
                'protocol = "sqlite_retry"\nfaults = ["response_lost_after_commit"]\nobserve_sql = "SELECT count(*) FROM effects"\n',
            )
        )
        _, rep_green = _cli(repo, "verify")
        ob_ev01 = next(o for o in rep_green["decision"]["assurance"]["obligations"] if o["id"] == "O-EV01")
        self.assertEqual(ob_ev01["status"], "pass", ob_ev01)

        # Direct claim validation: fault_reached_sut=False and blank_db_restart=True rejected
        self.assertIn(
            "method_evidence_mismatch:fault_did_not_reach_sut",
            validate_claim_observations(
                "fault", {"id": "x", "kind": "fault", "details": {"fault_reached_sut": False}}
            ),
        )
        self.assertIn(
            "method_evidence_mismatch:fault_blank_db_restart_rejected",
            validate_claim_observations(
                "crash_recovery", {"id": "x", "kind": "fault", "details": {"blank_db_restart": True}}
            ),
        )

        # Preserves concurrency credit separately when weak fault label + real contention coexist
        mixed_ev = {
            "id": "mix",
            "kind": "fault",
            "plan": "p",
            "status": "pass",
            "count": 2,
            "details": {"label_only_fault": True, "workers": 4, "real_contention": True},
        }
        self.assertEqual(check_satisfies_method_token("concurrency", mixed_ev), (True, None))
        self.assertEqual(
            check_satisfies_method_token("fault", mixed_ev),
            (False, "method_evidence_mismatch:fault_label_only_rejected"),
        )

    def test_ev02_stateful_sequence_mismatch_barrier_and_reuse_process_per_trace(self) -> None:
        repo = self.root / "ev02"
        repo.mkdir()
        _git_init(repo)
        (repo / "st_reorder.py").write_text(
            "import json, sys\nr = json.load(sys.stdin)\n"
            'acts = list(reversed(r["actions"]))\n'
            'print(json.dumps({"ok": True, "witness": {"actions_executed": acts, "steps": [{"action": a} for a in acts]}}))\n',
            encoding="utf-8",
        )
        (repo / "st_real.py").write_text(
            "import json, sys\nr = json.load(sys.stdin)\n"
            "acts = r['actions']\nstate = []\nsteps = []\n"
            "for a in acts:\n    state.append(a)\n    steps.append({'action': a, 'len': len(state)})\n"
            'print(json.dumps({"ok": True, "witness": {"actions_executed": acts, "steps": steps}}))\n',
            encoding="utf-8",
        )
        (repo / "assurance").mkdir()
        (repo / "assurance" / "manifest.json").write_text(
            json.dumps(
                {
                    "schema": "indraloom.assurance.manifest/v2",
                    "requirements": ["R1"],
                    "invariants": ["I1"],
                    "obligations": [
                        {
                            "id": "O-EV02",
                            "requirement_id": "R1",
                            "invariant_id": "I1",
                            "method": "stateful",
                            "checks": ["s-chk"],
                            "scope": "full",
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        (repo / "indraloom.toml").write_text(
            'version = 2\n[assurance]\nmanifest = "assurance/manifest.json"\nmode = "enforce"\n'
            '[[checks]]\nid = "s-chk"\nkind = "stateful"\ndriver = "st_reorder.py"\nactions = ["x", "y"]\ndepth = 2\n',
            encoding="utf-8",
        )
        code_red, rep_red = _cli(repo, "verify")
        self.assertEqual(code_red, 2, rep_red)
        self.assertEqual(rep_red["decision"]["status"], "inconclusive")

        # Real step-matching stateful driver passes O-EV02 via CLI
        (repo / "indraloom.toml").write_text(
            'version = 2\n[assurance]\nmanifest = "assurance/manifest.json"\nmode = "enforce"\n'
            '[[checks]]\nid = "s-chk"\nkind = "stateful"\ndriver = "st_real.py"\nactions = ["x", "y"]\ndepth = 2\n',
            encoding="utf-8",
        )
        _, rep_green = _cli(repo, "verify")
        ob_ev02 = next(o for o in rep_green["decision"]["assurance"]["obligations"] if o["id"] == "O-EV02")
        self.assertEqual(ob_ev02["status"], "pass", ob_ev02)

        # reuse_process_per_trace=True with reset/step/observe/teardown JSON lines and unique fixture_id
        (repo / "trace_driver.py").write_text(
            "import json, sys\n"
            "state = []\nfix_id = None\n"
            "for line in sys.stdin:\n"
            "    msg = json.loads(line)\n"
            "    op = msg['op']\n"
            "    if op == 'reset':\n"
            "        state = []\n"
            "        fix_id = msg['fixture_id']\n"
            "    elif op == 'step':\n"
            "        state.append(msg['action'])\n"
            "        print(json.dumps({'op': 'step', 'action': msg['action'], 'state': list(state)}))\n"
            "    elif op == 'observe':\n"
            "        print(json.dumps({'op': 'observe', 'ok': True, 'fixture_id': fix_id, 'state': list(state)}))\n",
            encoding="utf-8",
        )
        out_dir = self.root / "trace_out"
        out_dir.mkdir()
        res_tr = explore(
            {
                "id": "tr-reuse",
                "kind": "stateful",
                "driver": "trace_driver.py",
                "actions": ["a", "b"],
                "depth": 2,
                "reuse_process_per_trace": True,
            },
            repo,
            out_dir,
        )
        self.assertEqual(res_tr["status"], "pass", res_tr)
        self.assertEqual(res_tr["details"]["observation_integrity"]["unique_fixtures"], 7)

    def test_ev03_self_calling_conservation_rejected_for_differential_and_catches_split_bug(self) -> None:
        # Conservation / same_implementation rejected for differential
        self.assertFalse(
            check_satisfies_method_token(
                "differential",
                {
                    "id": "d-self",
                    "kind": "plugin",
                    "status": "pass",
                    "count": 5,
                    "details": {"evidence_type": "conservation", "conservation_only": True, "compared": 5},
                },
            )[0]
        )
        self.assertFalse(
            check_satisfies_method_token(
                "differential",
                {
                    "id": "d-same",
                    "kind": "differential",
                    "status": "pass",
                    "count": 5,
                    "details": {"same_implementation": True, "compared": 5},
                },
            )[0]
        )
        self.assertFalse(
            check_satisfies_method_token(
                "differential",
                {
                    "id": "d-same-cfg",
                    "kind": "differential",
                    "status": "pass",
                    "count": 5,
                    "details": {"cases": [{"status": "pass"}]},
                },
                check_config={
                    "kind": "differential",
                    "reference": ["py", "a.py"],
                    "candidate": ["py", "a.py"],
                },
            )[0]
        )

        # CLI differential: reference != candidate catches uneven split bug even though total sum matches
        repo = self.root / "ev03"
        repo.mkdir()
        _git_init(repo)
        (repo / "ref_split.py").write_text(
            "import json, sys\nx = json.load(sys.stdin)['amount']\n"
            "a = x // 2\nb = x - a\nprint(json.dumps({'a': a, 'b': b, 'total': a + b}))\n",
            encoding="utf-8",
        )
        (repo / "cand_buggy.py").write_text(
            "import json, sys\nx = json.load(sys.stdin)['amount']\n"
            "print(json.dumps({'a': x, 'b': 0, 'total': x}))\n",
            encoding="utf-8",
        )
        (repo / "assurance").mkdir()
        (repo / "assurance" / "manifest.json").write_text(
            json.dumps(
                {
                    "schema": "indraloom.assurance.manifest/v2",
                    "requirements": ["R1"],
                    "invariants": ["I1"],
                    "obligations": [
                        {
                            "id": "O-EV03",
                            "requirement_id": "R1",
                            "invariant_id": "I1",
                            "method": "differential",
                            "checks": ["diff-chk"],
                            "scope": "full",
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        py = json.dumps(sys.executable)
        (repo / "indraloom.toml").write_text(
            'version = 2\n[assurance]\nmanifest = "assurance/manifest.json"\nmode = "enforce"\n'
            '[[checks]]\nid = "diff-chk"\nkind = "differential"\n'
            f'reference = [{py}, "ref_split.py"]\ncandidate = [{py}, "cand_buggy.py"]\n'
            'cases = [{stdin = "{\\"amount\\": 10}"}]\n',
            encoding="utf-8",
        )
        code_fail, rep_fail = _cli(repo, "verify")
        self.assertEqual(code_fail, 1, rep_fail)
        self.assertEqual(rep_fail["decision"]["status"], "fail")

        # Fix candidate to match reference -> pass
        (repo / "indraloom.toml").write_text(
            'version = 2\n[assurance]\nmanifest = "assurance/manifest.json"\nmode = "enforce"\n'
            '[[checks]]\nid = "diff-chk"\nkind = "differential"\n'
            f'reference = [{py}, "ref_split.py"]\ncandidate = [{py}, "ref_split.py"]\n'
            'cases = [{stdin = "{\\"amount\\": 10}"}]\n',
            encoding="utf-8",
        )
        # Note: identical command in check_config is rejected as same_implementation!
        code_same, rep_same = _cli(repo, "verify")
        self.assertEqual(code_same, 2)
        ob_same = next(o for o in rep_same["decision"]["assurance"]["obligations"] if o["id"] == "O-EV03")
        self.assertEqual(ob_same["status"], "inconclusive")
        self.assertIn("method_evidence_mismatch:differential_same_implementation", ob_same["reasons"])

        (repo / "cand_fixed.py").write_text(
            (repo / "ref_split.py").read_text(encoding="utf-8"), encoding="utf-8"
        )
        (repo / "indraloom.toml").write_text(
            'version = 2\n[assurance]\nmanifest = "assurance/manifest.json"\nmode = "enforce"\n'
            '[[checks]]\nid = "diff-chk"\nkind = "differential"\n'
            f'reference = [{py}, "ref_split.py"]\ncandidate = [{py}, "cand_fixed.py"]\n'
            'cases = [{stdin = "{\\"amount\\": 10}"}]\n',
            encoding="utf-8",
        )
        _, rep_pass = _cli(repo, "verify")
        ob_ev03 = next(o for o in rep_pass["decision"]["assurance"]["obligations"] if o["id"] == "O-EV03")
        self.assertEqual(ob_ev03["status"], "pass", ob_ev03)

    def test_ev04_model_replay_and_z3_lean_integrity(self) -> None:
        base_details = {
            "coverage_scope": "model_and_code",
            "closes_implementation_obligation": True,
            "status": "pass",
            "actions_covered": ["A", "B"],
            "steps_checked": 4,
            "model_digest": "sha256:" + "a" * 64,
        }
        for bad_flag in ("final_state_only", "constant_replay", "mutated_after_reject"):
            ev = {
                "id": "r1",
                "kind": "tlc",
                "status": "pass",
                "count": 4,
                "details": {**base_details, bad_flag: True},
            }
            self.assertFalse(check_satisfies_method_token("model_replay", ev)[0], bad_flag)

        # TLC distinct = 0 or generated < distinct rejected
        self.assertIn(
            "method_evidence_mismatch:tlc_zero_distinct_states",
            validate_claim_observations(
                "tlc", {"id": "t", "kind": "tlc", "details": {"distinct": 0, "generated": 0}}
            ),
        )
        self.assertIn(
            "method_evidence_mismatch:tlc_inconsistent_state_counts",
            validate_claim_observations(
                "tlc", {"id": "t", "kind": "tlc", "details": {"distinct": 5, "generated": 3}}
            ),
        )

        # Z3 & Lean observation checks
        self.assertIn(
            "method_evidence_mismatch:z3_unknown_rejected",
            validate_claim_observations("z3", {"id": "z", "kind": "z3", "details": {"actual": "unknown"}}),
        )
        self.assertIn(
            "method_evidence_mismatch:z3_empty_domain_rejected",
            validate_claim_observations(
                "z3", {"id": "z", "kind": "z3", "details": {"unsat_empty_domain": True}}
            ),
        )
        self.assertIn(
            "method_evidence_mismatch:z3_positive_reachability_failed",
            validate_claim_observations(
                "z3", {"id": "z", "kind": "z3", "details": {"positive_reachability": False}}
            ),
        )
        self.assertIn(
            "method_evidence_mismatch:lean_sorry_rejected",
            validate_claim_observations("lean", {"id": "l", "kind": "lean", "details": {"sorry": True}}),
        )
        self.assertIn(
            "method_evidence_mismatch:lean_forbidden_axiom",
            validate_claim_observations(
                "lean", {"id": "l", "kind": "lean", "details": {"axioms": ["propext", "CustomBadAxiom"]}}
            ),
        )

    def test_ev05_mutation_and_stryker_import_rules(self) -> None:
        # Witness-only mutation plugin is rejected (catch-all removed)
        self.assertEqual(
            validate_plugin_evidence_for_token(
                "mutation_matrix", {"id": "m", "kind": "plugin", "details": {"witnesses": ["ok"]}}
            ),
            (False, "wrong_type"),
        )
        # Same mutant digest / zero tests / compile_error as killed rejected
        self.assertIn(
            "method_evidence_mismatch:mutation_identical_mutant_digest",
            validate_claim_observations(
                "mutation",
                {
                    "id": "m",
                    "kind": "python_mutation",
                    "details": {"baseline_digest": "abc", "mutant_digest": "abc", "killed": 1},
                },
            ),
        )
        self.assertIn(
            "method_evidence_mismatch:mutation_no_tests_executed",
            validate_claim_observations(
                "mutation",
                {"id": "m", "kind": "python_mutation", "details": {"executed_tests": 0, "killed": 1}},
            ),
        )

        # Stryker JSON import: CompileError must NOT count as killed
        stryker_bad = self.root / "stryker_compile_err.json"
        stryker_bad.write_text(
            json.dumps(
                {
                    "files": {
                        "src/app.ts": {
                            "mutants": [
                                {"id": "1", "status": "CompileError"},
                                {"id": "2", "status": "Timeout"},
                            ]
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        imp_bad = import_native_report(stryker_bad, format="stryker_json", check_id="mut-ts")
        self.assertEqual(imp_bad["source_mode"], "native_import")
        self.assertEqual(imp_bad["status"], "inconclusive")
        self.assertEqual(imp_bad["details"]["killed"], 0)
        self.assertEqual(imp_bad["details"]["infra_errors"], 1)
        self.assertFalse(check_satisfies_method_token("mutation", imp_bad)[0])

        # Stryker JSON import: real Killed mutant passes
        stryker_ok = self.root / "stryker_ok.json"
        stryker_ok.write_text(
            json.dumps({"files": {"src/app.ts": {"mutants": [{"id": "1", "status": "Killed"}]}}}),
            encoding="utf-8",
        )
        imp_ok = import_native_report(stryker_ok, format="stryker_json", check_id="mut-ts")
        self.assertEqual(imp_ok["status"], "pass")
        self.assertEqual(imp_ok["details"]["killed"], 1)
        self.assertEqual(check_satisfies_method_token("mutation", imp_ok), (True, None))

    def test_property_concurrency_browser_and_plugin_integrity(self) -> None:
        # Property constant_witness detected by exploration.py
        prop_repo = self.root / "prop_const"
        prop_repo.mkdir()
        (prop_repo / "const_prop.py").write_text(
            'import json, sys\njson.load(sys.stdin)\nprint(json.dumps({"ok": True, "witness": {"always": 1}}))\n',
            encoding="utf-8",
        )
        p_out = self.root / "p_out"
        p_out.mkdir()
        res_p = explore(
            {
                "id": "p1",
                "kind": "property",
                "driver": "const_prop.py",
                "domains": {"x": [1, 2, 3]},
                "seed": 9,
                "cases": 5,
            },
            prop_repo,
            p_out,
        )
        self.assertTrue(res_p["details"]["observation_integrity"]["constant_witness"])
        self.assertIn("campaign_id", res_p["details"])
        self.assertEqual(res_p["details"]["provenance"]["provenance_level"], "runner_observed")
        self.assertEqual(
            check_satisfies_method_token("property", {"id": "p1", "kind": "property", **res_p}),
            (False, "method_evidence_mismatch:property_constant_witness"),
        )

        # Concurrency: intervals overlap vs non-overlapping sequential
        self.assertFalse(
            check_satisfies_method_token(
                "concurrency",
                {
                    "id": "c1",
                    "kind": "fault",
                    "status": "pass",
                    "count": 2,
                    "details": {
                        "workers": 2,
                        "intervals": [
                            {"worker": "w1", "start": 0.0, "end": 1.0},
                            {"worker": "w2", "start": 2.0, "end": 3.0},
                        ],
                    },
                },
            )[0]
        )
        self.assertTrue(
            check_satisfies_method_token(
                "concurrency",
                {
                    "id": "c2",
                    "kind": "fault",
                    "status": "pass",
                    "count": 2,
                    "details": {
                        "workers": 2,
                        "intervals": [
                            {"worker": "w1", "start": 0.0, "end": 2.0},
                            {"worker": "w2", "start": 1.0, "end": 3.0},
                        ],
                    },
                },
            )[0]
        )

        # Browser toast_only rejected
        self.assertFalse(
            check_satisfies_method_token(
                "journey",
                {
                    "id": "b1",
                    "kind": "journey",
                    "status": "pass",
                    "count": 1,
                    "details": {"toast_only": True, "interactions": 1, "effect_assertions": 1},
                },
            )[0]
        )

        # Empty plugin rejected for all strong methods (line 657 catch-all removed)
        for tok in (
            "property",
            "differential",
            "concurrency",
            "bounded_stress",
            "browser_e2e",
            "journey",
            "accessibility",
            "spec_review",
            "code_review",
            "adversarial_review",
        ):
            ok, reason = validate_plugin_evidence_for_token(tok, {"id": "x", "kind": "plugin", "details": {}})
            self.assertFalse(ok, f"Empty plugin should be rejected for {tok}")
            self.assertEqual(reason, "wrong_type")

    def test_plugin_contract_redaction_path_confinement_clamping_and_all_imports(self) -> None:
        p_dir = self.root / "plug_proj"
        p_dir.mkdir()
        out_dir = self.root / "plug_out"
        out_dir.mkdir()
        (p_dir / "plug.py").write_text(
            "import json, sys\nreq = json.load(sys.stdin)\n"
            "assert 'campaign_id' in req and 'observation_contract' in req\n"
            "print(json.dumps({'id': req['check']['id'], 'status': 'pass', 'count': 1, "
            "'summary': 'Authorization: Bearer secret_tok_123', "
            "'details': {'provenance_level': 'formal_with_mapping', 'witnesses': ['w1'], 'note': 'Authorization: Basic abc'}}))\n",
            encoding="utf-8",
        )
        res = run_plugin(
            {"id": "p-test", "kind": "plugin", "argv": [sys.executable, "plug.py"]},
            p_dir,
            out_dir,
        )
        self.assertNotIn("secret_tok_123", res["summary"])
        self.assertIn("[REDACTED]", res["summary"])
        self.assertIn("[REDACTED]", res["details"]["note"])
        self.assertEqual(res["details"]["provenance_level"], "reported")

        # Escaping output path rejected
        (p_dir / "plug_esc.py").write_text(
            "import json, sys\nreq = json.load(sys.stdin)\n"
            "print(json.dumps({'id': req['check']['id'], 'status': 'pass', 'count': 1, 'summary': 'ok', "
            "'details': {'output_path': '../escape.txt'}}))\n",
            encoding="utf-8",
        )
        with self.assertRaises(ValueError):
            run_plugin(
                {"id": "p-esc", "kind": "plugin", "argv": [sys.executable, "plug_esc.py"]}, p_dir, out_dir
            )

        # All 5 import_native_report formats + non-Python Node/TS artifacts
        junit_p = self.root / "junit.xml"
        junit_p.write_text(
            '<testsuite tests="1"><testcase classname="T" name="ok"/></testsuite>', encoding="utf-8"
        )
        self.assertEqual(import_native_report(junit_p, format="junit_xml", check_id="j1")["status"], "pass")

        vitest_p = self.root / "vitest.json"
        vitest_p.write_text(
            json.dumps(
                {
                    "success": True,
                    "numTotalTests": 2,
                    "numPassedTests": 2,
                    "numFailedTests": 0,
                    "numPendingTests": 0,
                }
            ),
            encoding="utf-8",
        )
        imp_v = import_native_report(vitest_p, format="vitest_json", check_id="v1")
        self.assertEqual(imp_v["status"], "pass")
        self.assertEqual(imp_v["source_mode"], "native_import")

        pw_p = self.root / "playwright.json"
        pw_p.write_text(
            json.dumps(
                {
                    "stats": {"expected": 1, "unexpected": 0, "skipped": 0},
                    "interactions": 2,
                    "effect_assertions": 1,
                }
            ),
            encoding="utf-8",
        )
        imp_pw = import_native_report(pw_p, format="playwright_json", check_id="pw1")
        self.assertEqual(imp_pw["status"], "pass")
        self.assertEqual(check_satisfies_method_token("journey", imp_pw), (True, None))

        gen_p = self.root / "generic.json"
        gen_p.write_text(
            json.dumps(
                {
                    "status": "pass",
                    "count": 3,
                    "summary": "ok",
                    "details": {"provenance_level": "independently_checked"},
                }
            ),
            encoding="utf-8",
        )
        imp_gen = import_native_report(gen_p, format="generic_runner_json", check_id="g1")
        self.assertEqual(imp_gen["details"]["provenance_level"], "reported")

        # Non-Python smoke test via Node.js if available
        node_bin = shutil.which("node")
        if node_bin:
            (p_dir / "node_plug.mjs").write_text(
                "import fs from 'node:fs';\n"
                "const req = JSON.parse(fs.readFileSync(0, 'utf8'));\n"
                "console.log(JSON.stringify({id: req.check.id, status: 'pass', count: 1, summary: 'node ok', details: {evidence_type: 'review', producer: 'node-checker'}}));\n",
                encoding="utf-8",
            )
            node_res = run_plugin(
                {"id": "n-rev", "kind": "plugin", "argv": [node_bin, "node_plug.mjs"]}, p_dir, out_dir
            )
            self.assertEqual(node_res["status"], "pass")
            self.assertEqual(node_res["details"]["provenance_level"], "reported")
            self.assertEqual(
                check_satisfies_method_token("code_review", {"kind": "plugin", **node_res}), (True, None)
            )


if __name__ == "__main__":
    unittest.main()
