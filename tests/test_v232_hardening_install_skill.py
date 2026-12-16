"""Comprehensive tests for Section 4.5 (Skill sync & shared AGENTS.md) and Section 5 (SKILL.md, Verification Plan, Provenance, Obligations)."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from indraloom.assurance.obligations import evaluate_obligations
from indraloom.installer import (
    IntegrationError,
    apply_integration,
    check_skill_sync,
    preview_integration,
    update_integration,
)
from indraloom.verification_plan import (
    METHOD_CATALOG,
    STACK_ADAPTER_MATRIX,
    VERIFICATION_PLAN_SCHEMA,
    format_evidence_mismatch_guidance,
    get_stack_integration_schema,
    validate_runner_provenance,
    validate_verification_plan,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
VALID_SHA = hashlib.sha256(b"artifact-payload").hexdigest()
SUBJ_SHA = hashlib.sha256(b"subject-v1").hexdigest()
POL_SHA = hashlib.sha256(b"policy-v1").hexdigest()


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init")
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "config", "user.email", "test@example.com")
    (repo / "README.md").write_text("# Demo\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-m", "init")


def _valid_plan() -> dict:
    return {
        "schema": VERIFICATION_PLAN_SCHEMA,
        "stage": "pre_code",
        "entries": [
            {
                "requirement_id": "REQ-LEDGER-01",
                "invariant_id": "INV-ESCROW-NONNEG",
                "risk": "high",
                "obligation_ids": ["OBL-LOGIC-CORE", "OBL-TLC-MODEL"],
                "required_methods": ["unit", "property", "stateful", "mutation", "tlc"],
                "supplemental_methods": ["z3", "code_review"],
                "independent_oracle": "Double-entry conservation equation sum(debits) == sum(credits) computed independently",
                "tool_spec": {
                    "tool": "pytest+hypothesis+tlc",
                    "fixture": "tests/fixtures/ledger_sqlite.py",
                    "data": "synthetic multi-currency orders",
                    "seed": 42,
                    "bounds": {"max_steps": 12, "max_accounts": 4},
                },
                "positive_controls": ["valid deposit -> escrow -> release preserves balance"],
                "negative_controls": ["intentional double-refund mutant fails escrow invariant"],
                "artifact_kind": "typed_runner_json",
                "exit_criteria": "0 invariant violations, >=100 property cases, >=1 mutant killed",
            }
        ],
        "not_applicable": [
            {
                "method": "visual",
                "rationale": "Backend headless ledger service has no rendered web UI or pixel assets.",
            }
        ],
    }


def _valid_provenance(tool: str = "hypothesis", **extra: object) -> dict:
    base = {
        "tool": tool,
        "tool_version": "6.100.0",
        "subject_digest": SUBJ_SHA,
        "policy_digest": POL_SHA,
        "checker": f"indraloom.{tool}",
        "scope": "full",
        "executed_cases": 120,
        "seed": 1337,
        "controls": {"positive": "pass", "negative": "pass"},
        "artifact_digest": VALID_SHA,
    }
    base.update(extra)
    return base


class SkillSyncAndAgentsMdTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="indraloom-skill-sync-")
        self.td = Path(self._tmp.name)
        self._orig_env = dict(os.environ)
        os.environ["INDRALOOM_HOME"] = str(self.td / "indraloom_home")

    def tearDown(self) -> None:
        os.environ.clear()
        os.environ.update(self._orig_env)
        self._tmp.cleanup()

    def test_skill_md_byte_identical_concise_and_covers_section5(self) -> None:
        pkg_skill = REPO_ROOT / "src" / "indraloom" / "assets" / "skills" / "indraloom" / "SKILL.md"
        repo_skill = REPO_ROOT / "integrations" / "skills" / "indraloom" / "SKILL.md"
        self.assertEqual(pkg_skill.read_bytes(), repo_skill.read_bytes())

        text = pkg_skill.read_text(encoding="utf-8")
        self.assertLessEqual(len(text.splitlines()), 45)
        required_tokens = (
            "NEVER stop at unit tests, build, or smoke tests alone",
            "TLC",
            "Z3",
            "Lean",
            "task start",
            "doctor --deep",
            "setup --full --apply",
            "Pre-Code Verification Plan",
            "invariant_id",
            "Python",
            "TypeScript",
            "Java",
            "Rust",
            "Go",
            "[[checks]]",
            "method_evidence_mismatch",
            "task repair",
            "verify --task-id",
            "task finish",
            "NEVER emit `GOAL_COMPLETE` early",
        )
        for tok in required_tokens:
            self.assertIn(tok, text, f"Missing required Section 5 token {tok!r} in SKILL.md")

        sync = check_skill_sync()
        self.assertTrue(sync["in_sync"], sync)
        self.assertEqual(sync["packaged_sha256"], sync["repo_sha256"])

    def test_guided_skill_commands_plan_and_templates(self) -> None:
        import re
        import shlex
        import tomllib

        from indraloom.catalog import catalog, render_guidance
        from indraloom.cli import parser
        from indraloom.config import validate_check

        skill = (REPO_ROOT / "integrations/skills/indraloom/SKILL.md").read_text()
        cli = parser()
        commands = re.findall(r"`indraloom ([^`]+)`", skill)
        self.assertTrue(commands)
        for command in commands:
            with self.subTest(command=command):
                cli.parse_args(shlex.split(command))
        guides = {entry["id"]: render_guidance(entry, "guided") for entry in catalog(self.td)}
        plan = guides["testing.strategy"]["guided_details"]["verification_plan_example"]
        result = validate_verification_plan(plan, mandatory_obligations=["OBL-MODEL-REPLAY"])
        self.assertTrue(result["valid"], result)
        guide = guides["verification.evidence"]["guided_details"]
        for example in guide["examples"]:
            self.assertTrue((REPO_ROOT / "examples" / example).is_file(), example)
        for template in guide["check_templates"]:
            check = tomllib.loads(template)["checks"][0]
            validate_check(check["id"], check)

    def test_host_installed_skill_sync_and_drift_detection(self) -> None:
        repo = self.td / "skill_host_repo"
        _init_repo(repo)
        prev = preview_integration(repo, "antigravity", scope="local-files")
        res = apply_integration(
            repo,
            "antigravity",
            scope="local-files",
            plan_digest=prev["plan_digest"],
            confirm_local_files=True,
        )
        iid = res["install_id"]

        installed_skill = repo / ".agents" / "skills" / "indraloom" / "SKILL.md"
        pkg_skill = REPO_ROOT / "src" / "indraloom" / "assets" / "skills" / "indraloom" / "SKILL.md"
        self.assertEqual(installed_skill.read_bytes(), pkg_skill.read_bytes())
        self.assertTrue(check_skill_sync(repo)["in_sync"])

        # Idempotent update stays in sync with zero drift
        upd_prev = update_integration(repo, iid)
        upd_res = update_integration(repo, iid, plan_digest=upd_prev["preview"]["plan_digest"])
        self.assertTrue(upd_res["applied"])
        self.assertTrue(check_skill_sync(repo)["in_sync"])

        # Simulated drift in host-installed skill is detected
        installed_skill.write_text("# stale skill\n", encoding="utf-8")
        drift_rep = check_skill_sync(repo)
        self.assertFalse(drift_rep["in_sync"])
        self.assertTrue(any(d["kind"] == "host_skill_drift" for d in drift_rep["drifts"]))

    def test_shared_agents_md_codex_and_opencode_preserve_user_sections(self) -> None:
        repo = self.td / "shared_agents_repo"
        _init_repo(repo)
        (repo / ".gitignore").write_text("AGENTS.md\n", encoding="utf-8")
        _git(repo, "add", ".gitignore")
        _git(repo, "commit", "-m", "ignore local AGENTS.md")

        agents_md = repo / "AGENTS.md"
        user_header = "# Team Custom Agents Guide\n- Keep API backward compatible.\n"
        agents_md.write_text(user_header, encoding="utf-8")

        # 1. Codex installs into existing ignored AGENTS.md -> appends managed block, keeps user section
        p_codex = preview_integration(repo, "codex", scope="local-files")
        r_codex = apply_integration(
            repo,
            "codex",
            scope="local-files",
            plan_digest=p_codex["plan_digest"],
            confirm_local_files=True,
        )
        codex_id = r_codex["install_id"]
        txt_after_codex = agents_md.read_text(encoding="utf-8")
        self.assertIn(user_header.strip(), txt_after_codex)
        self.assertIn("<!-- indraloom:start", txt_after_codex)
        self.assertTrue(check_skill_sync(repo)["in_sync"])

        # User appends a footer section outside Indraloom markers
        user_footer = "\n## Local Debugging Notes\nNever drop local SQLite fixtures.\n"
        agents_md.write_text(txt_after_codex + user_footer, encoding="utf-8")

        # 2. OpenCode installs on the same repo sharing AGENTS.md -> preserves BOTH user header and footer
        p_open = preview_integration(repo, "opencode", scope="local-files")
        r_open = apply_integration(
            repo,
            "opencode",
            scope="local-files",
            plan_digest=p_open["plan_digest"],
            confirm_local_files=True,
        )
        self.assertEqual(r_open["installation"]["host"], "opencode")
        txt_after_open = agents_md.read_text(encoding="utf-8")
        self.assertIn(user_header.strip(), txt_after_open)
        self.assertIn(user_footer.strip(), txt_after_open)
        self.assertTrue(check_skill_sync(repo)["in_sync"])

        # 3. Updating Codex after OpenCode wrote to shared AGENTS.md succeeds and preserves user sections
        upd_prev = update_integration(repo, codex_id)
        upd_res = update_integration(repo, codex_id, plan_digest=upd_prev["preview"]["plan_digest"])
        self.assertTrue(upd_res["applied"])
        txt_after_upd = agents_md.read_text(encoding="utf-8")
        self.assertIn(user_header.strip(), txt_after_upd)
        self.assertIn(user_footer.strip(), txt_after_upd)
        self.assertTrue(check_skill_sync(repo)["in_sync"])

        # 4. Tampering INSIDE Indraloom markers is still rejected fail-closed
        tampered = txt_after_upd.replace("Core Verification Mandate", "TAMPERED BY USER")
        agents_md.write_text(tampered, encoding="utf-8")
        upd_prev2 = update_integration(repo, codex_id)
        with self.assertRaisesRegex(IntegrationError, "managed block was edited by user"):
            update_integration(repo, codex_id, plan_digest=upd_prev2["preview"]["plan_digest"])


class VerificationPlanTests(unittest.TestCase):
    def test_method_catalog_covers_all_required_methods_and_custom_extensions(self) -> None:
        expected = {
            "unit",
            "integration",
            "regression",
            "boundary",
            "negative",
            "property",
            "stateful",
            "metamorphic",
            "differential",
            "concurrency",
            "bounded_stress",
            "fault_injection",
            "retry",
            "crash_recovery",
            "access_matrix",
            "mutation",
            "calibration",
            "negative_control",
            "browser_e2e",
            "journey",
            "visual",
            "accessibility",
            "tlc",
            "z3",
            "lean",
            "spec_review",
            "code_review",
            "adversarial_review",
        }
        self.assertTrue(expected.issubset(set(METHOD_CATALOG.keys())))

        plan = _valid_plan()
        plan["custom_methods"] = {
            "chaos_packet_loss": {
                "oracle": "No duplicate settlement under 15% packet drop",
                "artifact_kind": "chaos_trace_json",
                "exit_criteria": "0 duplicate writes across 50 injected network partitions",
            }
        }
        plan["entries"][0]["supplemental_methods"].extend(["chaos_packet_loss", "custom:hardware_in_loop"])
        res = validate_verification_plan(plan, mandatory_obligations=["OBL-LOGIC-CORE", "OBL-TLC-MODEL"])
        self.assertTrue(res["valid"], res["errors"])
        self.assertIsNotNone(res["plan_digest"])
        self.assertIn("chaos_packet_loss", res["covered_methods"])
        self.assertIn("custom:hardware_in_loop", res["covered_methods"])

    def test_rejects_forbidden_na_excuses_and_dropped_mandatory_obligations(self) -> None:
        for excuse in (
            "Missing tool in local environment right now.",
            "Out of time before release deadline.",
            "Agent doesn't know how to write TLA+ specs.",
            "Chưa cài tool nên tạm bỏ qua.",
        ):
            plan = _valid_plan()
            plan["not_applicable"] = [{"method": "mutation", "rationale": excuse}]
            res = validate_verification_plan(plan)
            self.assertFalse(res["valid"], f"Should reject N/A excuse: {excuse}")
            self.assertTrue(any("not_valid_na" in e for e in res["errors"]), res["errors"])

        # Marking a mandatory obligation as N/A is forbidden
        plan_na_mand = _valid_plan()
        plan_na_mand["not_applicable"] = [
            {"method": "tlc", "rationale": "Single-node service with deterministic sequential execution."}
        ]
        res_na = validate_verification_plan(plan_na_mand, mandatory_obligations=["tlc"])
        self.assertFalse(res_na["valid"])
        self.assertTrue(
            any("cannot mark mandatory obligation" in e for e in res_na["errors"]), res_na["errors"]
        )

        # Dropping a mandatory obligation silently is forbidden
        plan_drop = _valid_plan()
        res_drop = validate_verification_plan(plan_drop, mandatory_obligations=["OBL-UI-JOURNEY"])
        self.assertFalse(res_drop["valid"])
        self.assertIn("mandatory_obligation_dropped:OBL-UI-JOURNEY", res_drop["errors"])

    def test_rejects_missing_plan_fields_and_weak_oracle(self) -> None:
        plan = _valid_plan()
        plan["entries"][0]["independent_oracle"] = "same function"
        plan["entries"][0]["negative_controls"] = []
        del plan["entries"][0]["tool_spec"]["seed"]
        del plan["entries"][0]["tool_spec"]["bounds"]
        res = validate_verification_plan(plan)
        self.assertFalse(res["valid"])
        self.assertTrue(any("independent_oracle" in e for e in res["errors"]))
        self.assertTrue(any("negative_controls" in e for e in res["errors"]))
        self.assertTrue(any("seed" in e and "bounds" in e for e in res["errors"]))


class ProvenanceAndObligationsTests(unittest.TestCase):
    def test_all_guidance_examples_are_loadable_checks(self) -> None:
        import tomllib

        from indraloom.config import validate_check

        for stack in STACK_ADAPTER_MATRIX:
            for method in METHOD_CATALOG:
                guidance = format_evidence_mismatch_guidance("OBL-1", method, "missing", stack=stack)
                check = tomllib.loads(guidance["config_snippet"])["checks"][0]
                with self.subTest(stack=stack, method=method):
                    validate_check(check["id"], check)
                    self.assertNotIn("indraloom", check.get("argv", []))

    def test_multistack_integration_schemas_declared_honestly(self) -> None:
        self.assertEqual(get_stack_integration_schema("python")["verification_level"], "end_to_end")
        self.assertEqual(get_stack_integration_schema("typescript")["verification_level"], "end_to_end")
        for stack in ("java", "rust", "go"):
            schema = get_stack_integration_schema(stack)
            self.assertEqual(schema["verification_level"], "verified_integration")
            self.assertIn("tools", schema)
        self.assertEqual(set(STACK_ADAPTER_MATRIX.keys()), {"python", "typescript", "java", "rust", "go"})

    def test_rejects_command_filename_junit_and_build_for_strong_methods(self) -> None:
        for method in ("property", "mutation", "browser_e2e", "journey", "code_review"):
            for kind, extra in (
                ("command", {"argv": ["npx", "vitest", "run", "tests/property.test.ts"]}),
                ("junit", {"argv": ["pytest", "tests/property.test.py"]}),
                ("build", {}),
            ):
                ev = {
                    "id": f"fake-{method}-{kind}",
                    "kind": kind,
                    "status": "pass",
                    "count": 5,
                    "details": extra,
                }
                res = validate_runner_provenance(method, ev)
                self.assertFalse(res["valid"], f"Should reject {kind} for {method}")
                self.assertTrue(
                    res["reason_code"].startswith("method_evidence_mismatch:"),
                    res,
                )

    def test_validates_runner_provenance_and_rejects_stale_zero_skipped(self) -> None:
        good = {
            "id": "prop-real",
            "kind": "property",
            "status": "pass",
            "count": 120,
            "details": {"provenance": _valid_provenance("hypothesis")},
        }
        res_ok = validate_runner_provenance(
            "property", good, expected_subject=SUBJ_SHA, expected_policy=POL_SHA, require_full_provenance=True
        )
        self.assertTrue(res_ok["valid"], res_ok)
        self.assertEqual(res_ok["provenance_level"], "verified_runner")

        # Stale subject digest rejected
        stale = {
            "id": "prop-stale",
            "kind": "property",
            "status": "pass",
            "count": 120,
            "details": {"provenance": _valid_provenance("hypothesis", subject_digest="0" * 64)},
        }
        res_stale = validate_runner_provenance("property", stale, expected_subject=SUBJ_SHA)
        self.assertFalse(res_stale["valid"])
        self.assertIn("method_evidence_mismatch:stale_subject_digest", res_stale["reasons"])

        # 0 executed / all skipped rejected
        all_skip = {
            "id": "prop-skip",
            "kind": "property",
            "status": "pass",
            "count": 10,
            "details": {
                "provenance": _valid_provenance(
                    "hypothesis", executed_cases=0, skipped_cases=10, total_cases=10
                )
            },
        }
        res_skip = validate_runner_provenance("property", all_skip)
        self.assertFalse(res_skip["valid"])
        self.assertIn("method_evidence_mismatch:zero_executed_cases", res_skip["reasons"])

    def test_mutation_concurrency_and_browser_journey_provenance_rules(self) -> None:
        # Mutation: valid vs infra crash vs missing baseline
        mut_ok = {
            "id": "mut-1",
            "kind": "python_mutation",
            "status": "pass",
            "count": 10,
            "details": {
                "provenance": _valid_provenance(
                    "python_mutation", baseline_passed=True, killed=8, surviving=2
                )
            },
        }
        self.assertTrue(validate_runner_provenance("mutation", mut_ok)["valid"])

        mut_crash = {
            "id": "mut-crash",
            "kind": "python_mutation",
            "status": "pass",
            "count": 10,
            "details": {
                "error_type": "SyntaxError",
                "provenance": _valid_provenance(
                    "python_mutation", baseline_passed=True, killed=1, surviving=0
                ),
            },
        }
        res_mc = validate_runner_provenance("mutation", mut_crash)
        self.assertFalse(res_mc["valid"])
        self.assertTrue(any("mutation_infra_crash_not_kill" in r for r in res_mc["reasons"]))

        # Concurrency: valid vs sync Promise.all wrapper
        conc_ok = {
            "id": "conc-1",
            "kind": "fault",
            "status": "pass",
            "count": 20,
            "details": {"provenance": _valid_provenance("go-test-race", workers=4, real_contention=True)},
        }
        self.assertTrue(validate_runner_provenance("concurrency", conc_ok)["valid"])

        conc_fake = {
            "id": "conc-fake",
            "kind": "fault",
            "status": "pass",
            "count": 20,
            "details": {
                "sync_promise_all_wrapper": True,
                "workers": 1,
                "real_contention": False,
            },
        }
        res_cf = validate_runner_provenance("concurrency", conc_fake)
        self.assertFalse(res_cf["valid"])
        self.assertIn("method_evidence_mismatch:concurrency_sync_promise_all_rejected", res_cf["reasons"])
        self.assertIn("method_evidence_mismatch:concurrency_requires_multiple_workers", res_cf["reasons"])

        # Browser journey: valid vs GET-only / static DOM
        br_ok = {
            "id": "br-1",
            "kind": "journey",
            "status": "pass",
            "count": 3,
            "details": {
                "provenance": _valid_provenance(
                    "playwright",
                    interactions=5,
                    effect_assertions=4,
                    actions=["click:#buy", "fill:#qty", "click:#confirm"],
                    assertions=["balance_updated", "order_created"],
                )
            },
        }
        self.assertTrue(validate_runner_provenance("journey", br_ok)["valid"])

        br_fake = {
            "id": "br-fake",
            "kind": "journey",
            "status": "pass",
            "count": 1,
            "details": {"get_only": True, "interactions": 0, "effect_assertions": 0},
        }
        res_bf = validate_runner_provenance("journey", br_fake)
        self.assertFalse(res_bf["valid"])
        self.assertIn("method_evidence_mismatch:browser_get_or_static_dom_rejected", res_bf["reasons"])
        self.assertIn("method_evidence_mismatch:browser_missing_ui_interactions", res_bf["reasons"])

    def test_obligations_wiring_rejects_bad_provenance_and_attaches_actionable_guidance(self) -> None:
        plan_digest = "a" * 64
        assurance_cfg = {
            "mode": "enforce",
            "stack": "typescript",
            "invariants": ["INV-1"],
            "obligations": [
                {
                    "id": "OBL-UI-JOURNEY",
                    "invariant_id": "INV-1",
                    "method": "journey",
                    "checks": ["ui-check"],
                    "witnesses": [],
                    "negative_controls": [],
                    "min_count": 1,
                    "critical": True,
                }
            ],
        }
        # Fake GET-only journey evidence MUST be rejected fail-closed with actionable mismatch_guidance
        ev_by_id = {
            "ui-check": {
                "id": "ui-check",
                "kind": "journey",
                "plan": plan_digest,
                "status": "pass",
                "count": 1,
                "details": {"get_only": True, "interactions": 0, "effect_assertions": 0},
            }
        }
        report = evaluate_obligations(assurance_cfg, ev_by_id, plan_digest=plan_digest)
        self.assertEqual(report["status"], "inconclusive")
        self.assertIn("OBL-UI-JOURNEY", report["unmet_obligations"])
        row = report["obligations"][0]
        self.assertIn("mismatch_guidance", row)
        g = row["mismatch_guidance"][0]
        self.assertEqual(g["obligation_id"], "OBL-UI-JOURNEY")
        self.assertEqual(g["stack"], "typescript")
        self.assertIn("playwright", g["install_command"])
        self.assertIn("[[checks]]", g["config_snippet"])
        self.assertTrue(g["compatible_adapters"])
        self.assertTrue(g["evidence_path"])
        self.assertTrue(g["exit_criteria"])

        # Direct helper smoke check
        direct_g = format_evidence_mismatch_guidance(
            "OBL-LOGIC-CORE", "mutation", "command_rejected", stack="typescript"
        )
        self.assertIn("stryker", direct_g["install_command"])
        self.assertIn("[[checks]]", direct_g["config_snippet"])


if __name__ == "__main__":
    unittest.main()
