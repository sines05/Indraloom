"""Unit and integration tests for v2.4 W03 adaptive planner, batching, custom methods, and late invariants."""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from indraloom.checkpoints import (
    load_discovered_invariants,
    register_discovered_invariant,
    submit_checkpoint,
    submit_checkpoints_batch,
)
from indraloom.cli import main as cli_main
from indraloom.completion import evaluate_completion
from indraloom.handoff import task_handoff
from indraloom.mcp import _reply as mcp_reply
from indraloom.tasks import load_task, start_task
from indraloom.verification_plan import (
    diff_verification_plans,
    evaluate_custom_method_recognition,
    validate_verification_plan,
)


def _norm_plan_entry(inv_id: str, *, method: str = "property", disp: str = "required") -> dict:
    return {
        "requirement_id": f"REQ-{inv_id}",
        "invariant_id": inv_id,
        "risk": "high",
        "obligation_ids": [f"OBL-{inv_id}"],
        "method": method,
        "required_methods": [method],
        "claim": f"{inv_id} holds for all operations",
        "assumptions": ["inputs normalized"],
        "disposition": disp,
        "independent_oracle": f"independent check for {inv_id}",
        "tool_spec": {
            "tool": method,
            "fixture": "repo ledger fixture",
            "data": "deterministic cases",
            "seed": 7,
        },
        "positive_controls": ["valid sequence passes"],
        "negative_controls": ["violating sequence fails"],
        "scope": "repo ledger",
        "uncovered_limits": ["network partitions out of scope"],
        "artifact_kind": "property",
        "exit_criteria": "all generated cases pass with 0 violations",
    }


def _complete_custom_meta(
    verifier: str = "checks/ledger_verifier.py",
    *,
    observables: list[str] | None = None,
) -> dict:
    return {
        "claim": "State transition balance conservation holds",
        "assumptions": ["single writer transaction lock"],
        "observables": observables or ["post_state_conservation", "counterexample_minimization"],
        "independent_checker": verifier,
        "positive_controls": ["balanced credit+debit sequence"],
        "negative_controls": ["over-debit mutated sequence rejected"],
        "scope": "core/ledger.py",
        "uncovered_limits": ["external payment webhook lag"],
        "artifact_kind": "custom_ledger_proof",
        "exit_criteria": "0 violated transitions across corpus",
    }


class W03AdaptivePlannerTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="indraloom-v24-w03-")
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

    def _git_repo(self, name: str = "repo", *, v2_config: bool = True) -> Path:
        repo = self.base / name
        repo.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "init", str(repo)], check=True, capture_output=True)
        subprocess.run(
            ["git", "config", "user.email", "t@example.com"], cwd=repo, check=True, capture_output=True
        )
        subprocess.run(["git", "config", "user.name", "Tester"], cwd=repo, check=True, capture_output=True)
        (repo / "app.py").write_text("def step(x: int) -> int:\n    return max(0, x)\n", encoding="utf-8")
        (repo / "test_app.py").write_text(
            "import unittest\nfrom app import step\n\n"
            "class T(unittest.TestCase):\n"
            "    def test_step(self):\n"
            "        self.assertEqual(step(2), 2)\n",
            encoding="utf-8",
        )
        if v2_config:
            (repo / "assurance.json").write_text(
                json.dumps(
                    {
                        "schema": "indraloom.assurance.manifest/v2",
                        "invariants": ["INV-CORE-1"],
                        "obligations": [
                            {
                                "id": "OBL-LOGIC-CORE",
                                "invariant_id": "INV-CORE-1",
                                "method": "verify",
                                "checks": ["unit"],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            (repo / "indraloom.toml").write_text(
                'version = 2\n\n[assurance]\nmode = "enforce"\nmanifest = "assurance.json"\n\n'
                '[[checks]]\nid = "unit"\nkind = "command"\nargv = ["python", "-m", "unittest", "test_app.py"]\n',
                encoding="utf-8",
            )
        subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)
        return repo

    def test_a01_guidance_level_parity_sizing_cursor_and_zero_invalidation(self) -> None:
        repo = self._git_repo("a01-repo", v2_config=False)
        started = start_task(repo, intent="build billing ledger endpoint with transfer limits")
        tid = started["task_id"]

        before_task = load_task(repo, tid)
        n_pkt = task_handoff(repo, tid, level="native")
        a_pkt = task_handoff(repo, tid, level="assisted")
        g_pkt = task_handoff(repo, tid, level="guided")
        after_task = load_task(repo, tid)

        # Zero false invalidation on level switching
        self.assertEqual(before_task["revision"], after_task["revision"])
        self.assertEqual(before_task["stage_states"], after_task["stage_states"])
        self.assertEqual(before_task.get("stale_checkpoints", []), after_task.get("stale_checkpoints", []))

        # Strict semantic parity across levels
        semantic_keys = (
            "verdict",
            "ready",
            "blocked",
            "authority",
            "obligation_ids",
            "gates",
            "reason_codes",
            "missing_evidence",
            "open_questions",
            "next_command",
        )
        for k in semantic_keys:
            self.assertEqual(n_pkt[k], a_pkt[k], f"Mismatch on semantic key {k} (native vs assisted)")
            self.assertEqual(a_pkt[k], g_pkt[k], f"Mismatch on semantic key {k} (assisted vs guided)")

        n_bytes = len(json.dumps(n_pkt, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
        a_bytes = len(json.dumps(a_pkt, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
        g_bytes = len(json.dumps(g_pkt, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
        self.assertLess(n_bytes, a_bytes)
        self.assertLessEqual(a_bytes, g_bytes)
        self.assertEqual(n_pkt["level"], "native")
        self.assertEqual(a_pkt["level"], "assisted")
        self.assertEqual(g_pkt["level"], "guided")

        # Cursor pagination via CLI and MCP under bounded budget
        rc1, p1 = self._cli(repo, "task", "next", tid, "--level", "guided", "--budget", "2000", "--page", "1")
        self.assertEqual(rc1, 0, p1)
        self.assertGreater(p1["total_pages"], 1)
        self.assertTrue(p1["next_cursor"])

        rc2, p2 = self._cli(
            repo, "task", "next", tid, "--level", "guided", "--budget", "2000", "--cursor", p1["next_cursor"]
        )
        self.assertEqual(rc2, 0, p2)
        self.assertEqual(p2["page"], 2)

        # Invalid/tampered cursor fails explicitly
        rc_bad, p_bad = self._cli(repo, "task", "next", tid, "--cursor", "v1:deadbeefdead:2")
        self.assertNotEqual(rc_bad, 0)
        self.assertIn("cursor", str(p_bad.get("error", "")).lower())

        # MCP task_next supports cursor and parity
        m_res = mcp_reply(
            repo,
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {"name": "task_next", "arguments": {"task_id": tid, "level": "native"}},
            },
        )
        self.assertIsNotNone(m_res)
        m_pkt = json.loads(m_res["result"]["content"][0]["text"])
        self.assertEqual(m_pkt["verdict"], n_pkt["verdict"])
        self.assertEqual(m_pkt["next_command"], n_pkt["next_command"])

    def test_a03_atomic_batch_checkpoint_cli_and_rollback(self) -> None:
        repo = self._git_repo("a03-repo", v2_config=False)
        started = start_task(repo, intent="add pure formatting utility")
        tid = started["task_id"]
        t_before = load_task(repo, tid)
        ready = t_before["route"]["stages"]
        first_stage = ready[0]["id"]
        second_stage = next(
            (s["id"] for s in ready[1:] if s.get("needs") == [first_stage] or not s.get("needs")),
            ready[1]["id"],
        )

        art1 = "Problem: add pure utility to format currency strings consistently.\nScope: app.py only.\n"
        (repo / "stage1.md").write_text(art1, encoding="utf-8")

        # Negative atomic batch: stage 1 valid, stage 2 fails quality (empty/missing artifact) -> 0 committed
        bad_batch = [
            {"stage": first_stage, "artifact": "stage1.md"},
            {"stage": second_stage, "artifact": ""},
        ]
        res_bad = submit_checkpoints_batch(repo, tid, bad_batch, actor="agent", allow_partial=False)
        self.assertFalse(res_bad["ok"])
        self.assertEqual(res_bad["committed_count"], 0)
        self.assertEqual(res_bad["failing_stage"], second_stage)
        self.assertEqual(
            load_task(repo, tid)["stage_states"].get(first_stage, {}).get("status", "pending"), "pending"
        )

        # Valid batch via CLI --batch (first two stages if sequential/ready and non-approval)
        plan_json = json.dumps(
            {
                "schema": "indraloom.verification_plan/v1",
                "entries": [_norm_plan_entry("INV-FMT-1")],
            }
        )
        (repo / "plan_art.json").write_text(
            "# Architecture & Verification Plan\n\nTarget: pure currency helper.\n\n"
            f"```json\n{plan_json}\n```\n",
            encoding="utf-8",
        )
        batch_file = self.base / "good_batch.json"
        good_stages = [
            {"stage": first_stage, "artifact": "stage1.md"},
        ]
        batch_file.write_text(json.dumps(good_stages), encoding="utf-8")
        # Submit via CLI --batch JSON file
        rc_b, out_b = self._cli(
            repo,
            "workflow",
            "complete",
            ready[0]["workflow"],
            "--task-id",
            tid,
            "--batch",
            str(batch_file),
        )
        self.assertEqual(rc_b, 0, out_b)
        self.assertTrue(out_b["ok"])
        self.assertEqual(out_b["committed_count"], 1)
        self.assertEqual(load_task(repo, tid)["stage_states"][first_stage]["status"], "completed")

    def test_a04_custom_method_declaration_recognition_and_negative_controls(self) -> None:
        trust_pol = {
            "trusted_verifiers": ["checks/ledger_verifier.py"],
            "allow_inline": False,
        }
        good_meta = _complete_custom_meta()
        good_ev = {
            "id": "custom-ledger",
            "kind": "custom",
            "status": "pass",
            "artifact_ref": ".indraloom/reports/custom-ledger.json",
            "artifact_digest": "a" * 64,
            "checker": "checks/ledger_verifier.py",
            "details": {
                "independent_observer": True,
                "same_implementation": False,
                "observables": ["post_state_conservation", "counterexample_minimization"],
                "controls": {"positive": "pass", "negative": "pass"},
                "provenance": {"same_implementation": False},
            },
        }
        rec_good = evaluate_custom_method_recognition(
            "custom:ledger-verifier",
            good_meta,
            required_properties=["post_state_conservation"],
            evidence=good_ev,
            trust_policy=trust_pol,
        )
        self.assertTrue(rec_good["declared"])
        self.assertTrue(rec_good["recognized"])
        self.assertEqual(rec_good["status"], "recognized")

        # Untrusted custom verifier (matching both declared and evidence): preserves artifact, does not auto-execute
        untrusted_ev = {**good_ev, "checker": "untrusted/checker.py"}
        rec_untrusted = evaluate_custom_method_recognition(
            "custom:ledger-verifier",
            _complete_custom_meta(verifier="untrusted/checker.py"),
            required_properties=["post_state_conservation"],
            evidence=untrusted_ev,
            trust_policy=trust_pol,
        )
        self.assertFalse(rec_untrusted["recognized"])
        self.assertEqual(rec_untrusted["status"], "unsupported_evidence")
        self.assertFalse(rec_untrusted["auto_executed"])
        self.assertTrue(rec_untrusted["artifact_preserved"])
        self.assertIn("untrusted/checker.py", rec_untrusted["missing_trusted_verifier"])
        self.assertTrue(rec_untrusted["how_to_register"])

        # Spoofed/mismatched evidence.checker vs custom_meta.independent_checker must also be rejected
        rec_mismatch = evaluate_custom_method_recognition(
            "custom:ledger-verifier",
            _complete_custom_meta(verifier="untrusted/checker.py"),
            required_properties=["post_state_conservation"],
            evidence=good_ev,
            trust_policy=trust_pol,
        )
        self.assertFalse(rec_mismatch["recognized"])
        self.assertEqual(rec_mismatch["status"], "unsupported_evidence")
        self.assertIn("checker_mismatch", rec_mismatch["reasons"])

        # Self-judged / missing required observable rejected
        bad_self_ev = {
            **good_ev,
            "details": {**good_ev["details"], "same_implementation": True},
        }
        rec_self = evaluate_custom_method_recognition(
            "custom:ledger-verifier",
            good_meta,
            required_properties=["post_state_conservation"],
            evidence=bad_self_ev,
            trust_policy=trust_pol,
        )
        self.assertFalse(rec_self["recognized"])

        rec_miss_obs = evaluate_custom_method_recognition(
            "custom:ledger-verifier",
            good_meta,
            required_properties=["crash_recovery_replay"],
            evidence=good_ev,
            trust_policy=trust_pol,
        )
        self.assertFalse(rec_miss_obs["recognized"])
        self.assertIn("crash_recovery_replay", rec_miss_obs["missing_observations"])

        # Undeclared custom:* method in verification plan fails closed
        bad_plan = {
            "schema": "indraloom.verification_plan/v1",
            "entries": [_norm_plan_entry("INV-UNDECL", method="custom:ghost")],
        }
        val_bad = validate_verification_plan(bad_plan)
        self.assertFalse(val_bad["valid"])
        self.assertTrue(any("undeclared" in err or "custom" in err for err in val_bad["errors"]))

    def test_a05_late_invariant_discovery_selective_invalidation_and_anti_erasure(self) -> None:
        repo = self._git_repo("a05-repo", v2_config=True)
        started = start_task(repo, intent="implement idempotent ledger retry handler")
        tid = started["task_id"]
        task_init = load_task(repo, tid)
        stages = task_init["route"]["stages"]
        first_sid = stages[0]["id"]

        (repo / "discover.md").write_text(
            "## Problem & Scope\nImplement idempotent ledger retry handler with exact conservation.\n\n"
            "## Sources & Criteria\nChecked `app.py` and `assurance.json`; must preserve debit idempotency.\n",
            encoding="utf-8",
        )
        cp1 = submit_checkpoint(
            repo,
            tid,
            stage=first_sid,
            workflow_name=stages[0]["workflow"],
            artifact="discover.md",
            actor="agent",
        )
        self.assertEqual(cp1["checkpoint"]["verdict"], "pass", cp1)

        # Register a late discovered invariant -> earlier discover stage MUST stay valid; verify/reverification flagged
        reg = register_discovered_invariant(
            repo,
            tid,
            {
                "id": "INV-LATE-NO-DUP-APPLY",
                "claim": "Repeated retry with identical key applies debit at most once",
                "obligation_ids": ["OBL-LOGIC-CORE"],
            },
            reason="discovered during edge-case trace inspection",
        )
        self.assertTrue(reg["requires_reverification"])
        disc_state = load_discovered_invariants(repo, tid)
        self.assertIsNotNone(disc_state)
        self.assertTrue(disc_state["pending_reverification"])
        task_after = load_task(repo, tid)
        self.assertEqual(task_after["stage_states"][first_sid]["status"], "completed")

        # Anti-claim-erasure in diff_verification_plans
        old_plan = {
            "schema": "indraloom.verification_plan/v1",
            "entries": [_norm_plan_entry("INV-FAILED-1")],
        }
        drop_plan = {"schema": "indraloom.verification_plan/v1", "entries": []}
        diff_drop = diff_verification_plans(old_plan, drop_plan, failed_claims=["INV-FAILED-1"])
        self.assertFalse(diff_drop["allowed"])
        self.assertIn("INV-FAILED-1", diff_drop["erased_failed_claims"])

        downgrade_plan = {
            "schema": "indraloom.verification_plan/v1",
            "entries": [_norm_plan_entry("INV-FAILED-1", disp="not_applicable")],
        }
        diff_down = diff_verification_plans(old_plan, downgrade_plan, failed_claims=["INV-FAILED-1"])
        self.assertFalse(diff_down["allowed"])

        # Completion blocked while pending reverification
        comp = evaluate_completion(repo, tid)
        self.assertNotEqual(comp["completion"], "granted")

    def test_auto_escalation_and_cli_mcp_guidance_wiring(self) -> None:
        repo = self._git_repo("guide-repo", v2_config=True)
        # Break app.py so verify fails
        (repo / "app.py").write_text("def step(x: int) -> int:\n    return -1\n", encoding="utf-8")
        started = start_task(repo, intent="update step clamping")
        tid = started["task_id"]

        rc_v, out_v = self._cli(repo, "verify", "--task-id", tid)
        self.assertEqual(rc_v, 1)
        self.assertIn("guidance", out_v)
        self.assertEqual(out_v["guidance"]["level"], "guided")
        self.assertTrue(out_v["guidance"]["auto_escalated"])

        # Explicit --level native MUST NOT auto-escalate
        rc_n, out_n = self._cli(repo, "task", "next", tid, "--level", "native")
        self.assertEqual(rc_n, 0)
        self.assertEqual(out_n["level"], "native")

        # task status attaches guidance when incomplete
        rc_s, out_s = self._cli(repo, "task", "status", tid)
        self.assertEqual(rc_s, 0)
        self.assertIn("guidance", out_s)

        # MCP obligations and explain attach guidance on failing repo
        ob_res = mcp_reply(
            repo,
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {"name": "obligations", "arguments": {}},
            },
        )
        ob_pkt = json.loads(ob_res["result"]["content"][0]["text"])
        self.assertIn("guidance", ob_pkt)

        ex_res = mcp_reply(
            repo,
            {
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {"name": "explain", "arguments": {"id": "unit"}},
            },
        )
        ex_pkt = json.loads(ex_res["result"]["content"][0]["text"])
        self.assertIn("guidance", ex_pkt)


if __name__ == "__main__":
    unittest.main()
