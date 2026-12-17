"""Section 6 adaptive acceptance (A01-A08), 6.3 offline 3-profile simulation, renamed-domain smoke, and 2 demos."""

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

from indraloom.checkpoints import (
    load_discovered_invariants,
    register_discovered_invariant,
    sign_review_approval,
    submit_checkpoint,
    submit_checkpoints_batch,
)
from indraloom.cli import main as cli_main
from indraloom.completion import finish_task
from indraloom.decisions import delegation_covering, raise_question
from indraloom.handoff import resolve_next_guidance, task_handoff
from indraloom.storage import ExternalArtifactStore
from indraloom.tasks import load_task, reclassify_task_session, start_task


class AdaptiveA01ToA08AndHarnessTests(unittest.TestCase):
    def setUp(self) -> None:
        from unittest.mock import patch

        self.enterContext(patch.dict(os.environ))
        os.environ.pop("CI", None)
        os.environ.pop("INDRALOOM_APPROVAL_MODE", None)
        tmp = tempfile.TemporaryDirectory(prefix="indraloom-v24-a01a08-")
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.prev_home = os.environ.get("INDRALOOM_HOME")
        self.prev_user_home = os.environ.get("HOME")
        self.prev_review_key = os.environ.get("INDRALOOM_REVIEW_SIGNING_KEY")
        os.environ["INDRALOOM_HOME"] = str(self.base / "indraloom-home")
        os.environ["HOME"] = str(self.base / "user-home")
        os.environ["INDRALOOM_REVIEW_SIGNING_KEY"] = "test-v24-review-key"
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
        if self.prev_review_key is None:
            os.environ.pop("INDRALOOM_REVIEW_SIGNING_KEY", None)
        else:
            os.environ["INDRALOOM_REVIEW_SIGNING_KEY"] = self.prev_review_key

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

    def _make_project(self, name: str, *, py_module: str = "service.py", buggy: bool = False) -> Path:
        repo = self.base / name
        repo.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "init", str(repo)], check=True, capture_output=True)
        subprocess.run(
            ["git", "config", "user.email", "t@example.com"], cwd=repo, check=True, capture_output=True
        )
        subprocess.run(["git", "config", "user.name", "Tester"], cwd=repo, check=True, capture_output=True)
        (repo / "README.md").write_text("# Component\n", encoding="utf-8")
        (repo / py_module).write_text(
            f"def allocate(cap: int, req: int) -> int:\n"
            f"    if req <= 0 or req > cap:\n        raise ValueError('bad')\n"
            f"    return {'cap + req' if buggy else 'cap - req'}\n",
            encoding="utf-8",
        )
        (repo / "test_service.py").write_text(
            f"import unittest\nfrom {py_module[:-3]} import allocate\n"
            "class T(unittest.TestCase):\n"
            "    def test_alloc(self):\n"
            "        self.assertEqual(allocate(10, 4), 6)\n"
            "        with self.assertRaises(ValueError):\n            allocate(10, 11)\n",
            encoding="utf-8",
        )
        (repo / "assurance.json").write_text(
            json.dumps(
                {
                    "schema": "indraloom.assurance.manifest/v2",
                    "invariants": ["INV-ALLOC-1"],
                    "obligations": [
                        {
                            "id": "OBL-LOGIC-CORE",
                            "invariant_id": "INV-ALLOC-1",
                            "method": "verify",
                            "checks": ["unit"],
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        (repo / "indraloom.toml").write_text(
            'version = 2\n\n[assurance]\nmode = "observe"\nmanifest = "assurance.json"\n\n'
            f'[[checks]]\nid = "unit"\nkind = "command"\nargv = [{json.dumps(sys.executable)}, "-m", "unittest", "test_service.py"]\n',
            encoding="utf-8",
        )
        subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)
        return repo

    def _complete_task_flow(
        self,
        repo: Path,
        *,
        profile: str,
        submit_mode: str,
        intent: str,
        py_module: str = "service.py",
        include_failure_recovery: bool = False,
    ) -> dict:
        level_map = {"guided_weak": "guided", "assisted_mid": "assisted", "native_strong": "native"}
        req_level = level_map[profile]
        started = start_task(repo, intent=intent)
        tid = started["task_id"]

        handoff_calls = 0
        handoff_bytes = 0

        def _poll_next(explicit: str | None) -> dict:
            nonlocal handoff_calls, handoff_bytes
            pkt = task_handoff(repo, tid, level=explicit)
            handoff_calls += 1
            handoff_bytes += len(json.dumps(pkt, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
            return pkt

        # Optionally simulate weak agent hitting a failing verify -> auto-escalation -> fix
        if include_failure_recovery:
            (repo / "service.py").write_text(
                "def allocate(cap: int, req: int) -> int:\n    return cap + req\n", encoding="utf-8"
            )
            rc_fail, out_fail = self._cli(repo, "verify", "--task", intent, "--task-id", tid)
            self.assertEqual(rc_fail, 1)
            auto_pkt = resolve_next_guidance(repo, task_id=tid, level=None)
            self.assertEqual(auto_pkt["level"], "guided")
            self.assertTrue(auto_pkt["auto_escalated"])
            # Repair using guidance
            (repo / py_module).write_text(
                "def allocate(cap: int, req: int) -> int:\n"
                "    if req <= 0 or req > cap:\n        raise ValueError('bad')\n"
                "    return cap - req\n",
                encoding="utf-8",
            )
        else:
            # Make a clean, real product-code edit after start_task so baseline_inputs diff detects it.
            src_path = repo / py_module
            orig = src_path.read_text(encoding="utf-8")
            src_path.write_text(orig + "\n# Verified non-negative allocation invariant.\n", encoding="utf-8")

        # Grant conversational delegation for any approval-gated stage except release
        task_snap = load_task(repo, tid)
        approval_stages = [
            st["id"]
            for st in task_snap["route"]["stages"]
            if st.get("approval") and st.get("step") != "release"
        ]
        if approval_stages:
            self._cli(
                repo,
                "task",
                "delegate",
                tid,
                "--statement",
                "You may approve planning/scope stages",
                "--scope",
                "stages",
                "--stages",
                ",".join(approval_stages),
                "--source",
                "user_reply",
            )

        store = ExternalArtifactStore(repo)

        def _store_stage_artifact(st: dict, fname: str) -> str:
            sid = st["id"]
            if st.get("capability") == "architecture.decision" or st.get("step") == "plan":
                task_cur = load_task(repo, tid)
                req_ev_ids = sorted(
                    set(task_cur.get("route", {}).get("required_evidence") or []) | {"OBL-LOGIC-CORE"}
                )
                plan_json = json.dumps(
                    {
                        "schema": "indraloom.verification_plan/v1",
                        "stage": "pre_code",
                        "entries": [
                            {
                                "requirement_id": "REQ-ALLOC-1",
                                "invariant_id": "INV-ALLOC-1",
                                "risk": "medium",
                                "required_methods": ["unit"],
                                "supplemental_methods": [],
                                "independent_oracle": "test_service.py validates allocate outputs",
                                "tool_spec": {
                                    "tool": "unittest",
                                    "fixture": "isolated",
                                    "data": "integers",
                                    "bounds": [0, 100],
                                },
                                "positive_controls": ["allocate(10, 4) == 6"],
                                "negative_controls": ["allocate(10, 11) raises ValueError"],
                                "artifact_kind": "unit_report",
                                "exit_criteria": "all unit tests pass",
                                "obligation_ids": req_ev_ids,
                            }
                        ],
                    },
                    indent=2,
                )
                content = (
                    f"## Scope & Criteria\nPlan for {sid}.\n\n"
                    f"## Alternatives and tradeoffs\n- Option A (chosen): pure helper subtraction.\n- Option B (rejected): mutable global state.\n\n"
                    f"## Assumptions and constraints\n- Integer inputs only.\n\n"
                    f"## Invariants and failure modes\n- INV-ALLOC-1: cap - req >= 0 when 0 < req <= cap.\n\n"
                    f"## Verification Plan\n```json\n{plan_json}\n```\n\n"
                    f"## Rollback plan\nRevert commit safely.\n"
                )
            elif st.get("step") in ("review",) or st.get("capability") == "review.diff":
                content = json.dumps(
                    {
                        "stage": sid,
                        "summary": f"Independent check for {sid}",
                        "no_defects": True,
                        "findings": [],
                    }
                )
            elif st.get("step") == "implement" or st.get("capability") == "code.change":
                content = json.dumps(
                    {
                        "stage": sid,
                        "summary": f"Implemented change for {sid} in {py_module}",
                        "modified_files": [py_module],
                        "requirement_test_map": {"REQ-ALLOC-1": ["test_service.py"]},
                    }
                )
            else:
                content = (
                    f"## Scope & Criteria\nCompleted {sid} safely.\n\n## Sources\nInspected {py_module}.\n"
                )
            return store.put(task_id=tid, kind="checkpoint_brief", name=fname, data=content)["ref"]

        # Complete all required non-verify stages in either incremental or batched order
        first_pkt = _poll_next(req_level)
        if submit_mode == "batch":
            # First run verify so verification report_ref exists and route/context_digest is settled
            rc_v, out_v = self._cli(repo, "verify", "--task", intent, "--task-id", tid)
            self.assertEqual(rc_v, 0, out_v)
            rep_ref = out_v["report_ref"]
            task_now = reclassify_task_session(repo, tid)
            batch_app_stages = [
                st["id"]
                for st in task_now["route"]["stages"]
                if st.get("required") and st.get("approval") and st.get("step") != "release"
            ]
            if batch_app_stages:
                self._cli(
                    repo,
                    "task",
                    "delegate",
                    tid,
                    "--statement",
                    "You may approve planning/scope stages",
                    "--scope",
                    "stages",
                    "--stages",
                    ",".join(batch_app_stages),
                    "--source",
                    "user_reply",
                )
            batch_items = []
            task_now = load_task(repo, tid)
            for st in task_now["route"]["stages"]:
                if not st.get("required"):
                    continue
                sid = st["id"]
                if st.get("verified") or st.get("capability") == "verification.evidence":
                    batch_items.append({"stage": sid, "artifact": rep_ref, "approve": False})
                    continue
                art_ref = _store_stage_artifact(st, f"art_{sid.replace(':', '_')}.md")
                item: dict = {"stage": sid, "artifact": art_ref, "approve": bool(st.get("approval"))}
                if st.get("step") in ("review",) or st.get("capability") == "review.diff":
                    item["review_identity"] = sign_review_approval(
                        repo,
                        tid,
                        stage=sid,
                        artifact=art_ref,
                        reviewer="qa-reviewer",
                        authority="maintainer",
                        decision="approve",
                        findings=[],
                        workflow_name=st["workflow"],
                    )
                batch_items.append(item)
            if batch_items:
                res_b = submit_checkpoints_batch(repo, tid, batch_items, actor="agent")
                self.assertTrue(res_b["ok"], res_b)
        else:
            # Incremental stage-by-stage loop
            for _ in range(15):
                pkt = _poll_next(req_level)
                nid = pkt.get("next_stage")
                if not nid:
                    break
                st = next(s for s in load_task(repo, tid)["route"]["stages"] if s["id"] == nid)
                if not st.get("required"):
                    break
                if st.get("verified") or st.get("capability") == "verification.evidence":
                    rc_v, out_v = self._cli(repo, "verify", "--task", intent, "--task-id", tid)
                    self.assertEqual(rc_v, 0, out_v)
                    ref = out_v["report_ref"]
                    submit_checkpoint(repo, tid, stage=nid, workflow_name=st["workflow"], artifact=ref)
                else:
                    tk_chk = load_task(repo, tid)
                    exp_subj = tk_chk.get("context_digest") or tk_chk.get("route", {}).get("route_digest")
                    if st.get("approval") and not delegation_covering(
                        tk_chk,
                        st,
                        expected_subject_digest=exp_subj,
                        require_verified=True,
                        allow_conversational=True,
                    ):
                        self._cli(
                            repo,
                            "task",
                            "delegate",
                            tid,
                            "--statement",
                            f"Approved newly surfaced gate {nid}",
                            "--scope",
                            "stages",
                            "--stages",
                            nid,
                            "--source",
                            "user_reply",
                        )
                    art_ref = _store_stage_artifact(st, f"inc_{nid.replace(':', '_')}.md")
                    rev_id = (
                        sign_review_approval(
                            repo,
                            tid,
                            stage=nid,
                            artifact=art_ref,
                            reviewer="qa-reviewer",
                            authority="maintainer",
                            decision="approve",
                            findings=[],
                            workflow_name=st["workflow"],
                        )
                        if (st.get("step") in ("review",) or st.get("capability") == "review.diff")
                        else None
                    )
                    submit_checkpoint(
                        repo,
                        tid,
                        stage=nid,
                        workflow_name=st["workflow"],
                        artifact=art_ref,
                        review_identity=rev_id,
                        approve=bool(st.get("approval")),
                    )

        # Ensure all verification stages closed cleanly
        task_end = load_task(repo, tid)
        pending_ver = [
            st
            for st in task_end["route"]["stages"]
            if st.get("required")
            and (st.get("verified") or st.get("capability") == "verification.evidence")
            and task_end["stage_states"].get(st["id"], {}).get("status") != "completed"
        ]
        if pending_ver:
            rc_v, out_v = self._cli(repo, "verify", "--task", intent, "--task-id", tid)
            self.assertEqual(rc_v, 0, out_v)
            for st in pending_ver:
                submit_checkpoint(
                    repo, tid, stage=st["id"], workflow_name=st["workflow"], artifact=out_v["report_ref"]
                )

        fin = finish_task(repo, tid)
        return {
            "profile": profile,
            "submit_mode": submit_mode,
            "task_id": tid,
            "first_packet_level": first_pkt["level"],
            "handoff_calls": handoff_calls,
            "handoff_bytes": handoff_bytes,
            "completion": fin["completion"],
            "technical_verdict": fin["technical_verdict"],
            "receipt": fin.get("receipt") is not None,
        }

    def test_a01_to_a08_simulation_renamed_domain_and_two_demos(self) -> None:
        # 1. Section 6.3 Offline 3-profile deterministic simulation across 2 submit orders
        sim_results: list[dict] = []
        for idx, (profile, submit_mode) in enumerate(
            [
                ("guided_weak", "incremental"),
                ("assisted_mid", "incremental"),
                ("native_strong", "batch"),
            ]
        ):
            r = self._make_project(f"sim-{idx}-{profile}")
            res = self._complete_task_flow(
                r,
                profile=profile,
                submit_mode=submit_mode,
                intent="update capacity allocator helper",
            )
            self.assertEqual(res["completion"], "granted", res)
            self.assertEqual(res["technical_verdict"], "pass", res)
            self.assertTrue(res["receipt"])
            sim_results.append(res)

        guided_sim, assisted_sim, native_sim = sim_results
        self.assertLess(native_sim["handoff_calls"], guided_sim["handoff_calls"])
        self.assertLess(native_sim["handoff_bytes"], guided_sim["handoff_bytes"])
        self.assertLessEqual(assisted_sim["handoff_bytes"], guided_sim["handoff_bytes"])

        # 2. Contrasting Demo 1: Guided Weak Agent recovers from broken code via auto-escalation
        demo_weak_repo = self._make_project("demo-weak-guided", buggy=True)
        demo_weak = self._complete_task_flow(
            demo_weak_repo,
            profile="guided_weak",
            submit_mode="incremental",
            intent="repair allocator subtraction bug",
            include_failure_recovery=True,
        )
        self.assertEqual(demo_weak["completion"], "granted", demo_weak)

        # 3. Contrasting Demo 2: Strong Native Agent + declared custom:* method + batch completion
        demo_strong_repo = self._make_project("demo-strong-native")
        import hashlib

        checker = demo_strong_repo / "checker.py"
        checker.write_text(
            "import json,sys\nr=json.load(sys.stdin)\nprint(json.dumps({'ok':r['cap']-r['used']==r['left']>=0,'observables':['non_negative_remainder']}))\n"
        )
        os.environ["INDRALOOM_TRUSTED_CHECKER_SHA256"] = hashlib.sha256(checker.read_bytes()).hexdigest()
        for name, remaining in [("positive", 6), ("negative", -3), ("artifact", 5)]:
            (demo_strong_repo / name).write_text(
                json.dumps({"cap": 10, "used": 4 if name != "artifact" else 5, "left": remaining})
            )
        cfg = demo_strong_repo / "indraloom.toml"
        cfg.write_text(
            cfg.read_text().replace(
                "[assurance]", '[assurance]\ntrust_policy = {trusted_verifiers=["checker.py"]}'
            )
            + """
[[checks]]
id="alloc-c"
kind="custom"
method="custom:alloc-conserve"
artifact="artifact"
positive="positive"
negative="negative"
[checks.declaration]
claim="Allocated capacity stays non-negative"
assumptions=["integer inputs"]
observables=["non_negative_remainder"]
independent_checker="checker.py"
positive_controls=["valid remainder"]
negative_controls=["negative remainder"]
scope="service.py"
uncovered_limits=["distributed locks"]
artifact_kind="custom_alloc_report"
exit_criteria="0 negative remainders"
"""
        )
        manifest = demo_strong_repo / "assurance.json"
        data = json.loads(manifest.read_text())
        data["obligations"].append(
            {
                "id": "O-CUSTOM",
                "invariant_id": "INV-ALLOC-1",
                "method": "custom:alloc-conserve",
                "checks": ["alloc-c"],
            }
        )
        manifest.write_text(json.dumps(data))
        subprocess.run(["git", "add", "."], cwd=demo_strong_repo, check=True)
        subprocess.run(["git", "commit", "-qm", "add independent checker"], cwd=demo_strong_repo, check=True)
        demo_strong = self._complete_task_flow(
            demo_strong_repo,
            profile="native_strong",
            submit_mode="batch",
            intent="optimize capacity allocator fast path",
        )
        self.assertEqual(demo_strong["completion"], "granted", demo_strong)
        _, report = self._cli(demo_strong_repo, "verify")
        row = next(x for x in report["decision"]["assurance"]["obligations"] if x["id"] == "O-CUSTOM")
        self.assertEqual(row["status"], "pass", row)
        (demo_strong_repo / "artifact").write_text(json.dumps({"cap": 10, "used": 5, "left": -1}))
        code, report = self._cli(demo_strong_repo, "verify")
        self.assertEqual(code, 1, report)
        self.assertIn("alloc-c", report["decision"]["failed"])

        omitted = self._make_project("omitted")
        rejected = self._complete_task_flow(
            omitted,
            profile="native_strong",
            submit_mode="batch",
            intent="Update allocator helper. It must also implement export_csv() exporting all records as CSV.",
        )
        self.assertEqual(rejected["completion"], "blocked")
        self.assertFalse(rejected["receipt"])

        # 4. Renamed-domain smoke. This is NOT an independent holdout.
        blind_repo = self._make_project("blind-kestrel-shard", py_module="kestrel_shard.py")
        (blind_repo / "test_service.py").write_text(
            "import unittest\nfrom kestrel_shard import allocate\n"
            "class T(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(allocate(8, 3), 5)\n",
            encoding="utf-8",
        )
        subprocess.run(["git", "add", "."], cwd=blind_repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "blind init"], cwd=blind_repo, check=True, capture_output=True)
        blind_res = self._complete_task_flow(
            blind_repo,
            profile="native_strong",
            submit_mode="batch",
            intent="adjust kestrel shard quota calculation",
            py_module="kestrel_shard.py",
        )
        self.assertEqual(blind_res["completion"], "granted", blind_res)

        # 5. A05: Late-discovered invariant registered dynamically & surfaced cleanly
        late_repo = self._make_project("a05-late-inv")
        late_task = start_task(late_repo, intent="harden capacity allocator edge boundary")
        late_tid = late_task["task_id"]
        reg_inv = register_discovered_invariant(
            late_repo,
            late_tid,
            {
                "id": "INV-ALLOC-LATE-1",
                "claim": "allocate rejects negative capacity",
                "severity": "high",
                "method": "unit",
            },
        )
        self.assertTrue(reg_inv["plan_merged"])
        self.assertTrue(reg_inv["requires_reverification"])
        loaded_invs = load_discovered_invariants(late_repo, late_tid)
        self.assertIsNotNone(loaded_invs)
        self.assertTrue(any(inv.get("id") == "INV-ALLOC-LATE-1" for inv in loaded_invs["invariants"]))

        # 6. A06: Low-risk trivial docs fast path avoids formal overhead
        docs_repo = self._make_project("a06-docs-fast")
        docs_task = start_task(docs_repo, intent="fix typo in README.md", changed_override=["README.md"])
        docs_pkt = task_handoff(docs_repo, docs_task["task_id"], level="native")
        self.assertEqual(docs_pkt["workflow"], ["trivial-docs"])
        self.assertEqual(docs_task["route"]["risk"], "low")
        self.assertIn("docs_inspection", docs_pkt["obligation_ids"])
        self.assertNotIn("OBL-STATE-MACHINE", docs_pkt["obligation_ids"])
        self.assertNotIn("OBL-CONCURRENCY", docs_pkt["obligation_ids"])

        # 7. A07: Multi-stack (Python + Node/TS) parity verification without hardcoded domain
        ts_repo = self._make_project("a07-multistack")
        (ts_repo / "app.ts").write_text(
            "export function calcQuota(a: number, b: number): number { return a - b; }\n", encoding="utf-8"
        )
        (ts_repo / "check_parity.mjs").write_text(
            "import assert from 'node:assert/strict';\n"
            "import fs from 'node:fs';\n"
            "const cfg = JSON.parse(fs.readFileSync('assurance.json', 'utf8'));\n"
            "assert.equal(cfg.schema, 'indraloom.assurance.manifest/v2');\n",
            encoding="utf-8",
        )
        (ts_repo / "indraloom.toml").write_text(
            'version = 2\n\n[assurance]\nmode = "observe"\nmanifest = "assurance.json"\n\n'
            f'[[checks]]\nid = "unit"\nkind = "command"\nargv = [{json.dumps(sys.executable)}, "-m", "unittest", "test_service.py"]\n\n'
            '[[checks]]\nid = "node-parity"\nkind = "command"\n'
            f'argv = [{json.dumps(shutil.which("node") or "node")}, "check_parity.mjs"]\n',
            encoding="utf-8",
        )
        (ts_repo / "assurance.json").write_text(
            json.dumps(
                {
                    "schema": "indraloom.assurance.manifest/v2",
                    "invariants": ["INV-ALLOC-1"],
                    "obligations": [
                        {
                            "id": "OBL-LOGIC-CORE",
                            "invariant_id": "INV-ALLOC-1",
                            "method": "verify",
                            "checks": ["unit", "node-parity"],
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        subprocess.run(["git", "add", "."], cwd=ts_repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "multistack"], cwd=ts_repo, check=True, capture_output=True)
        rc_ms, out_ms = self._cli(ts_repo, "verify")
        self.assertEqual(rc_ms, 0, out_ms)
        self.assertEqual(out_ms["decision"]["status"], "pass", out_ms)
        ev_map = {e["id"]: e["status"] for e in out_ms.get("evidence", [])}
        self.assertEqual(ev_map.get("unit"), "pass", ev_map)
        self.assertEqual(ev_map.get("node-parity"), "pass", ev_map)

        # 8. A08: Conversational delegation / pending question semantics preserved under v2.4
        conv_repo = self._make_project("a08-conv-delegation")
        conv_task = start_task(conv_repo, intent="update capacity allocator helper")
        conv_tid = conv_task["task_id"]
        q_res = raise_question(
            conv_repo,
            conv_tid,
            stage="lifecycle:plan",
            decision_key="boundary_eq_cap",
            problem="Confirm boundary behavior when req == cap?",
            evidence_refs=["service.py"],
            unknown="Requirement silent on req == cap boundary.",
            options=[
                {"id": "allow", "label": "Allow zero remainder", "tradeoff": "Matches cap - req == 0"},
                {"id": "reject", "label": "Reject eq cap", "tradeoff": "Requires >= 1 remaining"},
            ],
            recommendation="allow",
            recommendation_reason="Matches existing test_service.py contract",
        )
        self.assertEqual(q_res["status"], "open")
        rc_del, del_out = self._cli(
            conv_repo,
            "task",
            "delegate",
            conv_tid,
            "--statement",
            "Approved for planning stage",
            "--scope",
            "stages",
            "--stages",
            "lifecycle:plan",
            "--source",
            "user_reply",
        )
        self.assertEqual(rc_del, 0, del_out)
        conv_loaded = load_task(conv_repo, conv_tid)
        plan_stage = next(s for s in conv_loaded["route"]["stages"] if s["id"] == "lifecycle:plan")
        self.assertIsNotNone(delegation_covering(conv_loaded, plan_stage))


if __name__ == "__main__":
    unittest.main()
