"""Offline conformance demo 2: Daily budget human decisions, stop-to-ask, partial answers, and rule revision invalidation."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from indraloom.checkpoints import (
    _compute_target_diff_sha256,
    check_checkpoints_freshness,
    sign_review_approval,
    submit_checkpoint,
)
from indraloom.completion import audit_completion_receipt, evaluate_completion, finish_task
from indraloom.core import _inputs, digest as core_digest, run
from indraloom.decisions import raise_question, record_decision, record_delegation, record_rule_provenance
from indraloom.integrate import hook_run
from indraloom.storage import ExternalArtifactStore
from indraloom.tasks import load_task, start_task

# Dynamic spec-discovery record required on high-risk scope artifacts.
_SPEC_DISCOVERY = {
    "coverage": [
        {"dimension": "money & time zones", "status": "applies", "ref": "decision on reset_timezone"},
        {"dimension": "accessibility", "status": "not_applicable", "reason": "no user interface"},
    ],
    "gap_challenge": {
        "by": "self",
        "findings": [{"finding": "pending holds unspecified", "disposition": "question"}],
    },
    "open_questions": [{"question": "pending_hold_policy", "status": "answered"}],
}


def run_demo(workspace: Path | None = None) -> dict:
    """Run scripted daily-budget decision-gate & supersession conformance demo."""
    if workspace is None:
        with tempfile.TemporaryDirectory(prefix="indraloom-demo-budget-") as tmp:
            tmp_path = Path(tmp).resolve()
            prev = os.environ.get("INDRALOOM_HOME")
            os.environ["INDRALOOM_HOME"] = str(tmp_path / "indraloom-home")
            try:
                return _execute_demo(tmp_path / "repo")
            finally:
                if prev is None:
                    os.environ.pop("INDRALOOM_HOME", None)
                else:
                    os.environ["INDRALOOM_HOME"] = prev
    return _execute_demo(Path(workspace).resolve())


def _write_budget_code(repo: Path, *, include_pending_holds: bool) -> None:
    (repo / "budget.py").write_text(
        f"INCLUDE_PENDING_HOLDS = {include_pending_holds!r}\n\n"
        "def remaining_daily_budget(limit: int, settled_spent: int, pending_holds: int) -> int:\n"
        "    used = settled_spent + (pending_holds if INCLUDE_PENDING_HOLDS else 0)\n"
        "    return max(0, limit - used)\n",
        encoding="utf-8",
    )
    expected = 30 if include_pending_holds else 50
    (repo / "test_budget.py").write_text(
        "import unittest\n"
        "from budget import remaining_daily_budget\n\n"
        "class BudgetTests(unittest.TestCase):\n"
        "    def test_pending_policy(self):\n"
        f"        self.assertEqual(remaining_daily_budget(100, 50, 20), {expected})\n\n"
        "if __name__ == '__main__':\n"
        "    unittest.main()\n",
        encoding="utf-8",
    )


def _budget_verification_plan(task: dict) -> dict:
    return {
        "schema": "indraloom.verification_plan/v1",
        "stage": "pre_code",
        "entries": [
            {
                "requirement_id": "pending_hold_policy",
                "invariant_id": "remaining_daily_budget",
                "risk": "high",
                "required_methods": ["unit", "boundary"],
                "independent_oracle": "Hand-calculated examples from the approved hold policy",
                "tool_spec": {
                    "tool": "unittest",
                    "fixture": "test_budget.py",
                    "data": "settled amounts plus pending holds in cents",
                    "bounds": [0, 10000],
                },
                "positive_controls": ["exactly spent budget leaves zero"],
                "negative_controls": ["inverted hold policy disagrees with approved examples"],
                "artifact_kind": "unit test report",
                "exit_criteria": "All approved examples pass and inverted policy fails",
                "obligation_ids": task["route"]["required_evidence"],
            }
        ],
    }


def _execute_demo(repo: Path) -> dict:
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(
        ["git", "config", "user.email", "demo@example.com"], cwd=repo, check=True, capture_output=True
    )
    subprocess.run(["git", "config", "user.name", "Demo Engineer"], cwd=repo, check=True, capture_output=True)

    _write_budget_code(repo, include_pending_holds=True)
    (repo / "indraloom.toml").write_text(
        "version = 1\n"
        "[[checks]]\n"
        'id = "budget-unit"\n'
        'kind = "command"\n'
        f"argv = {json.dumps([sys.executable, '-m', 'unittest', 'test_budget.py'])}\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(
        ["git", "commit", "-m", "Initial daily budget module"], cwd=repo, check=True, capture_output=True
    )

    task = start_task(
        repo,
        intent="Implement daily budget transfer limits in budget.py with configurable reset and pending hold policy",
        actor="coding-agent",
    )
    tid = task["task_id"]
    stages = [st["id"] for st in task["route"]["stages"]]
    implement_stage = next((s for s in stages if "implement" in s or "change" in s), stages[1])

    q = raise_question(
        repo,
        tid,
        stage=implement_stage,
        decision_key="daily_budget_rules",
        problem="Clarify UTC vs user-local reset window and whether pending holds count against the daily budget limit.",
        evidence_refs=["budget.py"],
        unknown="Spec conflicts on pending holds and timezone boundary for transfer rejections.",
        options=[
            {
                "id": "utc_with_holds",
                "label": "UTC midnight reset + count pending holds",
                "tradeoff": "Prevents overdraft on pending transactions; rejects marginal spends.",
            },
            {
                "id": "utc_settled_only",
                "label": "UTC midnight reset + settled transactions only",
                "tradeoff": "Fewer false declines; permits temporary pending overshoot.",
            },
        ],
        recommendation="utc_with_holds",
        recommendation_reason="Conservative hold accounting prevents race overdrafts on concurrent transfers.",
        severity="critical",
        scope="business_rule",
        sub_decisions=["reset_timezone", "pending_hold_policy"],
        required_authority="user",
        blocked_nodes=[implement_stage],
    )
    qid = q["question_id"]

    # Stop hook must allow turn end cleanly so the user can be asked, while completion_allowed stays False.
    stop_res = hook_run(repo, "stop", task_id=tid)
    assert stop_res["action"] == "allow"
    assert stop_res["awaiting_user"] is True
    assert stop_res["completion_allowed"] is False

    # Spoofed/agent-assumed answer must be rejected.
    spoof = record_decision(
        repo,
        tid,
        question_id=qid,
        answer={"reset_timezone": "UTC", "pending_hold_policy": "count_pending_holds"},
        source="agent_proposal",
        actor="coding-agent",
        role="user",
    )
    assert spoof["validity"] != "valid", spoof

    # Partial human answer leaves the task awaiting the second sub-decision.
    partial = record_decision(
        repo,
        tid,
        question_id=qid,
        answer={"reset_timezone": "UTC midnight"},
        source="cli_interactive",
        actor="product-owner",
        role="user",
    )
    assert partial["validity"] == "partial", partial
    assert evaluate_completion(repo, tid)["completion"] == "pending_user"

    # Complete human answer unblocks the implementation stage.
    dec1 = record_decision(
        repo,
        tid,
        question_id=qid,
        answer={"reset_timezone": "UTC midnight", "pending_hold_policy": "count_pending_holds"},
        source="cli_interactive",
        actor="product-owner",
        role="user",
    )
    assert dec1["validity"] == "valid", dec1
    record_rule_provenance(
        repo,
        tid,
        [
            {
                "rule": "daily_reset_timezone",
                "source": qid,
                "authority": "user",
                "status": "confirmed",
                "high_impact": True,
                "question_ref": qid,
                "decision_ref": dec1["decision_id"],
            }
        ],
    )

    # The product owner delegates stage approvals via a verified channel; the agent self-approves and the basis is recorded.
    record_delegation(
        repo,
        tid,
        statement="Approve everything appropriate for this task, including the release step.",
        stages=["lifecycle:release"],
        actor="product-owner",
        source="interactive_user",
        channel_verified=True,
    )

    store = ExternalArtifactStore(repo)
    spec_doc_ref = None
    for st in task["route"]["stages"]:
        sid = st["id"]
        step = st.get("step", sid)
        wf = st.get("workflow", "")
        if st.get("verified") or st.get("capability") == "verification.evidence" or step == "verify":
            rep = run(repo, task_id=tid)
            assert rep["decision"]["status"] == "pass", rep
            submit_checkpoint(repo, tid, stage=sid, artifact=rep["report_ref"], actor="coding-agent")
        elif (wf == "assurance" and step == "review") or st.get("capability") in (
            "design.review",
            "governance.policy",
        ):
            os.environ.setdefault("INDRALOOM_REVIEW_SIGNING_KEY", "demo-budget-review-key")
            rev = store.put(
                task_id=tid,
                kind="artifact",
                name=f"{sid}.json",
                data=json.dumps(
                    {
                        "stage": sid,
                        "stage_role": "spec_review",
                        "author": "coding-agent",
                        "spec_ref": spec_doc_ref,
                        "spec_digest": core_digest(dict(_inputs(repo))),
                        "findings": [],
                    }
                ),
            )["ref"]
            rev_sig = sign_review_approval(
                repo,
                tid,
                stage=sid,
                artifact=rev,
                reviewer="bob",
                authority="maintainer",
                decision="approve",
                spec_ref=spec_doc_ref,
                author="coding-agent",
            )
            submit_checkpoint(
                repo,
                tid,
                stage=sid,
                artifact=rev,
                review_identity=rev_sig,
                approve=bool(st.get("approval")),
                actor="bob",
            )
        elif step == "challenge":
            chal = store.put(
                task_id=tid,
                kind="artifact",
                name=f"{sid}.json",
                data=json.dumps(
                    {
                        "stage": sid,
                        "stage_role": "spec_challenge",
                        "predicates": ["remaining >= 0", "used == settled + holds"],
                        "assumptions": ["UTC midnight boundary"],
                        "controls": ["test_budget.py"],
                    }
                ),
            )["ref"]
            spec_doc_ref = chal
            submit_checkpoint(
                repo, tid, stage=sid, artifact=chal, approve=bool(st.get("approval")), actor="coding-agent"
            )
        elif step in ("review", "post_verify", "signoff") or st.get("capability") == "review.diff":
            os.environ.setdefault("INDRALOOM_REVIEW_SIGNING_KEY", "demo-budget-review-key")
            diff_sha = _compute_target_diff_sha256(repo, load_task(repo, tid))
            rev = store.put(
                task_id=tid,
                kind="artifact",
                name=f"{sid}.json",
                data=json.dumps(
                    {
                        "stage": sid,
                        "stage_role": "code_review",
                        "author": "coding-agent",
                        "diff_sha256": diff_sha,
                        "findings": [],
                    }
                ),
            )["ref"]
            rev_sig = sign_review_approval(
                repo,
                tid,
                stage=sid,
                artifact=rev,
                reviewer="bob",
                authority="maintainer",
                decision="approve",
                target_digest=diff_sha,
                author="coding-agent",
            )
            submit_checkpoint(
                repo,
                tid,
                stage=sid,
                artifact=rev,
                review_identity=rev_sig,
                approve=bool(st.get("approval")),
                actor="bob",
            )
        elif step in ("plan", "rollback_plan", "rollback_check", "schema_spec"):
            plan_ref = store.put(
                task_id=tid,
                kind="artifact",
                name=f"{sid}.json",
                data=json.dumps(
                    {
                        "stage": sid,
                        "alternatives": ["settled_only", "count_pending_holds"],
                        "assumptions": ["single currency USD minor units"],
                        "invariants": ["remaining_daily_budget >= 0"],
                        "verification_plan": _budget_verification_plan(task),
                        "rollback_plan": "Restore the previous hold policy and rerun budget tests",
                    }
                ),
            )["ref"]
            submit_checkpoint(
                repo,
                tid,
                stage=sid,
                artifact=plan_ref,
                approve=bool(st.get("approval")),
                actor="coding-agent",
            )
        elif step in ("implement", "fix", "change", "author", "migrate"):
            (repo / "budget.py").write_text(
                "INCLUDE_PENDING_HOLDS = True\n\n"
                "def remaining_daily_budget(limit: int, settled_spent: int, pending_holds: int) -> int:\n"
                "    # Decision dec1 confirmed UTC midnight + count_pending_holds\n"
                "    used = settled_spent + (pending_holds if INCLUDE_PENDING_HOLDS else 0)\n"
                "    return max(0, limit - used)\n",
                encoding="utf-8",
            )
            imp_ref = store.put(
                task_id=tid,
                kind="artifact",
                name=f"{sid}.json",
                data=json.dumps(
                    {
                        "stage": sid,
                        "modified_files": ["budget.py"],
                        "requirement_test_map": {"REQ-DAILY-BUDGET": ["test_budget.py"]},
                    }
                ),
            )["ref"]
            submit_checkpoint(
                repo, tid, stage=sid, artifact=imp_ref, approve=bool(st.get("approval")), actor="coding-agent"
            )
        else:
            art = store.put(
                task_id=tid,
                kind="artifact",
                name=f"{sid}.json",
                data=json.dumps(
                    {
                        "stage": sid,
                        "sources": ["budget.py", "test_budget.py"],
                        "scope": f"Daily budget transfer limits stage {sid}",
                        "acceptance_criteria": ["remaining_daily_budget(100, 50, 20) == 30"],
                        **_SPEC_DISCOVERY,
                    }
                ),
            )["ref"]
            if spec_doc_ref is None:
                spec_doc_ref = art
            submit_checkpoint(
                repo, tid, stage=sid, artifact=art, approve=bool(st.get("approval")), actor="coding-agent"
            )

    fin1 = finish_task(repo, tid)
    assert fin1["completion"] == "granted", fin1
    rcpt1_ref = fin1["receipt_ref"]

    # Rule revision post-completion supersedes dec1 and invalidates downstream checkpoints + receipt 1!
    dec2 = record_decision(
        repo,
        tid,
        question_id=qid,
        answer={"reset_timezone": "UTC midnight", "pending_hold_policy": "ignore_pending_holds"},
        source="cli_interactive",
        actor="product-owner",
        role="user",
        supersedes=dec1["decision_id"],
    )
    assert dec2["validity"] == "valid"

    try:
        audit_completion_receipt(repo, rcpt1_ref, expected_task_id=tid)
        raise AssertionError("Superseded receipt must fail audit")
    except ValueError:
        pass

    _write_budget_code(repo, include_pending_holds=False)
    check_checkpoints_freshness(repo, tid, persist_invalidation=True)
    cur_task = load_task(repo, tid)
    for st in cur_task["route"]["stages"]:
        sid = st["id"]
        step = st.get("step", sid)
        wf = st.get("workflow", "")
        st_status = cur_task["stage_states"].get(sid, {}).get("status")
        if st_status == "completed" and sid not in cur_task.get("stale_checkpoints", []):
            continue
        if st.get("verified") or st.get("capability") == "verification.evidence" or step == "verify":
            rep2 = run(repo, task_id=tid)
            assert rep2["decision"]["status"] == "pass", rep2
            submit_checkpoint(repo, tid, stage=sid, artifact=rep2["report_ref"], actor="coding-agent")
        elif (wf == "assurance" and step == "review") or st.get("capability") in (
            "design.review",
            "governance.policy",
        ):
            os.environ.setdefault("INDRALOOM_REVIEW_SIGNING_KEY", "demo-budget-review-key")
            rev2 = store.put(
                task_id=tid,
                kind="artifact",
                name=f"{sid}-v2.json",
                data=json.dumps(
                    {
                        "stage": sid,
                        "stage_role": "spec_review",
                        "author": "coding-agent",
                        "spec_ref": spec_doc_ref,
                        "spec_digest": core_digest(dict(_inputs(repo))),
                        "findings": [],
                    }
                ),
            )["ref"]
            rev2_sig = sign_review_approval(
                repo,
                tid,
                stage=sid,
                artifact=rev2,
                reviewer="bob",
                authority="maintainer",
                decision="approve",
                spec_ref=spec_doc_ref,
                author="coding-agent",
            )
            submit_checkpoint(
                repo,
                tid,
                stage=sid,
                artifact=rev2,
                review_identity=rev2_sig,
                approve=bool(st.get("approval")),
                actor="bob",
            )
        elif step == "challenge":
            chal2 = store.put(
                task_id=tid,
                kind="artifact",
                name=f"{sid}-v2.json",
                data=json.dumps(
                    {
                        "stage": sid,
                        "stage_role": "spec_challenge",
                        "predicates": ["remaining >= 0", "used == settled"],
                        "assumptions": ["UTC midnight settled only"],
                        "controls": ["test_budget.py"],
                    }
                ),
            )["ref"]
            spec_doc_ref = chal2
            submit_checkpoint(
                repo, tid, stage=sid, artifact=chal2, approve=bool(st.get("approval")), actor="coding-agent"
            )
        elif step in ("review", "post_verify", "signoff") or st.get("capability") == "review.diff":
            os.environ.setdefault("INDRALOOM_REVIEW_SIGNING_KEY", "demo-budget-review-key")
            diff_sha2 = _compute_target_diff_sha256(repo, load_task(repo, tid))
            rev2 = store.put(
                task_id=tid,
                kind="artifact",
                name=f"{sid}-v2.json",
                data=json.dumps(
                    {
                        "stage": sid,
                        "stage_role": "code_review",
                        "author": "coding-agent",
                        "diff_sha256": diff_sha2,
                        "findings": [],
                    }
                ),
            )["ref"]
            rev2_sig = sign_review_approval(
                repo,
                tid,
                stage=sid,
                artifact=rev2,
                reviewer="bob",
                authority="maintainer",
                decision="approve",
                target_digest=diff_sha2,
                author="coding-agent",
            )
            submit_checkpoint(
                repo,
                tid,
                stage=sid,
                artifact=rev2,
                review_identity=rev2_sig,
                approve=bool(st.get("approval")),
                actor="bob",
            )
        elif step in ("plan", "rollback_plan", "rollback_check", "schema_spec"):
            plan2 = store.put(
                task_id=tid,
                kind="artifact",
                name=f"{sid}-v2.json",
                data=json.dumps(
                    {
                        "stage": sid,
                        "alternatives": ["settled_only"],
                        "assumptions": ["revised pending_hold_policy=ignore_pending_holds"],
                        "invariants": ["remaining_daily_budget >= 0"],
                        "verification_plan": _budget_verification_plan(cur_task),
                        "rollback_plan": "Restore the previous hold policy and rerun budget tests",
                    }
                ),
            )["ref"]
            submit_checkpoint(
                repo, tid, stage=sid, artifact=plan2, approve=bool(st.get("approval")), actor="coding-agent"
            )
        elif step in ("implement", "fix", "change", "author", "migrate"):
            imp2 = store.put(
                task_id=tid,
                kind="artifact",
                name=f"{sid}-v2.json",
                data=json.dumps(
                    {
                        "stage": sid,
                        "modified_files": ["budget.py", "test_budget.py"],
                        "requirement_test_map": {"REQ-DAILY-BUDGET": ["test_budget.py"]},
                    }
                ),
            )["ref"]
            submit_checkpoint(
                repo, tid, stage=sid, artifact=imp2, approve=bool(st.get("approval")), actor="coding-agent"
            )
        else:
            art2 = store.put(
                task_id=tid,
                kind="artifact",
                name=f"{sid}-v2.json",
                data=json.dumps(
                    {
                        "stage": sid,
                        "sources": ["budget.py", "test_budget.py"],
                        "scope": f"Updated {sid} for revised pending_hold_policy=ignore_pending_holds",
                        "acceptance_criteria": ["remaining_daily_budget(100, 50, 20) == 50"],
                        **_SPEC_DISCOVERY,
                    }
                ),
            )["ref"]
            submit_checkpoint(
                repo, tid, stage=sid, artifact=art2, approve=bool(st.get("approval")), actor="coding-agent"
            )

    fin2 = finish_task(repo, tid)
    assert fin2["completion"] == "granted", fin2
    aud2 = audit_completion_receipt(repo, fin2["receipt_ref"], expected_task_id=tid)
    assert aud2["status"] == "pass"

    return {
        "demo": "v23_daily_budget_decisions",
        "status": "pass",
        "task_id": tid,
        "question_id": qid,
        "first_receipt": fin1["receipt"]["receipt_id"],
        "second_receipt": fin2["receipt"]["receipt_id"],
    }


if __name__ == "__main__":
    print(json.dumps(run_demo(), indent=2))
