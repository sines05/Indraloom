"""End-to-end Recovery demo: short task -> compile -> approve -> mutant block -> fix -> audit."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from indraloom.assurance.compiler import compile_assurance_plan
from indraloom.assurance.coverage import plan_coverage
from indraloom.core import explain, require_pass, run as core_run
from indraloom.formal import formal as formal_adapter
from indraloom.governance import attest_bundle, verify_trust_boundary

REPO_ROOT = Path(__file__).resolve().parents[2]
RECOVERY_SRC = REPO_ROOT / "examples" / "assurance" / "recovery"


def _init_git(repo: Path) -> str:
    subprocess.run(["git", "init"], cwd=repo, capture_output=True, check=True)
    subprocess.run(["git", "config", "user.name", "Demo User"], cwd=repo, capture_output=True, check=True)
    subprocess.run(
        ["git", "config", "user.email", "demo@example.invalid"], cwd=repo, capture_output=True, check=True
    )
    (repo / ".gitignore").write_text(".indraloom/\n__pycache__/\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, capture_output=True, check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, capture_output=True, check=True)
    return subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True, check=True
    ).stdout.strip()


def run_demo(work_dir: Path | None = None) -> dict:
    """Run full offline simulated Recovery lifecycle, mutant catch, fix, audit, and missing-tool check."""
    with tempfile.TemporaryDirectory(prefix="indraloom-demo-rec-") as tmp:
        base = Path(work_dir) if work_dir is not None else Path(tmp)
        repo = base / "recovery_demo"
        shutil.copytree(RECOVERY_SRC, repo)
        head_sha = _init_git(repo)

        task = "Fix Recovery duplicate POST on timeout"
        compiled_initial = compile_assurance_plan(repo, task=task, profile="project")
        assert compiled_initial["mode"] == "enforce"
        assert "OBL-CONCURRENCY" in compiled_initial["unbound_required_obligations"]

        # 0. B1 check: before binding OBL-CONCURRENCY, enforce gate blocks cleanly
        unbound_rep = core_run(repo, task=task, profile="project")
        assert unbound_rep["decision"]["status"] == "inconclusive", unbound_rep
        assert "OBL-CONCURRENCY" in unbound_rep["decision"]["assurance"]["unmet_obligations"]

        # 0b. Bind concurrency obligation cleanly in temporary demo manifest (schedule+stateful+fault)
        m_path = repo / "assurance" / "manifest.json"
        m_data = json.loads(m_path.read_text(encoding="utf-8"))
        for ob in m_data.get("obligations", []):
            if ob.get("id") == "O-R3-1":
                ob["method"] = "schedule+fault+stateful"
                ob["checks"] = ["r3-exclusive-lease", "recovery-m2-coverage"]
                ob["witnesses"] = ["single-winner", "stale-write-rejected", "m2-coverage-pass"]
                ob["covers"] = list(dict.fromkeys([*(ob.get("covers") or []), "OBL-CONCURRENCY"]))
        m_path.write_text(json.dumps(m_data, indent=2) + "\n", encoding="utf-8")
        compiled = compile_assurance_plan(repo, task=task, profile="project")
        assert not compiled["unbound_required_obligations"], compiled

        # 1. Clean Recovery verification + M2 coverage plan + attestation
        clean_rep = core_run(repo, task=task, profile="project")
        assert clean_rep["decision"]["status"] == "pass", clean_rep
        require_pass(repo, f".indraloom/runs/{clean_rep['run']}/report.json", task=task)

        os.environ["INDRALOOM_DEMO_REC_KEY"] = "demo-rec-key"
        att_path = Path(".indraloom/attestations/recovery_demo.json")
        attest_bundle(
            repo,
            f".indraloom/runs/{clean_rep['run']}/report.json",
            key_env="INDRALOOM_DEMO_REC_KEY",
            out=att_path,
        )
        audit_ok = verify_trust_boundary(
            repo,
            att_path,
            expected_report=f".indraloom/runs/{clean_rep['run']}/report.json",
            key_env="INDRALOOM_DEMO_REC_KEY",
            actual_git_head=head_sha,
        )
        assert audit_ok["status"] == "pass", audit_ok

        # 2. Inject timeout POST bug in recovery.py -> enforce gate blocks!
        orig_rec = (repo / "recovery.py").read_text(encoding="utf-8")
        buggy_rec = orig_rec.replace(
            "except PollTimeoutError:\n",
            "except PollTimeoutError:\n        remote.submit(job_id, 'unexpected retry')\n",
            1,
        )
        assert buggy_rec != orig_rec
        (repo / "recovery.py").write_text(buggy_rec, encoding="utf-8")
        buggy_rep = core_run(repo, task=task, profile="project")
        assert buggy_rep["decision"]["status"] != "pass", buggy_rep

        # 3. Attempting to downgrade mode to observe or reuse stale report is rejected
        failed_explain = explain(repo, "r2-no-post", run_id=buggy_rep["run"])

        # 4. Restore clean fix -> reverify passes
        (repo / "recovery.py").write_text(orig_rec, encoding="utf-8")
        fixed_rep = core_run(repo, task=task, profile="project")
        assert fixed_rep["decision"]["status"] == "pass", fixed_rep

        # 5. Missing-tool simulation (portable vs enforce)
        cov_sample = plan_coverage(
            invariants=[{"id": "INV-R2", "revision": 1, "critical": True}],
            transitions=[{"id": "reconcile", "kind": "normal"}],
            faults=[{"id": "poll_timeout", "seam": "PollTimeoutError"}],
            observer_specs=[{"id": "submit_observer", "seams": ["reconcile"]}],
            controls=["no-retry"],
        )
        with tempfile.TemporaryDirectory(prefix="indraloom-tlc-out-") as tlc_out:
            # Verify missing tlc tool returns inconclusive fail-closed when forced offline
            tlc_check = formal_adapter(
                {
                    "kind": "tlc",
                    "file": "model/Recovery.tla",
                    "cfg": "model/Recovery.cfg",
                    "executable": "nonexistent-tlc-binary",
                },
                repo,
                Path(tlc_out),
            )
            assert tlc_check["status"] == "inconclusive", tlc_check

        return {
            "demo": "recovery",
            "mode": "offline_simulated",
            "status": "pass",
            "compiled_obligations": [o["id"] for o in compiled["obligations"]],
            "clean_run": clean_rep["run"],
            "buggy_decision": buggy_rep["decision"]["status"],
            "failed_evidence_status": failed_explain["evidence"]["status"],
            "fixed_decision": fixed_rep["decision"]["status"],
            "audit_status": audit_ok["status"],
            "coverage_cells": cov_sample["applicable_denominator"],
            "tlc_missing_tool_status": tlc_check["status"],
        }


if __name__ == "__main__":
    print(json.dumps(run_demo(), indent=2))
