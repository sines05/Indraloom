"""Reusable isolated synthetic repository fixtures for v2.3.1 hardening tests."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys


def delegate_test_stages(repo: Path, tid: str, stages: list[str] | None = None) -> dict:
    """Simulate a trusted host granting only the fixture's approval stages."""
    from indraloom.decisions import record_delegation
    from indraloom.tasks import load_task

    task = load_task(repo, tid)
    if stages is None:
        stages = [st["id"] for st in task["route"]["stages"] if st.get("approval")]
    if stages:
        record_delegation(
            repo,
            tid,
            statement="Approve the listed fixture stages",
            source="host_ui",
            channel_verified=True,
            scope="stages",
            stages=stages,
        )
        return load_task(repo, tid)
    return task


def init_git_repo(repo: Path) -> Path:
    """Initialize a local git repo with synthetic author identity and no remote."""
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(
        ["git", "config", "user.email", "dev@synthetic.local"], cwd=repo, check=True, capture_output=True
    )
    subprocess.run(["git", "config", "user.name", "Synth Dev"], cwd=repo, check=True, capture_output=True)
    return repo


def make_blank_repo(base: Path, name: str = "blank") -> Path:
    """Fixture A: blank repository with source file only and no checker/config."""
    repo = init_git_repo(base / name)
    (repo / "README.md").write_text("# Sample App\n\nMinimal project.\n", encoding="utf-8")
    (repo / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "initial commit"], cwd=repo, check=True, capture_output=True)
    return repo


def verification_plan(task: dict) -> dict:
    return {
        "schema": "indraloom.verification_plan/v1",
        "stage": "pre_code",
        "entries": [
            {
                "requirement_id": "REQ-CORE",
                "invariant_id": "INV-CORE",
                "risk": "high",
                "required_methods": ["unit", "boundary"],
                "independent_oracle": "Manually computed expected values from acceptance examples",
                "tool_spec": {
                    "tool": "unittest",
                    "fixture": "signed integer inputs",
                    "data": "zero and adjacent integers",
                    "bounds": [-1, 1],
                },
                "positive_controls": ["zero maps to zero"],
                "negative_controls": ["reject negative result mutant"],
                "artifact_kind": "unit test report",
                "exit_criteria": "All three examples agree with expected results and mutant fails",
                "obligation_ids": task["route"]["required_evidence"],
            }
        ],
    }


def make_stage_artifact(
    repo: Path,
    task: dict,
    stage_spec: dict,
    store: object,
    *,
    actor: str = "dev",
    reviewer: str = "bob",
    tag: str = "step",
    modified_files: list[str] | None = None,
    no_change: bool = False,
) -> tuple[str, dict | None, str]:
    """Create a role-appropriate structured JSON artifact for a test stage (never weakens checks)."""
    from indraloom.checkpoints import (
        _compute_target_diff_sha256,
        _stage_role,
        sign_review_approval,
    )
    from indraloom.core import _inputs, digest as core_digest
    from indraloom.tasks import completed_checkpoints, load_task
    import os

    os.environ.setdefault("INDRALOOM_REVIEW_SIGNING_KEY", "test-fixture-review-key")

    tid = task["task_id"]
    sid = stage_spec["id"]
    role = _stage_role(stage_spec)
    step = str(stage_spec.get("step") or sid)

    if role in ("spec_review", "code_review"):
        live_task = load_task(repo, tid)
        diff_sha = _compute_target_diff_sha256(repo, live_task)
        done_cps = completed_checkpoints(live_task)
        spec_dig = core_digest(dict(_inputs(repo)))
        for dep in stage_spec.get("needs", []):
            if dep in done_cps and done_cps[dep].get("sha256"):
                spec_dig = str(done_cps[dep]["sha256"])
                break
        payload = {
            "stage": sid,
            "stage_role": role,
            "author": live_task.get("actor") or actor,
            "findings": [],
        }
        if role == "spec_review":
            payload["spec_digest"] = spec_dig
        else:
            payload["diff_sha256"] = diff_sha
        ref = store.put(task_id=tid, kind="artifact", name=f"{sid}-{tag}.json", data=json.dumps(payload))[
            "ref"
        ]  # type: ignore[attr-defined]
        rev_id = sign_review_approval(
            repo,
            tid,
            stage=sid,
            artifact=ref,
            reviewer=reviewer,
            authority="maintainer",
            decision="approve",
            review_scope=role,
            key_env="INDRALOOM_REVIEW_SIGNING_KEY",
            target_digest=None if role == "spec_review" else diff_sha,
            author=live_task.get("actor") or actor,
        )
        return ref, rev_id, reviewer

    if role == "spec_challenge":
        payload = {
            "stage": sid,
            "stage_role": role,
            "predicates": ["invariant_core_holds"],
            "assumptions": ["bounded integer domain"],
            "controls": ["unit"],
        }
    elif step in ("plan", "rollback_plan", "rollback_check", "schema_spec"):
        payload = {
            "stage": sid,
            "alternatives": ["direct implementation", "table-driven"],
            "assumptions": ["deterministic single-node fixture"],
            "invariants": ["no negative balances"],
            "verification_plan": verification_plan(task),
            "rollback_plan": "revert commit",
        }
    elif role == "implementation":
        if no_change:
            payload = {
                "stage": sid,
                "no_change_rationale": "Existing verified implementation already satisfies edge cases safely.",
            }
            ref = store.put(task_id=tid, kind="artifact", name=f"{sid}-{tag}.json", data=json.dumps(payload))[
                "ref"
            ]  # type: ignore[attr-defined]
            rev_id = sign_review_approval(
                repo,
                tid,
                stage=sid,
                artifact=ref,
                reviewer=reviewer,
                authority="maintainer",
                decision="approve",
                review_scope="no_change_implementation",
                key_env="INDRALOOM_REVIEW_SIGNING_KEY",
                author=task.get("actor") or actor,
            )
            return ref, rev_id, str(task.get("actor") or actor)
        else:
            mfiles = list(modified_files or [])
            if not mfiles:
                # Ensure a real non-empty diff exists if caller didn't create one yet
                target_file = repo / "app.py"
                if target_file.exists():
                    cur = target_file.read_text(encoding="utf-8")
                    marker = f"# {tid}:{sid}:{tag}\n"
                    if marker not in cur:
                        target_file.write_text(cur + marker, encoding="utf-8")
                    mfiles = ["app.py"]
                else:
                    target_file = repo / "impl_note.py"
                    target_file.write_text(f"# {tid}:{sid}:{tag}\n", encoding="utf-8")
                    mfiles = ["impl_note.py"]
            payload = {
                "stage": sid,
                "modified_files": mfiles,
                "requirement_test_map": {"REQ-CORE": mfiles},
            }
    elif role == "delivery":
        payload = {
            "stage": sid,
            "delivery_scope": task.get("route", {}).get("deliverable", "patch_ready"),
            "residual_risk": "low bounded test risk",
            "rollback_plan": "revert commit",
            "approvals": [{"actor": reviewer, "role": "release_owner"}],
        }
    else:
        payload = {
            "stage": sid,
            "sources": ["app.py"] if (repo / "app.py").exists() else ["README.md"],
            "scope": f"Structured stage output for {sid} ({tag})",
            "acceptance_criteria": ["unit tests pass"],
        }
        if step == "scope":
            payload.update(spec_discovery_record())
    ref = store.put(task_id=tid, kind="artifact", name=f"{sid}-{tag}.json", data=json.dumps(payload))["ref"]  # type: ignore[attr-defined]
    return ref, None, actor


def spec_discovery_record() -> dict:
    """Minimal dynamic spec-discovery record required on high-risk scope artifacts."""
    return {
        "coverage": [
            {"dimension": "behaviour & rules", "status": "applies", "ref": "acceptance_criteria"},
            {"dimension": "accessibility", "status": "not_applicable", "reason": "no user interface"},
        ],
        "gap_challenge": {
            "by": "subagent",
            "findings": [{"finding": "negative amounts unspecified", "disposition": "fixed"}],
        },
        "open_questions": [
            {"question": "Rounding mode?", "default": "floor", "status": "default_accepted"},
        ],
    }


def make_v1_v2_green_repo(base: Path, name: str = "green", *, v2: bool = False) -> Path:
    """Fixture B: repository with green unit tests and optional v2 enforce config."""
    repo = init_git_repo(base / name)
    (repo / "README.md").write_text("# Ledger Helper\n", encoding="utf-8")
    (repo / "app.py").write_text(
        "def compute_fee(amount: int) -> int:\n    return max(0, amount // 20)\n",
        encoding="utf-8",
    )
    (repo / "test_app.py").write_text(
        "import unittest\nfrom app import compute_fee\n\nclass LedgerTest(unittest.TestCase):\n"
        "    def test_fee(self):\n        self.assertEqual(compute_fee(1000), 50)\n\n"
        "if __name__ == '__main__':\n    unittest.main()\n",
        encoding="utf-8",
    )
    if v2:
        (repo / "assurance").mkdir(exist_ok=True)
        (repo / "assurance" / "manifest.json").write_text(
            json.dumps(
                {
                    "schema": "indraloom.assurance.manifest/v2",
                    "requirements": ["REQ-CORE"],
                    "invariants": ["INV-CORE"],
                    "obligations": [
                        {
                            "id": "OBL-LOGIC-CORE",
                            "invariant_id": "INV-CORE",
                            "severity": "critical",
                            "checks": ["unit"],
                            "negative_controls": [],
                        }
                    ],
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        (repo / "indraloom.toml").write_text(
            'version = 2\n[assurance]\nmanifest = "assurance/manifest.json"\nmode = "enforce"\n'
            '[[checks]]\nid = "unit"\nkind = "command"\n'
            f"argv = {json.dumps([sys.executable, '-m', 'unittest', 'test_app.py'])}\n",
            encoding="utf-8",
        )
    else:
        (repo / "indraloom.toml").write_text(
            'version = 1\n[[checks]]\nid = "unit"\nkind = "command"\n'
            f"argv = {json.dumps([sys.executable, '-m', 'unittest', 'test_app.py'])}\n",
            encoding="utf-8",
        )
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)
    return repo
