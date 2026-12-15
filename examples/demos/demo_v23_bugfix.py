"""Offline conformance demo 1: Fast bugfix SDLC flow without unnecessary questions."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from indraloom.checkpoints import submit_checkpoint
from indraloom.completion import audit_completion_receipt, finish_task
from indraloom.core import run
from indraloom.decisions import list_questions
from indraloom.handoff import task_handoff
from indraloom.storage import ExternalArtifactStore
from indraloom.tasks import start_task


def run_demo(workspace: Path | None = None) -> dict:
    """Execute end-to-end scripted bugfix conformance demo inside an isolated temp root."""
    if workspace is None:
        with tempfile.TemporaryDirectory(prefix="indraloom-demo-bugfix-") as tmp:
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


def _execute_demo(repo: Path) -> dict:
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(
        ["git", "config", "user.email", "demo@example.com"], cwd=repo, check=True, capture_output=True
    )
    subprocess.run(["git", "config", "user.name", "Demo Engineer"], cwd=repo, check=True, capture_output=True)

    (repo / "pricing.py").write_text(
        "def line_total(price: int, qty: int) -> int:\n"
        "    if qty <= 0:\n"
        "        return 0\n"
        "    return price * (qty - 1)  # off-by-one bug\n",
        encoding="utf-8",
    )
    (repo / "test_pricing.py").write_text(
        "import unittest\n"
        "from pricing import line_total\n\n"
        "class PricingTests(unittest.TestCase):\n"
        "    def test_qty_two(self):\n"
        "        self.assertEqual(line_total(50, 2), 100)\n\n"
        "if __name__ == '__main__':\n"
        "    unittest.main()\n",
        encoding="utf-8",
    )
    (repo / "indraloom.toml").write_text(
        "version = 1\n"
        "[[checks]]\n"
        'id = "unit"\n'
        'kind = "command"\n'
        f"argv = {json.dumps([sys.executable, '-m', 'unittest', 'test_pricing.py'])}\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(
        ["git", "commit", "-m", "Initial buggy pricing"], cwd=repo, check=True, capture_output=True
    )

    task = start_task(repo, intent="Fix off-by-one bug in pricing.py line_total", actor="demo-agent")
    tid = task["task_id"]
    assert "bugfix" in task["route"]["workflows"], task["route"]
    assert list_questions(repo, tid, include_closed=True) == []

    h1 = task_handoff(repo, tid)
    assert h1["next_stage"] == "bugfix:reproduce", h1

    store = ExternalArtifactStore(repo)
    repro_ref = store.put(
        task_id=tid,
        kind="artifact",
        name="repro.json",
        data=json.dumps(
            {
                "sources": ["pricing.py", "test_pricing.py"],
                "scope": "Fix off-by-one quantity multiplier in pricing.py line_total",
                "acceptance_criteria": ["line_total(50, 2) == 100", "line_total(50, 0) == 0"],
                "repro": "test_pricing.PricingTests.test_qty_two returned 50 instead of 100",
            }
        ),
    )["ref"]
    submit_checkpoint(repo, tid, stage="reproduce", artifact=repro_ref, actor="demo-agent")

    (repo / "pricing.py").write_text(
        "def line_total(price: int, qty: int) -> int:\n"
        "    if qty <= 0:\n"
        "        return 0\n"
        "    return price * qty\n",
        encoding="utf-8",
    )
    fix_ref = store.put(
        task_id=tid,
        kind="artifact",
        name="fix.json",
        data=json.dumps(
            {
                "modified_files": ["pricing.py"],
                "requirement_test_map": {"REQ-LINE-TOTAL": ["test_pricing.PricingTests.test_qty_two"]},
                "summary": "Fixed pricing.py line_total to multiply price by qty instead of qty - 1.",
            }
        ),
    )["ref"]
    submit_checkpoint(repo, tid, stage="fix", artifact=fix_ref, actor="demo-agent")

    rep = run(repo, task_id=tid)
    assert rep["decision"]["status"] == "pass", rep
    submit_checkpoint(repo, tid, stage="verify", artifact=rep["report_ref"], actor="demo-agent")

    fin = finish_task(repo, tid)
    assert fin["status"] == "pass" and fin["completion"] == "granted", fin
    aud = audit_completion_receipt(repo, fin["receipt_ref"], expected_task_id=tid)
    assert aud["status"] == "pass", aud

    return {
        "demo": "v23_bugfix",
        "status": "pass",
        "task_id": tid,
        "workflows": task["route"]["workflows"],
        "receipt_id": fin["receipt"]["receipt_id"],
        "receipt_ref": fin["receipt_ref"],
    }


if __name__ == "__main__":
    print(json.dumps(run_demo(), indent=2))
