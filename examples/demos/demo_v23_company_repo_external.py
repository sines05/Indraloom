"""Offline conformance demo 3: External personal setup on a company repo with zero Git/origin traces."""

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
from indraloom.handoff import task_handoff
from indraloom.installer import (
    apply_integration,
    integration_audit,
    preview_integration,
    purge_integration,
    uninstall_integration,
)
from indraloom.storage import ExternalArtifactStore, write_external_config
from indraloom.tasks import start_task


def run_demo(workspace: Path | None = None) -> dict:
    """Run company-repo external-mode lifecycle + bare-remote push + uninstall conformance demo."""
    if workspace is None:
        with tempfile.TemporaryDirectory(prefix="indraloom-demo-company-") as tmp:
            tmp_path = Path(tmp).resolve()
            prev = os.environ.get("INDRALOOM_HOME")
            os.environ["INDRALOOM_HOME"] = str(tmp_path / "indraloom-home")
            try:
                return _execute_demo(tmp_path)
            finally:
                if prev is None:
                    os.environ.pop("INDRALOOM_HOME", None)
                else:
                    os.environ["INDRALOOM_HOME"] = prev
    return _execute_demo(Path(workspace).resolve())


def _execute_demo(base_dir: Path) -> dict:
    base_dir.mkdir(parents=True, exist_ok=True)
    origin = base_dir / "company-origin.git"
    subprocess.run(["git", "init", "--bare", str(origin)], check=True, capture_output=True)

    repo = base_dir / "company-checkout"
    subprocess.run(["git", "clone", str(origin), str(repo)], check=True, capture_output=True)
    subprocess.run(
        ["git", "config", "user.email", "dev@company.example"], cwd=repo, check=True, capture_output=True
    )
    subprocess.run(["git", "config", "user.name", "Company Dev"], cwd=repo, check=True, capture_output=True)

    claude_original = "# Company Claude Policy\nFollow corporate code standards.\n"
    agents_original = "# Company Agents Policy\nNo personal tools committed.\n"
    (repo / "CLAUDE.md").write_text(claude_original, encoding="utf-8")
    (repo / "AGENTS.md").write_text(agents_original, encoding="utf-8")
    (repo / "service.py").write_text(
        "def greet(name: str) -> str:\n    return f'hi {name}'\n", encoding="utf-8"
    )
    (repo / "test_service.py").write_text(
        "import unittest\n"
        "from service import greet\n\n"
        "class ServiceTests(unittest.TestCase):\n"
        "    def test_greet(self):\n"
        "        self.assertEqual(greet('team'), 'hi team')\n\n"
        "if __name__ == '__main__':\n"
        "    unittest.main()\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(
        ["git", "commit", "-m", "Company repo baseline"], cwd=repo, check=True, capture_output=True
    )
    subprocess.run(["git", "push", "-u", "origin", "HEAD"], cwd=repo, check=True, capture_output=True)

    # Preview and install in external mode (default) with zero repo edits.
    preview = preview_integration(repo, "claude-code", scope="external")
    assert preview["scope"] == "external" and preview["_internal"]["repo_targets"] == []
    installed = apply_integration(repo, "claude-code", scope="external", plan_digest=preview["plan_digest"])
    iid = installed["install_id"]

    # Configure personal external check overlay without indraloom.toml in repo.
    write_external_config(
        repo,
        "version = 1\n"
        "[[checks]]\n"
        'id = "company-unit"\n'
        'kind = "command"\n'
        f"argv = {json.dumps([sys.executable, '-m', 'unittest', 'test_service.py'])}\n",
    )

    canary = "INDRALOOM_EXTERNAL_CANARY_DEMO_918273"
    task = start_task(repo, intent=f"Fix greeting edge case ({canary})", actor="company-dev")
    tid = task["task_id"]
    _ = task_handoff(repo, tid)

    store = ExternalArtifactStore(repo)
    repro_ref = store.put(
        task_id=tid,
        kind="artifact",
        name="repro.json",
        data=json.dumps(
            {
                "sources": ["service.py", "test_service.py"],
                "scope": f"Handle whitespace-only customer names safely ({canary})",
                "acceptance_criteria": ["greet('team') == 'hi team'", "greet('  ') == 'hi guest'"],
            }
        ),
    )["ref"]
    submit_checkpoint(repo, tid, stage="reproduce", artifact=repro_ref, actor="company-dev")

    (repo / "service.py").write_text(
        "def greet(name: str) -> str:\n    clean = name.strip() or 'guest'\n    return f'hi {clean}'\n",
        encoding="utf-8",
    )
    (repo / "test_service.py").write_text(
        "import unittest\n"
        "from service import greet\n\n"
        "class ServiceTests(unittest.TestCase):\n"
        "    def test_greet(self):\n"
        "        self.assertEqual(greet('team'), 'hi team')\n"
        "        self.assertEqual(greet('  '), 'hi guest')\n\n"
        "if __name__ == '__main__':\n"
        "    unittest.main()\n",
        encoding="utf-8",
    )
    fix_ref = store.put(
        task_id=tid,
        kind="artifact",
        name="fix.json",
        data=json.dumps(
            {
                "modified_files": ["service.py", "test_service.py"],
                "requirement_test_map": {"REQ-GREET": ["test_service.ServiceTests.test_greet"]},
                "summary": f"Trimmed blank names ({canary}).",
            }
        ),
    )["ref"]
    submit_checkpoint(repo, tid, stage="fix", artifact=fix_ref, actor="company-dev")

    rep = run(repo, task_id=tid)
    assert rep["decision"]["status"] == "pass", rep
    submit_checkpoint(repo, tid, stage="verify", artifact=rep["report_ref"], actor="company-dev")

    fin = finish_task(repo, tid)
    assert fin["completion"] == "granted", fin
    assert audit_completion_receipt(repo, fin["receipt_ref"], expected_task_id=tid)["status"] == "pass"

    # Repo must have ZERO .indraloom/ or __pycache__/ and corporate CLAUDE.md/AGENTS.md must be untouched.
    assert not (repo / ".indraloom").exists()
    assert not (repo / "__pycache__").exists()
    assert (repo / "CLAUDE.md").read_text(encoding="utf-8") == claude_original
    assert (repo / "AGENTS.md").read_text(encoding="utf-8") == agents_original

    aud = integration_audit(repo, git=True)
    assert aud["clean"] is True, aud

    # Commit and push business change while Indraloom remains installed externally.
    subprocess.run(["git", "add", "service.py", "test_service.py"], cwd=repo, check=True, capture_output=True)
    subprocess.run(
        ["git", "commit", "-m", "Handle blank greet input"], cwd=repo, check=True, capture_output=True
    )
    subprocess.run(["git", "push", "origin", "HEAD"], cwd=repo, check=True, capture_output=True)

    status_after = subprocess.run(
        ["git", "status", "--porcelain=v2", "--ignored", "-uall"],
        cwd=repo,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    assert status_after == "", status_after

    # Clean uninstall preserves evidence until explicit purge(confirm=True).
    uninstall_integration(repo, install_id=iid, preview_only=False)
    purge_integration(repo, confirm=True)

    return {
        "demo": "v23_company_repo_external",
        "status": "pass",
        "install_id": iid,
        "task_id": tid,
        "receipt_id": fin["receipt"]["receipt_id"],
        "git_clean": True,
    }


if __name__ == "__main__":
    print(json.dumps(run_demo(), indent=2))
