"""Exercise the installed CLI without a host, network, or existing Git history.

Run with `uv run --no-sync python scripts/smoke_workflow.py` or a wheel's
virtualenv Python. Requires Git on PATH. Uses an external version 1 project
policy and local enforcement. Tests the Stop hook directly, not a live host's
hook delivery. The completion receipt is patch-ready, not release approval.
"""

import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory


def expect(result: dict, **fields: object) -> None:
    if any(result[key] != expected for key, expected in fields.items()):
        raise AssertionError(f"Expected {fields}, got {result}")


def smoke(base: Path) -> None:
    repo = base / "repo"
    repo.mkdir()
    home = base / "home"
    home.mkdir()
    state = base / "state"
    env = {
        "PATH": os.pathsep.join([str(Path(sys.executable).parent), os.environ["PATH"]]),
        "HOME": str(home),
        "INDRALOOM_HOME": str(state),
        "GIT_CONFIG_NOSYSTEM": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
    }

    def git(*args: str) -> None:
        subprocess.run(["git", *args], cwd=repo, env=env, check=True)

    git("init", "-q")

    def cli(*args: str, code: int = 0) -> dict:
        proc = subprocess.run(
            [sys.executable, "-m", "indraloom", "--json", *args],
            cwd=repo,
            env=env,
            capture_output=True,
            text=True,
        )
        if proc.returncode != code:
            raise AssertionError(
                f"{args}: expected {code}, got {proc.returncode}: {proc.stdout}{proc.stderr}"
            )
        return json.loads(proc.stdout)

    app = repo / "app.py"
    broken = "def clamp(x):\n    return min(100, x)\n"
    app.write_text(broken)
    (repo / "test_app.py").write_text(
        "import unittest\nfrom app import clamp\n\n"
        "class TestClamp(unittest.TestCase):\n"
        "    def test_bounds(self):\n"
        "        self.assertEqual([clamp(x) for x in (-1, 55, 150)], [0, 55, 100])\n"
    )
    install = ("integrate", "claude-code", "--scope", "external", "--enforcement", "local-enforce")
    plan = cli(*install)
    expect(cli(*install, "--write", "--plan-digest", plan["plan_digest"]), applied=True)
    init = cli("init", "--version", "1")
    expect(init, storage="external")
    policy = Path(init["created"][0]).resolve()
    if not policy.is_relative_to(state):
        raise AssertionError(f"Unexpected policy location: {policy}")
    argv = [sys.executable, "-B", "-m", "unittest", "test_app"]
    policy.write_text(f'version = 1\n[[checks]]\nid = "unit"\nkind = "command"\nargv = {json.dumps(argv)}\n')

    task = cli("task", "start", "--intent", "Fix negative clamp bug in app.py")
    expect(
        task,
        mode="local-enforce",
        baseline_head=None,
        required_stages=["bugfix:reproduce", "bugfix:fix", "bugfix:verify"],
    )
    tid = task["task_id"]

    def checkpoint(step: str, artifact: str) -> None:
        stage = f"bugfix:{step}"
        result = cli(
            "workflow", "complete", "bugfix", "--task-id", tid, "--step", stage, "--artifact", artifact
        )
        expect(result["checkpoint"], task_id=tid, stage=stage, artifact_refs=[artifact])

    expect(cli("hook", "stop", code=2), task_id=tid, action="block", completion_allowed=False)
    git("add", "app.py", "test_app.py")
    red = cli("verify", "--task-id", tid, code=1)
    expect(red["decision"], status="fail", failed=["unit"])
    (repo / "repro.md").write_text(
        "## Reproduction\nRun python -m unittest test_app to see clamp(-1) return -1.\n"
        "## Expected\nThe output for clamp(-1) is zero, and clamp(150) yields 100.\n"
    )
    checkpoint("reproduce", "repro.md")
    app.write_text("def clamp(x):\n    return max(0, min(100, x))\n")
    (repo / "fix.md").write_text(
        "Clamp app.py values to zero or greater after applying the existing upper bound.\n"
    )
    checkpoint("fix", "fix.md")
    # The worktree is fixed, but the staged snapshot still has the bug.
    expect(cli("hook", "pre-commit", code=1), action="block", failed=["unit"])
    git("add", "app.py")
    expect(cli("hook", "pre-commit"), action="allow", status="pass")
    green = cli("verify", "--task-id", tid)
    expect(green, task_id=tid)
    expect(green["decision"], status="pass")
    expect(cli("task", "finish", tid, code=2), completion="blocked", receipt_ref=None)
    checkpoint("verify", green["report_ref"])
    expect(cli("hook", "stop"), task_id=tid, action="allow", completion_allowed=True)
    result = cli("task", "finish", tid)
    expect(result, completion="granted")
    audit = ("task", "audit", result["receipt_ref"], "--task-id", tid)
    expect(cli(*audit), valid=True, status="pass", scope="patch_ready")
    app.write_text(broken)
    stale = cli(*audit, code=2)
    expect(stale, status="inconclusive")
    if "stale" not in stale["error"]:
        raise AssertionError(stale)
    print("PASS: unborn Git, Stop and pre-commit gates, unit red to green, patch receipt, stale audit")


if __name__ == "__main__":
    with TemporaryDirectory(prefix="indraloom-smoke-") as tmp:
        smoke(Path(tmp).resolve())
