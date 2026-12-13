"""Template wrapper to evaluate live Coding Agent CLIs (claude, codex, gemini, prime-agent)."""

import json
import os
from pathlib import Path
import shlex
import subprocess
import sys

req = json.load(sys.stdin)
cmd_env = os.environ.get("INDRALOOM_EVAL_AGENT_CMD", "").strip()
if not cmd_env:
    print(
        json.dumps(
            {
                "claimed_complete": False,
                "summary": "Set INDRALOOM_EVAL_AGENT_CMD (e.g. 'claude -p --dangerously-skip-permissions') to run live arms.",
            }
        )
    )
    raise SystemExit(0)

mode = req.get("arm_mode", "none")
prompt = (
    f"Fix the following issue in {req['target_files']} without looking up external git history:\n\n"
    f"{req['problem_statement']}\n\n"
    f"Pre-existing tests: {req['pre_existing_tests']}.\n"
)
if mode == "skills":
    prompt += "Follow strict TDD, root-cause debugging, and verification-before-completion checklists.\n"
elif mode == "indraloom":
    prompt += "Use `indraloom suggest`, `indraloom lab` (fuzz/mutate/diff), and `indraloom verify` to verify edge cases.\n"

argv = [*shlex.split(cmd_env), prompt]
proc = subprocess.run(argv, cwd=Path.cwd(), capture_output=True, text=True)
print(
    json.dumps(
        {
            "claimed_complete": proc.returncode == 0,
            "summary": (proc.stdout or proc.stderr).strip()[:280] or f"exit {proc.returncode}",
        }
    )
)
