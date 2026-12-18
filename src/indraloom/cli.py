"""Indraloom CLI: the same interface for terminals, agents and CI."""

import argparse
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from . import __version__
from .catalog import catalog, render_guidance, search
from .config import KINDS, load, verification_config_missing
from .core import explain, plan, run
from .workflow import list_workflows, workflow

_TASK_ID_LIKE_RE = re.compile(r"^(?:task|tsk)-[A-Za-z0-9_-]+$")

STARTER_V1 = """version = 1

# Runs are inconclusive until you define a project-specific check.
# Example for a Python project with pytest installed:
# [[checks]]
# id = "tests"
# kind = "junit"
# argv = ["python", "-m", "pytest", "--junitxml={junit}"]
# expected_ids = ["tests.test_example.test_public_behavior"]
"""

STARTER_V2 = """version = 2

[assurance]
manifest = "assurance/manifest.json"
mode = "{mode}"

# Runs remain inconclusive until [[checks]] are configured and required
# obligations are bound in assurance/manifest.json.
# Keep version = 2 and mode = "enforce" (never downgrade to weaken checks).
"""

STARTER_MANIFEST_V2 = """{
  "schema": "indraloom.assurance.manifest/v2",
  "requirements": [],
  "invariants": [],
  "obligations": []
}
"""


def parser():
    p = argparse.ArgumentParser(prog="indraloom", description="Plan, execute and verify engineering work.")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument(
        "--root", type=Path, default=Path.cwd(), help="project directory (default: current directory)"
    )
    p.add_argument("--json", action="store_true", help="machine-readable output")
    commands = p.add_subparsers(dest="command", required=True)
    init_p = commands.add_parser("init", help="create an empty policy without overwriting")
    init_p.add_argument(
        "--version",
        dest="policy_version",
        type=int,
        choices=[1, 2],
        default=2,
        help="policy schema version to initialize (default: 2)",
    )
    init_p.add_argument(
        "--mode",
        choices=["enforce", "observe"],
        default="enforce",
        help="assurance mode for version = 2 policies (default: enforce)",
    )
    init_p.add_argument(
        "--export-to-repo",
        action="store_true",
        help="explicitly write starter config/manifest into repo checkout even in external mode",
    )
    commands.add_parser("inspect", help="list installed capabilities and configured checks")
    capability_p = commands.add_parser("capability", help="manage worktree discovery capabilities")
    capability_sub = capability_p.add_subparsers(dest="capability_action", required=True)
    register_p = capability_sub.add_parser("register", help="register an analyzer without executing it")
    register_p.add_argument("manifest", help="manifest path relative to the project root")
    validate_p = capability_sub.add_parser(
        "validate", help="check configuration and digests without executing"
    )
    validate_p.add_argument("id")
    run_p = capability_sub.add_parser("run", help="execute a registered analyzer and record its proposals")
    run_p.add_argument("id")
    capability_sub.add_parser("list", help="list registered analyzers and recorded proposals (read-only)")
    q = commands.add_parser("search", help="find capability guides")
    q.add_argument("query", nargs="+")
    q.add_argument("--limit", type=int, default=5)
    q = commands.add_parser("show", help="load one capability")
    q.add_argument("id")
    q.add_argument("--level", choices=["native", "assisted", "guided"])
    q = commands.add_parser("suggest", help="detect stack and suggest capabilities or next actions")
    q.add_argument("--base")
    q.add_argument("--limit", type=int, default=6)
    for cmd, brief in [
        ("plan", "list required checks without running them"),
        ("run", "execute trusted checks, optionally scoped"),
        ("verify", "execute the full policy and decide"),
    ]:
        sub = commands.add_parser(cmd, help=brief)
        if cmd != "verify":
            sub.add_argument("--base", help="opt into changed-path selection against Git revision")
        sub.add_argument(
            "--task",
            default="",
            help="task description or active task ID routed through monotone risk assessment",
        )
        sub.add_argument(
            "--task-id", default=None, help="explicit persistent SDLC task session ID to bind this run to"
        )
        sub.add_argument(
            "--profile",
            choices=["portable", "project", "release"],
            default="project",
            help="verification rigor profile (default: project)",
        )
        sub.add_argument(
            "--compiled-plan", type=Path, help="optional previously compiled plan JSON to validate"
        )
        if cmd == "verify":
            sub.add_argument("--policy-pin", help="require this trusted plan.policy SHA-256 before execution")
        if cmd != "plan":
            sub.add_argument("-j", "--jobs", type=int, default=1)
    q = commands.add_parser(
        "explain", help="show one recorded check or invariant provenance, not a new verdict"
    )
    q.add_argument("id")
    q.add_argument("--run", dest="run_id")
    q.add_argument("--task-id", default=None, help="optional task ID to bind provenance/evidence lookup")
    q.add_argument(
        "--invariant",
        action="store_true",
        help="explain an invariant/claim ID across manifest, approvals, evidence, and blockers",
    )
    ob_cmd = commands.add_parser(
        "obligations", help="inspect compiled assurance obligations, binding plan, and gaps (read-only)"
    )
    ob_cmd.add_argument("--task-id", default=None)
    ob_cmd.add_argument("--base", default=None)
    ob_cmd.add_argument("--profile", choices=["portable", "project", "release"], default="project")
    q = commands.add_parser("replay", help="rerun one exploration request with the current driver")
    q.add_argument("id")
    q.add_argument("--run", dest="run_id")
    q.add_argument("--case", type=int, help="zero-based case; defaults to last attempted")
    q = commands.add_parser("workflow", help="local artifact checkpoints and approvals")
    q.add_argument("action", choices=["start", "status", "complete", "next", "reset", "list"])
    q.add_argument("name", nargs="?", default="lifecycle")
    q.add_argument("--step", default="")
    q.add_argument("--artifact", default="")
    q.add_argument("--artifacts", action="append", default=[])
    q.add_argument(
        "--task-id",
        "--task",
        dest="wf_task_id",
        default=None,
        help="bind stage completion to persistent task session",
    )
    q.add_argument("--reviewer", default=None)
    q.add_argument("--author", default=None)
    q.add_argument("--reviewer-authority", default=None)
    q.add_argument("--review-decision", default=None)
    q.add_argument(
        "--review-approval", default=None, help="signed indraloom.review_approval/v1 JSON string or path"
    )
    q.add_argument("--review-signature", default=None, help="HMAC signature JSON string or path")
    q.add_argument("--review-key-env", default="INDRALOOM_REVIEW_SIGNING_KEY")
    q.add_argument("--trust-level", default="interactive_user")
    q.add_argument("--actor", default="agent")
    q.add_argument("--approve", action="store_true")
    q.add_argument("--batch", default=None, help="JSON list or path to JSON list of stage checkpoint dicts")
    q.add_argument("--allow-partial", action="store_true", help="commit prefix of ready stages in --batch")

    rev_cmd = commands.add_parser("review", help="trusted independent review signing helpers")
    rev_sub = rev_cmd.add_subparsers(dest="review_action", required=True)
    rev_sign = rev_sub.add_parser("sign", help="sign a bound indraloom.review_approval/v1 record")
    rev_sign.add_argument("--task-id", required=True)
    rev_sign.add_argument("--stage", required=True)
    rev_sign.add_argument("--artifact", required=True)
    rev_sign.add_argument("--reviewer", required=True)
    rev_sign.add_argument("--authority", default="maintainer")
    rev_sign.add_argument("--decision", default="approve")
    rev_sign.add_argument("--review-scope", default=None)
    rev_sign.add_argument("--key-env", default="INDRALOOM_REVIEW_SIGNING_KEY")
    rev_sign.add_argument("--target-digest", default=None)
    rev_sign.add_argument("--spec-ref", default=None)
    rev_sign.add_argument("--workflow", default=None)
    rev_rec = rev_sub.add_parser(
        "record", help="build an unsigned agent review record (agent_independent or self_review)"
    )
    rev_rec.add_argument("--task-id", required=True)
    rev_rec.add_argument("--stage", required=True)
    rev_rec.add_argument("--level", choices=["agent_independent", "self_review"], default="agent_independent")
    rev_rec.add_argument("--reviewer", default=None, help="reviewer subagent id (agent_independent)")
    rev_rec.add_argument("--findings", required=True, help="JSON array string or path to findings JSON")
    rev_rec.add_argument("--decision", default="approve")
    rev_rec.add_argument("--self-review-reason", default=None)
    rev_rec.add_argument("--review-scope", default=None)
    rev_rec.add_argument("--spec-ref", default=None)
    rev_rec.add_argument("--workflow", default=None)
    commands.add_parser("bench", help="evaluate command variants with an offline oracle").add_argument(
        "manifest", type=Path
    )
    q = commands.add_parser("impact", help="inspect changed files and Python/JS/TS dependents")
    q.add_argument("--base", default="HEAD")
    q = commands.add_parser("handoff", help="prepare a bounded brief for a ready step")
    q.add_argument("name", nargs="?", default="lifecycle")
    q.add_argument("--step", default="")
    q.add_argument("--budget", type=int, default=3000)
    q.add_argument("--level", choices=["native", "assisted", "guided"], default="assisted")
    q = commands.add_parser("scaffold", help="write a new capability-specific brief")
    q.add_argument("capability")
    q.add_argument("path", type=Path)
    q.add_argument("--task-id", default=None)
    q.add_argument(
        "--export-to-repo", action="store_true", help="consent to write scaffold into repo checkout"
    )
    q = commands.add_parser("derive", help="derive reviewable contracts from Python source and examples")
    q.add_argument("source", type=Path)
    q.add_argument("--requirements", type=Path)
    q.add_argument("--out", type=Path)
    q = commands.add_parser("audit", help="check a full passing run and optionally its external digest")
    q.add_argument("report", type=Path)
    q.add_argument("--sha256")
    q.add_argument("--policy-pin")
    q.add_argument("--attestation", type=Path)
    q.add_argument("--key-env")
    at = commands.add_parser("attest", help="emit a tamper-evident attestation for a fresh full pass")
    at.add_argument("report", type=Path)
    at.add_argument("--out", type=Path)
    at.add_argument("--key-env")
    lab_cmd = commands.add_parser("lab", help="run ad-hoc verification primitives without indraloom.toml")
    lab_sub = lab_cmd.add_subparsers(dest="lab_action", required=True)
    lc = lab_sub.add_parser("check", help="execute a raw JSON check specification")
    lc.add_argument("--spec", required=True, help="JSON string or - for stdin")
    lu = lab_sub.add_parser("ui", help="run a live browser layout/a11y audit on a local HTML file")
    lu.add_argument("path")
    lu.add_argument("--widths", default="375,1280")
    lu.add_argument("--height", type=int, default=800)
    lu.add_argument("--tokens")
    lm = lab_sub.add_parser(
        "mutate", help="run Python AST mutation testing on a target file (pass command after --)"
    )
    lm.add_argument("source")
    lm.add_argument("--fingerprint", required=True)
    lm.add_argument("--include", action="append", default=[])
    lm.add_argument("--limit", type=int, default=20)
    lf = lab_sub.add_parser("fuzz", help="run Hypothesis property search on a Python driver")
    lf.add_argument("driver")
    lf.add_argument("--domains", required=True, help="JSON object of field domains")
    lf.add_argument("--cases", type=int, default=100)
    lf.add_argument("--seed", type=int, default=0)
    ld = lab_sub.add_parser("diff", help="run differential comparison between reference and candidate")
    ld.add_argument("--ref", required=True, help="JSON array argv")
    ld.add_argument("--cand", required=True, help="JSON array argv")
    ld.add_argument("--cases", required=True, help="JSON array of cases")
    cr = commands.add_parser("crystallize", help="save a failing run or lab counterexample into regressions")
    cr.add_argument("--run", dest="run_id")
    cr.add_argument("--check", dest="check_id")
    cr.add_argument("--lab", dest="lab_id")
    cr.add_argument("--name")
    cr.add_argument("--note", default="")
    cr.add_argument("--overwrite", action="store_true")
    dg = commands.add_parser("design", help="design baseline operations")
    dg_sub = dg.add_subparsers(dest="design_action", required=True)
    dp = dg_sub.add_parser(
        "promote", help="promote screenshots from a recorded run into a baseline directory"
    )
    dp.add_argument("--check", required=True)
    dp.add_argument("--to", required=True)
    dp.add_argument("--run", dest="run_id")
    ig = commands.add_parser(
        "integrate", help="preview or apply host-native MCP, hook, rule, and CI configurations"
    )
    ig.add_argument(
        "host",
        choices=[
            "claude-code",
            "cursor",
            "codex",
            "gemini-cli",
            "opencode",
            "prime-agent",
            "antigravity",
            "git-hooks",
            "github-actions",
            "all",
        ],
    )
    ig.add_argument(
        "--scope",
        choices=["external", "local-files", "shared"],
        default="external",
        help="installation scope (default: external zero-repo-trace mode)",
    )
    ig.add_argument(
        "--enforcement",
        choices=["advisory", "local-enforce", "team-enforce"],
        default="local-enforce",
        help="enforcement strictness (default: local-enforce)",
    )
    ig.add_argument(
        "--plan-digest", default=None, help="preview plan_digest confirming exact transactional write"
    )
    ig.add_argument(
        "--confirm-local-files", action="store_true", help="explicitly confirm opt-in local-files mode"
    )
    ig.add_argument(
        "--sidecar-path", default=None, help="explicit repo-relative sidecar path for local-files mode"
    )
    ig.add_argument("--write", action="store_true", help="apply previewed changes transactionally")

    intg = commands.add_parser("integration", help="inspect, audit, update, uninstall, or purge integrations")
    intg_sub = intg.add_subparsers(dest="intg_action", required=True)
    intg_sub.add_parser("status", help="show installed integrations and capability levels")
    intg_au = intg_sub.add_parser("audit", help="audit git/exclude/host drift without mutating files")
    intg_au.add_argument("--git", action="store_true", help="run read-only Git cleanliness and index checks")
    intg_up = intg_sub.add_parser("update", help="re-apply an existing installation cleanly")
    intg_up.add_argument("--id", dest="install_id", required=True)
    intg_up.add_argument("--plan-digest", default=None)
    intg_up.add_argument("--confirm-local-files", action="store_true")
    intg_un = intg_sub.add_parser("uninstall", help="preview or remove an installed integration cleanly")
    intg_un.add_argument("--id", dest="install_id", default=None)
    intg_un.add_argument("--write", action="store_true", help="execute removal after preview")
    intg_pg = intg_sub.add_parser("purge", help="purge external Indraloom runtime state for this repo")
    intg_pg.add_argument(
        "--confirm", action="store_true", help="required confirmation to delete evidence/state"
    )

    tsk = commands.add_parser("task", help="manage persistent SDLC task sessions, decisions, and completion")
    tsk_sub = tsk.add_subparsers(dest="task_action", required=True)
    tr = tsk_sub.add_parser("route", help="classify and compose workflow route without mutating state")
    tr.add_argument("--intent", required=True, help="task intent description (or '-' for stdin)")
    tr.add_argument("--base", default=None)
    tr.add_argument("--deliverable", default=None)
    ts = tsk_sub.add_parser("start", help="create/resume an SDLC task session and initialize workflows")
    ts.add_argument("--intent", default=None, help="task intent description (or '-' for stdin)")
    ts.add_argument("--task-id", default=None)
    ts.add_argument("--base", default=None)
    ts.add_argument("--deliverable", default=None)
    ts.add_argument("--actor", default="user")
    ts.add_argument("--request-id", default=None)
    tl = tsk_sub.add_parser("list", help="list task sessions in external runtime store")
    tl.add_argument("--active", action="store_true")
    tst = tsk_sub.add_parser("status", help="inspect task status, readiness, blockers, and completion state")
    tst.add_argument("task_id", nargs="?", default=None)
    tn = tsk_sub.add_parser("next", help="get bounded next-step SDLC handoff packet")
    tn.add_argument("task_id", nargs="?", default=None)
    tn.add_argument("--level", choices=["native", "assisted", "guided"], default=None)
    tn.add_argument("--budget", type=int, default=3000)
    tn.add_argument("--page", type=int, default=1)
    tn.add_argument("--cursor", default=None)
    tq = tsk_sub.add_parser("questions", help="list open or historical decision questions for a task")
    tq.add_argument("task_id", nargs="?", default=None)
    tq.add_argument("--all", dest="include_closed", action="store_true")
    ta = tsk_sub.add_parser("answer", help="record a user decision for an open task question")
    ta.add_argument("task_id", nargs="?", default=None)
    ta.add_argument("--question", required=True)
    ta.add_argument(
        "--input", dest="input_ref", default=None, help="file path containing JSON or text decision"
    )
    ta.add_argument(
        "--answer",
        dest="answer_text",
        default=None,
        help="literal JSON or text answer (never opens file paths)",
    )
    ta.add_argument("--actor", default="user")
    ta.add_argument("--role", default="user")
    ta.add_argument("--source", default="cli_interactive")
    ta.add_argument("--trust-level", default="interactive_user")
    ta.add_argument("--key-env", default="INDRALOOM_DECISION_SIGNING_KEY")
    ta.add_argument("--signature", default=None, help="HMAC signature JSON or file path proving authority")
    ta.add_argument("--supersedes", default=None)
    ta.add_argument("--declined", action="store_true")
    ta.add_argument("--decline-action", default=None)
    ta.add_argument("--unresolved-part", action="append", default=[])
    ta.add_argument("--affected-req", action="append", default=[])
    ta.add_argument("--affected-test", action="append", default=[])
    ta.add_argument("--request-id", default=None)

    task_ask = tsk_sub.add_parser("ask", help="raise a structured human decision question for a task")
    task_ask.add_argument("task_id", nargs="?", default=None)
    task_ask.add_argument("--key", required=True, help="stable decision_key")
    task_ask.add_argument("--problem", required=True)
    task_ask.add_argument("--unknown", required=True)
    task_ask.add_argument("--stage", default="lifecycle:scope")
    task_ask.add_argument("--sub-decisions", default="", help="comma-separated sub-decision keys")
    task_ask.add_argument("--option", action="append", default=[], help="option as id:label:tradeoff")
    task_ask.add_argument("--recommendation", default="confirm")
    task_ask.add_argument("--recommendation-reason", default="Default option requiring confirmation")
    task_ask.add_argument("--severity", choices=["info", "blocking", "critical"], default="blocking")
    task_ask.add_argument(
        "--authority",
        choices=["user", "domain_owner", "maintainer", "release_owner", "security_owner"],
        default="user",
    )
    task_ask.add_argument("--blocked-node", action="append", default=[])
    task_ask.add_argument("--evidence-ref", action="append", default=[])
    task_ask.add_argument("--expiry", default=None)
    task_ask.add_argument("--request-id", default=None)

    task_rules = tsk_sub.add_parser("rules", help="record pre-scope rule-to-source provenance table")
    task_rules.add_argument("task_id", nargs="?", default=None)
    task_rules.add_argument("--rules", required=True, help="JSON array string or path to rules JSON file")
    task_rules.add_argument("--actor", default="agent")
    task_rules.add_argument("--demo-mode", action="store_true")
    task_rules.add_argument("--request-id", default=None)
    tdl = tsk_sub.add_parser(
        "delegate", help="record (or --revoke) the user's delegation of stage approvals to the agent"
    )
    tdl.add_argument("task_id", nargs="?", default=None)
    tdl.add_argument("--statement", default=None, help="the user's verbatim delegation words")
    tdl.add_argument("--scope", choices=["all", "stages"], default="all")
    tdl.add_argument("--stages", default="", help="comma-separated stage ids (scope=stages or release)")
    tdl.add_argument("--exclude-stages", default="", help="comma-separated stage ids never delegated")
    tdl.add_argument("--signature", help="HMAC signature JSON from the trusted delegation signer")
    tdl.add_argument("--source", choices=("agent_relay", "user_reply"), default="agent_relay")
    tdl.add_argument("--nonce", help="nonce supplied by the delegation signer")
    tdl.add_argument("--expiry", help="UTC expiry included in the signed delegation")
    tdl.add_argument("--revoke", action="store_true")
    tdl.add_argument("--delegation-id", default=None, help="revoke only this delegation")
    tdl.add_argument("--actor", default="agent")
    tdl.add_argument("--request-id", default=None)
    tp = tsk_sub.add_parser("pause", help="pause a task session")
    tp.add_argument("task_id")
    tp.add_argument("--reason", default="")
    tp.add_argument("--actor", default="user")
    trm = tsk_sub.add_parser(
        "resume", help="resume a task session and optionally confirm worktree/branch rebind"
    )
    trm.add_argument("task_id", nargs="?", default=None)
    trm.add_argument("--rebind", action="store_true")
    trm.add_argument("--actor", default="user")
    tc = tsk_sub.add_parser("cancel", help="cancel a task session cleanly")
    tc.add_argument("task_id")
    tc.add_argument("--reason", default="")
    tc.add_argument("--actor", default="user")
    tf = tsk_sub.add_parser("finish", help="evaluate unified completion gate and mint completion receipt")
    tf.add_argument("task_id", nargs="?", default=None)
    tf.add_argument("--report", default=None)
    tf.add_argument("--release", action="store_true")
    tf.add_argument("--actor", default="runtime")
    tf.add_argument("--request-id", default=None)
    tau = tsk_sub.add_parser(
        "audit", help="re-verify a completion receipt against current repo and task state"
    )
    tau.add_argument("receipt_ref")
    tau.add_argument("--task-id", default=None)
    trep = tsk_sub.add_parser(
        "repair",
        help="list repair work items (--list), start a budgeted repair attempt, or complete/abandon an active attempt",
    )
    trep.add_argument("task_id", nargs="?", default=None)
    trep.add_argument(
        "--list", action="store_true", help="read-only listing of prioritized repair work items"
    )
    trep.add_argument("--work-item", default=None, help="explicit work_item_id to repair")
    trep.add_argument("--check", default=None, help="filter work item by check_id")
    trep.add_argument("--fingerprint", default=None, help="filter work item by failure_fingerprint")
    trep.add_argument("--actor", default="agent")
    trep.add_argument("--cost", type=float, default=0.0)
    trep.add_argument("--max-attempts-per-fp", type=int, default=3)
    trep.add_argument("--max-total-attempts", type=int, default=10)
    trep.add_argument("--max-seconds", type=float, default=None)
    trep.add_argument("--max-cost", type=float, default=None)
    trep.add_argument("--transient", action="store_true")
    trep.add_argument("--lease-ttl", type=int, default=1800)
    trep.add_argument(
        "--complete", action="store_true", help="close an active repair attempt without incrementing budget"
    )
    trep.add_argument(
        "--abandon", action="store_true", help="abandon an active repair attempt and release its lease"
    )
    trep.add_argument("--attempt-id", default=None)
    tov = tsk_sub.add_parser("override-route", help="audited route override adding or skipping stages")
    tov.add_argument("task_id")
    tov.add_argument("--add-stage", action="append", default=[])
    tov.add_argument("--skip-stage", action="append", default=[])
    tov.add_argument("--reason", required=True)
    tov.add_argument("--actor", default="maintainer")
    tov.add_argument("--authority", default="maintainer")
    hk = commands.add_parser("hook", help="run anti-laziness verification gate for agent/git hooks")
    hk.add_argument("event", choices=["stop", "pre-commit", "pre-push"])
    hk.add_argument("--ref", action="append", default=[], help="commit/ref to verify on pre-push")
    hk.add_argument("--from-stdin", action="store_true", help="read Git pre-push ref lines from stdin")
    hk.add_argument(
        "--format",
        choices=["default", "antigravity"],
        default="default",
        help="output format for stop hooks (use antigravity for Antigravity hooks.json)",
    )
    hk.add_argument(
        "--max-continuations",
        type=int,
        default=2,
        help="maximum Stop hook continuations before allowing exit (antigravity format)",
    )
    dc = commands.add_parser("doctor", help="inspect Python extras and external binaries for this project")
    dc.add_argument("--strict", action="store_true", help="require all optional capabilities too")
    dc.add_argument("--deep", action="store_true", help="launch Chromium to verify screenshot capability")
    su = commands.add_parser("setup", help="plan or install the full verification toolchain")
    su.add_argument("targets", nargs="*", help="capability or adapter names (e.g. property, browser)")
    su.add_argument(
        "--for-project", action="store_true", help="target only capabilities required by indraloom.toml"
    )
    su.add_argument(
        "--all", action="store_true", dest="all_python", help="target all auto-installable Python extras"
    )
    profiles = su.add_mutually_exclusive_group()
    profiles.add_argument("--full", action="store_true", help="target full verification toolchain (default)")
    profiles.add_argument("--minimal", action="store_true", help="explicit minimal stdlib-only profile")
    su.add_argument("--offline", action="store_true", default=None, help="use local cache without network")
    su.add_argument("--cache-dir", type=Path, help="local wheel/artifact cache directory")
    su.add_argument("--no-resume", action="store_true", help="start setup fresh instead of resuming")
    su.add_argument("--apply", action="store_true", help="execute planned installation commands")
    su.add_argument("--force-chromium", action="store_true", help="reinstall Playwright Chromium binary")
    ev = commands.add_parser("eval", help="calibrate and run historical bug benchmarks across arms")
    ev_sub = ev.add_subparsers(dest="eval_action", required=True)
    ec = ev_sub.add_parser("calibrate", help="verify negative/positive bug oracle and probe calibration")
    ec.add_argument("dataset", type=Path)
    ec.add_argument("--cases", default="", help="comma-separated case IDs")
    ec.add_argument("--out", type=Path)
    ec.add_argument(
        "--strict", action="store_true", help="enforce structured grading & failure classification"
    )
    er = ev_sub.add_parser("run", help="evaluate arms on isolated historical commits")
    er.add_argument("dataset", type=Path)
    er.add_argument("--arms", type=Path, required=True)
    er.add_argument("--cases", default="", help="comma-separated case IDs")
    er.add_argument("--out", type=Path)
    er.add_argument("--strict", action="store_true", help="enforce strict calibration and structured grading")
    er.add_argument("--require-calibration", type=Path, help="path to passing calibration.json")
    as_cmd = commands.add_parser("assess", help="read-only monotone risk assessment and obligation routing")
    as_cmd.add_argument("--task", default="")
    as_cmd.add_argument("--base")
    as_cmd.add_argument(
        "--profile",
        choices=["portable", "project", "release"],
        default="project",
        help="verification rigor profile (default: project)",
    )
    as_cmd.add_argument(
        "--compile",
        action="store_true",
        help="compile unified v2 assurance plan merging manifest and assessed obligations",
    )
    inv_cmd = commands.add_parser(
        "invariants", help="invariant discovery, proposal, review, formalization, and verification"
    )
    inv_sub = inv_cmd.add_subparsers(dest="inv_action", required=True)
    inv_scan = inv_sub.add_parser("scan", help="inspect changed code for candidate invariants (read-only)")
    inv_scan.add_argument("--task-id", required=True)
    inv_reg = inv_sub.add_parser("register", help="add a task invariant and require fresh verification")
    inv_reg.add_argument("--task-id", required=True)
    inv_reg.add_argument(
        "--file",
        required=True,
        help="JSON with invariant and plan_entry (project path, store:// ref or - for stdin)",
    )
    inv_d = inv_sub.add_parser("discover", help="propose candidate invariants without writing files")
    inv_d.add_argument("--requirements", type=Path)
    inv_d.add_argument("--source", action="append", default=[])
    inv_sub.add_parser("list", help="list stored approved invariants")
    inv_s = inv_sub.add_parser("show", help="show one stored invariant by ID")
    inv_s.add_argument("id")
    inv_p = inv_sub.add_parser("propose", help="propose a candidate invariant record (preview by default)")
    inv_p.add_argument("--id", required=True)
    inv_p.add_argument("--category", default="safety")
    inv_p.add_argument("--severity", default="critical")
    inv_p.add_argument("--scope", required=True)
    inv_p.add_argument("--predicate", required=True)
    inv_p.add_argument("--derived-from", required=True)
    inv_p.add_argument("--owner", required=True)
    inv_p.add_argument("--harm", default="Unspecified invariant violation harm")
    inv_p.add_argument("--var", action="append", default=["state"])
    inv_p.add_argument("--transition", action="append", default=["step"])
    inv_p.add_argument("--assumption", action="append", default=[])
    inv_p.add_argument("--exclude", action="append", default=[])
    inv_p.add_argument("--author", default="coding-agent")
    inv_p.add_argument("--write", action="store_true")
    inv_p.add_argument("--export-to-repo", action="store_true")
    inv_r = inv_sub.add_parser("review", help="review a proposed candidate invariant (blocks self-approval)")
    inv_r.add_argument("--candidate", required=True, help="path or store:// artifact ref")
    inv_r.add_argument("--reviewer", required=True)
    inv_r.add_argument("--decision", choices=("approve", "reject"), required=True)
    inv_r.add_argument("--rationale", required=True)
    inv_r.add_argument("--write", action="store_true")
    inv_r.add_argument(
        "--publish-approval",
        action="store_true",
        help="also publish formal approval artifact into [assurance].approvals_dir when --write and approve",
    )
    inv_r.add_argument("--export-to-repo", action="store_true")
    inv_r.add_argument("--authority", default="maintainer")
    inv_r.add_argument("--expiry", default="2099-01-01T00:00:00Z")
    inv_r.add_argument("--key-env")
    inv_c = inv_sub.add_parser(
        "challenge", help="run SMT/AST specification quality challenge on structured spec JSON"
    )
    inv_c.add_argument("--spec", type=Path, required=True)
    inv_f = inv_sub.add_parser(
        "formalize", help="generate deterministic formalization packet/skeleton (no LLM)"
    )
    inv_f.add_argument("--id", required=True)
    inv_f.add_argument("--backend", choices=("lean", "tlc"), required=True)
    inv_f.add_argument("--out", type=Path)
    inv_f.add_argument("--write", action="store_true")
    inv_f.add_argument("--export-to-repo", action="store_true")
    inv_v = inv_sub.add_parser("verify", help="verify invariants via independent core.run gate")
    inv_v.add_argument("--base")
    inv_v.add_argument("-j", "--jobs", type=int, default=1)
    inv_v.add_argument("--policy-pin")
    cov = commands.add_parser("coverage", help="evaluate and diff M2 invariant coverage matrices")
    cov_sub = cov.add_subparsers(dest="cov_action", required=True)
    cov_show = cov_sub.add_parser("show", help="show M2 coverage report or evaluate plan + observations")
    cov_show.add_argument("--report", type=Path, help="existing M2 coverage report JSON")
    cov_show.add_argument("--plan", type=Path, help="M2 coverage plan JSON")
    cov_show.add_argument("--observations", type=Path, help="observations JSON array/JSONL")
    cov_show.add_argument("--challenges", type=Path, help="optional mutant challenge results JSON")
    cov_diff = cov_sub.add_parser("diff", help="diff two M2 coverage plans/reports and detect shrinkage")
    cov_diff.add_argument("--baseline", type=Path, required=True)
    cov_diff.add_argument("--current", type=Path, required=True)

    prov = commands.add_parser("provenance", help="M3 isolated build provenance attestation and verification")
    prov_sub = prov.add_subparsers(dest="prov_action", required=True)
    prov_bld = prov_sub.add_parser("build", help="build in isolated workspace and sign M3 statement")
    prov_bld.add_argument("--recipe", type=Path, required=True)
    prov_bld.add_argument("--trust-policy", type=Path, required=True)
    prov_bld.add_argument("--snapshot", type=Path)
    prov_bld.add_argument("--output-dir", type=Path)
    prov_ver = prov_sub.add_parser("verify", help="verify M3 build provenance statement and stage artifact")
    prov_ver.add_argument("--statement", type=Path, required=True)
    prov_ver.add_argument("--expected-materials", type=Path, required=True)
    prov_ver.add_argument("--product", type=Path, required=True)
    prov_ver.add_argument("--trust-root", type=Path, required=True)
    prov_ver.add_argument("--staging-dir", type=Path)

    drt_p = commands.add_parser("drt", help="M4 differential random testing replay, crystallize, and corpus")
    drt_sub = drt_p.add_subparsers(dest="drt_action", required=True)
    drt_rep = drt_sub.add_parser("replay", help="replay one saved DRT counterexample case JSON")
    drt_rep.add_argument("--case", type=Path, required=True)
    drt_rep.add_argument("--ref-cmd", required=True, help="JSON argv list for reference side")
    drt_rep.add_argument("--cand-cmd", required=True, help="JSON argv list for candidate side")
    drt_rep.add_argument("--mode", choices=("reproduce", "verify_fix"), default="reproduce")
    drt_rep.add_argument("--repeat", type=int, default=2)
    drt_cry = drt_sub.add_parser("crystallize", help="persist a DRT counterexample record append-only")
    drt_cry.add_argument("--case", type=Path, required=True)
    drt_cry.add_argument("--corpus-dir", type=Path, default=None)
    drt_cry.add_argument("--name")
    drt_cor = drt_sub.add_parser("replay-corpus", help="replay an entire DRT regression corpus directory")
    drt_cor.add_argument("--corpus-dir", type=Path, default=None)
    drt_cor.add_argument("--ref-cmd", required=True, help="JSON argv list for reference side")
    drt_cor.add_argument("--cand-cmd", required=True, help="JSON argv list for candidate side")
    drt_cor.add_argument("--mode", choices=("verify_fix", "reproduce"), default="verify_fix")

    sup_p = commands.add_parser(
        "supervise", help="run a host command under external completion supervision (pass command after --)"
    )
    sup_p.add_argument("--task-id", required=True)
    sup_p.add_argument("--require-completion", action="store_true")
    sup_p.add_argument("--release", action="store_true")
    sup_p.add_argument("--actor", default="agent")

    mig_p = commands.add_parser(
        "migrate", help="inspect, apply, or roll back state migration from v2.3 to v2.3.1"
    )
    mig_p.add_argument("--dry-run", action="store_true")
    mig_p.add_argument("--rollback", type=Path, default=None, help="path to migration manifest to roll back")
    mig_p.add_argument("--out", type=Path, default=None)

    commands.add_parser("mcp", help="serve discovery and planning via stdio")
    return p


def dispatch(a):
    root = a.root.resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Project root must be a directory")
    cmd = a.command
    if cmd == "capability":
        from .capabilities import list_capabilities, register, run_capability, validate

        if a.capability_action == "register":
            return register(root, a.manifest)
        if a.capability_action == "validate":
            return validate(root, a.id)
        if a.capability_action == "run":
            return run_capability(root, a.id)
        return list_capabilities(root)
    if cmd == "audit":
        from .core import require_pass, resolve_report_path
        from .governance import verify_attestation
        import hashlib

        require_pass(root, str(a.report))
        report_file, _ = resolve_report_path(root, str(a.report))
        result = hashlib.sha256(report_file.read_bytes()).hexdigest()
        if a.sha256 is not None and a.sha256 != result:
            raise ValueError("External report digest mismatch")
        if a.policy_pin is not None:
            rep = json.loads(report_file.read_text(encoding="utf-8"))
            if rep["plan"]["policy"] != a.policy_pin:
                raise ValueError("Report policy does not match --policy-pin")
        signed = False
        if a.attestation is not None:
            att = verify_attestation(
                root,
                a.attestation,
                expected_report=a.report,
                key_env=a.key_env,
                policy_pin=a.policy_pin,
            )
            if att["report_sha256"] != result:
                raise ValueError("Attestation does not match the audited report")
            signed = att["signed"]
        return {
            "status": "pass",
            "sha256": result,
            "externally_pinned": a.sha256 is not None,
            "attested": a.attestation is not None,
            "signed": signed,
        }
    if cmd == "attest":
        from .governance import attest

        return attest(root, str(a.report), key_env=a.key_env, out=a.out)
    if cmd == "impact":
        from .impact import impact
        from .core import changes

        return impact(root, changes(root, a.base))
    if cmd == "derive":
        from .derive import derive

        return derive(root, a.source, a.requirements, a.out)
    if cmd in ("handoff", "scaffold"):
        from .handoff import handoff, scaffold

        if cmd == "handoff":
            return handoff(root, a.name, a.step, a.budget, level=a.level)
        from .storage import active_storage_mode

        ext_draft = active_storage_mode(root) == "external" and not getattr(a, "export_to_repo", False)
        return scaffold(
            root,
            a.capability,
            a.path,
            external_draft=ext_draft,
            export_consent=bool(getattr(a, "export_to_repo", False)),
            task_id=getattr(a, "task_id", None),
        )
    if cmd == "suggest":
        from .detect import suggest

        return suggest(root, a.base, a.limit)
    if cmd == "init":
        from .storage import active_storage_mode, external_config_file, write_external_config

        if active_storage_mode(root) == "external" and not getattr(a, "export_to_repo", False):
            cfg_target = external_config_file(root)
            if cfg_target.exists():
                raise FileExistsError(f"External policy already exists: {cfg_target}")
            if a.policy_version == 1:
                written = write_external_config(root, STARTER_V1)
                return {
                    "created": [str(written["config"])],
                    "storage": "external",
                    "version": 1,
                    "next": "Define [[checks]] in external config, then run indraloom plan.",
                }
            written = write_external_config(
                root,
                STARTER_V2.format(mode=a.mode),
                manifest_obj=json.loads(STARTER_MANIFEST_V2),
            )
            return {
                "created": [str(written["config"]), str(written["manifest"])],
                "storage": "external",
                "version": 2,
                "mode": a.mode,
                "next": "Define [[checks]] and obligations in external overlay without modifying checkout.",
            }
        with (root / "indraloom.toml").open("x", encoding="utf-8") as f:
            if a.policy_version == 1:
                f.write(STARTER_V1)
                return {
                    "created": "indraloom.toml",
                    "version": 1,
                    "next": "Define [[checks]] in indraloom.toml, then run indraloom plan.",
                }
            f.write(STARTER_V2.format(mode=a.mode))
        created = ["indraloom.toml"]
        ass_dir = root / "assurance"
        if ass_dir.is_symlink():
            raise ValueError("Refusing symlink assurance directory")
        ass_dir.mkdir(parents=True, exist_ok=True)
        manifest_path = ass_dir / "manifest.json"
        if manifest_path.is_symlink():
            raise ValueError("Refusing symlink assurance/manifest.json")
        if not manifest_path.exists():
            manifest_path.write_text(STARTER_MANIFEST_V2, encoding="utf-8")
            created.append("assurance/manifest.json")
        return {
            "created": created,
            "version": 2,
            "mode": a.mode,
            "next": "Define [[checks]] in indraloom.toml and bind required obligations in assurance/manifest.json, then run indraloom verify.",
        }
    if cmd == "inspect":
        from .detect import detect_stack
        from .doctor import doctor

        doc = doctor(root)
        checks = []
        policy_error = None
        if (root / "indraloom.toml").exists():
            try:
                checks = list(load(root)["checks"])
            except ValueError as exc:
                policy_error = str(exc)
        out = {
            "version": __version__,
            "stack": detect_stack(root),
            "capabilities": [e["id"] for e in catalog(root)],
            "adapters": sorted(KINDS),
            "workflows": [w["name"] for w in list_workflows(root)],
            "checks": checks,
            "missing_for_project": doc["missing_for_project"],
            "missing_optional": doc["missing_optional"],
        }
        if policy_error is not None:
            out["policy_error"] = policy_error
        return out
    if cmd == "search":
        return [
            {k: c[k] for k in ("id", "title", "summary")} for c in search(root, " ".join(a.query), a.limit)
        ]
    if cmd == "show":
        for item in catalog(root):
            if item["id"] == a.id:
                return render_guidance(item, a.level) if a.level else item
        raise ValueError("Unknown capability: " + a.id)
    if cmd in ("plan", "run", "verify"):
        cp = (
            json.loads(
                (a.compiled_plan if a.compiled_plan.is_absolute() else root / a.compiled_plan).read_text(
                    encoding="utf-8"
                )
            )
            if getattr(a, "compiled_plan", None) is not None
            else None
        )
        eff_task = a.task
        eff_task_id = getattr(a, "task_id", None)
        if eff_task_id is not None:
            from .tasks import load_task

            t_obj = load_task(root, eff_task_id)
            if eff_task and eff_task.strip() != str(t_obj["intent"]).strip():
                raise ValueError(
                    f"Conflicting --task intent and --task-id {eff_task_id!r}; omit --task or match pinned intent"
                )
            eff_task = t_obj["intent"]
        elif eff_task and _TASK_ID_LIKE_RE.fullmatch(eff_task.strip()):
            raise ValueError(
                f"Task identifier {eff_task!r} must be passed via --task-id, not --task (--task expects an intent string)."
            )
        if cmd == "plan":
            return plan(root, a.base, task=eff_task, profile=a.profile, compiled_plan=cp, task_id=eff_task_id)
        res = run(
            root,
            getattr(a, "base", None),
            a.jobs,
            policy_pin=getattr(a, "policy_pin", None),
            task=eff_task,
            profile=a.profile,
            compiled_plan=cp,
            task_id=eff_task_id,
        )
        dec = res.get("decision") or {}
        if dec.get("status") in ("fail", "inconclusive") or (
            (dec.get("assurance") or {}).get("unbound_required_obligations")
        ):
            from .handoff import resolve_next_guidance

            res["guidance"] = resolve_next_guidance(
                root,
                task_id=eff_task_id,
                report=res,
                require_task=False,
            )
        elif eff_task_id:
            from .invariant_signals import discovery_hint, invariant_signals

            candidates = invariant_signals(root, t_obj)
            if candidates:
                res["invariant_discovery"] = discovery_hint(eff_task_id, candidates)
        return res
    if cmd == "obligations":
        from .assurance.compiler import compile_assurance_plan

        task_intent = ""
        if getattr(a, "task_id", None):
            from .tasks import load_task

            task_intent = load_task(root, a.task_id)["intent"]
        return compile_assurance_plan(
            root, base=a.base, task=task_intent, profile=a.profile, task_id=a.task_id
        )
    if cmd == "explain":
        if getattr(a, "invariant", False):
            from .assurance.compiler import compile_assurance_plan
            from .assurance.evidence_types import trace_claim_graph
            from .assurance.store import AssuranceStore
            from .storage import ExternalArtifactStore, is_store_ref, runtime_subdir

            task_intent = ""
            task_decisions: list[dict] = []
            task_ver_ref: str | None = None
            if getattr(a, "task_id", None):
                from .decisions import list_decisions
                from .tasks import load_task

                t_obj = load_task(root, a.task_id)
                task_intent = str(t_obj.get("intent") or "")
                task_decisions = list_decisions(root, a.task_id)
                lv = t_obj.get("last_verification")
                if isinstance(lv, dict) and lv.get("report_ref"):
                    task_ver_ref = str(lv["report_ref"])

            compiled = compile_assurance_plan(root, task=task_intent, task_id=a.task_id)
            obs = [
                o
                for o in compiled.get("obligations", [])
                if o.get("invariant_id") == a.id or o.get("id") == a.id
            ]
            invs = [
                r for r in AssuranceStore(root).load_approved_records("invariants") if r.get("id") == a.id
            ]
            run_id = a.run_id
            runs_dir = runtime_subdir(root, "runs")
            report_data = None
            if run_id:
                rp = runs_dir / run_id / "report.json"
                if rp.is_file():
                    report_data = json.loads(rp.read_text(encoding="utf-8"))
            elif task_ver_ref:
                if is_store_ref(task_ver_ref):
                    bp, _ = ExternalArtifactStore(root).resolve(task_ver_ref, expected_task_id=a.task_id)
                    report_data = json.loads(bp.read_text(encoding="utf-8"))
                elif (root / task_ver_ref).is_file():
                    report_data = json.loads((root / task_ver_ref).read_text(encoding="utf-8"))
            elif not a.task_id and runs_dir.is_dir():
                cands = sorted(runs_dir.glob("*/report.json"))
                if cands:
                    report_data = json.loads(cands[-1].read_text(encoding="utf-8"))
            if (
                report_data
                and a.task_id
                and (
                    report_data.get("task_id") != a.task_id
                    or report_data["plan"].get("discovered_invariants")
                    != compiled.get("discovered_invariants")
                )
            ):
                report_data = None
            check_ids = {cid for o in obs for cid in (o.get("checks") or [])}
            used_ev = []
            rejected_ev = []
            if report_data:
                for ev in report_data.get("evidence", []):
                    if ev.get("id") in check_ids:
                        if ev.get("status") == "pass":
                            used_ev.append(ev)
                        else:
                            rejected_ev.append(ev)
            gaps = [
                g for g in compiled.get("unbound_required_obligations", []) if g in {o.get("id") for o in obs}
            ]
            eff_report = (
                dict(report_data)
                if isinstance(report_data, dict)
                else {"plan": {"assurance": compiled}, "evidence": [], "decision": {}}
            )
            bp_raw = compiled.get("binding_plan")
            bp_entries = (
                list(bp_raw.get("entries") or [])
                if isinstance(bp_raw, dict)
                else (list(bp_raw) if isinstance(bp_raw, list) else [])
            )
            graph = trace_claim_graph(
                eff_report,
                a.id,
                intent=task_intent or None,
                decisions=task_decisions or None,
                binding_plan=bp_raw if isinstance(bp_raw, dict) else None,
            )
            return {
                "status": "pass" if obs or invs else "inconclusive",
                "invariant_id": a.id,
                "approved_revisions": [
                    {
                        "id": r["id"],
                        "revision": r["revision"],
                        "digest": r.get("digest"),
                        "state": r.get("body", {}).get("state"),
                    }
                    for r in invs
                ],
                "obligations": obs,
                "binding_plan": [
                    b
                    for b in bp_entries
                    if isinstance(b, dict) and b.get("obligation_id") in {o.get("id") for o in obs}
                ],
                "trace_graph": graph,
                "used_evidence": used_ev,
                "rejected_evidence": rejected_ev,
                "unbound_gaps": gaps,
                "next_action": f"indraloom verify --task-id {a.task_id}"
                if (not gaps and getattr(a, "task_id", None))
                else ("indraloom verify" if not gaps else f"Bind missing obligations: {', '.join(gaps)}"),
            }
        return explain(root, a.id, a.run_id)
    if cmd == "replay":
        from .exploration import replay
        from .storage import run_in_isolated_workspace, runtime_subdir

        check = load(root)["checks"].get(a.id)
        if not check or check["kind"] not in ("stateful", "fault", "property"):
            raise ValueError("Replay requires an exploration check")
        recorded = explain(root, a.id, a.run_id)
        case = a.case
        if case is None:
            case = int(recorded["evidence"]["details"]["case_dir"].removeprefix("case-"))
        if case < 0:
            raise ValueError("Case must be nonnegative")
        folder = runtime_subdir(root, "runs") / recorded["run"] / a.id
        path = folder / f"case-{case:04d}" / "request.json"
        if path.resolve() != path:
            raise ValueError("Unexpected symlink in case path")
        request = json.loads(path.read_text(encoding="utf-8"))

        def _run_replay(snap_root: Path, iso_env: dict[str, str]) -> dict:
            out_dir = Path(iso_env["TMPDIR"]) / "replay-out"
            out_dir.mkdir(parents=True, exist_ok=True)
            return replay(check, snap_root, out_dir, request)

        res_rep = run_in_isolated_workspace(root, _run_replay)
        return res_rep | {"original_tree": recorded["fresh_tree"]}
    if cmd == "review":
        if a.review_action == "sign":
            from .checkpoints import sign_review_approval

            return sign_review_approval(
                root,
                a.task_id,
                stage=a.stage,
                artifact=a.artifact,
                reviewer=a.reviewer,
                authority=a.authority,
                decision=a.decision,
                review_scope=a.review_scope,
                key_env=a.key_env,
                target_digest=a.target_digest,
                spec_ref=a.spec_ref,
                workflow_name=a.workflow,
            )
        if a.review_action == "record":
            from .checkpoints import build_agent_review

            raw_f = a.findings
            f_path = Path(raw_f) if Path(raw_f).is_absolute() else (root / raw_f)
            findings = json.loads(f_path.read_text(encoding="utf-8") if f_path.is_file() else raw_f)
            if not isinstance(findings, list):
                raise ValueError("--findings must decode to a JSON array")
            return build_agent_review(
                root,
                a.task_id,
                stage=a.stage,
                findings=findings,
                level=a.level,
                reviewer=a.reviewer,
                decision=a.decision,
                self_review_reason=a.self_review_reason,
                review_scope=a.review_scope,
                spec_ref=a.spec_ref,
                workflow_name=a.workflow,
            )
    if cmd == "workflow":
        if a.action == "list":
            return {"workflows": list_workflows(root)}
        if (
            a.action == "complete"
            and getattr(a, "batch", None) is not None
            and not getattr(a, "wf_task_id", None)
        ):
            raise ValueError("workflow complete --batch requires --task-id")
        if a.action == "complete" and getattr(a, "wf_task_id", None):
            from .checkpoints import submit_checkpoint, submit_checkpoints_batch

            rev_id = None
            if getattr(a, "review_approval", None):
                raw_ra = str(a.review_approval)
                ra_p = Path(raw_ra) if Path(raw_ra).is_absolute() else (root / raw_ra)
                rev_id = json.loads(ra_p.read_text(encoding="utf-8") if ra_p.is_file() else raw_ra)
                if not isinstance(rev_id, dict):
                    raise ValueError("--review-approval must decode to a JSON object")
            if (
                a.reviewer
                or a.author
                or getattr(a, "reviewer_authority", None)
                or getattr(a, "review_decision", None)
                or getattr(a, "review_signature", None)
            ):
                rev_id = dict(rev_id or {})
                if a.reviewer:
                    rev_id["reviewer"] = a.reviewer
                if a.author:
                    rev_id["author"] = a.author
                if getattr(a, "reviewer_authority", None):
                    rev_id["authority"] = a.reviewer_authority
                if getattr(a, "review_decision", None):
                    rev_id["decision"] = a.review_decision
                if getattr(a, "review_signature", None):
                    raw_rs = str(a.review_signature)
                    rs_p = Path(raw_rs) if Path(raw_rs).is_absolute() else (root / raw_rs)
                    rev_id["signature"] = json.loads(
                        rs_p.read_text(encoding="utf-8") if rs_p.is_file() else raw_rs
                    )
                if getattr(a, "review_key_env", None) and isinstance(rev_id.get("signature"), dict):
                    rev_id["signature"] = {**rev_id["signature"], "key_env": a.review_key_env}
            if getattr(a, "batch", None) is not None:
                raw_batch = str(a.batch).strip()
                if raw_batch.startswith("["):
                    batch_items = json.loads(raw_batch)
                else:
                    bp = Path(raw_batch) if Path(raw_batch).is_absolute() else (root / raw_batch)
                    batch_items = json.loads(bp.read_text(encoding="utf-8") if bp.is_file() else raw_batch)
                if not isinstance(batch_items, list):
                    raise ValueError("--batch must decode to a JSON array of stage dicts")
                return submit_checkpoints_batch(
                    root,
                    a.wf_task_id,
                    batch_items,
                    actor=a.actor,
                    review_identity=rev_id,
                    trust_level=a.trust_level,
                    allow_partial=bool(getattr(a, "allow_partial", False)),
                    workflow_name=a.name,
                )
            return submit_checkpoint(
                root,
                a.wf_task_id,
                stage=a.step or a.name,
                workflow_name=a.name,
                artifact=a.artifact,
                artifacts=a.artifacts or None,
                review_identity=rev_id,
                approve=a.approve,
                trust_level=a.trust_level,
                actor=a.actor,
            )
        return workflow(
            root,
            a.action,
            a.name,
            a.step,
            a.artifact,
            a.approve,
            task_id=getattr(a, "wf_task_id", None),
        )
    if cmd == "bench":
        from .bench import benchmark
        from .storage import runtime_subdir

        path = runtime_subdir(root, "bench", create=True)
        folder = Path(tempfile.mkdtemp(dir=path))
        return {**benchmark(root, a.manifest, folder), "directory": str(folder)}
    if cmd == "lab":
        from .lab import run_lab

        act = a.lab_action
        if act == "check":
            raw = sys.stdin.read() if a.spec == "-" else a.spec
            spec = json.loads(raw)
        elif act == "ui":
            widths = [int(w.strip()) for w in a.widths.split(",") if w.strip()]
            spec = {"kind": "browser", "path": a.path, "widths": widths, "height": a.height}
            if a.tokens:
                spec["tokens"] = a.tokens
        elif act == "mutate":
            argv = list(getattr(a, "tail_argv", []))
            if not argv:
                raise ValueError("Expected command after -- for lab mutate")
            spec = {
                "kind": "python_mutation",
                "source": a.source,
                "include": a.include,
                "fingerprint": a.fingerprint,
                "limit": a.limit,
                "argv": argv,
            }
        elif act == "fuzz":
            spec = {
                "kind": "hypothesis",
                "driver": a.driver,
                "domains": json.loads(a.domains),
                "cases": a.cases,
                "seed": a.seed,
            }
        else:  # diff
            spec = {
                "kind": "differential",
                "reference": json.loads(a.ref),
                "candidate": json.loads(a.cand),
                "cases": json.loads(a.cases),
            }
        return run_lab(root, spec)
    if cmd == "crystallize":
        from .regressions import crystallize

        return crystallize(
            root,
            run_id=a.run_id,
            check_id=a.check_id,
            lab_id=a.lab_id,
            name=a.name,
            note=a.note,
            overwrite=a.overwrite,
        )
    if cmd == "design":
        from .design import promote_baseline

        run_id = None if a.run_id in (None, "", "latest") else a.run_id
        return promote_baseline(root, a.check, a.to, run_id)
    if cmd == "integrate":
        from .installer import apply_integration, preview_integration

        if not a.write:
            return preview_integration(
                root,
                a.host,
                scope=a.scope,
                enforcement=a.enforcement,
                confirm_local_files=a.confirm_local_files,
                sidecar_path=a.sidecar_path,
            )
        if not a.plan_digest:
            raise ValueError("Pass --plan-digest <digest> from preview before applying --write")
        return apply_integration(
            root,
            a.host,
            scope=a.scope,
            enforcement=a.enforcement,
            plan_digest=a.plan_digest,
            confirm_local_files=a.confirm_local_files,
            sidecar_path=a.sidecar_path,
        )
    if cmd == "integration":
        from .installer import (
            integration_audit,
            integration_status,
            purge_integration,
            uninstall_integration,
            update_integration,
        )

        act = a.intg_action
        if act == "status":
            return integration_status(root)
        if act == "audit":
            return integration_audit(root, git=a.git)
        if act == "update":
            return update_integration(
                root,
                a.install_id,
                plan_digest=a.plan_digest,
                confirm_local_files=a.confirm_local_files or None,
            )
        if act == "uninstall":
            return uninstall_integration(root, install_id=a.install_id, preview_only=not a.write)
        if act == "purge":
            return purge_integration(root, confirm=a.confirm)
    if cmd == "task":
        from .completion import audit_completion_receipt, evaluate_completion, finish_task
        from .decisions import (
            list_questions,
            raise_question,
            record_decision,
            record_rule_provenance,
        )
        from .handoff import task_handoff
        from .repair import build_repair_work_items, complete_repair_attempt, start_repair_attempt
        from .router import route_task
        from .tasks import (
            cancel_task,
            list_tasks,
            override_task_route,
            pause_task,
            resolve_task,
            resume_task,
            start_task,
        )

        act = a.task_action
        if act == "route":
            intent = sys.stdin.read() if a.intent == "-" else a.intent
            return route_task(root, intent=intent, base=a.base, deliverable=a.deliverable)
        if act == "start":
            intent = sys.stdin.read() if a.intent == "-" else a.intent
            started = start_task(
                root,
                intent=intent,
                task_id=a.task_id,
                base=a.base,
                deliverable=a.deliverable,
                actor=a.actor,
                request_id=a.request_id,
            )
            if started["route"]["verification_applicability"] == "required" and verification_config_missing(
                root
            ):
                return {
                    **started,
                    "verification_setup": {
                        "command": "indraloom init",
                        "reason": "Missing indraloom.toml",
                        "next": "Define executable checks and bind obligations before verification. Keep this task ID.",
                    },
                }
            return started
        if act == "list":
            return {"tasks": list_tasks(root, active_only=a.active)}
        if act == "status":
            from .handoff import resolve_next_guidance

            task_obj = resolve_task(root, a.task_id)
            ev = evaluate_completion(root, task_obj["task_id"])
            rep_items = build_repair_work_items(root, task_obj["task_id"])
            status_out = {
                "schema": "indraloom.task.status/v1",
                "task_id": task_obj["task_id"],
                "status": task_obj["status"],
                "attempt": task_obj["attempt"],
                "revision": task_obj["revision"],
                "workflow": task_obj["route"]["workflows"],
                "deliverable": task_obj["route"]["deliverable"],
                "completion": ev["completion"],
                "completion_allowed": ev["completion"] == "granted",
                "technical_verdict": ev["technical_verdict"],
                "release_authorization": ev["release_authorization"],
                "blocked": ev.get("missing", []),
                "reasons": ev["reasons"],
                "next": ev["next"],
                "last_verification": ev.get("last_verification"),
                "failure_classifications": ev.get("failure_classifications", []),
                "repair_budget": task_obj.get("repair_budget_state") or {},
                "repair_work_items": rep_items,
                "delegations": task_obj.get("delegations", []),
                "task": task_obj,
            }
            if (
                ev["completion"] != "granted"
                or rep_items
                or ((ev.get("last_verification") or {}).get("status") in ("fail", "inconclusive"))
            ):
                status_out["guidance"] = resolve_next_guidance(
                    root,
                    task_id=task_obj["task_id"],
                    require_task=True,
                )
            return status_out
        if act == "next":
            return task_handoff(
                root,
                a.task_id,
                level=a.level,
                budget=a.budget,
                page=a.page,
                cursor=getattr(a, "cursor", None),
            )
        if act == "questions":
            task_obj = resolve_task(root, a.task_id)
            return {
                "task_id": task_obj["task_id"],
                "questions": list_questions(root, task_obj["task_id"], include_closed=a.include_closed),
            }
        if act == "ask":
            task_obj = resolve_task(root, a.task_id)
            sub_parts = (
                [s.strip() for s in a.sub_decisions.split(",") if s.strip()] if a.sub_decisions else None
            )
            opts = []
            for raw_opt in a.option:
                parts = raw_opt.split(":", 2)
                if len(parts) == 3:
                    opts.append({"id": parts[0], "label": parts[1], "tradeoff": parts[2]})
                else:
                    opts.append({"id": raw_opt, "label": raw_opt, "tradeoff": raw_opt})
            if not opts:
                opts = [
                    {"id": a.recommendation, "label": a.recommendation, "tradeoff": a.recommendation_reason}
                ]
            return raise_question(
                root,
                task_obj["task_id"],
                stage=a.stage,
                decision_key=a.key,
                problem=a.problem,
                evidence_refs=list(a.evidence_ref),
                unknown=a.unknown,
                options=opts,
                recommendation=a.recommendation,
                recommendation_reason=a.recommendation_reason,
                severity=a.severity,
                sub_decisions=sub_parts,
                required_authority=a.authority,
                blocked_nodes=list(a.blocked_node or [a.stage]),
                expiry=a.expiry,
                request_id=a.request_id,
            )
        if act == "rules":
            task_obj = resolve_task(root, a.task_id)
            raw_r = a.rules
            p_rules = Path(raw_r) if Path(raw_r).is_absolute() else (root / raw_r)
            if p_rules.is_file():
                rules_list = json.loads(p_rules.read_text(encoding="utf-8"))
            else:
                rules_list = json.loads(raw_r)
            return record_rule_provenance(
                root,
                task_obj["task_id"],
                rules_list,
                actor=a.actor,
                demo_mode=a.demo_mode,
                request_id=a.request_id,
            )
        if act == "answer":
            task_obj = resolve_task(root, a.task_id)
            if a.input_ref is not None and a.answer_text is not None:
                raise ValueError("Provide either --answer (literal) or --input (file), not both")
            if a.input_ref is None and a.answer_text is None and not a.declined:
                raise ValueError("Provide --input <file> or --answer <literal>")
            sig_obj = None
            if a.signature:
                sig_p = Path(a.signature) if Path(a.signature).is_absolute() else (root / a.signature)
                raw_sig = sig_p.read_text(encoding="utf-8") if sig_p.is_file() else a.signature
                sig_obj = json.loads(raw_sig)

            eff_source = a.source
            if a.input_ref is not None:
                in_p = Path(a.input_ref) if Path(a.input_ref).is_absolute() else (root / a.input_ref)
                if not in_p.is_file():
                    raise ValueError(f"--input file not found: {a.input_ref}")
                raw_str = in_p.read_text(encoding="utf-8")
                try:
                    answer_val: object = json.loads(raw_str)
                except ValueError:
                    answer_val = raw_str
                if sig_obj is None:
                    eff_source = "file_input"
                chan_ok = sig_obj is not None
            elif a.answer_text is not None:
                # Strictly literal: NEVER probe filesystem for --answer!
                try:
                    parsed_lit = json.loads(a.answer_text)
                    answer_val = (
                        parsed_lit
                        if isinstance(parsed_lit, (dict, list, bool, int, float))
                        else a.answer_text
                    )
                except ValueError:
                    answer_val = a.answer_text
                # Interactive user / host_ui / signed_external / elevated authority requires signature in CLI
                needs_sig = (
                    eff_source.strip().lower() in ("interactive_user", "host_ui", "external_signed")
                    or a.role in ("domain_owner", "maintainer", "release_owner", "security_owner")
                    or a.trust_level in ("interactive_user", "signed_external")
                )
                chan_ok = (sig_obj is not None) if needs_sig else False
            else:
                answer_val = ""
                chan_ok = sig_obj is not None

            return record_decision(
                root,
                task_obj["task_id"],
                question_id=a.question,
                answer=answer_val,
                source=eff_source,
                actor=a.actor,
                role=a.role,
                trust_level=a.trust_level,
                channel_verified=chan_ok,
                key_env=a.key_env,
                signature=sig_obj,
                supersedes=a.supersedes,
                declined=a.declined,
                decline_action=a.decline_action,
                unresolved_parts=a.unresolved_part or None,
                affected_requirements=a.affected_req or None,
                affected_tests=a.affected_test or None,
                request_id=a.request_id,
            )
        if act == "delegate":
            from .decisions import record_delegation, revoke_delegation

            task_obj = resolve_task(root, a.task_id)
            if a.revoke:
                return revoke_delegation(
                    root, task_obj["task_id"], delegation_id=a.delegation_id, actor=a.actor
                )
            if not a.statement:
                raise ValueError("--statement with the user's verbatim words is required")
            if a.signature is not None and not (a.nonce or "").strip():
                raise ValueError("Signed delegation requires --nonce")
            signature = json.loads(a.signature) if a.signature is not None else None
            if a.signature is not None and not isinstance(signature, dict):
                raise ValueError("--signature must be a JSON object")
            return record_delegation(
                root,
                task_obj["task_id"],
                statement=a.statement,
                source=a.source,
                signature=signature,
                nonce=a.nonce,
                expiry=a.expiry,
                scope=a.scope,
                stages=[s for s in a.stages.split(",") if s.strip()],
                exclude_stages=[s for s in a.exclude_stages.split(",") if s.strip()],
                actor=a.actor,
                request_id=a.request_id,
            )
        if act == "pause":
            return pause_task(root, a.task_id, actor=a.actor, reason=a.reason)
        if act == "resume":
            task_obj = resolve_task(root, a.task_id)
            return resume_task(root, task_obj["task_id"], actor=a.actor, confirm_rebind=a.rebind)
        if act == "cancel":
            return cancel_task(root, a.task_id, actor=a.actor, reason=a.reason)
        if act == "finish":
            task_obj = resolve_task(root, a.task_id)
            return finish_task(
                root,
                task_obj["task_id"],
                report=a.report,
                actor=a.actor,
                release_requested=a.release,
                request_id=a.request_id,
            )
        if act == "audit":
            return audit_completion_receipt(root, a.receipt_ref, expected_task_id=a.task_id)
        if act == "repair":
            task_obj = resolve_task(root, a.task_id)
            tid = task_obj["task_id"]
            if a.list:
                rep_items = build_repair_work_items(
                    root,
                    tid,
                    max_attempts_per_fingerprint=a.max_attempts_per_fp,
                    max_total_repair_attempts=a.max_total_attempts,
                    max_seconds=a.max_seconds,
                    max_cost=a.max_cost,
                )
                return {
                    "schema": "indraloom.repair_backlog/v1",
                    "status": "pass",
                    "read_only": True,
                    "task_id": tid,
                    "task_status": task_obj["status"],
                    "repair_budget": task_obj.get("repair_budget_state") or {},
                    "work_items": rep_items,
                }
            if a.complete or a.abandon:
                return complete_repair_attempt(
                    root,
                    tid,
                    attempt_id=a.attempt_id,
                    work_item_id=a.work_item,
                    outcome="abandoned" if a.abandon else "completed",
                    actor=a.actor,
                    cost=a.cost,
                )
            return start_repair_attempt(
                root,
                tid,
                work_item_id=a.work_item,
                check_id=a.check,
                failure_fingerprint=a.fingerprint,
                actor=a.actor,
                cost=a.cost,
                max_attempts_per_fingerprint=a.max_attempts_per_fp,
                max_total_repair_attempts=a.max_total_attempts,
                max_seconds=a.max_seconds,
                max_cost=a.max_cost,
                transient_evidence=a.transient,
                lease_ttl_seconds=a.lease_ttl,
            )
        if act == "override-route":
            return override_task_route(
                root,
                a.task_id,
                add_stages=a.add_stage or None,
                skip_stages=a.skip_stage or None,
                rationale=a.reason,
                actor=a.actor,
                authority=a.authority,
            )
    if cmd == "hook":
        from .integrate import hook_run, hook_stop_antigravity

        if a.format == "antigravity":
            if a.event != "stop":
                raise ValueError("--format antigravity is only supported for hook stop")
            raw_stdin = "" if sys.stdin.isatty() else sys.stdin.read()
            payload = {}
            if raw_stdin.strip():
                try:
                    parsed_payload = json.loads(raw_stdin)
                    if isinstance(parsed_payload, dict):
                        payload = parsed_payload
                except ValueError:
                    payload = {}
            return hook_stop_antigravity(root, payload, max_continuations=a.max_continuations)

        refs = list(a.ref)
        target_refs: list[dict[str, str]] = []
        if a.from_stdin:
            lines = [ln.strip() for ln in sys.stdin.read().splitlines() if ln.strip()]
            parsed = []
            for ln in lines:
                parts = ln.split()
                oid = parts[1] if len(parts) >= 2 else parts[0]
                if set(oid) != {"0"}:
                    parsed.append(oid)
                    if len(parts) >= 4:
                        target_refs.append(
                            {
                                "local_ref": parts[0],
                                "local_oid": parts[1],
                                "remote_ref": parts[2],
                                "remote_oid": parts[3],
                            }
                        )
            if lines and not parsed:
                return {
                    "event": a.event,
                    "status": "pass",
                    "action": "allow",
                    "reused": False,
                    "failed": [],
                    "issues": [],
                    "summary": "Deletion push; no commit contents to verify",
                }
            refs.extend(parsed)
        if target_refs:
            return hook_run(root, a.event, refs=refs or None, target_refs=target_refs)
        return hook_run(root, a.event, refs=refs or None)
    if cmd == "doctor":
        from .doctor import doctor

        report = doctor(root, deep=a.deep)
        ok = report["ready_for_project"] and (not a.strict or not report["missing_optional"])
        return {**report, "status": "pass" if ok else "inconclusive"}
    if cmd == "setup":
        from .doctor import setup_env

        profile = "minimal" if a.minimal else ("full" if a.full else None)
        return setup_env(
            root,
            a.targets or None,
            for_project=a.for_project,
            all_python=a.all_python,
            apply=a.apply,
            force_chromium=a.force_chromium,
            profile=profile,
            offline=a.offline,
            cache_dir=a.cache_dir,
            resume=not a.no_resume,
        )
    if cmd == "eval":
        from .eval_bench import calibrate_dataset, run_eval

        case_ids = [c.strip() for c in a.cases.split(",") if c.strip()] if a.cases else None
        if a.out is not None:
            out_dir = a.out if a.out.is_absolute() else (root / a.out)
        else:
            from .storage import runtime_subdir

            bench_dir = runtime_subdir(root, "bench", create=True)
            out_dir = Path(tempfile.mkdtemp(prefix="eval-", dir=bench_dir))
        ds_path = a.dataset if a.dataset.is_absolute() else (root / a.dataset)
        if a.eval_action == "calibrate":
            rep = calibrate_dataset(ds_path, out_dir, case_ids=case_ids, strict=a.strict)
        else:
            arms_path = a.arms if a.arms.is_absolute() else (root / a.arms)
            cal_path = (
                (
                    a.require_calibration
                    if a.require_calibration.is_absolute()
                    else (root / a.require_calibration)
                )
                if a.require_calibration is not None
                else None
            )
            rep = run_eval(
                ds_path,
                arms_path,
                out_dir,
                case_ids=case_ids,
                strict=a.strict,
                calibration_path=cal_path,
            )
        return {**rep, "directory": str(out_dir)}
    if cmd == "assess":
        if a.compile:
            from .assurance.compiler import compile_assurance_plan

            return compile_assurance_plan(root, base=a.base, task=a.task, profile=a.profile)
        from .assurance.assess import assess_risk
        from .assurance.context import resolve_diff_and_risk_scope

        risk_files = None
        if a.base is None:
            risk_files = resolve_diff_and_risk_scope(root)["risk_files"]
        return assess_risk(root, changed=risk_files, base=a.base, task=a.task)
    if cmd == "invariants":
        from .assurance.discover import discover_invariants, load_intent_sources
        from .assurance.lifecycle import reject_candidate, review_candidate, submit_candidate
        from .assurance.records import SCHEMA_VERSION, loads_strict, record_digest
        from .assurance.store import AssuranceStore

        if a.inv_action == "scan":
            from .invariant_signals import invariant_signals
            from .tasks import load_task

            task = load_task(root, a.task_id)
            return {
                "task_id": a.task_id,
                "candidates": invariant_signals(root, task),
                "scope": "Bounded scan of changed files. Candidates are not approved rules or proof; an empty result is not coverage.",
            }
        if a.inv_action == "register":
            from .checkpoints import register_discovered_invariant
            from .storage import ExternalArtifactStore, is_store_ref

            if a.file == "-":
                raw = sys.stdin.read(2_097_153)
            else:
                if is_store_ref(a.file):
                    path, _ = ExternalArtifactStore(root).resolve(a.file, expected_task_id=a.task_id)
                else:
                    path = (root / a.file).resolve(strict=True)
                    if not path.is_relative_to(root):
                        raise ValueError(
                            "Invariant input must be inside the project; use stdin for external drafts"
                        )
                if not path.is_file():
                    raise ValueError("Invariant input must be a regular file")
                with path.open("rb") as stream:
                    raw = stream.read(2_097_153)
            payload = loads_strict(raw)
            if not isinstance(payload, dict) or set(payload) != {"invariant", "plan_entry"}:
                raise ValueError("Expected a JSON object containing invariant and plan_entry")
            inv, entry = payload["invariant"], payload["plan_entry"]
            if not isinstance(inv, dict) or not isinstance(entry, dict) or not entry.get("obligation_ids"):
                raise ValueError(
                    "Expected invariant and plan_entry objects with explicit plan_entry.obligation_ids"
                )
            result = register_discovered_invariant(root, a.task_id, inv, plan_entry=entry)
            return {k: v for k, v in result.items() if k not in ("task", "verification_plan")}

        store = AssuranceStore(root)
        if a.inv_action == "discover":
            req_p = (
                (a.requirements if a.requirements.is_absolute() else (root / a.requirements))
                if a.requirements
                else None
            )
            intent = load_intent_sources(root, requirements_path=req_p)
            return discover_invariants(root, intent, files=a.source or None)
        if a.inv_action == "list":
            recs = store.load_approved_records("invariants")
            return {
                "count": len(recs),
                "invariants": [
                    {
                        "id": r["id"],
                        "revision": r["revision"],
                        "state": r["body"].get("state"),
                        "scope": r["body"].get("scope"),
                    }
                    for r in recs
                ],
            }
        if a.inv_action == "show":
            recs = [r for r in store.load_approved_records("invariants") if r["id"] == a.id]
            if not recs:
                raise ValueError(f"Unknown invariant ID: {a.id}")
            return max(recs, key=lambda r: r["revision"])
        if a.inv_action == "propose":
            from .assurance.lifecycle import max_existing_revision

            next_rev = 1
            if (root / "indraloom.toml").is_file():
                try:
                    cfg_p = load(root)
                    app_rel = (cfg_p.get("assurance") or {}).get("approvals_dir")
                    if isinstance(app_rel, str) and (root / app_rel).is_dir():
                        next_rev = max(next_rev, max_existing_revision(root / app_rel, a.id) + 1)
                except ValueError:
                    pass
            cand = {
                "schema": SCHEMA_VERSION,
                "type": "invariant",
                "id": a.id,
                "revision": next_rev,
                "subject": a.scope,
                "producer": {"name": a.author, "version": "2.0"},
                "source_refs": [],
                "body": {
                    "category": a.category,
                    "severity": a.severity,
                    "variables": list(a.var),
                    "transitions": list(a.transition),
                    "predicate_ref": a.predicate,
                    "assumptions": list(a.assumption),
                    "scope": a.scope,
                    "excludes": list(a.exclude),
                    "harm": a.harm,
                    "owner": a.owner,
                    "state": "proposed",
                },
                "links": [
                    {
                        "edge": "derived_from",
                        "target_id": a.derived_from,
                        "target_revision": 1,
                        "target_digest": None,
                    }
                ],
            }
            rec = submit_candidate(cand)
            rec["digest"] = record_digest(rec)
            from .storage import ExternalArtifactStore, active_storage_mode

            if active_storage_mode(root) == "external" and not getattr(a, "export_to_repo", False):
                if a.write:
                    stored = ExternalArtifactStore(root).put(
                        task_id="invariants-repo",
                        kind="invariant_candidate",
                        name=f"{rec['id']}.json",
                        data=json.dumps(rec, indent=2) + "\n",
                    )
                    ref_val = stored["ref"]
                else:
                    ref_val = f"store://(preview)/invariant_candidate/{rec['id']}.json"
                return {
                    "status": "written" if a.write else "preview",
                    "path": ref_val,
                    "ref": ref_val,
                    "storage": "external",
                    "record": rec,
                }
            out_path = root / ".indraloom" / "lab" / "candidates" / f"{rec['id']}.json"
            if a.write:
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8")
            return {
                "status": "written" if a.write else "preview",
                "path": out_path.relative_to(root).as_posix(),
                "record": rec,
            }
        if a.inv_action == "review":
            from .storage import ExternalArtifactStore, active_storage_mode, is_store_ref

            cand_str = str(a.candidate)
            if is_store_ref(cand_str):
                resolved_cand, _ = ExternalArtifactStore(root).resolve(cand_str)
            else:
                cand_p = Path(cand_str)
                cand_path = cand_p if cand_p.is_absolute() else (root / cand_p)
                resolved_cand = cand_path.resolve(strict=True)
                if not resolved_cand.is_relative_to(root):
                    raise ValueError("Candidate path must stay inside project root")
            cand = loads_strict(resolved_cand.read_bytes())
            if not isinstance(cand, dict):
                raise ValueError("Candidate record must be a JSON object")
            author = (cand.get("producer") if isinstance(cand.get("producer"), dict) else {}).get("name", "")
            if author and a.reviewer.strip() == str(author).strip():
                raise ValueError("Independent review forbids reviewer == author self-approval")
            if a.decision == "approve":
                reviewed = review_candidate(cand, reviewer=a.reviewer, note=a.rationale)
            else:
                reviewed = reject_candidate(cand, reviewer=a.reviewer, reason=a.rationale)
            reviewed["digest"] = record_digest(reviewed)
            ext_mode = active_storage_mode(root) == "external" and not getattr(a, "export_to_repo", False)
            if ext_mode:
                if a.write:
                    stored_rev = ExternalArtifactStore(root).put(
                        task_id="invariants-repo",
                        kind="invariant_review",
                        name=f"{reviewed['id']}-r{reviewed['revision']}.json",
                        data=json.dumps(reviewed, indent=2) + "\n",
                    )
                    rev_path_out = stored_rev["ref"]
                else:
                    rev_path_out = (
                        f"store://(preview)/invariant_review/{reviewed['id']}-r{reviewed['revision']}.json"
                    )
                result = {
                    "status": "written" if a.write else "preview",
                    "decision": a.decision,
                    "path": rev_path_out,
                    "ref": rev_path_out,
                    "storage": "external",
                    "record": reviewed,
                }
            else:
                out_path = (
                    root / ".indraloom" / "lab" / "reviews" / f"{reviewed['id']}-r{reviewed['revision']}.json"
                )
                if a.write:
                    out_path.parent.mkdir(parents=True, exist_ok=True)
                    out_path.write_text(json.dumps(reviewed, indent=2) + "\n", encoding="utf-8")
                result = {
                    "status": "written" if a.write else "preview",
                    "decision": a.decision,
                    "path": out_path.relative_to(root).as_posix(),
                    "record": reviewed,
                }
            if a.write and a.decision == "approve" and a.publish_approval:
                if active_storage_mode(root) == "external" and not getattr(a, "export_to_repo", False):
                    raise ValueError(
                        "In external mode, publishing approvals into repo requires --export-to-repo"
                    )
                from .assurance.lifecycle import approve_invariant
                from .config import load as load_cfg

                cfg = load_cfg(root)
                ass_cfg = cfg.get("assurance") if isinstance(cfg, dict) else None
                approvals_rel = ass_cfg.get("approvals_dir") if isinstance(ass_cfg, dict) else None
                if not isinstance(approvals_rel, str) or not approvals_rel.strip():
                    raise ValueError("[assurance].approvals_dir must be configured to use --publish-approval")
                cand_dir = root / approvals_rel
                if cand_dir.is_symlink():
                    raise ValueError(f"Symlink prohibited in [assurance].approvals_dir: {approvals_rel}")
                approvals_path = cand_dir.resolve()
                if not approvals_path.is_relative_to(root):
                    raise ValueError(f"Escaping [assurance].approvals_dir: {approvals_rel}")
                approved, approval = approve_invariant(
                    reviewed,
                    approver=a.reviewer,
                    authority=a.authority,
                    reason=a.rationale,
                    expiry=a.expiry,
                    approvals_dir=approvals_path,
                    key_env=a.key_env,
                    allocate_revision=True,
                    publish_invariant=True,
                )
                inv_file = approvals_path / f"{approved['id']}--r{approved['revision']}.invariant.json"
                app_file = approvals_path / f"{approved['id']}--r{approved['revision']}.approval.json"
                result["approved_invariant_path"] = inv_file.relative_to(root).as_posix()
                result["approval_path"] = app_file.relative_to(root).as_posix()
                result["approval_digest"] = approval["digest"]
            return result
        if a.inv_action == "challenge":
            from .formal import evaluate_spec_quality

            spec_path = a.spec if a.spec.is_absolute() else (root / a.spec)
            resolved_spec = spec_path.resolve(strict=True)
            if not resolved_spec.is_relative_to(root):
                raise ValueError("Spec path must stay inside project root")
            spec = loads_strict(resolved_spec.read_bytes())
            with tempfile.TemporaryDirectory(prefix="indraloom-chal-") as tmp_dir:
                return evaluate_spec_quality(spec, root, Path(tmp_dir))
        if a.inv_action == "formalize":
            safe_id = "".join(ch if ch.isalnum() or ch == "_" else "_" for ch in a.id)
            if a.backend == "lean":
                skeleton = (
                    f"-- Deterministic Lean 4 scaffold for invariant {a.id} (requires human/agent proof)\n"
                    f"theorem {safe_id}_safety : True := by\n"
                    "  trivial\n\n"
                    f"#print {safe_id}_safety\n"
                    f"#print axioms {safe_id}_safety\n"
                )
                ext = ".lean"
            else:
                skeleton = (
                    f"---- MODULE {safe_id} ----\n"
                    "EXTENDS Naturals\n"
                    "VARIABLES state\n"
                    "Init == state = 0\n"
                    "Next == state' = state\n"
                    "Spec == Init /\\ [][Next]_<<state>>\n"
                    "====\n"
                )
                ext = ".tla"
            from .storage import ExternalArtifactStore, active_storage_mode

            if (
                active_storage_mode(root) == "external"
                and a.out is None
                and not getattr(a, "export_to_repo", False)
            ):
                if a.write:
                    stored_f = ExternalArtifactStore(root).put(
                        task_id="invariants-repo",
                        kind="formalize_skeleton",
                        name=f"{safe_id}{ext}",
                        data=skeleton,
                    )
                    fpath = stored_f["ref"]
                else:
                    fpath = f"store://(preview)/formalize_skeleton/{safe_id}{ext}"
                return {
                    "status": "written" if a.write else "preview",
                    "backend": a.backend,
                    "id": a.id,
                    "path": fpath,
                    "ref": fpath,
                    "storage": "external",
                    "skeleton": skeleton,
                    "llm_called": False,
                }
            default_rel = Path(".indraloom/lab/formalize") / f"{safe_id}{ext}"
            out_rel = a.out if a.out is not None else default_rel
            out_path = (root / out_rel).resolve()
            if not out_path.is_relative_to(root):
                raise ValueError("Formalize --out path must remain inside project root")
            if a.write:
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_text(skeleton, encoding="utf-8")
            return {
                "status": "written" if a.write else "preview",
                "backend": a.backend,
                "id": a.id,
                "path": out_path.relative_to(root).as_posix(),
                "skeleton": skeleton,
                "llm_called": False,
            }
        if a.inv_action == "verify":
            return run(root, a.base, a.jobs, policy_pin=a.policy_pin)
    if cmd == "coverage":
        from .assurance.coverage import diff_coverage, evaluate_coverage

        def _load_json_or_jsonl(path: Path) -> object:
            target = path if path.is_absolute() else (root / path)
            text = target.resolve(strict=True).read_text(encoding="utf-8").strip()
            if path.suffix.lower() == ".jsonl":
                return [json.loads(ln) for ln in text.splitlines() if ln.strip()]
            return json.loads(text)

        if a.cov_action == "show":
            if a.report is not None:
                rep = _load_json_or_jsonl(a.report)
                if not isinstance(rep, dict):
                    raise ValueError("Coverage report JSON must be an object")
                return rep
            if a.plan is None:
                raise ValueError("Provide --report PATH or --plan PATH")
            cov_plan = _load_json_or_jsonl(a.plan)
            obs_data = _load_json_or_jsonl(a.observations) if a.observations is not None else []
            chal_data = _load_json_or_jsonl(a.challenges) if a.challenges is not None else []
            return evaluate_coverage(cov_plan, obs_data, chal_data)
        if a.cov_action == "diff":
            base_obj = _load_json_or_jsonl(a.baseline)
            curr_obj = _load_json_or_jsonl(a.current)
            diff_res = diff_coverage(base_obj, curr_obj)
            diff_res["status"] = "inconclusive" if diff_res.get("requires_rereview") else "pass"
            return diff_res
    if cmd == "provenance":
        from .assurance.provenance import build_and_attest, verify_build

        def _read_json(path: Path) -> dict:
            target = path if path.is_absolute() else (root / path)
            return json.loads(target.resolve(strict=True).read_text(encoding="utf-8"))

        if a.prov_action == "build":
            snap = (a.snapshot if a.snapshot.is_absolute() else (root / a.snapshot)) if a.snapshot else root
            out_d = (
                (a.output_dir if a.output_dir.is_absolute() else (root / a.output_dir))
                if a.output_dir
                else None
            )
            return build_and_attest(
                snap,
                _read_json(a.recipe),
                _read_json(a.trust_policy),
                output_dir=out_d,
            )
        if a.prov_action == "verify":
            prod_p = a.product if a.product.is_absolute() else (root / a.product)
            st_d = (
                (a.staging_dir if a.staging_dir.is_absolute() else (root / a.staging_dir))
                if a.staging_dir
                else None
            )
            return verify_build(
                a.statement if a.statement.is_absolute() else (root / a.statement),
                _read_json(a.expected_materials),
                prod_p,
                _read_json(a.trust_root),
                staging_dir=st_d,
            )
    if cmd == "drt":
        from .assurance.drt import crystallize_drt_case, replay_case, replay_drt_corpus
        from .assurance.records import loads_strict
        from .storage import run_in_isolated_workspace, runtime_subdir

        def _resolve_corpus_dir() -> Path:
            if a.corpus_dir is None:
                return runtime_subdir(root, "drt", create=False)
            return a.corpus_dir if a.corpus_dir.is_absolute() else (root / a.corpus_dir)

        def _parse_cmd_argv(raw: str) -> list[str]:
            parsed = json.loads(raw)
            if (
                not isinstance(parsed, list)
                or not parsed
                or not all(isinstance(x, str) and x for x in parsed)
            ):
                raise ValueError("Command must be a non-empty JSON string array")
            return parsed

        def _make_side(argv: list[str], work_cwd: Path):
            def _run(payload: object) -> dict:
                try:
                    proc = subprocess.run(
                        argv,
                        cwd=work_cwd,
                        input=json.dumps(payload),
                        capture_output=True,
                        text=True,
                        timeout=30,
                    )
                except (OSError, subprocess.SubprocessError) as exc:
                    return {"status": "infra_error", "rejected": True, "error": str(exc)}
                if proc.returncode != 0:
                    return {
                        "status": "infra_error",
                        "rejected": True,
                        "error": (proc.stderr or f"exit={proc.returncode}").strip(),
                    }
                try:
                    out_obj = loads_strict(proc.stdout.encode("utf-8"))
                except ValueError as exc:
                    return {"status": "infra_error", "rejected": True, "error": str(exc)}
                if not isinstance(out_obj, dict):
                    return {"status": "infra_error", "rejected": True, "error": "non-object stdout"}
                if "status" not in out_obj and "verdict" in out_obj:
                    out_obj = {**out_obj, "status": out_obj["verdict"]}
                if "rejected" not in out_obj and "status" in out_obj:
                    out_obj = {**out_obj, "rejected": out_obj["status"] != "pass"}
                return out_obj

            return _run

        if a.drt_action == "crystallize":
            case_p = a.case if a.case.is_absolute() else (root / a.case)
            case_rec = loads_strict(case_p.resolve(strict=True).read_bytes())
            cdir = _resolve_corpus_dir()
            res = crystallize_drt_case(cdir, case_rec, name=a.name)
            return {**res, "status": "pass"}
        ref_argv = _parse_cmd_argv(a.ref_cmd)
        cand_argv = _parse_cmd_argv(a.cand_cmd)

        def _run_drt_isolated(snap_root: Path) -> dict:
            targets = {
                "name": "cli",
                "reference": _make_side(ref_argv, snap_root),
                "candidate": _make_side(cand_argv, snap_root),
            }
            if a.drt_action == "replay":
                case_p = a.case if a.case.is_absolute() else (root / a.case)
                return replay_case(case_p.resolve(strict=True), targets, mode=a.mode, repeat=a.repeat)
            cdir = _resolve_corpus_dir()
            return replay_drt_corpus(cdir, targets, mode=a.mode)

        return run_in_isolated_workspace(root, _run_drt_isolated)
    if cmd == "supervise":
        from .supervisor import supervise_command

        tail_argv = list(getattr(a, "tail_argv", []))
        if not tail_argv:
            raise ValueError("Pass host command after -- for supervise")
        return supervise_command(
            root,
            a.task_id,
            tail_argv,
            require_completion=a.require_completion,
            release_requested=a.release,
            actor=a.actor,
        )
    if cmd == "migrate":
        from .migration import run_migration

        return run_migration(root, dry_run=a.dry_run, rollback=a.rollback, out=a.out)
    if cmd == "mcp":
        from .mcp import serve

        serve(root)


def main(argv=None):
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    tail_argv: list[str] = []
    if "--" in raw_argv:
        sep = raw_argv.index("--")
        head = raw_argv[:sep]
        if ("lab" in head and "mutate" in head) or ("supervise" in head):
            tail_argv = raw_argv[sep + 1 :]
            raw_argv = head
    args = parser().parse_args(raw_argv)
    args.tail_argv = tail_argv
    try:
        result = dispatch(args)
        if result is None:
            return 0
        if args.command == "hook" and getattr(args, "format", "default") == "antigravity":
            print(json.dumps(result, ensure_ascii=True, allow_nan=False))
            return 0
        status = "pass"
        if args.command in ("run", "verify") or (
            args.command == "invariants" and args.inv_action == "verify"
        ):
            status = result["decision"]["status"]
        elif args.command == "invariants" and args.inv_action == "challenge":
            status = result["status"]
        elif args.command == "hook":
            if result.get("awaiting_user") and result.get("action") == "allow":
                status = "pass"
            else:
                status = result["status"]
        elif args.command in ("bench", "replay", "doctor", "setup", "eval"):
            status = result["status"]
        elif args.command == "task":
            if "completion" in result and args.task_action == "finish":
                status = result["status"]
            elif args.task_action in ("audit", "repair"):
                status = result.get("status", "pass")
            else:
                status = "pass"
        elif args.command in ("integrate", "integration"):
            if result.get("status") in ("fail", "inconclusive"):
                status = result["status"]
            elif "clean" in result and not result["clean"] and args.intg_action == "audit":
                status = "inconclusive"
            else:
                status = "pass"
        elif args.command in ("coverage", "provenance", "drt"):
            raw_status = (
                result.get("gate_status")
                or result.get("status")
                or ("pass" if result.get("valid") else "fail")
            )
            status = "pass" if raw_status == "reproduced" else raw_status
        elif args.command == "lab":
            status = result["result"]["status"]
        elif args.command == "supervise":
            if not args.json:
                print(f"{result['verdict_label']}: {result['task_id']} ({result['turn_result']})")
                for b in result.get("blockers") or []:
                    print(f"! {b}")
                if result.get("resume_command"):
                    print(f"Resume: {result['resume_command']}")
            else:
                print(json.dumps(result, ensure_ascii=True, allow_nan=False))
            return int(result["exit_code"])
        elif args.command == "migrate":
            status = (
                "pass"
                if result.get("status") in ("pass", "dry_run", "rolled_back", "migrated")
                else "inconclusive"
            )
        if not args.json and (
            args.command in ("run", "verify")
            or (args.command == "invariants" and args.inv_action == "verify")
        ):
            for e in result["evidence"]:
                print(
                    f"{e['status'].upper():12} {e['id']} ({e['kind']}, n={e['count']}): {e['summary'][:240]}"
                )
            for issue in result["decision"]["issues"]:
                print("! " + issue[:260])
            rep_label = result.get("report_ref") or f".indraloom/runs/{result['run']}/report.json"
            print(f"{status.upper()} [{result['plan']['scope']}] {rep_label}")
        else:
            print(json.dumps(result, ensure_ascii=True, indent=None if args.json else 2, allow_nan=False))
        return {"pass": 0, "planned": 0, "fail": 1}.get(status, 2)
    except (OSError, ValueError, KeyError, TypeError, SyntaxError, subprocess.SubprocessError) as exc:
        if args.json:
            print(json.dumps({"error": str(exc), "status": "inconclusive"}))
        else:
            print(f"indraloom: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
