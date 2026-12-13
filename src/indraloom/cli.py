"""Indraloom CLI: the same interface for terminals, agents and CI."""

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from . import __version__
from .catalog import catalog, render_guidance, search
from .config import KINDS, load
from .core import explain, plan, run
from .workflow import list_workflows, workflow

STARTER = """version = 1

# Runs are inconclusive until you define a project-specific check.
# Example for a Python project with pytest installed:
# [[checks]]
# id = "tests"
# kind = "junit"
# argv = ["python", "-m", "pytest", "--junitxml={junit}"]
# expected_ids = ["tests.test_example.test_public_behavior"]
"""


def parser():
    p = argparse.ArgumentParser(prog="indraloom", description="Plan, execute and verify engineering work.")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument(
        "--root", type=Path, default=Path.cwd(), help="project directory (default: current directory)"
    )
    p.add_argument("--json", action="store_true", help="machine-readable output")
    commands = p.add_subparsers(dest="command", required=True)
    commands.add_parser("init", help="create an empty policy without overwriting")
    commands.add_parser("inspect", help="list installed capabilities and configured checks")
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
        if cmd == "verify":
            sub.add_argument("--policy-pin", help="require this trusted plan.policy SHA-256 before execution")
        if cmd != "plan":
            sub.add_argument("-j", "--jobs", type=int, default=1)
    q = commands.add_parser("explain", help="show one recorded check, not a new verdict")
    q.add_argument("id")
    q.add_argument("--run", dest="run_id")
    q = commands.add_parser("replay", help="rerun one exploration request with the current driver")
    q.add_argument("id")
    q.add_argument("--run", dest="run_id")
    q.add_argument("--case", type=int, help="zero-based case; defaults to last attempted")
    q = commands.add_parser("workflow", help="local artifact checkpoints and approvals")
    q.add_argument("action", choices=["start", "status", "complete", "next", "reset", "list"])
    q.add_argument("name", nargs="?", default="lifecycle")
    q.add_argument("--step", default="")
    q.add_argument("--artifact", default="")
    q.add_argument("--approve", action="store_true")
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
    ig = commands.add_parser("integrate", help="generate host-native MCP, hook, and CI configurations")
    ig.add_argument(
        "host",
        choices=[
            "claude-code",
            "cursor",
            "codex",
            "gemini-cli",
            "opencode",
            "prime-agent",
            "git-hooks",
            "github-actions",
            "all",
        ],
    )
    ig.add_argument("--write", action="store_true", help="write/merge configuration files in project")
    hk = commands.add_parser("hook", help="run anti-laziness verification gate for agent/git hooks")
    hk.add_argument("event", choices=["stop", "pre-commit", "pre-push"])
    hk.add_argument("--ref", action="append", default=[], help="commit/ref to verify on pre-push")
    hk.add_argument("--from-stdin", action="store_true", help="read Git pre-push ref lines from stdin")
    dc = commands.add_parser("doctor", help="inspect Python extras and external binaries for this project")
    dc.add_argument("--strict", action="store_true", help="require all optional capabilities too")
    dc.add_argument("--deep", action="store_true", help="launch Chromium to verify screenshot capability")
    su = commands.add_parser("setup", help="plan or install missing Python/Playwright dependencies")
    su.add_argument("targets", nargs="*", help="capability or adapter names (e.g. property, browser)")
    su.add_argument(
        "--for-project", action="store_true", help="target only capabilities required by indraloom.toml"
    )
    su.add_argument(
        "--all", action="store_true", dest="all_python", help="target all auto-installable Python extras"
    )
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
        "--compile",
        action="store_true",
        help="compile unified v2 assurance plan merging manifest and assessed obligations",
    )
    inv_cmd = commands.add_parser(
        "invariants", help="invariant discovery, proposal, review, formalization, and verification"
    )
    inv_sub = inv_cmd.add_subparsers(dest="inv_action", required=True)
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
    inv_r = inv_sub.add_parser("review", help="review a proposed candidate invariant (blocks self-approval)")
    inv_r.add_argument("--candidate", type=Path, required=True)
    inv_r.add_argument("--reviewer", required=True)
    inv_r.add_argument("--decision", choices=("approve", "reject"), required=True)
    inv_r.add_argument("--rationale", required=True)
    inv_r.add_argument("--write", action="store_true")
    inv_r.add_argument(
        "--publish-approval",
        action="store_true",
        help="also publish formal approval artifact into [assurance].approvals_dir when --write and approve",
    )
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
    inv_v = inv_sub.add_parser("verify", help="verify invariants via independent core.run gate")
    inv_v.add_argument("--base")
    inv_v.add_argument("-j", "--jobs", type=int, default=1)
    inv_v.add_argument("--policy-pin")
    commands.add_parser("mcp", help="serve discovery and planning via stdio")
    return p


def dispatch(a):
    root = a.root.resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Project root must be a directory")
    cmd = a.command
    if cmd == "audit":
        from .core import require_pass
        from .governance import verify_attestation
        import hashlib

        require_pass(root, str(a.report))
        report_file = root / a.report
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
        return scaffold(root, a.capability, a.path)
    if cmd == "suggest":
        from .detect import suggest

        return suggest(root, a.base, a.limit)
    if cmd == "init":
        with (root / "indraloom.toml").open("x", encoding="utf-8") as f:
            f.write(STARTER)
        return {
            "created": "indraloom.toml",
            "next": "Define [[checks]] in indraloom.toml, then run indraloom plan.",
        }
    if cmd == "inspect":
        from .detect import detect_stack
        from .doctor import doctor

        doc = doctor(root)
        return {
            "version": __version__,
            "stack": detect_stack(root),
            "capabilities": [e["id"] for e in catalog(root)],
            "adapters": sorted(KINDS),
            "workflows": [w["name"] for w in list_workflows(root)],
            "checks": list(load(root)["checks"]) if (root / "indraloom.toml").exists() else [],
            "missing_for_project": doc["missing_for_project"],
            "missing_optional": doc["missing_optional"],
        }
    if cmd == "search":
        return [
            {k: c[k] for k in ("id", "title", "summary")} for c in search(root, " ".join(a.query), a.limit)
        ]
    if cmd == "show":
        for item in catalog(root):
            if item["id"] == a.id:
                return render_guidance(item, a.level) if a.level else item
        raise ValueError("Unknown capability: " + a.id)
    if cmd == "plan":
        return plan(root, a.base)
    if cmd in ("run", "verify"):
        return run(root, getattr(a, "base", None), a.jobs, policy_pin=getattr(a, "policy_pin", None))
    if cmd == "explain":
        return explain(root, a.id, a.run_id)
    if cmd == "replay":
        from .exploration import replay

        check = load(root)["checks"].get(a.id)
        if not check or check["kind"] not in ("stateful", "fault", "property"):
            raise ValueError("Replay requires an exploration check")
        recorded = explain(root, a.id, a.run_id)
        case = a.case
        if case is None:
            case = int(recorded["evidence"]["details"]["case_dir"].removeprefix("case-"))
        if case < 0:
            raise ValueError("Case must be nonnegative")
        folder = root / ".indraloom/runs" / recorded["run"] / a.id
        path = folder / f"case-{case:04d}" / "request.json"
        if path.resolve() != path:
            raise ValueError("Unexpected symlink in case path")
        request = json.loads(path.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as out:
            return replay(check, root, Path(out), request) | {"original_tree": recorded["fresh_tree"]}
    if cmd == "workflow":
        if a.action == "list":
            return {"workflows": list_workflows(root)}
        return workflow(root, a.action, a.name, a.step, a.artifact, a.approve)
    if cmd == "bench":
        from .bench import benchmark

        path = root / ".indraloom" / "bench"
        if path.resolve() != path:
            raise ValueError("Refusing symlink in benchmark output path")
        path.mkdir(parents=True, exist_ok=True)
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
        from .integrate import integrate

        return integrate(root, a.host, write=a.write)
    if cmd == "hook":
        from .integrate import hook_run

        refs = list(a.ref)
        if a.from_stdin:
            lines = [ln.strip() for ln in sys.stdin.read().splitlines() if ln.strip()]
            parsed = []
            for ln in lines:
                parts = ln.split()
                oid = parts[1] if len(parts) >= 2 else parts[0]
                if set(oid) != {"0"}:
                    parsed.append(oid)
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
        return hook_run(root, a.event, refs=refs or None)
    if cmd == "doctor":
        from .doctor import doctor

        report = doctor(root, deep=a.deep)
        ok = report["ready_for_project"] and (not a.strict or not report["missing_optional"])
        return {**report, "status": "pass" if ok else "inconclusive"}
    if cmd == "setup":
        from .doctor import setup_env

        return setup_env(
            root,
            a.targets or None,
            for_project=a.for_project,
            all_python=a.all_python,
            apply=a.apply,
            force_chromium=a.force_chromium,
        )
    if cmd == "eval":
        from .eval_bench import calibrate_dataset, run_eval

        case_ids = [c.strip() for c in a.cases.split(",") if c.strip()] if a.cases else None
        if a.out is not None:
            out_dir = a.out if a.out.is_absolute() else (root / a.out)
        else:
            bench_dir = root / ".indraloom" / "bench"
            if bench_dir.resolve() != bench_dir:
                raise ValueError("Refusing symlink in benchmark output path")
            bench_dir.mkdir(parents=True, exist_ok=True)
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
        from .assurance.assess import assess_risk

        if a.compile:
            from .assurance.compiler import compile_assurance_plan

            return compile_assurance_plan(root, base=a.base, task=a.task)
        return assess_risk(root, base=a.base, task=a.task)
    if cmd == "invariants":
        from .assurance.discover import discover_invariants, load_intent_sources
        from .assurance.lifecycle import reject_candidate, review_candidate, submit_candidate
        from .assurance.records import SCHEMA_VERSION, loads_strict, record_digest
        from .assurance.store import AssuranceStore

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
            cand = {
                "schema": SCHEMA_VERSION,
                "type": "invariant",
                "id": a.id,
                "revision": 1,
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
            cand_path = a.candidate if a.candidate.is_absolute() else (root / a.candidate)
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
                from .assurance.lifecycle import approve_invariant
                from .assurance.records import dumps_strict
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
                )
                inv_file = approvals_path / f"{approved['id']}--r{approved['revision']}.invariant.json"
                if inv_file.is_symlink():
                    raise ValueError(f"Refusing symlink invariant output: {inv_file}")
                inv_file.write_text(dumps_strict(approved, indent=2), encoding="utf-8")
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
    if cmd == "mcp":
        from .mcp import serve

        serve(root)


def main(argv=None):
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    tail_argv: list[str] = []
    if "--" in raw_argv:
        sep = raw_argv.index("--")
        head = raw_argv[:sep]
        if "lab" in head and "mutate" in head:
            tail_argv = raw_argv[sep + 1 :]
            raw_argv = head
    args = parser().parse_args(raw_argv)
    args.tail_argv = tail_argv
    try:
        result = dispatch(args)
        if result is None:
            return 0
        status = "pass"
        if args.command in ("run", "verify") or (
            args.command == "invariants" and args.inv_action == "verify"
        ):
            status = result["decision"]["status"]
        elif args.command == "invariants" and args.inv_action == "challenge":
            status = result["status"]
        elif args.command in ("bench", "replay", "hook", "doctor", "setup", "eval"):
            status = result["status"]
        elif args.command == "lab":
            status = result["result"]["status"]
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
            print(f"{status.upper()} [{result['plan']['scope']}] .indraloom/runs/{result['run']}/report.json")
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
