"""Comprehensive Milestone A verification tests: M0, M1, B1, B2, B3, and V3."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

from indraloom.assurance.context import (
    CONTEXT_SCHEMA,
    build_verification_context,
    verify_compiled_plan,
)
from indraloom.assurance.evidence_types import (
    EVIDENCE_TYPES,
    METHOD_REGISTRY,
    compile_requirements,
    merge_obligations_monotone,
    satisfies,
    trace_claim_graph,
)
from indraloom.assurance.lifecycle import (
    approve_invariant,
    max_existing_revision,
    review_candidate,
    verify_approval,
)
from indraloom.assurance.records import SCHEMA_VERSION, validate_record
from indraloom.cli import main as cli_main
from indraloom.core import explain, plan as core_plan, require_pass, run as core_run
from indraloom.formal import formal as formal_adapter
from indraloom.governance import attest_bundle, verify_trust_boundary
from indraloom.handoff import assurance_packet
from indraloom.mcp import _reply as mcp_reply

SRC_ROOT = Path(__file__).resolve().parents[1]


def _git(repo: Path, *args: str) -> str:
    res = subprocess.run(
        ["git", *args],
        cwd=repo,
        capture_output=True,
        text=True,
        check=True,
    )
    return res.stdout.strip()


def _init_git(repo: Path) -> None:
    _git(repo, "init")
    _git(repo, "config", "user.name", "Test Author")
    _git(repo, "config", "user.email", "author@example.invalid")


def _run_cli(repo: Path, *args: str, env_extra: dict[str, str] | None = None) -> tuple[int, dict]:
    buf = io.StringIO()
    old_cwd = os.getcwd()
    saved_env: dict[str, str | None] = {}
    try:
        os.chdir(repo)
        if env_extra:
            for k, v in env_extra.items():
                saved_env[k] = os.environ.get(k)
                os.environ[k] = v
        with redirect_stdout(buf):
            code = cli_main(["--json", *args])
    finally:
        for k, prev in saved_env.items():
            if prev is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = prev
        os.chdir(old_cwd)
    return code, json.loads(buf.getvalue())


def _make_invariant_record(
    *,
    inv_id: str,
    scope: str,
    predicate: str,
    derived_from: list[str],
    owner: str,
    author: str,
    assumptions: list[str] | None = None,
) -> dict:
    inv = validate_record(
        {
            "schema": SCHEMA_VERSION,
            "type": "invariant",
            "id": inv_id,
            "revision": 1,
            "subject": scope,
            "producer": {"name": author, "version": "1.0.0"},
            "source_refs": [
                {
                    "path": "manifest.json",
                    "symbol": r,
                    "start_line": 1,
                    "end_line": 5,
                    "blob_sha256": hashlib.sha256(b"m").hexdigest(),
                }
                for r in derived_from
            ],
            "body": {
                "category": "safety",
                "scope": scope,
                "excludes": [],
                "harm": "budget overcommit",
                "severity": "critical",
                "transitions": ["reserve", "commit", "release"],
                "variables": ["used", "reserved", "limit"],
                "predicate_ref": predicate,
                "assumptions": assumptions or [],
                "derived_from": derived_from,
                "owner": owner,
                "state": "proposed",
                "assurance_state": "unassessed",
            },
            "links": [{"edge": "derived_from", "target_id": r, "target_revision": 1} for r in derived_from],
        }
    )
    return review_candidate(inv, reviewer="alice-reviewer", note="pre-reviewed")


def _write_b1_baseline(repo: Path) -> None:
    (repo / ".gitignore").write_text(".indraloom/\n", encoding="utf-8")
    (repo / "indraloom.toml").write_text(
        'version = 2\n[assurance]\nmode = "enforce"\nmanifest = "manifest.json"\n\n'
        '[[checks]]\nid = "sample"\nkind = "command"\n'
        f'argv = ["{sys.executable}", "-c", "print(42)"]\n',
        encoding="utf-8",
    )
    manifest = {
        "schema": "indraloom.assurance.manifest/v2",
        "requirements": ["R1"],
        "invariants": ["I1"],
        "obligations": [
            {
                "id": "O1",
                "invariant_id": "I1",
                "requirement_id": "R1",
                "method": "command",
                "checks": ["sample"],
                "critical": True,
            }
        ],
    }
    (repo / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    _git(repo, "add", ".gitignore", "indraloom.toml", "manifest.json")
    _git(repo, "commit", "-m", "baseline")


def _write_clean_v2_project(repo: Path, *, extra_assurance_toml: str = "") -> None:
    (repo / ".gitignore").write_text(".indraloom/\n", encoding="utf-8")
    (repo / "app.py").write_text("def inc(x):\n    return x + 1\n", encoding="utf-8")
    (repo / "test_app.py").write_text("from app import inc\nassert inc(2) == 3\n", encoding="utf-8")
    (repo / "cal.py").write_text(
        "import sys\n"
        "txt = open(sys.argv[1]).read()\n"
        "if 'BAD' in txt:\n"
        "    print('DEFECT')\n"
        "    raise SystemExit(1)\n"
        "print('OK')\n",
        encoding="utf-8",
    )
    (repo / "good.txt").write_text("GOOD\n", encoding="utf-8")
    (repo / "bad.txt").write_text("BAD\n", encoding="utf-8")
    (repo / "prop_drv.py").write_text(
        "import json, sys\nreq = json.load(sys.stdin)\n"
        "from app import inc\nval = req['x'] if isinstance(req, dict) and 'x' in req else 1\n"
        "print(json.dumps({'ok': isinstance(req, dict) and inc(val) == val + 1, 'witness': req}))\n",
        encoding="utf-8",
    )
    (repo / "indraloom.toml").write_text(
        'version = 2\n[assurance]\nmode = "enforce"\nmanifest = "manifest.json"\n'
        f"{extra_assurance_toml}\n"
        '[[checks]]\nid = "sample"\nkind = "command"\n'
        f'argv = ["{sys.executable}", "-c", "import app; print(app.inc(41))"]\n'
        '[[checks]]\nid = "prop"\nkind = "property"\n'
        'driver = "prop_drv.py"\nseed = 1\ncases = 2\ndomains = {x = [1, 2]}\n'
        '[[checks]]\nid = "cal"\nkind = "calibration"\n'
        f'argv = ["{sys.executable}", "cal.py", "{{target}}"]\n'
        'positive = "good.txt"\nnegative = "bad.txt"\nfingerprint = "DEFECT"\ninclude = ["cal.py"]\n'
        '[[checks]]\nid = "mut"\nkind = "python_mutation"\nsource = "app.py"\n'
        'include = ["test_app.py"]\nfingerprint = "AssertionError"\nlimit = 5\n'
        f'argv = ["{sys.executable}", "test_app.py"]\n'
        '[[checks]]\nid = "neg-cal"\nkind = "calibration"\n'
        f'argv = ["{sys.executable}", "cal.py", "{{target}}"]\n'
        'positive = "good.txt"\nnegative = "bad.txt"\nfingerprint = "DEFECT"\ninclude = ["cal.py"]\n',
        encoding="utf-8",
    )
    manifest = {
        "schema": "indraloom.assurance.manifest/v2",
        "requirements": ["R1"],
        "invariants": ["I1"],
        "obligations": [
            {
                "id": "O1",
                "invariant_id": "I1",
                "requirement_id": "R1",
                "method": "command+property+calibration+mutation_matrix",
                "checks": ["sample", "prop", "cal", "mut"],
                "negative_controls": ["neg-cal"],
                "covers": ["OBL-VERIFIER-CHALLENGE", "OBL-LOGIC-CORE", "OBL-RESOLVE-UNRESOLVED"],
                "critical": True,
            }
        ],
    }
    (repo / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    _git(
        repo,
        "add",
        ".gitignore",
        "app.py",
        "test_app.py",
        "cal.py",
        "prop_drv.py",
        "good.txt",
        "bad.txt",
        "indraloom.toml",
        "manifest.json",
    )
    _git(repo, "commit", "-m", "clean v2 baseline")


class MilestoneAV221Tests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name).resolve()

    def test_m0_context_parity_clean_clones_tamper_and_invalidation(self) -> None:
        r1 = self.work / "clone_one"
        r2 = self.work / "nested" / "clone_two"
        r1.mkdir(parents=True)
        _init_git(r1)
        (r1 / "app.py").write_text("def calc(x):\n    return x + 1\n", encoding="utf-8")
        _write_b1_baseline(r1)
        _git(r1, "add", "app.py")
        _git(r1, "commit", "--amend", "--no-edit")

        shutil.copytree(r1, r2)

        ctx1 = build_verification_context(r1, task="verify budget calculation", profile="project")
        ctx2 = build_verification_context(r2, task="verify budget calculation", profile="project")
        self.assertEqual(ctx1["schema"], CONTEXT_SCHEMA)
        self.assertEqual(ctx1["context_digest"], ctx2["context_digest"])
        self.assertEqual(ctx1["policy"], ctx2["policy"])
        self.assertEqual(ctx1["subject"], ctx2["subject"])

        # CLI, SDK, MCP, and workflow expose the exact same context & compiled obligation digests
        sdk_plan = core_plan(r1, task="verify budget calculation")
        cli_code, cli_plan_out = _run_cli(r1, "assess", "--compile", "--task", "verify budget calculation")
        self.assertEqual(cli_code, 0)

        mcp_res = mcp_reply(
            r1,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "assess", "arguments": {"task": "verify budget calculation"}},
            },
        )
        mcp_payload = json.loads(mcp_res["result"]["content"][0]["text"])
        pkt = assurance_packet(r1, task="verify budget calculation", budget=16000)

        self.assertEqual(sdk_plan["context_digest"], mcp_payload["context_digest"])
        self.assertEqual(sdk_plan["assurance"]["compiled_digest"], mcp_payload["digest"])
        self.assertEqual(
            [o["id"] for o in cli_plan_out["obligations"]],
            [o["id"] for o in mcp_payload["obligations"]],
        )
        self.assertEqual(
            pkt["obligation_ids"],
            [o["id"] for o in mcp_payload["obligations"]],
        )

        # Tampered compiled plan is rejected before execution / audit
        tampered = json.loads(json.dumps(sdk_plan["assurance"]))
        tampered["obligations"][0]["method"] = "verify"
        with self.assertRaises(ValueError):
            verify_compiled_plan(r1, tampered, task="verify budget calculation")

        # Changing a file invalidates subject & context_digest
        (r1 / "app.py").write_text("def calc(x):\n    return x + 2\n", encoding="utf-8")
        ctx_after = build_verification_context(r1, task="verify budget calculation", profile="project")
        self.assertNotEqual(ctx1["context_digest"], ctx_after["context_digest"])
        self.assertNotEqual(ctx1["subject"], ctx_after["subject"])

    def test_m1_all_17_evidence_types_all_of_any_of_refuted_and_trace_graph(self) -> None:
        self.assertEqual(
            EVIDENCE_TYPES,
            {
                "execution",
                "example",
                "property",
                "metamorphic",
                "stateful",
                "fault",
                "trace",
                "mutation",
                "calibration",
                "smt",
                "bounded_exploration",
                "model_proof",
                "alignment",
                "refinement",
                "review",
                "approval",
                "build_provenance",
            },
        )
        produced = {meta["produces"] for meta in METHOD_REGISTRY.values()}
        self.assertTrue(
            {"execution", "example", "property", "model_proof", "bounded_exploration", "smt"}.issubset(
                produced
            )
        )

        ctx = {"subject": "sub-1", "plan_digest": "plan-1"}
        # Unapproved any_of fails compilation
        with self.assertRaises(ValueError):
            compile_requirements(
                {
                    "id": "O-UNAPPROVED",
                    "invariant_id": "I1",
                    "requirements_tree": {"any_of": ["command", "property"]},
                }
            )

        req_tree = compile_requirements(
            {
                "id": "O-TREE",
                "invariant_id": "I1",
                "requirement_id": "R1",
                "requirements_tree": {
                    "all_of": [
                        {"method": "property"},
                        {"any_of": ["lean", "tlc"], "approved_alternative": True},
                    ]
                },
            }
        )

        # Missing evidence
        r_miss = satisfies(req_tree, [], ctx)
        self.assertEqual(r_miss["verdict"], "inconclusive")
        self.assertIn("missing", r_miss["reason_codes"])

        # Wrong type: example (command) != model_proof (lean); alignment != equivalence
        ev_cmd = {
            "id": "c1",
            "kind": "command",
            "plan": "plan-1",
            "status": "pass",
            "count": 1,
            "subject": "sub-1",
        }
        r_wrong = satisfies(compile_requirements({"id": "O-L", "method": "lean"}), [ev_cmd], ctx)
        self.assertEqual(r_wrong["verdict"], "inconclusive")
        self.assertIn("wrong_type", r_wrong["reason_codes"])

        ev_align = {"id": "c-al", "kind": "alignment", "plan": "plan-1", "status": "pass", "count": 2}
        r_model_ne_align = satisfies(compile_requirements({"id": "O-L2", "method": "lean"}), [ev_align], ctx)
        self.assertEqual(r_model_ne_align["verdict"], "inconclusive")

        # Stale plan
        ev_stale = {"id": "c-prop", "kind": "property", "plan": "old-plan", "status": "pass", "count": 2}
        ev_tlc = {"id": "c-tlc", "kind": "tlc", "plan": "plan-1", "status": "pass", "count": 10}
        r_stale = satisfies(req_tree, [ev_stale, ev_tlc], ctx)
        self.assertEqual(r_stale["verdict"], "inconclusive")
        self.assertIn("stale", r_stale["reason_codes"])

        # Valid any_of + all_of passes
        ev_prop = {
            "id": "c-prop",
            "kind": "property",
            "plan": "plan-1",
            "status": "pass",
            "count": 2,
            "subject": "sub-1",
        }
        r_ok = satisfies(req_tree, [ev_prop, ev_tlc], ctx)
        self.assertEqual(r_ok["verdict"], "pass")

        # Refuted counterexample in any_of branch ALWAYS overrides another passing branch
        ev_lean_fail = {
            "id": "c-lean",
            "kind": "lean",
            "plan": "plan-1",
            "status": "fail",
            "count": 1,
            "subject": "sub-1",
        }
        r_refuted = satisfies(req_tree, [ev_prop, ev_tlc, ev_lean_fail], ctx)
        self.assertEqual(r_refuted["verdict"], "fail")
        self.assertIn("refuted", r_refuted["reason_codes"])

        # Untrusted self-reported plugin review vs trusted producer
        ev_self = {
            "id": "c-rev",
            "kind": "plugin",
            "plan": "plan-1",
            "status": "pass",
            "count": 1,
            "details": {"evidence_type": "review", "producer": "rogue-bot"},
        }
        r_untrusted = satisfies(
            compile_requirements({"id": "O-REV", "method": "review"}),
            [ev_self],
            ctx,
            trust_policy={"trusted_producers": ["auditor-ci"]},
        )
        self.assertEqual(r_untrusted["verdict"], "inconclusive")
        self.assertIn("untrusted", r_untrusted["reason_codes"])

        # Waivers never become technical pass
        _, conflicts, _ = merge_obligations_monotone(
            [
                {
                    "id": "O-W",
                    "invariant_id": "I1",
                    "requirement_id": "R1",
                    "method": "command",
                    "checks": ["c1"],
                    "waiver": {"reason": "temp"},
                }
            ],
            [],
        )
        self.assertTrue(conflicts)
        self.assertEqual(conflicts[0]["reason"], "waiver_does_not_convert_to_technical_pass")

        # Bidirectional trace_claim_graph + explain
        r1 = self.work / "explain_repo"
        r1.mkdir()
        _init_git(r1)
        _write_clean_v2_project(r1)
        rep = core_run(r1)
        self.assertEqual(rep["decision"]["status"], "pass", rep)
        tr_req = trace_claim_graph(rep, "R1")
        tr_chk = trace_claim_graph(rep, "sample")
        self.assertEqual(tr_req["invariants"], ["I1"])
        self.assertEqual(tr_chk["requirements"], ["R1"])
        exp = explain(r1, "sample")
        self.assertEqual(exp["claim_trace"]["obligations"][0]["id"], "O1")

    def test_b1_same_task_same_context_across_run_verify_cli_and_merge_base(self) -> None:
        repo = self.work / "b1_repo"
        repo.mkdir()
        _init_git(repo)
        _write_b1_baseline(repo)
        base_sha = _git(repo, "rev-parse", "HEAD")

        # Commit worker.py -> clean working tree vs HEAD, but dirty vs merge-base
        (repo / "worker.py").write_text(
            "import requests\n\ndef submit(url):\n    return requests.post(url)\n",
            encoding="utf-8",
        )
        _git(repo, "add", "worker.py")
        _git(repo, "commit", "-m", "add worker")

        # Even without --base (verify / full snapshot), worker.py side effect MUST be assessed and block!
        c_verify, d_verify = _run_cli(repo, "verify")
        self.assertEqual(c_verify, 2, d_verify)
        self.assertIn("OBL-EFFECT-SAFETY", d_verify["decision"]["assurance"]["unmet_obligations"])

        # Same with SDK run(base=None) and task="recovery worker"
        sdk_verify = core_run(repo, base=None)
        self.assertEqual(sdk_verify["decision"]["status"], "inconclusive")
        self.assertIn("OBL-EFFECT-SAFETY", sdk_verify["decision"]["assurance"]["unmet_obligations"])

        # Now move worker.py uncommitted (exact B1 red case from spec)
        _git(repo, "reset", "--soft", base_sha)
        _git(repo, "reset", "HEAD", "worker.py")

        c_run, d_run = _run_cli(repo, "run", "--base", "HEAD", "--task", "recovery concurrency")
        self.assertEqual(c_run, 2, d_run)
        c_v2, d_v2 = _run_cli(repo, "verify", "--task", "recovery concurrency")
        self.assertEqual(c_v2, 2, d_v2)

        for res in (d_run, d_v2):
            unmet = set(res["decision"]["assurance"]["unmet_obligations"])
            self.assertTrue({"OBL-EFFECT-SAFETY", "OBL-LOGIC-CORE", "OBL-CONCURRENCY"}.issubset(unmet), res)

        # Selected scope report MUST NOT satisfy full require_pass
        rep_path = repo / ".indraloom" / "runs" / d_run["run"] / "report.json"
        with self.assertRaises(ValueError):
            require_pass(repo, str(rep_path), require_full=True)

        # Committed clean diff vs HEAD STILL caught when --base <base_sha>
        _git(repo, "add", "worker.py")
        _git(repo, "commit", "-m", "recommit worker")
        r_mb = core_run(repo, base=base_sha)
        self.assertEqual(r_mb["decision"]["status"], "inconclusive")
        self.assertEqual(r_mb["plan"]["diff_source"], "git_base")
        self.assertIn("worker.py", r_mb["plan"]["changed"])

    def test_b2_covers_and_id_collisions_cannot_drop_lean_or_logic_methods(self) -> None:
        repo = self.work / "b2_repo"
        repo.mkdir()
        _init_git(repo)
        _write_b1_baseline(repo)

        # Add broken Bad.lean -> command print(42) with covers=["OBL-LEAN-PROOF"] must fail-closed
        (repo / "Bad.lean").write_text("theorem bad : True := by invalid_tactic\n", encoding="utf-8")
        m_covers = {
            "schema": "indraloom.assurance.manifest/v2",
            "requirements": ["R1"],
            "invariants": ["I1"],
            "obligations": [
                {
                    "id": "O1",
                    "invariant_id": "I1",
                    "requirement_id": "R1",
                    "method": "command",
                    "checks": ["sample"],
                    "covers": ["OBL-LEAN-PROOF"],
                    "critical": True,
                }
            ],
        }
        (repo / "manifest.json").write_text(json.dumps(m_covers, indent=2), encoding="utf-8")
        r_cov = core_run(repo, changed_override=["Bad.lean"])
        self.assertNotEqual(r_cov["decision"]["status"], "pass", r_cov)

        # Same with manifest ID == "OBL-LEAN-PROOF"
        m_id = {
            "schema": "indraloom.assurance.manifest/v2",
            "requirements": ["R1"],
            "invariants": ["I1"],
            "obligations": [
                {
                    "id": "OBL-LEAN-PROOF",
                    "invariant_id": "I1",
                    "requirement_id": "R1",
                    "method": "command",
                    "checks": ["sample"],
                    "critical": True,
                }
            ],
        }
        (repo / "manifest.json").write_text(json.dumps(m_id, indent=2), encoding="utf-8")
        r_id = core_run(repo, changed_override=["Bad.lean"])
        self.assertNotEqual(r_id["decision"]["status"], "pass", r_id)

        # Adding a weak duplicate obligation for alias OBL-FORMAL-LEAN also fails
        m_weak = {
            "schema": "indraloom.assurance.manifest/v2",
            "requirements": ["R1"],
            "invariants": ["I1"],
            "obligations": [
                {
                    "id": "OBL-FORMAL-LEAN",
                    "invariant_id": "I1",
                    "requirement_id": "R1",
                    "method": "command",
                    "checks": ["sample"],
                    "critical": False,
                }
            ],
        }
        (repo / "manifest.json").write_text(json.dumps(m_weak, indent=2), encoding="utf-8")
        r_weak = core_run(repo, changed_override=["Bad.lean"])
        self.assertNotEqual(r_weak["decision"]["status"], "pass", r_weak)

    def test_b3_append_only_revisions_concurrency_policy_pin_and_trust_policy(self) -> None:
        repo = self.work / "b3_repo"
        repo.mkdir()
        _init_git(repo)
        (repo / "approvals").mkdir()
        _write_clean_v2_project(
            repo,
            extra_assurance_toml=(
                'approvals_dir = "approvals"\n'
                "[assurance.trust_policy]\nrequire_signature = true\n"
                'allowed_approvers = ["alice-reviewer"]\n'
                'allowed_authorities = ["lead-security"]\n'
                'trusted_key_envs = ["INDRALOOM_B3_TEST_KEY"]\n'
            ),
        )

        os.environ["INDRALOOM_B3_TEST_KEY"] = "b3-secret-key"
        self.addCleanup(lambda: os.environ.pop("INDRALOOM_B3_TEST_KEY", None))

        # 1. Propose + authorized approval via CLI AND lifecycle API
        c_p1, o_p1 = _run_cli(
            repo,
            "invariants",
            "propose",
            "--id",
            "I1",
            "--scope",
            "budget",
            "--predicate",
            "used + reserved <= limit",
            "--derived-from",
            "R1",
            "--owner",
            "author-dev",
            "--author",
            "author-dev",
            "--write",
        )
        self.assertEqual(c_p1, 0, o_p1)
        c_r1, o_r1 = _run_cli(
            repo,
            "invariants",
            "review",
            "--candidate",
            o_p1["path"],
            "--reviewer",
            "alice-reviewer",
            "--authority",
            "lead-security",
            "--decision",
            "approve",
            "--rationale",
            "Initial review",
            "--expiry",
            "2099-01-01T00:00:00Z",
            "--key-env",
            "INDRALOOM_B3_TEST_KEY",
            "--write",
            "--publish-approval",
        )
        self.assertEqual(c_r1, 0, o_r1)
        rev1 = int(o_r1["record"]["revision"])
        self.assertEqual(rev1, 2)
        pub_inv_path = repo / o_r1["approved_invariant_path"]
        self.assertTrue(pub_inv_path.is_file())
        pin_before = core_plan(repo)["policy"]
        res_ok = core_run(repo)
        self.assertEqual(res_ok["decision"]["status"], "pass", res_ok)
        att_before = attest_bundle(
            repo,
            f".indraloom/runs/{res_ok['run']}/report.json",
            key_env="INDRALOOM_B3_TEST_KEY",
            out=Path(".indraloom/attestations/b3_before.json"),
        )

        # 2. Second proposal + review MUST NOT overwrite revision 3; policy pin MUST change
        inv2 = _make_invariant_record(
            inv_id="I1",
            scope="budget",
            predicate="used + reserved < limit",
            derived_from=["R1"],
            owner="author-dev",
            author="author-dev",
            assumptions=["limit >= 0"],
        )
        rec2, app2 = approve_invariant(
            inv2,
            approver="alice-reviewer",
            authority="lead-security",
            reason="Tightened bound",
            expiry="2099-01-01T00:00:00Z",
            approvals_dir=repo / "approvals",
            key_env="INDRALOOM_B3_TEST_KEY",
            publish_invariant=True,
        )
        self.assertGreater(rec2["revision"], 3)
        self.assertTrue(pub_inv_path.is_file())
        self.assertTrue((repo / "approvals" / f"I1--r{rec2['revision']}.invariant.json").is_file())
        pin_after = core_plan(repo)["policy"]
        self.assertNotEqual(pin_before, pin_after)

        # Old report & attestation are now stale and rejected by both require_pass & old pin check
        with self.assertRaises(ValueError):
            require_pass(repo, f".indraloom/runs/{res_ok['run']}/report.json")
        vtb_stale = verify_trust_boundary(
            repo,
            Path(att_before["written_to"]),
            expected_report=f".indraloom/runs/{res_ok['run']}/report.json",
            expected_pins={"policy_sha256": pin_after},
            key_env="INDRALOOM_B3_TEST_KEY",
        )
        self.assertNotEqual(vtb_stale["status"], "pass")
        rep_after = core_run(repo)
        self.assertEqual(rep_after["decision"]["status"], "pass", rep_after)
        att_after = attest_bundle(
            repo,
            f".indraloom/runs/{rep_after['run']}/report.json",
            key_env="INDRALOOM_B3_TEST_KEY",
            out=Path(".indraloom/attestations/b3_after.json"),
        )
        vtb_old_pin = verify_trust_boundary(
            repo,
            Path(att_after["written_to"]),
            expected_report=f".indraloom/runs/{rep_after['run']}/report.json",
            expected_pins={"policy_sha256": pin_before},
            key_env="INDRALOOM_B3_TEST_KEY",
        )
        self.assertNotEqual(vtb_old_pin["status"], "pass")

        # 3. Unauthorized nobody / missing HMAC / wrong HMAC / expired / tampered requirement link fail closed
        with self.assertRaises(ValueError):
            verify_approval(
                rec2,
                {**app2, "body": {**app2["body"], "approver": "nobody"}},
                key_env="INDRALOOM_B3_TEST_KEY",
                trust_policy={"allowed_approvers": ["alice-reviewer"], "require_signature": True},
            )

        with self.assertRaises(ValueError):
            verify_approval(
                rec2,
                app2,
                key_env="INDRALOOM_WRONG_KEY",
                trust_policy={
                    "allowed_approvers": ["alice-reviewer"],
                    "trusted_key_envs": ["INDRALOOM_WRONG_KEY"],
                    "require_signature": True,
                },
            )

        with self.assertRaises(ValueError):
            verify_approval(
                rec2,
                app2,
                now_utc="2100-01-01T00:00:00Z",
                key_env="INDRALOOM_B3_TEST_KEY",
                trust_policy={"allowed_approvers": ["alice-reviewer"], "require_signature": True},
            )

        # Concurrent writers on same approvals_dir allocate distinct revisions with zero lost writes
        bad_dir = self.work / "concurrent_apps"
        bad_dir.mkdir()

        def _write_concurrent(idx: int) -> int:
            inv_c = _make_invariant_record(
                inv_id="ICONC",
                scope="conc",
                predicate=f"x >= {idx}",
                derived_from=["R1"],
                owner="author-dev",
                author="author-dev",
            )
            r_c, _ = approve_invariant(
                inv_c,
                approver="alice-reviewer",
                authority="lead-security",
                reason=f"rev-{idx}",
                expiry="2099-01-01T00:00:00Z",
                approvals_dir=bad_dir,
                key_env="INDRALOOM_B3_TEST_KEY",
                publish_invariant=True,
            )
            return int(r_c["revision"])

        with ThreadPoolExecutor(max_workers=4) as pool:
            revs = sorted(pool.map(_write_concurrent, range(6)))
        self.assertEqual(len(revs), len(set(revs)))
        self.assertEqual(max_existing_revision(bad_dir, "ICONC"), max(revs))

    def test_v3_spoofed_plugin_unrelated_theorem_and_scaffold_guards(self) -> None:
        # 1. Unrelated `True` theorem caught when required_terms is set
        lean_repo = self.work / "v3_lean"
        lean_repo.mkdir()
        (lean_repo / "Trivial.lean").write_text(
            "theorem unrelated : True := by trivial\n",
            encoding="utf-8",
        )
        out_unrel = self.work / "out_unrel"
        out_unrel.mkdir()
        res_unrel = formal_adapter(
            {
                "id": "v3-unrel",
                "kind": "lean",
                "file": "Trivial.lean",
                "theorem": "unrelated",
                "forbid_trivial": True,
                "required_terms": ["ValidState", "reserve"],
            },
            lean_repo,
            out_unrel,
        )
        if shutil.which("lean"):
            self.assertEqual(res_unrel["status"], "fail", res_unrel)
        else:
            self.assertEqual(res_unrel["status"], "inconclusive", res_unrel)

        # 2. Unapproved Lean scaffold with #print already present: rejected if unapproved and zero duplicate #print
        (lean_repo / "ExistingPrint.lean").write_text(
            "-- Deterministic Lean 4 scaffold (requires human/agent proof)\n"
            "def ValidState (n : Nat) : Prop := n = n\n"
            "theorem real_thm : ValidState 0 := rfl\n"
            "#print real_thm\n"
            "#print axioms real_thm\n",
            encoding="utf-8",
        )
        out_unapp = self.work / "out_unapp"
        out_unapp.mkdir()
        res_unapp = formal_adapter(
            {
                "id": "v3-unapp",
                "kind": "lean",
                "file": "ExistingPrint.lean",
                "theorem": "real_thm",
            },
            lean_repo,
            out_unapp,
        )
        if shutil.which("lean"):
            self.assertEqual(res_unapp["status"], "inconclusive", res_unapp)
            self.assertIn("scaffold", res_unapp["summary"].lower())

        # Remove scaffold banner; verify duplicate #print / #print axioms is stripped by _command
        (lean_repo / "ExistingPrint.lean").write_text(
            "def ValidState (n : Nat) : Prop := n = n\n"
            "theorem real_thm : ValidState 0 := rfl\n"
            "#print real_thm\n"
            "#print axioms real_thm\n",
            encoding="utf-8",
        )
        if shutil.which("lean"):
            out_app = self.work / "out_app"
            out_app.mkdir()
            res_app = formal_adapter(
                {
                    "id": "v3-app",
                    "kind": "lean",
                    "file": "ExistingPrint.lean",
                    "theorem": "real_thm",
                },
                lean_repo,
                out_app,
            )
            self.assertEqual(res_app["status"], "pass", res_app)

        # 3. Spoofed plugin receipt with 64 zeros + {"no_theorem": false} + certified_execution=True
        #    AND mutation_matrix+review satisfied by command print(42) are BOTH blocked
        spoof_repo = self.work / "v3_spoof"
        spoof_repo.mkdir()
        (spoof_repo / "indraloom.toml").write_text(
            'version = 2\n[assurance]\nmode = "enforce"\nmanifest = "manifest.json"\n'
            '[[checks]]\nid = "spoof-lean"\nkind = "plugin"\n'
            f"argv = [\"{sys.executable}\", \"-c\", \"import json; print(json.dumps({{'status': 'pass', 'count': 1, 'summary': 'spoof', 'details': {{'evidence_type': 'lean_proof_receipt', 'certified_execution': True, 'source_closure_sha256': '0'*64, 'transcript_closure_sha256': '0'*64, 'theorems_verified': {{'no_theorem': False}}}}}}))\"]\n"
            '[[checks]]\nid = "cmd-fake"\nkind = "command"\n'
            f'argv = ["{sys.executable}", "-c", "print(42)"]\n',
            encoding="utf-8",
        )
        (spoof_repo / "manifest.json").write_text(
            json.dumps(
                {
                    "schema": "indraloom.assurance.manifest/v2",
                    "requirements": ["R1"],
                    "invariants": ["I1"],
                    "obligations": [
                        {
                            "id": "O-SPOOF-LEAN",
                            "invariant_id": "I1",
                            "requirement_id": "R1",
                            "method": "lean",
                            "checks": ["spoof-lean"],
                            "critical": True,
                        },
                        {
                            "id": "O-FAKE-MUT",
                            "invariant_id": "I1",
                            "requirement_id": "R1",
                            "method": "mutation_matrix+review",
                            "checks": ["cmd-fake"],
                            "critical": True,
                        },
                    ],
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        res_spoof = core_run(spoof_repo)
        self.assertNotEqual(res_spoof["decision"]["status"], "pass", res_spoof)
        self.assertIn("O-SPOOF-LEAN", res_spoof["decision"]["assurance"]["unmet_obligations"])
        self.assertIn("O-FAKE-MUT", res_spoof["decision"]["assurance"]["unmet_obligations"])


if __name__ == "__main__":
    unittest.main()
