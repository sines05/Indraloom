"""W00 baseline caller verification, EV01/EV02/VR01 red-green fixtures, and first vertical slice."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from indraloom.assurance.obligations import evaluate_obligations
from indraloom.checkpoints import submit_checkpoint
from indraloom.cli import dispatch, parser
from indraloom.completion import evaluate_completion, finish_task
from indraloom.core import run as core_run
from indraloom.repair import start_repair_attempt
from indraloom.tasks import start_task


def _git_init(repo: Path) -> None:
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "t@e.st"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)


def _write_vr01_service(repo: Path, *, buggy: bool) -> None:
    """Clean SQLite-backed slot & offer lifecycle fixture (1-bug pair for VR01)."""
    if buggy:
        (repo / "guard_logic.py").write_text(
            """def can_accept_offer(record_status: str, record_ver: int, offer_ver: int, offer_status: str) -> bool:
    return offer_status == "PENDING" and record_ver >= offer_ver and record_status != "MISSING"
""",
            encoding="utf-8",
        )
    else:
        (repo / "guard_logic.py").write_text(
            """def can_accept_offer(record_status: str, record_ver: int, offer_ver: int, offer_status: str) -> bool:
    return record_status == "ACTIVE" and record_ver == offer_ver and offer_status == "PENDING"
""",
            encoding="utf-8",
        )
    (repo / "slot_service.py").write_text(
        """import sqlite3
from guard_logic import can_accept_offer


def init_db(db_path: str) -> None:
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS records (id TEXT PRIMARY KEY, status TEXT NOT NULL, owner TEXT NOT NULL, version INTEGER NOT NULL)"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS offers (offer_id TEXT PRIMARY KEY, rec_id TEXT NOT NULL, source_version INTEGER NOT NULL, status TEXT NOT NULL)"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS holdings (id TEXT PRIMARY KEY, rec_id TEXT NOT NULL, units INTEGER NOT NULL)"
        )
        conn.commit()
    finally:
        conn.close()


def create_record(db_path: str, rec_id: str, owner: str, units: int) -> dict:
    conn = sqlite3.connect(db_path)
    try:
        if conn.execute("SELECT status FROM records WHERE id=?", (rec_id,)).fetchone():
            return {"ok": False, "reason": "already_exists"}
        conn.execute("INSERT INTO records VALUES (?, 'ACTIVE', ?, 1)", (rec_id, owner))
        conn.execute("INSERT INTO holdings VALUES (?, ?, ?)", (f"h-{rec_id}-1", rec_id, units))
        conn.commit()
        return {"ok": True, "status": "ACTIVE", "version": 1}
    finally:
        conn.close()


def create_offer(db_path: str, rec_id: str, offer_id: str) -> dict:
    conn = sqlite3.connect(db_path)
    try:
        row = conn.execute("SELECT status, version FROM records WHERE id=?", (rec_id,)).fetchone()
        if not row or row[0] != "ACTIVE":
            return {"ok": False, "reason": "not_active"}
        if conn.execute("SELECT status FROM offers WHERE offer_id=?", (offer_id,)).fetchone():
            return {"ok": False, "reason": "offer_exists"}
        conn.execute("INSERT INTO offers VALUES (?, ?, ?, 'PENDING')", (offer_id, rec_id, row[1]))
        conn.commit()
        return {"ok": True, "offer_id": offer_id, "source_version": row[1]}
    finally:
        conn.close()


def revoke_record(db_path: str, rec_id: str) -> dict:
    conn = sqlite3.connect(db_path)
    try:
        row = conn.execute("SELECT status, version FROM records WHERE id=?", (rec_id,)).fetchone()
        if not row:
            return {"ok": False, "reason": "missing"}
        if row[0] == "REVOKED":
            return {"ok": True, "idempotent": True, "status": "REVOKED"}
        conn.execute("UPDATE records SET status='REVOKED', version=version+1 WHERE id=?", (rec_id,))
        conn.execute("DELETE FROM holdings WHERE rec_id=?", (rec_id,))
        conn.commit()
        return {"ok": True, "status": "REVOKED"}
    finally:
        conn.close()


def accept_offer(db_path: str, offer_id: str) -> dict:
    conn = sqlite3.connect(db_path)
    try:
        offer = conn.execute(
            "SELECT rec_id, source_version, status FROM offers WHERE offer_id=?", (offer_id,)
        ).fetchone()
        if not offer:
            return {"ok": False, "reason": "missing_offer"}
        rec_id, src_ver, ostatus = offer
        rec = conn.execute("SELECT status, version FROM records WHERE id=?", (rec_id,)).fetchone()
        if not rec:
            return {"ok": False, "reason": "missing_record"}
        if not can_accept_offer(rec[0], rec[1], src_ver, ostatus):
            return {"ok": False, "reason": "revoked_or_stale_offer", "status": rec[0]}
        conn.execute("UPDATE records SET status='ACTIVE' WHERE id=?", (rec_id,))
        conn.execute("INSERT OR REPLACE INTO holdings VALUES (?, ?, 10)", (f"h-{rec_id}-1", rec_id))
        conn.execute("UPDATE offers SET status='ACCEPTED' WHERE offer_id=?", (offer_id,))
        conn.commit()
        return {"ok": True, "status": "ACTIVE"}
    finally:
        conn.close()
""",
        encoding="utf-8",
    )


def _write_vr01_suite(repo: Path) -> None:
    (repo / "test_slots.py").write_text(
        """import sqlite3
import tempfile
import unittest
from pathlib import Path
from guard_logic import can_accept_offer
from slot_service import accept_offer, create_offer, create_record, init_db, revoke_record


class SlotLifecycleTests(unittest.TestCase):
    def test_guard_truth_table(self):
        self.assertTrue(can_accept_offer("ACTIVE", 1, 1, "PENDING"))
        self.assertFalse(can_accept_offer("REVOKED", 2, 1, "PENDING"))
        self.assertFalse(can_accept_offer("ACTIVE", 2, 1, "PENDING"))
        self.assertFalse(can_accept_offer("ACTIVE", 1, 2, "PENDING"))
        self.assertFalse(can_accept_offer("ACTIVE", 1, 1, "ACCEPTED"))

    def test_revoked_record_rejects_old_offer(self):
        with tempfile.TemporaryDirectory() as td:
            db = str(Path(td) / "state.db")
            init_db(db)
            self.assertTrue(create_record(db, "R1", "owner-a", 10)["ok"])
            self.assertTrue(create_offer(db, "R1", "O1")["ok"])
            self.assertEqual(revoke_record(db, "R1")["status"], "REVOKED")
            res = accept_offer(db, "O1")
            self.assertFalse(res["ok"])
            self.assertEqual(res["reason"], "revoked_or_stale_offer")
            with sqlite3.connect(db) as conn:
                status = conn.execute("SELECT status FROM records WHERE id='R1'").fetchone()[0]
                hold_cnt = conn.execute("SELECT COUNT(*) FROM holdings WHERE rec_id='R1'").fetchone()[0]
            self.assertEqual(status, "REVOKED")
            self.assertEqual(hold_cnt, 0)
""",
        encoding="utf-8",
    )
    (repo / "stateful_driver.py").write_text(
        """import json, sqlite3, sys, tempfile
from pathlib import Path
from slot_service import accept_offer, create_offer, create_record, init_db, revoke_record

req = json.load(sys.stdin)
actions = req["actions"]
with tempfile.TemporaryDirectory() as td:
    db = str(Path(td) / "s.db")
    init_db(db)
    steps = []
    ok = True
    for act in actions:
        if act == "create":
            res = create_record(db, "R1", "owner-a", 10)
        elif act == "propose":
            res = create_offer(db, "R1", "O1")
        elif act == "revoke":
            res = revoke_record(db, "R1")
        elif act == "accept_old":
            res = accept_offer(db, "O1")
        else:
            res = {"ok": False}
        with sqlite3.connect(db) as conn:
            row = conn.execute("SELECT status FROM records WHERE id='R1'").fetchone()
            holds = conn.execute("SELECT COUNT(*) FROM holdings WHERE rec_id='R1'").fetchone()[0]
        rec_status = row[0] if row else "NONE"
        steps.append({"action": act, "accepted": bool(res.get("ok")), "rec_status": rec_status, "holds": holds})
        if act == "accept_old" and rec_status == "REVOKED" and res.get("ok"):
            ok = False
        if len(steps) >= 2 and steps[-2]["rec_status"] == "REVOKED" and rec_status != "REVOKED":
            ok = False
print(json.dumps({"ok": ok, "witness": {"actions_executed": actions, "steps": steps}}))
""",
        encoding="utf-8",
    )
    (repo / "fault_driver.py").write_text(
        """import json, sys
from slot_service import accept_offer, create_offer, create_record, init_db, revoke_record
req=json.load(sys.stdin)
db=req["database"]
if req["op"]=="setup":
    init_db(db)
    create_record(db,"R1","owner-a",10)
    create_offer(db,"R1","O1")
else:
    res=revoke_record(db,"R1")
    ok=res.get("status")=="REVOKED"
    if res.get("idempotent"):
        ok=ok and not accept_offer(db,"O1")["ok"]
    print(json.dumps({"ok":ok}))
""",
        encoding="utf-8",
    )
    (repo / "prop_driver.py").write_text(
        """import json, sqlite3, sys, tempfile
from pathlib import Path
from slot_service import accept_offer, create_offer, create_record, init_db, revoke_record

req = json.load(sys.stdin)
units = int(req["inputs"]["units"])
with tempfile.TemporaryDirectory() as td:
    db = str(Path(td) / "p.db")
    init_db(db)
    create_record(db, "R1", "owner-a", units)
    create_offer(db, "R1", "O1")
    revoke_record(db, "R1")
    res = accept_offer(db, "O1")
    with sqlite3.connect(db) as conn:
        st = conn.execute("SELECT status FROM records WHERE id='R1'").fetchone()[0]
ok = (not res.get("ok")) and st == "REVOKED"
print(json.dumps({"ok": ok, "witness": {"seed": req["seed"], "units": units, "status": st}}))
""",
        encoding="utf-8",
    )
    (repo / "oracle_cal.py").write_text(
        """import json, sys
target = sys.argv[1]
data = json.loads(open(target, encoding="utf-8").read())
if data.get("buggy"):
    sys.stderr.write("AssertionError: REVOKED_OFFER_ACCEPTED\\n")
    sys.exit(1)
print("OK")
""",
        encoding="utf-8",
    )
    (repo / "review_plugin.py").write_text(
        """import json, sys
req = json.load(sys.stdin)
print(json.dumps({
    "id": req["check"]["id"],
    "status": "pass",
    "count": 1,
    "summary": "Verified DB call sites and trace seams cleanly",
    "details": {"evidence_type": "review", "producer": "independent-checker"},
}))
""",
        encoding="utf-8",
    )
    (repo / "trace_plugin.py").write_text(
        """import json, sys
req = json.load(sys.stdin)
print(json.dumps({
    "id": req["check"]["id"],
    "status": "pass",
    "count": 2,
    "summary": "Observed SQLite trace with reject and idempotent duplicate revoke",
    "details": {
        "evidence_type": "trace",
        "trace": [
            {"action": "revoke", "accepted": True, "status": "REVOKED"},
            {"action": "accept_old", "accepted": False, "reason": "revoked_or_stale_offer", "status": "REVOKED"},
        ],
    },
}))
""",
        encoding="utf-8",
    )
    (repo / "model.tla").write_text(
        """---- MODULE model ----
VARIABLES st, ver, hold
Init == st = "ACTIVE" /\\ ver = 1 /\\ hold = 1
Revoke == st = "ACTIVE" /\\ st' = "REVOKED" /\\ ver' = 2 /\\ hold' = 0
AcceptOld == st = "ACTIVE" /\\ st' = "ACTIVE" /\\ ver' = ver /\\ hold' = 1
Next == Revoke \\/ AcceptOld
Inv == (st = "REVOKED" => hold = 0)
====
""",
        encoding="utf-8",
    )
    (repo / "model.cfg").write_text(
        "INIT Init\nNEXT Next\nINVARIANT Inv\nCHECK_DEADLOCK FALSE\n", encoding="utf-8"
    )
    (repo / "replay.json").write_text(
        json.dumps(
            {
                "state": {"st": "st", "ver": "ver", "hold": "hold"},
                "actions": {
                    "Revoke": {"api": "Revoke", "op": "revoke"},
                    "AcceptOld": {"api": "AcceptOld", "op": "accept_old"},
                },
                "traces": [["AcceptOld"], ["Revoke", "AcceptOld"]],
            }
        ),
        encoding="utf-8",
    )
    (repo / "replay_driver.py").write_text(
        """import json, sqlite3, sys, tempfile
from pathlib import Path
from slot_service import accept_offer, create_offer, create_record, init_db, revoke_record

req = json.load(sys.stdin)
with tempfile.TemporaryDirectory() as td:
    db = str(Path(td) / "r.db")
    init_db(db)
    create_record(db, "R1", "owner-a", 10)
    create_offer(db, "R1", "O1")
    out = []
    for step in req:
        op = step["op"]
        act_name = step["api"]
        res = revoke_record(db, "R1") if op == "revoke" else accept_offer(db, "O1")
        with sqlite3.connect(db) as conn:
            row = conn.execute("SELECT status, version FROM records WHERE id='R1'").fetchone()
            holds = conn.execute("SELECT COUNT(*) FROM holdings WHERE rec_id='R1'").fetchone()[0]
        out.append({"action": act_name, "enabled": bool(res.get("ok")), "st": row[0], "ver": row[1], "hold": holds})
print(json.dumps({"trace": out}))
""",
        encoding="utf-8",
    )
    (repo / "good.json").write_text('{"buggy": false}', encoding="utf-8")
    (repo / "bad.json").write_text('{"buggy": true}', encoding="utf-8")


class W00BaselineAndSliceTests(unittest.TestCase):
    def setUp(self):
        orig_jar = Path.home() / ".local" / "share" / "indraloom" / "tools" / "tla2tools.jar"
        self.enterContext(patch.dict(os.environ))
        os.environ.pop("CI", None)
        os.environ.pop("INDRALOOM_APPROVAL_MODE", None)
        if orig_jar.is_file() and not os.environ.get("INDRALOOM_TLC_JAR"):
            os.environ["INDRALOOM_TLC_JAR"] = str(orig_jar)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.home = self.root / "home"
        self.home.mkdir()
        os.environ["HOME"] = str(self.home)
        os.environ["INDRALOOM_HOME"] = str(self.home / ".indraloom")

    def test_v1_command_only_verify_does_not_bypass_high_risk_completion(self):
        """A version=1 command-only verify PASS must not silently grant completion on high-risk tasks when unverified."""
        repo = self.root / "v1_repo"
        repo.mkdir()
        _git_init(repo)
        (repo / "payments.py").write_text("def refund(x):\n    return x\n", encoding="utf-8")
        (repo / "test_payments.py").write_text(
            "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self):\n        self.assertTrue(True)\n",
            encoding="utf-8",
        )
        (repo / "indraloom.toml").write_text(
            f'version = 1\n[[checks]]\nid = "unit"\nkind = "command"\nargv = [{json.dumps(sys.executable)}, "-m", "unittest", "test_payments.py"]\n',
            encoding="utf-8",
        )
        subprocess.run(["git", "add", "."], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)

        rep = core_run(repo)
        self.assertEqual(rep["decision"]["status"], "pass")
        tid = start_task(
            repo, intent="Fix financial refund cap race condition in payments.py", actor="alice"
        )["task_id"]
        fin = evaluate_completion(repo, tid, report=f".indraloom/runs/{rep['run']}/report.json")
        self.assertEqual(fin["completion"], "blocked")
        self.assertNotEqual(fin["exit_code"], 0)

    def test_ev01_ev02_red_reproduction_records_exact_baseline_gap(self):
        """Confirm baseline behavior for fake label-only EV01/EV02 drivers before W01 tightening."""
        repo = self.root / "ev_repo"
        repo.mkdir()
        _git_init(repo)
        (repo / "fault_echo.py").write_text(
            "import json, sys\nreq = json.load(sys.stdin)\n"
            'print(json.dumps({"ok": True, "witness": {"injected": req["fault"]}}))\n',
            encoding="utf-8",
        )
        (repo / "state_barrier_only.py").write_text(
            "import json, sys\nreq = json.load(sys.stdin)\n"
            'print(json.dumps({"ok": True, "witness": {"barrier": "same_for_all", "count": len(req["actions"])}}))\n',
            encoding="utf-8",
        )
        (repo / "indraloom.toml").write_text(
            "version = 1\n"
            '[[checks]]\nid = "ev01-fault"\nkind = "fault"\ndriver = "fault_echo.py"\nfaults = ["timeout"]\n'
            '[[checks]]\nid = "ev02-state"\nkind = "stateful"\ndriver = "state_barrier_only.py"\nactions = ["a", "b"]\ndepth = 2\n',
            encoding="utf-8",
        )
        subprocess.run(["git", "add", "."], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)

        cfg_v2 = {
            "mode": "enforce",
            "obligations": [
                {"id": "O-FAULT", "invariant_id": "I-F", "method": "fault", "checks": ["ev01-fault"]},
                {"id": "O-STATE", "invariant_id": "I-S", "method": "stateful", "checks": ["ev02-state"]},
            ],
        }
        rep = core_run(repo)
        ev_map = {e["id"]: e for e in rep["evidence"]}
        ass = evaluate_obligations(cfg_v2, ev_map, plan_digest=rep["plan"]["digest"])
        self.assertEqual(ass["status"], "inconclusive")
        self.assertIn("O-FAULT", ass["unmet_obligations"])
        self.assertIn("O-STATE", ass["unmet_obligations"])
        self.assertIn("method_evidence_mismatch:fault_label_only_rejected", ass["reason_codes"])
        self.assertIn("method_evidence_mismatch:stateful_barrier_only_rejected", ass["reason_codes"])

    def test_vr01_vertical_slice_bug_repair_fresh_replay_to_receipt(self):
        """W00 vertical slice: SQLite rule -> mutant fails -> repair work item -> fix -> fresh replay -> receipt."""
        repo = self.root / "vr01_repo"
        repo.mkdir()
        _git_init(repo)
        _write_vr01_service(repo, buggy=True)
        _write_vr01_suite(repo)
        (repo / "manifest.json").write_text(
            json.dumps(
                {
                    "schema": "indraloom.assurance.manifest/v2",
                    "requirements": ["R1"],
                    "invariants": ["I1"],
                    "obligations": [
                        {
                            "id": "OBL-LOGIC-CORE",
                            "requirement_id": "R1",
                            "invariant_id": "I1",
                            "method": "examples+property+mutation",
                            "checks": ["unit-vr01", "prop-vr01", "mut-vr01"],
                            "negative_controls": ["cal-neg"],
                            "scope": "full",
                        },
                        {
                            "id": "OBL-EFFECT-SAFETY",
                            "requirement_id": "R1",
                            "invariant_id": "I1",
                            "method": "fault+stateful+calibration",
                            "checks": ["fault-vr01", "state-vr01", "cal-vr01"],
                            "negative_controls": ["cal-neg"],
                            "scope": "full",
                        },
                        {
                            "id": "OBL-ESCALATE-FULL-REVIEW",
                            "requirement_id": "R1",
                            "invariant_id": "I1",
                            "method": "full_verify+review",
                            "checks": ["unit-vr01", "rev-vr01"],
                            "scope": "full",
                        },
                        {
                            "id": "OBL-RESOLVE-UNRESOLVED",
                            "requirement_id": "R1",
                            "invariant_id": "I1",
                            "method": "review",
                            "checks": ["rev-vr01"],
                            "scope": "full",
                        },
                        {
                            "id": "OBL-VERIFIER-CHALLENGE",
                            "requirement_id": "R1",
                            "invariant_id": "I1",
                            "method": "calibration+mutation_matrix",
                            "checks": ["cal-vr01", "mut-vr01"],
                            "negative_controls": ["cal-neg"],
                            "scope": "full",
                        },
                        {
                            "id": "OBL-IDEMPOTENCY-FAULT",
                            "requirement_id": "R1",
                            "invariant_id": "I1",
                            "method": "fault+idempotency+trace",
                            "checks": ["fault-vr01", "state-vr01", "trace-vr01"],
                            "scope": "full",
                        },
                        {
                            "id": "OBL-TLC-MODEL",
                            "requirement_id": "R1",
                            "invariant_id": "I1",
                            "method": "tlc",
                            "checks": ["tlc-vr01"],
                            "scope": "full",
                        },
                        {
                            "id": "OBL-MODEL-REPLAY",
                            "requirement_id": "R1",
                            "invariant_id": "I1",
                            "method": "model_replay",
                            "checks": ["tlc-vr01"],
                            "scope": "full",
                        },
                    ],
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        py = json.dumps(sys.executable)
        (repo / "indraloom.toml").write_text(
            "version = 2\n"
            '[review]\nmode = "auto"\n'
            '[assurance]\nmanifest = "manifest.json"\nmode = "enforce"\n'
            f'[[checks]]\nid = "unit-vr01"\nkind = "command"\nargv = [{py}, "-m", "unittest", "test_slots.py"]\n'
            '[[checks]]\nid = "prop-vr01"\nkind = "property"\ndriver = "prop_driver.py"\ndomains = {units = [5, 10, 20]}\ncases = 3\nseed = 7\n'
            '[[checks]]\nid = "state-vr01"\nkind = "stateful"\ndriver = "stateful_driver.py"\nactions = ["create", "propose", "revoke", "accept_old"]\nsequences = [["create","propose","revoke","accept_old"]]\ndepth = 2\n'
            '[[checks]]\nid = "fault-vr01"\nkind = "fault"\ndriver = "fault_driver.py"\nprotocol = "sqlite_retry"\nfaults = ["duplicate_delivery"]\nobserve_sql = "SELECT status, version, (SELECT COUNT(*) FROM holdings) FROM records"\n'
            f'[[checks]]\nid = "cal-vr01"\nkind = "calibration"\nargv = [{py}, "oracle_cal.py", "{{target}}"]\npositive = "good.json"\nnegative = "bad.json"\ninclude = ["oracle_cal.py"]\nfingerprint = "REVOKED_OFFER_ACCEPTED"\n'
            f'[[checks]]\nid = "cal-neg"\nkind = "calibration"\nargv = [{py}, "oracle_cal.py", "{{target}}"]\npositive = "good.json"\nnegative = "bad.json"\ninclude = ["oracle_cal.py"]\nfingerprint = "REVOKED_OFFER_ACCEPTED"\n'
            f'[[checks]]\nid = "mut-vr01"\nkind = "python_mutation"\nsource = "guard_logic.py"\ninclude = ["test_slots.py", "slot_service.py"]\nargv = [{py}, "-m", "unittest", "test_slots.py"]\nfingerprint = "AssertionError"\nlimit = 10\n'
            f'[[checks]]\nid = "rev-vr01"\nkind = "plugin"\nargv = [{py}, "review_plugin.py"]\n'
            f'[[checks]]\nid = "trace-vr01"\nkind = "plugin"\nargv = [{py}, "trace_plugin.py"]\n'
            f'[[checks]]\nid = "tlc-vr01"\nkind = "tlc"\nfile = "model.tla"\ncfg = "model.cfg"\nreplay = "replay.json"\nreplay_argv = [{py}, "replay_driver.py"]\n',
            encoding="utf-8",
        )
        subprocess.run(["git", "add", "."], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)

        tid = start_task(repo, intent="Fix stale offer slot acceptance in guard_logic.py", actor="alice")[
            "task_id"
        ]
        # Failing buggy run via CLI
        fail_res = dispatch(parser().parse_args(["--root", str(repo), "verify", "--task-id", tid]))
        self.assertEqual(fail_res["decision"]["status"], "fail")

        # Cannot finish while failing
        blocked = finish_task(repo, tid)
        self.assertIn(blocked["completion"], ("blocked", "denied"))
        self.assertNotEqual(blocked["exit_code"], 0)

        # Start repair attempt from generated work item
        attempt = start_repair_attempt(repo, tid, actor="alice")
        self.assertIn("work_item_id", attempt)

        # Fix the buggy implementation, prepare stage artifacts, and re-verify on stable tree
        _write_vr01_service(repo, buggy=False)
        (repo / "reproduce.json").write_text(
            json.dumps(
                {
                    "evidence_refs": ["slot_service.py", "guard_logic.py"],
                    "findings": "Accepting stale offer resurrected REVOKED holding.",
                }
            ),
            encoding="utf-8",
        )
        (repo / "fix.md").write_text(
            "# Fix\n\nAdded ACTIVE status and version check in `guard_logic.py`.\n",
            encoding="utf-8",
        )
        pass_res = dispatch(parser().parse_args(["--root", str(repo), "verify", "--task-id", tid]))
        if pass_res["decision"]["status"] != "pass":
            self.fail(f"Expected pass after fix, got {json.dumps(pass_res['decision'], indent=2)}")

        # Fresh replay on repaired driver via production CLI
        replay_res = dispatch(
            parser().parse_args(["--root", str(repo), "replay", "state-vr01", "--run", pass_res["run"]])
        )
        self.assertEqual(replay_res["status"], "pass")

        rep_ref = pass_res.get("report_ref") or f".indraloom/runs/{pass_res['run']}/report.json"
        for _ in range(12):
            nxt = dispatch(
                parser().parse_args(["--root", str(repo), "task", "next", tid, "--level", "native"])
            )
            stage_id = nxt.get("next_stage")
            if not stage_id:
                break
            _, _, st = stage_id.partition(":")
            if st == "verify" or nxt.get("verified_required"):
                submit_checkpoint(repo, tid, stage=stage_id, artifact=rep_ref, actor="alice")
            elif st == "review":
                review_out = dispatch(
                    parser().parse_args(
                        [
                            "--root",
                            str(repo),
                            "review",
                            "record",
                            "--task-id",
                            tid,
                            "--stage",
                            stage_id,
                            "--level",
                            "agent_independent",
                            "--reviewer",
                            "bob-reviewer",
                        ]
                    )
                )
                submit_checkpoint(
                    repo,
                    tid,
                    stage=stage_id,
                    artifact=review_out["review_ref"],
                    review_approval=review_out["review_ref"],
                    actor="alice",
                )
            elif st in ("reproduce", "discover", "scope", "investigate"):
                submit_checkpoint(repo, tid, stage=stage_id, artifact="reproduce.json", actor="alice")
            else:
                submit_checkpoint(repo, tid, stage=stage_id, artifact="fix.md", actor="alice")

        fin_ok = finish_task(repo, tid)
        self.assertEqual(fin_ok["completion"], "granted")
        aud = dispatch(
            parser().parse_args(
                ["--root", str(repo), "task", "audit", fin_ok["receipt_ref"], "--task-id", tid]
            )
        )
        self.assertEqual(aud["status"], "pass")
