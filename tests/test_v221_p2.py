"""Comprehensive tests for Indraloom v2.2.1 P2 (Delegation, Schedule Hard Crash, Domains Unpacking, Relations/Mining Types)."""

from __future__ import annotations

import ast
import gc
import hashlib
import json
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest
import weakref

from indraloom.assurance import schedule as schedule_mod
from indraloom.assurance.domains import interpret_function
from indraloom.assurance.mining import evaluate_invariant, mine_invariants
from indraloom.assurance.relations import (
    MetamorphicRelation,
    assert_type_preserving,
    recovery_idempotence_relation,
    run_metamorphic,
    type_preserving_equal,
)
from indraloom.assurance.schedule import run_hard_crash_campaign, run_schedule_campaign
from indraloom.delegation import delegate


def _git(repo: Path, *args: str) -> str:
    res = subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True)
    return res.stdout


def _fn(src: str) -> ast.FunctionDef:
    return ast.parse(src).body[0]  # type: ignore[return-value]


class V221P2Tests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name).resolve()

    def test_p2_delegation_worktree_commits_summary_only_base_sha_and_digest_pin(self):
        repo = self.work / "repo"
        repo.mkdir()
        out = self.work / "out"
        out.mkdir()

        _git(repo, "init")
        _git(repo, "config", "user.email", "p2@example.com")
        _git(repo, "config", "user.name", "P2")
        (repo / "app.py").write_text('STATE = "bad"\n', encoding="utf-8")
        _git(repo, "add", "app.py")
        _git(repo, "commit", "-m", "initial bad")
        base_sha = _git(repo, "rev-parse", "HEAD").strip()

        # Worker commits bad -> ok inside worktree and returns ONLY a text summary (no explicit diff)
        worker_commit_summary_only = (
            "import json, subprocess\n"
            "from pathlib import Path\n"
            "Path('app.py').write_text('STATE = \"ok\"\\n', encoding='utf-8')\n"
            "subprocess.run(['git', 'config', 'user.email', 'w@example.com'], check=True)\n"
            "subprocess.run(['git', 'config', 'user.name', 'Worker'], check=True)\n"
            "subprocess.run(['git', 'add', 'app.py'], check=True)\n"
            "subprocess.run(['git', 'commit', '-m', 'worker fix bad to ok'], check=True, capture_output=True)\n"
            "print(json.dumps({'summary': 'Committed STATE fix from bad to ok'}))\n"
        )
        judge = (
            "import json, sys\n"
            "r = json.load(sys.stdin)\n"
            "diff = r['proposal'].get('diff', '')\n"
            "ok = bool(r['verification']['passed']) and '+STATE = \"ok\"' in diff\n"
            "print(json.dumps({'id': r['id'], 'accept': ok, 'reason': 'verified committed diff'}))\n"
        )
        check = {
            "mode": "worktree",
            "include": [],
            "verify_argv": [sys.executable, "-c", "import app; assert app.STATE == 'ok'"],
            "judge": [sys.executable, "-c", judge],
            "tasks": [
                {
                    "id": "t1",
                    "prompt": "fix STATE",
                    "argv": [sys.executable, "-c", worker_commit_summary_only],
                }
            ],
        }
        res = delegate(check, repo, out)
        self.assertEqual(res["status"], "pass", res)
        self.assertEqual(res["details"]["base_sha"], base_sha)
        row = res["details"]["tasks"][0]
        self.assertTrue(row["accepted"])
        self.assertEqual(row["base_sha"], base_sha)
        self.assertTrue(row["verification"]["passed"])
        self.assertTrue(row["verification"]["diff_applied"])
        self.assertEqual(row["verification"]["base_sha"], base_sha)

        ev = out / row["evidence"]
        diff_file = ev / "proposal.diff"
        self.assertTrue(diff_file.is_file())
        diff_bytes = diff_file.read_bytes()
        expected_sha = hashlib.sha256(diff_bytes).hexdigest()
        self.assertEqual(row["diff_sha256"], expected_sha)
        self.assertEqual(row["verification"]["diff_sha256"], expected_sha)
        diff_text = diff_bytes.decode("utf-8")
        self.assertIn('-STATE = "bad"', diff_text)
        self.assertIn('+STATE = "ok"', diff_text)
        saved_prop = json.loads((ev / "proposal.json").read_text(encoding="utf-8"))
        self.assertEqual(saved_prop["diff"], diff_text)
        # Original repo remains untouched
        self.assertEqual((repo / "app.py").read_text(encoding="utf-8"), 'STATE = "bad"\n')

        # Negative control: worker commits broken value + lenient judge approves -> verifier blocks
        out_neg = self.work / "out_neg"
        out_neg.mkdir()
        worker_bad_commit = (
            "import json, subprocess\n"
            "from pathlib import Path\n"
            "Path('app.py').write_text('STATE = \"worse\"\\n', encoding='utf-8')\n"
            "subprocess.run(['git', 'config', 'user.email', 'w@example.com'], check=True)\n"
            "subprocess.run(['git', 'config', 'user.name', 'Worker'], check=True)\n"
            "subprocess.run(['git', 'add', 'app.py'], check=True)\n"
            "subprocess.run(['git', 'commit', '-m', 'break'], check=True, capture_output=True)\n"
            "print(json.dumps({'summary': 'committed change'}))\n"
        )
        lenient_judge = (
            "import json, sys\n"
            "r = json.load(sys.stdin)\n"
            "print(json.dumps({'id': r['id'], 'accept': True, 'reason': 'LGTM'}))\n"
        )
        res_neg = delegate(
            {
                **check,
                "judge": [sys.executable, "-c", lenient_judge],
                "tasks": [
                    {"id": "t1", "prompt": "fix STATE", "argv": [sys.executable, "-c", worker_bad_commit]}
                ],
            },
            repo,
            out_neg,
        )
        self.assertEqual(res_neg["status"], "fail", res_neg)
        neg_row = res_neg["details"]["tasks"][0]
        self.assertFalse(neg_row["accepted"])
        self.assertTrue(neg_row["blocked_by_verifier"])
        self.assertFalse(neg_row["verification"]["passed"])
        self.assertIn('+STATE = "worse"', (out_neg / neg_row["evidence"] / "proposal.diff").read_text())

    def test_p2_schedule_hard_crash_sigkill_and_cooperative_cancellation(self):
        # 1. Real subprocess SIGKILL on fresh temp DB (auto-created + explicit fresh path)
        res_auto = run_hard_crash_campaign(job_id="auto-hc")
        self.assertEqual(res_auto["status"], "pass", res_auto)
        self.assertEqual(res_auto["evidence_class"], "os_hard_crash")
        self.assertTrue(res_auto["accepted_as_hard_crash"])
        self.assertTrue(res_auto["hard_crash_evidence"])
        self.assertTrue(res_auto["killed_by_sigkill"])
        self.assertEqual(res_auto["returncode"], -int(signal.SIGKILL))
        self.assertFalse(res_auto["finally_executed"])
        self.assertTrue(res_auto["kill_point"]["confirmed"])
        self.assertEqual(res_auto["kill_point"]["name"], "after_claim_before_commit")
        self.assertTrue(res_auto["durability"]["committed_claim_persisted"])
        self.assertTrue(res_auto["durability"]["phantom_uncommitted_rolled_back"])
        self.assertTrue(res_auto["durability"]["recovery_verified"])

        # Explicit fresh path + verify refusal on pre-existing DB
        fresh_db = self.work / "hard_crash.db"
        res_explicit = run_hard_crash_campaign(fresh_db, "job-hc-1")
        self.assertEqual(res_explicit["status"], "pass", res_explicit)
        self.assertEqual(res_explicit["durability"]["job_after_recovery"]["status"], "recovered")
        self.assertIsNone(res_explicit["durability"]["job_after_recovery"]["result"])

        # Running again against the now-existing DB MUST refuse with inconclusive
        before_bytes = fresh_db.read_bytes()
        refused = run_hard_crash_campaign(fresh_db, "job-hc-2")
        self.assertEqual(refused["status"], "inconclusive", refused)
        self.assertEqual(refused["reason"], "existing_db_prohibited")
        self.assertFalse(refused["hard_crash_evidence"])
        self.assertEqual(fresh_db.read_bytes(), before_bytes)

        # Even a 0-byte pre-existing file is refused
        empty_existing = self.work / "empty_existing.db"
        empty_existing.write_bytes(b"")
        refused_empty = run_hard_crash_campaign(empty_existing, "job-hc-3")
        self.assertEqual(refused_empty["status"], "inconclusive", refused_empty)
        self.assertEqual(refused_empty["reason"], "existing_db_prohibited")

        # 2. Cooperative generator cancellation cleans up immediately without deque leak
        self.assertFalse(hasattr(schedule_mod, "_CRASHED_GENERATORS"))
        finally_count = 0
        refs: list[weakref.ref] = []

        def cancel_actor(_rng):
            nonlocal finally_count
            try:
                _ = yield {"phase": "init"}
                _ = yield {"phase": "work"}
            finally:
                finally_count += 1

        for _ in range(300):

            def factory(_rng):
                g = cancel_actor(_rng)
                refs.append(weakref.ref(g))
                return g

            res_cancel = run_schedule_campaign(
                mode="parallel_independent",
                actors={"w1": factory},
                schedule=[{"actor": "w1", "fault": None}, {"actor": "w1", "fault": "cancel"}],
            )
            self.assertEqual(res_cancel["status"], "pass")
            self.assertEqual(res_cancel["evidence_class"], "cooperative_simulation")
            self.assertFalse(res_cancel["hard_crash_evidence"])
            self.assertFalse(res_cancel["accepted_as_hard_crash"])

        gc.collect()
        self.assertEqual(finally_count, 300)
        self.assertTrue(all(r() is None for r in refs))

        # Cooperative simulated crash also clearly marked cooperative_simulation (NOT hard crash)
        res_sim = run_schedule_campaign(
            mode="parallel_independent",
            actors={"w1": lambda _rng: (yield {"phase": "init"})},
            schedule=[{"actor": "w1", "fault": "crash"}],
        )
        self.assertEqual(res_sim["evidence_class"], "cooperative_simulation")
        self.assertFalse(res_sim["hard_crash_evidence"])
        self.assertFalse(res_sim["accepted_as_hard_crash"])

    def test_p2_domains_tuple_list_nested_unpacking_aliases_and_branch_joins(self):
        # Basic tuple unpacking overwrites prior x = 0 (never stale [0, 0])
        res_tuple = interpret_function(_fn("def f():\n    x = 0\n    x, y = 8, 9\n    return x\n"))
        self.assertEqual(res_tuple["return_interval"]["lo"], 8)
        self.assertEqual(res_tuple["return_interval"]["hi"], 8)
        self.assertEqual(res_tuple["exit_vars"]["y"]["interval"], [9, 9])

        # List unpacking overwrites prior x = 0
        res_list = interpret_function(_fn("def f():\n    x = 0\n    [x, y] = [8, 9]\n    return x\n"))
        self.assertEqual(res_list["return_interval"]["lo"], 8)
        self.assertEqual(res_list["return_interval"]["hi"], 8)

        # Nested unpacking (a, (b, c)) = (8, (2, 3))
        res_nested = interpret_function(
            _fn("def f():\n    a = 0\n    (a, (b, c)) = (8, (2, 3))\n    return a + b\n")
        )
        self.assertEqual(res_nested["return_interval"]["lo"], 10)
        self.assertEqual(res_nested["return_interval"]["hi"], 10)
        self.assertEqual(res_nested["exit_vars"]["a"]["interval"], [8, 8])
        self.assertEqual(res_nested["exit_vars"]["c"]["interval"], [3, 3])

        # Swap a, b = b, a
        res_swap = interpret_function(_fn("def f():\n    a = 1\n    b = 8\n    a, b = b, a\n    return a\n"))
        self.assertEqual(res_swap["return_interval"]["lo"], 8)
        self.assertEqual(res_swap["return_interval"]["hi"], 8)
        self.assertEqual(res_swap["exit_vars"]["b"]["interval"], [1, 1])

        # Unpacking from unknown RHS invalidates x soundly to TOP (covering 8, never stale [0, 0])
        res_unk = interpret_function(_fn("def f(pair):\n    x = 0\n    (x, (y, z)) = pair\n    return x\n"))
        self.assertIsNone(res_unk["return_interval"]["lo"])
        self.assertIsNone(res_unk["return_interval"]["hi"])

        # Branch join with unpacking covers both 0 and 8 soundly
        res_branch = interpret_function(
            _fn("def f(flag):\n    x = 0\n    if flag:\n        x, y = 8, 9\n    return x\n")
        )
        self.assertEqual(res_branch["return_interval"]["lo"], 0)
        self.assertEqual(res_branch["return_interval"]["hi"], 8)

        # Resource alias propagation across unpacking and invalidation on branch reassignment
        res_alias_clean = interpret_function(
            _fn("def f():\n    a = open_resource()\n    b, c = a, 8\n    b.close()\n    return c\n")
        )
        self.assertEqual(res_alias_clean["findings"], [], res_alias_clean)
        self.assertEqual(res_alias_clean["return_interval"]["lo"], 8)
        self.assertEqual(res_alias_clean["return_interval"]["hi"], 8)

        res_alias_leak = interpret_function(
            _fn(
                "def f(flag):\n"
                "    a = open_resource()\n"
                "    b = a\n"
                "    if flag:\n"
                "        a = open_resource()\n"
                "    a.close()\n"
                "    return 0\n"
            )
        )
        self.assertTrue(
            any(f["kind"] == "LEAK_POSSIBLE" and f["variable"] == "b" for f in res_alias_leak["findings"]),
            res_alias_leak,
        )

    def test_p2_relations_and_mining_type_preservation_and_missing_fields_inconclusive(self):
        # Type-preserving equality helper checks
        self.assertFalse(type_preserving_equal(True, 1))
        self.assertFalse(type_preserving_equal(False, 0))
        self.assertFalse(type_preserving_equal(1, 1.0))
        self.assertFalse(type_preserving_equal({"k": True}, {"k": 1}))
        self.assertFalse(type_preserving_equal([False], [0]))
        self.assertTrue(type_preserving_equal({"k": [1, True, 1.0]}, {"k": [1, True, 1.0]}))
        with self.assertRaises(AssertionError):
            assert_type_preserving(True, 1)
        with self.assertRaises(AssertionError):
            assert_type_preserving(False, 0)

        # Metamorphic comparator rejects True vs 1 and False vs 0
        mr_strict = MetamorphicRelation(
            name="strict_type_eq",
            transform=lambda x: {"v": 1 if x["v"] is True else 0},
            relation=lambda x, xp, ny, nyp: type_preserving_equal(ny, nyp),
        )
        res_bool_int = run_metamorphic(lambda x: x["v"], [{"v": True}, {"v": False}], mr_strict)
        self.assertEqual(res_bool_int["status"], "fail", res_bool_int)
        self.assertEqual(res_bool_int["reason"], "relation_violated")

        # Recovery relation with missing observation fields MUST return inconclusive (not pass/checked)
        rec_mr = recovery_idempotence_relation()
        res_missing = run_metamorphic(
            lambda _case: {"job": {"status": "pending"}},
            [{"job_id": "j1", "rounds": 1}],
            rec_mr,
        )
        self.assertEqual(res_missing["status"], "inconclusive", res_missing)
        self.assertEqual(res_missing["reason"], "missing_observation_fields")
        self.assertEqual(res_missing["count"], 0)

        # Mining: True vs 1 and False vs 0 and 1 vs 1.0 refuted (not treated as equal)
        disc_const = [
            {
                "trace_id": "d1",
                "after": {"flag": 1, "zero": 0},
                "accepted": False,
                "before": {"flag": 1},
                "active_owners": ["a"],
            },
            {
                "trace_id": "d2",
                "after": {"flag": 1, "zero": 0},
                "accepted": False,
                "before": {"flag": 1},
                "active_owners": ["a"],
            },
            {
                "trace_id": "d3",
                "after": {"flag": 1, "zero": 0},
                "accepted": False,
                "before": {"flag": 1},
                "active_owners": ["a"],
            },
        ]
        hold_bool = [
            {
                "trace_id": "h1",
                "after": {"flag": True, "zero": False},
                "accepted": False,
                "before": {"flag": 1, "zero": 0},
                "active_owners": [True, 1],
            }
        ]
        mined_bool = mine_invariants(disc_const, hold_bool, min_samples=3)
        refuted_preds = {r["predicate"] for r in mined_bool["refuted"]}
        self.assertIn("flag == 1", refuted_preds)
        self.assertIn("zero == 0", refuted_preds)
        self.assertIn("len(active_owners) <= 1", refuted_preds)

        # Discovery with mixed 1 and 1.0 must NOT mine constant x == 1
        disc_mixed = [
            {"trace_id": "m1", "after": {"x": 1}},
            {"trace_id": "m2", "after": {"x": 1.0}},
            {"trace_id": "m3", "after": {"x": 1}},
        ]
        mined_mixed = mine_invariants(disc_mixed, min_samples=3)
        self.assertFalse(any(c["template"] == "constant" for c in mined_mixed["candidates"]))

        # Mining holdout with missing required observation fields -> inconclusive (never checked/passed)
        disc_simple = [
            {"trace_id": "s1", "after": {"limit": 100}},
            {"trace_id": "s2", "after": {"limit": 100}},
            {"trace_id": "s3", "after": {"limit": 100}},
        ]
        hold_missing = [{"trace_id": "hm1", "after": {}}]
        mined_inc = mine_invariants(disc_simple, hold_missing, min_samples=3)
        self.assertEqual(mined_inc["status"], "inconclusive", mined_inc)
        self.assertEqual(mined_inc["reason"], "missing_observation_fields")
        self.assertEqual(mined_inc["candidates"], [])
        self.assertTrue(len(mined_inc["inconclusive"]) >= 1)
        for entry in mined_inc["inconclusive"]:
            self.assertEqual(entry["status"], "inconclusive")
            self.assertEqual(entry["holdout_checked"], 0)
            self.assertEqual(entry["holdout_missing_fields"], 1)

        # Direct evaluate_invariant on missing fields -> inconclusive; on type mismatch -> fail
        pred_const = {"template": "constant", "var": "limit", "value": 1}
        ev_inc = evaluate_invariant(pred_const, [{"after": {}}])
        self.assertEqual(ev_inc["status"], "inconclusive")
        self.assertEqual(ev_inc["checked"], 0)
        self.assertEqual(ev_inc["missing_fields"], 1)

        ev_fail = evaluate_invariant(pred_const, [{"after": {"limit": True}}])
        self.assertEqual(ev_fail["status"], "fail")


if __name__ == "__main__":
    unittest.main()
