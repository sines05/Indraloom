"""Tests for strict verification check caching and parallel test runner modes (Section 1)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from indraloom.check_cache import compute_check_cache_key  # noqa: E402
from indraloom.core import run as core_run  # noqa: E402
from scripts.test_runner import discover_all_modules, select_modules  # noqa: E402
from tests.fixtures_v231 import init_git_repo  # noqa: E402


class CheckCacheAndRunnerTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="indraloom-cache-test-")
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.prev_home = os.environ.get("INDRALOOM_HOME")
        self.prev_no_cache = os.environ.get("INDRALOOM_NO_CACHE")
        os.environ["INDRALOOM_HOME"] = str(self.base / "home")
        os.environ.pop("INDRALOOM_NO_CACHE", None)
        self.addCleanup(self._restore_env)

    def _restore_env(self) -> None:
        if self.prev_home is None:
            os.environ.pop("INDRALOOM_HOME", None)
        else:
            os.environ["INDRALOOM_HOME"] = self.prev_home
        if self.prev_no_cache is None:
            os.environ.pop("INDRALOOM_NO_CACHE", None)
        else:
            os.environ["INDRALOOM_NO_CACHE"] = self.prev_no_cache

    def _make_repo(self) -> Path:
        repo = init_git_repo(self.base / "repo")
        (repo / "app.py").write_text("def inc(x: int) -> int:\n    return x + 1\n", encoding="utf-8")
        (repo / "test_app.py").write_text(
            "import unittest\nfrom app import inc\n"
            "class T(unittest.TestCase):\n"
            "    def test_inc(self):\n"
            "        self.assertEqual(inc(1), 2)\n",
            encoding="utf-8",
        )
        (repo / "indraloom.toml").write_text(
            'version = 1\n[[checks]]\nid = "unit"\nkind = "command"\n'
            f"argv = {json.dumps([sys.executable, '-m', 'unittest', 'test_app.py'])}\n",
            encoding="utf-8",
        )
        return repo

    def test_external_verifier_replacement_always_executes(self) -> None:
        repo = self._make_repo()
        tool = repo / ".venv/bin/tool"
        tool.parent.mkdir(parents=True)
        tool.write_text("raise SystemExit(0)")
        (repo / "indraloom.toml").write_text(
            'version = 1\n[[checks]]\nid = "unit"\nkind = "command"\n'
            f"argv = {json.dumps([sys.executable, str(tool)])}\n"
        )
        self.assertEqual(core_run(repo, use_cache=True)["decision"]["status"], "pass")
        tool.write_text("raise SystemExit(1)")
        for cache in (True, False):
            result = core_run(repo, use_cache=cache)
            self.assertEqual(result["decision"]["status"], "fail")
            self.assertFalse(result["evidence"][0]["details"].get("cache_hit"))

    def test_cache_hit_and_invalidation_and_verdict_parity(self) -> None:
        from indraloom.vendor.vstack.anchors import HEADER

        repo = self._make_repo()
        (repo / "indraloom.toml").write_text(
            'version = 1\n[[checks]]\nid = "anchor"\nkind = "vstack-anchors"\n'
            'anchors = "sites.tsv"\npaths = ["app.py"]\nfields = ["total"]\n'
        )
        (repo / "app.py").write_text("state.total = 1\n")
        (repo / "sites.tsv").write_text(
            "\t".join(HEADER) + "\ntotal\tapp.py:1@v1\twrite\tmodeled\tSet\t\tstate.total = 1\n"
        )
        r1 = core_run(repo, use_cache=True)
        self.assertEqual(r1["decision"]["status"], "pass")
        self.assertFalse(r1["evidence"][0]["details"].get("cache_hit", False))

        # Second identical run hits cache with identical verdict
        r2 = core_run(repo, use_cache=True)
        self.assertEqual(r2["decision"]["status"], r1["decision"]["status"])
        self.assertTrue(r2["evidence"][0]["details"].get("cache_hit", False))

        # Uncached run matches cached verdict
        r_uncached = core_run(repo, use_cache=False)
        self.assertEqual(r_uncached["decision"]["status"], r2["decision"]["status"])
        self.assertFalse(r_uncached["evidence"][0]["details"].get("cache_hit", False))

        # Release profile never uses cache
        r_rel = core_run(repo, profile="release", use_cache=True)
        self.assertFalse(r_rel["evidence"][0]["details"].get("cache_hit", False))

        # Source modification invalidates cache immediately
        (repo / "app.py").write_text("state.total = 2\n")
        r3 = core_run(repo, use_cache=True)
        self.assertEqual(r3["decision"]["status"], "fail")
        self.assertFalse(r3["evidence"][0]["details"].get("cache_hit", False))

    def test_cache_key_rejects_missing_seed_and_release_profile(self) -> None:
        def _dummy() -> None:
            pass

        # Randomized property check without seed -> None (not cacheable)
        k1 = compute_check_cache_key(
            subject="s1",
            policy="p1",
            scope="full",
            profile="project",
            check_cfg={"id": "prop", "kind": "property"},
            lockfile_digest="l1",
            adapter_fn=_dummy,
        )
        self.assertIsNone(k1)

        # Release profile -> None
        k2 = compute_check_cache_key(
            subject="s1",
            policy="p1",
            scope="full",
            profile="release",
            check_cfg={"id": "unit", "kind": "command"},
            lockfile_digest="l1",
            adapter_fn=_dummy,
        )
        self.assertIsNone(k2)

        # Pure check -> deterministic key; changing lockfile changes key
        k3 = compute_check_cache_key(
            subject="s1",
            policy="p1",
            scope="full",
            profile="project",
            check_cfg={"id": "prop", "kind": "vstack-anchors"},
            lockfile_digest="l1",
            adapter_fn=_dummy,
        )
        k4 = compute_check_cache_key(
            subject="s1",
            policy="p1",
            scope="full",
            profile="project",
            check_cfg={"id": "prop", "kind": "vstack-anchors"},
            lockfile_digest="l2",
            adapter_fn=_dummy,
        )
        self.assertIsNotNone(k3)
        self.assertNotEqual(k3, k4)

    def test_full_runner_rejects_unexpected_success_and_inventory_drift(self) -> None:
        from unittest.mock import patch

        from scripts import test_runner

        tests = self.base / "tests"
        tests.mkdir()
        (tests / "__init__.py").touch()
        (tests / "test_sample.py").write_text(
            "import unittest\nclass Sample(unittest.TestCase):\n"
            "    @unittest.expectedFailure\n    def test_unexpected(self): pass\n"
        )
        test_id = "tests.test_sample.Sample.test_unexpected"
        (tests / "test_inventory.txt").write_text(test_id + "\n")
        with patch.object(test_runner, "ROOT", self.base):
            result = test_runner.run_suite("full", workers=1, json_out=True)
            self.assertEqual(result["unexpected_successes"], 1)
            self.assertFalse(result["passed"])
            self.assertFalse(result["inventory_errors"])
            self.assertTrue(test_runner.inventory_errors([]))
            self.assertTrue(test_runner.inventory_errors([test_id, test_id]))

    def test_runner_modes_and_inventory(self) -> None:
        all_mods = discover_all_modules()
        self.assertGreaterEqual(len(all_mods), 90)
        full_mods, full_excl = select_modules("full", all_mods)
        self.assertEqual(full_mods, all_mods)
        self.assertEqual(full_excl, {})

        fast_mods, fast_excl = select_modules("fast", all_mods)
        self.assertGreater(len(fast_mods), 15)
        self.assertTrue(fast_excl.get("non_fast_modules"))

        std_mods, std_excl = select_modules("standard", all_mods)
        self.assertGreater(len(std_mods), len(fast_mods))
        self.assertTrue(any(std_excl.values()))


if __name__ == "__main__":
    unittest.main()
