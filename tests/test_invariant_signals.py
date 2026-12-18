"""Focused tests for read-only invariant hints from task changes."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from indraloom.core import _inputs
from indraloom.invariant_signals import invariant_signals
from indraloom.verification_plan import METHOD_CATALOG


class InvariantSignalsTests(unittest.TestCase):
    def setUp(self):
        workspace = TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name)

    def write(self, path, content):
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, str):
            target.write_text(content, encoding="utf-8")
        else:
            target.write_bytes(content)
        return target

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.root), *args], text=True).strip()

    def test_only_changed_sources_and_risk_specific_hints_without_source_text(self):
        self.write("not_touched.py", "assert untouched_product_constraint\n")
        task = {"baseline_inputs": dict(_inputs(self.root))}
        self.write(
            "actions.py",
            "class Actions:\n"
            "    # invariant: PRIVATE_MARKER_VALUE\n"
            "    def first(self, value):\n"
            "        if value == 'PRIVATE_GUARD_VALUE':\n"
            "            raise ValueError()\n"
            "        self.private_field = value\n"
            "    def second(self, value):\n"
            "        self.private_field = value\n"
            "        assert value != 'PRIVATE_ASSERT_VALUE'\n",
        )
        self.write("sample.schema.json", '{"properties": {"field": {"const": "PRIVATE_SCHEMA_VALUE"}}}\n')
        self.write("migration.sql", "CREATE TABLE sample (value TEXT NOT NULL UNIQUE);\n")
        self.write("command.ts", "// @invariant PRIVATE_JS_VALUE\nif (!value) throw new Error();\n")
        first = invariant_signals(self.root, task)
        self.assertEqual(first, invariant_signals(self.root, task))
        serialized = json.dumps(first)
        self.assertNotIn("PRIVATE", serialized)
        self.assertNotIn("private_field", serialized)
        self.assertNotIn("not_touched.py", serialized)
        actions = {row["kind"]: row for row in first if row["path"] == "actions.py"}
        self.assertEqual(
            {key: row["line"] for key, row in actions.items()},
            {
                "marker": 2,
                "guard": 4,
                "shared_write": 6,
                "assertion": 9,
            },
        )
        self.assertEqual(actions["shared_write"]["related_locations"], [{"path": "actions.py", "line": 8}])
        self.assertIn("concurrency", actions["shared_write"]["suggested_methods"])
        self.assertIn("negative", actions["guard"]["suggested_methods"])
        self.assertIn("property", actions["assertion"]["suggested_methods"])
        self.assertTrue(
            {"schema_constraint", "marker", "guard"}
            <= {row["kind"] for row in first if row["path"] != "actions.py"}
        )
        self.assertTrue(all(method in METHOD_CATALOG for row in first for method in row["suggested_methods"]))
        self.assertEqual(len(first), len({row["id"] for row in first}))

    def test_filters_out_unreadable_unsafe_generated_and_irrelevant_paths_and_bounds_hints(self):
        self.write("generated/guard.py", "assert hidden\n")
        self.write("apparent.py", "# @generated file\nassert generated\n")
        self.write("binary.py", b"assert hidden\x00\n")
        self.write("credentials.json", '{"required": ["private"]}\n')
        self.write("oversize.py", "assert hidden\n" + "x" * (128 * 1024))
        self.write("nested/a.py", "# @invariant one\n# invariant: two\nassert ok\n")
        with TemporaryDirectory() as outside:
            external = Path(outside) / "external.py"
            external.write_text("assert outside\n", encoding="utf-8")
            (self.root / "unsafe.py").symlink_to(external)
            (self.root / "unsafe_parent").symlink_to(external.parent, target_is_directory=True)
            with patch("indraloom.invariant_signals._MAX_SIGNALS", 2):
                signals = invariant_signals(self.root, {"baseline_inputs": {}})
        self.assertEqual(
            [(row["kind"], row["path"], row["line"]) for row in signals],
            [
                ("marker", "nested/a.py", 1),
                ("marker", "nested/a.py", 2),
            ],
        )
        all_signals = invariant_signals(self.root, {"baseline_inputs": {}})
        self.assertEqual({row["path"] for row in all_signals}, {"nested/a.py"})

    @unittest.skipUnless(shutil.which("git"), "requires Git")
    def test_history_recognizes_verified_removal_not_an_unchanged_constraint_or_ignored_file(self):
        self.git("init", "-q")
        self.write("rules.py", "assert retained\nassert PRIVATE_REMOVED_VALUE\n")
        self.write("deleted.py", "# invariant: PRIVATE_DELETED_FILE_VALUE\n")
        self.write("dirty.py", "assert git_version\n")
        self.write(".gitignore", "ignored.py\n")
        self.git("add", ".")
        self.git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "baseline")
        self.write("dirty.py", "assert local_version_before_task\n")
        task = {"baseline_inputs": dict(_inputs(self.root)), "baseline_head": self.git("rev-parse", "HEAD")}
        self.write("rules.py", "# earlier line changed\nassert retained\n")
        (self.root / "deleted.py").unlink()
        self.write("dirty.py", "assert current_local_version\n")
        self.write("ignored.py", "assert ignored\n")
        status = self.git("status", "--porcelain")
        signals = invariant_signals(self.root, task)
        self.assertEqual(self.git("status", "--porcelain"), status)
        self.assertEqual(
            {(row["path"], row["change"], row["line"]) for row in signals},
            {
                ("deleted.py", "removed", 1),
                ("rules.py", "removed", 2),
                ("dirty.py", "current", 1),
            },
        )
        self.assertNotIn("PRIVATE", json.dumps(signals))

    def test_signal_id_does_not_depend_on_absolute_root_or_line_numbers(self):
        path = self.write("assertion.py", "assert condition\n")
        task = {"baseline_inputs": {}}
        before = invariant_signals(self.root, task)[0]
        path.write_text("# unrelated comment\nassert condition\n", encoding="utf-8")
        after = invariant_signals(self.root, task)[0]
        self.assertEqual((before["line"], after["line"]), (1, 2))
        self.assertEqual(before["id"], after["id"])


if __name__ == "__main__":
    unittest.main()
