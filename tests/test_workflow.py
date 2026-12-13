import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from indraloom.workflow import list_workflows, workflow, workflow_preview


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "project"
        self.root.mkdir()
        self.config = self.root / "indraloom.toml"
        for key in ("brief", "review", "accessibility", "signoff"):
            (self.root / key).write_text(key)

    def complete(self, key, approve=False):
        return workflow(self.root, "complete", "design", key, key, approve)

    def test_preview(self):
        self.assertEqual(workflow_preview(self.root, "design")["next"], "brief")
        self.assertFalse((self.root / ".indraloom").exists())
        workflow(self.root, "start", "design")
        self.complete("brief")
        (self.root / "brief").unlink()
        self.assertEqual(workflow_preview(self.root, "design")["stale"], ["brief"])
        self.assertEqual(workflow(self.root, "status", "design")["stale"], ["brief"])

    def test_lifecycle(self):
        self.assertEqual(workflow(self.root, "next", "design")["status"], "not_started")
        with self.assertRaises(ValueError):
            self.complete("brief")
        self.assertEqual(workflow(self.root, "start", "design")["next"], "brief")
        with self.assertRaises(ValueError):
            self.complete("review")
        self.assertEqual(self.complete("brief")["ready"], ["review", "accessibility"])
        with ThreadPoolExecutor(2) as pool:
            results = list(pool.map(self.complete, ["review", "accessibility"]))
        self.assertEqual(sorted(len(r["completed"]) for r in results), [2, 3])
        with self.assertRaises(ValueError):
            self.complete("signoff")
        self.assertEqual(self.complete("signoff", True)["status"], "complete")
        (self.root / "review").write_text("new review")
        report = workflow(self.root, "start", "design")
        self.assertEqual(report["stale"], ["review", "signoff"])
        self.assertEqual(report["ready"], ["review"])
        (self.root / "review").write_text("review")
        self.assertEqual(workflow(self.root, "next", "design")["next"], "review")
        (self.root / "brief").unlink()
        self.assertEqual(workflow(self.root, "status", "design")["completed"], {})
        self.assertEqual(workflow(self.root, "reset", "design")["status"], "not_started")

    def test_custom_override_and_change(self):
        self.config.write_text(
            '[workflows.design]\nsteps=[{id="b", capability="custom", needs=["a"]},'
            '{id="a", capability="custom"}]'
        )
        self.assertEqual(workflow(self.root, "start", "design")["ready"], ["a"])
        self.config.unlink()
        with self.assertRaises(ValueError):
            workflow(self.root, "status", "design")
        self.assertEqual(workflow(self.root, "reset", "design")["ready"], ["brief"])

    def test_bad_specs(self):
        for fields in ('needs=["unknown"]', 'needs=["a"]', 'approval="yes"', "aproval=true"):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                self.config.write_text('[workflows.demo]\nsteps=[{id="a", capability="x", ' + fields + "}]")
                workflow(self.root, "start", "demo")

    def test_project_boundaries(self):
        workflow(self.root, "start", "design")
        outside = self.root.parent / "outside"
        outside.write_text("secret")
        for path in ("", "../outside", str(outside), ".", "missing"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                workflow(self.root, "complete", "design", "brief", path)
        with self.assertRaises(ValueError):
            workflow(self.root, "start", "../design")
        try:
            (self.root / "link").symlink_to(outside)
        except OSError:
            self.skipTest("Symlinks unavailable")
        with self.assertRaises(ValueError):
            workflow(self.root, "complete", "design", "brief", "link")

    def test_composable_builtin_workflows_and_list(self):
        flows = {row["name"]: row for row in list_workflows(self.root)}
        for name in ("lifecycle", "design", "bugfix", "refactor", "feature", "design-sprint"):
            self.assertIn(name, flows)
        self.assertEqual(flows["bugfix"]["steps"], ["reproduce", "fix", "verify"])
        self.assertEqual(workflow_preview(self.root, "bugfix")["next"], "reproduce")
