import tempfile
import unittest
from pathlib import Path

from indraloom.catalog import catalog
from indraloom.handoff import handoff, scaffold
from indraloom.workflow import workflow


class HandoffTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()

    def test_read_only(self):
        packet = handoff(self.root, "lifecycle")
        self.assertEqual(packet["step"], "discover")
        self.assertTrue(packet["acceptance"])
        with self.assertRaisesRegex(ValueError, "budget"):
            handoff(self.root, "lifecycle", budget=100)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_dependency_and_approval(self):
        workflow(self.root, "start", "lifecycle")
        path = self.root / "problem.md"
        path.write_text("observations")
        result = workflow(self.root, "complete", "lifecycle", "discover", path.name)
        packet = handoff(self.root, "lifecycle")
        self.assertTrue(packet["approval_required"])
        self.assertEqual(packet["dependencies"][0]["sha256"], result["completed"]["discover"]["sha256"])
        with self.assertRaises(ValueError):
            handoff(self.root, "lifecycle", "plan")
        path.write_text("changed")
        with self.assertRaises(ValueError):
            handoff(self.root, "lifecycle", "scope")

    def test_verification_plans_without_execution(self):
        config = Path("examples/lifecycle/indraloom.toml").read_text()
        (self.root / "indraloom.toml").write_text(
            config
            + """
[[workflows.demo.steps]]
id = "verify"
capability = "verification.evidence"
verified = true
"""
        )
        packet = handoff(self.root, "demo")
        self.assertEqual(packet["verification"]["checks"], ["duration-boundaries"])
        self.assertTrue(packet["verified_required"])
        self.assertFalse((self.root / ".indraloom").exists())

    def test_catalog_briefs(self):
        for guide in catalog(self.root):
            path = Path("docs") / (guide["id"] + ".md")
            scaffold(self.root, guide["id"], path)
            content = (self.root / path).read_text(encoding="utf-8")
            for item in guide["outputs"] + guide["checks"]:
                self.assertIn(item, content)
            with self.assertRaises(FileExistsError):
                scaffold(self.root, guide["id"], path)

    def test_path_safety(self):
        for path in ("../escape.md", ".indraloom/state/check.md", "existing.py"):
            with self.assertRaises(ValueError):
                scaffold(self.root, "product.scope", Path(path))

    def test_handoff_levels(self):
        native = handoff(self.root, "design-sprint", level="native")
        assisted = handoff(self.root, "design-sprint", level="assisted")
        guided = handoff(self.root, "design-sprint", level="guided")
        self.assertNotIn("guidance", native)
        self.assertIn("guidance", assisted)
        self.assertIn("scaffold_hint", guided)
        self.assertEqual(native["level"], "native")
