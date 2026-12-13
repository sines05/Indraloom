import json
import tempfile
import unittest
from pathlib import Path

from indraloom.catalog import catalog, render_guidance, search


class PackTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.pack = self.root / ".indraloom/packs/team.json"

    def write(self, data):
        self.pack.parent.mkdir(parents=True, exist_ok=True)
        self.pack.write_text(json.dumps(data), encoding="utf-8")

    def test_builtin_routing(self):
        entries = catalog(self.root)
        self.assertEqual(entries, sorted(entries, key=lambda e: e["id"]))
        for entry in entries:
            self.assertEqual(search(self.root, entry["id"], 1), [entry])
        self.assertEqual(search(self.root, "WCAG contrast")[0]["id"], "accessibility.audit")
        self.assertEqual(search(self.root, "", 2), entries[:2])
        self.assertEqual(search(self.root, "unmatchedword"), [])
        self.assertEqual(search(self.root, "review", 0), [])

    def test_local_ties_and_conflicts(self):
        entry = catalog(self.root)[0]
        a = dict(entry, id="team.a", tags=["xyzzy"])
        b = dict(a, id="team.b")
        self.write([b, a])
        self.assertEqual(search(self.root, "xyzzy"), [a, b])
        for conflict in ([a, a], [entry]):
            self.write(conflict)
            with self.assertRaisesRegex(ValueError, "team.json.*duplicate id"):
                catalog(self.root)

    def test_invalid_entries(self):
        entry = catalog(self.root)[0]
        for bad in (
            {},
            [None],
            [{}],
            [dict(entry, steps=[])],
            [dict(entry, checks=[" "])],
            [dict(entry, id="../x")],
            [dict(entry, tags="text")],
        ):
            self.write(bad)
            with self.assertRaisesRegex(ValueError, "team.json"):
                catalog(self.root)
        self.pack.write_text("[", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "team.json"):
            catalog(self.root)

    def test_guidance_levels_and_rich_validation(self):
        entry = search(self.root, "design.layout-responsive", 1)[0]
        native = render_guidance(entry, "native")
        assisted = render_guidance(entry, "assisted")
        guided = render_guidance(entry, "guided")
        self.assertNotIn("steps", native)
        self.assertIn("steps", assisted)
        self.assertIn("tags", guided)
        with self.assertRaises(ValueError):
            render_guidance(entry, "unknown")
        self.write([dict(entry, id="team.bad", execution_kind="magic")])
        with self.assertRaisesRegex(ValueError, "execution_kind"):
            catalog(self.root)
