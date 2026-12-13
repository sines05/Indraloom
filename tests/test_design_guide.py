import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from indraloom.catalog import search


class DesignGuideTests(unittest.TestCase):
    def test_creation_and_review_are_distinct_searches(self):
        with TemporaryDirectory() as root:
            for phrase, expected in [
                ("wireframe prototype", "design.create"),
                ("design.review", "design.review"),
            ]:
                with self.subTest(query=phrase):
                    hits = search(Path(root), phrase, limit=1)
                    self.assertEqual([guide["id"] for guide in hits], [expected])
