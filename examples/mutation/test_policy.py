import unittest

from policy import eligible


class PolicyTests(unittest.TestCase):
    def test_eligibility(self):
        self.assertTrue(eligible(18, True))
        self.assertFalse(eligible(17, True))
        self.assertFalse(eligible(18, False))
