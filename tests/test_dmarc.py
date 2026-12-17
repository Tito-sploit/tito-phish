import unittest

from titophish.dmarc import aligned, fetch_policy, organizational_domain
from tests.fake_dns import FakeResolver


class RecordTests(unittest.TestCase):
    def test_tags_are_parsed(self):
        resolver = FakeResolver(txt={"_dmarc.example.com": [
            "v=DMARC1; p=quarantine; sp=reject; pct=50; rua=mailto:reports@example.com; adkim=s"
        ]})
        policy = fetch_policy("example.com", resolver)
        self.assertTrue(policy.exists)
        self.assertEqual(policy.policy, "quarantine")
        self.assertEqual(policy.subdomain_policy, "reject")
        self.assertEqual(policy.percent, 50)
        self.assertEqual(policy.adkim, "strict")
        self.assertEqual(policy.aspf, "relaxed")
        self.assertEqual(policy.rua, ["reports@example.com"])

    def test_missing_record(self):
        policy = fetch_policy("example.com", FakeResolver())
        self.assertFalse(policy.exists)
        self.assertEqual(policy.policy, "none")

    def test_subdomain_inherits_from_the_organisational_domain(self):
        resolver = FakeResolver(txt={"_dmarc.example.com": ["v=DMARC1; p=reject"]})
        policy = fetch_policy("mail.example.com", resolver)
        self.assertTrue(policy.exists)
        self.assertEqual(policy.found_at, "_dmarc.example.com")
        self.assertTrue(policy.inherited())
        self.assertTrue(any("inherited" in error for error in policy.errors))

    def test_invalid_policy_is_reported(self):
        resolver = FakeResolver(txt={"_dmarc.example.com": ["v=DMARC1; p=block"]})
        policy = fetch_policy("example.com", resolver)
        self.assertTrue(any("not a valid policy" in error for error in policy.errors))

    def test_none_without_rua_is_flagged(self):
        resolver = FakeResolver(txt={"_dmarc.example.com": ["v=DMARC1; p=none"]})
        policy = fetch_policy("example.com", resolver)
        self.assertTrue(any("rua" in error for error in policy.errors))


class AlignmentTests(unittest.TestCase):
    def test_organisational_domain(self):
        self.assertEqual(organizational_domain("mail.example.co.uk"), "example.co.uk")
        self.assertEqual(organizational_domain("a.b.example.com"), "example.com")
        self.assertEqual(organizational_domain("example.com"), "example.com")

    def test_relaxed_and_strict(self):
        self.assertTrue(aligned("mail.example.com", "example.com", "relaxed"))
        self.assertFalse(aligned("mail.example.com", "example.com", "strict"))
        self.assertTrue(aligned("example.com", "example.com", "strict"))
        self.assertFalse(aligned("evil.example.net", "example.com", "relaxed"))
        self.assertFalse(aligned(None, "example.com", "relaxed"))


if __name__ == "__main__":
    unittest.main()
