import unittest

from titophish.spf import evaluate, expand_domain, fetch_record, parse_record
from tests.fake_dns import FakeResolver


class ParseTests(unittest.TestCase):
    def test_terms_and_qualifiers(self):
        record = parse_record("v=spf1 ip4:192.0.2.0/24 include:_spf.example.com ~all", "example.com")
        self.assertEqual([term.name for term in record.terms], ["ip4", "include", "all"])
        self.assertEqual(record.terms[0].cidr4, 24)
        self.assertEqual(record.terms[2].qualifier, "~")

    def test_redirect_is_a_modifier_not_a_mechanism(self):
        record = parse_record("v=spf1 redirect=_spf.example.net", "example.com")
        self.assertEqual(record.redirect, "_spf.example.net")
        self.assertEqual(record.terms, [])

    def test_double_slash_cidr_for_ipv6(self):
        record = parse_record("v=spf1 ip6:2001:db8::/32 //64 -all", "example.com")
        self.assertEqual(record.terms[0].name, "ip6")

    def test_record_without_version_is_rejected(self):
        record = parse_record("ip4:192.0.2.1 -all", "example.com")
        self.assertTrue(record.errors)


class FetchTests(unittest.TestCase):
    def test_multiple_records_are_a_permanent_error(self):
        resolver = FakeResolver(txt={"example.com": [
            "v=spf1 ip4:192.0.2.1 -all",
            "v=spf1 ip4:198.51.100.1 -all",
        ]})
        record, errors = fetch_record("example.com", resolver)
        self.assertIsNone(record)
        self.assertTrue(any("exactly one" in error for error in errors))

    def test_missing_record_is_reported_as_none(self):
        resolver = FakeResolver(txt={"example.com": ["some other text"]})
        record, errors = fetch_record("example.com", resolver)
        self.assertIsNone(record)
        result = evaluate("192.0.2.1", "example.com", resolver)
        self.assertEqual(result.result, "none")


class EvaluateTests(unittest.TestCase):
    def test_ip4_match_passes(self):
        resolver = FakeResolver(txt={"example.com": ["v=spf1 ip4:192.0.2.0/24 -all"]})
        self.assertEqual(evaluate("192.0.2.55", "example.com", resolver).result, "pass")

    def test_unlisted_ip_fails(self):
        resolver = FakeResolver(txt={"example.com": ["v=spf1 ip4:192.0.2.0/24 -all"]})
        result = evaluate("203.0.113.9", "example.com", resolver)
        self.assertEqual(result.result, "fail")
        # the fail comes from the -all term; the ip4 term simply did not match
        self.assertEqual(result.matched, "-all")

    def test_softfail(self):
        resolver = FakeResolver(txt={"example.com": ["v=spf1 ip4:192.0.2.1 ~all"]})
        self.assertEqual(evaluate("203.0.113.9", "example.com", resolver).result, "softfail")

    def test_neutral_without_all(self):
        resolver = FakeResolver(txt={"example.com": ["v=spf1 ip4:192.0.2.1"]})
        self.assertEqual(evaluate("203.0.113.9", "example.com", resolver).result, "neutral")

    def test_include_passes_through_to_the_included_domain(self):
        resolver = FakeResolver(txt={
            "example.com": ["v=spf1 include:_spf.example.net -all"],
            "_spf.example.net": ["v=spf1 ip4:203.0.113.0/24 -all"],
        })
        self.assertEqual(evaluate("203.0.113.7", "example.com", resolver).result, "pass")

    def test_include_that_does_not_match_falls_through_to_fail(self):
        resolver = FakeResolver(txt={
            "example.com": ["v=spf1 include:_spf.example.net -all"],
            "_spf.example.net": ["v=spf1 ip4:198.51.100.0/24 -all"],
        })
        self.assertEqual(evaluate("203.0.113.7", "example.com", resolver).result, "fail")

    def test_a_mechanism_resolves_the_domain(self):
        resolver = FakeResolver(
            txt={"example.com": ["v=spf1 a -all"]},
            a={"example.com": ["192.0.2.10"]},
        )
        self.assertEqual(evaluate("192.0.2.10", "example.com", resolver).result, "pass")

    def test_mx_mechanism(self):
        resolver = FakeResolver(
            txt={"example.com": ["v=spf1 mx -all"]},
            mx={"example.com": [(10, "mail.example.com")]},
            a={"mail.example.com": ["192.0.2.20"]},
        )
        self.assertEqual(evaluate("192.0.2.20", "example.com", resolver).result, "pass")

    def test_redirect_is_followed(self):
        resolver = FakeResolver(txt={
            "example.com": ["v=spf1 redirect=_spf.example.net"],
            "_spf.example.net": ["v=spf1 ip4:203.0.113.0/24 -all"],
        })
        self.assertEqual(evaluate("203.0.113.5", "example.com", resolver).result, "pass")

    def test_lookup_limit_produces_permerror(self):
        txt = {"example.com": ["v=spf1 " + " ".join(f"include:d{i}.example.net" for i in range(11)) + " -all"]}
        for index in range(11):
            txt[f"d{index}.example.net"] = ["v=spf1 ip4:198.51.100.1 -all"]
        resolver = FakeResolver(txt=txt)
        result = evaluate("203.0.113.5", "example.com", resolver)
        self.assertEqual(result.result, "permerror")

    def test_ipv6_matching(self):
        resolver = FakeResolver(txt={"example.com": ["v=spf1 ip6:2001:db8::/32 -all"]})
        self.assertEqual(evaluate("2001:db8::1", "example.com", resolver).result, "pass")

    def test_invalid_ip_is_a_permanent_error(self):
        resolver = FakeResolver()
        self.assertEqual(evaluate("not-an-ip", "example.com", resolver).result, "permerror")


class MacroTests(unittest.TestCase):
    def test_macro_expansion(self):
        from titophish.spf import _Context

        context = _Context(ip=__import__("ipaddress").ip_address("192.0.2.9"),
                           sender="user@example.com", helo="mail.example.com", resolver=FakeResolver())
        self.assertEqual(expand_domain("%{d}", "example.com", context), "example.com")
        self.assertEqual(expand_domain("%{i}", "example.com", context), "192.0.2.9")
        self.assertEqual(expand_domain("%{ir}.%{v}", "example.com", context), "9.2.0.192.in-addr")
        self.assertEqual(expand_domain("_spf.%{d2}", "mail.example.com", context), "_spf.example.com")


if __name__ == "__main__":
    unittest.main()
