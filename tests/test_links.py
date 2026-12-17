import unittest

from titophish.links import describe, extract_links


def analyse(html, from_domain="example.com", text=""):
    links, images, forms = extract_links(text, html)
    return [describe(link, from_domain) for link in links], images, forms


class ExtractionTests(unittest.TestCase):
    def test_plain_text_urls(self):
        links, _, _ = analyse("", text="see https://example.com/a and http://example.org/b")
        self.assertEqual(len(links), 2)

    def test_anchor_text_is_kept(self):
        links, _, _ = analyse('<a href="https://example.net/x">click here</a>')
        self.assertEqual(links[0].anchor_text, "click here")

    def test_images_and_forms(self):
        _, images, forms = analyse('<img src="https://tracker.example/p.gif"><form action="https://evil.example/post"></form>')
        self.assertEqual(images, ["https://tracker.example/p.gif"])
        self.assertEqual(forms, ["https://evil.example/post"])


class FlagTests(unittest.TestCase):
    def test_shortener(self):
        links, _, _ = analyse('<a href="https://bit.ly/3xyz">x</a>')
        self.assertIn("shortener", links[0].flags)

    def test_ip_literal(self):
        links, _, _ = analyse('<a href="http://203.0.113.7/login">x</a>')
        self.assertIn("ip-literal", links[0].flags)

    def test_punycode_and_mixed_script(self):
        # the punycode label decodes to "pаypal" with a Cyrillic "а"
        links, _, _ = analyse('<a href="https://xn--pypal-4ve.com/">x</a>')
        self.assertIn("punycode", links[0].flags)
        self.assertIn("mixed-script", links[0].flags)
        self.assertNotEqual(links[0].unicode_host, "paypal.com")
        self.assertTrue(any(ord(char) > 127 for char in links[0].unicode_host))

    def test_lookalike_domain(self):
        links, _, _ = analyse('<a href="https://examp1e.com/login">x</a>')
        self.assertIn("lookalike", links[0].flags)

    def test_lookalike_label_inside_a_longer_host(self):
        links, _, _ = analyse('<a href="https://example-secure.badhost.net/login">x</a>')
        self.assertIn("lookalike-label", links[0].flags)

    def test_text_mismatch(self):
        links, _, _ = analyse('<a href="https://evil.example/x">https://example.com/x</a>')
        self.assertIn("text-mismatch", links[0].flags)

    def test_open_redirect(self):
        links, _, _ = analyse('<a href="https://example.com/r?url=https%3A%2F%2Fevil.example">x</a>')
        self.assertIn("open-redirect", links[0].flags)

    def test_clean_link_is_not_flagged(self):
        links, _, _ = analyse('<a href="https://example.com/docs">x</a>')
        self.assertEqual(links[0].flags, [])


if __name__ == "__main__":
    unittest.main()
