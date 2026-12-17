import base64
import hashlib
import os
import tempfile
import unittest

from titophish.dkim import (
    canonicalize_body,
    canonicalize_header,
    parse_rsa_public_key,
    split_message,
    verify_all,
)
from tests.dkim_support import build_message, generate_key, sign
from tests.fake_dns import FakeResolver


class CanonicalisationTests(unittest.TestCase):
    def test_relaxed_header_matches_the_rfc_example(self):
        # RFC 6376 section 3.4.5: "B : Y\t\r\n\tZ  " becomes "b:Y Z\r\n"
        self.assertEqual(canonicalize_header(b"B ", b" Y\t\r\n\tZ  ", "relaxed"), b"b:Y Z\r\n")

    def test_simple_header_is_unchanged(self):
        self.assertEqual(canonicalize_header(b"B ", b" Y\t\r\n\tZ  ", "simple"), b"B : Y\t\r\n\tZ  \r\n")

    def test_relaxed_body_collapses_whitespace_and_trailing_lines(self):
        body = b"A: X\r\nB : Y\t\r\n\r\n\r\n"
        self.assertEqual(canonicalize_body(body, "relaxed"), b"A: X\r\nB : Y\r\n")

    def test_simple_body_keeps_content_and_ends_with_one_crlf(self):
        self.assertEqual(canonicalize_body(b"line\r\n\r\n\r\n", "simple"), b"line\r\n")

    def test_empty_body_canonicalises_to_a_single_crlf(self):
        self.assertEqual(canonicalize_body(b"", "simple"), b"\r\n")


class KeyParsingTests(unittest.TestCase):
    def test_openssl_public_key_parses(self):
        with tempfile.TemporaryDirectory() as tmp:
            key_path, public_b64 = generate_key(tmp)
            modulus, exponent = parse_rsa_public_key(base64.b64decode(public_b64))
            self.assertEqual(exponent, 65537)
            self.assertEqual(modulus.bit_length(), 2048)


class VerificationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.key_path, self.public_b64 = generate_key(self.tmp.name)
        self.headers = [
            ("From", "Sender <sender@example.com>"),
            ("Subject", "Quarterly numbers"),
            ("Date", "Wed, 17 Dec 2026 10:00:00 +0200"),
            ("To", "victim@example.net"),
        ]
        self.body = b"Hello,\r\n\r\nPlease find the numbers attached.\r\n"

    def resolver(self, key_record=None):
        record = key_record if key_record is not None else f"v=DKIM1; k=rsa; p={self.public_b64}"
        return FakeResolver(txt={"sel._domainkey.example.com": [record]})

    def test_a_valid_signature_passes(self):
        signature = sign(self.headers, self.body, self.key_path)
        raw = build_message(self.headers, signature, self.body)
        results = verify_all(raw, self.resolver())
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].result, "pass", results[0].reason)
        self.assertTrue(results[0].body_hash_ok)
        self.assertTrue(results[0].signature_ok)
        self.assertEqual(results[0].domain, "example.com")
        self.assertEqual(results[0].key_bits, 2048)

    def test_a_tampered_body_fails(self):
        signature = sign(self.headers, self.body, self.key_path)
        raw = build_message(self.headers, signature, self.body.replace(b"Hello", b"Goodbye"))
        results = verify_all(raw, self.resolver())
        self.assertEqual(results[0].result, "fail")
        self.assertFalse(results[0].body_hash_ok)
        self.assertIn("body hash", results[0].reason)

    def test_a_tampered_header_fails(self):
        signature = sign(self.headers, self.body, self.key_path)
        changed = [(name, value.replace("Quarterly", "Annual") if name == "Subject" else value)
                   for name, value in self.headers]
        raw = build_message(changed, signature, self.body)
        results = verify_all(raw, self.resolver())
        self.assertEqual(results[0].result, "fail")
        self.assertTrue(results[0].body_hash_ok)
        self.assertFalse(results[0].signature_ok)

    def test_relaxed_canonicalisation_round_trips(self):
        signature = sign(self.headers, self.body, self.key_path, canon="relaxed/relaxed")
        raw = build_message(self.headers, signature, self.body)
        self.assertEqual(verify_all(raw, self.resolver())[0].result, "pass")

    def test_missing_key_is_a_permanent_error(self):
        signature = sign(self.headers, self.body, self.key_path)
        raw = build_message(self.headers, signature, self.body)
        results = verify_all(raw, FakeResolver())
        self.assertEqual(results[0].result, "permerror")
        self.assertIn("no public key", results[0].reason)

    def test_revoked_key_is_reported(self):
        signature = sign(self.headers, self.body, self.key_path)
        raw = build_message(self.headers, signature, self.body)
        results = verify_all(raw, self.resolver("v=DKIM1; k=rsa; p="))
        self.assertEqual(results[0].result, "permerror")
        self.assertIn("revoked", results[0].reason)

    def test_signature_from_a_wrong_key_fails(self):
        other = tempfile.TemporaryDirectory()
        self.addCleanup(other.cleanup)
        other_key, _other_public = generate_key(other.name)
        signature = sign(self.headers, self.body, other_key)
        raw = build_message(self.headers, signature, self.body)
        # the message is signed by another key but verified against this domain's key
        results = verify_all(raw, self.resolver())
        self.assertEqual(results[0].result, "fail")

    def test_message_without_signature(self):
        raw = b"From: a@example.com\r\nSubject: hi\r\n\r\nbody\r\n"
        self.assertEqual(verify_all(raw, FakeResolver())[0].result, "none")

    def test_ed25519_is_reported_as_unsupported(self):
        raw = (
            b"DKIM-Signature: v=1; a=ed25519-sha256; d=example.com; s=sel; "
            b"h=from; bh=abc; b=abc\r\n"
            b"From: a@example.com\r\n\r\nbody\r\n"
        )
        results = verify_all(raw, self.resolver())
        self.assertEqual(results[0].result, "permerror")
        self.assertIn("not verifiable", results[0].reason)


class SplitTests(unittest.TestCase):
    def test_folded_headers_are_kept_intact(self):
        fields, body = split_message(b"A: one\r\nB: two\r\n\tthree\r\n\r\nbody")
        self.assertEqual(fields[1], (b"B", b" two\r\n\tthree"))
        self.assertEqual(body, b"body")


if __name__ == "__main__":
    unittest.main()
