import unittest

from titophish.headers import (
    date_anomaly,
    display_name_spoof,
    load_message,
    received_anomalies,
)

RAW = b"""Received: from relay.example.net (relay.example.net [203.0.113.9])
\tby mx.example.org with ESMTP id abc; Wed, 17 Dec 2026 09:58:11 +0200
Received: from client.example.net (client.example.net [198.51.100.4])
\tby relay.example.net with ESMTP id def; Wed, 17 Dec 2026 09:57:40 +0200
Authentication-Results: mx.example.org;
\tspf=softfail smtp.mailfrom=bounce@example.net;
\tdkim=pass header.d=mailer.example.com header.s=sel header.b=Xy;
\tdmarc=fail header.from=example.com
Return-Path: <bounce@example.net>
From: "Billing Team @example.com" <invoices@example.org>
Reply-To: <collect@example.net>
To: someone@example.com
Subject: Invoice 4471
Date: Wed, 17 Dec 2026 09:57:02 +0200
Message-ID: <abc@relay.example.net>

body
"""


class AuthResultsTests(unittest.TestCase):
    def setUp(self):
        self.message, self.facts = load_message(RAW)

    def test_each_method_is_parsed(self):
        self.assertEqual(self.facts.auth_results["spf"][0].result, "softfail")
        self.assertEqual(self.facts.auth_results["dkim"][0].result, "pass")
        self.assertEqual(self.facts.auth_results["dmarc"][0].result, "fail")

    def test_properties_are_kept(self):
        dkim = self.facts.auth_results["dkim"][0]
        self.assertEqual(dkim.properties.get("header.d"), "mailer.example.com")
        dmarc = self.facts.auth_results["dmarc"][0]
        self.assertEqual(dmarc.properties.get("header.from"), "example.com")

    def test_authserv_id(self):
        self.assertEqual(self.facts.authentication_serv_id, "mx.example.org")


class IdentityTests(unittest.TestCase):
    def setUp(self):
        self.message, self.facts = load_message(RAW)

    def test_addresses_and_domains(self):
        identity = self.facts.identity
        self.assertEqual(identity.from_address, "invoices@example.org")
        self.assertEqual(identity.from_domain, "example.org")
        self.assertEqual(identity.return_path_domain, "example.net")
        self.assertEqual(identity.reply_to_domain, "example.net")
        self.assertEqual(identity.message_id_domain, "relay.example.net")

    def test_display_name_that_names_another_domain_is_a_spoof(self):
        self.assertEqual(display_name_spoof(self.facts.identity), "example.com")

    def test_plain_display_name_is_not_a_spoof(self):
        message, facts = load_message(b'From: "Billing Team" <invoices@example.org>\r\n\r\nx')
        self.assertIsNone(display_name_spoof(facts.identity))


class TransportTests(unittest.TestCase):
    def test_hops_are_read_newest_first(self):
        _, facts = load_message(RAW)
        self.assertEqual(len(facts.received), 2)
        self.assertEqual(facts.received[0].from_ip, "203.0.113.9")
        self.assertEqual(facts.originating_ip, "203.0.113.9")

    def test_backwards_timestamps_are_flagged(self):
        raw = (
            b"Received: from a (a [203.0.113.1]) by b; Wed, 17 Dec 2026 12:00:00 +0000\r\n"
            b"Received: from c (c [203.0.113.2]) by d; Wed, 17 Dec 2026 09:00:00 +0000\r\n"
            b"From: a@example.com\r\nDate: Wed, 17 Dec 2026 09:00:00 +0000\r\n\r\nx"
        )
        _, facts = load_message(raw)
        notes = received_anomalies(facts.received, facts.identity)
        self.assertTrue(any("backwards" in note for note in notes))

    def test_future_date_is_flagged(self):
        _, facts = load_message(b"From: a@example.com\r\nDate: Fri, 01 Jan 2100 00:00:00 +0000\r\n\r\nx")
        self.assertIn("future", date_anomaly(facts.identity))


if __name__ == "__main__":
    unittest.main()
