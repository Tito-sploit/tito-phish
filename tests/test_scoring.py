import os
import unittest

from titophish.attachments import inventory
from titophish.dkim import DKIMResult
from titophish.dmarc import DMARCPolicy
from titophish.headers import load_message
from titophish.links import describe, extract_links
from titophish.scoring import assess
from titophish.spf import SPFResult

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "spoofed-bec.eml")


def build(raw, spf=None, dkim=(), policy=None, from_domain=None):
    message, facts = load_message(raw)
    text, html = "", ""
    for part in message.walk():
        if part.get_content_type() == "text/html":
            html += part.get_payload(decode=True).decode("utf-8", "replace")
        elif part.get_content_type() == "text/plain":
            text += part.get_payload(decode=True).decode("utf-8", "replace")
    links = [describe(link, facts.identity.from_domain) for link in extract_links(text, html)[0]]
    attachments = inventory(message)
    policy = policy or DMARCPolicy(domain=from_domain or facts.identity.from_domain)
    return assess(facts, list(dkim), spf, policy, links, attachments)


class SpoofedMessageTests(unittest.TestCase):
    def setUp(self):
        with open(FIXTURE, "rb") as handle:
            self.raw = handle.read()

    def test_a_forged_bec_message_scores_critical(self):
        assessment = build(self.raw, spf=SPFResult(result="none", domain="example.net"))
        self.assertEqual(assessment.verdict, "critical")
        self.assertEqual(assessment.score, 100)
        ids = {finding.id for finding in assessment.findings}
        self.assertIn("attachment-executable", ids)
        self.assertIn("attachment-double-extension", ids)
        self.assertIn("reply-to-mismatch", ids)
        self.assertIn("dmarc-none", ids)

    def test_every_finding_carries_points_and_evidence(self):
        assessment = build(self.raw)
        for finding in assessment.findings:
            self.assertGreater(finding.points, 0)
            self.assertTrue(finding.detail)

    def test_score_is_capped_at_one_hundred(self):
        assessment = build(self.raw)
        self.assertLessEqual(assessment.score, 100)


class CleanMessageTests(unittest.TestCase):
    def test_an_aligned_signed_message_scores_low(self):
        raw = (
            b"Received: from mail.example.com (mail.example.com [192.0.2.10]) by mx.example.net; "
            b"Wed, 17 Dec 2026 10:00:00 +0000\r\n"
            b"From: Alice <alice@example.com>\r\n"
            b"To: bob@example.net\r\n"
            b"Subject: Lunch on Thursday\r\n"
            b"Date: Wed, 17 Dec 2026 09:59:00 +0000\r\n"
            b"Message-ID: <abc@example.com>\r\n"
            b"Return-Path: <alice@example.com>\r\n"
            b"MIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\nSee you at one.\r\n"
        )
        spf = SPFResult(result="pass", domain="example.com", matched="ip4:192.0.2.0/24")
        dkim = [DKIMResult(domain="example.com", selector="sel", result="pass", key_bits=2048)]
        policy = DMARCPolicy(
            domain="example.com",
            record="v=DMARC1; p=reject; rua=mailto:d@example.com",
            found_at="_dmarc.example.com",
            tags={"v": "DMARC1", "p": "reject", "rua": "mailto:d@example.com"},
        )
        assessment = build(raw, spf=spf, dkim=dkim, policy=policy)
        self.assertEqual(assessment.dmarc_result, "pass")
        self.assertTrue(assessment.spf_aligned)
        self.assertTrue(assessment.dkim_aligned)
        self.assertEqual(assessment.verdict, "low")
        self.assertLess(assessment.score, 20)


class AlignmentTests(unittest.TestCase):
    def test_unrelated_dkim_domain_does_not_satisfy_dmarc(self):
        raw = (
            b"From: Alice <alice@example.com>\r\nSubject: hi\r\n"
            b"Date: Wed, 17 Dec 2026 09:59:00 +0000\r\n\r\nbody\r\n"
        )
        dkim = [DKIMResult(domain="mailer.example.net", selector="sel", result="pass")]
        policy = DMARCPolicy(domain="example.com", record="v=DMARC1; p=reject",
                             found_at="_dmarc.example.com", tags={"v": "DMARC1", "p": "reject"})
        assessment = build(raw, dkim=dkim, policy=policy)
        self.assertEqual(assessment.dmarc_result, "fail")
        ids = {finding.id for finding in assessment.findings}
        self.assertIn("dkim-unAligned", ids)


if __name__ == "__main__":
    unittest.main()
