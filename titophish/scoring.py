"""Turn the evidence into weighted findings and a verdict.

Every point on the score is attached to a named finding, so the report can
show exactly why a message scored the way it did. Nothing here is random and
nothing depends on a model: the same message scores the same every time.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional, Sequence

from .attachments import Attachment
from .dkim import DKIMResult
from .dmarc import DMARCPolicy, aligned
from .headers import MessageFacts, date_anomaly, display_name_spoof, received_anomalies
from .links import Link
from .spf import SPFResult

VERDICTS = (
    (0, "low", "Little in this message looks forged."),
    (20, "medium", "Some signals are worth a second look."),
    (45, "high", "Treat this message as suspicious."),
    (70, "critical", "Treat this message as a phishing attempt."),
)


@dataclass
class Finding:
    id: str
    title: str
    points: int
    category: str
    detail: str

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "title": self.title,
            "points": self.points,
            "category": self.category,
            "detail": self.detail,
        }


@dataclass
class Assessment:
    score: int = 0
    verdict: str = "low"
    verdict_text: str = ""
    findings: List[Finding] = field(default_factory=list)
    positives: List[str] = field(default_factory=list)
    dmarc_result: str = "none"
    spf_aligned: bool = False
    dkim_aligned: bool = False

    def to_dict(self) -> dict:
        return {
            "score": self.score,
            "verdict": self.verdict,
            "verdict_text": self.verdict_text,
            "dmarc_result": self.dmarc_result,
            "spf_aligned": self.spf_aligned,
            "dkim_aligned": self.dkim_aligned,
            "findings": [finding.to_dict() for finding in self.findings],
            "positives": self.positives,
        }


def verdict_for(score: int) -> tuple:
    chosen = VERDICTS[0]
    for threshold, name, text in VERDICTS:
        if score >= threshold:
            chosen = (threshold, name, text)
    return chosen[1], chosen[2]


def assess(
    facts: MessageFacts,
    dkim_results: Sequence[DKIMResult],
    live_spf: Optional[SPFResult],
    policy: DMARCPolicy,
    links: Sequence[Link],
    attachments: Sequence[Attachment],
) -> Assessment:
    assessment = Assessment()
    findings: List[Finding] = []
    identity = facts.identity
    from_domain = identity.from_domain

    def add(finding_id: str, title: str, points: int, category: str, detail: str) -> None:
        findings.append(Finding(finding_id, title, points, category, detail))

    # ------------------------------------------------------- SPF, as published
    published_spf = _last(facts.auth_results.get("spf"))
    if published_spf:
        if published_spf.result in ("fail", "softfail", "permerror"):
            add(
                "spf-published-fail",
                f"The receiving server recorded SPF {published_spf.result}",
                {"fail": 18, "softfail": 8, "permerror": 6}.get(published_spf.result, 6),
                "authentication",
                published_spf.reason or f"spf={published_spf.result}",
            )
        elif published_spf.result == "pass":
            assessment.positives.append("the receiving server recorded SPF pass")
    for entry in facts.received_spf:
        if entry.result in ("fail", "softfail") and not published_spf:
            add(
                "received-spf-fail",
                f"Received-SPF header records {entry.result}",
                14 if entry.result == "fail" else 7,
                "authentication",
                entry.reason or f"Received-SPF: {entry.result}",
            )

    # ------------------------------------------------------------ SPF, live
    if live_spf is not None:
        if live_spf.result == "fail":
            add("spf-live-fail", "The sender IP is not authorised by the SPF record", 22, "authentication",
                f"{live_spf.domain}: {live_spf.explanation}")
        elif live_spf.result == "softfail":
            add("spf-live-softfail", "SPF marks the sender as probably not authorised", 9, "authentication",
                f"{live_spf.domain}: {live_spf.explanation}")
        elif live_spf.result == "none":
            add("spf-none", "The sending domain publishes no SPF record", 12, "authentication",
                f"{live_spf.domain} has no v=spf1 record")
        elif live_spf.result == "permerror":
            add("spf-permerror", "The SPF record cannot be evaluated", 8, "authentication",
                "; ".join(live_spf.errors[:2]) or "permanent error")
        elif live_spf.result == "pass":
            assessment.positives.append(f"the sender IP is authorised by {live_spf.domain} SPF")
        if published_spf and live_spf.result != "temperror" and published_spf.result != live_spf.result:
            add(
                "spf-verdict-drift",
                "The recorded SPF verdict differs from the record published today",
                6,
                "authentication",
                f"receiving server recorded {published_spf.result}, the live record gives {live_spf.result}",
            )

    # ------------------------------------------------------------------- DKIM
    passing_dkim = [result for result in dkim_results if result.passed]
    failing_dkim = [result for result in dkim_results if result.result in ("fail", "permerror", "temperror")]
    if passing_dkim:
        assessment.positives.append(
            "a DKIM signature verifies against the published key for " + ", ".join(sorted({r.domain for r in passing_dkim}))
        )
    for result in failing_dkim:
        points = {"fail": 20, "permerror": 8, "temperror": 5}.get(result.result, 5)
        add(
            f"dkim-{result.result}",
            f"DKIM signature from {result.domain or 'unknown domain'} does not verify",
            points,
            "authentication",
            result.reason,
        )
    if not dkim_results or all(result.result == "none" for result in dkim_results):
        add("dkim-none", "The message carries no DKIM signature", 7, "authentication",
            "without a signature there is nothing tying the body to the domain")

    # ------------------------------------------------------------------ DMARC
    adkim, aspf = policy.adkim, policy.aspf
    spf_aligned = bool(
        live_spf and live_spf.passed and aligned(live_spf.domain, from_domain, aspf)
    ) if from_domain else False
    dkim_aligned = bool(
        any(aligned(result.domain, from_domain, adkim) for result in passing_dkim)
    ) if from_domain else False
    assessment.spf_aligned = spf_aligned
    assessment.dkim_aligned = dkim_aligned

    if policy.exists:
        dmarc_pass = spf_aligned or dkim_aligned
        assessment.dmarc_result = "pass" if dmarc_pass else "fail"
        if not dmarc_pass:
            add(
                "dmarc-fail",
                f"DMARC fails for {from_domain}",
                26,
                "authentication",
                "neither an aligned SPF pass nor an aligned DKIM pass, so the policy "
                f"p={policy.policy} says this message should not be trusted",
            )
            if not spf_aligned and live_spf and live_spf.passed:
                add(
                    "spf-unAligned",
                    "SPF passes for a domain that is not aligned with the From domain",
                    10,
                    "authentication",
                    f"SPF passed for {live_spf.domain} while the message claims to be from {from_domain}",
                )
            if not dkim_aligned and passing_dkim:
                add(
                    "dkim-unAligned",
                    "DKIM passes for a domain that is not aligned with the From domain",
                    10,
                    "authentication",
                    "signed by " + ", ".join(sorted({result.domain for result in passing_dkim}))
                    + f" but claims to be from {from_domain}",
                )
        else:
            assessment.positives.append("DMARC passes: the message is aligned with its domain")
        if policy.policy == "none" and not dmarc_pass:
            add(
                "dmarc-monitor-only",
                "DMARC is in monitoring mode only",
                4,
                "authentication",
                "p=none means forged mail like this is delivered anyway; reports are the only defence",
            )
        if policy.percent < 100:
            add(
                "dmarc-partial",
                f"DMARC policy applies to {policy.percent}% of mail",
                3,
                "authentication",
                "pct below 100 leaves part of the stream unprotected",
            )
    else:
        assessment.dmarc_result = "none"
        add("dmarc-none", f"{from_domain or 'the sending domain'} publishes no DMARC record", 12,
            "authentication", "; ".join(policy.errors[:1]) or "no DMARC policy")

    published_dmarc = _last(facts.auth_results.get("dmarc"))
    if published_dmarc and published_dmarc.result in ("fail", "none") and assessment.dmarc_result != "fail":
        add(
            "dmarc-published-fail",
            f"The receiving server recorded DMARC {published_dmarc.result}",
            8,
            "authentication",
            published_dmarc.reason or f"dmarc={published_dmarc.result}",
        )

    # --------------------------------------------------------------- identity
    spoofed = display_name_spoof(identity)
    if spoofed:
        add(
            "display-name-spoof",
            "The display name points at a different domain",
            20,
            "identity",
            f"the name says {spoofed} but the message is really from {from_domain}",
        )
    if identity.return_path_domain and from_domain:
        if not _same_org(identity.return_path_domain, from_domain):
            add(
                "return-path-mismatch",
                "Return-Path is a different domain from From",
                7,
                "identity",
                f"envelope sender {identity.return_path_domain} versus header From {from_domain}",
            )
    if identity.reply_to_domain and from_domain and identity.reply_to_domain != from_domain:
        points = 14 if not _same_org(identity.reply_to_domain, from_domain) else 6
        add(
            "reply-to-mismatch",
            "Replies would go to a different domain",
            points,
            "identity",
            f"Reply-To is {identity.reply_to} while From is {identity.from_address}",
        )
    if identity.message_id_domain and from_domain and not _same_org(identity.message_id_domain, from_domain):
        add(
            "message-id-mismatch",
            "Message-ID belongs to a different domain",
            4,
            "identity",
            f"Message-ID domain {identity.message_id_domain} versus From {from_domain}",
        )
    from_headers = [value for name, value in facts.headers if name.lower() == "from"]
    if len(from_headers) > 1:
        add("multiple-from", "The message has more than one From header", 12, "identity",
            "a second From header is a common way to hide the real sender")
    if not identity.from_address:
        add("missing-from", "The message has no usable From address", 10, "identity", "no From header found")

    # -------------------------------------------------------------- transport
    for note in received_anomalies(facts.received, identity):
        add("transport-" + note.split()[0].strip(",").lower(), note, 5, "transport", note)
    date_note = date_anomaly(identity)
    if date_note:
        add("date-anomaly", date_note, 4, "transport", date_note)
    if facts.originating_ip is None:
        add("no-origin-ip", "The originating IP could not be established", 3, "transport",
            "without it SPF cannot be evaluated for this message")

    # ------------------------------------------------------------------ links
    risky = [link for link in links if link.risky]
    for link in risky:
        for flag in link.flags:
            points = {
                "lookalike": 16, "lookalike-label": 14, "punycode": 14, "mixed-script": 16,
                "ip-literal": 8, "shortener": 5, "credential-path": 10, "open-redirect": 6,
                "text-mismatch": 8, "suspicious-tld": 5, "no-tls": 3, "userinfo": 8,
                "deep-subdomain": 3, "long-url": 2, "unparsable": 2,
            }.get(flag, 2)
            add(
                f"link-{flag}",
                f"Link flagged: {flag.replace('-', ' ')}",
                points,
                "links",
                f"{link.host or link.url}: {'; '.join(link.notes) or flag}",
            )
    if len(links) > 15:
        add("link-volume", f"{len(links)} links in one message", 4, "links",
            "a high link count is typical of bulk phishing")
    if any(link.risky for link in links) and identity.subject:
        urgent = [word for word in ("urgent", "verify", "suspended", "suspend", "confirm", "unusual",
                                    "action required", "final notice", "limited", "expire")
                  if word in identity.subject.lower()]
        if urgent:
            add("subject-pressure", "The subject pushes for urgent action", 4, "content",
                f"subject mentions {', '.join(urgent[:3])} alongside a suspicious link")

    # ------------------------------------------------------------ attachments
    for attachment in attachments:
        for flag in attachment.flags:
            points = {
                "executable": 22, "pe-binary": 12, "double-extension": 15, "macro": 16,
                "shortcut": 12, "encrypted-archive": 12, "web-page": 8, "archive": 5,
                "mime-mismatch": 6, "legacy-office": 3, "empty": 1,
            }.get(flag, 2)
            add(
                f"attachment-{flag}",
                f"Attachment flagged: {flag.replace('-', ' ')}",
                points,
                "attachments",
                f"{attachment.filename}: {'; '.join(attachment.notes) or flag}",
            )

    # -------------------------------------------------------------- the score
    seen: dict = {}
    for finding in findings:
        key = (finding.id, finding.detail)
        seen.setdefault(key, finding)
    unique = list(seen.values())
    total = sum(finding.points for finding in unique)
    assessment.score = min(total, 100)
    assessment.verdict, assessment.verdict_text = verdict_for(assessment.score)
    assessment.findings = sorted(unique, key=lambda item: -item.points)
    return assessment


def _last(methods: Optional[Sequence]) -> Optional[object]:
    if not methods:
        return None
    return methods[-1]


def _same_org(a: str, b: str) -> bool:
    from .dmarc import organizational_domain

    return organizational_domain(a) == organizational_domain(b)
