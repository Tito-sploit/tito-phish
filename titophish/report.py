"""Report rendering: text for the terminal, Markdown for a client, JSON for tooling."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import List, Optional, Sequence

from .attachments import Attachment
from .dkim import DKIMResult
from .dmarc import DMARCPolicy
from .headers import MessageFacts
from .links import Link
from .scoring import Assessment
from .spf import SPFResult

COLOURS = {
    "low": "\033[32m",
    "medium": "\033[33m",
    "high": "\033[38;5;208m",
    "critical": "\033[31m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "reset": "\033[0m",
}


@dataclass
class Report:
    facts: MessageFacts
    dkim: Sequence[DKIMResult]
    spf: Optional[SPFResult]
    policy: DMARCPolicy
    links: Sequence[Link]
    attachments: Sequence[Attachment]
    assessment: Assessment
    dns_enabled: bool = True


def _paint(text: str, colour: str, enabled: bool) -> str:
    if not enabled:
        return text
    return f"{COLOURS.get(colour, '')}{text}{COLOURS['reset']}"


def _auth_line(name: str, result: str, detail: str) -> str:
    return f"  {name:<7} {result:<10} {detail}"


def recommendations(report: Report) -> List[str]:
    advice: List[str] = []
    assessment = report.assessment
    ids = {finding.id for finding in assessment.findings}
    if assessment.score >= 45:
        advice.append("Do not reply, do not click any link and do not open any attachment in this message.")
    if any(item.startswith("link-") for item in ids):
        advice.append("If anyone already entered credentials from a link in this message, reset those passwords and any password reused elsewhere.")
    if any(item.startswith("attachment-executable") or item.startswith("attachment-macro") for item in ids):
        advice.append("Do not open the attachment. If it was opened, treat the machine as compromised and check it before using it again.")
    if assessment.dmarc_result == "fail" and report.policy.policy == "none":
        advice.append(
            f"{report.policy.domain or report.facts.identity.from_domain} publishes DMARC with p=none, "
            "so forged mail like this is still delivered. Reports are being collected only if rua is set."
        )
    if assessment.score >= 20:
        advice.append("Report the message to your mail provider or IT team so the sender can be blocked for everyone.")
    if assessment.score < 20:
        advice.append("Nothing decisive was found. That is not a guarantee: check the sender by another channel before acting on anything unusual.")
    if report.facts.identity.from_domain and report.policy.exists and report.policy.policy != "reject":
        advice.append(
            f"If you own {report.facts.identity.from_domain}, move DMARC to p=quarantine or p=reject once the reports look clean."
        )
    return advice


def render_text(report: Report, colour: bool = False) -> str:
    facts = report.facts
    identity = facts.identity
    assessment = report.assessment
    lines: List[str] = []
    lines.append(_paint("Tito Phish", "bold", colour) + " - email authentication and phishing analysis")
    lines.append("")
    lines.append(f"Subject : {identity.subject or '(none)'}")
    lines.append(f"From    : {identity.from_display + ' ' if identity.from_display else ''}<{identity.from_address or 'unknown'}>")
    if identity.to:
        lines.append(f"To      : {identity.to}")
    if identity.date:
        lines.append(f"Date    : {identity.date.isoformat()}")
    lines.append(f"Size    : {facts.raw_size} bytes, {len(facts.received)} hop(s)")
    verdict_colour = assessment.verdict
    lines.append(
        f"Verdict : {_paint(assessment.verdict.upper(), verdict_colour, colour)} "
        f"(score {assessment.score}/100) - {assessment.verdict_text}"
    )
    lines.append("")

    lines.append(_paint("AUTHENTICATION", "bold", colour))
    if report.spf is not None:
        lines.append(_auth_line("SPF", report.spf.result, report.spf.explanation))
        if report.spf.record:
            lines.append(f"          record: {report.spf.record}")
    else:
        lines.append(_auth_line("SPF", "skipped", "live DNS checks were disabled"))
    if report.dkim:
        for result in report.dkim:
            detail = result.reason
            if result.key_bits:
                detail += f" ({result.key_bits} bit key)"
            lines.append(_auth_line("DKIM", result.result, detail))
    else:
        lines.append(_auth_line("DKIM", "none", "no DKIM-Signature header"))
    if report.policy.exists:
        lines.append(
            _auth_line("DMARC", assessment.dmarc_result,
                       f"p={report.policy.policy} sp={report.policy.subdomain_policy} "
                       f"pct={report.policy.percent} adkim={report.policy.adkim} aspf={report.policy.aspf}")
        )
        lines.append(f"          record: {report.policy.record}")
        if report.policy.rua:
            lines.append(f"          reports to: {', '.join(report.policy.rua)}")
    else:
        lines.append(_auth_line("DMARC", "none", "; ".join(report.policy.errors[:1]) or "no record"))
    lines.append(
        f"          alignment: SPF {'yes' if assessment.spf_aligned else 'no'}, "
        f"DKIM {'yes' if assessment.dkim_aligned else 'no'}"
    )
    published = []
    for method, entries in facts.auth_results.items():
        for entry in entries:
            published.append(f"{method}={entry.result}")
    if published:
        lines.append(f"          recorded by the receiving server: {', '.join(published)}")
    lines.append("")

    lines.append(_paint("IDENTITY", "bold", colour))
    lines.append(f"  Return-Path : {identity.return_path or '(none)'}")
    lines.append(f"  Reply-To    : {identity.reply_to or '(none)'}")
    lines.append(f"  Message-ID  : {identity.message_id or '(none)'}")
    lines.append("")

    lines.append(_paint("TRANSPORT", "bold", colour))
    if facts.received:
        for index, hop in enumerate(facts.received, start=1):
            lines.append(f"  {index}. {hop.summary}")
    else:
        lines.append("  no Received headers")
    lines.append("")

    if report.links:
        lines.append(_paint(f"LINKS ({len(report.links)})", "bold", colour))
        for link in report.links:
            marker = "!" if link.risky else " "
            flags = f" [{', '.join(link.flags)}]" if link.flags else ""
            lines.append(f" {marker} {link.url}{flags}")
            for note in link.notes:
                lines.append(f"     {note}")
        lines.append("")

    if report.attachments:
        lines.append(_paint(f"ATTACHMENTS ({len(report.attachments)})", "bold", colour))
        for attachment in report.attachments:
            flags = f" [{', '.join(attachment.flags)}]" if attachment.flags else ""
            lines.append(f"  {attachment.filename}  {attachment.content_type}  {attachment.size} bytes{flags}")
            lines.append(f"     sha256 {attachment.sha256}")
        lines.append("")

    lines.append(_paint("FINDINGS", "bold", colour))
    if not assessment.findings:
        lines.append("  nothing scored")
    for finding in assessment.findings:
        lines.append(f"  +{finding.points:<3} {finding.title}")
        lines.append(f"        {finding.detail}")
    for positive in assessment.positives:
        lines.append(f"  ok   {positive}")
    lines.append("")

    lines.append(_paint("WHAT TO DO", "bold", colour))
    for item in recommendations(report):
        lines.append(f"  - {item}")
    return "\n".join(lines)


def render_markdown(report: Report) -> str:
    facts = report.facts
    identity = facts.identity
    assessment = report.assessment
    lines: List[str] = []
    lines.append("# Phishing analysis report")
    lines.append("")
    lines.append(f"**Verdict:** {assessment.verdict.upper()} (score {assessment.score}/100) - {assessment.verdict_text}")
    lines.append("")
    lines.append("| Field | Value |")
    lines.append("| --- | --- |")
    lines.append(f"| Subject | {identity.subject or '(none)'} |")
    lines.append(f"| From | {identity.from_display} &lt;{identity.from_address}&gt; |")
    lines.append(f"| To | {identity.to or '(none)'} |")
    lines.append(f"| Date | {identity.date.isoformat() if identity.date else '(none)'} |")
    lines.append(f"| Return-Path | {identity.return_path or '(none)'} |")
    lines.append(f"| Reply-To | {identity.reply_to or '(none)'} |")
    lines.append(f"| Message-ID | {identity.message_id or '(none)'} |")
    lines.append("")
    lines.append("## Authentication")
    lines.append("")
    lines.append("| Check | Result | Detail |")
    lines.append("| --- | --- | --- |")
    if report.spf is not None:
        lines.append(f"| SPF | {report.spf.result} | {_md(report.spf.explanation)} |")
    else:
        lines.append("| SPF | skipped | live DNS checks disabled |")
    for result in report.dkim:
        detail = result.reason + (f" ({result.key_bits} bit key)" if result.key_bits else "")
        lines.append(f"| DKIM {result.selector}.{result.domain} | {result.result} | {_md(detail)} |")
    if not report.dkim:
        lines.append("| DKIM | none | no signature |")
    if report.policy.exists:
        lines.append(
            f"| DMARC | {assessment.dmarc_result} | p={report.policy.policy} "
            f"sp={report.policy.subdomain_policy} pct={report.policy.percent} |"
        )
    else:
        lines.append("| DMARC | none | no record |")
    lines.append(
        f"| Alignment | - | SPF {'yes' if assessment.spf_aligned else 'no'}, "
        f"DKIM {'yes' if assessment.dkim_aligned else 'no'} |"
    )
    lines.append("")
    if report.policy.record:
        lines.append(f"DMARC record: `{report.policy.record}`")
        lines.append("")
    if report.spf is not None and report.spf.record:
        lines.append(f"SPF record for {report.spf.domain}: `{report.spf.record}`")
        lines.append("")
    lines.append("## Findings")
    lines.append("")
    if assessment.findings:
        lines.append("| Points | Finding | Evidence |")
        lines.append("| --- | --- | --- |")
        for finding in assessment.findings:
            lines.append(f"| +{finding.points} | {finding.title} | {_md(finding.detail)} |")
    else:
        lines.append("Nothing scored.")
    lines.append("")
    if assessment.positives:
        lines.append("### Checks that passed")
        lines.append("")
        for positive in assessment.positives:
            lines.append(f"- {positive}")
        lines.append("")
    if report.links:
        lines.append("## Links")
        lines.append("")
        lines.append("| URL | Host | Flags |")
        lines.append("| --- | --- | --- |")
        for link in report.links:
            flags = ", ".join(link.flags) or "-"
            lines.append(f"| {_md(link.url)} | {link.host or '-'} | {flags} |")
        lines.append("")
    if report.attachments:
        lines.append("## Attachments")
        lines.append("")
        lines.append("| File | Type | Size | SHA-256 | Flags |")
        lines.append("| --- | --- | --- | --- | --- |")
        for attachment in report.attachments:
            lines.append(
                f"| {_md(attachment.filename)} | {attachment.content_type} | {attachment.size} | "
                f"`{attachment.sha256[:32]}...` | {', '.join(attachment.flags) or '-'} |"
            )
        lines.append("")
    lines.append("## Recommendations")
    lines.append("")
    for item in recommendations(report):
        lines.append(f"- {item}")
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("Generated by Tito Phish. Authentication results were recomputed from DNS at analysis time "
                 "and may differ from what the receiving server recorded.")
    return "\n".join(lines)


def _md(value: str) -> str:
    return (value or "").replace("|", "\\|").replace("\n", " ")


def render_json(report: Report) -> str:
    facts = report.facts
    identity = facts.identity
    payload = {
        "tool": "tito-phish",
        "message": {
            "subject": identity.subject,
            "from": {"display": identity.from_display, "address": identity.from_address, "domain": identity.from_domain},
            "to": identity.to,
            "cc": identity.cc,
            "date": identity.date.isoformat() if identity.date else None,
            "return_path": identity.return_path,
            "reply_to": identity.reply_to,
            "message_id": identity.message_id,
            "size_bytes": facts.raw_size,
        },
        "authentication": {
            "spf": None if report.spf is None else {
                "result": report.spf.result,
                "domain": report.spf.domain,
                "record": report.spf.record,
                "matched": report.spf.matched,
                "explanation": report.spf.explanation,
                "lookups": report.spf.lookups,
                "errors": report.spf.errors,
            },
            "dkim": [
                {
                    "domain": result.domain,
                    "selector": result.selector,
                    "identity": result.identity,
                    "algorithm": result.algorithm,
                    "result": result.result,
                    "reason": result.reason,
                    "body_hash_ok": result.body_hash_ok,
                    "signature_ok": result.signature_ok,
                    "key_bits": result.key_bits,
                    "key_flags": result.key_flags,
                    "signed_headers": result.signed_headers,
                    "normalized_line_endings": result.normalized_line_endings,
                }
                for result in report.dkim
            ],
            "dmarc": {
                "result": report.assessment.dmarc_result,
                "domain": report.policy.domain,
                "record": report.policy.record,
                "found_at": report.policy.found_at,
                "policy": report.policy.policy,
                "subdomain_policy": report.policy.subdomain_policy,
                "percent": report.policy.percent,
                "adkim": report.policy.adkim,
                "aspf": report.policy.aspf,
                "rua": report.policy.rua,
                "errors": report.policy.errors,
                "spf_aligned": report.assessment.spf_aligned,
                "dkim_aligned": report.assessment.dkim_aligned,
            },
            "recorded_by_receiver": {
                method: [{"result": entry.result, "reason": entry.reason, "properties": entry.properties}
                         for entry in entries]
                for method, entries in facts.auth_results.items()
            },
            "dns_enabled": report.dns_enabled,
        },
        "transport": {
            "originating_ip": facts.originating_ip,
            "helo": facts.sender_helo,
            "hops": [
                {
                    "from_host": hop.from_host,
                    "from_ip": hop.from_ip,
                    "by_host": hop.by_host,
                    "protocol": hop.protocol,
                    "timestamp": hop.timestamp.isoformat() if hop.timestamp else None,
                }
                for hop in facts.received
            ],
        },
        "links": [
            {"url": link.url, "host": link.host, "flags": link.flags, "notes": link.notes}
            for link in report.links
        ],
        "attachments": [
            {
                "filename": attachment.filename,
                "content_type": attachment.content_type,
                "size": attachment.size,
                "sha256": attachment.sha256,
                "flags": attachment.flags,
                "notes": attachment.notes,
            }
            for attachment in report.attachments
        ],
        "assessment": report.assessment.to_dict(),
        "recommendations": recommendations(report),
    }
    return json.dumps(payload, indent=2)
