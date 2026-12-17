"""Command line interface for Tito Phish."""

from __future__ import annotations

import argparse
import sys
from typing import List, Optional, Sequence

from . import __version__
from .attachments import inventory
from .dkim import verify_all
from .dmarc import fetch_policy
from .dnsq import Resolver
from .headers import load_message
from .links import describe, extract_links
from .report import Report, render_json, render_markdown, render_text
from .scoring import assess
from .spf import evaluate

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tito-phish",
        description=(
            "Analyse a suspicious email: verify SPF, DKIM and DMARC, inspect the headers, "
            "list the links and attachments, and score the message."
        ),
        epilog=(
            "The tool reads the message only. It never opens a link, never loads a remote "
            "image and never contacts the sender. DNS lookups are the only network traffic."
        ),
    )
    parser.add_argument("message", nargs="?", help="Path to an .eml file, or - for stdin.")
    parser.add_argument("--format", "-f", choices=("text", "json", "markdown"), default="text",
                        help="Report format (default: text).")
    parser.add_argument("--output", "-o", help="Write the report to this file.")
    parser.add_argument("--no-dns", action="store_true",
                        help="Skip every DNS lookup and report only what the message itself says.")
    parser.add_argument("--dns-server", action="append", default=[],
                        help="Use this resolver instead of the system one. Repeatable.")
    parser.add_argument("--sender-ip", help="Override the originating IP when the headers do not carry one.")
    parser.add_argument("--helo", help="HELO name to use for SPF evaluation. Default: the sending domain.")
    parser.add_argument("--fail-on", choices=("never", "medium", "high", "critical"), default="never",
                        help="Exit 1 when the verdict reaches this level (default: never).")
    parser.add_argument("--no-colour", "--no-color", dest="no_colour", action="store_true",
                        help="Disable ANSI colour.")
    parser.add_argument("--version", action="version", version=f"Tito Phish {__version__}")
    return parser


def _read_message(path: Optional[str]) -> bytes:
    if path in (None, "-"):
        if sys.stdin.isatty():
            raise SystemExit("error: give a path to an .eml file, or pipe the message on stdin")
        return sys.stdin.buffer.read()
    with open(path, "rb") as handle:
        return handle.read()


def _bodies(message) -> tuple:
    text_parts: List[str] = []
    html_parts: List[str] = []
    for part in message.walk():
        if part.get_content_maintype() == "multipart":
            continue
        if part.get_filename():
            continue
        content_type = part.get_content_type()
        if content_type not in ("text/plain", "text/html"):
            continue
        try:
            payload = part.get_payload(decode=True) or b""
            charset = part.get_content_charset() or "utf-8"
            decoded = payload.decode(charset, "replace")
        except (LookupError, ValueError):
            decoded = (part.get_payload() or "")
        if content_type == "text/plain":
            text_parts.append(decoded)
        else:
            html_parts.append(decoded)
    return "\n".join(text_parts), "\n".join(html_parts)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        raw = _read_message(args.message)
    except OSError as exc:
        print(f"error: cannot read the message: {exc}", file=sys.stderr)
        return 2
    if not raw.strip():
        print("error: the message is empty", file=sys.stderr)
        return 2

    message, facts = load_message(raw)
    identity = facts.identity

    resolver = Resolver(servers=args.dns_server or None) if not args.no_dns else None

    dkim_results = []
    live_spf = None
    policy = None
    if resolver is not None:
        dkim_results = verify_all(raw, resolver)
        sender_ip = args.sender_ip or facts.originating_ip
        spf_domain = identity.return_path_domain or identity.from_domain
        if sender_ip and spf_domain:
            live_spf = evaluate(sender_ip, spf_domain, resolver, helo=args.helo or facts.sender_helo or None)
        if identity.from_domain:
            policy = fetch_policy(identity.from_domain, resolver)
    if policy is None:
        from .dmarc import DMARCPolicy

        policy = DMARCPolicy(domain=identity.from_domain, errors=["live DNS checks were disabled"])

    text_body, html_body = _bodies(message)
    links, _images, _forms = extract_links(text_body, html_body)
    links = [describe(link, identity.from_domain) for link in links]
    attachments = inventory(message)

    assessment = assess(facts, dkim_results, live_spf, policy, links, attachments)
    report = Report(
        facts=facts,
        dkim=dkim_results,
        spf=live_spf,
        policy=policy,
        links=links,
        attachments=attachments,
        assessment=assessment,
        dns_enabled=resolver is not None,
    )

    colour = sys.stdout.isatty() and not args.no_colour and args.format == "text"
    if args.format == "json":
        output = render_json(report)
    elif args.format == "markdown":
        output = render_markdown(report)
    else:
        output = render_text(report, colour=colour)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(output if output.endswith("\n") else output + "\n")
        print(f"Report written to {args.output}")
    else:
        print(output)

    if args.fail_on == "never":
        return 0
    return 1 if SEVERITY_ORDER[assessment.verdict] >= SEVERITY_ORDER[args.fail_on] else 0


if __name__ == "__main__":
    raise SystemExit(main())
