"""SPF record retrieval and RFC 7208 evaluation.

The receiving mail server already evaluated SPF when it accepted the message,
and its verdict is in the Authentication-Results header. This module answers
the other question: given the record published today, would this sender be
allowed? That is what tells you whether a failure is a misconfiguration or a
forgery.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .dnsq import Resolver

MAX_LOOKUPS = 10
MAX_VOID_LOOKUPS = 2

QUALIFIERS = {"+": "pass", "-": "fail", "~": "softfail", "?": "neutral"}

_TERM = re.compile(r"^(?P<qual>[+\-~?])?(?P<name>[A-Za-z0-9_.\-]+)(?P<sep>[:=])?(?P<value>.*)$")
_CIDR = re.compile(r"^(?P<target>.*?)(?:/(?P<c4>\d{1,2}))?(?://(?P<c6>\d{1,3}))?$")
_MACRO = re.compile(r"%\{(?P<letter>[slodivh])(?P<digits>\d*)(?P<reverse>r)?(?P<delims>(?:[.\-+,/_=][0-9]*)*)\}")
_MACRO_SIMPLE = {"%%": "%", "%_": " ", "%-": "%20"}


@dataclass
class Term:
    qualifier: str
    name: str
    value: str
    cidr4: Optional[int] = None
    cidr6: Optional[int] = None
    raw: str = ""

    def __str__(self) -> str:
        return self.raw or f"{self.qualifier}{self.name}:{self.value}"


@dataclass
class SPFRecord:
    domain: str
    text: str
    terms: List[Term] = field(default_factory=list)
    redirect: Optional[str] = None
    exp: Optional[str] = None
    errors: List[str] = field(default_factory=list)

    @property
    def all_qualifier(self) -> Optional[str]:
        for term in self.terms:
            if term.name == "all":
                return term.qualifier
        return None


@dataclass
class SPFResult:
    result: str = "none"
    domain: str = ""
    record: Optional[str] = None
    matched: Optional[str] = None
    explanation: str = ""
    lookups: int = 0
    errors: List[str] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return self.result == "pass"


@dataclass
class _Context:
    ip: ipaddress._BaseAddress
    sender: str
    helo: str
    resolver: Resolver
    lookups: int = 0
    void_lookups: int = 0
    errors: List[str] = field(default_factory=list)
    seen: List[str] = field(default_factory=list)


def fetch_record(domain: str, resolver: Resolver) -> Tuple[Optional[SPFRecord], List[str]]:
    errors: List[str] = []
    answer = resolver.query(domain, 16)
    if answer.error:
        return None, [f"DNS lookup for {domain} failed: {answer.error}"]
    candidates = [
        txt for txt in answer.records
        if txt.lower().startswith("v=spf1") and (len(txt) == 6 or txt[6].isspace())
    ]
    if not candidates:
        if answer.nxdomain:
            errors.append(f"{domain} does not exist (NXDOMAIN)")
        else:
            errors.append(f"no v=spf1 record at {domain}")
        return None, errors
    if len(candidates) > 1:
        errors.append(f"{domain} publishes {len(candidates)} SPF records; RFC 7208 requires exactly one")
        return None, errors
    return parse_record(candidates[0], domain), errors


def parse_record(text: str, domain: str) -> SPFRecord:
    record = SPFRecord(domain=domain, text=text)
    parts = text.split()
    if not parts or parts[0].lower() != "v=spf1":
        record.errors.append("record does not start with v=spf1")
        return record
    for raw in parts[1:]:
        if "=" in raw and raw.split("=", 1)[0].lower() in ("redirect", "exp"):
            key, _, value = raw.partition("=")
            if key.lower() == "redirect":
                record.redirect = value
            else:
                record.exp = value
            continue
        match = _TERM.match(raw)
        if not match:
            record.errors.append(f"cannot parse term {raw!r}")
            continue
        name = match.group("name").lower()
        value = match.group("value") or ""
        if match.group("sep") == ":" and not value:
            record.errors.append(f"term {raw!r} has an empty value")
        cidr4 = cidr6 = None
        if name in ("a", "mx", "ip4", "ip6", "ptr"):
            target = value
            if "/" in value:
                target, _, suffix = value.partition("/")
                if "//" in value:
                    target, _, cidr6_text = value.partition("//")
                    cidr6 = int(cidr6_text) if cidr6_text.isdigit() else None
                else:
                    if suffix.isdigit():
                        if name == "ip6":
                            cidr6 = int(suffix)
                        else:
                            cidr4 = int(suffix)
                    else:
                        cidr4 = None
                value = target
        record.terms.append(
            Term(
                qualifier=match.group("qual") or "+",
                name=name,
                value=value,
                cidr4=cidr4,
                cidr6=cidr6,
                raw=raw,
            )
        )
    return record


def evaluate(
    ip: str,
    sender_domain: str,
    resolver: Resolver,
    sender: Optional[str] = None,
    helo: Optional[str] = None,
) -> SPFResult:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return SPFResult(result="permerror", domain=sender_domain, errors=[f"{ip} is not an IP address"])

    context = _Context(
        ip=address,
        sender=sender or f"postmaster@{sender_domain}",
        helo=helo or sender_domain,
        resolver=resolver,
    )
    return _check_host(sender_domain, context)


def _check_host(domain: str, context: _Context) -> SPFResult:
    domain = domain.lower().rstrip(".")
    if domain in context.seen:
        return SPFResult(result="permerror", domain=domain, errors=["include loop"])
    context.seen.append(domain)

    record, errors = fetch_record(domain, context.resolver)
    if record is None:
        return SPFResult(result="none", domain=domain, errors=errors)
    if record.errors:
        return SPFResult(
            result="permerror",
            domain=domain,
            record=record.text,
            errors=record.errors + errors,
        )

    result = SPFResult(domain=domain, record=record.text)
    matched: Optional[str] = None
    for term in record.terms:
        outcome = _evaluate_term(term, domain, context)
        if outcome is None:
            continue
        matched = term.raw
        if outcome == "include-pass":
            result.result = QUALIFIERS[term.qualifier]
        elif outcome == "include-none":
            continue
        elif outcome == "temperror":
            result.result = "temperror"
        elif outcome == "permerror":
            result.result = "permerror"
        else:
            result.result = QUALIFIERS[term.qualifier]
        break

    if matched is None:
        if record.redirect:
            if context.lookups >= MAX_LOOKUPS:
                result.result = "permerror"
                result.errors.append("too many DNS lookups (redirect)")
            else:
                context.lookups += 1
                redirect_result = _check_host(record.redirect, context)
                result.result = redirect_result.result
                result.matched = f"redirect={record.redirect}"
                result.errors.extend(redirect_result.errors)
        else:
            result.result = "neutral"
            result.errors.append("no mechanism matched and no redirect=")
    else:
        result.matched = matched

    result.lookups = context.lookups
    result.errors.extend(context.errors)
    if context.lookups > MAX_LOOKUPS and result.result != "permerror":
        result.result = "permerror"
        result.errors.append(f"record needs {context.lookups} DNS lookups; the limit is {MAX_LOOKUPS}")
    result.explanation = _explain(result, record)
    return result


def _explain(result: SPFResult, record: SPFRecord) -> str:
    if result.result == "pass":
        return f"{result.domain} authorises this sender ({result.matched})"
    if result.result == "fail":
        return f"{result.domain} explicitly does not authorise this sender ({result.matched})"
    if result.result == "softfail":
        return f"{result.domain} marks this sender as probably not authorised ({result.matched})"
    if result.result == "neutral":
        return f"{result.domain} publishes SPF but takes no position on this sender"
    if result.result == "none":
        return f"{result.domain} publishes no SPF record"
    return f"SPF evaluation failed for {result.domain}: {'; '.join(result.errors[:2])}"


def _evaluate_term(term: Term, domain: str, context: _Context) -> Optional[str]:
    name = term.name
    if name == "all":
        return "match"
    if name in ("include", "a", "mx", "ptr", "exists", "redirect"):
        if context.lookups >= MAX_LOOKUPS:
            context.errors.append(f"DNS lookup limit of {MAX_LOOKUPS} reached at {term.raw}")
            return "permerror"
        context.lookups += 1

    if name == "ip4":
        if context.ip.version != 4:
            return None
        try:
            network = ipaddress.ip_network(f"{term.value}/{term.cidr4 if term.cidr4 is not None else 32}", strict=False)
        except ValueError:
            context.errors.append(f"invalid ip4 term {term.raw}")
            return "temperror"
        return "match" if context.ip in network else None

    if name == "ip6":
        if context.ip.version != 6:
            return None
        try:
            network = ipaddress.ip_network(f"{term.value}/{term.cidr6 if term.cidr6 is not None else 128}", strict=False)
        except ValueError:
            context.errors.append(f"invalid ip6 term {term.raw}")
            return "temperror"
        return "match" if context.ip in network else None

    if name == "a":
        target = expand_domain(term.value, domain, context) if term.value else domain
        addresses = _addresses(target, context)
        if not addresses:
            return None
        return "match" if _matches_any(context.ip, addresses, term, default4=32, default6=128) else None

    if name == "mx":
        target = expand_domain(term.value, domain, context) if term.value else domain
        records = context.resolver.mx(target)
        if not records:
            context.void_lookups += 1
            return None
        for _, host in records:
            addresses = _addresses(host, context)
            if _matches_any(context.ip, addresses, term, default4=32, default6=128):
                return "match"
        return None

    if name == "ptr":
        target = expand_domain(term.value, domain, context) if term.value else domain
        names = context.resolver.ptr(str(context.ip))
        if not names:
            context.void_lookups += 1
            return None
        for candidate in names:
            candidate = candidate.rstrip(".")
            if candidate == target or candidate.endswith("." + target):
                forward = context.resolver.addresses(candidate)
                if str(context.ip) in forward:
                    return "match"
        return None

    if name == "exists":
        target = expand_domain(term.value, domain, context)
        if not target:
            return None
        if context.resolver.addresses(target):
            return "match"
        context.void_lookups += 1
        return None

    if name == "include":
        target = expand_domain(term.value, domain, context)
        included = _check_host(target, context)
        if included.result == "pass":
            return "include-pass"
        if included.result in ("temperror", "permerror"):
            context.errors.append(f"include:{target} returned {included.result}")
            return "temperror"
        return "include-none"

    context.errors.append(f"unknown mechanism {name}")
    return None


def _addresses(host: str, context: _Context) -> List[str]:
    if not host:
        return []
    addresses = context.resolver.addresses(host)
    if not addresses:
        context.void_lookups += 1
    return addresses


def _matches_any(
    ip: ipaddress._BaseAddress,
    addresses: List[str],
    term: Term,
    default4: int,
    default6: int,
) -> bool:
    for address in addresses:
        try:
            candidate = ipaddress.ip_address(address)
        except ValueError:
            continue
        if candidate.version != ip.version:
            continue
        prefix = default4 if ip.version == 4 else default6
        if ip.version == 4 and term.cidr4 is not None:
            prefix = term.cidr4
        if ip.version == 6 and term.cidr6 is not None:
            prefix = term.cidr6
        try:
            network = ipaddress.ip_network(f"{candidate}/{prefix}", strict=False)
        except ValueError:
            continue
        if ip in network:
            return True
    return False


def expand_domain(spec: str, domain: str, context: _Context) -> str:
    """Expand the macro forms that appear in real SPF records."""
    if not spec:
        return domain
    for simple, replacement in _MACRO_SIMPLE.items():
        spec = spec.replace(simple, replacement)

    def replace(match: "re.Match[str]") -> str:
        letter = match.group("letter")
        digits = int(match.group("digits") or 0)
        reverse = bool(match.group("reverse"))
        values = {
            "s": context.sender,
            "l": context.sender.split("@")[0] if "@" in context.sender else context.sender,
            "o": domain,
            "d": domain,
            "i": str(context.ip),
            "v": "in-addr" if context.ip.version == 4 else "ip6",
            "h": context.helo,
        }
        value = values.get(letter, "")
        if letter == "v":
            return value
        if reverse:
            value = ".".join(reversed(value.split(".")))
        if letter == "i":
            return value
        if digits:
            labels = value.split(".")
            value = ".".join(labels[-digits:])
        return value

    return _MACRO.sub(replace, spec)
