"""Message parsing, the authentication verdicts the receiver recorded, and header forensics."""

from __future__ import annotations

import email
import email.utils
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from .dkim import split_message

IP_RE = re.compile(r"\[(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]{6,})\]")


@dataclass
class AuthMethod:
    method: str
    result: str
    reason: str = ""
    properties: Dict[str, str] = field(default_factory=dict)


@dataclass
class ReceivedHop:
    raw: str
    from_host: str = ""
    from_ip: str = ""
    by_host: str = ""
    protocol: str = ""
    timestamp: Optional[datetime] = None

    @property
    def summary(self) -> str:
        source = self.from_host or "unknown"
        if self.from_ip:
            source += f" [{self.from_ip}]"
        destination = f" -> {self.by_host}" if self.by_host else ""
        when = f" at {self.timestamp.isoformat()}" if self.timestamp else ""
        return f"{source}{destination}{when}"


@dataclass
class Identity:
    from_display: str = ""
    from_address: str = ""
    from_domain: str = ""
    return_path: str = ""
    return_path_domain: str = ""
    reply_to: str = ""
    reply_to_domain: str = ""
    sender: str = ""
    message_id: str = ""
    message_id_domain: str = ""
    subject: str = ""
    date: Optional[datetime] = None
    to: str = ""
    cc: str = ""


@dataclass
class MessageFacts:
    identity: Identity
    auth_results: Dict[str, List[AuthMethod]]
    received: List[ReceivedHop]
    received_spf: List[AuthMethod]
    headers: List[Tuple[str, str]]
    raw_size: int
    sender_ip: Optional[str] = None
    sender_helo: str = ""
    envelope_from: str = ""
    user_agent: str = ""
    authentication_serv_id: str = ""

    @property
    def originating_ip(self) -> Optional[str]:
        """The IP of the host that first submitted the message."""
        for hop in self.received:
            if hop.from_ip:
                return hop.from_ip
        return self.sender_ip


def load_message(raw: bytes) -> Tuple[email.message.Message, MessageFacts]:
    message = email.message_from_bytes(raw)
    fields, _body = split_message(raw)
    headers = [
        (name.decode("latin-1").strip(), value.decode("latin-1"))
        for name, value in fields
    ]

    def first(name: str) -> str:
        for header_name, value in headers:
            if header_name.lower() == name.lower():
                return value.strip()
        return ""

    identity = Identity()
    display, address = email.utils.parseaddr(first("From"))
    identity.from_display = _unquote(display)
    identity.from_address = address
    identity.from_domain = address.rsplit("@", 1)[-1].lower() if "@" in address else ""

    identity.return_path = first("Return-Path")
    identity.return_path_domain = _domain_of(identity.return_path)
    identity.reply_to = first("Reply-To")
    identity.reply_to_domain = _domain_of(email.utils.parseaddr(identity.reply_to)[1])
    identity.sender = first("Sender")
    identity.message_id = first("Message-ID") or first("Message-Id")
    identity.message_id_domain = _domain_of(identity.message_id)
    identity.subject = _decode_header(first("Subject"))
    identity.to = first("To")
    identity.cc = first("Cc")
    date_text = first("Date")
    if date_text:
        try:
            parsed = email.utils.parsedate_to_datetime(date_text)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            identity.date = parsed
        except (TypeError, ValueError):
            identity.date = None

    auth_results: Dict[str, List[AuthMethod]] = {}
    authserv = ""
    for header_name, value in headers:
        if header_name.lower() == "authentication-results":
            if not authserv:
                authserv = value.split(";")[0].strip()
            for method in _parse_auth_results(value):
                auth_results.setdefault(method.method, []).append(method)

    received_spf = []
    for header_name, value in headers:
        if header_name.lower() == "received-spf":
            received_spf.append(_parse_received_spf(value))

    hops = [_parse_received(value) for name, value in headers if name.lower() == "received"]

    facts = MessageFacts(
        identity=identity,
        auth_results=auth_results,
        received=hops,
        received_spf=received_spf,
        headers=headers,
        raw_size=len(raw),
        sender_helo=_helo_from_received(hops),
        envelope_from=first("Return-Path").strip("<>") or "",
        user_agent=first("User-Agent") or first("X-Mailer"),
        authentication_serv_id=authserv,
    )
    if hops and hops[0].from_ip:
        facts.sender_ip = hops[0].from_ip
    for method in received_spf:
        if method.properties.get("client-ip"):
            facts.sender_ip = facts.sender_ip or method.properties["client-ip"]
    return message, facts


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] == '"':
        return value[1:-1]
    return value


def _domain_of(value: str) -> str:
    if not value:
        return ""
    candidate = value.strip().strip("<>")
    if "@" in candidate:
        return candidate.rsplit("@", 1)[-1].strip(">").lower()
    match = re.search(r"@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})", value)
    return match.group(1).lower() if match else ""


def _decode_header(value: str) -> str:
    if not value:
        return ""
    try:
        parts = email.header.decode_header(value)
    except Exception:  # malformed encoded words are common in spam
        return value
    out = []
    for chunk, charset in parts:
        if isinstance(chunk, bytes):
            try:
                out.append(chunk.decode(charset or "utf-8", "replace"))
            except LookupError:
                out.append(chunk.decode("utf-8", "replace"))
        else:
            out.append(chunk)
    return "".join(out)


def _parse_auth_results(value: str) -> List[AuthMethod]:
    """Parse Authentication-Results, keeping the receiver's own comments."""
    cleaned = re.sub(r"\([^()]*\)", lambda m: " " + m.group(0)[1:-1].replace(";", ",") + " ", value)
    methods: List[AuthMethod] = []
    for part in cleaned.split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        name, _, rest = part.partition("=")
        method = name.strip().lower()
        if method in ("dkim", "spf", "dmarc", "iprev", "compauth", "auth", "sender-id"):
            tokens = rest.split()
            if not tokens:
                continue
            result = tokens[0].strip().lower()
            reason = ""
            properties: Dict[str, str] = {}
            for token in tokens[1:]:
                if "=" in token:
                    key, _, val = token.partition("=")
                    properties[key.strip().lower()] = val.strip()
                else:
                    reason = (reason + " " + token).strip()
            methods.append(AuthMethod(method=method, result=result, reason=reason, properties=properties))
    return methods


def _parse_received_spf(value: str) -> AuthMethod:
    result = value.split()[0].strip().lower() if value.split() else "none"
    properties: Dict[str, str] = {}
    reason_match = re.search(r"\(([^)]*)\)", value)
    reason = reason_match.group(1) if reason_match else ""
    for part in value.split(";")[1:]:
        if "=" in part:
            key, _, val = part.partition("=")
            properties[key.strip().lower()] = val.strip()
    return AuthMethod(method="spf", result=result, reason=reason, properties=properties)


def _parse_received(value: str) -> ReceivedHop:
    hop = ReceivedHop(raw=" ".join(value.split()))
    text = hop.raw
    from_match = re.search(r"\bfrom\s+([^\s;()]+)", text, re.IGNORECASE)
    if from_match:
        hop.from_host = from_match.group(1)
    ip_match = IP_RE.search(text)
    if ip_match:
        hop.from_ip = ip_match.group(1)
    by_match = re.search(r"\bby\s+([^\s;()]+)", text, re.IGNORECASE)
    if by_match:
        hop.by_host = by_match.group(1)
    protocol_match = re.search(r"\bwith\s+([A-Za-z0-9]+)", text)
    if protocol_match:
        hop.protocol = protocol_match.group(1)
    if ";" in text:
        date_text = text.rsplit(";", 1)[-1].strip()
        try:
            parsed = email.utils.parsedate_to_datetime(date_text)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            hop.timestamp = parsed
        except (TypeError, ValueError):
            hop.timestamp = None
    return hop


def _helo_from_received(hops: List[ReceivedHop]) -> str:
    for hop in hops:
        match = re.search(r"\bhelo=([^\s;)]+)", hop.raw, re.IGNORECASE)
        if match:
            return match.group(1)
    return ""


def display_name_spoof(identity: Identity) -> Optional[str]:
    """A display name that carries a different address or domain than the real one."""
    display = identity.from_display
    if not display or "@" not in display:
        return None
    embedded = display.rsplit("@", 1)[-1].strip("> )").lower()
    if not embedded or not identity.from_domain:
        return None
    if embedded == identity.from_domain:
        return None
    if embedded.endswith("." + identity.from_domain):
        return None
    return embedded


def received_anomalies(hops: List[ReceivedHop], identity: Identity) -> List[str]:
    notes: List[str] = []
    if not hops:
        notes.append("no Received headers: the message was not delivered by mail, or they were stripped")
        return notes
    timestamps = [hop.timestamp for hop in hops if hop.timestamp]
    if len(timestamps) != len(hops):
        notes.append("at least one Received header has no readable timestamp")
    if len(timestamps) >= 2:
        for earlier, later in zip(timestamps, timestamps[1:]):
            if earlier > later:
                notes.append("Received timestamps go backwards, which suggests a forged header chain")
                break
    if hops and not hops[0].from_ip:
        notes.append("the first Received header carries no IP address")
    if identity.date and timestamps:
        newest = max(timestamps)
        delta = abs((identity.date - newest).total_seconds())
        if delta > 7 * 24 * 3600:
            notes.append("the Date header is more than a week away from the delivery time")
    return notes


def date_anomaly(identity: Identity) -> Optional[str]:
    if not identity.date:
        return "no readable Date header"
    now = datetime.now(timezone.utc)
    if identity.date > now:
        delta = identity.date - now
        return f"the Date header is {int(delta.total_seconds() // 3600)} hours in the future"
    if (now - identity.date).days > 365 * 3:
        return "the Date header is more than three years old"
    return None
