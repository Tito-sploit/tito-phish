"""A small DNS client, so the tool needs no third-party resolver library.

It speaks the wire format directly: one question per query, names compressed
in the answer, UDP first and TCP when the reply is truncated. Only the record
types mail authentication needs are decoded.
"""

from __future__ import annotations

import ipaddress
import os
import random
import socket
import struct
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

TYPE_A = 1
TYPE_NS = 2
TYPE_CNAME = 5
TYPE_SOA = 6
TYPE_PTR = 12
TYPE_MX = 15
TYPE_TXT = 16
TYPE_AAAA = 28

TYPE_NAMES = {
    TYPE_A: "A",
    TYPE_NS: "NS",
    TYPE_CNAME: "CNAME",
    TYPE_SOA: "SOA",
    TYPE_PTR: "PTR",
    TYPE_MX: "MX",
    TYPE_TXT: "TXT",
    TYPE_AAAA: "AAAA",
}

RCODE_NAMES = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}

DEFAULT_SERVERS = ("1.1.1.1", "8.8.8.8", "9.9.9.9")


class DNSError(Exception):
    pass


@dataclass
class Answer:
    name: str
    qtype: int
    rcode: str = "NOERROR"
    records: List[str] = field(default_factory=list)
    cnames: List[str] = field(default_factory=list)
    error: Optional[str] = None

    @property
    def exists(self) -> bool:
        return self.rcode == "NOERROR" and bool(self.records)

    @property
    def nxdomain(self) -> bool:
        return self.rcode == "NXDOMAIN"


def _system_servers() -> List[str]:
    servers: List[str] = []
    try:
        with open("/etc/resolv.conf", "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    candidate = parts[1].strip()
                    if _valid_ip(candidate):
                        servers.append(candidate)
    except OSError:
        pass
    return servers


def _valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _encode_name(name: str) -> bytes:
    name = name.rstrip(".")
    out = bytearray()
    if not name:
        return b"\x00"
    for label in name.split("."):
        raw = label.encode("idna") if any(ord(ch) > 127 for ch in label) else label.encode("ascii", "replace")
        if not raw:
            continue
        if len(raw) > 63:
            raise DNSError(f"label too long in {name}")
        out.append(len(raw))
        out.extend(raw)
    out.append(0)
    return bytes(out)


def _read_name(data: bytes, offset: int, depth: int = 0) -> Tuple[str, int]:
    if depth > 20:
        raise DNSError("compression pointer loop")
    labels: List[str] = []
    while True:
        if offset >= len(data):
            raise DNSError("truncated name")
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise DNSError("truncated pointer")
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            sub, _ = _read_name(data, pointer, depth + 1)
            if sub:
                labels.append(sub)
            offset += 2
            break
        offset += 1
        labels.append(data[offset:offset + length].decode("latin-1"))
        offset += length
    return ".".join(labels), offset


class Resolver:
    """Caching DNS client. Every mail authentication lookup goes through here."""

    def __init__(
        self,
        servers: Optional[Sequence[str]] = None,
        timeout: float = 4.0,
        retries: int = 2,
    ) -> None:
        self.servers = list(servers) if servers else (_system_servers() or list(DEFAULT_SERVERS))
        self.timeout = timeout
        self.retries = max(retries, 1)
        self._cache: Dict[Tuple[str, int], Answer] = {}
        self.query_count = 0

    # ------------------------------------------------------------------ query
    def query(self, name: str, qtype: int) -> Answer:
        key = (name.lower().rstrip("."), qtype)
        if key in self._cache:
            return self._cache[key]
        answer = Answer(name=name, qtype=qtype)
        last_error: Optional[str] = None
        for _ in range(self.retries):
            for server in self.servers:
                try:
                    answer = self._ask(server, name, qtype)
                    last_error = None
                    break
                except (OSError, DNSError, struct.error) as exc:
                    last_error = str(exc)
                    continue
            if last_error is None:
                break
        if last_error is not None:
            answer = Answer(name=name, qtype=qtype, rcode="SERVFAIL", error=last_error)
        self.query_count += 1
        self._cache[key] = answer
        return answer

    def _ask(self, server: str, name: str, qtype: int) -> Answer:
        query_id = random.randint(0, 0xFFFF)
        packet = struct.pack(">HHHHHH", query_id, 0x0100, 1, 0, 0, 0) + _encode_name(name) + struct.pack(">HH", qtype, 1)
        family = socket.AF_INET6 if ":" in server else socket.AF_INET
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(self.timeout)
            sock.sendto(packet, (server, 53))
            data, _ = sock.recvfrom(4096)
        if len(data) < 12:
            raise DNSError("short response")
        _, flags, _, ancount, _, _ = struct.unpack(">HHHHHH", data[:12])
        if flags & 0x0200:  # truncated, retry over TCP
            data = self._ask_tcp(server, packet, family)
            _, flags, _, ancount, _, _ = struct.unpack(">HHHHHH", data[:12])
        rcode = RCODE_NAMES.get(flags & 0x000F, str(flags & 0x000F))
        answer = Answer(name=name, qtype=qtype, rcode=rcode)
        offset = 12
        # skip the question section
        try:
            _, offset = _read_name(data, offset)
            offset += 4
        except DNSError:
            return answer
        for _ in range(ancount):
            try:
                _, offset = _read_name(data, offset)
                if offset + 10 > len(data):
                    break
                rtype, rclass, _ttl, rdlength = struct.unpack(">HHIH", data[offset:offset + 10])
                offset += 10
                rdata = data[offset:offset + rdlength]
                rdata_offset = offset
                offset += rdlength
                self._decode(answer, rtype, rdata, data, rdata_offset)
            except (DNSError, struct.error, IndexError):
                break
        return answer

    def _ask_tcp(self, server: str, packet: bytes, family: int) -> bytes:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(self.timeout + 2)
            sock.connect((server, 53))
            sock.sendall(struct.pack(">H", len(packet)) + packet)
            header = sock.recv(2)
            if len(header) < 2:
                raise DNSError("short TCP header")
            length = struct.unpack(">H", header)[0]
            chunks = bytearray()
            while len(chunks) < length:
                chunk = sock.recv(length - len(chunks))
                if not chunk:
                    break
                chunks.extend(chunk)
        return bytes(chunks)

    def _decode(self, answer: Answer, rtype: int, rdata: bytes, message: bytes, rdata_offset: int) -> None:
        if rtype == TYPE_A and len(rdata) == 4:
            answer.records.append(socket.inet_ntoa(rdata))
        elif rtype == TYPE_AAAA and len(rdata) == 16:
            answer.records.append(socket.inet_ntop(socket.AF_INET6, rdata))
        elif rtype == TYPE_TXT:
            parts: List[str] = []
            index = 0
            while index < len(rdata):
                length = rdata[index]
                index += 1
                parts.append(rdata[index:index + length].decode("utf-8", "replace"))
                index += length
            answer.records.append("".join(parts))
        elif rtype == TYPE_CNAME:
            name, _ = _read_name(message, rdata_offset)
            answer.cnames.append(name)
            answer.records.append(name)
        elif rtype == TYPE_MX:
            if len(rdata) >= 3:
                preference = struct.unpack(">H", rdata[:2])[0]
                host, _ = _read_name(message, rdata_offset + 2)
                answer.records.append(f"{preference} {host}")
        elif rtype == TYPE_NS:
            name, _ = _read_name(message, rdata_offset)
            answer.records.append(name)
        elif rtype == TYPE_PTR:
            name, _ = _read_name(message, rdata_offset)
            answer.records.append(name)
        elif rtype == TYPE_SOA:
            name, _ = _read_name(message, rdata_offset)
            answer.records.append(name)

    # ---------------------------------------------------------------- helpers
    def txt(self, name: str) -> List[str]:
        return list(self.query(name, TYPE_TXT).records)

    def a(self, name: str) -> List[str]:
        return list(self.query(name, TYPE_A).records)

    def aaaa(self, name: str) -> List[str]:
        return list(self.query(name, TYPE_AAAA).records)

    def mx(self, name: str) -> List[Tuple[int, str]]:
        out: List[Tuple[int, str]] = []
        for record in self.query(name, TYPE_MX).records:
            preference, _, host = record.partition(" ")
            try:
                out.append((int(preference), host.rstrip(".")))
            except ValueError:
                continue
        return sorted(out)

    def ptr(self, ip: str) -> List[str]:
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return []
        if address.version == 4:
            reversed_name = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
        else:
            nibbles = address.exploded.replace(":", "")
            reversed_name = ".".join(reversed(nibbles)) + ".ip6.arpa"
        return [name.rstrip(".") for name in self.query(reversed_name, TYPE_PTR).records]

    def addresses(self, name: str) -> List[str]:
        out = self.a(name)
        out.extend(self.aaaa(name))
        return out

    def exists(self, name: str) -> bool:
        return bool(self.addresses(name))
