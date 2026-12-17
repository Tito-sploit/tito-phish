"""DKIM signature verification, implemented from RFC 6376.

The signature is checked properly: the body hash is recomputed from the
canonicalised body, the signed headers are rebuilt in the order the signer
listed them, and the RSA signature is verified against the public key the
domain publishes. That makes the result evidence, not a guess from a header
that says "dkim=pass".
"""

from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

from .dnsq import Resolver

DIGEST_INFO = {
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
    "sha1": bytes.fromhex("3021300906052b0e03021a05000414"),
}

SUPPORTED_HASHES = tuple(DIGEST_INFO)


@dataclass
class DKIMResult:
    domain: str = ""
    selector: str = ""
    identity: str = ""
    algorithm: str = ""
    result: str = "none"       # pass, fail, permerror, temperror, none
    reason: str = ""
    body_hash_ok: Optional[bool] = None
    signature_ok: Optional[bool] = None
    key_bits: Optional[int] = None
    key_flags: str = ""
    signed_headers: List[str] = field(default_factory=list)
    timestamp: Optional[int] = None
    expires: Optional[int] = None
    normalized_line_endings: bool = False
    notes: List[str] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return self.result == "pass"


# --------------------------------------------------------------------- parsing
def split_message(data: bytes) -> Tuple[List[Tuple[bytes, bytes]], bytes]:
    """Split a raw message into ordered header fields and the body."""
    if b"\r\n\r\n" in data:
        head, _, body = data.partition(b"\r\n\r\n")
        separator = b"\r\n"
    elif b"\n\n" in data:
        head, _, body = data.partition(b"\n\n")
        separator = b"\n"
    else:
        head, body, separator = data, b"", b"\r\n"

    fields: List[Tuple[bytes, bytes]] = []
    current_name: Optional[bytes] = None
    current_value = bytearray()
    for line in head.split(separator):
        if line[:1] in (b" ", b"\t"):
            if current_name is not None:
                current_value.extend(separator)
                current_value.extend(line)
            continue
        if current_name is not None:
            fields.append((current_name, bytes(current_value)))
        if b":" in line:
            name, _, value = line.partition(b":")
            current_name = name
            current_value = bytearray(value)
        else:
            current_name = None
            current_value = bytearray()
    if current_name is not None:
        fields.append((current_name, bytes(current_value)))
    return fields, body


def parse_tags(value: bytes) -> Dict[str, str]:
    text = value.decode("latin-1")
    tags: Dict[str, str] = {}
    for part in text.split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        key, _, raw = part.partition("=")
        tags[key.strip().lower()] = re.sub(r"\s+", "", raw)
    return tags


# -------------------------------------------------------------- canonicalising
def canonicalize_header(name: bytes, value: bytes, mode: str) -> bytes:
    if mode == "relaxed":
        clean_name = name.strip().lower()
        unfolded = re.sub(rb"\r?\n", b"", value)
        collapsed = re.sub(rb"[ \t]+", b" ", unfolded)
        return clean_name + b":" + collapsed.strip(b" \t") + b"\r\n"
    return name + b":" + value + b"\r\n"


def canonicalize_body(body: bytes, mode: str) -> bytes:
    if mode == "relaxed":
        text = body.replace(b"\r\n", b"\n")
        lines = text.split(b"\n")
        cleaned = []
        for line in lines:
            line = re.sub(rb"[ \t]+", b" ", line).rstrip(b" ")
            cleaned.append(line)
        text = b"\n".join(cleaned)
        while text.endswith(b"\n\n"):
            text = text[:-1]
        if text == b"" or text == b"\n":
            return b""
        if not text.endswith(b"\n"):
            text += b"\n"
        return text.replace(b"\n", b"\r\n")
    # simple
    text = body
    while text.endswith(b"\r\n\r\n"):
        text = text[:-2]
    if text == b"":
        return b"\r\n"
    if not text.endswith(b"\r\n"):
        text += b"\r\n"
    return text


# --------------------------------------------------------------------- key parse
def _read_tlv(data: bytes, offset: int) -> Tuple[int, bytes, int]:
    tag = data[offset]
    length = data[offset + 1]
    offset += 2
    if length & 0x80:
        count = length & 0x7F
        length = int.from_bytes(data[offset:offset + count], "big")
        offset += count
    return tag, data[offset:offset + length], offset + length


def parse_rsa_public_key(der: bytes) -> Tuple[int, int]:
    """Return (modulus, exponent) from a DER SubjectPublicKeyInfo."""
    tag, spki, _ = _read_tlv(der, 0)
    if tag != 0x30:
        raise ValueError("public key is not a DER sequence")
    tag, _algorithm, offset = _read_tlv(spki, 0)
    if tag != 0x30:
        raise ValueError("missing algorithm identifier")
    tag, bit_string, _ = _read_tlv(spki, offset)
    if tag != 0x03 or not bit_string:
        raise ValueError("missing public key bit string")
    key = bit_string[1:]  # drop the unused-bits byte
    tag, rsa_key, _ = _read_tlv(key, 0)
    if tag != 0x30:
        raise ValueError("RSA key is not a DER sequence")
    tag, modulus, offset = _read_tlv(rsa_key, 0)
    if tag != 0x02:
        raise ValueError("modulus is not an integer")
    tag, exponent, _ = _read_tlv(rsa_key, offset)
    if tag != 0x02:
        raise ValueError("exponent is not an integer")
    return int.from_bytes(modulus, "big"), int.from_bytes(exponent, "big")


def _pkcs1_digest_info(hash_name: str, digest: bytes) -> bytes:
    return DIGEST_INFO[hash_name] + digest


# ------------------------------------------------------------------- verification
def verify_all(raw: bytes, resolver: Resolver) -> List[DKIMResult]:
    variants = [(raw, False)]
    if b"\r\n" not in raw and b"\n" in raw:
        variants.append((raw.replace(b"\n", b"\r\n"), True))
    results: List[DKIMResult] = []
    for data, normalized in variants:
        results = _verify_variant(data, resolver, normalized)
        if any(result.passed for result in results):
            return results
    return results


def _verify_variant(raw: bytes, resolver: Resolver, normalized: bool) -> List[DKIMResult]:
    fields, body = split_message(raw)
    signatures = [(name, value) for name, value in fields if name.strip().lower() == b"dkim-signature"]
    if not signatures:
        return [DKIMResult(result="none", reason="no DKIM-Signature header")]
    results = []
    for name, value in signatures:
        results.append(_verify_one(fields, body, value, resolver, normalized))
    return results


def _verify_one(
    fields: Sequence[Tuple[bytes, bytes]],
    body: bytes,
    signature_value: bytes,
    resolver: Resolver,
    normalized: bool,
) -> DKIMResult:
    tags = parse_tags(signature_value)
    result = DKIMResult(
        domain=tags.get("d", ""),
        selector=tags.get("s", ""),
        identity=tags.get("i", ""),
        algorithm=tags.get("a", ""),
        normalized_line_endings=normalized,
        signed_headers=[part.strip() for part in tags.get("h", "").split(":") if part.strip()],
    )
    for key, attr in (("t", "timestamp"), ("x", "expires")):
        if tags.get(key, "").isdigit():
            setattr(result, attr, int(tags[key]))

    if tags.get("v") != "1":
        result.result, result.reason = "permerror", "DKIM-Signature version is not 1"
        return result
    for required in ("a", "b", "bh", "d", "h", "s"):
        if required not in tags:
            result.result, result.reason = "permerror", f"DKIM-Signature is missing the {required}= tag"
            return result

    algorithm = tags["a"].lower()
    if "-" not in algorithm:
        result.result, result.reason = "permerror", f"unsupported algorithm {algorithm}"
        return result
    key_type, hash_name = algorithm.split("-", 1)
    if hash_name not in SUPPORTED_HASHES:
        result.result = "permerror"
        result.reason = f"unsupported hash {hash_name}"
        return result
    if key_type != "rsa":
        result.result = "permerror"
        result.reason = f"{key_type} signatures are not verifiable by this tool; only rsa-sha256 and rsa-sha1 are"
        return result

    canonical = tags.get("c", "simple/simple").lower()
    header_mode, _, body_mode = canonical.partition("/")
    header_mode = header_mode or "simple"
    body_mode = body_mode or "simple"
    if header_mode not in ("simple", "relaxed") or body_mode not in ("simple", "relaxed"):
        result.result, result.reason = "permerror", f"unsupported canonicalisation {canonical}"
        return result

    # Body hash
    canonical_body = canonicalize_body(body, body_mode)
    length_tag = tags.get("l", "")
    if length_tag.isdigit():
        limit = int(length_tag)
        if limit > len(canonical_body):
            result.result = "fail"
            result.reason = f"l={limit} is longer than the body"
            return result
        canonical_body = canonical_body[:limit]
    computed_body_hash = base64.b64encode(hashlib.new(hash_name, canonical_body).digest()).decode()
    result.body_hash_ok = computed_body_hash == tags.get("bh", "")
    if not result.body_hash_ok:
        result.result = "fail"
        result.reason = "body hash mismatch: the message body was changed after signing"
        return result

    # Signed headers, taken from the bottom up when a name repeats
    index_by_name: Dict[bytes, List[int]] = {}
    for position, (field_name, _value) in enumerate(fields):
        index_by_name.setdefault(field_name.strip().lower(), []).append(position)
    used: Dict[bytes, int] = {}
    header_input = bytearray()
    missing: List[str] = []
    for header_name in result.signed_headers:
        raw_name = header_name.encode("latin-1").lower()
        positions = index_by_name.get(raw_name, [])
        position_index = used.get(raw_name, 0)
        if position_index >= len(positions):
            missing.append(header_name)
            continue
        used[raw_name] = position_index + 1
        actual_position = positions[len(positions) - 1 - position_index]
        field_name, field_value = fields[actual_position]
        header_input.extend(canonicalize_header(field_name, field_value, header_mode))
    if missing:
        result.result = "fail"
        result.reason = "signed header missing from the message: " + ", ".join(missing)
        return result

    # The DKIM-Signature header itself, with the b= value removed
    stripped = _strip_b_tag(signature_value)
    signature_header = canonicalize_header(b"DKIM-Signature", stripped, header_mode).rstrip(b"\r\n")
    header_input.extend(signature_header)
    digest = hashlib.new(hash_name, bytes(header_input)).digest()

    # Public key
    if not result.domain or not result.selector:
        result.result, result.reason = "permerror", "signature has no domain or selector"
        return result
    key_name = f"{result.selector}._domainkey.{result.domain}"
    answer = resolver.query(key_name, 16)
    if answer.error:
        result.result, result.reason = "temperror", f"key lookup for {key_name} failed: {answer.error}"
        return result
    records = [txt for txt in answer.records if "p=" in txt or "k=" in txt]
    if not records:
        result.result = "permerror"
        result.reason = f"no public key at {key_name}"
        return result
    key_tags = parse_tags(records[0].encode("latin-1"))
    result.key_flags = key_tags.get("t", "")
    if key_tags.get("k", "rsa").lower() != "rsa":
        result.result, result.reason = "permerror", f"unsupported key type {key_tags.get('k')}"
        return result
    if not key_tags.get("p"):
        result.result = "permerror"
        result.reason = f"the key at {key_name} is revoked (empty p=)"
        return result
    allowed_hashes = [item.strip() for item in key_tags.get("h", "").split(":") if item.strip()]
    if allowed_hashes and hash_name not in allowed_hashes:
        result.result = "permerror"
        result.reason = f"the key at {key_name} does not allow {hash_name}"
        return result
    try:
        modulus, exponent = parse_rsa_public_key(base64.b64decode(key_tags["p"]))
    except (ValueError, IndexError) as exc:
        result.result, result.reason = "permerror", f"cannot parse the key at {key_name}: {exc}"
        return result
    result.key_bits = modulus.bit_length()

    try:
        signature_bytes = base64.b64decode(tags["b"])
    except (ValueError, IndexError):
        result.result, result.reason = "permerror", "b= is not valid base64"
        return result
    if len(signature_bytes) > (modulus.bit_length() + 7) // 8:
        result.result = "fail"
        result.reason = "signature is longer than the key"
        return result
    signature_int = int.from_bytes(signature_bytes, "big")
    key_length = (modulus.bit_length() + 7) // 8
    recovered = pow(signature_int, exponent, modulus).to_bytes(key_length, "big")
    expected = b"\x00\x01" + b"\xff" * (key_length - 3 - len(_pkcs1_digest_info(hash_name, digest))) + b"\x00" + _pkcs1_digest_info(hash_name, digest)
    result.signature_ok = recovered == expected
    if not result.signature_ok:
        result.result = "fail"
        result.reason = "signature does not verify against the published key"
        return result

    if result.identity:
        identity_domain = result.identity.rsplit("@", 1)[-1].lower()
        if identity_domain and not (identity_domain == result.domain.lower() or identity_domain.endswith("." + result.domain.lower())):
            result.result = "fail"
            result.reason = f"i={result.identity} is outside d={result.domain}"
            return result
    if "s" in result.key_flags and result.identity:
        identity_domain = result.identity.rsplit("@", 1)[-1].lower()
        if identity_domain != result.domain.lower():
            result.result = "fail"
            result.reason = "key requires the i= domain to equal d="
            return result

    result.result = "pass"
    result.reason = f"signature verifies against {key_name}"
    return result


def _strip_b_tag(value: bytes) -> bytes:
    """Remove the b= value and its whitespace, leaving the tag empty."""
    text = value.decode("latin-1")
    match = re.search(r"(?<![A-Za-z0-9_\-])b\s*=", text)
    if not match:
        return value
    start = match.end()
    end = len(text)
    semicolon = text.find(";", start)
    if semicolon != -1:
        end = semicolon
    stripped = text[:start] + text[end:]
    return stripped.encode("latin-1")
