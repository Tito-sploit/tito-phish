"""Sign a message with openssl so the verifier has something real to check."""

from __future__ import annotations

import base64
import hashlib
import os
import subprocess

from titophish.dkim import canonicalize_body, canonicalize_header


def generate_key(directory):
    key_path = os.path.join(directory, "dkim-test-key.pem")
    subprocess.run(
        ["openssl", "genrsa", "-out", key_path, "2048"],
        check=True, capture_output=True,
    )
    der = subprocess.run(
        ["openssl", "rsa", "-in", key_path, "-pubout", "-outform", "DER"],
        check=True, capture_output=True,
    ).stdout
    return key_path, base64.b64encode(der).decode()


def sign(headers, body, key_path, domain="example.com", selector="sel",
         signed=("from", "subject", "date"), canon="simple/simple"):
    header_mode, body_mode = canon.split("/")
    body_hash = base64.b64encode(hashlib.sha256(canonicalize_body(body, body_mode)).digest()).decode()
    signature_value = (
        f"v=1; a=rsa-sha256; c={canon}; d={domain}; s={selector}; "
        f"h={' : '.join(signed)}; bh={body_hash}; b="
    )
    data = bytearray()
    for name, value in headers:
        if name.lower() in signed:
            data.extend(canonicalize_header(name.encode(), (" " + value).encode(), header_mode))
    # the header is written as "DKIM-Signature: <value>", so the value carries a leading space
    data.extend(canonicalize_header(b"DKIM-Signature", (" " + signature_value).encode(), header_mode).rstrip(b"\r\n"))
    signature = subprocess.run(
        ["openssl", "dgst", "-sha256", "-sign", key_path],
        input=bytes(data), check=True, capture_output=True,
    ).stdout
    return signature_value + base64.b64encode(signature).decode()


def build_message(headers, signature, body, signature_first=True):
    lines = []
    sig_line = ("DKIM-Signature: " + signature + "\r\n").encode()
    for name, value in headers:
        lines.append(f"{name}: {value}\r\n".encode())
    payload = b"".join(lines) + b"\r\n" + body
    if signature_first:
        payload = sig_line + payload
    else:
        payload = payload + sig_line
    return payload
