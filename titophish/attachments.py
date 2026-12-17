"""Attachment inventory and the file types that carry the most risk."""

from __future__ import annotations

import email
import hashlib
import re
from dataclasses import dataclass, field
from typing import List, Optional

EXECUTABLE = {
    "exe", "scr", "com", "pif", "bat", "cmd", "msi", "msp", "cpl", "hta",
    "vbs", "vbe", "js", "jse", "wsf", "wsh", "ps1", "psm1", "jar", "reg",
    "apk", "app", "dmg", "pkg", "deb", "rpm", "run", "sh", "py", "pl",
}
MACRO = {"docm", "xlsm", "pptm", "dotm", "xlam", "xltm", "potm", "ppam", "sldm"}
ARCHIVE = {"zip", "rar", "7z", "tar", "gz", "tgz", "bz2", "xz", "cab", "iso", "img", "vhd", "vhdx", "ace", "arj"}
DOCUMENT = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "rtf", "txt", "csv"}
WEB = {"html", "htm", "xhtml", "mht", "mhtml", "svg"}
SHORTCUT = {"lnk", "url", "scf", "inf", "job"}

MIME_BY_EXT = {
    "pdf": "application/pdf",
    "zip": "application/zip",
    "doc": "application/msword",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "xls": "application/vnd.ms-excel",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "png": "image/png",
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
    "gif": "image/gif",
    "txt": "text/plain",
    "html": "text/html",
    "htm": "text/html",
}


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int
    sha256: str
    extensions: List[str] = field(default_factory=list)
    flags: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)

    @property
    def risky(self) -> bool:
        return bool(self.flags)


def _decode_filename(value: Optional[str]) -> str:
    if not value:
        return ""
    try:
        parts = email.header.decode_header(value)
    except Exception:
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
    return "".join(out).strip()


def _extensions(filename: str) -> List[str]:
    parts = filename.lower().split(".")
    return [part for part in parts[1:] if re.fullmatch(r"[a-z0-9]{1,8}", part)]


def inventory(message: email.message.Message) -> List[Attachment]:
    found: List[Attachment] = []
    for part in message.walk():
        if part.get_content_maintype() == "multipart":
            continue
        filename = _decode_filename(part.get_filename())
        disposition = (part.get("Content-Disposition") or "").lower()
        if not filename and "attachment" not in disposition:
            continue
        try:
            payload = part.get_payload(decode=True) or b""
        except Exception:
            payload = b""
        content_type = part.get_content_type()
        attachment = Attachment(
            filename=filename or "(unnamed attachment)",
            content_type=content_type,
            size=len(payload),
            sha256=hashlib.sha256(payload).hexdigest(),
            extensions=_extensions(filename),
        )
        _classify(attachment, payload)
        found.append(attachment)
    return found


def _classify(attachment: Attachment, payload: bytes) -> None:
    extensions = attachment.extensions
    final = extensions[-1] if extensions else ""
    if len(extensions) >= 2 and extensions[-1] in EXECUTABLE | SHORTCUT:
        attachment.flags.append("double-extension")
        attachment.notes.append(
            f"the name ends in .{extensions[-2]}.{final} so it reads as a document but opens as {final}"
        )
    if final in EXECUTABLE:
        attachment.flags.append("executable")
        attachment.notes.append(f".{final} is an executable or script type")
    if final in MACRO:
        attachment.flags.append("macro")
        attachment.notes.append(f".{final} can run macros when opened")
    if final in ARCHIVE:
        attachment.flags.append("archive")
        attachment.notes.append(f".{final} can carry other files past mail filters")
    if final in WEB:
        attachment.flags.append("web-page")
        attachment.notes.append("an HTML attachment can host a credential form offline")
    if final in SHORTCUT:
        attachment.flags.append("shortcut")
        attachment.notes.append(f".{final} points somewhere else and can carry arguments")
    if final in DOCUMENT and final in ("doc", "xls", "ppt"):
        attachment.flags.append("legacy-office")
    expected = MIME_BY_EXT.get(final)
    if expected and attachment.content_type not in (expected, "application/octet-stream") and not attachment.content_type.startswith("text/"):
        attachment.flags.append("mime-mismatch")
        attachment.notes.append(
            f"declared as {attachment.content_type} but the name says .{final}"
        )
    if final in ARCHIVE and payload[:4] == b"PK\x03\x04" and len(payload) > 8:
        flag = int.from_bytes(payload[6:8], "little")
        if flag & 0x1:
            attachment.flags.append("encrypted-archive")
            attachment.notes.append("the archive is password protected, which hides its contents from scanners")
    if payload[:2] == b"MZ":
        attachment.flags.append("pe-binary")
        attachment.notes.append("the file starts with a Windows executable header")
    if payload[:4] == b"%PDF":
        attachment.flags.append("pdf")
    if len(payload) == 0:
        attachment.flags.append("empty")
