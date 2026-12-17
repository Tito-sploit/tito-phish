"""Link extraction and the checks that separate a real link from a lure."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import List, Optional, Sequence
from urllib.parse import parse_qs, unquote, urlsplit

from .dmarc import organizational_domain

URL_RE = re.compile(r"(?i)\b(?:https?|ftp)://[^\s<>\"'\]\[}{]+")
BARE_DOMAIN_RE = re.compile(r"(?i)\b((?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24}))\b")

SHORTENERS = {
    "bit.ly", "bitly.com", "t.co", "tinyurl.com", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "s.id",
    "tiny.cc", "lnkd.in", "trib.al", "v.gd", "shorte.st", "adf.ly", "bl.ink",
}

SUSPICIOUS_TLDS = {
    "zip", "mov", "top", "xyz", "click", "link", "country", "kim", "work",
    "party", "gq", "ml", "cf", "tk", "ga", "rest", "fit", "cam", "surf",
    "quest", "buzz", "monster", "sbs", "cyou", "icu", "wang", "loan",
}

CREDENTIAL_WORDS = (
    "login", "signin", "sign-in", "verify", "verification", "secure", "account",
    "update", "confirm", "password", "unlock", "billing", "invoice", "portal",
    "webscr", "auth", "session", "recovery", "reactivate", "suspend",
)

REDIRECT_PARAMS = ("url", "redirect", "redirect_uri", "target", "dest", "destination", "continue", "next", "r", "u")

HOMOGLYPHS = {"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s", "@": "a"}


@dataclass
class Link:
    url: str
    display: str = ""
    anchor_text: str = ""
    scheme: str = ""
    host: str = ""
    unicode_host: str = ""
    path: str = ""
    source: str = "body"
    flags: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)

    @property
    def risky(self) -> bool:
        return bool(self.flags)


class _LinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: List[tuple] = []
        self.images: List[str] = []
        self.forms: List[str] = []
        self._current: Optional[str] = None
        self._text: List[str] = []

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if tag == "a" and attributes.get("href"):
            self._current = attributes["href"]
            self._text = []
        elif tag == "img" and attributes.get("src"):
            self.images.append(attributes["src"])
        elif tag == "form" and attributes.get("action"):
            self.forms.append(attributes["action"])

    def handle_data(self, data):
        if self._current is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._current is not None:
            self.links.append((self._current, "".join(self._text).strip()))
            self._current = None
            self._text = []


def extract_links(text_body: str, html_body: str) -> tuple:
    links: List[Link] = []
    for match in URL_RE.finditer(text_body or ""):
        links.append(Link(url=match.group(0).rstrip(".,;:!?)\"'")))
    parser = _LinkParser()
    if html_body:
        try:
            parser.feed(html_body)
        except Exception:
            pass
    for href, text in parser.links:
        href = href.strip()
        if href.lower().startswith(("http://", "https://", "//")):
            if href.startswith("//"):
                href = "https:" + href
            links.append(Link(url=href, anchor_text=text))
        elif href and not href.lower().startswith(("mailto:", "tel:", "#", "javascript:")):
            links.append(Link(url=href, anchor_text=text, source="html"))
    for match in URL_RE.finditer(html_body or ""):
        candidate = match.group(0).rstrip(".,;:!?)\"'")
        if not any(link.url == candidate for link in links):
            links.append(Link(url=candidate, source="html"))
    images = list(parser.images)
    forms = list(parser.forms)
    unique: List[Link] = []
    seen = set()
    for link in links:
        key = link.url
        if key in seen:
            continue
        seen.add(key)
        unique.append(link)
    return unique, images, forms


def describe(link: Link, from_domain: str = "") -> Link:
    try:
        parts = urlsplit(link.url if "://" in link.url else "http://" + link.url)
    except ValueError:
        link.flags.append("unparsable")
        return link
    link.scheme = parts.scheme.lower()
    link.host = (parts.hostname or "").lower()
    link.path = parts.path or ""
    if parts.username:
        link.flags.append("userinfo")
        link.notes.append("the URL hides a username before the host")
    if link.scheme == "http":
        link.flags.append("no-tls")
    if not link.host:
        link.flags.append("unparsable")
        return link

    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", link.host):
        link.flags.append("ip-literal")
        link.notes.append("the link points at a bare IP address instead of a name")
    elif ":" in link.host and re.fullmatch(r"[0-9a-f:]+", link.host):
        link.flags.append("ip-literal")
        link.notes.append("the link points at a bare IPv6 address")

    link.unicode_host = _to_unicode(link.host)
    if "xn--" in link.host:
        link.flags.append("punycode")
        link.notes.append(f"the host is punycode and reads as {link.unicode_host}")
    if _mixed_scripts(link.unicode_host):
        link.flags.append("mixed-script")
        link.notes.append("the host mixes alphabets, which is how lookalike domains are built")

    if link.host in SHORTENERS:
        link.flags.append("shortener")
        link.notes.append("a link shortener hides the real destination")

    tld = link.host.rsplit(".", 1)[-1]
    if tld in SUSPICIOUS_TLDS:
        link.flags.append("suspicious-tld")
        link.notes.append(f".{tld} is a top level domain with a high abuse rate")

    if from_domain and _lookalike(link.host, from_domain):
        link.flags.append("lookalike")
        link.notes.append(f"the host imitates {from_domain} without being it")
    elif from_domain and _label_imitates(link.host, from_domain):
        link.flags.append("lookalike-label")
        link.notes.append(f"a label in the host copies the name {organizational_domain(from_domain)}")

    path_and_query = unquote(link.path + ("?" + parts.query if parts.query else "")).lower()
    if any(word in path_and_query for word in CREDENTIAL_WORDS) and not _same_site(link.host, from_domain):
        link.flags.append("credential-path")
        link.notes.append("a login style path on a domain unrelated to the sender")

    query = parse_qs(parts.query)
    if any(key.lower() in REDIRECT_PARAMS for key in query):
        nested = [value for key, values in query.items() if key.lower() in REDIRECT_PARAMS for value in values]
        if any(URL_RE.search(unquote(value)) for value in nested):
            link.flags.append("open-redirect")
            link.notes.append("the URL carries another URL in its parameters")

    if len(link.url) > 200:
        link.flags.append("long-url")
    if link.host.count(".") >= 4:
        link.flags.append("deep-subdomain")
        link.notes.append("many subdomains, often used to bury the real domain")
    if link.anchor_text and URL_RE.search(link.anchor_text):
        anchor_host = _host_of(link.anchor_text)
        if anchor_host and anchor_host != link.host:
            link.flags.append("text-mismatch")
            link.notes.append(f"the visible text shows {anchor_host} but the link goes to {link.host}")
    return link


def _host_of(url: str) -> str:
    match = URL_RE.search(url)
    if not match:
        return ""
    try:
        return (urlsplit(match.group(0)).hostname or "").lower()
    except ValueError:
        return ""


def _to_unicode(host: str) -> str:
    try:
        return host.encode("ascii").decode("idna")
    except (UnicodeError, UnicodeDecodeError):
        return host


def _script_of(char: str) -> str:
    try:
        name = unicodedata.name(char)
    except ValueError:
        return "unknown"
    for script in ("CYRILLIC", "GREEK", "LATIN", "HEBREW", "ARABIC", "CHEROKEE"):
        if script in name:
            return script
    return "other"


def _mixed_scripts(host: str) -> bool:
    scripts = {_script_of(char) for char in host if char.isalpha()}
    scripts.discard("unknown")
    scripts.discard("other")
    return len(scripts) > 1 and "LATIN" in scripts


def _fold(value: str) -> str:
    value = value.lower()
    for glyph, letter in HOMOGLYPHS.items():
        value = value.replace(glyph, letter)
    return value.replace("rn", "m").replace("vv", "w").replace("cl", "d")


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    previous = list(range(len(b) + 1))
    for i, char_a in enumerate(a, start=1):
        current = [i]
        for j, char_b in enumerate(b, start=1):
            current.append(min(
                previous[j] + 1,
                current[j - 1] + 1,
                previous[j - 1] + (char_a != char_b),
            ))
        previous = current
    return previous[-1]


def _lookalike(host: str, from_domain: str) -> bool:
    if not host or not from_domain:
        return False
    if host == from_domain or host.endswith("." + from_domain):
        return False
    target = organizational_domain(from_domain)
    candidate = organizational_domain(host)
    if candidate == target:
        return False
    folded_target = _fold(target.split(".")[0])
    folded_candidate = _fold(candidate.split(".")[0])
    if folded_target == folded_candidate:
        return True
    distance = _levenshtein(folded_target, folded_candidate)
    if distance == 0:
        return True
    if len(folded_target) >= 6 and distance <= 2:
        return True
    return False


def _label_imitates(host: str, from_domain: str) -> bool:
    if not host or not from_domain:
        return False
    if host == from_domain or host.endswith("." + from_domain):
        return False
    target = _fold(organizational_domain(from_domain).split(".")[0])
    if len(target) < 5:
        return False
    for label in host.split("."):
        folded = _fold(label)
        if folded == target:
            return True
        if target in folded and folded != target:
            return True
    return False


def _same_site(host: str, domain: str) -> bool:
    if not host or not domain:
        return False
    return host == domain or host.endswith("." + domain) or organizational_domain(host) == organizational_domain(domain)
