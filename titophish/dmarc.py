"""DMARC policy retrieval, alignment and interpretation."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .dnsq import Resolver

# A compact list of multi-label public suffixes. It is not the full Public
# Suffix List, but it covers the domains that turn up in real mail, so
# "mail.example.co.uk" resolves to an organisational domain of "example.co.uk".
MULTI_LABEL_SUFFIXES = {
    "co.uk", "org.uk", "me.uk", "ac.uk", "gov.uk", "net.uk", "sch.uk", "ltd.uk", "plc.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "id.au", "asn.au",
    "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz",
    "co.jp", "ne.jp", "or.jp", "go.jp", "ac.jp", "ad.jp",
    "co.za", "org.za", "net.za", "gov.za", "ac.za",
    "com.br", "net.br", "org.br", "gov.br", "edu.br",
    "com.mx", "org.mx", "gob.mx", "com.ar", "com.co", "com.pe", "com.ve",
    "com.eg", "gov.eg", "edu.eg", "org.eg", "net.eg", "com.sa", "gov.sa", "com.ae", "ac.ae", "gov.ae",
    "com.tr", "gov.tr", "edu.tr", "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
    "com.sg", "edu.sg", "gov.sg", "com.hk", "edu.hk", "gov.hk", "com.tw", "edu.tw",
    "co.in", "net.in", "org.in", "gov.in", "ac.in", "co.il", "org.il", "ac.il", "gov.il",
    "co.ke", "com.ng", "org.ng", "gov.ng", "co.id", "com.my", "com.ph", "com.vn", "com.pk",
    "com.bd", "co.th", "com.ua", "com.pl", "co.kr", "or.kr", "ac.kr", "go.kr",
    "com.do", "com.gt", "com.sv", "com.hn", "com.ni", "com.pa", "com.cr", "com.uy", "com.py",
    # private suffixes that appear in mail from hosted platforms
    "github.io", "herokuapp.com", "azurewebsites.net", "cloudfront.net",
    "appspot.com", "firebaseapp.com", "web.app", "netlify.app", "vercel.app",
    "pages.dev", "workers.dev", "s3.amazonaws.com", "blogspot.com", "wixsite.com",
}

POLICIES = ("none", "quarantine", "reject")


@dataclass
class DMARCPolicy:
    domain: str
    record: Optional[str] = None
    found_at: Optional[str] = None
    tags: Dict[str, str] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)

    @property
    def exists(self) -> bool:
        return bool(self.record)

    @property
    def policy(self) -> str:
        return self.tags.get("p", "none").lower()

    @property
    def subdomain_policy(self) -> str:
        return self.tags.get("sp", self.policy).lower()

    @property
    def percent(self) -> int:
        raw = self.tags.get("pct", "100")
        try:
            return max(0, min(100, int(raw)))
        except ValueError:
            return 100

    @property
    def adkim(self) -> str:
        return "strict" if self.tags.get("adkim", "r").lower() == "s" else "relaxed"

    @property
    def aspf(self) -> str:
        return "strict" if self.tags.get("aspf", "r").lower() == "s" else "relaxed"

    @property
    def rua(self) -> List[str]:
        return _addresses(self.tags.get("rua", ""))

    @property
    def ruf(self) -> List[str]:
        return _addresses(self.tags.get("ruf", ""))

    def inherited(self) -> bool:
        return bool(self.found_at and self.found_at != self.domain)


def _addresses(value: str) -> List[str]:
    out = []
    for part in value.split(","):
        part = part.strip()
        if not part:
            continue
        if part.lower().startswith("mailto:"):
            part = part[7:]
        out.append(part.split("!")[0])
    return out


def organizational_domain(domain: str) -> str:
    labels = [label for label in domain.lower().strip(".").split(".") if label]
    if len(labels) <= 2:
        return ".".join(labels)
    suffix_two = ".".join(labels[-2:])
    if suffix_two in MULTI_LABEL_SUFFIXES:
        return ".".join(labels[-3:])
    return suffix_two


def fetch_policy(domain: str, resolver: Resolver) -> DMARCPolicy:
    domain = domain.lower().strip(".")
    policy = DMARCPolicy(domain=domain)
    answer = resolver.query(f"_dmarc.{domain}", 16)
    if answer.error:
        policy.errors.append(f"DNS lookup for _dmarc.{domain} failed: {answer.error}")
        return policy
    records = [txt for txt in answer.records if txt.lower().startswith("v=dmarc1")]
    if records:
        return _parse(records, domain, f"_dmarc.{domain}")

    org = organizational_domain(domain)
    if org != domain:
        org_answer = resolver.query(f"_dmarc.{org}", 16)
        org_records = [txt for txt in org_answer.records if txt.lower().startswith("v=dmarc1")]
        if org_records:
            inherited = _parse(org_records, domain, f"_dmarc.{org}")
            inherited.errors.append(
                f"no record at _dmarc.{domain}; the policy is inherited from {org}"
            )
            return inherited
    policy.errors.append(f"no DMARC record at _dmarc.{domain}")
    return policy


def _parse(records: List[str], domain: str, found_at: str) -> DMARCPolicy:
    policy = DMARCPolicy(domain=domain, found_at=found_at)
    if len(records) > 1:
        policy.errors.append(f"{found_at} publishes {len(records)} DMARC records; exactly one is required")
        return policy
    policy.record = records[0]
    for part in records[0].split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        key, _, value = part.partition("=")
        policy.tags[key.strip().lower()] = value.strip()
    if policy.tags.get("v", "").lower() != "dmarc1":
        policy.errors.append("record does not start with v=DMARC1")
    if policy.policy not in POLICIES:
        policy.errors.append(f"p={policy.policy} is not a valid policy")
    if policy.tags.get("sp") and policy.subdomain_policy not in POLICIES:
        policy.errors.append(f"sp={policy.subdomain_policy} is not a valid policy")
    if policy.policy == "none" and "rua" not in policy.tags:
        policy.errors.append("p=none without rua: reports are not being collected")
    return policy


def aligned(auth_domain: Optional[str], from_domain: str, mode: str) -> bool:
    """DMARC alignment: same domain, or same organisational domain when relaxed."""
    if not auth_domain:
        return False
    auth_domain = auth_domain.lower().strip(".")
    from_domain = from_domain.lower().strip(".")
    if auth_domain == from_domain:
        return True
    if mode == "strict":
        return False
    return organizational_domain(auth_domain) == organizational_domain(from_domain)
