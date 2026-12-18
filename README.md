# Tito Phish

[![tests](https://github.com/Tito-sploit/tito-phish/actions/workflows/tests.yml/badge.svg)](https://github.com/Tito-sploit/tito-phish/actions/workflows/tests.yml)

Analyse a suspicious email properly. Point it at an `.eml` file and it verifies SPF, DKIM and DMARC against live DNS, rebuilds the delivery path from the `Received` headers, lists every link with the tricks that make it a lure, inventories the attachments, and scores the message with a reason for every point.

Written for the work that follows a "is this email real?" question: business email compromise reports, phishing samples a client forwards, and checks on your own domain's mail setup. Python standard library only, no API keys, no third-party packages.

## What it actually does

- **SPF**: fetches the record, parses it, and evaluates the sender IP against every mechanism: `ip4`, `ip6`, `a`, `mx`, `ptr`, `exists`, `include`, `redirect`, with the RFC 7208 limit of 10 DNS lookups and the void lookup rules.
- **DKIM**: verifies the signature for real. It rebuilds the signed header set in the order the signer listed it, recomputes the body hash, fetches the public key from `<selector>._domainkey.<domain>` and checks the RSA signature with `pow(signature, exponent, modulus)`. A wrong key, a changed body or a changed header all fail, and the report says which.
- **DMARC**: fetches the policy, applies organisational domain inheritance, reads `adkim`/`aspf`/`pct`/`sp`, and decides pass or fail by alignment: an SPF or DKIM pass only counts when the authenticated domain lines up with the `From` domain.
- **What the receiver already decided**: parses `Authentication-Results` and `Received-SPF` so you can compare the recorded verdict with the record published today.
- **Headers**: `From` versus `Return-Path` versus `Reply-To`, display names that carry another domain, `Message-ID` domain, duplicate `From`, `Date` anomalies, and a `Received` chain that runs backwards.
- **Links**: lookalike and homograph domains, punycode, mixed alphabets, bare IPs, URL shorteners, credentials in the URL, open redirects, anchor text that shows one domain while linking to another.
- **Attachments**: double extensions, executables, macro documents, HTML attachments, shortcuts, encrypted archives, and declared type versus real content.

The tool reads the message only. It never opens a link, never loads a remote image, never contacts the sender. DNS lookups are the only network traffic.

## Install

Python 3.8 or newer.

```sh
git clone https://github.com/Tito-sploit/tito-phish.git
cd tito-phish
python3 -m titophish --help
```

Or install the command:

```sh
pip install .
tito-phish suspicious.eml
```

## Use

```sh
python3 -m titophish suspicious.eml
python3 -m titophish suspicious.eml --format markdown --output client-report.md
python3 -m titophish suspicious.eml --format json --output evidence.json
cat suspicious.eml | python3 -m titophish -
```

| Option | What it does |
| --- | --- |
| `message` | Path to an `.eml` file, or `-` for stdin. |
| `--format` | `text`, `json` or `markdown`. |
| `--output FILE` | Write the report to a file. |
| `--no-dns` | Offline mode: report only what the message itself contains. |
| `--dns-server IP` | Use this resolver instead of the system one. Repeatable. |
| `--sender-ip IP` | Override the originating IP when the headers do not carry one. |
| `--helo NAME` | HELO name for SPF evaluation. |
| `--fail-on LEVEL` | Exit 1 when the verdict reaches `medium`, `high` or `critical`. |

## What a report looks like

```
Verdict : CRITICAL (score 100/100) - Treat this message as a phishing attempt.

AUTHENTICATION
  SPF     fail       example.net explicitly does not authorise this sender (-all)
          record: v=spf1 -all
  DKIM    none       no DKIM-Signature header
  DMARC   none       no DMARC record at _dmarc.micros0ft-verify.com
          alignment: SPF no, DKIM no
          recorded by the receiving server: spf=softfail, dkim=none, dmarc=fail

LINKS (2)
 ! http://micros0ft-verify.com/login/verify.php?id=88 [no-tls, text-mismatch]
     the visible text shows login.microsoftonline.com but the link goes to micros0ft-verify.com

ATTACHMENTS (1)
  statement.pdf.exe  application/octet-stream  54 bytes [double-extension, executable, pe-binary]

FINDINGS
  +22  The sender IP is not authorised by the SPF record
  +15  Attachment flagged: double extension
  +14  Replies would go to a different domain
  ...
```

Every finding is a line with points and the evidence behind it, so the score can be defended in a client report instead of being a black box.

## How the verdict is scored

Points are fixed per finding, grouped as authentication, identity, transport, links, content and attachments. The total is capped at 100.

| Score | Verdict |
| --- | --- |
| 0-19 | low |
| 20-44 | medium |
| 45-69 | high |
| 70-100 | critical |

Alignment is the part that is easy to get wrong, so it is explicit in the report: a DKIM pass from `mailer.example.net` does not satisfy DMARC for `example.com`, and the tool says so and scores it.

## Authentication, done the way the standards say

A few details this tool gets right that header-only checkers get wrong:

- SPF is evaluated against the envelope sender (`Return-Path`), not the `From` header. The `From` header is what DMARC alignment compares against.
- DKIM `l=` truncation, `t=`/`x=` timestamps, `i=` identity checks, revoked keys (`p=` empty) and key flags (`t=s`) are all handled.
- DMARC requires *alignment*, not just a pass from any domain, and the policy for a subdomain can be inherited from the organisational domain with `sp` overriding `p`.
- A receiver's recorded verdict and today's DNS answer can disagree. The report shows both rather than picking one.

## Limits

- DKIM verification supports `rsa-sha256` and `rsa-sha1`. `ed25519-sha256` signatures are reported as unsupported rather than silently marked as passing.
- SPF is evaluated at analysis time. If the domain changed its record since delivery, the live answer can differ from what the receiver saw. Both are shown.
- Organisational domain detection uses a built-in list of common multi-label suffixes, not the full Public Suffix List.
- Links are never opened and attachments are never executed. The tool reports what they are, not what they do.
- A low score is not proof a message is genuine. It means nothing measurable in this message looked wrong.

## Use it responsibly

Only analyse messages you are entitled to handle: your own mail, samples a client sends you, or material from a phishing report mailbox. Header forensics can expose personal data, so treat reports as confidential. If you are checking whether your own domain can be spoofed, you already have the right to run these lookups on it.

## Tests

```sh
python3 -m unittest discover -s tests -v
```

The DKIM tests generate a real RSA key with `openssl`, sign a message, and check that a valid signature passes while a changed body, a changed header, a wrong key and a revoked key all fail.

## Licence

MIT. See `LICENSE`.
