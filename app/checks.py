"""The seven checks. Each one looks at a ParsedEmail and returns Findings.

A Finding is one piece of evidence: a plain-English sentence plus the points
it adds. Nothing here touches the network.
"""
import re
from dataclasses import dataclass

from app.config import (
    BRANDS, DOCUMENT_EXTENSIONS, RISKY_EXTENSIONS, URGENCY_PHRASES, WEIGHTS,
)
from app.parser import ParsedEmail

TWO_PART_SUFFIXES = {"co.uk", "com.au", "co.jp", "com.br", "co.in"}
HOMOGLYPHS = [("rn", "m"), ("vv", "w"), ("1", "l"), ("0", "o"), ("5", "s")]
_LOOKS_LIKE_URL = re.compile(r"(https?://|www\.|\b[\w-]+\.(com|net|org|io|co)\b)", re.I)
_IP_HOST = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


@dataclass
class Finding:
    check: str     # short id, e.g. "link_text_mismatch"
    message: str   # plain English, shown to the user
    points: int    # how many risk points this adds


def base_domain(domain: str) -> str:
    """mail.example.com -> example.com (a simple version, good enough for v1)."""
    parts = [p for p in domain.lower().split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    if ".".join(parts[-2:]) in TWO_PART_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _normalize(label: str) -> str:
    for fake, real in HOMOGLYPHS:
        label = label.replace(fake, real)
    return label


# 1 ---------------------------------------------------------------- auth
def check_authentication(e: ParsedEmail) -> list[Finding]:
    out = []
    if e.spf == "fail":
        out.append(Finding("spf_fail", "SPF failed: the sending server is not allowed to send for this domain.", WEIGHTS["spf_fail"]))
    elif e.spf == "softfail":
        out.append(Finding("spf_softfail", "SPF soft-failed: the sending server is probably not authorized.", WEIGHTS["spf_softfail"]))
    if e.dkim == "fail":
        out.append(Finding("dkim_fail", "DKIM failed: the message signature does not match, so it may have been forged or altered.", WEIGHTS["dkim_fail"]))
    if e.dmarc == "fail":
        out.append(Finding("dmarc_fail", "DMARC failed: the domain's own policy says this message is not legitimate.", WEIGHTS["dmarc_fail"]))
    return out


# 2 ------------------------------------------------- sender consistency
def check_sender_consistency(e: ParsedEmail) -> list[Finding]:
    out = []
    sender = base_domain(e.from_domain)
    if e.reply_to_addr:
        reply = base_domain(e.reply_to_addr.rsplit("@", 1)[-1])
        if reply != sender:
            out.append(Finding("reply_to_mismatch", f"Replies go to {reply}, not to the sender's domain ({sender}).", WEIGHTS["reply_to_mismatch"]))
    if e.return_path_addr:
        rp = base_domain(e.return_path_addr.rsplit("@", 1)[-1])
        if rp != sender:
            out.append(Finding("return_path_mismatch", f"The bounce address uses {rp}, which differs from the sender's domain ({sender}).", WEIGHTS["return_path_mismatch"]))
    return out


# 3 ------------------------------------------------ display-name spoofing
def check_display_name(e: ParsedEmail) -> list[Finding]:
    name = e.from_name.lower().replace(" ", "")
    sender = base_domain(e.from_domain)
    for brand, legit in BRANDS.items():
        if brand in name and sender not in legit:
            return [Finding("display_name_spoof", f"The display name mentions {brand.title()}, but the email comes from {sender}.", WEIGHTS["display_name_spoof"])]
    return []


# 4 ------------------------------------------------------ lookalike domains
def check_lookalike_domains(e: ParsedEmail) -> list[Finding]:
    domains = {e.from_domain} | {l.domain for l in e.links if l.domain}
    out, seen = [], set()
    for d in sorted(domains):
        base = base_domain(d)
        if not base or base in seen:
            continue
        seen.add(base)
        if "xn--" in d:
            out.append(Finding("punycode_domain", f"{d} uses punycode (xn--), a trick for look-alike characters.", WEIGHTS["punycode_domain"]))
        label = base.split(".")[0]
        for brand, legit in BRANDS.items():
            if base in legit:
                continue
            if brand in label:
                out.append(Finding("brand_in_domain", f"{base} contains the brand name '{brand}' but is not {brand.title()}'s domain.", WEIGHTS["brand_in_domain"]))
            elif brand in _normalize(label):
                out.append(Finding("lookalike_homoglyph", f"{base} imitates {brand.title()} using look-alike characters.", WEIGHTS["lookalike_homoglyph"]))
    return out


# 5 -------------------------------------------- link text vs destination
def check_links(e: ParsedEmail) -> list[Finding]:
    out = []
    for link in e.links:
        if link.text != link.href and _LOOKS_LIKE_URL.search(link.text):
            shown = link.text if "://" in link.text else "http://" + link.text.lstrip("/")
            shown_domain = base_domain((re.sub(r"^https?://", "", shown).split("/")[0]).split(":")[0])
            real_domain = base_domain(link.domain)
            if shown_domain and real_domain and shown_domain != real_domain:
                out.append(Finding("link_text_mismatch", f"A link says {shown_domain} but actually goes to {real_domain}.", WEIGHTS["link_text_mismatch"]))
        if _IP_HOST.match(link.domain):
            out.append(Finding("link_ip_address", f"A link goes to a raw IP address ({link.domain}) instead of a name.", WEIGHTS["link_ip_address"]))
    return out


# 6 ---------------------------------------------------------- attachments
def check_attachments(e: ParsedEmail) -> list[Finding]:
    out = []
    for a in e.attachments:
        parts = a.filename.lower().split(".")
        ext = parts[-1] if len(parts) > 1 else ""
        if ext in RISKY_EXTENSIONS:
            out.append(Finding("risky_attachment", f"Attachment '{a.filename}' is a file type that can run code (.{ext}).", WEIGHTS["risky_attachment"]))
            if len(parts) > 2 and parts[-2] in DOCUMENT_EXTENSIONS:
                out.append(Finding("double_extension", f"'{a.filename}' hides its real type behind a fake .{parts[-2]} ending.", WEIGHTS["double_extension"]))
    return out


# 7 ------------------------------------------------------------- urgency
def check_urgency(e: ParsedEmail) -> list[Finding]:
    text = f"{e.subject} {e.body_text} " + " ".join(l.text for l in e.links)
    text = text.lower()
    hits = [p for p in URGENCY_PHRASES if p in text]
    if len(hits) >= 2:
        return [Finding("urgency_many", f"Pressure language: {', '.join(repr(h) for h in hits[:3])}. Real mail uses this too, so it counts for little.", WEIGHTS["urgency_many"])]
    if len(hits) == 1:
        return [Finding("urgency_one", f"Pressure language: {hits[0]!r}. Weak signal on its own.", WEIGHTS["urgency_one"])]
    return []


ALL_CHECKS = [
    check_authentication,
    check_sender_consistency,
    check_display_name,
    check_lookalike_domains,
    check_links,
    check_attachments,
    check_urgency,
]


def run_checks(e: ParsedEmail) -> list[Finding]:
    findings: list[Finding] = []
    for check in ALL_CHECKS:
        findings.extend(check(e))
    return findings