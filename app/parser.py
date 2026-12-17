"""Turn a raw email (.eml text) into structured data.

Safety rules for this file:
- Nothing here ever opens a link or runs an attachment.
- Attachments are only measured and hashed in memory, never saved to disk.
- Input is size-limited so a huge paste can't hog the server.
"""
import hashlib
import re
from dataclasses import dataclass, field
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from urllib.parse import urlparse

MAX_EMAIL_BYTES = 2_000_000  # 2 MB
MAX_LINKS = 200


class EmailTooLarge(ValueError):
    pass


@dataclass
class Link:
    text: str   # what the reader sees
    href: str   # where it really goes
    domain: str


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int
    sha256: str


@dataclass
class ParsedEmail:
    from_name: str = ""
    from_addr: str = ""
    from_domain: str = ""
    reply_to_addr: str = ""
    return_path_addr: str = ""
    subject: str = ""
    spf: str = "none"
    dkim: str = "none"
    dmarc: str = "none"
    received_count: int = 0
    body_text: str = ""
    links: list[Link] = field(default_factory=list)
    attachments: list[Attachment] = field(default_factory=list)


class _LinkFinder(HTMLParser):
    """Collects link text and link destination pairs from HTML."""

    def __init__(self):
        super().__init__()
        self.links: list[tuple[str, str]] = []
        self._href = None
        self._text: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = dict(attrs).get("href") or ""
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((" ".join("".join(self._text).split()), self._href))
            self._href = None


def _domain(addr_or_url: str) -> str:
    if "@" in addr_or_url and "://" not in addr_or_url:
        return addr_or_url.rsplit("@", 1)[-1].lower().strip(">")
    try:
        return (urlparse(addr_or_url).hostname or "").lower()
    except ValueError:
        return ""


def _auth_result(auth_header: str, method: str) -> str:
    match = re.search(rf"\b{method}=(\w+)", auth_header, re.IGNORECASE)
    return match.group(1).lower() if match else "none"


_URL_RE = re.compile(r"https?://[^\s<>\"')]+", re.IGNORECASE)


def parse_email(raw: bytes | str) -> ParsedEmail:
    if isinstance(raw, str):
        raw = raw.encode("utf-8", errors="replace")
    if len(raw) > MAX_EMAIL_BYTES:
        raise EmailTooLarge("Email is larger than 2 MB.")

    msg = BytesParser(policy=policy.default).parsebytes(raw)
    result = ParsedEmail()

    name, addr = parseaddr(str(msg.get("From", "")))
    result.from_name = name
    result.from_addr = addr.lower()
    result.from_domain = _domain(addr)
    result.reply_to_addr = parseaddr(str(msg.get("Reply-To", "")))[1].lower()
    result.return_path_addr = parseaddr(str(msg.get("Return-Path", "")))[1].lower()
    result.subject = str(msg.get("Subject", ""))
    result.received_count = len(msg.get_all("Received", []))

    auth = " ".join(str(h) for h in msg.get_all("Authentication-Results", []))
    result.spf = _auth_result(auth, "spf")
    result.dkim = _auth_result(auth, "dkim")
    result.dmarc = _auth_result(auth, "dmarc")

    html_parts, text_parts = [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        disposition = part.get_content_disposition()
        if filename or disposition == "attachment":
            payload = part.get_payload(decode=True) or b""
            result.attachments.append(Attachment(
                filename=filename or "(no name)",
                content_type=part.get_content_type(),
                size=len(payload),
                sha256=hashlib.sha256(payload).hexdigest(),
            ))
            continue
        # noinspection PyUnresolvedReferences
        try:
            content = part.get_content()
        except (LookupError, UnicodeDecodeError):
            continue
        if part.get_content_type() == "text/html":
            html_parts.append(content)
        elif part.get_content_type() == "text/plain":
            text_parts.append(content)

    result.body_text = "\n".join(text_parts)

    seen = set()
    for html in html_parts:
        finder = _LinkFinder()
        finder.feed(html)
        for text, href in finder.links:
            if href and (text, href) not in seen and len(result.links) < MAX_LINKS:
                seen.add((text, href))
                result.links.append(Link(text, href, _domain(href)))
    for text in text_parts:
        for url in _URL_RE.findall(text):
            if url not in {l.href for l in result.links} and len(result.links) < MAX_LINKS:
                result.links.append(Link(url, url, _domain(url)))
    return result