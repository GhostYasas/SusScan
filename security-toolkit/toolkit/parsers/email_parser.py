"""
email_parser.py
Parses email content (from a .eml file, pasted raw source, or a casually
forwarded email) into a normalized structure the checkers can work with.
"""

import html
import re
from dataclasses import dataclass, field
from email import policy
from email.parser import BytesParser, Parser


@dataclass
class ParsedEmail:
    subject: str = ""
    from_addr: str = ""
    reply_to: str = ""
    return_path: str = ""
    to_addr: str = ""
    date: str = ""
    authentication_results: str = ""
    received_headers: list = field(default_factory=list)
    body_text: str = ""
    urls: list = field(default_factory=list)
    attachments: list = field(default_factory=list)
    limited_headers: bool = False


URL_REGEX = re.compile(r'https?://[^\s<>"\')\]]+')
HREF_REGEX = re.compile(r'href=["\']([^"\']+)["\']', re.IGNORECASE)

FORWARD_MARKER_REGEX = re.compile(
    r"^\s*(?:-{2,}\s*forwarded message\s*-{2,}|begin forwarded message:?|"
    r"forwarded message)\s*$",
    re.IGNORECASE | re.MULTILINE,
)

FORWARD_FROM_REGEX = re.compile(r"^From:\s*(.+)$", re.MULTILINE | re.IGNORECASE)
FORWARD_SUBJECT_REGEX = re.compile(r"^Subject:\s*(.+)$", re.MULTILINE | re.IGNORECASE)
FORWARD_DATE_REGEX = re.compile(r"^Date:\s*(.+)$", re.MULTILINE | re.IGNORECASE)
FORWARD_TO_REGEX = re.compile(r"^To:\s*(.+)$", re.MULTILINE | re.IGNORECASE)


def _collect_urls(text: str) -> list:
    found = set(URL_REGEX.findall(text))
    found.update(html.unescape(u) for u in HREF_REGEX.findall(text))
    return sorted(found)


def _body_to_text(content: str, content_type: str) -> str:
    if content_type == "text/html":
        urls = _collect_urls(content)
        text = re.sub(r"<[^>]+>", " ", html.unescape(content))
        return text + "\n" + "\n".join(urls)
    return content


def parse_eml(file_path: str) -> ParsedEmail:
    with open(file_path, "rb") as handle:
        msg = BytesParser(policy=policy.default).parse(handle)
    return _parsed_from_message(msg)


def parse_raw_text(raw_text: str) -> ParsedEmail:
    parsed = _parsed_from_message(Parser(policy=policy.default).parsestr(raw_text))

    forwarded = bool(FORWARD_MARKER_REGEX.search(raw_text))
    if forwarded:
        # A forward carries no transport headers, so nothing auth-related can run.
        parsed.limited_headers = True
        parsed.from_addr = (FORWARD_FROM_REGEX.search(raw_text) or [None, ""])[1].strip() \
            if FORWARD_FROM_REGEX.search(raw_text) else parsed.from_addr
        parsed.subject = (FORWARD_SUBJECT_REGEX.search(raw_text) or [None, ""])[1].strip() \
            if FORWARD_SUBJECT_REGEX.search(raw_text) else parsed.subject
        parsed.date = (FORWARD_DATE_REGEX.search(raw_text) or [None, ""])[1].strip() \
            if FORWARD_DATE_REGEX.search(raw_text) else parsed.date
        parsed.to_addr = (FORWARD_TO_REGEX.search(raw_text) or [None, ""])[1].strip() \
            if FORWARD_TO_REGEX.search(raw_text) else parsed.to_addr
        parsed.body_text = raw_text
        parsed.urls = _collect_urls(raw_text)
    elif not parsed.authentication_results and not parsed.from_addr:
        parsed.limited_headers = True

    return parsed


def _parsed_from_message(msg) -> ParsedEmail:
    parsed = ParsedEmail()
    parsed.subject = msg.get("Subject", "")
    parsed.from_addr = msg.get("From", "")
    parsed.reply_to = msg.get("Reply-To", "")
    parsed.return_path = msg.get("Return-Path", "")
    parsed.to_addr = msg.get("To", "")
    parsed.date = msg.get("Date", "")
    parsed.authentication_results = msg.get("Authentication-Results", "")
    parsed.received_headers = msg.get_all("Received", [])

    body = ""
    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            if "attachment" in str(part.get("Content-Disposition") or ""):
                parsed.attachments.append(part.get_filename() or "unnamed_attachment")
                continue
            if content_type in ("text/plain", "text/html") and not body:
                body = _body_to_text(part.get_content(), content_type)
    else:
        content_type = msg.get_content_type()
        if content_type in ("text/plain", "text/html"):
            body = _body_to_text(msg.get_content(), content_type)

    parsed.body_text = body
    parsed.urls = _collect_urls(body)
    return parsed