"""
url.py
Flags suspicious URL characteristics: raw IP hosts, shorteners, '@' tricks,
lookalike domains, punycode homographs, odd ports, deep nesting, and (in
deep mode) domain age.
"""

import re
from urllib.parse import urlparse

from checks.brand_lookalike import check_brand_lookalike
from checks.whois_age import check_domain_age

SCHEME_REGEX = re.compile(r"^[a-z][a-z0-9+.\-]*://", re.IGNORECASE)
IPV4_REGEX = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")

KNOWN_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "rebrand.ly", "shorturl.at", "cutt.ly",
}

STANDARD_PORTS = {"", "80", "443", "8080", "8443"}


def _is_ipv4(host: str) -> bool:
    match = IPV4_REGEX.match(host)
    return bool(match) and all(int(octet) <= 255 for octet in match.groups())


def _decode_idn(host: str):
    try:
        return host.encode("ascii").decode("idna")
    except (UnicodeError, UnicodeDecodeError):
        return None


def check_single_url(url: str, deep: bool = False) -> list:
    findings = []

    had_scheme = bool(SCHEME_REGEX.match(url))
    normalized = url if had_scheme else "http://" + url
    # A malformed link must produce a finding, never a crash.
    try:
        parsed = urlparse(normalized)
        host = parsed.hostname or ""
        port = parsed.port
    except ValueError:
        return [{
            "severity": "medium",
            "message": f"'{url}' is malformed and could not be analysed.",
        }]

    if not host:
        findings.append({
            "severity": "medium",
            "message": f"'{url}' has no usable host — could not be analysed.",
        })
        return findings

    if not had_scheme:
        findings.append({
            "severity": "low",
            "message": f"No scheme given ('{url}') — assumed http://. Checks below still apply.",
        })

    if _is_ipv4(host):
        findings.append({
            "severity": "high",
            "message": f"URL uses a raw IP address instead of a domain: {url}",
        })

    if host in KNOWN_SHORTENERS:
        findings.append({
            "severity": "medium",
            "message": f"URL uses a shortener ({host}) that hides the real destination: {url}",
        })

    authority = normalized.split("//", 1)[-1].split("/", 1)[0]
    if "@" in authority:
        findings.append({
            "severity": "high",
            "message": f"URL has '@' before the host, hiding the real destination "
                       f"(everything before it is decoration): {url}",
        })

    if port and str(port) not in STANDARD_PORTS:
        findings.append({
            "severity": "medium",
            "message": f"URL uses a non-standard port ({port}): {url}",
        })

    if "xn--" in host:
        decoded = _decode_idn(host)
        if decoded:
            findings.append({
                "severity": "high",
                "message": f"URL uses punycode ({host}), which renders as '{decoded}' — "
                           f"a homograph lookalike: {url}",
            })
            lookalike = check_brand_lookalike(decoded)
            if lookalike:
                lookalike = dict(lookalike)
                lookalike["message"] += f" (decoded host: {decoded})"
                findings.append(lookalike)
        else:
            findings.append({
                "severity": "medium",
                "message": f"URL uses punycode that could not be decoded ({host}): {url}",
            })

    if host.count(".") >= 4:
        findings.append({
            "severity": "low",
            "message": f"URL has an unusually deep subdomain chain: {url}",
        })

    lookalike = check_brand_lookalike(host)
    if lookalike:
        lookalike = dict(lookalike)
        lookalike["message"] += f" (found in URL: {url})"
        findings.append(lookalike)

    if deep:
        age = check_domain_age(host)
        if age:
            findings.append(dict(age, message=f"{age['message']} ({host})"))

    return findings


def analyze_urls(urls: list) -> list:
    """Runs check_single_url across every URL found in a message body."""
    findings = []
    for url in urls:
        findings.extend(check_single_url(url))
    return findings