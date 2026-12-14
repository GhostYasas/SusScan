"""
headers.py
Looks at email authentication headers (SPF/DKIM/DMARC), alignment, and
sender-identity fields for signs of spoofing.
"""

import re
from email.utils import parseaddr

from checks.brand_lookalike import BRAND_NAMES, check_brand_lookalike

VERDICT_RULES = {
    "fail": ("high", "FAILED — strong signal of spoofing."),
    "softfail": ("medium", "returned softfail — sender may not be fully authorized."),
    "permerror": ("medium", "errored permanently — the domain's policy is broken."),
    "temperror": ("low", "errored transiently — inconclusive."),
    "neutral": ("medium", "was neutral — the sender made no claim to be authorized."),
    "none": ("medium", "was not evaluated — the domain publishes no usable policy."),
    "not_found": ("low", "result is absent from the headers."),
}

DMARC_NONE = ("high", "was 'none' — no DMARC policy, so this domain is wide open to spoofing.")


def domain_of(addr: str) -> str:
    _, email_addr = parseaddr(addr or "")
    return email_addr.split("@")[-1].lower() if "@" in email_addr else ""


def _aligned(a: str, b: str) -> bool:
    return bool(a) and bool(b) and (a == b or a.endswith("." + b) or b.endswith("." + a))


def check_auth_results(auth_header: str, from_domain: str = "") -> tuple:
    results = {"spf": "not_found", "dkim": "not_found", "dmarc": "not_found"}
    findings = []

    if not auth_header:
        findings.append({
            "severity": "medium",
            "message": "No Authentication-Results header found — "
                       "SPF/DKIM/DMARC could not be verified.",
        })
        return results, findings

    for mechanism in results:
        match = re.search(rf"(?<![\w-]){mechanism}=(\w+)", auth_header, re.IGNORECASE)
        if match:
            results[mechanism] = match.group(1).lower()

    for mechanism, verdict in results.items():
        if verdict == "pass":
            continue
        if mechanism == "dmarc" and verdict == "none":
            severity, text = DMARC_NONE
        else:
            severity, text = VERDICT_RULES.get(verdict, ("low", f"returned '{verdict}'."))
        findings.append({"severity": severity, "message": f"{mechanism.upper()} check {text}"})

    from_domain = (from_domain or "").lower()
    if from_domain:
        for field, label in (("header.d", "DKIM signing domain"),
                             ("smtp.mailfrom", "SPF envelope sender")):
            for match in re.finditer(rf"{re.escape(field)}=([A-Za-z0-9._-]+)", auth_header):
                found = match.group(1).lower()
                if not _aligned(found, from_domain):
                    findings.append({
                        "severity": "high",
                        "message": f"{label} ('{found}') is not aligned with the From "
                                   f"domain ('{from_domain}') — the passing checks do "
                                   f"not vouch for this sender.",
                    })

    return results, findings


def check_sender_mismatch(from_addr: str, reply_to: str, return_path: str) -> list:
    findings = []
    from_domain = domain_of(from_addr)
    reply_domain = domain_of(reply_to)
    return_domain = domain_of(return_path)

    if reply_domain and from_domain and not _aligned(reply_domain, from_domain):
        findings.append({
            "severity": "medium",
            "message": f"Reply-To domain ('{reply_domain}') does not match From domain "
                       f"('{from_domain}') — replies go to a different party. Normal for "
                       f"newsletters and ticketing systems.",
        })

    if return_domain and from_domain and not _aligned(return_domain, from_domain):
        findings.append({
            "severity": "low",
            "message": f"Return-Path domain ('{return_domain}') differs from From domain "
                       f"('{from_domain}') — common with bulk senders, since SPF is "
                       f"evaluated against the envelope.",
        })

    return findings


def check_display_name(from_addr: str) -> list:
    """
    The highest-value phishing signal: a display name claiming a brand while
    the sending domain only imitates it.
    """
    name, email_addr = parseaddr(from_addr or "")
    if not name or "@" not in email_addr:
        return []

    domain = email_addr.split("@")[-1].lower()
    if not check_brand_lookalike(domain):
        return []

    flattened = re.sub(r"[^a-z0-9]+", "", name.lower())
    for brand in BRAND_NAMES:
        if brand in flattened:
            return [{
                "severity": "high",
                "message": f"Display name claims '{name}' but the sending domain is "
                           f"'{domain}', which only imitates the real thing.",
            }]
    return []