"""
email_address.py
Checks a standalone email address: syntax, resolution, MX setup,
disposable providers, lookalike domains, and domain age.
"""

import re
import socket

from checks.brand_lookalike import check_brand_lookalike
from checks.whois_age import check_domain_age

try:
    import dns.resolver
    DNS_AVAILABLE = True
except ImportError:
    DNS_AVAILABLE = False

_LOCAL = r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*"
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
EMAIL_REGEX = re.compile(rf"^{_LOCAL}@{_LABEL}(?:\.{_LABEL})+$")

DISPOSABLE_DOMAINS = {
    "mailinator.com", "10minutemail.com", "guerrillamail.com", "tempmail.com",
    "yopmail.com", "throwawaymail.com", "trashmail.com", "getnada.com",
    "temp-mail.org", "fakeinbox.com", "maildrop.cc",
}


def check_syntax(email: str):
    if not email or len(email) > 254:
        return {"severity": "high", "message": f"'{email}' is not a usable address (empty or too long)."}
    local, _, _domain = email.partition("@")
    if len(local) > 64 or not EMAIL_REGEX.match(email):
        return {"severity": "high", "message": f"'{email}' is not a valid email address format."}
    return None


def get_domain(email: str) -> str:
    return email.split("@")[-1].lower().strip()


def _online() -> bool:
    try:
        socket.setdefaulttimeout(2)
        socket.getaddrinfo("one.one.one.one", None)
        return True
    except OSError:
        return False
    finally:
        socket.setdefaulttimeout(None)


def check_domain_exists(domain: str) -> tuple:
    try:
        socket.getaddrinfo(domain, None)
        return True, None
    except socket.gaierror:
        if not _online():
            return False, {"severity": "low",
                           "message": f"Could not resolve '{domain}' — you appear to be offline."}
        return False, {"severity": "high",
                       "message": f"Domain '{domain}' does not resolve — it probably does not exist."}
    except (UnicodeError, OSError) as exc:
        return False, {"severity": "low",
                       "message": f"Could not check '{domain}' ({exc})."}


def check_mx_records(domain: str):
    if not DNS_AVAILABLE:
        return {"severity": "low",
                "message": "MX check skipped — 'dnspython' is not installed. Run: pip install dnspython"}
    try:
        answers = dns.resolver.resolve(domain, "MX", lifetime=4)
        if len(answers) == 0:
            return {"severity": "high",
                    "message": f"'{domain}' has no MX records — it cannot receive email."}
        return None
    except dns.resolver.NXDOMAIN:
        return {"severity": "high", "message": f"Domain '{domain}' does not exist (NXDOMAIN)."}
    except dns.resolver.NoAnswer:
        return {"severity": "high", "message": f"'{domain}' has no MX records — it cannot receive email."}
    except Exception as exc:
        return {"severity": "low", "message": f"Could not check MX records for '{domain}' ({exc})."}


def check_disposable(domain: str):
    if domain in DISPOSABLE_DOMAINS:
        return {"severity": "medium",
                "message": f"'{domain}' is a known disposable provider — fine for spam "
                           f"control, useless for accountability."}
    return None


def run_all_checks(email: str) -> list:
    findings = []
    syntax_issue = check_syntax(email)
    if syntax_issue:
        return [syntax_issue]

    domain = get_domain(email)
    exists, exists_finding = check_domain_exists(domain)
    if exists_finding:
        findings.append(exists_finding)
    if exists:
        mx_finding = check_mx_records(domain)
        if mx_finding:
            findings.append(mx_finding)

    for extra in (check_disposable(domain), check_brand_lookalike(domain), check_domain_age(domain)):
        if extra:
            findings.append(extra)

    return findings