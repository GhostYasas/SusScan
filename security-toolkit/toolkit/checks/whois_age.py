"""
whois_age.py
Flags recently registered domains. Brand-new registration is one of the
strongest phish indicators that costs nothing to check.

Silent by design: a missing dependency, a rate limit, or a WHOIS timeout
produces no finding rather than an error.
"""

import datetime
from functools import lru_cache

from checks.brand_lookalike import registrable_domain

try:
    import whois
    WHOIS_AVAILABLE = True
except ImportError:
    WHOIS_AVAILABLE = False

NEW_DOMAIN_DAYS = 30
RECENT_DOMAIN_DAYS = 180


@lru_cache(maxsize=1024)
def _creation_date(domain: str):
    try:
        record = whois.whois(domain)
    except Exception:
        return None

    created = getattr(record, "creation_date", None)
    if isinstance(created, list):
        created = created[0] if created else None
    return created if isinstance(created, datetime.datetime) else None


def check_domain_age(host: str):
    """Returns a finding for a young domain, or None."""
    if not WHOIS_AVAILABLE or not host:
        return None
    if host.replace(".", "").isdigit():
        return None

    domain = registrable_domain(host)
    created = _creation_date(domain)
    if not created:
        return None

    if created.tzinfo:
        now = datetime.datetime.now(datetime.timezone.utc)
    else:
        now = datetime.datetime.now()

    age = (now - created).days
    if age < 0:
        return None

    if age <= NEW_DOMAIN_DAYS:
        return {
            "severity": "high",
            "message": f"'{domain}' was registered {age} days ago — brand-new domains "
                       f"are heavily used for phishing.",
        }
    if age <= RECENT_DOMAIN_DAYS:
        return {
            "severity": "medium",
            "message": f"'{domain}' is only {age} days old — recent registrations warrant "
                       f"extra scrutiny.",
        }
    return None