"""
brand_lookalike.py
Detects domains impersonating a known brand.

Handles three patterns:
  1. A brand as a subdomain of a domain the brand does not own
     (paypal.com.evil.net).
  2. A lookalike spelling in the registrable domain (paypa1-security.com).
  3. Non-ASCII confusables that survive punycode decoding
     (p\u0430ypal.com with a Cyrillic 'a').
"""

import difflib
import re

MULTI_LABEL_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "co.jp", "or.jp", "ne.jp",
    "com.au", "net.au", "org.au", "co.nz", "com.br", "com.cn", "com.tr",
    "co.in", "co.za", "com.mx", "com.sg", "com.hk", "co.kr", "com.tw",
    "com.ar", "com.pl", "co.il", "com.my", "co.th", "com.ua",
}

BRAND_DOMAINS = {
    "paypal": {"paypal.com", "paypal.me", "paypalobjects.com"},
    "microsoft": {
        "microsoft.com", "microsoftonline.com", "live.com", "outlook.com",
        "office.com", "office365.com", "windows.com", "azure.com", "msn.com",
        "bing.com", "sharepoint.com", "onedrive.com", "microsoft365.com",
        "skype.com", "xbox.com", "microsoftstore.com",
    },
    "apple": {"apple.com", "icloud.com", "me.com", "itunes.com", "apple-dns.net"},
    "google": {
        "google.com", "gmail.com", "youtube.com", "googleapis.com",
        "gstatic.com", "googleusercontent.com", "goo.gl", "withgoogle.com",
        "android.com", "blogspot.com", "google-analytics.com",
        "googletagmanager.com", "googleadservices.com", "doubleclick.net",
        "googlemail.com", "youtu.be",
    },
    "amazon": {
        "amazon.com", "amazon.co.uk", "amazon.de", "amazonaws.com", "amzn.to",
        "audible.com", "primevideo.com", "amazon.in", "amazon.ca",
    },
    "netflix": {"netflix.com", "nflxext.com", "nflximg.com", "nflxvideo.net"},
    "bankofamerica": {"bankofamerica.com", "bofa.com"},
    "chase": {"chase.com", "jpmorgan.com", "jpmorganchase.com"},
    "facebook": {"facebook.com", "fb.com", "fbcdn.net", "messenger.com"},
    "instagram": {"instagram.com", "cdninstagram.com"},
    "dropbox": {"dropbox.com", "dropboxusercontent.com"},
    "docusign": {"docusign.com", "docusign.net"},
    "linkedin": {"linkedin.com", "licdn.com"},
    "wellsfargo": {"wellsfargo.com"},
    "ebay": {"ebay.com", "ebay.co.uk", "ebayimg.com", "ebaystatic.com"},
    "outlook": {"outlook.com"},
    "gmail": {"gmail.com"},
}

BRAND_NAMES = tuple(BRAND_DOMAINS)
ALL_OWNED = frozenset().union(*BRAND_DOMAINS.values())
MULTIWORD_BRANDS = tuple(b for b in BRAND_NAMES if len(b) >= 8)

_SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}

# Lower rank wins when severity ties: a confusable match outranks a fuzzy one.
RANK_CONFUSABLE = 0
RANK_EXACT = 1
RANK_PREFIX = 2
RANK_SUFFIX = 3
RANK_FUZZY = 4

CONFUSABLES = str.maketrans({
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t",
    "8": "b", "9": "g", "@": "a",
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0455": "s", "\u0458": "j",
    "\u0501": "d", "\u04cf": "l",
    "\u03bf": "o", "\u03b1": "a", "\u03b5": "e", "\u03c1": "p", "\u03bd": "v",
    "\u03c4": "t", "\u03c5": "u",
})

DIGRAPHS = (("rn", "m"), ("vv", "w"), ("cl", "d"))


def registrable_domain(host: str) -> str:
    """Best-effort eTLD+1 without a full public-suffix dependency."""
    labels = (host or "").lower().strip(".").split(".")
    if len(labels) < 2:
        return host.lower()
    if ".".join(labels[-2:]) in MULTI_LABEL_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _deconfuse(text: str) -> str:
    lowered = text.lower()
    for pair, single in DIGRAPHS:
        lowered = lowered.replace(pair, single)
    return lowered.translate(CONFUSABLES)


def _tokens(text: str) -> list:
    return [t for t in re.split(r"[^a-z0-9\u0400-\u04ff\u0370-\u03ff]+", text.lower()) if t]


def _finding(host: str, token: str, brand: str, reason: str, severity: str) -> dict:
    return {
        "severity": severity,
        "message": f"'{host}' contains '{token}', which {reason} '{brand}' "
                   f"— likely impersonation.",
    }


def check_brand_lookalike(domain: str, threshold: float = 0.8):
    host = (domain or "").lower().strip().strip(".")
    if not host or "." not in host:
        return None

    registrable = registrable_domain(host)
    if registrable in ALL_OWNED:
        return None
    if registrable.split(".")[0] in BRAND_DOMAINS:
        return None

    suffix_labels = len(registrable.split(".")) - 1
    body = ".".join(host.split(".")[:-suffix_labels]) if suffix_labels else host
    tokens = _tokens(body)
    if not tokens:
        return None

    joined = "".join(tokens)
    for brand in MULTIWORD_BRANDS:
        if brand in joined and brand not in tokens:
            return _finding(host, joined, brand, "spells out", "high")

    ranked, seen = [], set()

    def add(brand, reason, severity, rank):
        key = (brand, reason)
        if key in seen:
            return
        seen.add(key)
        ranked.append((_SEVERITY_ORDER[severity], rank,
                       _finding(host, token, brand, reason, severity)))

    for token in tokens:
        variants = [(token, False)]
        confused = _deconfuse(token)
        if confused != token:
            variants.append((confused, True))

        for probe, is_confused in variants:
            for brand in BRAND_NAMES:
                if probe == brand:
                    if is_confused:
                        add(brand, "uses lookalike characters to spell", "high", RANK_CONFUSABLE)
                    else:
                        add(brand, "is an exact brand name used in a domain the brand does not own,",
                            "high", RANK_EXACT)
                    continue

                if len(brand) >= 5:
                    diff = len(probe) - len(brand)
                    if diff >= 2 and probe.startswith(brand):
                        add(brand, "prefixes", "high", RANK_PREFIX)
                        continue
                    if diff >= 4 and probe.endswith(brand):
                        add(brand, "ends with", "medium", RANK_SUFFIX)
                        continue

                if len(probe) >= 5 and len(brand) >= 5:
                    if difflib.SequenceMatcher(None, probe, brand).ratio() > threshold:
                        add(brand, "closely resembles", "high", RANK_FUZZY)

    if not ranked:
        return None
    ranked.sort(key=lambda item: (item[0], item[1]))
    return ranked[0][2]