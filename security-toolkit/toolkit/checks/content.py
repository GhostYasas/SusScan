"""
content.py
Scans email body text for social-engineering language: urgency, threats,
requests for credentials, and generic greetings.
"""

import re

URGENCY_PHRASES = [
    "act now", "urgent", "immediately", "verify your account",
    "your account will be", "suspended", "unauthorized access",
    "unusual activity", "confirm your identity", "click here",
    "limited time", "failure to", "within 24 hours", "final notice",
]

CREDENTIAL_PATTERNS = [
    re.compile(p, re.IGNORECASE) for p in (
        r"\benter your password\b", r"\bconfirm your password\b",
        r"\bupdate your payment\b", r"\bsocial security number\b",
        r"\bssn\b", r"\bcvv\b", r"\bpin\b", r"\blogin to verify\b",
        r"\bre-enter your\b", r"\bcredit card number\b", r"\bsecurity code\b",
        r"\bverify your identity\b",
    )
]

GENERIC_GREETING_REGEX = re.compile(
    r"\b(dear (customer|user|valued customer|member)|dear sir/madam)\b",
    re.IGNORECASE,
)


def analyze_content(body_text: str) -> list:
    findings = []
    lowered = body_text.lower()

    urgency_hits = [p for p in URGENCY_PHRASES if p in lowered]
    if urgency_hits:
        findings.append({
            "severity": "low",
            "message": f"Pressure language detected: {', '.join(urgency_hits[:5])}",
        })

    credential_hits = [p.pattern.strip("\\b") for p in CREDENTIAL_PATTERNS if p.search(body_text)]
    if credential_hits:
        findings.append({
            "severity": "high",
            "message": f"Direct request for sensitive credentials: {', '.join(credential_hits[:5])}",
        })

    if GENERIC_GREETING_REGEX.search(body_text):
        findings.append({
            "severity": "low",
            "message": "Generic greeting (e.g. 'Dear Customer') — legitimate senders "
                       "usually use your real name.",
        })

    return findings