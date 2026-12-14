"""
secrets.py
Scans a directory of source files for hardcoded secrets: API keys,
passwords, tokens, and private key blocks. Pattern-based (regex), not a
live credential validator — flags things that LOOK like secrets so a human
can review and rotate/remove them before committing.
"""

import os
import re

MAX_FILE_BYTES = 2 * 1024 * 1024

SKIP_DIRS = {".git", "node_modules", "__pycache__", "venv", ".venv", "env", "dist", "build"}

TEXT_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".json", ".yml", ".yaml", ".env",
    ".txt", ".md", ".cfg", ".ini", ".sh", ".bash", ".ps1", ".java", ".go",
    ".rb", ".php", ".html", ".xml", ".toml", ".conf", ".properties",
    ".pem", ".key", ".crt", ".csr", ".p8", ".asc", ".pgp",
}

# (name, compiled regex, severity). Group 1 should hold the secret value.
PATTERNS = [
    ("AWS Access Key", re.compile(r"\b(AKIA[0-9A-Z]{16})\b"), "high"),
    ("AWS Secret Key (assignment)",
     re.compile(r"(?i)aws_secret_access_key\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?"), "high"),
    # Group captures the whole key label, so PKCS#8 headers ("BEGIN PRIVATE KEY")
    # never leave the group empty.
    ("Private Key Block",
     re.compile(r"-----BEGIN ((?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY)-----"), "high"),
    ("Slack Token", re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b"), "high"),
    ("Google API Key", re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b"), "high"),
    ("Generic API Key / Secret Assignment",
     re.compile(r"(?i)(api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token)\s*[:=]\s*"
                r"['\"]([A-Za-z0-9\-_\.]{16,})['\"]"), "high"),
    ("Hardcoded Password Assignment",
     re.compile(r"(?i)password\s*[:=]\s*['\"]([^'\"\s]{4,})['\"]"), "medium"),
    ("JWT-looking Token", re.compile(r"\b(eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)\b"), "medium"),
    ("Credentials in URL", re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:]+:([^/\s@]{3,})@"), "medium"),
    ("Personal Note Credential",
     re.compile(
         r"(?i)\b(password|passwd|pwd|pin code|pin|apple\s*id|google\s*account|"
         r"bank\s*account|credit\s*card|cvv|ssn|social\s*security|wifi\s*password|"
         r"router\s*password|login|username)\b\s*(?:is\s*)?[-:=]\s*([^\s,;]{3,})"
     ), "medium"),
]


def _redact(value) -> str:
    """Never prints a secret in full. Keeps short values partially readable."""
    if not value:
        return "(no value captured)"
    value = str(value)
    if len(value) <= 4:
        return "*" * len(value)
    if len(value) <= 10:
        return f"{value[:2]}{'*' * (len(value) - 4)}{value[-2:]}"
    return f"{value[:4]}{'*' * (len(value) - 8)}{value[-4:]}"


def _should_scan_file(filename: str) -> bool:
    _, ext = os.path.splitext(filename)
    return ext.lower() in TEXT_EXTENSIONS or filename in {".env", "Dockerfile"}


def scan_directory(root_path: str) -> list:
    findings = []

    if not os.path.isdir(root_path):
        return [{"severity": "high", "message": f"'{root_path}' is not a valid directory."}]

    for dirpath, dirnames, filenames in os.walk(root_path):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]

        for filename in filenames:
            if not _should_scan_file(filename):
                continue

            file_path = os.path.join(dirpath, filename)
            rel_path = os.path.relpath(file_path, root_path)

            try:
                if os.path.getsize(file_path) > MAX_FILE_BYTES:
                    continue
                with open(file_path, "r", encoding="utf-8", errors="ignore") as handle:
                    lines = handle.readlines()
            except OSError:
                continue

            for line_num, line in enumerate(lines, start=1):
                for name, pattern, severity in PATTERNS:
                    match = pattern.search(line)
                    if not match:
                        continue

                    groups = match.groups()
                    secret_value = next((g for g in reversed(groups) if g), None)
                    if secret_value is None:
                        secret_value = match.group(0)

                    # Casual-note matches are noisy; require a digit or real length.
                    if name == "Personal Note Credential":
                        if not re.search(r"[0-9]", secret_value) and len(secret_value) < 8:
                            continue

                    findings.append({
                        "severity": severity,
                        "message": f"{name} found in {rel_path}:{line_num} "
                                   f"→ {_redact(secret_value)}",
                    })

    return findings