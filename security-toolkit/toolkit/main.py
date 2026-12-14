#!/usr/bin/env python3
"""
Security Toolkit

Usage (interactive menu):
    python main.py

Usage (direct mode):
    python main.py address someone@example.com
    python main.py email path/to/file.eml
    python main.py paste < raw_or_forwarded_email.txt
    python main.py url http://example.com/some/link
    python main.py scan path/to/code/folder

Global flags:
    --json       machine-readable output
    --no-color   disable ANSI colors

Exit codes: 0 clean/low, 1 medium, 2 high.
"""

import json
import sys

from colorama import init as color_init

from core import ui
from core.scorer import HIGH_TIER, MEDIUM_TIER, score_findings

from checks.email_address import run_all_checks as check_address
from checks.headers import (
    check_auth_results,
    check_display_name,
    check_sender_mismatch,
    domain_of,
)
from checks.url import analyze_urls, check_single_url
from checks.content import analyze_content
from checks.secrets import scan_directory

from parsers.email_parser import parse_eml, parse_raw_text

JSON_MODE = False


ADDRESS_LABELS = {
    "high": "HIGH RISK — this address looks fake or spoofed",
    "medium": "MEDIUM RISK — some flags, worth double-checking",
    "low": "LOW RISK — minor flags only",
    "clean": "LOOKS FINE — no red flags found",
}

EMAIL_LABELS = {
    "high": "HIGH RISK — likely phishing",
    "medium": "MEDIUM RISK — suspicious, review carefully",
    "low": "LOW RISK — minor flags, probably legitimate",
    "clean": "CLEAN — no indicators found",
}

URL_LABELS = {
    "high": "HIGH RISK — this link looks malicious",
    "medium": "MEDIUM RISK — suspicious, be cautious",
    "low": "LOW RISK — minor flags only",
    "clean": "LOOKS FINE — no red flags found",
}

SECRETS_LABELS = {
    "high": "SECRETS FOUND — rotate these credentials now",
    "medium": "POSSIBLE SECRETS — review before committing",
    "low": "MINOR FLAGS — likely low risk",
    "clean": "CLEAN — no obvious secrets found",
}


def exit_code_for(result: dict) -> int:
    if result["score"] >= HIGH_TIER:
        return 2
    if result["score"] >= MEDIUM_TIER:
        return 1
    return 0


def emit_json(kind: str, target: str, result: dict, extra: dict = None) -> None:
    payload = {
        "tool": "sectk",
        "kind": kind,
        "target": target,
        "score": result["score"],
        "verdict": result["label"],
        "exit_code": exit_code_for(result),
        "findings": result["findings"],
    }
    if extra:
        payload.update(extra)
    print(json.dumps(payload, indent=2, ensure_ascii=False))


def run_address_check(email: str) -> int:
    result = score_findings(check_address(email), ADDRESS_LABELS)

    if JSON_MODE:
        emit_json("address", email, result)
        return exit_code_for(result)

    ui.section_title("EMAIL ADDRESS CHECK")
    ui.kv("Checked", email)
    ui.print_risk_result(result["score"], result["label"])
    ui.print_findings(result["findings"])
    ui.divider()
    ui.print_note("A clean result means the domain is technically valid —")
    ui.print_note("it does NOT prove the sender is trustworthy.")
    return exit_code_for(result)


def _analyze_email(parsed) -> tuple:
    all_findings = []

    if parsed.limited_headers:
        all_findings.append({
            "severity": "low",
            "message": "Forwarded copy — SPF/DKIM/DMARC, alignment, and Reply-To/"
                       "Return-Path checks need raw source and were skipped.",
        })
        auth_results = {"spf": "skipped", "dkim": "skipped", "dmarc": "skipped"}
    else:
        auth_results, auth_findings = check_auth_results(
            parsed.authentication_results, domain_of(parsed.from_addr)
        )
        all_findings.extend(auth_findings)
        all_findings.extend(
            check_sender_mismatch(parsed.from_addr, parsed.reply_to, parsed.return_path)
        )

    all_findings.extend(check_display_name(parsed.from_addr))
    all_findings.extend(analyze_urls(parsed.urls))
    all_findings.extend(analyze_content(parsed.body_text))
    return all_findings, auth_results


def _report_email(parsed, all_findings, auth_results) -> int:
    result = score_findings(all_findings, EMAIL_LABELS)

    if JSON_MODE:
        emit_json("email", parsed.subject or "(no subject)", result, {
            "from": parsed.from_addr,
            "url_count": len(parsed.urls),
            "attachments": parsed.attachments,
            "auth_results": auth_results,
            "forwarded": parsed.limited_headers,
        })
        return exit_code_for(result)

    ui.section_title("PHISHING EMAIL ANALYSIS")
    ui.kv("Subject", parsed.subject or "(none found)")
    ui.kv("From", parsed.from_addr or "(none found)")
    ui.kv("SPF/DKIM/DMARC", str(auth_results))
    ui.kv("URLs found", str(len(parsed.urls)))
    if parsed.attachments:
        ui.kv("Attachments", ", ".join(parsed.attachments))

    if parsed.limited_headers:
        ui.divider()
        ui.print_note("This is a forwarded copy, not raw source — authentication")
        ui.print_note("checks could not run. Link, content, and display-name")
        ui.print_note("checks below are still fully accurate.")

    ui.print_risk_result(result["score"], result["label"])
    ui.print_findings(result["findings"])
    return exit_code_for(result)


def run_email_check(file_path: str) -> int:
    try:
        parsed = parse_eml(file_path)
    except FileNotFoundError:
        ui.print_error(f"File not found — {file_path}")
        return 2
    except OSError as exc:
        ui.print_error(f"Could not read {file_path} — {exc}")
        return 2
    return _report_email(parsed, *_analyze_email(parsed))


def run_email_check_from_paste(raw_text: str) -> int:
    if not raw_text.strip():
        ui.print_error("No text was pasted.")
        return 2
    parsed = parse_raw_text(raw_text)
    return _report_email(parsed, *_analyze_email(parsed))


def run_url_check(url: str) -> int:
    result = score_findings(check_single_url(url, deep=True), URL_LABELS)

    if JSON_MODE:
        emit_json("url", url, result)
        return exit_code_for(result)

    ui.section_title("URL CHECK")
    ui.kv("Checked", url)
    ui.print_risk_result(result["score"], result["label"])
    ui.print_findings(result["findings"])
    ui.divider()
    ui.print_note("Structure and domain age only — the page is never visited.")
    ui.print_note("A clean result doesn't guarantee the page is safe.")
    return exit_code_for(result)


def run_secrets_scan(path: str) -> int:
    result = score_findings(scan_directory(path), SECRETS_LABELS)

    if JSON_MODE:
        emit_json("secrets", path, result)
        return exit_code_for(result)

    ui.section_title("SECRETS SCAN")
    ui.kv("Scanned", path)
    ui.kv("Findings", str(len(result["findings"])))
    ui.print_risk_result(result["score"], result["label"])
    ui.print_findings(result["findings"])
    ui.divider()
    ui.print_note("Values are partially redacted. Rotate any real credentials")
    ui.print_note("found here and move them to environment variables / a .env file.")
    return exit_code_for(result)


def _read_pasted_block() -> str:
    print()
    ui.print_note("Paste the email text below, then type END on its own line.")
    print()
    lines = []
    while True:
        try:
            line = input()
        except EOFError:
            break
        if line.strip() == "END":
            break
        lines.append(line)
    return "\n".join(lines)


def interactive_menu() -> int:
    ui.print_banner()
    ui.menu_option("1", "Check an email address")
    ui.menu_option("2", "Check a full email file (.eml)")
    ui.menu_option("3", "Paste a forwarded email (no file needed)")
    ui.menu_option("4", "Check a single URL")
    ui.menu_option("5", "Scan a code folder for hardcoded secrets")
    ui.menu_option("6", "Quit")
    ui.divider()
    choice = input("  Choose an option (1-6): ").strip()
    print()

    if choice == "1":
        return run_address_check(input("  Enter the email address to check: ").strip())
    if choice == "2":
        return run_email_check(input("  Enter the path to the .eml file: ").strip())
    if choice == "3":
        return run_email_check_from_paste(_read_pasted_block())
    if choice == "4":
        return run_url_check(input("  Enter the URL to check: ").strip())
    if choice == "5":
        return run_secrets_scan(input("  Enter the folder path to scan: ").strip())
    if choice == "6":
        sys.exit(0)

    ui.print_error("Invalid choice.")
    return 0


def main() -> int:
    global JSON_MODE

    raw_args = sys.argv[1:]
    JSON_MODE = "--json" in raw_args
    if "--no-color" in raw_args or JSON_MODE:
        color_init(strip=True)
    args = [a for a in raw_args if a not in ("--json", "--no-color")]

    if len(args) == 2 and args[0] in ("address", "email", "url", "scan"):
        mode, arg = args
        return {
            "address": run_address_check,
            "email": run_email_check,
            "url": run_url_check,
            "scan": run_secrets_scan,
        }[mode](arg)

    if len(args) == 1 and args[0] == "paste":
        return run_email_check_from_paste(sys.stdin.read())

    if args:
        ui.print_error(f"Unknown mode '{args[0]}'. Use: address | email | paste | url | scan")
        return 2

    while True:
        interactive_menu()
        print()
        input("  Press Enter to return to the menu...")
        print()


if __name__ == "__main__":
    sys.exit(main())