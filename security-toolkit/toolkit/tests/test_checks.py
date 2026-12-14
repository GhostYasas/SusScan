import datetime
import json
import pathlib
import subprocess
import sys

import pytest

from checks import whois_age
from checks.brand_lookalike import check_brand_lookalike
from checks.headers import check_auth_results
from checks.secrets import scan_directory
from checks.url import check_single_url
from core.scorer import score_findings

TOOLKIT_DIR = pathlib.Path(__file__).resolve().parent.parent


@pytest.mark.parametrize("domain", [
    "paypal.com.evil.net", "paypalsecuritycenter.com", "bank-of-america.com",
    "paypa1-security.com", "apple.com.evil.xyz", "microsoft-support.com",
    "arnazon.com", "micr0soft-login.com",
])
def test_lookalikes_are_flagged(domain):
    assert check_brand_lookalike(domain) is not None


@pytest.mark.parametrize("domain", [
    "apple.com", "appleid.apple.com", "amazonaws.com",
    "login.microsoftonline.com", "easy.com", "ample.com",
    "phase.com", "purchase.com", "gmail.com", "s3.amazonaws.com", "evil.com",
])
def test_real_domains_stay_quiet(domain):
    assert check_brand_lookalike(domain) is None


def test_confusable_outranks_fuzzy():
    assert "lookalike characters" in check_brand_lookalike("paypa1.com")["message"]


def test_cyrillic_a_is_flagged():
    assert check_brand_lookalike("p\u0430ypal.com") is not None


def test_bare_domain_still_gets_brand_check():
    assert any(f["severity"] == "high" for f in check_single_url("paypa1.com/login"))


def test_invalid_ipv4_is_not_treated_as_ip():
    assert not any("raw IP" in f["message"] for f in check_single_url("http://999.999.999.999/"))


def test_valid_ipv4_is_flagged():
    assert any("raw IP" in f["message"] for f in check_single_url("http://10.0.0.1/"))


def test_dmarc_none_is_reported():
    _, findings = check_auth_results("mx.example.com; spf=pass; dmarc=none", "example.com")
    assert any("DMARC" in f["message"] for f in findings)


def test_unaligned_dkim_is_reported():
    _, findings = check_auth_results("mx.example.com; dkim=pass header.d=other.net", "example.com")
    assert any("not aligned" in f["message"] for f in findings)


@pytest.mark.parametrize("header", [
    "-----BEGIN PRIVATE KEY-----",
    "-----BEGIN RSA PRIVATE KEY-----",
])
def test_private_key_header_does_not_crash(tmp_path, header):
    (tmp_path / "key.pem").write_text(header + "\nMIIabc\n-----END PRIVATE KEY-----\n")
    assert scan_directory(str(tmp_path))


def test_young_domain_is_high(monkeypatch):
    monkeypatch.setattr(
        whois_age, "_creation_date",
        lambda d: datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=3),
    )
    assert whois_age.check_domain_age("example.com")["severity"] == "high"


def test_old_domain_is_quiet(monkeypatch):
    monkeypatch.setattr(
        whois_age, "_creation_date",
        lambda d: datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=4000),
    )
    assert whois_age.check_domain_age("example.com") is None


def test_one_high_finding_reaches_high_tier():
    assert score_findings([{"severity": "high", "message": "x"}])["score"] >= 45


def test_many_low_findings_do_not_saturate():
    findings = [{"severity": "low", "message": f"low {i}"} for i in range(20)]
    assert score_findings(findings)["score"] < 100


def test_duplicate_findings_are_deduped():
    assert len(score_findings([{"severity": "high", "message": "same"}] * 3)["findings"]) == 1


def test_json_output_is_valid():
    proc = subprocess.run(
        [sys.executable, "main.py", "--json", "url", "paypa1.com/login"],
        capture_output=True, text=True, cwd=TOOLKIT_DIR,
    )
    assert json.loads(proc.stdout)["exit_code"] == 2 and proc.returncode == 2


def test_clean_url_exits_zero():
    proc = subprocess.run(
        [sys.executable, "main.py", "--json", "url", "apple.com"],
        capture_output=True, text=True, cwd=TOOLKIT_DIR,
    )
    assert proc.returncode == 0

@pytest.mark.parametrize("url", ["http://[abc", "http://a.com:99999"])
def test_malformed_url_does_not_crash(url):
    assert check_single_url(url)
