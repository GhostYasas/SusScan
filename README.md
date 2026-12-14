# SusScan

<div align="center">
<img src="assets/banner.svg" alt="Animated scan of a phishing link, rated high risk, 84 out of 100" width="100%">

# 🛡️ Security Toolkit

**Investigate suspicious emails and links, and catch secrets before you commit them.**

![Python](https://img.shields.io/badge/Python-3-3776AB?logo=python&logoColor=white)
![Interface](https://img.shields.io/badge/Interface-CLI-2ea44f)
![Output](https://img.shields.io/badge/Output-Terminal%20%7C%20JSON-orange)

</div>

---

## 🎣 Can you spot the phish?

Pick your answer, then click to reveal.

**A.** `https://paypal.com/signin`<br>
**B.** `http://paypal.com.account-check.net/signin`<br>
**C.** `https://www.apple.com/store`

<details>
<summary><b>👉 Which one is the trap?</b></summary>
<br>

**B.** The real domain is `account-check.net`. The `paypal.com` in front is only a subdomain, added to fool you.

Check it yourself:

```bash
python main.py url http://paypal.com.account-check.net/signin
```

</details>

---
<div align="center">
  <img src="assets/preview.png" width="90%" alt="SusScan terminal preview">
</div>
<div align="center">
  <br>
## 🧰 Five tools in one

| | Tool | Command | Question it answers |
|---|---|---|---|
| 📧 | Address check | `address` | Is this sender address fake, disposable or an impostor? |
| 📨 | Email file analysis | `email` | Is this `.eml` file a phishing attempt? |
| 📋 | Pasted email analysis | `paste` | What about this text I copied or forwarded? |
| 🔗 | URL check | `url` | Is this link from a message, DM or QR code safe to trust? |
| 🔑 | Secrets scanner | `scan` | Am I about to commit a password or API key? |
</div>
## 🚀 Quick start

```bash
git clone https://github.com/YOUR_USERNAME/security-toolkit.git
cd security-toolkit
pip install -r requirements.txt
cd toolkit
python main.py
```

## 🎮 Usage

Run `python main.py` for the **interactive menu**, or go straight to a tool:

```bash
python main.py address someone@example.com
python main.py email path/to/file.eml
python main.py paste < forwarded_email.txt
python main.py url http://example.com/some/link
python main.py scan path/to/code/folder
```

When pasting in the menu, type `END` on its own line to finish.

| Flag | Effect |
|---|---|
| `--json` | Machine-readable results |
| `--no-color` | Plain text without ANSI colours |

## 🎬 See it in action

```text
$ python main.py url "http://paypa1-security.com@192.168.10.5:4444/login"

  RISK SCORE  [█████████████████████████░░░░░] 84/100
  HIGH RISK — this link looks malicious

  ✖ [HIGH] URL uses a raw IP address instead of a domain
  ✖ [HIGH] URL has '@' before the host, hiding the real destination
  ▲ [MEDIUM] URL uses a non-standard port (4444)
```

<sub>Output shortened for readability.</sub>

## 🔍 Every feature

### 📧 Address check
- Validates the format and length
- Checks that the domain resolves, and says so if you appear to be offline
- Looks for MX records, so you know the domain can receive mail
- Flags known disposable email providers
- Detects brand lookalike domains
- Warns about recently registered domains

### 📨 Email analysis (`email` and `paste`)

**Authentication and identity**
- Reads SPF, DKIM and DMARC results
- Checks that the DKIM signing domain and SPF envelope sender align with the `From` domain
- Flags `Reply-To` and `Return-Path` mismatches
- Catches display names that claim a brand while the domain imitates it

**Content and links**
- Extracts links from plain text and HTML, then checks each one
- Detects urgency and pressure language
- Detects requests for passwords, card details and other sensitive data
- Spots generic greetings such as "Dear Customer"
- Lists attachment names

**Forwarded emails:** `paste` recognises forwarded copies, skips the header checks that cannot run, and tells you it did.

### 🔗 URL check

| Red flag | Example |
|---|---|
| Raw IP address | `http://10.0.0.1/` |
| `@` trick | `http://real.com@evil.com/` |
| Link shortener | `bit.ly`, `tinyurl.com` |
| Punycode homograph | `xn--...` hosts |
| Non-standard port | `:4444` |
| Deep subdomain chain | `a.b.c.d.example.com` |
| Brand impersonation | `paypal.com.evil.net` |
| Newly registered domain | standalone `url` check |
| Missing scheme or malformed link | reported, never a crash |

### 🎭 Brand impersonation detector
- **Watches:** PayPal, Microsoft, Apple, Google, Amazon, Netflix, Bank of America, Chase, Facebook, Instagram, Dropbox, DocuSign, LinkedIn, Wells Fargo, eBay, Outlook and Gmail
- **Character swaps:** `paypa1`, `micr0soft`, `arnazon`
- **Foreign lookalike letters:** Cyrillic and Greek characters posing as Latin ones
- **Brand inside another domain:** `apple.com.evil.xyz`
- **Near misses and add-ons:** close spellings, prefixes and suffixes

### 🔑 Secrets scanner
- Finds AWS access and secret keys, Google API keys and Slack tokens
- Finds private key blocks and JWT-like tokens
- Finds generic API keys, hardcoded passwords and credentials in URLs
- Finds credentials jotted down in notes
- Reports file and line number
- **Redacts every match**, so full secrets never appear on screen
- Skips `.git`, `node_modules`, virtual environments, build folders and files over 2 MB

## 📊 How scoring works

```mermaid
flowchart LR
    A[Input] --> B[Checks] --> C[Findings] --> D[Score 0 to 100]
```

Findings weigh **45** (high), **15** (medium) or **5** (low). Each extra finding counts for less, so a pile of minor noise cannot max out the score. Duplicates are counted once.

| Score | Verdict | Exit code |
|---|---|---|
| 45 to 100 | 🔴 High risk | `2` |
| 20 to 44 | 🟡 Medium risk | `1` |
| 1 to 19 | 🔵 Low risk | `0` |
| 0 | 🟢 Clean | `0` |

Exit codes let you use the toolkit in scripts and CI pipelines. Input errors also return `2`.

## 🗂️ Project structure

```text
security-toolkit/
├── README.md
├── assets/
│   └── banner.svg           # Animated README banner
├── requirements.txt
└── toolkit/
    ├── main.py                  # CLI entry point
    ├── core/
    │   ├── ui.py                # Colours, banner, risk bar
    │   └── scorer.py            # Risk scoring
    ├── checks/
    │   ├── brand_lookalike.py   # Impersonation detector
    │   ├── email_address.py     # Address checks
    │   ├── headers.py           # SPF/DKIM/DMARC and sender checks
    │   ├── url.py               # Link analysis
    │   ├── whois_age.py         # Domain age
    │   ├── content.py           # Social engineering language
    │   └── secrets.py           # Secret patterns
    ├── parsers/
    │   └── email_parser.py      # .eml and pasted text
    └── tests/
        └── test_checks.py       # pytest suite
```

## 🧪 Tests

```bash
pip install pytest
pytest toolkit/tests
```

## ⚠️ Know the limits

- A clean result does **not** prove something is safe.
- Brand, disposable domain and secret pattern lists are small curated samples.
- URLs are never visited, so page content is not inspected.
- DNS and WHOIS lookups send the domain to external servers.
- No live threat intelligence such as VirusTotal or Safe Browsing.
- The secrets scanner can miss things or raise false alarms. Review findings manually.

## 🗺️ Ideas for the future

- [ ] Optional VirusTotal and Google Safe Browsing lookups
- [ ] Password breach check with Have I Been Pwned
- [ ] CSV export and scan history
