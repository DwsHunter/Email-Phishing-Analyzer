# 📧 Email Phishing Analyzer

A Python CLI tool for analyzing suspicious `.eml` files and producing structured phishing reports — covering authentication checks, header anomalies, IP reputation, URL scanning, attachment hashing, keyword detection, and a weighted risk score.

![Python](https://img.shields.io/badge/Python-3.8+-blue?style=flat-square&logo=python&logoColor=white)
![Version](https://img.shields.io/badge/Version-3.1.0-brightgreen?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-yellow?style=flat-square)

---

## What It Does

Feed it a `.eml` file and it produces a color-coded terminal report covering every layer of the email:

```
python3 analyzer.py suspicious.eml
```

<p align="center">
  <img src="docs/images/report.svg" alt="Terminal report for a phishing sample: failed SPF/DKIM/DMARC, Reply-To mismatch, brand impersonation, a disguised .pdf.exe attachment and a 100/100 risk score" width="820">
  <br><sub>Real output for <code>tests/samples/phish_html.eml</code> with <code>--offline</code> (no API keys needed).</sub>
</p>

---

## What's New in v3.1.0

- **Finds more of the attack.** Links hidden in HTML (`<a href>`) are now extracted, HTML entities are decoded, and the `Received-SPF` header is used when `Authentication-Results` is missing.
- **Attachments are scored.** Each risky attachment adds to the score; a disguised double extension like `invoice.pdf.exe` is flagged, and every attachment gets a SHA-256 with a ready VirusTotal link.
- **Better sender checks.** The real sending IP is taken from the `Received` chain (private and reserved addresses are skipped), and brand impersonation is checked against the sender's domain, not just the display name.
- **Safe for scripts and pipelines.** No prompts or health check when there is no terminal, clear exit codes, `NO_COLOR`, and `--version`.
- **Private by default.** VirusTotal is lookup-only; URLs are only submitted (which makes them public) with `--vt-submit`. `--max-urls` caps the lookups, and a rate limit stops the scan cleanly.
- **Safer setup.** The API-key config file is created readable only by you, and the tool no longer tries to `pip install` anything itself.
- **`-o txt`** saves the same report you see in the terminal.
- **Tested.** 15 offline tests with sample emails (`python -m pytest`).

---

## What It Checks

**Authentication**
Parses SPF, DKIM, and DMARC directly from the `Authentication-Results` header. Flags fail, softfail, and none results with color coding.

**Header Anomalies**
Detects Reply-To / From domain mismatches, missing Message-ID headers, and display name impersonation of known brands (PayPal, Apple, Google, Microsoft, etc.).

**Sender IP Reputation**
Queries AbuseIPDB for abuse confidence score, country, ISP, total report count, last reported date, and Tor exit node status.

**URL Extraction & Scanning**
Extracts URLs from the text **and from the HTML links (`href`)** — phishing mails usually hide the real target behind link text — and looks each one up on the VirusTotal API v3 for a malicious / suspicious / harmless breakdown (at most 10 by default, `--max-urls`; it stops cleanly at the free-tier rate limit). URLs VirusTotal has never seen are **not** submitted unless you pass `--vt-submit`: a submission is shared with the VirusTotal community and phishing links often contain the recipient's address or a token. Pre-built VT links are shown even in offline mode.

**Attachment Analysis**
Lists every attachment with filename, content type, size in bytes, MD5 and SHA-256. Flags high-risk types (`.exe`, `.bat`, `.ps1`, `.vbs`, `.js`, `.scr`, `.hta`, `.lnk`, `.iso`, `.one`, `.html`, macro-enabled Office files, etc.) and disguised double extensions (`invoice.pdf.exe`), counts them in the risk score, and gives a VirusTotal link for each hash.

**Keyword Detection**
Scans the subject and body across 8 categories:

| Category | Examples |
|:---|:---|
| 💰 Financial | account, wire transfer, credit card, invoice |
| 🔑 Personal Info | password, SSN, PIN, bank account number |
| 🚨 Urgent Action | urgent, act immediately, failure to act |
| ⚖️ Threats | legal action, suspended account, lawsuit |
| 🎭 Fake Brands | paypal, apple, microsoft, amazon, google |
| ⚙️ Tech Terms | security patch, account locked, data breach |
| 👆 Social Engineering | click here, download now, open attachment |
| 🎁 Rewards | free gift, winner, claim now, gift card |

**Weighted Risk Score**
Produces a 0–100 score with a visual progress bar, a per-factor breakdown, and a final verdict.

---

## Risk Score

| Score | Verdict |
|:---|:---|
| 70 – 100 | HIGH RISK — likely phishing |
| 40 – 69 | MEDIUM RISK — suspicious |
| 15 – 39 | LOW RISK — minor indicators |
| 0 – 14 | CLEAN — no significant indicators |

**Score factors and weights:**

| Factor | Points |
|:---|:---|
| SPF / DKIM / DMARC fail or none | +10 each |
| Header anomaly (mismatch, spoofing, missing ID) | +15 each |
| IP abuse confidence > 75% | +20 |
| IP abuse confidence 25–75% | +10 |
| Tor exit node | +10 |
| Malicious URL confirmed by VirusTotal | +20 per URL |
| High-risk or double-extension attachment | +20 each (max +40) |
| Keyword hits | +2 to +15 per category |

---

## Requirements

Python 3.8 or higher and one optional dependency (needed only for the API lookups):

```bash
pip install requests
```

The tool works fully offline without any API keys — VirusTotal and AbuseIPDB checks are skipped gracefully with clear messaging.

---

## Installation

```bash
git clone https://github.com/DwsHunter/Email-Phishing-Analyzer.git
cd Email-Phishing-Analyzer
pip install -r requirements.txt
```

---

## API Keys (Optional)

Two free API integrations extend what the tool can detect:

- **VirusTotal** — scan URLs against 90+ antivirus engines → https://www.virustotal.com/gui/join-us  *(500 lookups/day free)*
- **AbuseIPDB** — check sender IP reputation → https://www.abuseipdb.com/register  *(1,000 lookups/day free)*

Run the setup wizard once to save your keys:

```bash
python3 analyzer.py --setup
```

Keys are stored in `~/.epa_config` with restricted permissions (chmod 600). Alternatively set environment variables:

```bash
export VT_API_KEY="your_key"
export ABUSEIPDB_API_KEY="your_key"
```

---

## First Run

On the first launch from an interactive terminal the tool runs a startup check (piped or scripted runs, e.g. `-o json` into a SIEM, never stop at a prompt):

```
  STARTUP CHECK
  Checking your environment before running…

  ✓ Python version        Python 3.11
  ✓ Required packages     requests 2.32.5
  ✓ Internet              reachable
  ✓ Write permission      C:\Users\You — OK
  ⚠ Config file           not found (API keys not configured)

  API Keys
  VirusTotal :  ✗  not configured
  AbuseIPDB  :  ✗  not configured

  Set up API keys now? (Y/n):
```

It checks the Python version, the optional `requests` package, that VirusTotal / AbuseIPDB are reachable, write permissions, the config file and the API keys, and walks you through adding keys. After the first run it skips this check automatically (`--health` runs it again).

---

## Usage

```bash
# Basic — prints report to terminal
python3 analyzer.py suspicious.eml

# Save report as JSON
python3 analyzer.py suspicious.eml -o json

# Save report as both JSON and TXT
python3 analyzer.py suspicious.eml -o both

# Offline mode — skip all API calls
python3 analyzer.py suspicious.eml --offline

# Headers only — fast triage, skip body and attachments
python3 analyzer.py suspicious.eml --headers-only

# Print email body in the report
python3 analyzer.py suspicious.eml --show-body

# Guided interactive mode
python3 analyzer.py --interactive

# First-time API key setup
python3 analyzer.py --setup

# Test that your API keys are working
python3 analyzer.py --test-api

# Re-run the startup environment check
python3 analyzer.py --health
```

**All options:**

| Flag | Description |
|:---|:---|
| `file` | Path to `.eml` file |
| `-o json\|txt\|both` | Save report with timestamp |
| `--offline` | Skip all API calls |
| `--no-vt` | Skip VirusTotal only |
| `--no-ip` | Skip AbuseIPDB only |
| `--headers-only` | Headers analysis only |
| `--show-body` | Print email body in report |
| `--setup` | API key setup wizard |
| `--interactive` | Guided prompts |
| `--test-api` | Test API connectivity and key validity |
| `--health` | Re-run environment check |
| `--quiet` | Suppress banner and tips |
| `--vt-submit` | Submit URLs VirusTotal has not seen yet (shared publicly) |
| `--max-urls N` | Look up at most N URLs on VirusTotal (default 10) |
| `--version` | Print the version and exit |

`-o txt` writes the same report you see in the terminal (without colors); `-o json` writes the structured report. Reports are saved next to the `.eml` file. Set `NO_COLOR=1` to disable colors.

---

## Output Example

Text version of the same run (`-o txt` saves the same report without colors):

```
───────────────────────────────────────  AUTHENTICATION  ───────────────────────────────────────
  SPF                         softfail
  DKIM                        none
  DMARC                       fail
  Sender IP                   45.133.1.25
  From Domain                 paypa1-alert.example

──────────────────────────────────────  HEADER ANOMALIES  ──────────────────────────────────────
  ⚑  Reply-To domain (harvester.example) ≠ From domain (paypa1-alert.example)
  ⚑  Missing Message-ID — common in spoofed/bulk emails
  ⚑  Display name impersonates 'PayPal Security Team' but sender domain is paypa1-alert.example

───────────────────────────────────────  IP REPUTATION  ───────────────────────────────────────
  45.133.1.25  — lookup skipped (offline mode or no API key)

────────────────────────────────────  URLS & SCAN RESULTS  ────────────────────────────────────
  URL  https://login.paypa1-alert.example/verify?id=1&u=victim
       Skipped
       VT: https://www.virustotal.com/gui/url/aHR0cHM6Ly9sb2dpbi5wYXlwYTEtYWxlcnQuZXhhbXBsZS92ZXJpZnk_aWQ9MSZ1PXZpY3RpbQ


────────────────────────────────────────  ATTACHMENTS  ────────────────────────────────────────
  ⊞  invoice.pdf.exe
     Type: application/octet-stream  Size: 32 bytes  MD5: 18075b2c9f0f300bee209744a8bec353
     SHA-256: 34b9348ecccb09747637e5bdaa744e48362a9e684b260766e49868f2e50cecab
     ⚠ disguised double extension (.pdf.exe)
  💡 TIP: Look it up on VT: https://www.virustotal.com/gui/file/34b9348ecccb09747637e5bdaa744e48362a9e684b260766e49868f2e50cecab

────────────────────────────────────  SUSPICIOUS KEYWORDS  ────────────────────────────────────
  💰  Financial                    account
  🔑  Personal Info                password
  🚨  Urgent Action                urgent, verify
  ⚖️  Threats And Intimidation     legal action

════════════════════════════════════════════════════════════════════════════════════════════════
  RISK SCORE  100/100   HIGH RISK — likely phishing
  ▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓▓
════════════════════════════════════════════════════════════════════════════════════════════════

  Score Breakdown:
  +10   SPF = softfail
  +10   DKIM = none
  +10   DMARC = fail
  +15   Header anomaly: Reply-To domain (harvester.example) ≠ From domain (paypa1-alert.example)
  +15   Header anomaly: Missing Message-ID — common in spoofed/bulk emails
  +15   Header anomaly: Display name impersonates 'PayPal Security Team' but sender domain is paypa1-alert.example
  +20   Attachment invoice.pdf.exe: disguised double extension (.pdf.exe)
  +4    Keywords [financial]: account
  +5    Keywords [personal_info]: password
  +12   Keywords [urgent_action]: urgent, verify
  +8    Keywords [threats_and_intimidation]: legal action
```

---

## Tips

Drop a `.eml` directly onto your terminal window to auto-fill the path.

Use `--offline` for fast first-pass triage before submitting anything to external APIs.

Use `-o json` to feed results into a SIEM, script, or case management system.

Attachment SHA-256 hashes come with a ready VirusTotal link.

SPF fail + DKIM none + DMARC fail + Reply-To mismatch in the same email is a near-certain phishing signal.

Use `--test-api` after setup to confirm your keys work before running a real investigation.

---

## Project Structure

```
Email-Phishing-Analyzer/
├── analyzer.py        # Full tool — single file, no extra modules
├── requirements.txt   # requests only (optional: offline analysis needs nothing)
├── tests/             # offline tests + sample .eml files (python -m pytest)
├── docs/images/       # README screenshot
├── LICENSE
└── README.md
```

---

## License

MIT — free to use, modify, and share.
