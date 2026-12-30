# phishing-analyzer

A command line analyser for email files that answers one question with evidence: is this message a phishing attempt, and why? It parses the raw `.eml`, checks SPF, DKIM and DMARC, extracts every indicator of compromise, and turns the whole picture into a weighted risk score with a JSON and Markdown report.

![Python](https://img.shields.io/badge/python-3.8%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

## Why this exists

A suspicious email is easy to forward and hard to argue about. Saying "it looks fake" is not a finding. `phishing-analyzer` produces the evidence chain an analyst needs: which authentication check failed, which domain is a typosquat, which link hides behind different text, which attachment is executable, and how much all of that adds up to.

## Features

- **Full `.eml` parsing**: headers, sender and reply addresses, `Received` chain with hop addresses, plain text and HTML bodies, links, forms and attachments with sizes and SHA-256 hashes.
- **Authentication checks**: SPF, DKIM and DMARC verdicts read from `Authentication-Results` and `Received-SPF`, plus live DNS lookups for the domain's SPF record, `_dmarc` policy and any DKIM selector you pass.
- **DNS over HTTPS**: record lookups go through Cloudflare or Google DoH with a local cache, so it works on hosts where plain DNS is blocked.
- **IOC extraction**: URLs, domains, public IP addresses, email addresses and MD5/SHA-1/SHA-256 hashes, with defanged input support (`hxxp`, `[.]`, `[at]`) refanged before matching.
- **Weighted risk score**: 17 rules across authentication, header anomalies, link deception, attachment type, urgency and credential language, capped at 100 with four verdict bands.
- **Two report formats**: structured JSON for pipelines and a Markdown report with the risk table, message table, authentication table and IOC lists.
- **Batch mode** for a whole folder of samples.
- **Zero runtime dependencies**, Python standard library only.

## Installation

```bash
git clone https://github.com/MohamedAbuAl-Saud/phishing-analyzer.git
cd phishing-analyzer
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

`requirements.txt` installs the test runner only; the tool itself has no runtime dependencies.

## Usage

### Analyze one message

```bash
python3 -m phishing_analyzer analyze tests/fixtures/phishing-paypal.eml --json-out reports/report.json --md-out reports/report.md
```

```
file: phishing-paypal.eml
from: paypal <billing@paypa1.top>
subject: Urgent: your account will be closed within 24 hours
auth: spf=fail dkim=none dmarc=fail
iocs: urls=2 domains=2 ips=1 hashes=0
risk: 100/100 (CRITICAL)
  HIGH     +20  Lookalike domain of paypal
  HIGH     +18  SPF failed for the sending domain
  HIGH     +15  DMARC alignment failed
  HIGH     +15  Attachment is an executable or script
  MEDIUM   +12  Reply-To points at a different domain
  MEDIUM   +12  Link points at a raw IP address
  MEDIUM   +10  Brand name shown but sent from another domain
  MEDIUM   +10  Visible link text shows a different site
  MEDIUM   +10  HTML form posts to an external domain
  MEDIUM   +8   Message asks for credentials or payment data
  LOW      +6   Domain uses a TLD often abused for phishing
  LOW      +5   Message uses urgency pressure
```

A legitimate notification from the same tool set scores zero:

```bash
python3 -m phishing_analyzer analyze tests/fixtures/legit-github.eml
```

```
file: legit-github.eml
from: GitHub <notifications@github.com>
subject: [MohamedAbuAl-Saud/recon-toolkit] New star
auth: spf=pass dkim=pass dmarc=pass
iocs: urls=1 domains=1 ips=0 hashes=0
risk: 0/100 (LOW)
```

### Batch mode

```bash
python3 -m phishing_analyzer batch samples/ --json-out batch.json
```

### Options

| Flag | Effect |
| --- | --- |
| `--no-dns` | Skip DNS lookups and rely on the message headers only, for offline triage |
| `--selector NAME` | Also look up `NAME._domainkey.<domain>` for a DKIM public key |
| `--json-out PATH` | Write the machine readable report |
| `--md-out PATH` | Write the Markdown report |
| `--quiet` | Suppress the console summary |

## Screenshots

Phishing sample, scored critical:

![Phishing sample](docs/screenshots/analyze-phishing.png)

Legitimate sample, scored low:

![Legitimate sample](docs/screenshots/analyze-legit.png)

Batch mode over a folder:

![Batch mode](docs/screenshots/batch.png)

Test suite:

![Tests](docs/screenshots/tests.png)

## Risk model

| Points | Verdict | Meaning |
| --- | --- | --- |
| 70-100 | CRITICAL | Multiple independent indicators agree; treat as malicious |
| 45-69 | HIGH | Strong evidence, needs immediate verification with the sender |
| 20-44 | MEDIUM | Suspicious, verify out of band before acting |
| 0-19 | LOW | Nothing in the message contradicts a legitimate origin |

| Rule | Points | Severity |
| --- | --- | --- |
| Lookalike domain of a known brand | 20 | high |
| SPF failed | 18 | high |
| DMARC alignment failed | 15 | high |
| Executable or script attachment | 15 | high |
| Punycode domain | 15 | medium |
| Reply-To on another domain | 12 | medium |
| Link to a raw IP address | 12 | medium |
| DKIM failed | 12 | medium |
| Display name spoofing | 10 | medium |
| Visible link text shows another site | 10 | medium |
| HTML form posts to an external domain | 10 | medium |
| Credential or payment request | 8 | medium |
| URL shortener in the body | 8 | low |
| Return-Path mismatch | 8 | low |
| No DMARC record published | 6 | low |
| Suspicious TLD | 6 | low |
| Urgency language | 5 | low |

## Report structure

```json
{
  "tool": "phishing-analyzer",
  "version": "1.0.0",
  "source_file": "tests/fixtures/phishing-paypal.eml",
  "message": {"from_address": "billing@paypa1.top", "from_domain": "paypa1.top", "subject": "..."},
  "authentication": {"results": {"spf": {"status": "fail"}, "dkim": {"status": "none"}, "dmarc": {"status": "fail"}}},
  "indicators": {"urls": [], "domains": [], "ips": [], "emails": [], "hashes": {}},
  "risk": {"score": 100, "verdict": "critical", "findings": []}
}
```

Every finding carries `id`, `severity`, `points`, `title`, `detail` and `evidence`, so reports from different samples can be diffed or aggregated.

## Project layout

```
phishing_analyzer/
  cli.py           argument parsing, single and batch runs
  eml_parser.py    MIME parsing, header and body extraction, HTML links and forms
  auth_checks.py   SPF, DKIM and DMARC evaluation from headers and DNS
  dns_resolver.py  DNS over HTTPS client with cache and provider fallback
  ioc.py           defanging, URL, domain, IP, email and hash extraction
  scoring.py       weighted rules and verdict bands
  report.py        JSON and Markdown writers
tests/             unit tests and two sample messages
```

## Tests

```bash
python3 -m pytest tests -v
```

The suite covers MIME parsing on real sample messages, header and DNS authentication evaluation with a fake resolver, IOC extraction including defanged input, every scoring rule against a phishing and a legitimate sample, and both report writers.

## Disclaimer

This tool is for defensive analysis of email you are authorized to inspect. It performs DNS lookups for the sender domain, so running it on a message reveals your interest to that domain's DNS provider. Do not use it to analyse mail you have no right to read, and do not use the extracted indicators to contact or attack their operators.

## License

MIT, see [LICENSE](LICENSE).

## Author

Mohamed Abu Al-Saud Izzat
Telegram: @A_Y_TR

## Copyright

© 2026 Mohamed Abu Al-Saud Izzat. All rights reserved.
