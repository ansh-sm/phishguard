# PhishGuard

Automated email phishing triage, forensic analysis, and threat intelligence toolkit for security operations.

[![Python 3.11+](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13%20%7C%203.14-blue.svg)](https://www.python.org/)
[![Release](https://img.shields.io/badge/release-v1.0.0-brightgreen.svg)](CHANGELOG.md)
[![Tests](https://img.shields.io/badge/tests-155%20passed-brightgreen.svg)]()
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

PhishGuard parses raw `.eml` messages, inspects headers, URLs, QR codes, and attachments, enriches indicators against threat intelligence feeds, scores risk across multiple vectors, and outputs actionable triage reports, SIEM events, and containment playbooks.

---

## Features

- **Email & Header Forensics**: RFC 5322/2045 MIME parsing, reverse `Received:` hop traversal with latency deltas, RFC 1918 vs. public IP classification, SPF/DKIM/DMARC evaluation, live DNS policy audits, display-name mismatch detection, Punycode/homoglyph checks, and Levenshtein brand typosquatting detection.
- **URL, Quishing & DOM Analysis**: URL defanging/refanging, anchor-text vs. `href` mismatch detection, IP-literal and encoded-URL unwrapping, Shannon entropy scoring, QR code (quishing) detection, and a headless URL sandbox for redirect chains and credential-harvesting forms.
- **Attachment & Binary Inspection**: Magic-byte vs. MIME verification, double-extension checks, in-memory ZIP inspection, VBA macro detection, and YARA-style binary signature scanning.
- **Threat Intelligence & Feeds**: Async enrichment via Abuse.ch URLhaus, PhishTank, VirusTotal v3, and AlienVault OTX backed by a SQLite TTL cache (plus `--offline` air-gapped mode). Includes bulk feed ingestion (`urlhaus`, `openphish`) and blocklist exports for BIND9 RPZ, Snort/Suricata, Palo Alto EDL, and MISP.
- **Scoring, Rules & Cognitive Triage**: Weighted 0–100 scoring across header, URL, attachment, and content vectors, MITRE ATT&CK technique mapping, custom YAML detection rules, and NLP-based intent/urgency triage.
- **SOAR, Case Management & SIEM**: SQLite WAL incident database and case queue (`NEW` -> `IN_TRIAGE` -> `CONTAINED` -> `CLOSED`), policy-driven playbook orchestrator (`--dry-run` / `--execute`), M365/GAM/EDR/Firewall remediation script generation, Splunk HEC / Elastic ECS / Azure Sentinel forwarders, campaign clustering, and Slack/Discord/Teams webhook alerts.
- **CLI, REST API & Web UI**: Typer + Rich terminal interface, FastAPI server with OpenAPI docs, single-page web console, shift-handoff / CISO markdown reports, and a golden-corpus benchmark runner.

---

## Installation

```bash
git clone https://github.com/ansh-sm/phishguard.git
cd phishguard

python -m venv .venv
source .venv/bin/activate  # Windows: .\.venv\Scripts\activate

pip install -e ".[dev]"
```

Verify the environment and local SQLite repositories:

```bash
phishguard doctor
```

---

## Quick Start

Scan a single email (offline mode skips external API calls):

```bash
phishguard scan samples/phishing_account_alert.eml --offline
```

Export HTML and SIEM JSON reports:

```bash
phishguard scan samples/phishing_account_alert.eml --html report.html --json-out event.json
```

Start the web console and REST API (`http://127.0.0.1:8000` and `/docs`):

```bash
phishguard serve --host 127.0.0.1 --port 8000
```

---

## CLI Reference

### Triage & Forensics

```bash
# Batch scan a directory
phishguard scan-dir samples/

# Extract IOCs as CSV or STIX 2.1 bundle
phishguard export-iocs samples/phishing_account_alert.eml --format stix --output bundle.json

# Cognitive intent & social engineering analysis
phishguard triage-intent samples/phishing_account_alert.eml

# Live DNS SPF/DMARC/MX audit
phishguard dns-check paypal.com --ip 198.51.100.23

# Detonate a suspicious URL and inspect landing DOM
phishguard sandbox "http://suspicious-login.xyz/auth.php" --json

# Generate synthetic test emails (credential-harvest, bec, quishing, macro-invoice, benign)
phishguard generate-sample --lure credential-harvest --output test_cred.eml
```

### Rules, Feeds & Threat Hunting

```bash
# Evaluate custom YAML detection rules against samples
phishguard test-rules --rules-dir rules/ --samples-dir samples/

# Sync threat feeds, search indicators, and export blocklists
phishguard feed sync --source urlhaus
phishguard feed search paypal-update
phishguard feed export --format rpz --output phishguard.rpz

# Query historical incidents and correlated campaigns
phishguard hunt --stats
phishguard hunt --query "paypal"
phishguard campaign-hunt --min-size 1 --mermaid
phishguard graph samples/phishing_account_alert.eml --format mermaid
```

### SOAR, Cases, SIEM & Reporting

```bash
# Generate M365, Google Workspace, EDR KQL, or firewall containment scripts
phishguard remediate samples/phishing_account_alert.eml --platform all

# Run policy-driven SOAR orchestration (dry-run by default; pass --execute for live)
phishguard orchestrate samples/phishing_account_alert.eml
phishguard orchestrate samples/phishing_account_alert.eml --execute --analyst "soar-bot"

# Manage SOC incident cases
phishguard case create samples/phishing_account_alert.eml --analyst "tier1"
phishguard case list --status IN_TRIAGE
phishguard case view CASE-20261125-9A4B --dossier
phishguard case update CASE-20261125-9A4B --status CONTAINED --note "Blocked at perimeter."

# Forward an incident to Splunk HEC or Elasticsearch (ECS 8.x)
phishguard forward samples/phishing_account_alert.eml --target splunk --url "https://splunk.corp:8088/services/collector/event" --token "HEC_TOKEN"

# Generate shift-handoff and executive reports
phishguard report shift-handoff --outgoing "Alice" --incoming "Bob" --output handoff.md
phishguard report executive --period "Last 30 Days" --output executive.md
```

### Daemon, Benchmarking & Diagnostics

```bash
# Watch an IMAP abuse mailbox and quarantine flagged messages
phishguard watch --server imap.company.com --user abuse@company.com --quarantine Quarantine --interval 60

# Run golden-corpus benchmark (confusion matrix, F1, P95 latency)
phishguard benchmark run --corpus samples --synthetic --output benchmark.md

# Check runtime, rules, samples, and SQLite storage health
phishguard doctor
```

---

## Docker

```bash
# Web console & REST API
docker-compose up -d phishguard-api

# Full stack including IMAP mailbox watcher
docker-compose --profile watcher up -d
```

---

## Project Structure

```text
phishguard/
├── pyproject.toml
├── CHANGELOG.md
├── Dockerfile
├── docker-compose.yml
├── rules/                      # YAML detection rules
├── samples/                    # Sample .eml corpus
├── tests/                      # Pytest suite (155 tests)
└── src/phishguard/
    ├── cli.py                  # Typer CLI entry point
    ├── diagnostics.py          # System health checks (phishguard doctor)
    ├── models/                 # Pydantic schemas (email, forensics, report)
    ├── parser/                 # RFC 5322/2045 .eml parser
    ├── forensics/              # Headers, auth, spoofing, URLs, attachments, YARA, DNS, quishing, IOCs
    ├── ai/                     # Cognitive intent & urgency heuristics
    ├── intel/                  # URLhaus, PhishTank, VirusTotal, OTX clients & SQLite TTL cache
    ├── feeds/                  # Bulk threat feed ingestion & RPZ/Snort/EDL/MISP exporters
    ├── rules/                  # YAML rule loader & evaluator
    ├── engine/                 # Weighted scorer, narrative builder & MITRE ATT&CK mapper
    ├── sandbox/                # Headless URL detonation & DOM inspector
    ├── cases/                  # SQLite case management queue
    ├── soar/                   # Remediation script generator & playbook orchestrator
    ├── siem/                   # Splunk HEC, Elastic ECS & Sentinel forwarders
    ├── alerts/                 # Slack, Discord, Teams & webhook dispatcher
    ├── hunting/                # Attack graph builder & campaign clustering
    ├── storage/                # SQLite WAL incident database
    ├── watcher/                # IMAP abuse-mailbox daemon
    ├── generator/              # Synthetic .eml lure generator
    ├── benchmark/              # Golden-corpus confusion matrix & latency profiler
    ├── reporters/              # Terminal, JSON, HTML & executive markdown reporters
    └── server/                 # FastAPI REST API & web console
```

---

## Testing

```bash
pytest -v
```

```text
155 passed, 1 warning in 14.32s
```

---

## License

[MIT](LICENSE)


## API authentication and URL analysis

Set a strong, randomly generated `PHISHGUARD_API_KEY` before starting the web server.
Requests to `/api/*` other than `/api/health` require the `X-API-Key` header.
Without a configured key, protected endpoints return 503. The dashboard prompts
for the key and retains it in memory until the page is reloaded.

For example, in PowerShell

```powershell
$env:PHISHGUARD_API_KEY = python -c "import secrets; print(secrets.token_urlsafe(32))"
phishguard serve --host 127.0.0.1 --port 8000
```

Use TLS and an authenticated reverse proxy for remote access. Configure request
body limits at the proxy as well. The analysis pipeline accepts up to 10 MiB
per email. URL analysis resolves and pins public addresses per hop, verifies TLS,
and limits response size. Failed or blocked fetches return `INDETERMINATE`.
Use an isolated network environment for untrusted URLs. Application-level
checks cannot replace egress controls.
