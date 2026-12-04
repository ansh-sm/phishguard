# Changelog

All notable changes to **PhishGuard SOC** are documented in this file.

## [1.0.0] - Production Release

### Session 11 — Platform Diagnostics & Production Release Hardening
- Added `SystemDiagnostics` (`src/phishguard/diagnostics.py`) checking Python runtime, core dependencies, YAML detection rules, sample corpus, and SQLite WAL repositories.
- Added `phishguard doctor [--json]` CLI command and `GET /api/doctor` FastAPI endpoint.
- Bumped package version to `1.0.0`, added `workflow_dispatch` to GitHub Actions CI, and configured `asyncio_default_fixture_loop_scope = "function"` in `pyproject.toml`.

### Session 10 — Golden Corpus Benchmark & Autonomous SOAR Orchestrator
- Implemented `BenchmarkRunner` (`src/phishguard/benchmark/`) with binary Confusion Matrix (`TP/FP/TN/FN`), Precision, Recall, F1-Score, FPR, and P50/P95/P99 latency profiling.
- Implemented `SoarOrchestrator` (`src/phishguard/soar/orchestrator.py`) for policy-driven automated triage, case creation, IOC quarantine, and multi-platform remediation generation in Dry-Run or Live mode.
- Added `phishguard benchmark run`, `phishguard orchestrate`, `POST /api/benchmark/run`, `POST /api/orchestrate`, and Web Console tabs (`Benchmark`, `SOAR Orchestrator`).

### Session 9 — Threat Intelligence Feeds & SOC Executive Reporting
- Implemented `ThreatFeedIngester`, `ThreatFeedRepository`, and `BlocklistExporter` (`src/phishguard/feeds/`) supporting Abuse.ch URLhaus, OpenPhish, BIND9 RPZ, Snort/Suricata, Palo Alto EDL, and MISP JSON.
- Implemented `ExecutiveReporter` (`src/phishguard/reporters/executive.py`) for SOC Shift Handoff dossiers and CISO Strategic Briefings.

### Session 8 — Dynamic URL Detonation Sandbox & SOC Case Management
- Implemented `UrlDetonator` (`src/phishguard/sandbox/`) for redirect chain tracing, credential-harvesting DOM inspection, and brand clone detection.
- Implemented `CaseManager` (`src/phishguard/cases/`) for SQLite-backed SOC incident lifecycle management (`NEW` -> `IN_TRIAGE` -> `CONTAINED` -> `CLOSED_*`).

### Session 7 — AI Cognitive Triage & Live DNS Spoofing Audit
- Implemented `AiTriageEngine` (`src/phishguard/ai/`) classifying 10 phishing intent categories and psychological manipulation tactics.
- Implemented `DnsPolicyValidator` (`src/phishguard/forensics/dns_validator.py`) for live SPF, DMARC, and MX policy verification.

### Sessions 1–6 — Core Detection Pipeline, Rules, Alerting, SOAR, SIEM & Attack Graphs
- RFC 5322/2045 `.eml` parser, Received hop tracer, SPF/DKIM/DMARC parser, lookalike/homoglyph detector, URL defanging, Quishing detector, Attachment & YARA binary scanner.
- Async URLhaus, PhishTank, VirusTotal v3, and AlienVault OTX threat intel pipeline with SQLite TTL cache.
- Custom YAML rules engine, Slack/Discord/Teams/HMAC alerting, M365/GAM/EDR/Firewall SOAR playbooks, Splunk/Elastic/Sentinel SIEM forwarders, Campaign Clustering & Mermaid Attack Graphs, FastAPI Web Console, and Docker stack.
