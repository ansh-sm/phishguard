"""Automated CLI and REST API integration tests for Session 9 (Threat Feeds & Executive Reports)."""

from unittest.mock import patch
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from phishguard.cli import app
from phishguard.feeds import (
    FeedSource,
    FeedSyncResult,
    IndicatorType,
    ThreatFeedIngester,
    ThreatFeedRepository,
    ThreatIndicator,
)
from phishguard.server.app import app as fastapi_app

runner = CliRunner()
client = TestClient(fastapi_app, headers={"X-API-Key": "test-key"})


def test_cli_feed_sync_and_search():
    """Verify CLI 'feed sync' and 'feed search' commands."""
    mock_sync = [
        FeedSyncResult(
            source=FeedSource.URLHAUS,
            status="SUCCESS",
            total_ingested=25,
            new_indicators=20,
            duration_ms=45.2,
        )
    ]
    mock_ind = [
        ThreatIndicator(
            value="malicious-paypal-update.com",
            indicator_type=IndicatorType.DOMAIN,
            source=FeedSource.URLHAUS,
            threat_type="credential_harvest",
            confidence=95.0,
            first_seen="2026-11-30T00:00:00Z",
            last_seen="2026-11-30T00:00:00Z",
        )
    ]

    with patch.object(ThreatFeedIngester, "sync_all", return_value=mock_sync):
        res_sync = runner.invoke(app, ["feed", "sync", "--source", "urlhaus"])
        assert res_sync.exit_code == 0
        assert "URLHAUS" in res_sync.output
        assert "SUCCESS" in res_sync.output

    with patch.object(ThreatFeedRepository, "search", return_value=mock_ind):
        res_search = runner.invoke(app, ["feed", "search", "paypal-update"])
        assert res_search.exit_code == 0
        assert "malicious-paypal-update.com" in res_search.output
        assert "URLHAUS" in res_search.output
        assert "creden" in res_search.output


def test_cli_feed_export_and_stats(tmp_path):
    """Verify CLI 'feed export' to file and 'feed stats' telemetry display."""
    out_file = tmp_path / "blocklist.rpz"
    res_export = runner.invoke(app, ["feed", "export", "--format", "rpz", "--output", str(out_file)])
    assert res_export.exit_code == 0
    assert out_file.exists()

    res_stats = runner.invoke(app, ["feed", "stats"])
    assert res_stats.exit_code == 0
    assert "Threat Feed Database Telemetry" in res_stats.output


def test_cli_report_shift_handoff_and_executive(tmp_path):
    """Verify CLI 'report shift-handoff' and 'report executive' generation."""
    handoff_file = tmp_path / "shift_handoff.md"
    res_handoff = runner.invoke(app, [
        "report", "shift-handoff",
        "--outgoing", "Alice-Lead",
        "--incoming", "Bob-Lead",
        "--output", str(handoff_file),
    ])
    assert res_handoff.exit_code == 0
    assert handoff_file.exists()
    assert "Alice-Lead" in handoff_file.read_text(encoding="utf-8")

    exec_file = tmp_path / "ciso_briefing.md"
    res_exec = runner.invoke(app, [
        "report", "executive",
        "--period", "Last 14 Days",
        "--output", str(exec_file),
    ])
    assert res_exec.exit_code == 0
    assert exec_file.exists()
    assert "Last 14 Days" in exec_file.read_text(encoding="utf-8")


def test_api_feeds_endpoints():
    """Verify REST API threat feed ingestion, search, and blocklist export endpoints."""
    mock_sync = [
        FeedSyncResult(
            source=FeedSource.URLHAUS,
            status="SUCCESS",
            total_ingested=12,
            new_indicators=10,
            duration_ms=30.0,
        )
    ]
    with patch.object(ThreatFeedIngester, "sync_all", return_value=mock_sync):
        resp_sync = client.post("/api/feeds/sync", json={"source": "urlhaus"})
        assert resp_sync.status_code == 200
        assert resp_sync.json()[0]["source"] == "URLHAUS"

    resp_stats = client.get("/api/feeds/stats")
    assert resp_stats.status_code == 200
    assert "total_indicators" in resp_stats.json()

    resp_search = client.get("/api/feeds/search?query=test")
    assert resp_search.status_code == 200
    assert isinstance(resp_search.json(), list)

    resp_export = client.get("/api/feeds/export?format=rpz")
    assert resp_export.status_code == 200
    assert "$TTL" in resp_export.text


def test_api_reports_endpoints():
    """Verify REST API shift handoff and CISO executive report endpoints."""
    # JSON shift handoff
    resp_handoff_json = client.get("/api/reports/shift-handoff")
    assert resp_handoff_json.status_code == 200
    data = resp_handoff_json.json()
    assert "shift_name" in data
    assert "handover_checklist" in data

    # Markdown shift handoff
    resp_handoff_md = client.get("/api/reports/shift-handoff?format=markdown")
    assert resp_handoff_md.status_code == 200
    assert "# 🛡️ SOC Shift Handoff Briefing" in resp_handoff_md.text

    # JSON CISO briefing
    resp_ciso_json = client.get("/api/reports/executive?period=Last%207%20Days")
    assert resp_ciso_json.status_code == 200
    ciso_data = resp_ciso_json.json()
    assert ciso_data["reporting_period"] == "Last 7 Days"
    assert "prevented_financial_exposure_usd" in ciso_data

    # Markdown CISO briefing
    resp_ciso_md = client.get("/api/reports/executive?format=markdown")
    assert resp_ciso_md.status_code == 200
    assert "# 🏛️ CISO Cybersecurity Executive Briefing" in resp_ciso_md.text
