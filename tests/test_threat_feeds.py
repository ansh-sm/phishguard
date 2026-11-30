"""Automated unit and integration tests for threat intelligence feeds and blocklists."""

from pathlib import Path
import pytest
from phishguard.feeds import (
    BlocklistExporter,
    BlocklistFormat,
    FeedSource,
    FeedSyncResult,
    IndicatorType,
    ThreatFeedIngester,
    ThreatFeedRepository,
    ThreatIndicator,
)


@pytest.fixture
def temp_repo(tmp_path: Path) -> ThreatFeedRepository:
    """Fixture providing isolated ThreatFeedRepository with temporary SQLite database."""
    db_file = tmp_path / "test_feeds.db"
    return ThreatFeedRepository(db_path=db_file)


def test_feed_repository_crud(temp_repo: ThreatFeedRepository):
    """Verify storing, querying, and updating threat indicators."""
    ind1 = ThreatIndicator(
        value="malicious-phish-bank.xyz",
        indicator_type=IndicatorType.DOMAIN,
        source=FeedSource.URLHAUS,
        threat_type="credential_harvest",
        confidence=95.0,
        first_seen="2026-11-30T10:00:00Z",
        last_seen="2026-11-30T10:00:00Z",
        tags=["paypal", "bank_lure"],
    )

    inserted = temp_repo.upsert_indicator(ind1)
    assert inserted is True

    # Exact lookup
    found = temp_repo.lookup("malicious-phish-bank.xyz")
    assert found is not None
    assert found.indicator_type == IndicatorType.DOMAIN
    assert found.confidence == 95.0
    assert "paypal" in found.tags

    # Substring search
    results = temp_repo.search("phish-bank")
    assert len(results) == 1
    assert results[0].value == "malicious-phish-bank.xyz"

    # Telemetry stats
    stats = temp_repo.get_stats()
    assert stats["total_indicators"] == 1
    assert stats["by_type"]["DOMAIN"] == 1
    assert stats["by_source"]["URLHAUS"] == 1


def test_parse_urlhaus_csv(temp_repo: ThreatFeedRepository):
    """Verify parsing Abuse.ch URLhaus CSV export and deriving hosts."""
    sample_csv = (
        "# URLhaus Database export (recent)\n"
        "# ID,Dateadded,URL,URL_status,Last_online,Threat,Tags,Urlhaus_link,Reporter\n"
        '"1001","2026-11-30 08:30:00","http://185.220.101.5/dropped_payload.exe","online","2026-11-30 09:00:00","malware_download","exe,payload","https://urlhaus.abuse.ch/url/1001/","analyst1"\n'
        '"1002","2026-11-30 09:15:00","https://fake-login-office365.online/auth","online","2026-11-30 09:30:00","credential_harvest","m365,phish","https://urlhaus.abuse.ch/url/1002/","analyst2"\n'
    )

    ingester = ThreatFeedIngester(repo=temp_repo)
    indicators = ingester.parse_urlhaus_csv(sample_csv)

    # Expect 2 URLs + 2 derived hosts (1 IP + 1 DOMAIN) = 4 indicators
    assert len(indicators) == 4
    types = [i.indicator_type for i in indicators]
    assert IndicatorType.URL in types
    assert IndicatorType.IP in types
    assert IndicatorType.DOMAIN in types

    values = [i.value for i in indicators]
    assert "185.220.101.5" in values
    assert "fake-login-office365.online" in values


def test_parse_openphish_text(temp_repo: ThreatFeedRepository):
    """Verify parsing OpenPhish line-delimited plain text URL feed."""
    sample_text = (
        "https://secure-paypal-verification.net/signin\n"
        "http://wells-fargo-alert-update.info/portal\n"
    )

    ingester = ThreatFeedIngester(repo=temp_repo)
    indicators = ingester.parse_openphish_text(sample_text)

    # Expect 2 URLs + 2 derived domains = 4 indicators
    assert len(indicators) == 4
    domains = [i.value for i in indicators if i.indicator_type == IndicatorType.DOMAIN]
    assert "secure-paypal-verification.net" in domains
    assert "wells-fargo-alert-update.info" in domains


def test_sync_feed_with_content_override(temp_repo: ThreatFeedRepository):
    """Verify synchronizing feed saves records to database with timing metrics."""
    sample_openphish = "https://chase-security-verify.com/login\n"
    ingester = ThreatFeedIngester(repo=temp_repo)

    result = ingester.sync_feed(FeedSource.OPENPHISH, content_override=sample_openphish)

    assert isinstance(result, FeedSyncResult)
    assert result.status == "SUCCESS"
    assert result.total_ingested >= 2
    assert result.new_indicators >= 2
    assert result.duration_ms >= 0.0

    # Ensure stored in repository
    found = temp_repo.lookup("chase-security-verify.com")
    assert found is not None
    assert found.source == FeedSource.OPENPHISH


def test_blocklist_export_rpz():
    """Verify BIND9 DNS Response Policy Zone (RPZ) file generation."""
    indicators = [
        ThreatIndicator(
            value="evil-phish.xyz",
            indicator_type=IndicatorType.DOMAIN,
            source=FeedSource.URLHAUS,
            threat_type="phishing",
            first_seen="2026-11-30T00:00:00Z",
            last_seen="2026-11-30T00:00:00Z",
        )
    ]

    rpz_output = BlocklistExporter.export_rpz(indicators)
    assert "$TTL 300" in rpz_output
    assert "evil-phish.xyz CNAME ." in rpz_output
    assert "*.evil-phish.xyz CNAME ." in rpz_output


def test_blocklist_export_snort_and_edl():
    """Verify Snort/Suricata rules and External Dynamic List (EDL) formatting."""
    indicators = [
        ThreatIndicator(
            value="198.51.100.77",
            indicator_type=IndicatorType.IP,
            source=FeedSource.URLHAUS,
            threat_type="c2_server",
            first_seen="2026-11-30T00:00:00Z",
            last_seen="2026-11-30T00:00:00Z",
        ),
        ThreatIndicator(
            value="credential-harvest.net",
            indicator_type=IndicatorType.DOMAIN,
            source=FeedSource.OPENPHISH,
            threat_type="phishing",
            first_seen="2026-11-30T00:00:00Z",
            last_seen="2026-11-30T00:00:00Z",
        ),
    ]

    # Snort
    snort_output = BlocklistExporter.export_snort_suricata(indicators)
    assert "alert ip $HOME_NET any -> 198.51.100.77 any" in snort_output
    assert 'content:"credential-harvest.net"' in snort_output

    # EDL (IPs only)
    edl_ip = BlocklistExporter.export_edl(indicators, indicator_type=IndicatorType.IP)
    assert "198.51.100.77" in edl_ip
    assert "credential-harvest.net" not in edl_ip


def test_blocklist_export_misp():
    """Verify MISP JSON threat intelligence event structure."""
    indicators = [
        ThreatIndicator(
            value="https://phish-drop.org/stealer",
            indicator_type=IndicatorType.URL,
            source=FeedSource.OPENPHISH,
            threat_type="credential_harvest",
            first_seen="2026-11-30T00:00:00Z",
            last_seen="2026-11-30T00:00:00Z",
            tags=["bank_phish"],
        )
    ]

    misp_json = BlocklistExporter.export_misp(indicators)
    assert '"Event"' in misp_json
    assert '"type": "url"' in misp_json
    assert "https://phish-drop.org/stealer" in misp_json
