"""Ingestion engine for external community and enterprise threat intelligence feeds."""

from __future__ import annotations

import csv
from datetime import datetime, timezone
import io
import re
import time
from typing import Optional
from urllib.parse import urlparse

import httpx

from phishguard.feeds.models import (
    FeedSource,
    FeedSyncResult,
    IndicatorType,
    ThreatIndicator,
)
from phishguard.feeds.repository import ThreatFeedRepository

FEED_URLS: dict[FeedSource, str] = {
    FeedSource.URLHAUS: "https://urlhaus.abuse.ch/downloads/csv_recent/",
    FeedSource.OPENPHISH: "https://openphish.com/feed.txt",
    FeedSource.PHISHSTATS: "https://phishstats.info:2096/api/v1/phishing?_size=100&_sort=-id",
}


class ThreatFeedIngester:
    """Ingests and normalizes community threat feeds into the local indicator repository."""

    def __init__(self, repo: Optional[ThreatFeedRepository] = None, timeout: float = 10.0):
        self.repo = repo or ThreatFeedRepository()
        self.timeout = timeout

    def parse_urlhaus_csv(self, raw_content: str) -> list[ThreatIndicator]:
        """Parse Abuse.ch URLhaus recent CSV export."""
        now = datetime.now(timezone.utc).isoformat()
        indicators: list[ThreatIndicator] = []

        # Filter out comment lines
        lines = [line for line in raw_content.splitlines() if line and not line.startswith("#")]
        if not lines:
            return indicators

        reader = csv.reader(io.StringIO("\n".join(lines)))
        for row in reader:
            if len(row) < 6:
                continue
            # id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter
            url_val = row[2].strip()
            date_added = row[1].strip() or now
            threat_desc = row[5].strip() if len(row) > 5 else "malware_url"
            tags = [t.strip() for t in row[6].split(",")] if len(row) > 6 and row[6] else ["urlhaus"]

            if not url_val or not url_val.startswith("http"):
                continue

            # 1. Add URL indicator
            indicators.append(
                ThreatIndicator(
                    value=url_val,
                    indicator_type=IndicatorType.URL,
                    source=FeedSource.URLHAUS,
                    threat_type=threat_desc,
                    confidence=90.0,
                    first_seen=date_added,
                    last_seen=now,
                    tags=tags,
                )
            )

            # 2. Extract and add domain/host indicator
            parsed = urlparse(url_val)
            host = (parsed.hostname or "").lower()
            if host:
                is_ip = bool(re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", host))
                ind_type = IndicatorType.IP if is_ip else IndicatorType.DOMAIN
                indicators.append(
                    ThreatIndicator(
                        value=host,
                        indicator_type=ind_type,
                        source=FeedSource.URLHAUS,
                        threat_type=threat_desc,
                        confidence=85.0,
                        first_seen=date_added,
                        last_seen=now,
                        tags=tags + ["derived_host"],
                    )
                )

        return indicators

    def parse_openphish_text(self, raw_content: str) -> list[ThreatIndicator]:
        """Parse OpenPhish line-delimited plain text URL feed."""
        now = datetime.now(timezone.utc).isoformat()
        indicators: list[ThreatIndicator] = []

        for line in raw_content.splitlines():
            url_val = line.strip()
            if not url_val or not url_val.startswith("http"):
                continue

            indicators.append(
                ThreatIndicator(
                    value=url_val,
                    indicator_type=IndicatorType.URL,
                    source=FeedSource.OPENPHISH,
                    threat_type="phishing",
                    confidence=95.0,
                    first_seen=now,
                    last_seen=now,
                    tags=["openphish", "active_phish"],
                )
            )

            # Extract Host
            parsed = urlparse(url_val)
            host = (parsed.hostname or "").lower()
            if host:
                is_ip = bool(re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", host))
                ind_type = IndicatorType.IP if is_ip else IndicatorType.DOMAIN
                indicators.append(
                    ThreatIndicator(
                        value=host,
                        indicator_type=ind_type,
                        source=FeedSource.OPENPHISH,
                        threat_type="phishing",
                        confidence=90.0,
                        first_seen=now,
                        last_seen=now,
                        tags=["openphish", "phish_host"],
                    )
                )

        return indicators

    def sync_feed(
        self,
        source: FeedSource,
        client: Optional[httpx.Client] = None,
        content_override: Optional[str] = None,
    ) -> FeedSyncResult:
        """Fetch and synchronize a designated threat feed."""
        start_time = time.perf_counter()
        raw_content = content_override

        if raw_content is None:
            feed_url = FEED_URLS.get(source)
            if not feed_url:
                return FeedSyncResult(
                    source=source,
                    status="FAILED",
                    error_message=f"No URL configured for feed source {source.value}",
                )

            should_close = False
            http_client = client
            if http_client is None:
                http_client = httpx.Client(timeout=self.timeout, follow_redirects=True)
                should_close = True

            try:
                resp = http_client.get(feed_url)
                if resp.status_code != 200:
                    return FeedSyncResult(
                        source=source,
                        status="FAILED",
                        error_message=f"HTTP {resp.status_code} fetching {feed_url}",
                    )
                raw_content = resp.text
            except Exception as e:
                return FeedSyncResult(
                    source=source,
                    status="FAILED",
                    error_message=f"Network error: {str(e)}",
                )
            finally:
                if should_close:
                    http_client.close()

        # Parse content based on source format
        if source == FeedSource.URLHAUS:
            indicators = self.parse_urlhaus_csv(raw_content)
        elif source == FeedSource.OPENPHISH:
            indicators = self.parse_openphish_text(raw_content)
        else:
            # Default to line-delimited parser
            indicators = self.parse_openphish_text(raw_content)

        new_count, _ = self.repo.bulk_upsert(indicators)
        elapsed_ms = (time.perf_counter() - start_time) * 1000.0

        return FeedSyncResult(
            source=source,
            status="SUCCESS",
            total_ingested=len(indicators),
            new_indicators=new_count,
            duration_ms=round(elapsed_ms, 2),
        )

    def sync_all(
        self,
        client: Optional[httpx.Client] = None,
        sources: Optional[list[FeedSource]] = None,
    ) -> list[FeedSyncResult]:
        """Synchronize all configured feeds sequentially."""
        target_sources = sources or [FeedSource.URLHAUS, FeedSource.OPENPHISH]
        return [self.sync_feed(s, client=client) for s in target_sources]
