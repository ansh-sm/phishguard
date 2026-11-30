"""Data schemas for threat intelligence feeds and blocklist exports."""

from __future__ import annotations

from enum import Enum
from typing import Optional
from pydantic import BaseModel, Field


class FeedSource(str, Enum):
    """Origin source of threat intelligence."""
    URLHAUS = "URLHAUS"
    OPENPHISH = "OPENPHISH"
    PHISHSTATS = "PHISHSTATS"
    CUSTOM = "CUSTOM"


class IndicatorType(str, Enum):
    """Categorical type of threat artifact."""
    URL = "URL"
    DOMAIN = "DOMAIN"
    IP = "IP"
    HASH_SHA256 = "HASH_SHA256"


class ThreatIndicator(BaseModel):
    """Normalized threat intelligence indicator."""
    value: str
    indicator_type: IndicatorType
    source: FeedSource
    threat_type: str = "phishing"  # phishing, credential_harvest, malware, c2
    confidence: float = 85.0
    first_seen: str
    last_seen: str
    tags: list[str] = Field(default_factory=list)


class FeedSyncResult(BaseModel):
    """Summary of a threat intelligence feed synchronization cycle."""
    source: FeedSource
    status: str = "SUCCESS"  # SUCCESS, FAILED, SKIPPED
    total_ingested: int = 0
    new_indicators: int = 0
    duration_ms: float = 0.0
    error_message: Optional[str] = None


class BlocklistFormat(str, Enum):
    """Supported enterprise blocklist export formats."""
    RPZ = "RPZ"
    SNORT = "SNORT"
    EDL_IP = "EDL_IP"
    EDL_URL = "EDL_URL"
    MISP = "MISP"
