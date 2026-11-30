"""Persistent SQLite repository for normalized threat intelligence indicators."""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3
from typing import Any, Optional

from phishguard.feeds.models import (
    FeedSource,
    IndicatorType,
    ThreatIndicator,
)

DEFAULT_FEEDS_DB = Path.home() / ".phishguard" / "feeds.db"


class ThreatFeedRepository:
    """High-throughput SQLite database for storing, querying, and exporting threat feed IOCs."""

    def __init__(self, db_path: Optional[str | Path] = None):
        self.db_path = Path(db_path) if db_path else DEFAULT_FEEDS_DB
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _get_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        """Initialize database schema with WAL mode and fast lookup indexes."""
        with self._get_connection() as conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS indicators (
                    value TEXT PRIMARY KEY,
                    indicator_type TEXT NOT NULL,
                    source TEXT NOT NULL,
                    threat_type TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    tags_json TEXT
                );
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_ind_type ON indicators(indicator_type);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_ind_source ON indicators(source);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_ind_confidence ON indicators(confidence);")
            conn.commit()

    def upsert_indicator(self, ind: ThreatIndicator) -> bool:
        """Upsert a single threat indicator. Returns True if inserted, False if updated."""
        inserted, _ = self.bulk_upsert([ind])
        return inserted > 0

    def bulk_upsert(self, indicators: list[ThreatIndicator]) -> tuple[int, int]:
        """Bulk upsert multiple indicators in a single transaction. Returns (new_count, updated_count)."""
        if not indicators:
            return 0, 0

        inserted_count = 0
        updated_count = 0

        with self._get_connection() as conn:
            for ind in indicators:
                tags_json = json.dumps(ind.tags)
                # Check if exists
                existing = conn.execute("SELECT first_seen FROM indicators WHERE value = ?", (ind.value,)).fetchone()
                if existing:
                    # Update last_seen and tags
                    first_seen = existing["first_seen"]
                    conn.execute(
                        """
                        UPDATE indicators SET
                            last_seen = ?,
                            confidence = MAX(confidence, ?),
                            tags_json = ?
                        WHERE value = ?;
                        """,
                        (ind.last_seen, ind.confidence, tags_json, ind.value),
                    )
                    updated_count += 1
                else:
                    conn.execute(
                        """
                        INSERT INTO indicators (
                            value, indicator_type, source, threat_type,
                            confidence, first_seen, last_seen, tags_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                        """,
                        (
                            ind.value,
                            ind.indicator_type.value,
                            ind.source.value,
                            ind.threat_type,
                            ind.confidence,
                            ind.first_seen,
                            ind.last_seen,
                            tags_json,
                        ),
                    )
                    inserted_count += 1
            conn.commit()

        return inserted_count, updated_count

    def lookup(self, value: str) -> Optional[ThreatIndicator]:
        """Exact lookup for a specific indicator (domain, IP, URL, or hash)."""
        clean_val = value.strip().lower()
        with self._get_connection() as conn:
            row = conn.execute(
                "SELECT * FROM indicators WHERE LOWER(value) = ?",
                (clean_val,),
            ).fetchone()
            if not row:
                return None
            return self._row_to_indicator(row)

    def search(
        self,
        query: str,
        indicator_type: Optional[IndicatorType] = None,
        limit: int = 50,
    ) -> list[ThreatIndicator]:
        """Search indicators by substring match with optional type filtering."""
        sql = "SELECT * FROM indicators WHERE value LIKE ?"
        params: list[Any] = [f"%{query.strip().lower()}%"]

        if indicator_type:
            sql += " AND indicator_type = ?"
            params.append(indicator_type.value)

        sql += " ORDER BY last_seen DESC LIMIT ?"
        params.append(limit)

        with self._get_connection() as conn:
            rows = conn.execute(sql, params).fetchall()
            return [self._row_to_indicator(r) for r in rows]

    def get_indicators(
        self,
        indicator_type: Optional[IndicatorType] = None,
        min_confidence: float = 0.0,
        limit: int = 1000,
    ) -> list[ThreatIndicator]:
        """Retrieve indicators matching criteria for blocklist exports."""
        sql = "SELECT * FROM indicators WHERE confidence >= ?"
        params: list[Any] = [min_confidence]

        if indicator_type:
            sql += " AND indicator_type = ?"
            params.append(indicator_type.value)

        sql += " ORDER BY confidence DESC, last_seen DESC LIMIT ?"
        params.append(limit)

        with self._get_connection() as conn:
            rows = conn.execute(sql, params).fetchall()
            return [self._row_to_indicator(r) for r in rows]

    def get_stats(self) -> dict[str, Any]:
        """Calculate aggregate telemetry metrics across the threat feed repository."""
        with self._get_connection() as conn:
            total = conn.execute("SELECT COUNT(*) FROM indicators;").fetchone()[0]

            by_type_rows = conn.execute(
                "SELECT indicator_type, COUNT(*) as cnt FROM indicators GROUP BY indicator_type;"
            ).fetchall()
            by_type = {r["indicator_type"]: r["cnt"] for r in by_type_rows}

            by_source_rows = conn.execute(
                "SELECT source, COUNT(*) as cnt FROM indicators GROUP BY source;"
            ).fetchall()
            by_source = {r["source"]: r["cnt"] for r in by_source_rows}

            latest = conn.execute("SELECT MAX(last_seen) FROM indicators;").fetchone()[0]

            return {
                "total_indicators": total,
                "by_type": by_type,
                "by_source": by_source,
                "latest_indicator_seen": latest or "None",
            }

    def _row_to_indicator(self, row: sqlite3.Row) -> ThreatIndicator:
        tags_raw = json.loads(row["tags_json"] or "[]")
        return ThreatIndicator(
            value=row["value"],
            indicator_type=IndicatorType(row["indicator_type"]),
            source=FeedSource(row["source"]),
            threat_type=row["threat_type"],
            confidence=float(row["confidence"]),
            first_seen=row["first_seen"],
            last_seen=row["last_seen"],
            tags=tags_raw,
        )
