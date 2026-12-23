"""Historical bandwidth trends, traffic timeseries, and status breakdowns."""

from __future__ import annotations

import json
from typing import Any

from database.db_manager import DatabaseManager


class BandwidthAnalytics:
    """Provides daily, weekly, monthly, and request-level analytics queries."""

    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    def get_daily_trends(self, days: int = 30) -> list[dict[str, Any]]:
        rows = self.db.get_daily_analytics(days=days)
        for row in rows:
            saved = int(row["bandwidth_saved"])
            origin = int(row["origin_bytes"])
            denom = saved + origin
            row["savings_pct"] = round((saved / denom) * 100.0, 2) if denom > 0 else 0.0
            eligible = int(row["cache_hits"]) + int(row["cache_misses"])
            row["hit_ratio"] = round((int(row["cache_hits"]) / eligible) * 100.0, 2) if eligible > 0 else 0.0
        return rows

    def get_weekly_trends(self, weeks: int = 12) -> list[dict[str, Any]]:
        with self.db.read_connection() as conn:
            rows = conn.execute(
                """
                SELECT
                    strftime('%Y-W%W', date) AS period,
                    SUM(total_requests) AS total_requests,
                    SUM(cache_hits) AS cache_hits,
                    SUM(cache_misses) AS cache_misses,
                    SUM(blocked_requests) AS blocked_requests,
                    SUM(origin_bytes) AS origin_bytes,
                    SUM(cached_bytes) AS cached_bytes,
                    SUM(bandwidth_saved) AS bandwidth_saved
                FROM analytics_daily
                GROUP BY period
                ORDER BY period DESC
                LIMIT ?
                """,
                (int(weeks),),
            ).fetchall()
        result = [dict(r) for r in reversed(rows)]
        for row in result:
            denom = int(row["bandwidth_saved"]) + int(row["origin_bytes"])
            row["savings_pct"] = round((int(row["bandwidth_saved"]) / denom) * 100.0, 2) if denom > 0 else 0.0
        return result

    def get_monthly_trends(self, months: int = 12) -> list[dict[str, Any]]:
        with self.db.read_connection() as conn:
            rows = conn.execute(
                """
                SELECT
                    substr(date, 1, 7) AS period,
                    SUM(total_requests) AS total_requests,
                    SUM(cache_hits) AS cache_hits,
                    SUM(cache_misses) AS cache_misses,
                    SUM(blocked_requests) AS blocked_requests,
                    SUM(origin_bytes) AS origin_bytes,
                    SUM(cached_bytes) AS cached_bytes,
                    SUM(bandwidth_saved) AS bandwidth_saved
                FROM analytics_daily
                GROUP BY period
                ORDER BY period DESC
                LIMIT ?
                """,
                (int(months),),
            ).fetchall()
        result = [dict(r) for r in reversed(rows)]
        for row in result:
            denom = int(row["bandwidth_saved"]) + int(row["origin_bytes"])
            row["savings_pct"] = round((int(row["bandwidth_saved"]) / denom) * 100.0, 2) if denom > 0 else 0.0
        return result

    def get_requests_timeline(self, limit_buckets: int = 60) -> list[dict[str, Any]]:
        """Aggregate requests by minute bucket (or second bucket when traffic spans < 3 minutes)."""
        with self.db.read_connection() as conn:
            minute_rows = conn.execute(
                """
                SELECT
                    substr(timestamp, 1, 16) AS bucket,
                    COUNT(*) AS total_requests,
                    SUM(CASE WHEN cache_status IN ('HIT', 'STALE-HIT') THEN 1 ELSE 0 END) AS cache_hits,
                    SUM(CASE WHEN cache_status = 'MISS' THEN 1 ELSE 0 END) AS cache_misses,
                    SUM(CASE WHEN is_blocked = 1 THEN 1 ELSE 0 END) AS blocked_requests
                FROM requests
                GROUP BY bucket
                ORDER BY bucket DESC
                LIMIT ?
                """,
                (int(limit_buckets),),
            ).fetchall()
            if len(minute_rows) >= 3:
                return [dict(r) for r in reversed(minute_rows)]

            second_rows = conn.execute(
                """
                SELECT
                    substr(timestamp, 12, 8) AS bucket,
                    COUNT(*) AS total_requests,
                    SUM(CASE WHEN cache_status IN ('HIT', 'STALE-HIT') THEN 1 ELSE 0 END) AS cache_hits,
                    SUM(CASE WHEN cache_status = 'MISS' THEN 1 ELSE 0 END) AS cache_misses,
                    SUM(CASE WHEN is_blocked = 1 THEN 1 ELSE 0 END) AS blocked_requests
                FROM requests
                GROUP BY substr(timestamp, 1, 19)
                ORDER BY substr(timestamp, 1, 19) DESC
                LIMIT ?
                """,
                (int(limit_buckets),),
            ).fetchall()
        return [dict(r) for r in reversed(second_rows)]

    def get_status_distribution(self) -> list[dict[str, Any]]:
        with self.db.read_connection() as conn:
            rows = conn.execute(
                """
                SELECT status_code, COUNT(*) AS count
                FROM requests
                GROUP BY status_code
                ORDER BY count DESC
                """
            ).fetchall()
        return [dict(r) for r in rows]

    def get_cache_content_types(self) -> list[dict[str, Any]]:
        """Aggregate cached objects and disk bytes by MIME content-type category."""
        with self.db.read_connection() as conn:
            rows = conn.execute(
                "SELECT response_headers, content_length FROM cache_entries"
            ).fetchall()

        buckets: dict[str, dict[str, Any]] = {}
        for row in rows:
            try:
                hdrs = json.loads(row["response_headers"])
            except (TypeError, json.JSONDecodeError):
                hdrs = {}
            ct = next((v for k, v in hdrs.items() if k.lower() == "content-type"), "unknown")
            mime = str(ct).split(";", 1)[0].strip().lower() or "unknown"
            if mime not in buckets:
                buckets[mime] = {"content_type": mime, "objects": 0, "bytes": 0}
            buckets[mime]["objects"] += 1
            buckets[mime]["bytes"] += int(row["content_length"])

        return sorted(buckets.values(), key=lambda x: x["bytes"], reverse=True)

    def get_security_event_breakdown(self) -> list[dict[str, Any]]:
        with self.db.read_connection() as conn:
            rows = conn.execute(
                """
                SELECT event_type, COUNT(*) AS count
                FROM security_events
                GROUP BY event_type
                ORDER BY count DESC
                """
            ).fetchall()
        return [dict(r) for r in rows]

    def get_top_domains(self, limit: int = 8) -> list[dict[str, Any]]:
        with self.db.read_connection() as conn:
            rows = conn.execute(
                """
                SELECT
                    hostname,
                    COUNT(*) AS requests,
                    SUM(bytes_sent) AS bytes_transferred,
                    SUM(CASE WHEN is_blocked = 1 THEN 1 ELSE 0 END) AS blocked_count
                FROM requests
                WHERE hostname != '-'
                GROUP BY hostname
                ORDER BY requests DESC
                LIMIT ?
                """,
                (int(limit),),
            ).fetchall()
        return [dict(r) for r in rows]
