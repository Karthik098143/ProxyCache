"""Real-time proxy performance and bandwidth savings metrics."""

from __future__ import annotations

from typing import Any

from database.db_manager import DatabaseManager


class MetricsEngine:
    """Computes live proxy, cache, security, and bandwidth metrics from SQLite."""

    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    def get_summary(self) -> dict[str, Any]:
        """Compute accurate summary metrics from actual request and cache records."""
        with self.db.read_connection() as conn:
            req_row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_requests,
                    COALESCE(SUM(CASE WHEN method != 'CONNECT' THEN 1 ELSE 0 END), 0) AS http_requests,
                    COALESCE(SUM(CASE WHEN method = 'CONNECT' THEN 1 ELSE 0 END), 0) AS https_connect_requests,
                    COALESCE(SUM(CASE WHEN method != 'CONNECT' AND cache_status IN ('HIT', 'STALE-HIT') THEN 1 ELSE 0 END), 0) AS cache_hits,
                    COALESCE(SUM(CASE WHEN method != 'CONNECT' AND cache_status = 'REVALIDATED' THEN 1 ELSE 0 END), 0) AS revalidated_requests,
                    COALESCE(SUM(CASE WHEN method != 'CONNECT' AND cache_status = 'MISS' THEN 1 ELSE 0 END), 0) AS cache_misses,
                    COALESCE(SUM(CASE WHEN method != 'CONNECT' AND cache_status = 'BYPASS' THEN 1 ELSE 0 END), 0) AS cache_bypass,
                    COALESCE(SUM(CASE WHEN method != 'CONNECT' AND cache_status IN ('MISS', 'REVALIDATED', 'BYPASS') THEN 1 ELSE 0 END), 0) AS origin_requests,
                    COALESCE(SUM(CASE WHEN is_blocked = 1 THEN 1 ELSE 0 END), 0) AS blocked_requests,
                    COALESCE(AVG(response_time_ms), 0.0) AS avg_response_time_ms,
                    COALESCE(AVG(CASE WHEN method != 'CONNECT' AND cache_status IN ('HIT', 'STALE-HIT') THEN response_time_ms END), 0.0) AS avg_hit_ms,
                    COALESCE(AVG(CASE WHEN method != 'CONNECT' AND cache_status = 'MISS' THEN response_time_ms END), 0.0) AS avg_miss_ms,
                    COALESCE(SUM(CASE WHEN method != 'CONNECT' THEN bytes_received ELSE 0 END), 0) AS origin_bytes_downloaded,
                    COALESCE(SUM(CASE WHEN method != 'CONNECT' AND cache_status IN ('HIT', 'REVALIDATED', 'STALE-HIT') THEN bytes_sent ELSE 0 END), 0) AS bytes_served_from_cache,
                    COALESCE(SUM(
                        CASE
                            WHEN method != 'CONNECT' AND cache_status IN ('HIT', 'STALE-HIT') THEN bytes_sent
                            WHEN method != 'CONNECT' AND cache_status = 'REVALIDATED' THEN MAX(0, bytes_sent - bytes_received)
                            ELSE 0
                        END
                    ), 0) AS estimated_bandwidth_saved,
                    COALESCE(SUM(CASE WHEN method = 'CONNECT' AND is_blocked = 0 THEN bytes_sent ELSE 0 END), 0) AS https_tunnel_bytes
                FROM requests
                """
            ).fetchone()

            cache_row = conn.execute(
                """
                SELECT
                    COUNT(*) AS cache_entry_count,
                    COALESCE(SUM(content_length), 0) AS cache_storage_bytes
                FROM cache_entries
                """
            ).fetchone()

            lat_rows = conn.execute(
                "SELECT response_time_ms FROM requests ORDER BY response_time_ms ASC"
            ).fetchall()

        latencies = [float(r["response_time_ms"]) for r in lat_rows]

        def _percentile(vals: list[float], pct: float) -> float:
            if not vals:
                return 0.0
            idx = min(len(vals) - 1, max(0, int(round((pct / 100.0) * (len(vals) - 1)))))
            return round(vals[idx], 2)

        p50_ms = _percentile(latencies, 50.0)
        p95_ms = _percentile(latencies, 95.0)
        p99_ms = _percentile(latencies, 99.0)
        avg_hit_ms = round(float(req_row["avg_hit_ms"]), 2)
        avg_miss_ms = round(float(req_row["avg_miss_ms"]), 2)
        cache_speedup = (
            round(avg_miss_ms / avg_hit_ms, 2)
            if avg_hit_ms > 0 and avg_miss_ms > 0
            else 0.0
        )

        total_requests = int(req_row["total_requests"])
        http_requests = int(req_row["http_requests"])
        https_connect_requests = int(req_row["https_connect_requests"])
        cache_hits = int(req_row["cache_hits"])
        revalidated_requests = int(req_row["revalidated_requests"])
        cache_misses = int(req_row["cache_misses"])
        cache_bypass = int(req_row["cache_bypass"])
        eligible_cache_requests = cache_hits + revalidated_requests + cache_misses
        origin_requests = int(req_row["origin_requests"])
        blocked_requests = int(req_row["blocked_requests"])
        avg_response_time_ms = round(float(req_row["avg_response_time_ms"]), 2)
        origin_bytes_downloaded = int(req_row["origin_bytes_downloaded"])
        bytes_served_from_cache = int(req_row["bytes_served_from_cache"])
        estimated_bandwidth_saved = int(req_row["estimated_bandwidth_saved"])
        https_tunnel_bytes = int(req_row["https_tunnel_bytes"])

        cache_hit_ratio = (
            round((cache_hits / eligible_cache_requests) * 100.0, 2)
            if eligible_cache_requests > 0
            else 0.0
        )

        denom = estimated_bandwidth_saved + origin_bytes_downloaded
        bandwidth_savings_pct = (
            round((estimated_bandwidth_saved / denom) * 100.0, 2) if denom > 0 else 0.0
        )

        return {
            "total_requests": total_requests,
            "http_requests": http_requests,
            "https_connect_requests": https_connect_requests,
            "cache_hits": cache_hits,
            "revalidated_requests": revalidated_requests,
            "cache_misses": cache_misses,
            "cache_bypass": cache_bypass,
            "eligible_cache_requests": eligible_cache_requests,
            "cache_hit_ratio": cache_hit_ratio,
            "origin_requests": origin_requests,
            "origin_bytes_downloaded": origin_bytes_downloaded,
            "bytes_served_from_cache": bytes_served_from_cache,
            "estimated_bandwidth_saved": estimated_bandwidth_saved,
            "bandwidth_savings_pct": bandwidth_savings_pct,
            "https_tunnel_bytes": https_tunnel_bytes,
            "blocked_requests": blocked_requests,
            "avg_response_time_ms": avg_response_time_ms,
            "avg_hit_ms": avg_hit_ms,
            "avg_miss_ms": avg_miss_ms,
            "cache_speedup": cache_speedup,
            "p50_ms": p50_ms,
            "p95_ms": p95_ms,
            "p99_ms": p99_ms,
            "cache_entry_count": int(cache_row["cache_entry_count"]),
            "cache_storage_bytes": int(cache_row["cache_storage_bytes"]),
        }
