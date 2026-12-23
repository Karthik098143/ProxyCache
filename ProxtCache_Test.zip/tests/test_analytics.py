"""Tests for bandwidth calculation, zero-denominator handling, and dashboard data integration."""

from __future__ import annotations

from pathlib import Path

from analytics.bandwidth import BandwidthAnalytics
from analytics.metrics import MetricsEngine
from analytics.reports import export_bandwidth_csv, export_requests_csv
from database.db_manager import DatabaseManager, utc_now_iso
from database.models import RequestLog


def test_bandwidth_calculations_and_zero_denominators(temp_db: DatabaseManager) -> None:
    metrics_engine = MetricsEngine(temp_db)

    # Empty DB must safely handle zero denominators
    empty = metrics_engine.get_summary()
    assert empty["cache_hit_ratio"] == 0.0
    assert empty["bandwidth_savings_pct"] == 0.0

    now = utc_now_iso()
    # 1 MISS (downloaded 1000 bytes from origin, sent 1000 bytes)
    temp_db.log_request(
        RequestLog(
            timestamp=now,
            client_ip="127.0.0.1",
            method="GET",
            hostname="example.com",
            path="/a.js",
            status_code=200,
            response_time_ms=20.0,
            bytes_received=1000,
            bytes_sent=1000,
            cache_status="MISS",
        )
    )
    # 1 HIT (0 from origin, 1000 served from cache -> 1000 saved)
    temp_db.log_request(
        RequestLog(
            timestamp=now,
            client_ip="127.0.0.1",
            method="GET",
            hostname="example.com",
            path="/a.js",
            status_code=200,
            response_time_ms=1.5,
            bytes_received=0,
            bytes_sent=1000,
            cache_status="HIT",
        )
    )
    # 1 HTTPS CONNECT tunnel (must NOT count as HTTP cache savings!)
    temp_db.log_request(
        RequestLog(
            timestamp=now,
            client_ip="127.0.0.1",
            method="CONNECT",
            hostname="secure.example.com",
            path="secure.example.com:443",
            status_code=200,
            response_time_ms=45.0,
            bytes_received=5000,
            bytes_sent=7000,
            cache_status="TUNNEL",
        )
    )

    summary = metrics_engine.get_summary()
    assert summary["total_requests"] == 3
    assert summary["http_requests"] == 2
    assert summary["https_connect_requests"] == 1
    assert summary["cache_hit_ratio"] == 50.0
    assert summary["origin_bytes_downloaded"] == 1000
    assert summary["estimated_bandwidth_saved"] == 1000
    assert summary["bandwidth_savings_pct"] == 50.0
    assert summary["https_tunnel_bytes"] == 7000


def test_dashboard_data_and_csv_exports(temp_db: DatabaseManager) -> None:
    now = utc_now_iso()
    temp_db.log_request(
        RequestLog(
            timestamp=now,
            client_ip="127.0.0.1",
            method="GET",
            hostname="dash.example.com",
            path="/logo.png",
            status_code=200,
            response_time_ms=4.2,
            bytes_received=0,
            bytes_sent=2048,
            cache_status="HIT",
        )
    )
    bw = BandwidthAnalytics(temp_db)
    daily = bw.get_daily_trends()
    assert len(daily) == 1
    assert daily[0]["bandwidth_saved"] == 2048

    csv_reqs = export_requests_csv(temp_db.query_requests())
    assert "dash.example.com" in csv_reqs
    csv_bw = export_bandwidth_csv(daily)
    assert "2048" in csv_bw
