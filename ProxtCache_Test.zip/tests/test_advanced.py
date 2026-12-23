"""Automated tests for advanced ProxyCache features: rate limiting, SWR, Age, bulk import, and percentiles."""

from __future__ import annotations

import asyncio

import pytest

from analytics.bandwidth import BandwidthAnalytics
from analytics.metrics import MetricsEngine
from database.db_manager import DatabaseManager, utc_now_iso
from database.models import RequestLog
from security.domain_filter import DomainFilter
from tests.conftest import send_proxy_http_request
from tests.mock_origin import LocalMockOriginServer, MockHTTPResponse


@pytest.mark.asyncio
async def test_token_bucket_rate_limiting(make_server) -> None:
    origin = LocalMockOriginServer()
    origin_port = await origin.start()
    server = await make_server(
        allow_localhost=True,
        allow_private_ips=True,
        allowed_ports=[80, 443, 8080, 8443, origin_port],
        enable_rate_limiting=True,
        rate_limit_rpm=60,
        rate_limit_burst=2,
    )
    try:
        req = (
            f"GET http://rl.example.test:{origin_port}/ping HTTP/1.1\r\n"
            f"Host: rl.example.test:{origin_port}\r\nConnection: close\r\n\r\n"
        ).encode("latin-1")

        s1, _, _ = await send_proxy_http_request(server.bound_port, req)
        s2, _, _ = await send_proxy_http_request(server.bound_port, req)
        s3, h3, _ = await send_proxy_http_request(server.bound_port, req)

        assert s1 == 200
        assert s2 == 200
        assert s3 == 429
        assert h3.get("X-Cache") == "RATE_LIMITED"
        assert int(h3.get("Retry-After", "0")) >= 1

        events = server.db.list_security_events()
        assert any(e["event_type"] == "RATE_LIMIT_EXCEEDED" for e in events)
    finally:
        await server.stop()
        await origin.stop()


@pytest.mark.asyncio
async def test_age_header_stale_while_revalidate_and_purge_expired(make_server) -> None:
    origin = LocalMockOriginServer()
    state = {"n": 1, "ttl": 2}

    def _handler(method, path, headers, body):
        return MockHTTPResponse(
            status_code=200,
            headers={
                "Content-Type": "text/plain",
                "Cache-Control": f"max-age={state['ttl']}, stale-while-revalidate=30",
                "ETag": f'"v{state["n"]}"',
            },
            body=f"payload-v{state['n']}".encode("utf-8"),
        )

    origin.handler = _handler
    origin_port = await origin.start()
    server = await make_server(
        allow_localhost=True,
        allow_private_ips=True,
        allowed_ports=[80, 443, 8080, 8443, origin_port],
        enable_stale_while_revalidate=True,
    )
    try:
        req = (
            f"GET http://swr.example.test:{origin_port}/feed HTTP/1.1\r\n"
            f"Host: swr.example.test:{origin_port}\r\nConnection: close\r\n\r\n"
        ).encode("latin-1")

        s1, h1, b1 = await send_proxy_http_request(server.bound_port, req)
        assert s1 == 200
        assert h1["X-Cache"] == "MISS"
        assert b1 == b"payload-v1"

        # Wait past max-age=2 but inside stale-while-revalidate=30 window
        await asyncio.sleep(2.15)
        state["n"] = 2
        state["ttl"] = 5

        s2, h2, b2 = await send_proxy_http_request(server.bound_port, req)
        assert s2 == 200
        assert h2["X-Cache"] == "STALE-HIT"
        assert int(h2["Age"]) >= 1
        assert b2 == b"payload-v1"

        # Allow background async revalidation task to fetch v2
        await asyncio.sleep(0.35)
        s3, h3, b3 = await send_proxy_http_request(server.bound_port, req)
        assert s3 == 200
        assert h3["X-Cache"] == "HIT"
        assert b3 == b"payload-v2"

        # Verify purge_expired removes entries whose expires_at has passed
        swr_key = server.cache_manager.make_cache_key(
            "GET", f"http://swr.example.test:{origin_port}/feed"
        )
        with server.db.transaction() as conn:
            conn.execute(
                "UPDATE cache_entries SET expires_at = '2000-01-01T00:00:00Z' WHERE cache_key = ?",
                (swr_key,),
            )
        purged = server.cache_manager.purge_expired()
        assert purged == 1
        assert server.cache_manager.get_stats()["total_entries"] == 0
    finally:
        await server.stop()
        await origin.stop()


def test_bulk_import_and_content_type_latency_analytics(temp_db: DatabaseManager) -> None:
    df = DomainFilter(temp_db, enabled=True)
    raw = """
    # Comment line
    0.0.0.0 tracker1.example.test
    127.0.0.1 tracker2.example.test
    badline_without_dot
    0.0.0.0 localhost
    malware3.example.test
    """
    imported, skipped = df.bulk_import_blocklist(raw, category="threat-feed", reason="Unit test")
    assert imported == 3
    assert skipped == 2
    assert df.check_domain("sub.tracker1.example.test").allowed is False
    assert "tracker1.example.test" in df.export_blocklist_text()

    now = utc_now_iso()
    for lat, cs, rx, tx in [
        (40.0, "MISS", 1000, 1000),
        (2.0, "HIT", 0, 1000),
        (4.0, "STALE-HIT", 0, 1000),
    ]:
        temp_db.log_request(
            RequestLog(
                timestamp=now,
                client_ip="127.0.0.1",
                method="GET",
                hostname="perf.example.test",
                path="/app.js",
                status_code=200,
                response_time_ms=lat,
                bytes_received=rx,
                bytes_sent=tx,
                cache_status=cs,
            )
        )

    summary = MetricsEngine(temp_db).get_summary()
    assert summary["cache_hits"] == 2
    assert summary["p50_ms"] == 4.0
    assert summary["p95_ms"] >= 4.0
    assert summary["avg_hit_ms"] == 3.0
    assert summary["avg_miss_ms"] == 40.0
    assert summary["cache_speedup"] > 10.0

    bw = BandwidthAnalytics(temp_db)
    assert isinstance(bw.get_cache_content_types(), list)
