"""Phase 6 deterministic dashboard accuracy tests against SQLite and live proxy events."""

from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
from pathlib import Path
import socket

import pytest
from streamlit.testing.v1 import AppTest

from analytics.bandwidth import BandwidthAnalytics
from analytics.metrics import MetricsEngine
from database.db_manager import DatabaseManager
from database.models import RequestLog, SecurityEventRecord
from tests.conftest import send_proxy_http_request
from tests.mock_origin import LocalEchoTunnelTarget, LocalMockOriginServer, MockHTTPResponse


def _seed_multiday_traffic(db: DatabaseManager) -> None:
    rows = [
        RequestLog("2026-12-12T08:00:00Z", "127.0.0.1", "GET", "alpha.test", "/a", 200, 10.0, 200, 200, "MISS", False),
        RequestLog("2026-12-12T09:00:00Z", "127.0.0.1", "CONNECT", "tls.alpha.test", "tls.alpha.test:443", 200, 20.0, 500, 1200, "TUNNEL", False),
        RequestLog("2026-12-13T10:00:00Z", "127.0.0.1", "GET", "alpha.test", "/a", 200, 1.0, 0, 200, "HIT", False),
        RequestLog("2026-12-13T11:00:00Z", "127.0.0.1", "GET", "alpha.test", "/a", 200, 5.0, 60, 200, "REVALIDATED", False),
        RequestLog("2026-12-14T12:00:00Z", "127.0.0.1", "GET", "blocked.test", "/x", 403, 0.8, 0, 180, "BLOCKED", True),
    ]
    for rec in rows:
        db.log_request(rec)


def test_requests_timeline_and_metrics_consistency(temp_db: DatabaseManager) -> None:
    _seed_multiday_traffic(temp_db)
    summary = MetricsEngine(temp_db).get_summary()
    timeline = BandwidthAnalytics(temp_db).get_requests_timeline(limit_buckets=60)

    # HIT=1, MISS=1, REVALIDATED=1, TUNNEL=1, BLOCKED=1
    assert summary["http_requests"] == 4
    assert summary["https_connect_requests"] == 1
    assert summary["cache_hits"] == 1
    assert summary["cache_misses"] == 1
    assert summary["revalidated_requests"] == 1
    assert summary["blocked_requests"] == 1
    assert summary["https_tunnel_bytes"] == 1200
    # Bandwidth saved counts HIT (200) + REVALIDATED (200 - 60 = 140) = 340, excluding HTTPS tunnel (1200)
    assert summary["estimated_bandwidth_saved"] == 340

    # Timeline cache_hits must match MetricsEngine cache_hits (excludes REVALIDATED and TUNNEL)
    assert sum(int(r["cache_hits"]) for r in timeline) == summary["cache_hits"]
    assert sum(int(r["blocked_requests"]) for r in timeline) == summary["blocked_requests"]


@pytest.mark.asyncio
async def test_dashboard_overview_and_cache_reflect_real_proxy_events(
    make_server, tmp_path: Path, monkeypatch
) -> None:
    origin = LocalMockOriginServer()
    etag_val = '"dash-etag-1"'

    def origin_handler(method: str, path: str, headers: dict[str, str], body: bytes) -> MockHTTPResponse:
        inm = next((v for k, v in headers.items() if k.lower() == "if-none-match"), None)
        if inm == etag_val:
            return MockHTTPResponse(
                status_code=304,
                reason="Not Modified",
                headers={"Cache-Control": "public, max-age=60", "ETag": etag_val},
                body=b"",
            )
        return MockHTTPResponse(
            status_code=200,
            headers={"Cache-Control": "public, max-age=60", "ETag": etag_val, "Content-Type": "text/plain"},
            body=b"D" * 160,
        )

    origin.handler = origin_handler
    origin_port = await origin.start()
    tunnel = LocalEchoTunnelTarget()
    tunnel_port = await tunnel.start()

    server = await make_server(
        allow_localhost=True,
        allow_private_ips=True,
        allowed_ports=[80, 443, 8080, 8443, origin_port, tunnel_port],
    )
    server.domain_filter.add_blocked_domain("evil.example.test", reason="Blocked test domain", category="malware")

    try:
        url = f"http://good.example.test:{origin_port}/page"
        req = f"GET {url} HTTP/1.1\r\nHost: good.example.test:{origin_port}\r\nConnection: close\r\n\r\n".encode("latin-1")

        # 1. Cache MISS
        s1, h1, _ = await send_proxy_http_request(server.bound_port, req)
        assert s1 == 200 and h1["X-Cache"] == "MISS"

        # 2. Cache HIT
        s2, h2, _ = await send_proxy_http_request(server.bound_port, req)
        assert s2 == 200 and h2["X-Cache"] == "HIT"

        # 3. Expire & conditional 304 REVALIDATED
        key = server.cache_manager.make_cache_key("GET", url)
        past = (datetime.now(timezone.utc) - timedelta(seconds=600)).isoformat()
        with server.db.transaction() as conn:
            conn.execute("UPDATE cache_entries SET expires_at = ? WHERE cache_key = ?", (past, key))
        s3, h3, _ = await send_proxy_http_request(server.bound_port, req)
        assert s3 == 200 and h3["X-Cache"] == "REVALIDATED"

        # 4. Blocked request
        s4, h4, _ = await send_proxy_http_request(
            server.bound_port,
            f"GET http://evil.example.test:{origin_port}/ HTTP/1.1\r\nHost: evil.example.test:{origin_port}\r\nConnection: close\r\n\r\n".encode("latin-1"),
        )
        assert s4 == 403 and h4["X-Cache"] == "BLOCKED"

        # 5. HTTPS CONNECT tunnel
        import asyncio
        r, w = await asyncio.open_connection("127.0.0.1", server.bound_port)
        w.write(f"CONNECT good.example.test:{tunnel_port} HTTP/1.1\r\nHost: good.example.test:{tunnel_port}\r\n\r\n".encode("latin-1"))
        await w.drain()
        hs = await r.readuntil(b"\r\n\r\n")
        assert b"200 Connection Established" in hs
        w.write(b"ping")
        await w.drain()
        await r.readexactly(len(b"ECHO:ping"))
        w.close()
        await w.wait_closed()
        await asyncio.sleep(0.05)

        expected = MetricsEngine(server.db).get_summary()
        assert expected["http_requests"] == 4
        assert expected["https_connect_requests"] == 1
        assert expected["cache_hits"] == 1
        assert expected["cache_misses"] == 1
        assert expected["revalidated_requests"] == 1
        assert expected["blocked_requests"] == 1

        # Verify Streamlit Overview Dashboard & Cache Management match exact SQLite metrics
        monkeypatch.setenv("DB_PATH", str(server.settings.db_path))
        monkeypatch.setenv("CACHE_DIR", str(server.settings.cache_dir))
        monkeypatch.setenv("LOG_DIR", str(server.settings.log_dir))
        monkeypatch.setenv("STATUS_FILE", str(server.settings.status_file))

        app_path = str(Path(__file__).resolve().parent.parent / "app.py")
        at = AppTest.from_file(app_path, default_timeout=15)
        at.run()
        assert not at.exception

        overview_html = "\n".join(m.value for m in at.markdown)
        assert "Blocked Requests" in overview_html
        assert "HTTP 4 · CONNECT 1" in overview_html
        assert f"{expected['cache_hit_ratio']:.1f}%" in overview_html
        assert "Cache HIT / MISS / 304" in overview_html

        # Cache Management page reflects 1 object, hit/miss/304, bandwidth saved, and evictions
        at.sidebar.radio[0].set_value("Cache Management").run()
        assert not at.exception
        cache_html = "\n".join(m.value for m in at.markdown)
        assert "LRU Evictions" in cache_html
        assert f"HIT {expected['cache_hits']} · MISS {expected['cache_misses']} · 304 {expected['revalidated_requests']}" in cache_html
        assert f"{expected['bandwidth_savings_pct']:.1f}% HTTP savings" in cache_html
    finally:
        await server.stop()
        await origin.stop()
        await tunnel.stop()


def test_live_traffic_date_range_and_protocol_filters(tmp_path: Path, monkeypatch) -> None:
    db_file = tmp_path / "range_proto.db"
    monkeypatch.setenv("DB_PATH", str(db_file))
    monkeypatch.setenv("CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setenv("LOG_DIR", str(tmp_path / "logs"))
    monkeypatch.setenv("STATUS_FILE", str(tmp_path / "proxy_status.json"))

    db = DatabaseManager(db_file)
    db.initialize(seed_defaults=True)
    _seed_multiday_traffic(db)

    app_path = str(Path(__file__).resolve().parent.parent / "app.py")
    at = AppTest.from_file(app_path, default_timeout=15)
    at.run()
    at.sidebar.radio[0].set_value("Live Traffic Monitor").run()
    assert not at.exception
    assert len(at.dataframe[0].value) == 5

    # Date range: 2026-12-12 to 2026-12-13 -> 4 rows (excludes 2026-12-14)
    from_d = next(d for d in at.date_input if d.key == "tm_date")
    to_d = next(d for d in at.date_input if d.key == "tm_date_end")
    from_d.set_value(date(2026, 12, 12)).run()
    to_d.set_value(date(2026, 12, 13)).run()
    assert not at.exception
    df_range = at.dataframe[0].value
    assert len(df_range) == 4
    assert all(not ts.startswith("2026-12-14") for ts in df_range["timestamp_display"])

    # Traffic Type: HTTPS CONNECT -> only 1 CONNECT row
    proto_sel = next(s for s in at.selectbox if s.key == "tm_protocol")
    proto_sel.set_value("HTTPS CONNECT").run()
    assert len(at.dataframe[0].value) == 1
    assert at.dataframe[0].value["method"].iloc[0] == "CONNECT"

    # Traffic Type: HTTP -> 3 HTTP rows inside 2026-12-12..13
    proto_sel = next(s for s in at.selectbox if s.key == "tm_protocol")
    proto_sel.set_value("HTTP").run()
    assert len(at.dataframe[0].value) == 3
    assert all(m != "CONNECT" for m in at.dataframe[0].value["method"])

    # Clear Filters -> restores all 5 rows
    clear_btn = next(b for b in at.button if b.key == "tm_clear_btn")
    clear_btn.click().run()
    assert len(at.dataframe[0].value) == 5


def test_security_center_rejects_unsafe_rules_and_counts_all_events(tmp_path: Path, monkeypatch) -> None:
    db_file = tmp_path / "sec_acc.db"
    monkeypatch.setenv("DB_PATH", str(db_file))
    monkeypatch.setenv("CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setenv("LOG_DIR", str(tmp_path / "logs"))
    monkeypatch.setenv("STATUS_FILE", str(tmp_path / "proxy_status.json"))

    db = DatabaseManager(db_file)
    db.initialize(seed_defaults=True)
    for i in range(5):
        db.log_request(
            RequestLog(f"2026-12-14T10:0{i}:00Z", "127.0.0.1", "GET", f"bad{i}.example.test", "/", 403, 1.0, 0, 180, "BLOCKED", True),
            security_event=SecurityEventRecord(
                timestamp=f"2026-12-14T10:0{i}:00Z",
                client_ip="127.0.0.1",
                hostname=f"bad{i}.example.test",
                method="GET",
                event_type="DOMAIN_BLOCKED",
                reason="Test policy",
            ),
        )

    app_path = str(Path(__file__).resolve().parent.parent / "app.py")
    at = AppTest.from_file(app_path, default_timeout=15)
    at.run()
    at.sidebar.radio[0].set_value("Security Center").run()
    assert not at.exception

    # Blocked Attempts KPI shows exact count (5)
    html_text = "\n".join(m.value for m in at.markdown)
    assert ">5<" in html_text

    # Dashboard allowlist validation must reject localhost / loopback IP rules
    trusted_input = next(t for t in at.text_input if t.label == "Trusted Domain")
    trusted_input.set_value("localhost")
    add_trusted_btn = next(b for b in at.button if b.label == "Add Trusted")
    add_trusted_btn.click().run()
    assert any("Localhost" in err.value or "loopback" in err.value.lower() for err in at.error)
