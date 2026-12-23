"""Phase 7 final end-to-end acceptance test across HTTP, HTTPS CONNECT, security, cache, storage, and dashboard."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from analytics.metrics import MetricsEngine
from tests.conftest import send_proxy_http_request
from tests.mock_origin import LocalEchoTunnelTarget, LocalMockOriginServer, MockHTTPResponse


@pytest.mark.asyncio
async def test_phase7_full_end_to_end_acceptance_workflow(
    make_server, monkeypatch
) -> None:
    version = 1
    nostore_url_path = "/no-store-secret"

    def origin_handler(method: str, path: str, headers: dict[str, str], body: bytes) -> MockHTTPResponse:
        if path == nostore_url_path:
            return MockHTTPResponse(
                status_code=200,
                headers={"Cache-Control": "no-store", "Content-Type": "text/plain"},
                body=b"ephemeral-secret",
            )
        inm = next((v for k, v in headers.items() if k.lower() == "if-none-match"), None)
        cur_etag = f'"v{version}"'
        if inm == cur_etag:
            return MockHTTPResponse(
                status_code=304,
                reason="Not Modified",
                headers={"Cache-Control": "public, max-age=60", "ETag": cur_etag},
                body=b"",
            )
        return MockHTTPResponse(
            status_code=200,
            headers={
                "Content-Type": "application/javascript",
                "Cache-Control": "public, max-age=60",
                "ETag": cur_etag,
            },
            body=f"console.log('v{version}');".encode("utf-8"),
        )

    origin = LocalMockOriginServer()
    origin.handler = origin_handler
    origin_port = await origin.start()

    tunnel_target = LocalEchoTunnelTarget()
    tunnel_port = await tunnel_target.start()

    server = await make_server(
        allow_localhost=True,
        allow_private_ips=True,
        allowed_ports=[80, 443, 8080, 8443, origin_port, tunnel_port],
    )

    try:
        # =====================================================================
        # TASK 2: END-TO-END HTTP CACHING, ETAG REVALIDATION & NO-STORE
        # =====================================================================
        app_url = f"http://cdn.example.test:{origin_port}/app.js"
        req_app = f"GET {app_url} HTTP/1.1\r\nHost: cdn.example.test:{origin_port}\r\nConnection: close\r\n\r\n".encode("latin-1")

        # 1. Initial MISS
        s1, h1, b1 = await send_proxy_http_request(server.bound_port, req_app)
        assert s1 == 200 and h1["X-Cache"] == "MISS" and b1 == b"console.log('v1');"
        assert origin.request_count == 1

        # 2. Repeat HIT (zero origin fetch)
        s2, h2, b2 = await send_proxy_http_request(server.bound_port, req_app)
        assert s2 == 200 and h2["X-Cache"] == "HIT" and b2 == b"console.log('v1');"
        assert origin.request_count == 1

        # 3. Expire entry -> conditional If-None-Match -> 304 -> REVALIDATED reusing body
        cache_key = server.cache_manager.make_cache_key("GET", app_url)
        past = (datetime.now(timezone.utc) - timedelta(seconds=600)).isoformat()
        with server.db.transaction() as conn:
            conn.execute("UPDATE cache_entries SET expires_at = ? WHERE cache_key = ?", (past, cache_key))

        s3, h3, b3 = await send_proxy_http_request(server.bound_port, req_app)
        assert s3 == 200 and h3["X-Cache"] == "REVALIDATED" and b3 == b"console.log('v1');"
        assert origin.request_count == 2
        assert any(
            any(k.lower() == "if-none-match" and v == '"v1"' for k, v in req["headers"].items())
            for req in origin.received_requests[1:]
        )

        # 4. Origin content changes -> expired conditional request gets new 200 v2 and refreshes cache
        version = 2
        with server.db.transaction() as conn:
            conn.execute("UPDATE cache_entries SET expires_at = ? WHERE cache_key = ?", (past, cache_key))

        s4, h4, b4 = await send_proxy_http_request(server.bound_port, req_app)
        assert s4 == 200 and h4["X-Cache"] == "MISS" and b4 == b"console.log('v2');"

        s5, h5, b5 = await send_proxy_http_request(server.bound_port, req_app)
        assert s5 == 200 and h5["X-Cache"] == "HIT" and b5 == b"console.log('v2');"

        # 5. Cache-Control: no-store must not be persisted
        ns_url = f"http://cdn.example.test:{origin_port}{nostore_url_path}"
        ns_req = f"GET {ns_url} HTTP/1.1\r\nHost: cdn.example.test:{origin_port}\r\nConnection: close\r\n\r\n".encode("latin-1")
        s_ns, h_ns, b_ns = await send_proxy_http_request(server.bound_port, ns_req)
        assert s_ns == 200 and h_ns["X-Cache"] == "MISS" and b_ns == b"ephemeral-secret"
        assert server.db.get_cache_entry(server.cache_manager.make_cache_key("GET", ns_url)) is None

        # =====================================================================
        # TASK 3: HTTPS CONNECT TUNNELLING & UNSUPPORTED PORT BLOCKING
        # =====================================================================
        r_tun, w_tun = await asyncio.open_connection("127.0.0.1", server.bound_port)
        w_tun.write(
            f"CONNECT tls.example.test:{tunnel_port} HTTP/1.1\r\n"
            f"Host: tls.example.test:{tunnel_port}\r\n\r\n".encode("latin-1")
        )
        await w_tun.drain()
        hs = await r_tun.readuntil(b"\r\n\r\n")
        assert b"200 Connection Established" in hs

        w_tun.write(b"phase7-tls-payload")
        await w_tun.drain()
        echoed = await r_tun.readexactly(len(b"ECHO:phase7-tls-payload"))
        assert echoed == b"ECHO:phase7-tls-payload"
        w_tun.close()
        await w_tun.wait_closed()
        await asyncio.sleep(0.05)

        # Unsupported port rejected with 403
        s_bad_port, h_bad_port, _ = await send_proxy_http_request(
            server.bound_port,
            b"CONNECT tls.example.test:23 HTTP/1.1\r\nHost: tls.example.test:23\r\n\r\n",
        )
        assert s_bad_port == 403 and h_bad_port["X-Cache"] == "BLOCKED"

        # =====================================================================
        # TASK 4: DOMAIN FILTERING BEFORE CACHE & DYNAMIC DISABLE
        # =====================================================================
        server.domain_filter.add_blocked_domain("evil.example.test", reason="Phase 7 block", category="malware")
        s_blk1, h_blk1, _ = await send_proxy_http_request(
            server.bound_port,
            f"GET http://evil.example.test:{origin_port}/ HTTP/1.1\r\nHost: evil.example.test:{origin_port}\r\nConnection: close\r\n\r\n".encode("latin-1"),
        )
        assert s_blk1 == 403 and h_blk1["X-Cache"] == "BLOCKED"

        # Block cdn.example.test AFTER /app.js is cached -> cached object must NOT bypass block!
        origin_before_block = origin.request_count
        server.domain_filter.add_blocked_domain("cdn.example.test", reason="Cached domain blocked", category="custom")
        s_blk2, h_blk2, b_blk2 = await send_proxy_http_request(server.bound_port, req_app)
        assert s_blk2 == 403 and h_blk2["X-Cache"] == "BLOCKED"
        assert b"console.log" not in b_blk2
        assert origin.request_count == origin_before_block

        # Disable block rule -> cached entry is accessible again without proxy restart
        assert server.domain_filter.toggle_blocked_domain("cdn.example.test", False) is True
        s_unblk, h_unblk, b_unblk = await send_proxy_http_request(server.bound_port, req_app)
        assert s_unblk == 200 and h_unblk["X-Cache"] == "HIT" and b_unblk == b"console.log('v2');"

        # =====================================================================
        # TASK 5: CACHE CAPACITY, LRU EVICTION & DISK/SQLITE CONSISTENCY
        # =====================================================================
        # Enforce 1024-byte cap and concurrently store larger set of distinct 350-byte objects
        def big_handler(method: str, path: str, headers: dict[str, str], body: bytes) -> MockHTTPResponse:
            return MockHTTPResponse(
                status_code=200,
                headers={"Cache-Control": "public, max-age=120", "Content-Type": "text/plain"},
                body=(f"{path}:" + ("X" * 350)).encode("utf-8")[:350],
            )

        origin.handler = big_handler
        server.cache_manager.evictor.update_limit(1024)

        async def fetch_asset(i: int):
            u = f"http://lru.example.test:{origin_port}/blob-{i}"
            raw = f"GET {u} HTTP/1.1\r\nHost: lru.example.test:{origin_port}\r\nConnection: close\r\n\r\n".encode("latin-1")
            return await send_proxy_http_request(server.bound_port, raw)

        res_list = await asyncio.gather(*(fetch_asset(i) for i in range(6)))
        assert all(st == 200 for st, _, _ in res_list)
        assert server.db.get_total_cache_bytes() <= 1024
        assert server.db.get_setting_int("cache_evictions_total", 0) >= 1

        # Verify SQLite <-> disk .bin 1:1 consistency
        db_entries = server.db.list_cache_entries(limit=500)
        db_files = {Path(e["cache_file"]).resolve() for e in db_entries}
        disk_bins = {p.resolve() for p in server.settings.cache_dir.glob("*.bin")}
        assert db_files == disk_bins

        # =====================================================================
        # TASK 6: DASHBOARD END-TO-END VERIFICATION AGAINST LIVE SQLITE
        # =====================================================================
        await asyncio.sleep(0.05)
        summary = MetricsEngine(server.db).get_summary()
        assert summary["http_requests"] >= 14
        assert summary["https_connect_requests"] >= 1
        assert summary["blocked_requests"] >= 3
        assert summary["estimated_bandwidth_saved"] > 0

        monkeypatch.setenv("DB_PATH", str(server.settings.db_path))
        monkeypatch.setenv("CACHE_DIR", str(server.settings.cache_dir))
        monkeypatch.setenv("LOG_DIR", str(server.settings.log_dir))
        monkeypatch.setenv("STATUS_FILE", str(server.settings.status_file))

        app_path = str(Path(__file__).resolve().parent.parent / "app.py")
        at = AppTest.from_file(app_path, default_timeout=20)
        at.run()
        assert not at.exception

        # Check all 6 core dashboard modules render accurately with real backend data
        for page_name in (
            "Overview Dashboard",
            "Cache Management",
            "Live Traffic Monitor",
            "Security Center",
            "Bandwidth Analytics",
            "Request Logs",
        ):
            at.sidebar.radio[0].set_value(page_name).run()
            assert not at.exception, f"Error rendering {page_name}: {at.exception}"
            text = "\n".join(m.value for m in at.markdown)
            if page_name == "Overview Dashboard":
                assert "Blocked Requests" in text
                assert f"{summary['cache_hit_ratio']:.1f}%" in text
            elif page_name == "Cache Management":
                assert "LRU Evictions" in text
                assert len(at.dataframe[0].value) == len(db_entries)
            elif page_name == "Live Traffic Monitor":
                assert len(at.dataframe[0].value) == summary["total_requests"]
            elif page_name == "Security Center":
                assert "evil.example.test" in str(at.dataframe[0].value.to_dict())
            elif page_name == "Bandwidth Analytics":
                assert len(at.dataframe) >= 1
            elif page_name == "Request Logs":
                assert len(at.dataframe[0].value) >= 1

        assert server.conn_manager.active_count == 0
    finally:
        await server.stop()
        await origin.stop()
        await tunnel_target.stop()
