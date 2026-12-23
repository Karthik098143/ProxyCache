"""Phase 4 integration tests: HTTP/cache correctness, concurrency, disconnect resilience, and security."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from cache.cache_manager import CacheManager
from database.db_manager import DatabaseManager
from tests.conftest import send_proxy_http_request
from tests.mock_origin import LocalMockOriginServer, MockHTTPResponse


@pytest.mark.asyncio
async def test_negative_chunk_size_and_excessive_trailers_rejected(make_server) -> None:
    # 1. Negative hex chunk length in client POST -> 400 (never unhandled ValueError)
    # 2. Excessive chunked trailers -> 431
    async def handle_negative_origin(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        await reader.readuntil(b"\r\n\r\n")
        writer.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n-5\r\nhello\r\n0\r\n\r\n")
        await writer.drain()
        writer.close()

    bad_origin = await asyncio.start_server(handle_negative_origin, "127.0.0.1", 0)
    origin_port = bad_origin.sockets[0].getsockname()[1]
    server = await make_server(
        allow_localhost=True,
        allow_private_ips=True,
        allowed_ports=[80, 443, 8080, 8443, origin_port],
    )
    try:
        neg_req = (
            f"POST http://chunk.example.test:{origin_port}/post HTTP/1.1\r\n"
            f"Host: chunk.example.test:{origin_port}\r\n"
            f"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
            f"-5\r\nhello\r\n0\r\n\r\n"
        ).encode("latin-1")
        s_neg, _, _ = await send_proxy_http_request(server.bound_port, neg_req)
        assert s_neg == 400

        huge_trailer = ("X-Junk: " + ("a" * 600) + "\r\n") * 120
        trailer_req = (
            f"POST http://chunk.example.test:{origin_port}/post HTTP/1.1\r\n"
            f"Host: chunk.example.test:{origin_port}\r\n"
            f"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
            f"0\r\n{huge_trailer}\r\n"
        ).encode("latin-1")
        s_tr, _, _ = await send_proxy_http_request(server.bound_port, trailer_req)
        assert s_tr == 431

        # Negative chunk length from origin -> clean 502
        s_orig, h_orig, _ = await send_proxy_http_request(
            server.bound_port,
            f"GET http://chunk.example.test:{origin_port}/ HTTP/1.1\r\n"
            f"Host: chunk.example.test:{origin_port}\r\nConnection: close\r\n\r\n".encode("latin-1"),
        )
        assert s_orig == 502
        assert h_orig["X-Cache"] == "ERROR"
    finally:
        await server.stop()
        bad_origin.close()
        await bad_origin.wait_closed()


@pytest.mark.asyncio
async def test_dynamic_hop_by_hop_request_stripping_and_persistent_close(make_server) -> None:
    seen_headers: list[dict[str, str]] = []

    def handler(method: str, path: str, headers: dict[str, str], body: bytes) -> MockHTTPResponse:
        seen_headers.append(headers)
        return MockHTTPResponse(
            status_code=200,
            headers={"Cache-Control": "no-store", "Content-Type": "text/plain"},
            body=b"ok",
        )

    origin = LocalMockOriginServer()
    origin.handler = handler
    origin_port = await origin.start()
    server = await make_server(
        allow_localhost=True,
        allow_private_ips=True,
        allowed_ports=[80, 443, 8080, 8443, origin_port],
    )
    try:
        raw = (
            f"GET http://hop.example.test:{origin_port}/ping HTTP/1.1\r\n"
            f"Host: hop.example.test:{origin_port}\r\n"
            f"Connection: x-secret-hop\r\n"
            f"X-Secret-Hop: do-not-forward\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("latin-1")
        status, resp_headers, body = await send_proxy_http_request(server.bound_port, raw)
        assert status == 200
        assert body == b"ok"
        assert resp_headers.get("Connection", "").lower() == "close"
        assert len(seen_headers) == 1
        lowered = {k.lower(): v for k, v in seen_headers[0].items()}
        assert "x-secret-hop" not in lowered
    finally:
        await server.stop()
        await origin.stop()


@pytest.mark.asyncio
async def test_abrupt_client_disconnect_handled_cleanly(make_server) -> None:
    origin_started = asyncio.Event()

    async def slow_origin(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readuntil(b"\r\n\r\n")
        origin_started.set()
        await asyncio.sleep(0.25)
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone")
        try:
            await writer.drain()
        except OSError:
            pass
        writer.close()

    slow = await asyncio.start_server(slow_origin, "127.0.0.1", 0)
    origin_port = slow.sockets[0].getsockname()[1]
    server = await make_server(
        allow_localhost=True,
        allow_private_ips=True,
        allowed_ports=[80, 443, 8080, 8443, origin_port],
    )
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", server.bound_port)
        writer.write(
            f"GET http://drop.example.test:{origin_port}/slow HTTP/1.1\r\n"
            f"Host: drop.example.test:{origin_port}\r\nConnection: close\r\n\r\n".encode("latin-1")
        )
        await writer.drain()
        await asyncio.wait_for(origin_started.wait(), timeout=2.0)
        # Drop client TCP socket before origin replies
        writer.close()
        await writer.wait_closed()

        # Wait briefly for proxy task cleanup
        await asyncio.sleep(0.4)
        assert server.conn_manager.active_count == 0
    finally:
        await server.stop()
        slow.close()
        await slow.wait_closed()


@pytest.mark.asyncio
async def test_304_no_store_purges_cache_and_oversized_object_respects_cache_cap(
    make_server, tmp_path: Path
) -> None:
    # 1. Single object exceeding max_cache_size_bytes must never be stored
    db = DatabaseManager(tmp_path / "cap_test.db")
    db.initialize()
    cm = CacheManager(
        db=db,
        cache_dir=tmp_path / "cache",
        max_cache_size_bytes=1024,
        max_object_size_bytes=8192,
    )
    stored = cm.store(
        method="GET",
        hostname="cap.example.test",
        url="http://cap.example.test/big",
        status_code=200,
        request_headers={},
        response_headers={"Cache-Control": "public, max-age=60"},
        body=b"X" * 2048,
    )
    assert stored is None
    assert db.get_total_cache_bytes() == 0

    # 2. If origin returns 304 Not Modified with Cache-Control: no-store, purge cache entry
    call_count = 0

    def origin_handler(method: str, path: str, headers: dict[str, str], body: bytes) -> MockHTTPResponse:
        nonlocal call_count
        call_count += 1
        lower_hdrs = {k.lower(): v for k, v in headers.items()}
        if "if-none-match" in lower_hdrs:
            return MockHTTPResponse(
                status_code=304,
                headers={"Cache-Control": "no-store", "ETag": '"v1"'},
                body=b"",
            )
        return MockHTTPResponse(
            status_code=200,
            headers={"Cache-Control": "public, max-age=60", "ETag": '"v1"'},
            body=b"initial-cached",
        )

    origin = LocalMockOriginServer()
    origin.handler = origin_handler
    origin_port = await origin.start()
    server = await make_server(
        allow_localhost=True,
        allow_private_ips=True,
        allowed_ports=[80, 443, 8080, 8443, origin_port],
    )
    try:
        url = f"http://nostore304.example.test:{origin_port}/res"
        raw = (
            f"GET {url} HTTP/1.1\r\n"
            f"Host: nostore304.example.test:{origin_port}\r\nConnection: close\r\n\r\n"
        ).encode("latin-1")

        s1, h1, b1 = await send_proxy_http_request(server.bound_port, raw)
        assert s1 == 200 and h1["X-Cache"] == "MISS" and b1 == b"initial-cached"

        # Expire entry manually to trigger conditional If-None-Match
        key = server.cache_manager.make_cache_key("GET", url)
        expired_ts = (datetime.now(timezone.utc) - timedelta(seconds=10)).isoformat()
        with server.db.transaction() as conn:
            conn.execute("UPDATE cache_entries SET expires_at = ? WHERE cache_key = ?", (expired_ts, key))

        s2, h2, b2 = await send_proxy_http_request(server.bound_port, raw)
        assert s2 == 200 and h2["X-Cache"] == "REVALIDATED" and b2 == b"initial-cached"

        # Entry must have been purged from SQLite + disk due to 304 Cache-Control: no-store
        assert server.db.get_cache_entry(key) is None
        assert server.db.get_total_cache_bytes() == 0

        # Subsequent request must MISS instead of serving deleted entry
        s3, h3, _ = await send_proxy_http_request(server.bound_port, raw)
        assert s3 == 200 and h3["X-Cache"] == "MISS"
        assert call_count == 3
    finally:
        await server.stop()
        await origin.stop()


@pytest.mark.asyncio
async def test_connect_disallowed_port_blocked(make_server) -> None:
    server = await make_server()
    try:
        s, h, _ = await send_proxy_http_request(
            server.bound_port,
            b"CONNECT example.com:22 HTTP/1.1\r\nHost: example.com:22\r\n\r\n",
        )
        assert s == 403
        assert h["X-Cache"] == "BLOCKED"
    finally:
        await server.stop()


@pytest.mark.asyncio
async def test_concurrent_misses_hits_and_lru_capacity_under_load(make_server) -> None:
    def handler(method: str, path: str, headers: dict[str, str], body: bytes) -> MockHTTPResponse:
        payload = (f"payload:{path}:" + ("Z" * 200)).encode("utf-8")[:200]
        return MockHTTPResponse(
            status_code=200,
            headers={"Cache-Control": "public, max-age=120", "Content-Type": "text/plain"},
            body=payload,
        )

    origin = LocalMockOriginServer()
    origin.handler = handler
    origin_port = await origin.start()
    # Cap total cache at 1024 bytes (each payload is 200 bytes -> max 5 entries)
    server = await make_server(
        allow_localhost=True,
        allow_private_ips=True,
        allowed_ports=[80, 443, 8080, 8443, origin_port],
        rate_limit_rpm=500,
        rate_limit_burst=500,
    )
    server.cache_manager.evictor.update_limit(1024)
    try:
        async def fetch(idx: int):
            path = f"/item-{idx}"
            raw = (
                f"GET http://conc.example.test:{origin_port}{path} HTTP/1.1\r\n"
                f"Host: conc.example.test:{origin_port}\r\nConnection: close\r\n\r\n"
            ).encode("latin-1")
            return idx, *(await send_proxy_http_request(server.bound_port, raw))

        # 12 concurrent MISS requests across 12 distinct 200-byte resources
        miss_results = await asyncio.gather(*(fetch(i) for i in range(12)))
        for idx, status, headers, body in miss_results:
            assert status == 200
            assert headers["X-Cache"] == "MISS"
            assert body.startswith(f"payload:/item-{idx}:".encode("utf-8"))
            assert len(body) == 200

        # Storage cap must never be exceeded after concurrent burst
        assert server.db.get_total_cache_bytes() <= 1024

        # Concurrent HITs for a retained item (fetch sequentially once to guarantee retained, then slam concurrently)
        _, _, _, _ = await fetch(99)
        hit_results = await asyncio.gather(*(fetch(99) for _ in range(10)))
        for _idx, status, headers, body in hit_results:
            assert status == 200
            assert headers["X-Cache"] == "HIT"
            assert len(body) == 200

        assert server.db.get_total_cache_bytes() <= 1024
    finally:
        await server.stop()
        await origin.stop()
