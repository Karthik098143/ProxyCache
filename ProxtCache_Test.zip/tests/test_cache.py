"""Tests for HTTP caching, ETag/Last-Modified validation, Cache-Control, expiration, LRU, and clearing."""

from __future__ import annotations

import asyncio

import pytest

from tests.conftest import send_proxy_http_request
from tests.mock_origin import LocalMockOriginServer, MockHTTPResponse


@pytest.mark.asyncio
async def test_cache_miss_hit_and_clearing(make_server) -> None:
    origin = LocalMockOriginServer()
    origin.handler = lambda m, p, h, b: MockHTTPResponse(
        status_code=200,
        headers={"Content-Type": "text/css", "Cache-Control": "public, max-age=120"},
        body=b"body { color: #00d4ff; }",
    )
    origin_port = await origin.start()
    server = await make_server(
        allow_localhost=True,
        allow_private_ips=True,
        allowed_ports=[80, 443, 8080, 8443, origin_port],
    )
    try:
        req = (
            f"GET http://cdn.example.test:{origin_port}/app.css HTTP/1.1\r\n"
            f"Host: cdn.example.test:{origin_port}\r\nConnection: close\r\n\r\n"
        ).encode("latin-1")

        # Cache MISS
        s1, h1, b1 = await send_proxy_http_request(server.bound_port, req)
        assert s1 == 200
        assert h1["X-Cache"] == "MISS"
        assert b1 == b"body { color: #00d4ff; }"
        assert origin.request_count == 1

        # Cache HIT (origin must NOT be contacted)
        s2, h2, b2 = await send_proxy_http_request(server.bound_port, req)
        assert s2 == 200
        assert h2["X-Cache"] == "HIT"
        assert b2 == b1
        assert origin.request_count == 1

        # Cache clearing
        cleared = server.cache_manager.clear_all()
        assert cleared == 1
        assert server.cache_manager.get_stats()["total_entries"] == 0

        # Subsequent request must MISS again
        s3, h3, _b3 = await send_proxy_http_request(server.bound_port, req)
        assert s3 == 200
        assert h3["X-Cache"] == "MISS"
        assert origin.request_count == 2
    finally:
        await server.stop()
        await origin.stop()


@pytest.mark.asyncio
async def test_etag_and_last_modified_revalidation(make_server) -> None:
    origin = LocalMockOriginServer()
    etag_val = '"v1-abc"'
    lm_val = "Wed, 21 Oct 2025 07:28:00 GMT"

    def _handler(method, path, headers, body):
        if headers.get("If-None-Match") == etag_val or headers.get("If-Modified-Since") == lm_val:
            return MockHTTPResponse(
                status_code=304,
                reason="Not Modified",
                headers={"ETag": etag_val, "Cache-Control": "max-age=60"},
            )
        return MockHTTPResponse(
            status_code=200,
            headers={
                "Content-Type": "application/javascript",
                "Cache-Control": "no-cache",
                "ETag": etag_val,
                "Last-Modified": lm_val,
            },
            body=b"console.log('proxycache');",
        )

    origin.handler = _handler
    origin_port = await origin.start()
    server = await make_server(
        allow_localhost=True,
        allow_private_ips=True,
        allowed_ports=[80, 443, 8080, 8443, origin_port],
    )
    try:
        req = (
            f"GET http://assets.example.test:{origin_port}/bundle.js HTTP/1.1\r\n"
            f"Host: assets.example.test:{origin_port}\r\nConnection: close\r\n\r\n"
        ).encode("latin-1")

        # Initial MISS
        s1, h1, b1 = await send_proxy_http_request(server.bound_port, req)
        assert s1 == 200
        assert h1["X-Cache"] == "MISS"

        # Verify ETag & Last-Modified are persisted in SQLite cache_entries
        cache_key = server.cache_manager.make_cache_key("GET", f"http://assets.example.test:{origin_port}/bundle.js")
        db_row = server.db.get_cache_entry(cache_key)
        assert db_row is not None
        assert db_row["etag"] == etag_val
        assert db_row["last_modified"] == lm_val

        # Second request must send If-None-Match + If-Modified-Since and get 304 -> REVALIDATED 200
        s2, h2, b2 = await send_proxy_http_request(server.bound_port, req)
        assert s2 == 200
        assert h2["X-Cache"] == "REVALIDATED"
        assert b2 == b"console.log('proxycache');"
        last_req_headers = origin.received_requests[-1]["headers"]
        assert last_req_headers.get("If-None-Match") == etag_val
        assert last_req_headers.get("If-Modified-Since") == lm_val

        # Third request within refreshed max-age=60 must be a HIT using reused cached body
        s3, h3, b3 = await send_proxy_http_request(server.bound_port, req)
        assert s3 == 200
        assert h3["X-Cache"] == "HIT"
        assert b3 == b"console.log('proxycache');"
        assert origin.request_count == 2
    finally:
        await server.stop()
        await origin.stop()


@pytest.mark.asyncio
async def test_expired_etag_last_modified_and_200_cache_refresh(make_server) -> None:
    origin = LocalMockOriginServer()
    lm_only_date = "Thu, 01 Jan 2026 00:00:00 GMT"
    state = {"etag": '"v1"', "body": b"version-1-payload", "ttl": 2}

    def _handler(method, path, headers, body):
        if path == "/etag-expired":
            if headers.get("If-None-Match") == state["etag"]:
                return MockHTTPResponse(
                    status_code=304,
                    reason="Not Modified",
                    headers={"ETag": state["etag"], "Cache-Control": "max-age=60"},
                )
            return MockHTTPResponse(
                status_code=200,
                headers={
                    "Content-Type": "text/plain",
                    "Cache-Control": f"max-age={state['ttl']}",
                    "ETag": state["etag"],
                },
                body=state["body"],
            )

        if path == "/lm-only":
            if headers.get("If-Modified-Since") == lm_only_date:
                return MockHTTPResponse(
                    status_code=304,
                    reason="Not Modified",
                    headers={"Last-Modified": lm_only_date, "Cache-Control": "max-age=60"},
                )
            return MockHTTPResponse(
                status_code=200,
                headers={
                    "Content-Type": "text/plain",
                    "Cache-Control": "max-age=1",
                    "Last-Modified": lm_only_date,
                },
                body=b"last-modified-body",
            )

        return MockHTTPResponse(status_code=404, body=b"not found")

    origin.handler = _handler
    origin_port = await origin.start()
    server = await make_server(
        allow_localhost=True,
        allow_private_ips=True,
        allowed_ports=[80, 443, 8080, 8443, origin_port],
    )
    try:
        # 1. Expired ETag-only resource: MISS -> HIT -> expire -> REVALIDATED (If-None-Match only)
        etag_url = f"http://cond.example.test:{origin_port}/etag-expired"
        etag_req = (
            f"GET {etag_url} HTTP/1.1\r\n"
            f"Host: cond.example.test:{origin_port}\r\nConnection: close\r\n\r\n"
        ).encode("latin-1")

        s1, h1, b1 = await send_proxy_http_request(server.bound_port, etag_req)
        assert s1 == 200 and h1["X-Cache"] == "MISS" and b1 == b"version-1-payload"

        etag_key = server.cache_manager.make_cache_key("GET", etag_url)
        row_v1 = server.db.get_cache_entry(etag_key)
        assert row_v1 is not None and row_v1["etag"] == '"v1"' and row_v1["last_modified"] is None

        s2, h2, b2 = await send_proxy_http_request(server.bound_port, etag_req)
        assert s2 == 200 and h2["X-Cache"] == "HIT" and b2 == b"version-1-payload"

        # Wait for max-age=2 to expire -> must send If-None-Match (not If-Modified-Since) and get 304
        await asyncio.sleep(2.15)
        s3, h3, b3 = await send_proxy_http_request(server.bound_port, etag_req)
        assert s3 == 200 and h3["X-Cache"] == "REVALIDATED" and b3 == b"version-1-payload"
        cond_hdrs = origin.received_requests[-1]["headers"]
        assert cond_hdrs.get("If-None-Match") == '"v1"'
        assert "If-Modified-Since" not in cond_hdrs

        # 2. Force expiration again and change origin to v2 -> 200 OK refresh must update cache
        state["etag"] = '"v2"'
        state["body"] = b"version-2-updated-payload"
        state["ttl"] = 60
        with server.db.transaction() as conn:
            conn.execute(
                "UPDATE cache_entries SET expires_at = '2000-01-01T00:00:00Z' WHERE cache_key = ?",
                (etag_key,),
            )

        s4, h4, b4 = await send_proxy_http_request(server.bound_port, etag_req)
        assert s4 == 200 and h4["X-Cache"] == "MISS" and b4 == b"version-2-updated-payload"
        assert origin.received_requests[-1]["headers"].get("If-None-Match") == '"v1"'

        row_v2 = server.db.get_cache_entry(etag_key)
        assert row_v2 is not None
        assert row_v2["etag"] == '"v2"'
        assert row_v2["content_length"] == len(b"version-2-updated-payload")

        # Next request must be a HIT serving updated v2 body without touching origin
        count_before_hit = origin.request_count
        s5, h5, b5 = await send_proxy_http_request(server.bound_port, etag_req)
        assert s5 == 200 and h5["X-Cache"] == "HIT" and b5 == b"version-2-updated-payload"
        assert origin.request_count == count_before_hit

        # 3. Last-Modified-only resource: MISS -> expire -> REVALIDATED (If-Modified-Since only)
        lm_url = f"http://cond.example.test:{origin_port}/lm-only"
        lm_req = (
            f"GET {lm_url} HTTP/1.1\r\n"
            f"Host: cond.example.test:{origin_port}\r\nConnection: close\r\n\r\n"
        ).encode("latin-1")

        sl1, hl1, bl1 = await send_proxy_http_request(server.bound_port, lm_req)
        assert sl1 == 200 and hl1["X-Cache"] == "MISS" and bl1 == b"last-modified-body"

        lm_key = server.cache_manager.make_cache_key("GET", lm_url)
        row_lm = server.db.get_cache_entry(lm_key)
        assert row_lm is not None and row_lm["last_modified"] == lm_only_date and row_lm["etag"] is None

        await asyncio.sleep(1.15)
        sl2, hl2, bl2 = await send_proxy_http_request(server.bound_port, lm_req)
        assert sl2 == 200 and hl2["X-Cache"] == "REVALIDATED" and bl2 == b"last-modified-body"
        lm_req_hdrs = origin.received_requests[-1]["headers"]
        assert lm_req_hdrs.get("If-Modified-Since") == lm_only_date
        assert "If-None-Match" not in lm_req_hdrs
    finally:
        await server.stop()
        await origin.stop()


@pytest.mark.asyncio
async def test_no_store_and_expiration(make_server) -> None:
    origin = LocalMockOriginServer()

    def _handler(method, path, headers, body):
        if path == "/secret":
            return MockHTTPResponse(
                status_code=200,
                headers={"Cache-Control": "no-store"},
                body=b"secret-token",
            )
        return MockHTTPResponse(
            status_code=200,
            headers={"Cache-Control": "max-age=2"},
            body=b"short-lived",
        )

    origin.handler = _handler
    origin_port = await origin.start()
    server = await make_server(
        allow_localhost=True,
        allow_private_ips=True,
        allowed_ports=[80, 443, 8080, 8443, origin_port],
    )
    try:
        # no-store must never be stored
        req_secret = (
            f"GET http://api.example.test:{origin_port}/secret HTTP/1.1\r\n"
            f"Host: api.example.test:{origin_port}\r\nConnection: close\r\n\r\n"
        ).encode("latin-1")
        await send_proxy_http_request(server.bound_port, req_secret)
        await send_proxy_http_request(server.bound_port, req_secret)
        assert origin.request_count == 2
        assert server.cache_manager.get_stats()["total_entries"] == 0

        # max-age=2 expires after 2.15s
        req_ttl = (
            f"GET http://api.example.test:{origin_port}/short HTTP/1.1\r\n"
            f"Host: api.example.test:{origin_port}\r\nConnection: close\r\n\r\n"
        ).encode("latin-1")
        _, h1, _ = await send_proxy_http_request(server.bound_port, req_ttl)
        assert h1["X-Cache"] == "MISS"
        _, h2, _ = await send_proxy_http_request(server.bound_port, req_ttl)
        assert h2["X-Cache"] == "HIT"
        await asyncio.sleep(2.15)
        _, h3, _ = await send_proxy_http_request(server.bound_port, req_ttl)
        assert h3["X-Cache"] == "MISS"
    finally:
        await server.stop()
        await origin.stop()


@pytest.mark.asyncio
async def test_lru_eviction(make_server) -> None:
    origin = LocalMockOriginServer()
    origin.handler = lambda m, p, h, b: MockHTTPResponse(
        status_code=200,
        headers={"Cache-Control": "max-age=300"},
        body=b"X" * 700,
    )
    origin_port = await origin.start()
    server = await make_server(
        allow_localhost=True,
        allow_private_ips=True,
        allowed_ports=[80, 443, 8080, 8443, origin_port],
    )
    # Tighten cache limit to 1500 bytes so 2 entries fit (1400B) and a 3rd evicts the oldest
    server.cache_manager.update_limits(
        max_cache_size_bytes=1500,
        max_object_size_bytes=1500,
        default_ttl_seconds=300,
    )
    try:
        for path in ("/a", "/b"):
            await send_proxy_http_request(
                server.bound_port,
                f"GET http://lru.example.test:{origin_port}{path} HTTP/1.1\r\n"
                f"Host: lru.example.test:{origin_port}\r\nConnection: close\r\n\r\n".encode("latin-1"),
            )
            await asyncio.sleep(0.05)

        # Touch /a so /b becomes the LRU victim (wait 1.05s so ISO second advances cleanly)
        await asyncio.sleep(1.05)
        _, hit_a, _ = await send_proxy_http_request(
            server.bound_port,
            f"GET http://lru.example.test:{origin_port}/a HTTP/1.1\r\n"
            f"Host: lru.example.test:{origin_port}\r\nConnection: close\r\n\r\n".encode("latin-1"),
        )
        assert hit_a["X-Cache"] == "HIT"

        # Add /c -> must evict /b while keeping /a
        await asyncio.sleep(1.05)
        await send_proxy_http_request(
            server.bound_port,
            f"GET http://lru.example.test:{origin_port}/c HTTP/1.1\r\n"
            f"Host: lru.example.test:{origin_port}\r\nConnection: close\r\n\r\n".encode("latin-1"),
        )

        urls = {e["url"] for e in server.cache_manager.list_entries()}
        assert f"http://lru.example.test:{origin_port}/a" in urls
        assert f"http://lru.example.test:{origin_port}/c" in urls
        assert f"http://lru.example.test:{origin_port}/b" not in urls
    finally:
        await server.stop()
        await origin.stop()


@pytest.mark.asyncio
async def test_private_set_cookie_and_vary_policies(make_server) -> None:
    origin = LocalMockOriginServer()

    def _handler(method, path, headers, body):
        if path == "/private":
            return MockHTTPResponse(
                status_code=200,
                headers={"Cache-Control": "private, max-age=120"},
                body=b"private-user-data",
            )
        if path == "/cookie":
            return MockHTTPResponse(
                status_code=200,
                headers={"Set-Cookie": "sid=xyz; HttpOnly", "Cache-Control": "max-age=120"},
                body=b"session-page",
            )
        if path == "/vary":
            enc = headers.get("Accept-Encoding", "identity")
            return MockHTTPResponse(
                status_code=200,
                headers={"Cache-Control": "max-age=120", "Vary": "Accept-Encoding"},
                body=f"payload-{enc}".encode("utf-8"),
            )
        return MockHTTPResponse(status_code=404, body=b"not found")

    origin.handler = _handler
    origin_port = await origin.start()
    server = await make_server(
        allow_localhost=True,
        allow_private_ips=True,
        allowed_ports=[80, 443, 8080, 8443, origin_port],
    )
    try:
        # private and Set-Cookie must not be cached
        for path in ("/private", "/cookie"):
            req = (
                f"GET http://policy.example.test:{origin_port}{path} HTTP/1.1\r\n"
                f"Host: policy.example.test:{origin_port}\r\nConnection: close\r\n\r\n"
            ).encode("latin-1")
            await send_proxy_http_request(server.bound_port, req)
            await send_proxy_http_request(server.bound_port, req)
        assert origin.request_count == 4

        # Vary: Accept-Encoding matches same encoding, misses on different encoding
        req_gzip = (
            f"GET http://policy.example.test:{origin_port}/vary HTTP/1.1\r\n"
            f"Host: policy.example.test:{origin_port}\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n"
        ).encode("latin-1")
        req_id = (
            f"GET http://policy.example.test:{origin_port}/vary HTTP/1.1\r\n"
            f"Host: policy.example.test:{origin_port}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
        ).encode("latin-1")
        _, h1, b1 = await send_proxy_http_request(server.bound_port, req_gzip)
        assert h1["X-Cache"] == "MISS"
        assert b1 == b"payload-gzip"

        _, h2, b2 = await send_proxy_http_request(server.bound_port, req_gzip)
        assert h2["X-Cache"] == "HIT"
        assert b2 == b"payload-gzip"

        _, h3, b3 = await send_proxy_http_request(server.bound_port, req_id)
        assert h3["X-Cache"] == "MISS"
        assert b3 == b"payload-identity"
    finally:
        await server.stop()
        await origin.stop()
