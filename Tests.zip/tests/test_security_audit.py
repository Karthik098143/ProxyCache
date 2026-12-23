"""Security, reliability, and edge-case audit regression tests."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from pathlib import Path
import socket

import pytest

from cache.cache_manager import CacheManager
from cache.cache_policy import is_response_cacheable, parse_cache_control
from database.db_manager import DatabaseManager
from proxy.response_handler import ResponseReadError, build_http_response, read_origin_response
from security.request_validator import RequestSecurityError, RequestValidator
from tests.conftest import send_proxy_http_request


def _pick_closed_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _make_stream_reader(payload: bytes) -> asyncio.StreamReader:
    reader = asyncio.StreamReader()
    reader.feed_data(payload)
    reader.feed_eof()
    return reader


@pytest.mark.asyncio
async def test_userinfo_at_and_port_range_rejected(make_server) -> None:
    server = await make_server()
    try:
        malformed_requests = [
            b"GET http://public.example.test@127.0.0.1:8080/ HTTP/1.1\r\nHost: public.example.test\r\nConnection: close\r\n\r\n",
            b"GET http://user:pass@public.example.test/ HTTP/1.1\r\nHost: public.example.test\r\nConnection: close\r\n\r\n",
            b"CONNECT public.example.test@127.0.0.1:443 HTTP/1.1\r\nHost: public.example.test:443\r\n\r\n",
            b"CONNECT public.example.test:0 HTTP/1.1\r\nHost: public.example.test:0\r\n\r\n",
            b"GET http://public.example.test:65536/ HTTP/1.1\r\nHost: public.example.test:65536\r\nConnection: close\r\n\r\n",
            b"GET http://public.example.test:\xb2/ HTTP/1.1\r\nHost: public.example.test\r\nConnection: close\r\n\r\n",
        ]
        for raw in malformed_requests:
            status, headers, _body = await send_proxy_http_request(server.bound_port, raw)
            assert status == 400, f"Expected 400 for {raw!r}, got {status}"
            assert headers["X-Cache"] == "ERROR"
    finally:
        await server.stop()


@pytest.mark.asyncio
async def test_unicode_content_length_rejected(make_server) -> None:
    # Latin-1 byte 0xB2 ('²') passes str.isdigit() in Python unless isascii() is enforced.
    validator = RequestValidator()
    with pytest.raises(RequestSecurityError) as exc_info:
        validator.validate_headers(
            method="POST",
            target_host="example.test",
            raw_headers=[("Host", "example.test"), ("Content-Length", "\xb2")],
        )
    assert exc_info.value.status_code == 400

    server = await make_server()
    try:
        raw = (
            b"POST http://public.example.test/submit HTTP/1.1\r\n"
            b"Host: public.example.test\r\n"
            b"Content-Length: \xb2\r\n"
            b"Connection: close\r\n\r\n"
        )
        status, _headers, _body = await send_proxy_http_request(server.bound_port, raw)
        assert status == 400
    finally:
        await server.stop()


@pytest.mark.asyncio
async def test_origin_oversized_and_smuggled_response_rejected(make_server) -> None:
    # 1. Oversized Content-Length body
    oversized_cl = _make_stream_reader(
        b"HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n" + b"A" * 500
    )
    with pytest.raises(ResponseReadError, match="exceeds maximum size"):
        await read_origin_response(oversized_cl, "GET", timeout=2.0, max_bytes=128)

    # 2. Oversized EOF-delimited body
    oversized_eof = _make_stream_reader(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + b"B" * 300)
    with pytest.raises(ResponseReadError, match="exceeds maximum size"):
        await read_origin_response(oversized_eof, "GET", timeout=2.0, max_bytes=128)

    # 3. Conflicting TE + CL smuggling
    te_cl = _make_stream_reader(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
    )
    with pytest.raises(ResponseReadError, match="Ambiguous origin response"):
        await read_origin_response(te_cl, "GET", timeout=2.0)

    # 4. Conflicting Content-Length values
    dup_cl = _make_stream_reader(
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\nhello"
    )
    with pytest.raises(ResponseReadError, match="Conflicting Content-Length"):
        await read_origin_response(dup_cl, "GET", timeout=2.0)

    # 5. Non-ASCII Content-Length
    unicode_cl = _make_stream_reader(
        b"HTTP/1.1 200 OK\r\nContent-Length: \xb2\r\n\r\nhello"
    )
    with pytest.raises(ResponseReadError, match="Invalid Content-Length"):
        await read_origin_response(unicode_cl, "GET", timeout=2.0)

    # 6. End-to-end proxy turns smuggled origin response into 502 without leaking internals
    async def handle_smuggled_origin(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readuntil(b"\r\n\r\n")
        writer.write(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
        )
        await writer.drain()
        writer.close()

    raw_origin = await asyncio.start_server(handle_smuggled_origin, "127.0.0.1", 0)
    origin_port = raw_origin.sockets[0].getsockname()[1]
    server = await make_server(
        allow_localhost=True,
        allow_private_ips=True,
        allowed_ports=[80, 443, 8080, 8443, origin_port],
    )
    try:
        status, _h, body = await send_proxy_http_request(
            server.bound_port,
            f"GET http://smuggle.example.test:{origin_port}/ HTTP/1.1\r\n"
            f"Host: smuggle.example.test:{origin_port}\r\nConnection: close\r\n\r\n".encode("latin-1"),
        )
        assert status == 502
        assert b"Ambiguous origin response" not in body
    finally:
        await server.stop()
        raw_origin.close()
        await raw_origin.wait_closed()


def test_response_crlf_sanitization_and_dynamic_hop_by_hop() -> None:
    wire = build_http_response(
        status_code=200,
        reason="OK\r\nSet-Cookie: injected=1",
        headers={
            "Content-Type": "text/plain\r\nX-Injected: evil",
            "Connection": "x-internal-hop, keep-alive",
            "X-Internal-Hop": "secret-token",
        },
        body=b"safe",
    )
    head, _, body = wire.partition(b"\r\n\r\n")
    assert body == b"safe"
    assert b"\r\nSet-Cookie:" not in head
    assert b"\r\nX-Injected:" not in head
    assert b"X-Internal-Hop" not in head
    assert b"secret-token" not in head


def test_vary_star_list_and_non_ascii_cache_control() -> None:
    ok, reason = is_response_cacheable(
        method="GET",
        status_code=200,
        request_headers={},
        response_headers={"Vary": "Accept-Encoding, *", "Cache-Control": "public, max-age=60"},
        body_size=4,
        max_object_size_bytes=1024 * 1024,
    )
    assert ok is False
    assert "Vary" in reason

    cc = parse_cache_control("max-age=\xb2, s-maxage=\xb2, stale-while-revalidate=\xb2")
    assert cc.max_age is None
    assert cc.s_maxage is None
    assert cc.stale_while_revalidate is None


def test_corrupted_cache_metadata_recovers_and_purges_entry(tmp_path: Path) -> None:
    db = DatabaseManager(tmp_path / "audit_corrupt.db")
    db.initialize()
    cache_dir = tmp_path / "cache"
    cm = CacheManager(db=db, cache_dir=cache_dir, max_cache_size_bytes=1024 * 1024)

    url = "http://example.test/data.txt"
    entry_id = cm.store(
        method="GET",
        hostname="example.test",
        url=url,
        status_code=200,
        request_headers={},
        response_headers={"Cache-Control": "public, max-age=60"},
        body=b"payload",
    )
    assert entry_id is not None

    key = cm.make_cache_key("GET", url)
    with db.transaction() as conn:
        conn.execute(
            "UPDATE cache_entries SET response_headers = ? WHERE cache_key = ?",
            ("{not-valid-json", key),
        )

    res = cm.lookup("GET", url, {})
    assert res.status == "MISS"
    assert db.get_cache_entry(key) is None
    assert list(cache_dir.glob("*.bin")) == []


def test_cache_store_db_failure_cleans_orphan_disk_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = DatabaseManager(tmp_path / "audit_orphan.db")
    db.initialize()
    cache_dir = tmp_path / "cache"
    cm = CacheManager(db=db, cache_dir=cache_dir, max_cache_size_bytes=1024 * 1024)

    def _boom(_record):
        raise RuntimeError("simulated sqlite failure")

    monkeypatch.setattr(db, "upsert_cache_entry", _boom)

    result = cm.store(
        method="GET",
        hostname="example.test",
        url="http://example.test/asset.js",
        status_code=200,
        request_headers={"Accept-Encoding": "gzip"},
        response_headers={"Cache-Control": "public, max-age=60", "Vary": "Accept-Encoding"},
        body=b"console.log(1);",
    )
    assert result is None
    assert [p for p in cache_dir.iterdir() if p.is_file() and p.name != ".gitkeep"] == []


@pytest.mark.asyncio
async def test_swr_background_task_cancelled_on_shutdown(make_server) -> None:
    started = asyncio.Event()
    cancelled = asyncio.Event()

    async def slow_origin(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await reader.readuntil(b"\r\n\r\n")
            started.set()
            await asyncio.sleep(5.0)
        except asyncio.CancelledError:
            cancelled.set()
            raise
        finally:
            writer.close()

    raw_origin = await asyncio.start_server(slow_origin, "127.0.0.1", 0)
    origin_port = raw_origin.sockets[0].getsockname()[1]
    server = await make_server(
        allow_localhost=True,
        allow_private_ips=True,
        allowed_ports=[80, 443, 8080, 8443, origin_port],
    )
    try:
        url = f"http://swr.example.test:{origin_port}/item"
        server.cache_manager.store(
            method="GET",
            hostname="swr.example.test",
            url=url,
            status_code=200,
            request_headers={},
            response_headers={"Cache-Control": "public, max-age=1, stale-while-revalidate=60"},
            body=b"stale-body",
        )
        key = server.cache_manager.make_cache_key("GET", url)
        stale_expires = (datetime.now(timezone.utc) - timedelta(seconds=5)).isoformat()
        with server.db.transaction() as conn:
            conn.execute(
                "UPDATE cache_entries SET expires_at = ? WHERE cache_key = ?",
                (stale_expires, key),
            )

        status, headers, body = await send_proxy_http_request(
            server.bound_port,
            f"GET {url} HTTP/1.1\r\nHost: swr.example.test:{origin_port}\r\nConnection: close\r\n\r\n".encode("latin-1"),
        )
        assert status == 200
        assert headers["X-Cache"] == "STALE-HIT"
        assert body == b"stale-body"

        await asyncio.wait_for(started.wait(), timeout=2.0)
        assert len(server.http_handler._bg_tasks) == 1

        await server.stop()
        assert len(server.http_handler._bg_tasks) == 0
    finally:
        raw_origin.close()
        await raw_origin.wait_closed()


@pytest.mark.asyncio
async def test_502_sanitizes_internal_socket_details(make_server) -> None:
    dead_port = _pick_closed_port()
    server = await make_server(
        allow_localhost=True,
        allow_private_ips=True,
        allowed_ports=[80, 443, 8080, 8443, dead_port],
    )
    try:
        for req_bytes in (
            f"GET http://dead.example.test:{dead_port}/ HTTP/1.1\r\nHost: dead.example.test:{dead_port}\r\nConnection: close\r\n\r\n".encode("latin-1"),
            f"CONNECT dead.example.test:{dead_port} HTTP/1.1\r\nHost: dead.example.test:{dead_port}\r\n\r\n".encode("latin-1"),
        ):
            status, headers, body = await send_proxy_http_request(server.bound_port, req_bytes)
            assert status == 502
            assert headers["X-Cache"] == "ERROR"
            text = body.decode("utf-8", errors="replace")
            assert "WinError" not in text
            assert "Errno" not in text
            assert "Connect call failed" not in text
    finally:
        await server.stop()
