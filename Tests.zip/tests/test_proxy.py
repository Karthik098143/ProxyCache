"""Tests for forward HTTP proxy methods, concurrency, timeouts, and graceful shutdown."""

from __future__ import annotations

import asyncio
import json

import pytest

from tests.conftest import send_proxy_http_request
from tests.mock_origin import LocalMockOriginServer, MockHTTPResponse


@pytest.mark.asyncio
async def test_http_get_head_post_forwarding(make_server) -> None:
    origin = LocalMockOriginServer()
    origin_port = await origin.start()
    server = await make_server(
        allow_localhost=True,
        allow_private_ips=True,
        allowed_ports=[80, 443, 8080, 8443, origin_port],
    )
    try:
        # 1. GET forwarding
        status, headers, body = await send_proxy_http_request(
            server.bound_port,
            f"GET http://app.example.test:{origin_port}/hello HTTP/1.1\r\n"
            f"Host: app.example.test:{origin_port}\r\n"
            f"Connection: close\r\n\r\n".encode("latin-1"),
        )
        assert status == 200
        assert body == b"GET /hello"
        assert headers.get("X-Cache") == "MISS"

        # 2. HEAD forwarding (must return headers, empty body)
        status_h, headers_h, body_h = await send_proxy_http_request(
            server.bound_port,
            f"HEAD http://app.example.test:{origin_port}/headcheck HTTP/1.1\r\n"
            f"Host: app.example.test:{origin_port}\r\n"
            f"Connection: close\r\n\r\n".encode("latin-1"),
        )
        assert status_h == 200
        assert body_h == b""

        # 3. POST forwarding (must bypass cache and forward body)
        payload = b'{"user":"alice"}'
        status_p, headers_p, body_p = await send_proxy_http_request(
            server.bound_port,
            f"POST http://app.example.test:{origin_port}/submit HTTP/1.1\r\n"
            f"Host: app.example.test:{origin_port}\r\n"
            f"Content-Length: {len(payload)}\r\n"
            f"Connection: close\r\n\r\n".encode("latin-1")
            + payload,
        )
        assert status_p == 200
        assert headers_p.get("X-Cache") == "BYPASS"
        assert body_p == b"POST /submit"
        assert origin.received_requests[-1]["body"] == payload
    finally:
        await server.stop()
        await origin.stop()


@pytest.mark.asyncio
async def test_concurrent_clients(make_server) -> None:
    origin = LocalMockOriginServer()
    origin_port = await origin.start()
    server = await make_server(
        allow_localhost=True,
        allow_private_ips=True,
        allowed_ports=[80, 443, 8080, 8443, origin_port],
    )
    try:
        async def _req(idx: int):
            return await send_proxy_http_request(
                server.bound_port,
                f"GET http://concurrent.example.test:{origin_port}/item/{idx} HTTP/1.1\r\n"
                f"Host: concurrent.example.test:{origin_port}\r\n"
                f"Connection: close\r\n\r\n".encode("latin-1"),
            )

        results = await asyncio.gather(*[_req(i) for i in range(15)])
        assert len(results) == 15
        for idx, (status, _hdrs, body) in enumerate(results):
            assert status == 200
            assert body == f"GET /item/{idx}".encode("utf-8")
    finally:
        await server.stop()
        await origin.stop()


@pytest.mark.asyncio
async def test_connection_timeout_and_graceful_shutdown(make_server) -> None:
    origin = LocalMockOriginServer()
    origin.handler = lambda *_args: MockHTTPResponse(
        status_code=200, body=b"late", delay_seconds=1.5
    )
    origin_port = await origin.start()
    server = await make_server(
        connection_timeout=0.3,
        allow_localhost=True,
        allow_private_ips=True,
        allowed_ports=[80, 443, 8080, 8443, origin_port],
    )
    try:
        status, _hdrs, body = await send_proxy_http_request(
            server.bound_port,
            f"GET http://slow.example.test:{origin_port}/slow HTTP/1.1\r\n"
            f"Host: slow.example.test:{origin_port}\r\n"
            f"Connection: close\r\n\r\n".encode("latin-1"),
        )
        assert status == 504
        assert b"timed out" in body.lower()
    finally:
        await server.stop()
        await origin.stop()

    status_data = json.loads(server.settings.status_file.read_text(encoding="utf-8"))
    assert status_data["status"] == "STOPPED"


@pytest.mark.asyncio
async def test_put_delete_options_and_keep_alive(make_server) -> None:
    origin = LocalMockOriginServer()
    origin_port = await origin.start()
    server = await make_server(
        allow_localhost=True,
        allow_private_ips=True,
        allowed_ports=[80, 443, 8080, 8443, origin_port],
    )
    try:
        # Test PUT, DELETE, OPTIONS
        for method in ("PUT", "DELETE", "OPTIONS"):
            status, headers, body = await send_proxy_http_request(
                server.bound_port,
                f"{method} http://methods.example.test:{origin_port}/res HTTP/1.1\r\n"
                f"Host: methods.example.test:{origin_port}\r\n"
                f"Connection: close\r\n\r\n".encode("latin-1"),
            )
            assert status == 200
            assert headers.get("X-Cache") == "BYPASS"
            assert body == f"{method} /res".encode("utf-8")

        # Test persistent keep-alive across two sequential requests on one TCP connection
        reader, writer = await asyncio.open_connection("127.0.0.1", server.bound_port)
        try:
            for path in ("/p1", "/p2"):
                req = (
                    f"GET http://keepalive.example.test:{origin_port}{path} HTTP/1.1\r\n"
                    f"Host: keepalive.example.test:{origin_port}\r\n"
                    f"Connection: keep-alive\r\n\r\n"
                ).encode("latin-1")
                writer.write(req)
                await writer.drain()

                status_line = (await asyncio.wait_for(reader.readline(), timeout=3.0)).decode("latin-1")
                assert "200" in status_line
                cl = 0
                while True:
                    line = await asyncio.wait_for(reader.readline(), timeout=3.0)
                    if line in (b"\r\n", b"\n", b""):
                        break
                    decoded = line.decode("latin-1").strip()
                    if decoded.lower().startswith("content-length:"):
                        cl = int(decoded.split(":", 1)[1].strip())
                body = await asyncio.wait_for(reader.readexactly(cl), timeout=3.0)
                assert body == f"GET {path}".encode("utf-8")
        finally:
            writer.close()
            await writer.wait_closed()
    finally:
        await server.stop()
        await origin.stop()
