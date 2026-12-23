"""Tests for HTTPS CONNECT tunnelling and bidirectional opaque byte relay."""

from __future__ import annotations

import asyncio

import pytest

from tests.mock_origin import LocalEchoTunnelTarget


@pytest.mark.asyncio
async def test_https_connect_and_bidirectional_tunnel(make_server) -> None:
    target = LocalEchoTunnelTarget()
    target_port = await target.start()
    server = await make_server(
        allow_localhost=True,
        allow_private_ips=True,
        allowed_ports=[80, 443, 8080, 8443, target_port],
    )
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", server.bound_port)
        try:
            connect_req = (
                f"CONNECT tls.example.test:{target_port} HTTP/1.1\r\n"
                f"Host: tls.example.test:{target_port}\r\n\r\n"
            ).encode("latin-1")
            writer.write(connect_req)
            await writer.drain()

            status_line = (await asyncio.wait_for(reader.readline(), timeout=3.0)).decode("latin-1")
            assert "200 Connection Established" in status_line
            # Consume remaining response headers
            while True:
                line = await asyncio.wait_for(reader.readline(), timeout=3.0)
                if line in (b"\r\n", b"\n", b""):
                    break

            # Send opaque encrypted-like binary frames in both directions
            msg1 = b"\x16\x03\x01client-hello-opaque"
            writer.write(msg1)
            await writer.drain()
            echo1 = await asyncio.wait_for(reader.readexactly(len(b"ECHO:") + len(msg1)), timeout=3.0)
            assert echo1 == b"ECHO:" + msg1

            msg2 = b"\x17\x03\x03second-tls-record"
            writer.write(msg2)
            await writer.drain()
            echo2 = await asyncio.wait_for(reader.readexactly(len(b"ECHO:") + len(msg2)), timeout=3.0)
            assert echo2 == b"ECHO:" + msg2
        finally:
            writer.close()
            await writer.wait_closed()

        await asyncio.sleep(0.1)
        logs = server.db.query_requests(method="CONNECT")
        assert len(logs) == 1
        assert logs[0]["status_code"] == 200
        assert logs[0]["cache_status"] == "TUNNEL"
        assert logs[0]["bytes_sent"] > 0
        # Ensure HTTPS tunnel is NOT stored in HTTP cache
        assert server.cache_manager.get_stats()["total_entries"] == 0
    finally:
        await server.stop()
        await target.stop()
