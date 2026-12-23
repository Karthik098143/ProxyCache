"""Deterministic end-to-end LRU cache eviction integration tests."""

from __future__ import annotations

import asyncio
from pathlib import Path
import socket

import pytest

from security.dns_validator import ValidatedEndpoint
from tests.conftest import send_proxy_http_request
from tests.mock_origin import LocalMockOriginServer, MockHTTPResponse


@pytest.mark.asyncio
async def test_deterministic_lru_eviction_and_disk_sqlite_consistency(make_server) -> None:
    """Verify full-proxy LRU eviction, SQLite/disk consistency, retained HIT, and evicted MISS."""
    origin = LocalMockOriginServer()
    payloads = {
        "/asset-1": b"A" * 650,
        "/asset-2": b"B" * 650,
        "/asset-3": b"C" * 650,
    }

    def _handler(method: str, path: str, headers: dict[str, str], body: bytes) -> MockHTTPResponse:
        if path in payloads:
            return MockHTTPResponse(
                status_code=200,
                reason="OK",
                headers={
                    "Content-Type": "application/octet-stream",
                    "Cache-Control": "public, max-age=300",
                },
                body=payloads[path],
            )
        return MockHTTPResponse(status_code=404, reason="Not Found", body=b"not found")

    origin.handler = _handler
    origin_port = await origin.start()

    # Keep production private-IP protections enabled; use test-only server instance
    server = await make_server(
        allow_localhost=False,
        allow_private_ips=False,
        allowed_ports=[80, 443, 8080, 8443, origin_port],
    )
    # Test-only cache limit: 1500 bytes (fits 2 x 650B = 1300B; 3rd 650B forces LRU eviction)
    server.cache_manager.update_limits(
        max_cache_size_bytes=1500,
        max_object_size_bytes=1500,
        default_ttl_seconds=300,
    )

    orig_resolve = server.dns_validator.resolve_and_validate

    async def _scoped_resolve(hostname: str, port: int) -> ValidatedEndpoint:
        if hostname == "lru-int.example.test" and port == origin_port:
            return ValidatedEndpoint(
                hostname=hostname,
                port=port,
                ip_address="127.0.0.1",
                family=socket.AF_INET,
                sockaddr=("127.0.0.1", port),
            )
        return await orig_resolve(hostname, port)

    server.dns_validator.resolve_and_validate = _scoped_resolve  # type: ignore[method-assign]

    def _req(path: str) -> bytes:
        return (
            f"GET http://lru-int.example.test:{origin_port}{path} HTTP/1.1\r\n"
            f"Host: lru-int.example.test:{origin_port}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("latin-1")

    try:
        # 1. Fill cache to capacity with /asset-1 and /asset-2 (1300B / 1500B)
        s1, h1, b1 = await send_proxy_http_request(server.bound_port, _req("/asset-1"))
        assert s1 == 200 and h1["X-Cache"] == "MISS" and b1 == payloads["/asset-1"]
        await asyncio.sleep(1.05)

        s2, h2, b2 = await send_proxy_http_request(server.bound_port, _req("/asset-2"))
        assert s2 == 200 and h2["X-Cache"] == "MISS" and b2 == payloads["/asset-2"]
        assert origin.request_count == 2

        # 2. Access /asset-1 again so it becomes most recently used (making /asset-2 the LRU victim)
        await asyncio.sleep(1.05)
        s1_hit, h1_hit, b1_hit = await send_proxy_http_request(server.bound_port, _req("/asset-1"))
        assert s1_hit == 200 and h1_hit["X-Cache"] == "HIT" and b1_hit == payloads["/asset-1"]
        assert origin.request_count == 2

        # 3. Request /asset-3 -> forces eviction of /asset-2
        await asyncio.sleep(1.05)
        s3, h3, b3 = await send_proxy_http_request(server.bound_port, _req("/asset-3"))
        assert s3 == 200 and h3["X-Cache"] == "MISS" and b3 == payloads["/asset-3"]
        assert origin.request_count == 3

        # 4. Verify SQLite metadata & disk cache consistency
        entries = server.cache_manager.list_entries()
        urls = {e["url"] for e in entries}
        url1 = f"http://lru-int.example.test:{origin_port}/asset-1"
        url2 = f"http://lru-int.example.test:{origin_port}/asset-2"
        url3 = f"http://lru-int.example.test:{origin_port}/asset-3"

        assert len(entries) == 2
        assert url1 in urls
        assert url3 in urls
        assert url2 not in urls

        assert server.db.get_total_cache_bytes() == 1300
        assert server.cache_manager.storage.total_disk_usage_bytes() == 1300

        disk_bins = {p.name for p in Path(server.settings.cache_dir).glob("*.bin")}
        db_bins = {Path(e["cache_file"]).name for e in entries}
        assert disk_bins == db_bins
        assert len(disk_bins) == 2

        # Evicted key's disk file must no longer exist
        evicted_key = server.cache_manager.make_cache_key("GET", url2)
        assert not (Path(server.settings.cache_dir) / f"{evicted_key}.bin").exists()

        # 5. Verify retained /asset-1 still produces HIT (no origin hit)
        sr1, hr1, br1 = await send_proxy_http_request(server.bound_port, _req("/asset-1"))
        assert sr1 == 200 and hr1["X-Cache"] == "HIT" and br1 == payloads["/asset-1"]
        assert origin.request_count == 3

        # 6. Verify evicted /asset-2 now produces MISS (fetches origin)
        sr2, hr2, br2 = await send_proxy_http_request(server.bound_port, _req("/asset-2"))
        assert sr2 == 200 and hr2["X-Cache"] == "MISS" and br2 == payloads["/asset-2"]
        assert origin.request_count == 4
    finally:
        await server.stop()
        await origin.stop()
