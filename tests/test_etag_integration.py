"""Deterministic end-to-end ETag revalidation integration tests."""

from __future__ import annotations

import asyncio
from pathlib import Path
import socket

import pytest
from streamlit.testing.v1 import AppTest

from security.dns_validator import ValidatedEndpoint
from tests.conftest import send_proxy_http_request
from tests.mock_origin import LocalMockOriginServer, MockHTTPResponse


@pytest.mark.asyncio
async def test_deterministic_etag_miss_hit_revalidation_and_update(
    make_server, tmp_path: Path, monkeypatch
) -> None:
    """Verify MISS -> HIT -> expiration -> If-None-Match/304 REVALIDATED -> ETag change 200 update -> HIT."""
    origin = LocalMockOriginServer()
    state = {
        "etag": '"demo-v1"',
        "body": b"ProxyCache deterministic ETag payload v1",
    }

    def _etag_handler(method: str, path: str, headers: dict[str, str], body: bytes) -> MockHTTPResponse:
        if path != "/etag":
            return MockHTTPResponse(status_code=404, reason="Not Found", body=b"not found")
        if headers.get("If-None-Match") == state["etag"]:
            return MockHTTPResponse(
                status_code=304,
                reason="Not Modified",
                headers={
                    "ETag": state["etag"],
                    "Cache-Control": "public, max-age=2",
                },
            )
        return MockHTTPResponse(
            status_code=200,
            reason="OK",
            headers={
                "Content-Type": "text/plain; charset=utf-8",
                "Cache-Control": "public, max-age=2",
                "ETag": state["etag"],
            },
            body=state["body"],
        )

    origin.handler = _etag_handler
    origin_port = await origin.start()

    # Keep global private-IP and localhost protections strictly ENABLED
    server = await make_server(
        allow_localhost=False,
        allow_private_ips=False,
        allowed_ports=[80, 443, 8080, 8443, origin_port],
    )

    # Scoped local dev-only exception strictly for the mock endpoint (etag.example.test:origin_port)
    orig_resolve = server.dns_validator.resolve_and_validate

    async def _scoped_resolve(hostname: str, port: int) -> ValidatedEndpoint:
        if hostname == "etag.example.test" and port == origin_port:
            return ValidatedEndpoint(
                hostname=hostname,
                port=port,
                ip_address="127.0.0.1",
                family=socket.AF_INET,
                sockaddr=("127.0.0.1", port),
            )
        return await orig_resolve(hostname, port)

    server.dns_validator.resolve_and_validate = _scoped_resolve  # type: ignore[method-assign]

    try:
        # Confirm global private-IP protection remains enforced
        s_ssrf, h_ssrf, _ = await send_proxy_http_request(
            server.bound_port,
            b"GET http://10.0.0.1/ HTTP/1.1\r\nHost: 10.0.0.1\r\nConnection: close\r\n\r\n",
        )
        assert s_ssrf == 403
        assert h_ssrf["X-Cache"] == "BLOCKED"

        target_url = f"http://etag.example.test:{origin_port}/etag"
        req_bytes = (
            f"GET {target_url} HTTP/1.1\r\n"
            f"Host: etag.example.test:{origin_port}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("latin-1")

        # 1. First request -> fetches origin, caches response, returns X-Cache: MISS
        s1, h1, b1 = await send_proxy_http_request(server.bound_port, req_bytes)
        assert s1 == 200
        assert h1["X-Cache"] == "MISS"
        assert h1["ETag"] == '"demo-v1"'
        assert b1 == b"ProxyCache deterministic ETag payload v1"
        assert origin.request_count == 1

        # Verify ETag stored in SQLite
        cache_key = server.cache_manager.make_cache_key("GET", target_url)
        cached_row = server.db.get_cache_entry(cache_key)
        assert cached_row is not None
        assert cached_row["etag"] == '"demo-v1"'

        # 2. Second request within max-age=2 -> X-Cache: HIT without contacting origin
        s2, h2, b2 = await send_proxy_http_request(server.bound_port, req_bytes)
        assert s2 == 200
        assert h2["X-Cache"] == "HIT"
        assert b2 == b"ProxyCache deterministic ETag payload v1"
        assert origin.request_count == 1

        # 3. Wait past max-age=2 expiration
        await asyncio.sleep(2.15)

        # 4. Next request -> sends If-None-Match: "demo-v1", gets 304, returns stored body with REVALIDATED
        s3, h3, b3 = await send_proxy_http_request(server.bound_port, req_bytes)
        assert s3 == 200
        assert h3["X-Cache"] == "REVALIDATED"
        assert b3 == b"ProxyCache deterministic ETag payload v1"
        assert origin.request_count == 2
        assert origin.received_requests[-1]["headers"].get("If-None-Match") == '"demo-v1"'

        # 5. Verify REVALIDATED event recorded in SQLite & visible in Live Traffic Monitor
        reval_logs = server.db.query_requests(hostname="etag.example.test", cache_status="REVALIDATED")
        assert len(reval_logs) == 1
        assert reval_logs[0]["status_code"] == 200
        assert reval_logs[0]["path"] == "/etag"

        monkeypatch.setenv("DB_PATH", str(server.settings.db_path))
        monkeypatch.setenv("CACHE_DIR", str(server.settings.cache_dir))
        monkeypatch.setenv("LOG_DIR", str(server.settings.log_dir))
        monkeypatch.setenv("STATUS_FILE", str(server.settings.status_file))
        app_path = str(Path(__file__).resolve().parent.parent / "app.py")
        at = AppTest.from_file(app_path, default_timeout=15)
        at.run()
        at.sidebar.radio[0].set_value("Live Traffic Monitor").run()
        assert not at.exception
        df_traffic = at.dataframe[0].value
        assert "REVALIDATED" in set(df_traffic["cache_status"].tolist())

        # 6. Wait for refreshed max-age=2 to expire and change origin ETag + body -> "demo-v2"
        state["etag"] = '"demo-v2"'
        state["body"] = b"ProxyCache updated payload v2"
        await asyncio.sleep(2.15)

        s4, h4, b4 = await send_proxy_http_request(server.bound_port, req_bytes)
        assert s4 == 200
        assert h4["X-Cache"] == "MISS"
        assert h4["ETag"] == '"demo-v2"'
        assert b4 == b"ProxyCache updated payload v2"
        assert origin.request_count == 3
        assert origin.received_requests[-1]["headers"].get("If-None-Match") == '"demo-v1"'

        # Verify SQLite updated with new ETag and subsequent request is a HIT with v2 body
        updated_row = server.db.get_cache_entry(cache_key)
        assert updated_row is not None
        assert updated_row["etag"] == '"demo-v2"'

        s5, h5, b5 = await send_proxy_http_request(server.bound_port, req_bytes)
        assert s5 == 200
        assert h5["X-Cache"] == "HIT"
        assert b5 == b"ProxyCache updated payload v2"
        assert origin.request_count == 3
    finally:
        await server.stop()
        await origin.stop()
