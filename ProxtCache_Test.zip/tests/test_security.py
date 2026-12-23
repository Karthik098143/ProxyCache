"""Security tests: blocklist, allowlist, private IP rejection, DNS rebinding, toggle, validation, and invalid HTTP."""

from __future__ import annotations

from pathlib import Path

import pytest

from database.db_manager import DatabaseManager
from security.domain_filter import DomainFilter, DomainValidationError
from tests.conftest import send_proxy_http_request
from tests.mock_origin import LocalMockOriginServer, MockHTTPResponse


@pytest.mark.asyncio
async def test_blocked_and_allowed_domains(make_server) -> None:
    origin = LocalMockOriginServer()
    origin_port = await origin.start()
    server = await make_server(
        allow_localhost=True,
        allow_private_ips=True,
        allowed_ports=[80, 443, 8080, 8443, origin_port],
    )
    try:
        server.domain_filter.add_blocked_domain("blocked.example.test", reason="Test block", category="malware")
        server.domain_filter.add_allowed_domain("trusted.example.test", reason="Test allow")

        # Exact and subdomain blocklist match -> 403
        for host in ("blocked.example.test", "sub.blocked.example.test"):
            s, h, _b = await send_proxy_http_request(
                server.bound_port,
                f"GET http://{host}:{origin_port}/ HTTP/1.1\r\nHost: {host}:{origin_port}\r\nConnection: close\r\n\r\n".encode("latin-1"),
            )
            assert s == 403
            assert h["X-Cache"] == "BLOCKED"

        # Allowlist precedence over same-specificity blocklist
        server.domain_filter.add_blocked_domain("trusted.example.test", reason="Overridden", category="custom")
        s_ok, h_ok, _ = await send_proxy_http_request(
            server.bound_port,
            f"GET http://trusted.example.test:{origin_port}/ HTTP/1.1\r\nHost: trusted.example.test:{origin_port}\r\nConnection: close\r\n\r\n".encode("latin-1"),
        )
        assert s_ok == 200
        assert h_ok["X-Cache"] == "MISS"

        events = server.db.list_security_events()
        assert len(events) >= 2
        assert events[0]["event_type"] == "DOMAIN_BLOCKED"
    finally:
        await server.stop()
        await origin.stop()


@pytest.mark.asyncio
async def test_private_ip_and_dns_rebinding_protection(make_server) -> None:
    # Default secure settings: allow_localhost=False, allow_private_ips=False
    server = await make_server()
    try:
        targets = [
            "http://127.0.0.1:8080/",
            "http://localhost:8080/",
            "http://10.0.0.1/",
            "http://192.168.1.1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]:8080/",
            "http://[::ffff:127.0.0.1]:8080/",
            "http://rebind.private.test/",
            "http://rebind.loopback.test/",
        ]
        for url in targets:
            host_part = url.split("//", 1)[1].split("/", 1)[0]
            s, h, _ = await send_proxy_http_request(
                server.bound_port,
                f"GET {url} HTTP/1.1\r\nHost: {host_part}\r\nConnection: close\r\n\r\n".encode("latin-1"),
            )
            assert s == 403, f"Expected 403 for {url}, got {s}"
            assert h["X-Cache"] == "BLOCKED"
    finally:
        await server.stop()


@pytest.mark.asyncio
async def test_invalid_http_and_smuggling_rejection(make_server) -> None:
    server = await make_server()
    try:
        # 1. Malformed request line
        s1, _, _ = await send_proxy_http_request(server.bound_port, b"GARBAGE\r\n\r\n")
        assert s1 == 400

        # 2. Request smuggling: Content-Length + Transfer-Encoding conflict
        s2, _, _ = await send_proxy_http_request(
            server.bound_port,
            b"POST http://app.example.test/ HTTP/1.1\r\n"
            b"Host: app.example.test\r\n"
            b"Content-Length: 5\r\n"
            b"Transfer-Encoding: chunked\r\n\r\nhello",
        )
        assert s2 == 400

        # 3. Host header mismatch with request URI
        s3, _, _ = await send_proxy_http_request(
            server.bound_port,
            b"GET http://app.example.test/ HTTP/1.1\r\n"
            b"Host: evil.example.test\r\n\r\n",
        )
        assert s3 == 400
    finally:
        await server.stop()


@pytest.mark.asyncio
async def test_filtering_toggle_and_mandatory_private_ip_protection(make_server) -> None:
    origin = LocalMockOriginServer()
    origin_port = await origin.start()
    server = await make_server(
        allow_localhost=True,
        allow_private_ips=True,
        allowed_ports=[80, 443, 8080, 8443, origin_port],
    )
    try:
        server.domain_filter.add_blocked_domain("toggle-test.example.test", reason="Toggle test", category="malware")
        req = (
            f"GET http://toggle-test.example.test:{origin_port}/ HTTP/1.1\r\n"
            f"Host: toggle-test.example.test:{origin_port}\r\nConnection: close\r\n\r\n"
        ).encode("latin-1")

        # 1. Enabled filtering blocks configured domain
        s1, h1, _ = await send_proxy_http_request(server.bound_port, req)
        assert s1 == 403
        assert h1["X-Cache"] == "BLOCKED"

        # 2. Disabling filtering in SQLite immediately disables user block rules on next request
        server.db.set_setting("enable_domain_filtering", "false")
        s2, h2, _ = await send_proxy_http_request(server.bound_port, req)
        assert s2 == 200
        assert h2["X-Cache"] == "MISS"

        # 3. Re-enabling filtering in SQLite immediately re-enforces block rule
        server.db.set_setting("enable_domain_filtering", "true")
        s3, h3, _ = await send_proxy_http_request(server.bound_port, req)
        assert s3 == 403
        assert h3["X-Cache"] == "BLOCKED"
    finally:
        await server.stop()
        await origin.stop()


@pytest.mark.asyncio
async def test_private_ip_enforced_even_when_filtering_paused_or_allowlisted(make_server) -> None:
    # Strict private IP defaults (allow_localhost=False, allow_private_ips=False)
    server = await make_server(enable_domain_filtering=False)
    try:
        # Even with filtering disabled, private IP / localhost MUST still return 403
        s_priv, _, _ = await send_proxy_http_request(
            server.bound_port,
            b"GET http://10.0.0.1/ HTTP/1.1\r\nHost: 10.0.0.1\r\nConnection: close\r\n\r\n",
        )
        assert s_priv == 403

        # Even if a hostname resolving to a private IP is allowlisted, DNSValidator MUST block it
        server.db.set_setting("enable_domain_filtering", "true")
        server.domain_filter.add_allowed_domain("rebind.private.test", reason="Cannot bypass private IP guard")
        s_reb, _, _ = await send_proxy_http_request(
            server.bound_port,
            b"GET http://rebind.private.test/ HTTP/1.1\r\nHost: rebind.private.test\r\nConnection: close\r\n\r\n",
        )
        assert s_reb == 403
    finally:
        await server.stop()


def test_domain_validation_duplicate_prevention_and_persistence(tmp_path: Path) -> None:
    db_file = tmp_path / "rules.db"
    db1 = DatabaseManager(db_file)
    db1.initialize(seed_defaults=True)
    df1 = DomainFilter(db1, enabled=True)

    # Invalid domains rejected
    for bad in ("", "http://bad.com", "bad.com/path", "127.0.0.1", "localhost", "not_a_domain"):
        with pytest.raises(DomainValidationError):
            df1.add_blocked_domain(bad, allow_update=False)

    # Add valid rule and verify duplicate prevention
    df1.add_blocked_domain("Tracker.Example.TEST", reason="Telemetry", category="tracking", allow_update=False)
    with pytest.raises(DomainValidationError):
        df1.add_blocked_domain("tracker.example.test", reason="Duplicate", category="tracking", allow_update=False)

    # Toggle individual rule off -> allowed; toggle back on -> blocked
    assert df1.check_domain("sub.tracker.example.test").allowed is False
    df1.toggle_blocked_domain("tracker.example.test", False)
    assert df1.check_domain("sub.tracker.example.test").allowed is True
    df1.toggle_blocked_domain("tracker.example.test", True)
    assert df1.check_domain("sub.tracker.example.test").allowed is False

    # Add allowlist rule & verify persistence across restart
    df1.add_allowed_domain("safe.example.test", reason="Approved", allow_update=False)
    df1.remove_blocked_domain("ads.invalid")

    db2 = DatabaseManager(db_file)
    db2.initialize(seed_defaults=True)
    df2 = DomainFilter(db2, enabled=True)
    blocked_names = {r["domain"] for r in db2.list_blocked_domains()}
    allowed_names = {r["domain"] for r in db2.list_allowed_domains()}
    assert "tracker.example.test" in blocked_names
    assert "ads.invalid" not in blocked_names
    assert "safe.example.test" in allowed_names
    assert df2.check_domain("tracker.example.test").allowed is False


@pytest.mark.asyncio
async def test_cached_domain_and_subdomains_blocked_before_cache_or_origin(make_server) -> None:
    """Verify blocking example.com blocks example.com & www.example.com even after caching/ETag."""
    origin = LocalMockOriginServer()
    origin.handler = lambda m, p, h, b: MockHTTPResponse(
        status_code=200,
        headers={
            "Content-Type": "text/html",
            "Cache-Control": "public, max-age=120",
            "ETag": '"ex-v1"',
        },
        body=b"<html>Example Origin</html>",
    )
    origin_port = await origin.start()
    server = await make_server(
        allow_localhost=True,
        allow_private_ips=True,
        allowed_ports=[80, 443, 8080, 8443, origin_port],
    )
    # Use a DNS resolver mapping example.com and www.example.com to local mock origin
    import socket
    def _ex_resolver(hostname: str, port: int):
        if hostname in {"example.com", "www.example.com"}:
            return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", port))]
        raise socket.gaierror(f"Unexpected host: {hostname}")

    server.dns_validator._custom_resolver = _ex_resolver
    try:
        req_root = (
            f"GET http://example.com:{origin_port}/ HTTP/1.1\r\n"
            f"Host: example.com:{origin_port}\r\nConnection: close\r\n\r\n"
        ).encode("latin-1")
        req_www = (
            f"GET http://www.example.com:{origin_port}/ HTTP/1.1\r\n"
            f"Host: www.example.com:{origin_port}\r\nConnection: close\r\n\r\n"
        ).encode("latin-1")

        # 1. Before blocking: MISS -> HIT (confirm example.com is NOT pre-allowlisted and IS cached)
        s1, h1, b1 = await send_proxy_http_request(server.bound_port, req_root)
        assert s1 == 200 and h1["X-Cache"] == "MISS" and b1 == b"<html>Example Origin</html>"
        s2, h2, b2 = await send_proxy_http_request(server.bound_port, req_root)
        assert s2 == 200 and h2["X-Cache"] == "HIT" and b2 == b"<html>Example Origin</html>"
        assert origin.request_count == 1

        # 2. Add example.com to blocklist -> cached content MUST NOT bypass blocklist
        server.domain_filter.add_blocked_domain("example.com", reason="Blocked by admin", category="malware")
        origin_hits_before_block = origin.request_count

        for blocked_req, expected_host in ((req_root, "example.com"), (req_www, "www.example.com")):
            sb, hb, bb = await send_proxy_http_request(server.bound_port, blocked_req)
            assert sb == 403
            assert hb.get("X-Cache") == "BLOCKED"
            assert b"Example Origin" not in bb
            assert b"Blocked domain" in bb

            # Confirm origin was NOT contacted
            assert origin.request_count == origin_hits_before_block

            # Confirm recorded in Live Traffic Monitor (requests) & Security Center (security_events)
            req_logs = server.db.query_requests(hostname=expected_host, only_blocked=True)
            assert len(req_logs) >= 1
            assert req_logs[0]["status_code"] == 403
            assert req_logs[0]["cache_status"] == "BLOCKED"

        sec_events = server.db.list_security_events()
        blocked_hosts = {e["hostname"] for e in sec_events if e["event_type"] == "DOMAIN_BLOCKED"}
        assert "example.com" in blocked_hosts
        assert "www.example.com" in blocked_hosts
    finally:
        await server.stop()
        await origin.stop()


@pytest.mark.asyncio
async def test_backend_cache_revalidation_then_block_example_com_integration(
    make_server, caplog
) -> None:
    """Integration test: cache + 304 revalidate example.com, then block it -> 403 with no cache or origin hit."""
    import logging
    import socket

    origin = LocalMockOriginServer()
    etag_val = '"ex-reval-1"'

    def _handler(method, path, headers, body):
        if headers.get("If-None-Match") == etag_val:
            return MockHTTPResponse(
                status_code=304,
                reason="Not Modified",
                headers={"ETag": etag_val, "Cache-Control": "no-cache"},
            )
        return MockHTTPResponse(
            status_code=200,
            headers={
                "Content-Type": "text/html",
                "Cache-Control": "no-cache",
                "ETag": etag_val,
            },
            body=b"<html>Cached Example Page</html>",
        )

    origin.handler = _handler
    origin_port = await origin.start()
    server = await make_server(
        allow_localhost=True,
        allow_private_ips=True,
        allowed_ports=[80, 443, 8080, 8443, origin_port],
    )
    server.dns_validator._custom_resolver = (
        lambda host, port: [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", port))]
        if host in {"example.com", "www.example.com"}
        else (_ for _ in ()).throw(socket.gaierror(host))
    )

    try:
        req = (
            f"GET http://example.com:{origin_port}/ HTTP/1.1\r\n"
            f"Host: example.com:{origin_port}\r\nConnection: close\r\n\r\n"
        ).encode("latin-1")

        # 1. Initial MISS -> caches example.com
        s1, h1, b1 = await send_proxy_http_request(server.bound_port, req)
        assert s1 == 200 and h1["X-Cache"] == "MISS" and b1 == b"<html>Cached Example Page</html>"

        # 2. Conditional 304 REVALIDATED
        s2, h2, b2 = await send_proxy_http_request(server.bound_port, req)
        assert s2 == 200 and h2["X-Cache"] == "REVALIDATED" and b2 == b"<html>Cached Example Page</html>"
        assert origin.request_count == 2

        # 3. Block example.com in SQLite (same DB path as Security Center)
        server.domain_filter.add_blocked_domain(
            "example.com", reason="Blocked in Security Center", category="malware"
        )
        caplog.clear()
        with caplog.at_level(logging.INFO, logger="proxycache.http"):
            s3, h3, b3 = await send_proxy_http_request(server.bound_port, req)

        # Verify HTTP 403 Forbidden, NO cache HIT/REVALIDATED, NO origin request
        assert s3 == 403
        assert h3["X-Cache"] == "BLOCKED"
        assert b"Cached Example Page" not in b3
        assert origin.request_count == 2

        # Verify diagnostic trace logs
        trace_text = "\n".join(rec.getMessage() for rec in caplog.records)
        assert "host=example.com" in trace_text
        assert "example.com" in trace_text
        assert "match_allowed=False" in trace_text
        assert "cache_lookup_attempted=False" in trace_text
        assert "origin_forwarding_attempted=False" in trace_text
    finally:
        await server.stop()
        await origin.stop()
