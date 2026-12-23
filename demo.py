"""Interactive end-to-end live demonstration of ProxyCache capabilities.

Starts a local demo origin server and ProxyCache on 127.0.0.1:8080, executes
real HTTP forwarding, caching (MISS/HIT/304), domain blocking, SSRF private-IP
blocking, and HTTPS CONNECT tunnelling, then prints live SQLite analytics.
"""

from __future__ import annotations

import asyncio
import socket
import time

from analytics.metrics import MetricsEngine
from config.settings import load_settings
from database.db_manager import DatabaseManager
from proxy.server import AsyncProxyServer
from tests.conftest import local_dns_resolver, send_proxy_http_request
from tests.mock_origin import LocalEchoTunnelTarget, LocalMockOriginServer, MockHTTPResponse


async def run_demo() -> None:
    print("=" * 72)
    print("  PROXYCACHE - LIVE ENTERPRISE PROXY DEMONSTRATION")
    print("=" * 72)

    # 1. Start local mock origin HTTP server and mock TLS echo endpoint
    origin = LocalMockOriginServer()
    etag = '"demo-v1"'

    def origin_handler(method: str, path: str, headers: dict[str, str], body: bytes) -> MockHTTPResponse:
        if path == "/assets/app.css":
            return MockHTTPResponse(
                status_code=200,
                headers={"Content-Type": "text/css", "Cache-Control": "public, max-age=120"},
                body=b"/* ProxyCache Demo Stylesheet */ body { background: #050811; color: #00d4ff; }\n" * 8,
            )
        if path == "/api/config.json":
            if headers.get("If-None-Match") == etag:
                return MockHTTPResponse(
                    status_code=304,
                    reason="Not Modified",
                    headers={"ETag": etag, "Cache-Control": "no-cache"},
                )
            return MockHTTPResponse(
                status_code=200,
                headers={
                    "Content-Type": "application/json",
                    "Cache-Control": "no-cache",
                    "ETag": etag,
                },
                body=b'{"service":"ProxyCache","version":"1.0","status":"healthy"}',
            )
        return MockHTTPResponse(
            status_code=200,
            headers={"Content-Type": "text/plain"},
            body=f"Origin echo for {method} {path}".encode("utf-8"),
        )

    origin.handler = origin_handler
    origin_port = await origin.start()

    tunnel_target = LocalEchoTunnelTarget()
    tunnel_port = await tunnel_target.start()

    # 2. Initialize ProxyCache using the project's real SQLite database
    settings = load_settings()
    settings.proxy_port = 0  # Bind an available ephemeral port for the demo
    settings.allowed_ports = [80, 443, 8080, 8443, origin_port, tunnel_port]
    settings.allow_localhost = True
    settings.allow_private_ips = True

    db = DatabaseManager(settings.db_path)
    db.initialize(seed_defaults=True)

    # Custom resolver maps demo *.example.test to local origin while keeping private IPs testable
    def demo_resolver(hostname: str, port: int) -> list[tuple]:
        if hostname.endswith(".example.test"):
            return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", port))]
        return socket.getaddrinfo(hostname, port, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM)

    proxy = AsyncProxyServer(settings, db=db, dns_resolver=demo_resolver)
    await proxy.start()
    proxy_port = proxy.bound_port
    print(f"[+] ProxyCache listening on {settings.proxy_host}:{proxy_port}")
    print(f"[+] Local demo origin HTTP server on 127.0.0.1:{origin_port}")
    print(f"[+] Local demo tunnel target on 127.0.0.1:{tunnel_port}\n")

    try:
        # Scenario 1: HTTP GET Cache MISS
        css_req = (
            f"GET http://cdn.example.test:{origin_port}/assets/app.css HTTP/1.1\r\n"
            f"Host: cdn.example.test:{origin_port}\r\nConnection: close\r\n\r\n"
        ).encode("latin-1")
        t0 = time.perf_counter()
        s1, h1, b1 = await send_proxy_http_request(proxy_port, css_req)
        dt1 = (time.perf_counter() - t0) * 1000
        print(f"1) HTTP GET /assets/app.css (1st request) -> {s1} | X-Cache: {h1.get('X-Cache')} | {len(b1)} bytes | {dt1:.2f} ms")

        # Scenario 2: HTTP GET Cache HIT
        t0 = time.perf_counter()
        s2, h2, b2 = await send_proxy_http_request(proxy_port, css_req)
        dt2 = (time.perf_counter() - t0) * 1000
        print(f"2) HTTP GET /assets/app.css (2nd request) -> {s2} | X-Cache: {h2.get('X-Cache')}  | {len(b2)} bytes | {dt2:.2f} ms (origin hits: {origin.request_count})")

        # Scenario 3: Conditional ETag Revalidation (304 Not Modified -> REVALIDATED)
        cfg_req = (
            f"GET http://api.example.test:{origin_port}/api/config.json HTTP/1.1\r\n"
            f"Host: api.example.test:{origin_port}\r\nConnection: close\r\n\r\n"
        ).encode("latin-1")
        s3a, h3a, _ = await send_proxy_http_request(proxy_port, cfg_req)
        s3b, h3b, b3b = await send_proxy_http_request(proxy_port, cfg_req)
        print(f"3) ETag Revalidation: 1st={s3a} ({h3a.get('X-Cache')}) -> 2nd={s3b} ({h3b.get('X-Cache')}, {len(b3b)} bytes from disk)")

        # Scenario 4: Domain Blocklist Enforcement (malware.example.com)
        blk_req = (
            f"GET http://malware.example.com/payload.exe HTTP/1.1\r\n"
            f"Host: malware.example.com\r\nConnection: close\r\n\r\n"
        ).encode("latin-1")
        s4, h4, b4 = await send_proxy_http_request(proxy_port, blk_req)
        print(f"4) Blocked Domain (malware.example.com)   -> {s4} | X-Cache: {h4.get('X-Cache')} | {b4.decode('utf-8').splitlines()[1]}")

        # Scenario 5: Private IP / SSRF Protection (strict mode)
        proxy.dns_validator.allow_private_ips = False
        proxy.dns_validator.allow_localhost = False
        ssrf_req = (
            b"GET http://10.0.0.1/admin HTTP/1.1\r\n"
            b"Host: 10.0.0.1\r\nConnection: close\r\n\r\n"
        )
        s5, h5, b5 = await send_proxy_http_request(proxy_port, ssrf_req)
        print(f"5) SSRF Private IP (10.0.0.1)             -> {s5} | X-Cache: {h5.get('X-Cache')} | {b5.decode('utf-8').splitlines()[1]}")

        # Restore local test flags for Scenario 6 CONNECT tunnel
        proxy.dns_validator.allow_private_ips = True
        proxy.dns_validator.allow_localhost = True

        # Scenario 6: HTTPS CONNECT End-to-End Tunnel
        reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
        writer.write(
            f"CONNECT secure.example.test:{tunnel_port} HTTP/1.1\r\nHost: secure.example.test:{tunnel_port}\r\n\r\n".encode("latin-1")
        )
        await writer.drain()
        tunnel_status = (await reader.readline()).decode("latin-1").strip()
        while True:
            hdr_line = await reader.readline()
            if hdr_line in (b"\r\n", b"\n", b""):
                break
        opaque_frame = b"\x16\x03\x01TLS-ENCRYPTED-HANDSHAKE-DEMO"
        writer.write(opaque_frame)
        await writer.drain()
        echoed = await reader.readexactly(len(b"ECHO:") + len(opaque_frame))
        writer.close()
        await writer.wait_closed()
        await asyncio.sleep(0.05)
        print(f"6) HTTPS CONNECT Tunnel                   -> {tunnel_status} | Relayed {len(echoed)} opaque bytes")

        # Print Live SQLite Analytics Summary
        metrics = MetricsEngine(db).get_summary()
        print("\n" + "-" * 72)
        print("  LIVE SQLITE ANALYTICS SUMMARY (data/proxycache.db)")
        print("-" * 72)
        print(f"  Total Requests        : {metrics['total_requests']}")
        print(f"  HTTP / HTTPS CONNECT  : {metrics['http_requests']} / {metrics['https_connect_requests']}")
        print(f"  Cache Hits / Misses   : {metrics['cache_hits']} / {metrics['cache_misses']} ({metrics['cache_hit_ratio']:.1f}% hit ratio)")
        print(f"  Blocked Requests      : {metrics['blocked_requests']}")
        print(f"  Origin Bytes          : {metrics['origin_bytes_downloaded']} B")
        print(f"  Bandwidth Saved       : {metrics['estimated_bandwidth_saved']} B ({metrics['bandwidth_savings_pct']:.1f}%)")
        print(f"  HTTPS Tunnel Bytes    : {metrics['https_tunnel_bytes']} B (tracked separately)")
        print(f"  Cached Objects on Disk: {metrics['cache_entry_count']} ({metrics['cache_storage_bytes']} B)")
        print("=" * 72)
    finally:
        await proxy.stop()
        await origin.stop()
        await tunnel_target.stop()


if __name__ == "__main__":
    asyncio.run(run_demo())
