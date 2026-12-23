"""Pytest fixtures and async HTTP client helpers for ProxyCache tests."""

from __future__ import annotations

import asyncio
from pathlib import Path
import socket

import pytest

from config.settings import ProxySettings
from database.db_manager import DatabaseManager
from proxy.server import AsyncProxyServer


def make_test_settings(tmp_path: Path, **overrides) -> ProxySettings:
    defaults = dict(
        base_dir=tmp_path,
        proxy_host="127.0.0.1",
        proxy_port=0,
        max_concurrent_connections=50,
        connection_timeout=3.0,
        tunnel_idle_timeout=5.0,
        cache_dir=tmp_path / "cache",
        max_cache_size_mb=10,
        default_cache_ttl=60,
        max_cache_object_size_mb=5,
        enable_domain_filtering=True,
        allow_private_ips=False,
        allow_localhost=False,
        allowed_client_networks=["127.0.0.0/8", "::1/128"],
        allowed_ports=[80, 443, 8080, 8443],
        db_path=tmp_path / "test_proxycache.db",
        log_dir=tmp_path / "logs",
        log_level="WARNING",
        status_file=tmp_path / "proxy_status.json",
    )
    defaults.update(overrides)
    settings = ProxySettings(**defaults)
    settings.ensure_directories()
    return settings


def local_dns_resolver(hostname: str, port: int) -> list[tuple]:
    """Deterministic resolver mapping *.example.test to 127.0.0.1 without public DNS."""
    if hostname.endswith(".example.test") or hostname == "example.test":
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", port))]
    if hostname == "rebind.private.test":
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("10.0.0.5", port))]
    if hostname == "rebind.loopback.test":
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", port))]
    raise socket.gaierror(f"Test resolver blocked unmocked host: {hostname}")


async def send_proxy_http_request(
    proxy_port: int,
    raw_request: bytes,
    proxy_host: str = "127.0.0.1",
) -> tuple[int, dict[str, str], bytes]:
    """Send raw HTTP request through the proxy and parse status, headers, and body."""
    reader, writer = await asyncio.open_connection(proxy_host, proxy_port)
    try:
        writer.write(raw_request)
        await writer.drain()

        status_line = (await asyncio.wait_for(reader.readline(), timeout=5.0)).decode("latin-1").strip()
        parts = status_line.split(" ", 2)
        status_code = int(parts[1])

        headers: dict[str, str] = {}
        while True:
            line = await asyncio.wait_for(reader.readline(), timeout=5.0)
            if not line or line in (b"\r\n", b"\n"):
                break
            decoded = line.decode("latin-1").rstrip("\r\n")
            if ":" in decoded:
                k, v = decoded.split(":", 1)
                headers[k.strip()] = v.strip()

        method = raw_request.split(b" ", 1)[0].decode("latin-1").upper()
        cl = int(headers.get("Content-Length", "0"))
        if method == "HEAD" or status_code in {204, 304}:
            body = b""
        elif cl > 0:
            body = await asyncio.wait_for(reader.readexactly(cl), timeout=5.0)
        else:
            body = b""
        return status_code, headers, body
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass


@pytest.fixture
def temp_db(tmp_path: Path) -> DatabaseManager:
    db = DatabaseManager(tmp_path / "proxycache.db")
    db.initialize(seed_defaults=True)
    return db


@pytest.fixture
def make_server(tmp_path: Path):
    created: list[AsyncProxyServer] = []

    async def _factory(**setting_overrides) -> AsyncProxyServer:
        settings = make_test_settings(tmp_path, **setting_overrides)
        server = AsyncProxyServer(settings, dns_resolver=local_dns_resolver)
        await server.start()
        created.append(server)
        return server

    yield _factory
    for srv in created:
        if srv._server is not None:
            try:
                asyncio.get_event_loop().run_until_complete(srv.stop())
            except RuntimeError:
                pass
