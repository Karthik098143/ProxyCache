"""Tests for Proxy Testing Console request routing, security enforcement, and Streamlit UI."""

from __future__ import annotations

import asyncio
from pathlib import Path
import socket

import pytest
from streamlit.testing.v1 import AppTest

from dashboard.testing_console import (
    PREDEFINED_TEST_TARGETS,
    execute_proxy_test_request,
    validate_console_target,
)
from database.db_manager import DatabaseManager
from tests.conftest import local_dns_resolver, make_test_settings
from tests.mock_origin import LocalMockOriginServer, MockHTTPResponse


def test_predefined_targets_present() -> None:
    urls = {item["url"] for item in PREDEFINED_TEST_TARGETS}
    assert urls == {
        "http://www.wikipedia.org/",
        "http://neverssl.com/",
        "http://httpbin.org/get",
        "https://www.google.com/",
        "https://github.com/",
        "https://httpbin.org/etag/proxycache123",
    }


def test_console_security_policies_reject_unsafe_targets(tmp_path: Path) -> None:
    settings = make_test_settings(tmp_path)  # Default: allow_private_ips=False, allow_localhost=False

    for bad_url in (
        "file:///etc/passwd",
        "ftp://example.com/resource",
        "http://example.com:22/",
        "http://127.0.0.1:8080/",
        "http://localhost:8080/",
        "http://10.0.0.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://rebind.private.test/",
    ):
        res = execute_proxy_test_request(
            url=bad_url,
            method="GET",
            settings=settings,
            dns_resolver=local_dns_resolver,
        )
        assert res.ok is False
        assert res.status_code in {400, 403}
        assert res.error_message != ""

    with pytest.raises(ValueError):
        validate_console_target("http://example.com/", "DELETE", settings)


@pytest.mark.asyncio
async def test_console_routes_get_post_head_strictly_through_proxy(make_server) -> None:
    origin = LocalMockOriginServer()
    origin.handler = lambda m, p, h, b: MockHTTPResponse(
        status_code=200,
        headers={"Content-Type": "text/plain", "Cache-Control": "max-age=60"},
        body=b"console-origin-ok" if m != "POST" else b"posted:" + b,
    )
    origin_port = await origin.start()
    server = await make_server(
        allow_localhost=True,
        allow_private_ips=True,
        allowed_ports=[80, 443, 8080, 8443, origin_port],
    )
    client_settings = make_test_settings(
        server.settings.base_dir,
        proxy_host="127.0.0.1",
        proxy_port=server.bound_port,
        allow_localhost=True,
        allow_private_ips=True,
        allowed_ports=[80, 443, 8080, 8443, origin_port],
    )
    try:
        # 1. GET -> MISS then HIT through actual AsyncProxyServer
        target = f"http://console.example.test:{origin_port}/page"
        r1 = await asyncio.to_thread(
            execute_proxy_test_request,
            url=target,
            method="GET",
            settings=client_settings,
            dns_resolver=local_dns_resolver,
        )
        assert r1.ok is True
        assert r1.status_code == 200
        assert r1.x_cache == "MISS"
        assert r1.headers.get("Via") == "1.1 ProxyCache"
        assert r1.body_preview == "console-origin-ok"
        assert r1.bytes_received == len(b"console-origin-ok")

        r2 = await asyncio.to_thread(
            execute_proxy_test_request,
            url=target,
            method="GET",
            settings=client_settings,
            dns_resolver=local_dns_resolver,
        )
        assert r2.ok is True
        assert r2.x_cache == "HIT"
        assert origin.request_count == 1

        # 2. POST -> BYPASS cache and forwards body
        r_post = await asyncio.to_thread(
            execute_proxy_test_request,
            url=target,
            method="POST",
            settings=client_settings,
            request_body="hello-proxy",
            dns_resolver=local_dns_resolver,
        )
        assert r_post.ok is True
        assert r_post.x_cache == "BYPASS"
        assert r_post.body_preview == "posted:hello-proxy"

        # 3. HEAD -> empty body
        r_head = await asyncio.to_thread(
            execute_proxy_test_request,
            url=f"http://console.example.test:{origin_port}/head-only",
            method="HEAD",
            settings=client_settings,
            dns_resolver=local_dns_resolver,
        )
        assert r_head.ok is True
        assert r_head.status_code == 200
        assert r_head.bytes_received == 0
    finally:
        await server.stop()
        await origin.stop()


def test_console_fails_cleanly_when_proxy_offline(tmp_path: Path) -> None:
    # Find unused closed port
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    closed_port = sock.getsockname()[1]
    sock.close()

    settings = make_test_settings(
        tmp_path,
        proxy_host="127.0.0.1",
        proxy_port=closed_port,
        allow_localhost=True,
        allow_private_ips=True,
        allowed_ports=[80, 443, 8080, 8443],
    )
    res = execute_proxy_test_request(
        url="http://offline.example.test/",
        method="GET",
        settings=settings,
        dns_resolver=local_dns_resolver,
        timeout=1.0,
    )
    assert res.ok is False
    assert res.x_cache == "ERROR"
    assert "Could not connect through ProxyCache" in res.error_message


def test_console_streamlit_page_interactions(tmp_path: Path, monkeypatch) -> None:
    db_file = tmp_path / "ptc.db"
    monkeypatch.setenv("DB_PATH", str(db_file))
    monkeypatch.setenv("CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setenv("LOG_DIR", str(tmp_path / "logs"))
    monkeypatch.setenv("STATUS_FILE", str(tmp_path / "proxy_status.json"))

    db = DatabaseManager(db_file)
    db.initialize(seed_defaults=True)

    app_path = str(Path(__file__).resolve().parent.parent / "app.py")
    at = AppTest.from_file(app_path, default_timeout=15)
    at.run()
    at.sidebar.radio[0].set_value("Proxy Testing Console").run()
    assert not at.exception

    # Click a predefined target button and confirm URL updates cleanly
    at.button[1].click().run()  # NeverSSL preset button (index 0 is sidebar Sync Live Telemetry)
    assert not at.exception
    assert at.text_input[0].value in {t["url"] for t in PREDEFINED_TEST_TARGETS}

    # Execute against blocked private IP target to confirm safe error rendering in UI
    at.text_input[0].set_value("http://127.0.0.1:8080/").run()
    execute_btn = next(b for b in at.button if b.label == "Execute Request")
    execute_btn.click().run()
    assert not at.exception
    assert len(at.error) >= 1
