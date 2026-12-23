"""Proxy Testing Console module for dispatching live HTTP/HTTPS requests through ProxyCache."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import socket
import time
from typing import Any, Callable, Optional, Sequence
from urllib.parse import urlsplit

import pandas as pd
import requests
import streamlit as st

from config.settings import ProxySettings
from dashboard.theme import (
    format_bytes,
    format_timestamp_ist,
    get_proxy_runtime_status,
    render_empty_state,
    render_kpi_card,
    render_page_header,
)
from database.db_manager import DatabaseManager
from security.dns_validator import LOCALHOST_NAMES, DNSValidationError, DNSValidator


PREDEFINED_TEST_TARGETS: tuple[dict[str, str], ...] = (
    {
        "label": "Wikipedia (HTTP)",
        "url": "http://www.wikipedia.org/",
        "note": "Public HTTP endpoint (tests forwarding / redirect caching)",
    },
    {
        "label": "NeverSSL (HTTP)",
        "url": "http://neverssl.com/",
        "note": "Plain HTTP site ideal for verifying MISS -> HIT caching",
    },
    {
        "label": "HTTPBin GET (HTTP)",
        "url": "http://httpbin.org/get",
        "note": "JSON inspection endpoint for proxy headers",
    },
    {
        "label": "Google (HTTPS)",
        "url": "https://www.google.com/",
        "note": "HTTPS CONNECT tunnel with strict TLS cert verification",
    },
    {
        "label": "GitHub (HTTPS)",
        "url": "https://github.com/",
        "note": "HTTPS CONNECT tunnel preserving end-to-end TLS",
    },
    {
        "label": "HTTPBin ETag (HTTPS)",
        "url": "https://httpbin.org/etag/proxycache123",
        "note": "HTTPS CONNECT tunnel to an ETag endpoint",
    },
)

SUPPORTED_TEST_METHODS = ("GET", "POST", "HEAD")
MAX_BODY_PREVIEW_CHARS = 20000


@dataclass(slots=True)
class ProxyTestResult:
    timestamp: str
    method: str
    url: str
    ok: bool
    status_code: Optional[int]
    reason: str
    response_time_ms: float
    x_cache: str
    bytes_received: int
    headers: dict[str, str]
    body_preview: str
    body_truncated: bool = False
    error_message: str = ""
    proxy_used: str = ""


def validate_console_target(
    url: str,
    method: str,
    settings: ProxySettings,
    *,
    dns_resolver: Optional[Callable[[str, int], Sequence[tuple]]] = None,
) -> tuple[str, str, int]:
    """Validate URL scheme, method, destination port, and mandatory private-IP/localhost policy."""
    clean_method = method.strip().upper()
    if clean_method not in SUPPORTED_TEST_METHODS:
        raise ValueError(f"Unsupported HTTP method '{method}'. Choose GET, POST, or HEAD.")

    clean_url = url.strip()
    if not clean_url:
        raise ValueError("Destination URL cannot be empty.")
    if any(ch in clean_url for ch in ("\r", "\n", "\x00")):
        raise ValueError("URL contains illegal control characters.")

    parsed = urlsplit(clean_url)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ValueError("Only http:// and https:// URLs are permitted.")
    if not parsed.netloc or not parsed.hostname:
        raise ValueError("Invalid URL: missing destination hostname.")

    hostname = parsed.hostname.lower()
    default_port = 443 if scheme == "https" else 80
    try:
        port = parsed.port if parsed.port is not None else default_port
    except ValueError as exc:
        raise ValueError("Invalid destination port in URL.") from exc

    validator = DNSValidator(
        allow_private_ips=settings.allow_private_ips,
        allow_localhost=settings.allow_localhost,
        allowed_ports=settings.allowed_ports,
        resolver=dns_resolver,
    )
    try:
        validator.validate_port(port)
        if (hostname in LOCALHOST_NAMES or hostname.endswith(".localhost")) and not settings.allow_localhost:
            raise DNSValidationError(
                f"Localhost destination '{hostname}' is blocked by security policy",
                event_type="LOCALHOST_BLOCKED",
            )
        # Validate direct IP literals immediately
        try:
            validator.validate_ip(hostname)
        except DNSValidationError as ip_exc:
            if ip_exc.event_type != "INVALID_IP":
                raise
        else:
            return clean_method, hostname, port

        # If hostname resolves locally/via custom resolver, validate resolved IPs against SSRF rules
        if dns_resolver is not None:
            addrinfo = dns_resolver(hostname, port)
        else:
            try:
                addrinfo = socket.getaddrinfo(hostname, port, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM)
            except socket.gaierror:
                addrinfo = []
        for entry in addrinfo:
            validator.validate_ip(str(entry[4][0]))
    except DNSValidationError as exc:
        raise PermissionError(f"Blocked by security policy: {exc.reason}") from exc

    return clean_method, hostname, port


def execute_proxy_test_request(
    *,
    url: str,
    method: str,
    settings: ProxySettings,
    request_body: str = "",
    follow_redirects: bool = False,
    timeout: Optional[float] = None,
    dns_resolver: Optional[Callable[[str, int], Sequence[tuple]]] = None,
) -> ProxyTestResult:
    """Execute an HTTP/HTTPS request strictly through ProxyCache with TLS verification enabled."""
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    proxy_host = "127.0.0.1" if settings.proxy_host == "0.0.0.0" else settings.proxy_host
    proxy_url = f"http://{proxy_host}:{settings.proxy_port}"

    try:
        clean_method, _hostname, _port = validate_console_target(
            url, method, settings, dns_resolver=dns_resolver
        )
    except (ValueError, PermissionError) as exc:
        return ProxyTestResult(
            timestamp=ts,
            method=method.upper(),
            url=url.strip(),
            ok=False,
            status_code=403 if isinstance(exc, PermissionError) else 400,
            reason="Policy Rejected" if isinstance(exc, PermissionError) else "Validation Error",
            response_time_ms=0.0,
            x_cache="BLOCKED" if isinstance(exc, PermissionError) else "ERROR",
            bytes_received=0,
            headers={},
            body_preview="",
            error_message=str(exc),
            proxy_used=proxy_url,
        )

    req_timeout = float(timeout if timeout is not None else settings.connection_timeout)
    start_ns = time.perf_counter_ns()
    session = requests.Session()
    session.trust_env = False  # Never bypass ProxyCache via OS/environment proxy settings

    try:
        resp = session.request(
            method=clean_method,
            url=url.strip(),
            data=request_body.encode("utf-8") if clean_method == "POST" and request_body else None,
            proxies={"http": proxy_url, "https": proxy_url},
            verify=True,
            allow_redirects=follow_redirects,
            timeout=req_timeout,
            headers={"User-Agent": "ProxyCache-Testing-Console/1.0"},
        )
        elapsed_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 2)
        resp_headers = {str(k): str(v) for k, v in resp.headers.items()}
        is_https = url.strip().lower().startswith("https://")
        x_cache = resp_headers.get(
            "X-Cache",
            "TUNNEL (End-to-End TLS)" if is_https else "N/A",
        )

        raw_body = resp.content or b""
        bytes_received = len(raw_body)
        if clean_method == "HEAD":
            body_text = "(HEAD request — no response body)"
            truncated = False
        else:
            decoded = resp.text if resp.encoding else raw_body.decode("utf-8", errors="replace")
            truncated = len(decoded) > MAX_BODY_PREVIEW_CHARS
            body_text = decoded[:MAX_BODY_PREVIEW_CHARS]

        return ProxyTestResult(
            timestamp=ts,
            method=clean_method,
            url=url.strip(),
            ok=resp.status_code < 400,
            status_code=int(resp.status_code),
            reason=str(resp.reason or ""),
            response_time_ms=elapsed_ms,
            x_cache=x_cache,
            bytes_received=bytes_received,
            headers=resp_headers,
            body_preview=body_text,
            body_truncated=truncated,
            error_message="" if resp.status_code < 400 else f"HTTP {resp.status_code} {resp.reason}",
            proxy_used=proxy_url,
        )
    except requests.exceptions.ProxyError as exc:
        elapsed_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 2)
        return ProxyTestResult(
            timestamp=ts,
            method=clean_method,
            url=url.strip(),
            ok=False,
            status_code=None,
            reason="Proxy Connection Failed",
            response_time_ms=elapsed_ms,
            x_cache="ERROR",
            bytes_received=0,
            headers={},
            body_preview="",
            error_message=(
                f"Could not connect through ProxyCache at {proxy_url}. "
                f"Ensure `python main.py` is running. Detail: {exc}"
            ),
            proxy_used=proxy_url,
        )
    except requests.exceptions.SSLError as exc:
        elapsed_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 2)
        return ProxyTestResult(
            timestamp=ts,
            method=clean_method,
            url=url.strip(),
            ok=False,
            status_code=None,
            reason="TLS Verification Error",
            response_time_ms=elapsed_ms,
            x_cache="TUNNEL",
            bytes_received=0,
            headers={},
            body_preview="",
            error_message=f"HTTPS certificate verification failed: {exc}",
            proxy_used=proxy_url,
        )
    except requests.exceptions.Timeout as exc:
        elapsed_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 2)
        return ProxyTestResult(
            timestamp=ts,
            method=clean_method,
            url=url.strip(),
            ok=False,
            status_code=504,
            reason="Request Timeout",
            response_time_ms=elapsed_ms,
            x_cache="ERROR",
            bytes_received=0,
            headers={},
            body_preview="",
            error_message=f"Request timed out after {req_timeout:.1f}s via {proxy_url}: {exc}",
            proxy_used=proxy_url,
        )
    except requests.exceptions.RequestException as exc:
        elapsed_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 2)
        return ProxyTestResult(
            timestamp=ts,
            method=clean_method,
            url=url.strip(),
            ok=False,
            status_code=None,
            reason="Request Error",
            response_time_ms=elapsed_ms,
            x_cache="ERROR",
            bytes_received=0,
            headers={},
            body_preview="",
            error_message=str(exc),
            proxy_used=proxy_url,
        )
    finally:
        session.close()


def render_testing_console(db: DatabaseManager, settings: ProxySettings) -> None:
    """Render the Proxy Testing Console page inside Streamlit."""
    runtime = get_proxy_runtime_status(settings)
    proxy_host = "127.0.0.1" if settings.proxy_host == "0.0.0.0" else settings.proxy_host
    proxy_addr = f"{proxy_host}:{settings.proxy_port}"

    status_pill = (
        f'<span class="pc-badge-online"><span class="pc-pulse-dot"></span>PROXY ONLINE · {proxy_addr}</span>'
        if runtime["online"]
        else f'<span class="pc-badge-offline"><span class="pc-offline-dot"></span>PROXY OFFLINE · {proxy_addr}</span>'
    )
    render_page_header(
        "Proxy Testing Console",
        "Dispatch live HTTP and HTTPS requests strictly through ProxyCache to verify caching, ETag headers, TLS tunnels, and domain filtering.",
        eyebrow="LIVE DIAGNOSTICS & REQUEST RUNNER",
        right_html=status_pill,
    )

    if "proxy_test_url" not in st.session_state:
        st.session_state["proxy_test_url"] = PREDEFINED_TEST_TARGETS[1]["url"]
    if "proxy_test_history" not in st.session_state:
        st.session_state["proxy_test_history"] = []
    if "proxy_last_result" not in st.session_state:
        st.session_state["proxy_last_result"] = None

    if not runtime["online"]:
        st.warning(
            f"ProxyCache listener is currently offline at `{proxy_addr}`. Start it with `python main.py` before executing live requests — this console never bypasses the proxy."
        )

    # Predefined Quick Targets
    st.markdown('<div class="pc-section-title">Predefined Test Targets</div>', unsafe_allow_html=True)
    preset_cols = st.columns(len(PREDEFINED_TEST_TARGETS))
    for idx, target in enumerate(PREDEFINED_TEST_TARGETS):
        with preset_cols[idx]:
            if st.button(
                target["label"],
                key=f"ptc_preset_{idx}",
                help=f"{target['url']} — {target['note']}",
                width="stretch",
            ):
                st.session_state["proxy_test_url"] = target["url"]
                st.rerun()

    # Request Builder Panel
    with st.container(border=True):
        c_url, c_method, c_redir, c_btn = st.columns([3.3, 0.9, 1.0, 1.1])
        with c_url:
            target_url = st.text_input(
                "Target URL (HTTP or HTTPS)",
                key="proxy_test_url",
                placeholder="http://neverssl.com/",
            )
        with c_method:
            method = st.selectbox("HTTP Method", list(SUPPORTED_TEST_METHODS), key="ptc_method")
        with c_redir:
            st.write("")
            follow_redirects = st.checkbox("Follow Redirects", value=False, key="ptc_follow_redirects")
        with c_btn:
            st.write("")
            execute_clicked = st.button("Execute Request", type="primary", width="stretch", key="ptc_execute_btn")

        post_body = ""
        if method == "POST":
            post_body = st.text_area(
                "POST Request Body (UTF-8)",
                value='{"source": "ProxyCache Testing Console"}',
                height=85,
                key="ptc_post_body",
            )

        st.caption(
            f"Transport Policy: Routed exclusively via `http://{proxy_addr}` · `verify=True` (strict TLS verification) · `trust_env=False`."
        )

    if execute_clicked:
        with st.spinner(f"Sending {method} request via ProxyCache ({proxy_addr})..."):
            result = execute_proxy_test_request(
                url=target_url,
                method=method,
                settings=settings,
                request_body=post_body,
                follow_redirects=follow_redirects,
            )
        st.session_state["proxy_last_result"] = result
        st.session_state["proxy_test_history"].insert(
            0,
            {
                "timestamp": result.timestamp,
                "method": result.method,
                "url": result.url,
                "status_code": result.status_code if result.status_code is not None else "ERR",
                "x_cache": result.x_cache,
                "response_time_ms": result.response_time_ms,
                "bytes_received": result.bytes_received,
                "error": result.error_message or "—",
            },
        )
        st.session_state["proxy_test_history"] = st.session_state["proxy_test_history"][:25]

    last: Optional[ProxyTestResult] = st.session_state.get("proxy_last_result")
    if last is not None:
        if last.error_message:
            st.error(last.error_message)

        k1, k2, k3, k4 = st.columns(4)
        with k1:
            status_str = f"{last.status_code} {last.reason}".strip() if last.status_code is not None else "ERROR"
            render_kpi_card(
                "Response Status",
                status_str,
                f"Via {last.proxy_used}",
                accent="emerald" if last.ok else "rose",
            )
        with k2:
            render_kpi_card(
                "X-Cache Status",
                last.x_cache,
                "Proxy cache outcome",
                accent="cyan" if last.x_cache in {"HIT", "REVALIDATED", "STALE-HIT"} else "blue",
            )
        with k3:
            render_kpi_card(
                "Response Time",
                f"{last.response_time_ms:.2f} ms",
                f"Method: {last.method}",
                accent="amber",
            )
        with k4:
            render_kpi_card(
                "Bytes Received",
                format_bytes(last.bytes_received),
                f"{last.bytes_received:,} raw body bytes",
                accent="violet",
            )

        tab_body, tab_hdrs = st.tabs(["Response Body", "Response Headers"])
        with tab_body:
            if last.body_preview:
                if last.body_truncated:
                    st.caption(f"Preview truncated to first {MAX_BODY_PREVIEW_CHARS:,} characters.")
                st.code(last.body_preview, language="html" if "<html" in last.body_preview.lower() else "text")
            else:
                render_empty_state("Empty Response Body", "No body payload was returned for this response.")
        with tab_hdrs:
            if last.headers:
                hdr_df = pd.DataFrame([{"Header": k, "Value": v} for k, v in last.headers.items()])
                st.dataframe(hdr_df, hide_index=True, width="stretch")
            else:
                render_empty_state("No Response Headers", "No HTTP response headers were received.")
    else:
        render_empty_state(
            "Ready to Test ProxyCache",
            "Select a predefined target above or enter a URL and click Execute Request to inspect live proxy behavior.",
        )

    # Recent Testing History (Session + Live SQLite Audit)
    st.markdown('<div class="pc-section-title">Recent Testing History</div>', unsafe_allow_html=True)
    hist_tab_console, hist_tab_db = st.tabs(["Console Session History", "Live Proxy SQLite Log (Latest 15)"])

    with hist_tab_console:
        history = st.session_state.get("proxy_test_history", [])
        if history:
            df_h = pd.DataFrame(history)
            df_h["timestamp"] = df_h["timestamp"].apply(format_timestamp_ist)
            df_h["size"] = df_h["bytes_received"].apply(format_bytes)
            st.dataframe(
                df_h[["timestamp", "method", "url", "status_code", "x_cache", "response_time_ms", "size", "error"]],
                hide_index=True,
                width="stretch",
                column_config={
                    "timestamp": st.column_config.TextColumn("Timestamp (IST)"),
                    "method": st.column_config.TextColumn("Method", width="small"),
                    "url": st.column_config.TextColumn("Target URL"),
                    "status_code": st.column_config.TextColumn("Status", width="small"),
                    "x_cache": st.column_config.TextColumn("X-Cache"),
                    "response_time_ms": st.column_config.NumberColumn("Latency (ms)", format="%.2f"),
                    "size": st.column_config.TextColumn("Received", width="small"),
                    "error": st.column_config.TextColumn("Error / Note"),
                },
            )
            if st.button("Clear Session History", key="ptc_clear_hist"):
                st.session_state["proxy_test_history"] = []
                st.session_state["proxy_last_result"] = None
                st.rerun()
        else:
            render_empty_state("No Console Requests Yet", "Executed requests in this session will be listed here.")

    with hist_tab_db:
        recent_db = db.query_requests(limit=15)
        if recent_db:
            df_db = pd.DataFrame(recent_db)
            df_db["timestamp"] = df_db["timestamp"].apply(format_timestamp_ist)
            df_db["received"] = df_db["bytes_received"].apply(format_bytes)
            df_db["sent"] = df_db["bytes_sent"].apply(format_bytes)
            st.dataframe(
                df_db[["timestamp", "method", "hostname", "path", "status_code", "cache_status", "response_time_ms", "received", "sent"]],
                hide_index=True,
                width="stretch",
                column_config={
                    "timestamp": st.column_config.TextColumn("Timestamp (IST)"),
                },
            )
        else:
            render_empty_state("No SQLite Requests Recorded", "Proxy transactions logged to SQLite appear here.")
