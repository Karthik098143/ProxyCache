"""Deterministic local performance benchmarking suite for ProxyCache (Phase 5)."""

from __future__ import annotations

import argparse
import asyncio
import csv
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import platform
import socket
import sys
import tempfile
import time
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from analytics.metrics import MetricsEngine
from config.settings import ProxySettings
from database.db_manager import DatabaseManager, utc_now_iso
from database.models import RequestLog
from proxy.server import AsyncProxyServer
from tests.mock_origin import LocalMockOriginServer, MockHTTPResponse


@dataclass
class ScenarioMetrics:
    category: str
    scenario: str
    payload_label: str
    payload_bytes: int
    concurrency: int
    total_requests: int
    succeeded_requests: int
    success_rate_pct: float
    total_duration_sec: float
    rps: float
    avg_ms: float
    p50_ms: float
    p95_ms: float
    origin_requests: int
    origin_bytes_transferred: int
    client_bytes_returned: int
    cache_hit_ratio_pct: float
    bandwidth_saved_bytes: int
    bandwidth_savings_pct: float
    notes: str = ""


def percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(round((pct / 100.0) * (len(sorted_vals) - 1)))))
    return round(sorted_vals[idx], 3)


def summarize_latencies(latencies_ms: list[float]) -> tuple[float, float, float]:
    if not latencies_ms:
        return 0.0, 0.0, 0.0
    ordered = sorted(latencies_ms)
    avg = round(sum(ordered) / len(ordered), 3)
    return avg, percentile(ordered, 50.0), percentile(ordered, 95.0)


def make_benchmark_settings(
    base_dir: Path,
    allowed_ports: list[int],
    *,
    max_cache_size_mb: int = 128,
) -> ProxySettings:
    settings = ProxySettings(
        base_dir=base_dir,
        proxy_host="127.0.0.1",
        proxy_port=0,
        max_concurrent_connections=100,
        connection_timeout=10.0,
        tunnel_idle_timeout=10.0,
        cache_dir=base_dir / "cache",
        max_cache_size_mb=max_cache_size_mb,
        default_cache_ttl=120,
        max_cache_object_size_mb=20,
        enable_domain_filtering=True,
        allow_private_ips=True,
        allow_localhost=True,
        allowed_client_networks=["127.0.0.0/8", "::1/128"],
        allowed_ports=allowed_ports,
        enable_rate_limiting=False,
        rate_limit_rpm=100000,
        rate_limit_burst=100000,
        db_path=base_dir / "bench_proxycache.db",
        log_dir=base_dir / "logs",
        log_level="WARNING",
        status_file=base_dir / "proxy_status.json",
    )
    settings.ensure_directories()
    return settings


async def _send_raw_http(host: str, port: int, raw_request: bytes) -> tuple[int, dict[str, str], bytes, int]:
    """Send one HTTP/1.1 request and return (status, headers, body, wire_bytes_received)."""
    reader, writer = await asyncio.open_connection(host, port)
    try:
        writer.write(raw_request)
        await writer.drain()

        status_line_bytes = await reader.readline()
        wire_bytes = len(status_line_bytes)
        status_line = status_line_bytes.decode("latin-1").rstrip("\r\n")
        status_code = int(status_line.split(" ", 2)[1])

        headers: dict[str, str] = {}
        while True:
            line_bytes = await reader.readline()
            wire_bytes += len(line_bytes)
            if not line_bytes or line_bytes in (b"\r\n", b"\n"):
                break
            decoded = line_bytes.decode("latin-1").rstrip("\r\n")
            if ":" in decoded:
                k, v = decoded.split(":", 1)
                headers[k.strip()] = v.strip()

        cl_str = next((v for k, v in headers.items() if k.lower() == "content-length"), None)
        if cl_str is not None:
            body = await reader.readexactly(int(cl_str))
            wire_bytes += len(body)
        else:
            body = await reader.read()
            wire_bytes += len(body)
        return status_code, headers, body, wire_bytes
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass


async def _run_connect_tunnel(
    proxy_port: int,
    target_host: str,
    target_port: int,
    payload: bytes,
) -> tuple[float, float, bool, int]:
    """Execute one HTTPS CONNECT tunnel handshake + bidirectional echo payload."""
    t0 = time.perf_counter_ns()
    reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
    try:
        req = (
            f"CONNECT {target_host}:{target_port} HTTP/1.1\r\n"
            f"Host: {target_host}:{target_port}\r\n\r\n"
        ).encode("latin-1")
        writer.write(req)
        await writer.drain()

        head = await reader.readuntil(b"\r\n\r\n")
        handshake_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
        status_line = head.split(b"\r\n", 1)[0].decode("latin-1")
        if "200" not in status_line:
            return handshake_ms, 0.0, False, 0

        t_xfer = time.perf_counter_ns()
        writer.write(payload)
        await writer.drain()

        received = await reader.readexactly(len(payload))
        xfer_ms = (time.perf_counter_ns() - t_xfer) / 1_000_000.0
        ok = received == payload
        return handshake_ms, xfer_ms, ok, len(payload) + len(received)
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass


class _RawEchoTunnelTarget:
    """Deterministic 1:1 raw byte echo server for opaque HTTPS CONNECT benchmarking."""

    def __init__(self) -> None:
        self._server: asyncio.AbstractServer | None = None
        self.port: int = 0

    async def start(self) -> int:
        self._server = await asyncio.start_server(self._handle, host="127.0.0.1", port=0)
        self.port = int(self._server.sockets[0].getsockname()[1])
        return self.port

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    async def _handle(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            while True:
                data = await reader.read(65536)
                if not data:
                    break
                writer.write(data)
                await writer.drain()
        except OSError:
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass


def _benchmark_cache_and_sqlite(work_dir: Path, payload_sizes: dict[str, int]) -> dict[str, Any]:
    """Measure isolated SQLite operations and CacheManager lookup/store latency."""
    db_path = work_dir / "micro_bench.db"
    db = DatabaseManager(db_path)
    db.initialize()
    try:
        return _run_micro_benchmarks(db, work_dir, payload_sizes)
    finally:
        db.close()


def _run_micro_benchmarks(
    db: DatabaseManager, work_dir: Path, payload_sizes: dict[str, int]
) -> dict[str, Any]:

    from cache.cache_manager import CacheManager

    cm = CacheManager(
        db=db,
        cache_dir=work_dir / "micro_cache",
        max_cache_size_bytes=64 * 1024 * 1024,
        max_object_size_bytes=16 * 1024 * 1024,
        default_ttl_seconds=120,
    )

    # Seed blocked domains to measure realistic rule lookup overhead
    for idx in range(25):
        db.add_blocked_domain(f"blocked{idx}.bench.test", reason="bench", category="ads")

    sqlite_timings: dict[str, dict[str, float]] = {}

    # 1. log_request timing
    log_lat: list[float] = []
    for i in range(100):
        t0 = time.perf_counter_ns()
        db.log_request(
            RequestLog(
                timestamp=utc_now_iso(),
                client_ip="127.0.0.1",
                method="GET",
                hostname="bench.example.test",
                path=f"/r/{i}",
                status_code=200,
                response_time_ms=1.5,
                bytes_received=0,
                bytes_sent=1024,
                cache_status="HIT",
            )
        )
        log_lat.append((time.perf_counter_ns() - t0) / 1_000_000.0)
    avg, p50, p95 = summarize_latencies(log_lat)
    sqlite_timings["log_request_100"] = {"avg_ms": avg, "p50_ms": p50, "p95_ms": p95}

    # 2. list_blocked_domains timing
    blk_lat: list[float] = []
    for _ in range(100):
        t0 = time.perf_counter_ns()
        db.list_blocked_domains(enabled_only=True)
        blk_lat.append((time.perf_counter_ns() - t0) / 1_000_000.0)
    avg, p50, p95 = summarize_latencies(blk_lat)
    sqlite_timings["list_blocked_domains_100"] = {"avg_ms": avg, "p50_ms": p50, "p95_ms": p95}

    # 3. MetricsEngine.get_summary timing
    metrics = MetricsEngine(db)
    met_lat: list[float] = []
    for _ in range(50):
        t0 = time.perf_counter_ns()
        metrics.get_summary()
        met_lat.append((time.perf_counter_ns() - t0) / 1_000_000.0)
    avg, p50, p95 = summarize_latencies(met_lat)
    sqlite_timings["metrics_get_summary_50"] = {"avg_ms": avg, "p50_ms": p50, "p95_ms": p95}

    # 4. Cache store & lookup across Small/Medium/Large
    cache_timings: dict[str, dict[str, float]] = {}
    for label, size in payload_sizes.items():
        body = (b"X" * size)
        iterations = 40 if size <= 65536 else 15
        store_lats: list[float] = []
        lookup_lats: list[float] = []
        for i in range(iterations):
            url = f"http://micro.bench.test/{label}/{i}"
            t0 = time.perf_counter_ns()
            cm.store(
                method="GET",
                hostname="micro.bench.test",
                url=url,
                status_code=200,
                request_headers={},
                response_headers={"Cache-Control": "public, max-age=120", "ETag": f'"{label}-{i}"'},
                body=body,
            )
            store_lats.append((time.perf_counter_ns() - t0) / 1_000_000.0)

            t1 = time.perf_counter_ns()
            res = cm.lookup("GET", url, {})
            assert res.status == "HIT"
            lookup_lats.append((time.perf_counter_ns() - t1) / 1_000_000.0)

        s_avg, s_p50, s_p95 = summarize_latencies(store_lats)
        l_avg, l_p50, l_p95 = summarize_latencies(lookup_lats)
        cache_timings[label] = {
            "payload_bytes": size,
            "store_avg_ms": s_avg,
            "store_p50_ms": s_p50,
            "store_p95_ms": s_p95,
            "lookup_avg_ms": l_avg,
            "lookup_p50_ms": l_p50,
            "lookup_p95_ms": l_p95,
        }

    return {"sqlite": sqlite_timings, "cache": cache_timings}


def _bench_resolver(hostname: str, port: int) -> list[tuple]:
    if hostname.endswith((".example.test", ".bench.test")):
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", port))]
    raise socket.gaierror(f"Benchmark resolver blocked unmocked host: {hostname}")


async def run_benchmark_suite(
    *,
    small_bytes: int = 1024,
    medium_bytes: int = 65536,
    large_bytes: int = 524288,
    http_iterations: int = 30,
    concurrency_iterations: int = 60,
    connect_iterations: int = 20,
    concurrency_levels: tuple[int, ...] = (1, 5, 10, 25),
) -> dict[str, Any]:
    """Execute complete Phase 5 benchmark matrix locally and return structured measurements."""
    payload_sizes = {
        "small_1kb": small_bytes,
        "medium_64kb": medium_bytes,
        "large_512kb": large_bytes,
    }
    payloads = {
        label: (f"{label}:".encode("utf-8") + (b"B" * size))[:size]
        for label, size in payload_sizes.items()
    }

    with tempfile.TemporaryDirectory(prefix="proxycache_bench_") as tmp_str:
        tmp_dir = Path(tmp_str)
        micro = _benchmark_cache_and_sqlite(tmp_dir / "micro", payload_sizes)

        origin = LocalMockOriginServer()
        tunnel_target = _RawEchoTunnelTarget()

        def origin_handler(method: str, path: str, headers: dict[str, str], body: bytes) -> MockHTTPResponse:
            clean_path = path.split("?", 1)[0].strip("/")
            parts = clean_path.split("/")
            label = parts[0] if parts and parts[0] in payloads else "small_1kb"
            resp_body = payloads[label]
            etag = f'"{label}-v1"'
            inm = next((v for k, v in headers.items() if k.lower() == "if-none-match"), None)
            if inm == etag:
                return MockHTTPResponse(
                    status_code=304,
                    reason="Not Modified",
                    headers={"Cache-Control": "public, max-age=120", "ETag": etag},
                    body=b"",
                )
            return MockHTTPResponse(
                status_code=200,
                reason="OK",
                headers={
                    "Content-Type": "application/octet-stream",
                    "Cache-Control": "public, max-age=120",
                    "ETag": etag,
                },
                body=resp_body,
            )

        origin.handler = origin_handler
        origin_port = await origin.start()
        tunnel_port = await tunnel_target.start()

        settings = make_benchmark_settings(
            tmp_dir / "proxy_env",
            allowed_ports=[80, 443, 8080, 8443, origin_port, tunnel_port],
        )
        server = AsyncProxyServer(settings)
        server.dns_validator._custom_resolver = _bench_resolver
        await server.start()
        proxy_port = server.bound_port

        # Seed realistic domain filter rules
        for i in range(25):
            server.domain_filter.add_blocked_domain(
                f"ad{i}.tracker.test", reason="bench", category="advertising"
            )

        scenarios: list[ScenarioMetrics] = []

        try:
            # ------------------------------------------------------------------
            # 1. Payload size comparison: Direct Origin, Proxy MISS, Proxy HIT, ETag REVALIDATED
            # ------------------------------------------------------------------
            for label, size in payload_sizes.items():
                iters = http_iterations if size <= 65536 else max(12, http_iterations // 2)
                host = f"bench-{label}.example.test"

                # A. Direct request to origin
                origin.request_count = 0
                lats: list[float] = []
                client_bytes_total = 0
                ok_count = 0
                t_start = time.perf_counter_ns()
                for i in range(iters):
                    raw = (
                        f"GET /{label}/direct-{i} HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{origin_port}\r\nConnection: close\r\n\r\n"
                    ).encode("latin-1")
                    t0 = time.perf_counter_ns()
                    status, _h, body, wire_n = await _send_raw_http("127.0.0.1", origin_port, raw)
                    lats.append((time.perf_counter_ns() - t0) / 1_000_000.0)
                    if status == 200 and len(body) == size:
                        ok_count += 1
                    client_bytes_total += wire_n
                dur = max(1e-6, (time.perf_counter_ns() - t_start) / 1_000_000_000.0)
                avg, p50, p95 = summarize_latencies(lats)
                scenarios.append(
                    ScenarioMetrics(
                        category="payload_latency",
                        scenario="direct_origin",
                        payload_label=label,
                        payload_bytes=size,
                        concurrency=1,
                        total_requests=iters,
                        succeeded_requests=ok_count,
                        success_rate_pct=round((ok_count / iters) * 100.0, 2),
                        total_duration_sec=round(dur, 4),
                        rps=round(ok_count / dur, 2),
                        avg_ms=avg,
                        p50_ms=p50,
                        p95_ms=p95,
                        origin_requests=origin.request_count,
                        origin_bytes_transferred=client_bytes_total,
                        client_bytes_returned=client_bytes_total,
                        cache_hit_ratio_pct=0.0,
                        bandwidth_saved_bytes=0,
                        bandwidth_savings_pct=0.0,
                    )
                )

                # B. Proxy MISS (unique URLs)
                origin.request_count = 0
                lats = []
                client_bytes_total = 0
                ok_count = 0
                before_id = _latest_request_id(server.db)
                t_start = time.perf_counter_ns()
                for i in range(iters):
                    url = f"http://{host}:{origin_port}/{label}/miss-{i}"
                    raw = f"GET {url} HTTP/1.1\r\nHost: {host}:{origin_port}\r\nConnection: close\r\n\r\n".encode("latin-1")
                    t0 = time.perf_counter_ns()
                    status, hdrs, body, wire_n = await _send_raw_http("127.0.0.1", proxy_port, raw)
                    lats.append((time.perf_counter_ns() - t0) / 1_000_000.0)
                    if status == 200 and hdrs.get("X-Cache") == "MISS" and len(body) == size:
                        ok_count += 1
                    client_bytes_total += wire_n
                dur = max(1e-6, (time.perf_counter_ns() - t_start) / 1_000_000_000.0)
                origin_rx = _sum_origin_rx_since(server.db, before_id)
                avg, p50, p95 = summarize_latencies(lats)
                scenarios.append(
                    ScenarioMetrics(
                        category="payload_latency",
                        scenario="proxy_miss",
                        payload_label=label,
                        payload_bytes=size,
                        concurrency=1,
                        total_requests=iters,
                        succeeded_requests=ok_count,
                        success_rate_pct=round((ok_count / iters) * 100.0, 2),
                        total_duration_sec=round(dur, 4),
                        rps=round(ok_count / dur, 2),
                        avg_ms=avg,
                        p50_ms=p50,
                        p95_ms=p95,
                        origin_requests=origin.request_count,
                        origin_bytes_transferred=origin_rx,
                        client_bytes_returned=client_bytes_total,
                        cache_hit_ratio_pct=0.0,
                        bandwidth_saved_bytes=0,
                        bandwidth_savings_pct=0.0,
                    )
                )

                # C. Proxy HIT (warmed key)
                warm_url = f"http://{host}:{origin_port}/{label}/warm"
                warm_raw = f"GET {warm_url} HTTP/1.1\r\nHost: {host}:{origin_port}\r\nConnection: close\r\n\r\n".encode("latin-1")
                await _send_raw_http("127.0.0.1", proxy_port, warm_raw)

                origin.request_count = 0
                lats = []
                client_bytes_total = 0
                ok_count = 0
                before_id = _latest_request_id(server.db)
                t_start = time.perf_counter_ns()
                for _ in range(iters):
                    t0 = time.perf_counter_ns()
                    status, hdrs, body, wire_n = await _send_raw_http("127.0.0.1", proxy_port, warm_raw)
                    lats.append((time.perf_counter_ns() - t0) / 1_000_000.0)
                    if status == 200 and hdrs.get("X-Cache") == "HIT" and len(body) == size:
                        ok_count += 1
                    client_bytes_total += wire_n
                dur = max(1e-6, (time.perf_counter_ns() - t_start) / 1_000_000_000.0)
                origin_rx = _sum_origin_rx_since(server.db, before_id)
                avg, p50, p95 = summarize_latencies(lats)
                saved = max(0, client_bytes_total - origin_rx)
                denom = saved + origin_rx
                scenarios.append(
                    ScenarioMetrics(
                        category="payload_latency",
                        scenario="proxy_hit",
                        payload_label=label,
                        payload_bytes=size,
                        concurrency=1,
                        total_requests=iters,
                        succeeded_requests=ok_count,
                        success_rate_pct=round((ok_count / iters) * 100.0, 2),
                        total_duration_sec=round(dur, 4),
                        rps=round(ok_count / dur, 2),
                        avg_ms=avg,
                        p50_ms=p50,
                        p95_ms=p95,
                        origin_requests=origin.request_count,
                        origin_bytes_transferred=origin_rx,
                        client_bytes_returned=client_bytes_total,
                        cache_hit_ratio_pct=round((ok_count / iters) * 100.0, 2),
                        bandwidth_saved_bytes=saved,
                        bandwidth_savings_pct=round((saved / denom) * 100.0, 2) if denom > 0 else 0.0,
                    )
                )

                # D. Proxy Expired + ETag REVALIDATED (304 Not Modified)
                reval_url = f"http://{host}:{origin_port}/{label}/reval"
                reval_raw = f"GET {reval_url} HTTP/1.1\r\nHost: {host}:{origin_port}\r\nConnection: close\r\n\r\n".encode("latin-1")
                await _send_raw_http("127.0.0.1", proxy_port, reval_raw)
                reval_key = server.cache_manager.make_cache_key("GET", reval_url)
                expired_iso = (datetime.now(timezone.utc) - timedelta(seconds=300)).isoformat()

                origin.request_count = 0
                lats = []
                client_bytes_total = 0
                ok_count = 0
                before_id = _latest_request_id(server.db)
                t_start = time.perf_counter_ns()
                for _ in range(iters):
                    # Force entry past max-age (and outside SWR check if needed -> force expired timestamp cleanly)
                    with server.db.transaction() as conn:
                        conn.execute(
                            "UPDATE cache_entries SET expires_at = ? WHERE cache_key = ?",
                            (expired_iso, reval_key),
                        )
                    t0 = time.perf_counter_ns()
                    status, hdrs, body, wire_n = await _send_raw_http("127.0.0.1", proxy_port, reval_raw)
                    lats.append((time.perf_counter_ns() - t0) / 1_000_000.0)
                    if status == 200 and hdrs.get("X-Cache") == "REVALIDATED" and len(body) == size:
                        ok_count += 1
                    client_bytes_total += wire_n
                dur = max(1e-6, (time.perf_counter_ns() - t_start) / 1_000_000_000.0)
                origin_rx = _sum_origin_rx_since(server.db, before_id)
                avg, p50, p95 = summarize_latencies(lats)
                saved = max(0, client_bytes_total - origin_rx)
                denom = saved + origin_rx
                scenarios.append(
                    ScenarioMetrics(
                        category="payload_latency",
                        scenario="proxy_etag_revalidated",
                        payload_label=label,
                        payload_bytes=size,
                        concurrency=1,
                        total_requests=iters,
                        succeeded_requests=ok_count,
                        success_rate_pct=round((ok_count / iters) * 100.0, 2),
                        total_duration_sec=round(dur, 4),
                        rps=round(ok_count / dur, 2),
                        avg_ms=avg,
                        p50_ms=p50,
                        p95_ms=p95,
                        origin_requests=origin.request_count,
                        origin_bytes_transferred=origin_rx,
                        client_bytes_returned=client_bytes_total,
                        cache_hit_ratio_pct=0.0,
                        bandwidth_saved_bytes=saved,
                        bandwidth_savings_pct=round((saved / denom) * 100.0, 2) if denom > 0 else 0.0,
                        notes="REVALIDATED 304 reuses body from cache while counting origin header bytes",
                    )
                )

            # ------------------------------------------------------------------
            # 2. Concurrency matrix (1, 5, 10, 25 clients) on 64KB medium payload (HIT & MISS)
            # ------------------------------------------------------------------
            conc_label = "medium_64kb"
            conc_size = payload_sizes[conc_label]
            conc_host = "bench-conc.example.test"

            warm_conc_url = f"http://{conc_host}:{origin_port}/{conc_label}/conc-warm"
            warm_conc_raw = f"GET {warm_conc_url} HTTP/1.1\r\nHost: {conc_host}:{origin_port}\r\nConnection: close\r\n\r\n".encode("latin-1")
            await _send_raw_http("127.0.0.1", proxy_port, warm_conc_raw)

            for c_level in concurrency_levels:
                total_reqs = max(c_level * 3, concurrency_iterations)

                # Cache HIT under concurrency
                origin.request_count = 0
                before_id = _latest_request_id(server.db)
                sem = asyncio.Semaphore(c_level)

                async def _hit_worker() -> tuple[float, bool, int]:
                    async with sem:
                        t0 = time.perf_counter_ns()
                        st, h, b, wn = await _send_raw_http("127.0.0.1", proxy_port, warm_conc_raw)
                        lat = (time.perf_counter_ns() - t0) / 1_000_000.0
                        return lat, (st == 200 and h.get("X-Cache") == "HIT" and len(b) == conc_size), wn

                t_start = time.perf_counter_ns()
                hit_res = await asyncio.gather(*(_hit_worker() for _ in range(total_reqs)))
                dur = max(1e-6, (time.perf_counter_ns() - t_start) / 1_000_000_000.0)
                lats = [r[0] for r in hit_res]
                ok_count = sum(1 for r in hit_res if r[1])
                client_bytes_total = sum(r[2] for r in hit_res)
                origin_rx = _sum_origin_rx_since(server.db, before_id)
                avg, p50, p95 = summarize_latencies(lats)
                saved = max(0, client_bytes_total - origin_rx)
                denom = saved + origin_rx
                scenarios.append(
                    ScenarioMetrics(
                        category="concurrency_http",
                        scenario="concurrent_cache_hit",
                        payload_label=conc_label,
                        payload_bytes=conc_size,
                        concurrency=c_level,
                        total_requests=total_reqs,
                        succeeded_requests=ok_count,
                        success_rate_pct=round((ok_count / total_reqs) * 100.0, 2),
                        total_duration_sec=round(dur, 4),
                        rps=round(ok_count / dur, 2),
                        avg_ms=avg,
                        p50_ms=p50,
                        p95_ms=p95,
                        origin_requests=origin.request_count,
                        origin_bytes_transferred=origin_rx,
                        client_bytes_returned=client_bytes_total,
                        cache_hit_ratio_pct=round((ok_count / total_reqs) * 100.0, 2),
                        bandwidth_saved_bytes=saved,
                        bandwidth_savings_pct=round((saved / denom) * 100.0, 2) if denom > 0 else 0.0,
                    )
                )

                # Cache MISS under concurrency
                origin.request_count = 0
                before_id = _latest_request_id(server.db)

                async def _miss_worker(idx: int) -> tuple[float, bool, int]:
                    async with sem:
                        u = f"http://{conc_host}:{origin_port}/{conc_label}/conc-miss-{c_level}-{idx}"
                        raw = f"GET {u} HTTP/1.1\r\nHost: {conc_host}:{origin_port}\r\nConnection: close\r\n\r\n".encode("latin-1")
                        t0 = time.perf_counter_ns()
                        st, h, b, wn = await _send_raw_http("127.0.0.1", proxy_port, raw)
                        lat = (time.perf_counter_ns() - t0) / 1_000_000.0
                        return lat, (st == 200 and h.get("X-Cache") == "MISS" and len(b) == conc_size), wn

                t_start = time.perf_counter_ns()
                miss_res = await asyncio.gather(*(_miss_worker(i) for i in range(total_reqs)))
                dur = max(1e-6, (time.perf_counter_ns() - t_start) / 1_000_000_000.0)
                lats = [r[0] for r in miss_res]
                ok_count = sum(1 for r in miss_res if r[1])
                client_bytes_total = sum(r[2] for r in miss_res)
                origin_rx = _sum_origin_rx_since(server.db, before_id)
                avg, p50, p95 = summarize_latencies(lats)
                scenarios.append(
                    ScenarioMetrics(
                        category="concurrency_http",
                        scenario="concurrent_cache_miss",
                        payload_label=conc_label,
                        payload_bytes=conc_size,
                        concurrency=c_level,
                        total_requests=total_reqs,
                        succeeded_requests=ok_count,
                        success_rate_pct=round((ok_count / total_reqs) * 100.0, 2),
                        total_duration_sec=round(dur, 4),
                        rps=round(ok_count / dur, 2),
                        avg_ms=avg,
                        p50_ms=p50,
                        p95_ms=p95,
                        origin_requests=origin.request_count,
                        origin_bytes_transferred=origin_rx,
                        client_bytes_returned=client_bytes_total,
                        cache_hit_ratio_pct=0.0,
                        bandwidth_saved_bytes=0,
                        bandwidth_savings_pct=0.0,
                    )
                )

            # ------------------------------------------------------------------
            # 3. HTTPS CONNECT tunnelling performance (1, 5, 10, 25 concurrent tunnels)
            # ------------------------------------------------------------------
            tunnel_payload = b"T" * 16384
            for c_level in concurrency_levels:
                tunnels = max(c_level, connect_iterations)
                sem = asyncio.Semaphore(c_level)

                async def _tunnel_worker() -> tuple[float, float, bool, int]:
                    async with sem:
                        return await _run_connect_tunnel(
                            proxy_port, "tunnel.bench.test", tunnel_port, tunnel_payload
                        )

                t_start = time.perf_counter_ns()
                t_res = await asyncio.gather(*(_tunnel_worker() for _ in range(tunnels)))
                dur = max(1e-6, (time.perf_counter_ns() - t_start) / 1_000_000_000.0)
                hs_lats = [r[0] for r in t_res]
                xf_lats = [r[1] for r in t_res]
                ok_count = sum(1 for r in t_res if r[2])
                total_bytes = sum(r[3] for r in t_res)
                hs_avg, hs_p50, hs_p95 = summarize_latencies(hs_lats)
                xf_avg, _xf_p50, _xf_p95 = summarize_latencies(xf_lats)
                scenarios.append(
                    ScenarioMetrics(
                        category="https_connect_tunnel",
                        scenario="connect_tunnel_echo_16kb",
                        payload_label="tunnel_16kb",
                        payload_bytes=len(tunnel_payload),
                        concurrency=c_level,
                        total_requests=tunnels,
                        succeeded_requests=ok_count,
                        success_rate_pct=round((ok_count / tunnels) * 100.0, 2),
                        total_duration_sec=round(dur, 4),
                        rps=round(ok_count / dur, 2),
                        avg_ms=hs_avg,
                        p50_ms=hs_p50,
                        p95_ms=hs_p95,
                        origin_requests=0,
                        origin_bytes_transferred=total_bytes,
                        client_bytes_returned=total_bytes,
                        cache_hit_ratio_pct=0.0,
                        bandwidth_saved_bytes=0,
                        bandwidth_savings_pct=0.0,
                        notes=f"avg_transfer_ms={xf_avg}ms; opaque end-to-end tunnel (not cached)",
                    )
                )

            await asyncio.sleep(0.05)
            metrics_summary = MetricsEngine(server.db).get_summary()

            return {
                "timestamp_utc": utc_now_iso(),
                "environment": {
                    "python_version": platform.python_version(),
                    "os": platform.platform(),
                    "cpu_count": os_cpu_count(),
                    "proxy_host": "127.0.0.1",
                    "proxy_port": proxy_port,
                    "origin_port": origin_port,
                    "tunnel_port": tunnel_port,
                    "active_connections_after_run": server.conn_manager.active_count,
                },
                "micro_benchmarks": micro,
                "dashboard_metrics_summary": metrics_summary,
                "scenarios": [asdict(s) for s in scenarios],
            }
        finally:
            await server.stop()
            await origin.stop()
            await tunnel_target.stop()


def os_cpu_count() -> int:
    import os
    return os.cpu_count() or 1


def _latest_request_id(db: DatabaseManager) -> int:
    with db.read_connection() as conn:
        row = conn.execute("SELECT COALESCE(MAX(id), 0) AS mid FROM requests").fetchone()
        return int(row["mid"])


def _sum_origin_rx_since(db: DatabaseManager, since_id: int) -> int:
    with db.read_connection() as conn:
        row = conn.execute(
            "SELECT COALESCE(SUM(bytes_received), 0) AS rx FROM requests WHERE id > ? AND method != 'CONNECT'",
            (since_id,),
        ).fetchone()
        return int(row["rx"])


def write_reports(report: dict[str, Any], out_dir: Path, tag: str) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / f"benchmark_{tag}.json"
    csv_path = out_dir / f"benchmark_{tag}.csv"

    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    rows = report["scenarios"]
    if rows:
        fieldnames = list(rows[0].keys())
        with open(csv_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(rows)

    return json_path, csv_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Run local ProxyCache Phase 5 benchmarks")
    parser.add_argument("--tag", default="latest", help="Output file suffix tag (e.g. baseline, optimized)")
    parser.add_argument(
        "--out-dir",
        default=str(ROOT_DIR / "data" / "benchmarks"),
        help="Directory to write JSON and CSV reports",
    )
    args = parser.parse_args()

    report = asyncio.run(run_benchmark_suite())
    json_path, csv_path = write_reports(report, Path(args.out_dir), args.tag)
    print(f"Benchmark JSON saved: {json_path}")
    print(f"Benchmark CSV saved:  {csv_path}")
    print(
        json.dumps(
            {
                "dashboard_metrics_summary": report["dashboard_metrics_summary"],
                "micro_benchmarks": report["micro_benchmarks"],
                "scenarios_count": len(report["scenarios"]),
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
