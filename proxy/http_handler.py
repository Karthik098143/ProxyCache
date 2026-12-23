"""Forward HTTP request handler integrating security filtering, caching, and origin forwarding."""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Callable, Optional

from cache.cache_manager import CacheManager
from database.db_manager import DatabaseManager, utc_now_iso
from database.models import RequestLog
from proxy.request_parser import ParsedRequest
from proxy.response_handler import (
    HOP_BY_HOP_HEADERS,
    ResponseReadError,
    _sanitize_header_text,
    build_error_response,
    build_http_response,
    read_origin_response,
    safe_write_response,
)
from security.dns_validator import DNSValidationError, DNSValidator
from security.domain_filter import DomainFilter
from security.security_logger import SecurityLogger


logger = logging.getLogger("proxycache.http")


def _build_origin_request_bytes(
    req: ParsedRequest,
    extra_headers: dict[str, str] | None = None,
) -> bytes:
    """Serialize an HTTP/1.1 request in origin-form for upstream forwarding."""
    lines = [f"{req.method} {req.path} HTTP/1.1"]

    dynamic_hop: set[str] = set()
    for name, value in req.raw_headers:
        if name.lower() == "connection":
            for tok in value.split(","):
                tok = tok.strip().lower()
                if tok:
                    dynamic_hop.add(tok)

    has_host = False
    for name, value in req.raw_headers:
        lower = name.lower()
        if lower in HOP_BY_HOP_HEADERS or lower in dynamic_hop:
            continue
        if extra_headers and any(lower == ek.lower() for ek in extra_headers):
            continue
        clean_name = _sanitize_header_text(name)
        clean_value = _sanitize_header_text(value)
        if not clean_name:
            continue
        if lower == "host":
            has_host = True
        lines.append(f"{clean_name}: {clean_value}")

    if not has_host:
        default_port = 443 if req.scheme == "https" else 80
        host_val = req.hostname if req.port == default_port else f"{req.hostname}:{req.port}"
        lines.append(f"Host: {host_val}")

    if extra_headers:
        for ek, ev in extra_headers.items():
            clean_ek = _sanitize_header_text(ek)
            if clean_ek:
                lines.append(f"{clean_ek}: {_sanitize_header_text(ev)}")

    lines.append("Connection: close")
    header_bytes = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
    return header_bytes + req.body


class HTTPHandler:
    """Processes HTTP/1.1 forward requests through security, cache, and upstream origin."""

    def __init__(
        self,
        *,
        db: DatabaseManager,
        cache_manager: CacheManager,
        domain_filter: DomainFilter,
        dns_validator: DNSValidator,
        security_logger: SecurityLogger,
        connection_timeout: float = 15.0,
        before_request_sync: Optional[Callable[[], None]] = None,
    ) -> None:
        self.db = db
        self.cache = cache_manager
        self.domain_filter = domain_filter
        self.dns_validator = dns_validator
        self.security_logger = security_logger
        self.connection_timeout = connection_timeout
        self._before_request_sync = before_request_sync
        self._bg_tasks: set[asyncio.Task[None]] = set()

    async def shutdown(self) -> None:
        """Cancel and await any pending background stale-while-revalidate tasks."""
        if not self._bg_tasks:
            return
        tasks = list(self._bg_tasks)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        self._bg_tasks.clear()

    async def handle(
        self,
        req: ParsedRequest,
        client_ip: str,
        client_writer: asyncio.StreamWriter,
    ) -> bool:
        """Handle a parsed HTTP request and write response. Returns keep_alive bool."""
        start_ns = time.perf_counter_ns()
        ts = utc_now_iso()

        if self._before_request_sync is not None:
            self._before_request_sync()

        # 1. Domain blocklist/allowlist policy (runs BEFORE cache lookup and origin forwarding)
        decision = self.domain_filter.check_domain(req.hostname)
        if logger.isEnabledFor(logging.INFO):
            logger.info(
                "HTTP_TRACE method=%s host=%s filtering_enabled=%s "
                "match_allowed=%s source=%s matched_rule=%s reason=%s",
                req.method,
                req.hostname,
                self.domain_filter.enabled,
                decision.allowed,
                decision.decision_source,
                decision.matched_rule or "-",
                decision.reason,
            )
        if not decision.allowed:
            logger.info(
                "HTTP_TRACE_DECISION host=%s action=BLOCK_403 cache_lookup_attempted=False origin_forwarding_attempted=False",
                req.hostname,
            )
            wire = build_error_response(
                403,
                f"Blocked domain '{req.hostname}': {decision.reason}",
                cache_status="BLOCKED",
                keep_alive=False,
            )
            await safe_write_response(client_writer, wire)
            elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            sec_event = self.security_logger.create_event(
                client_ip=client_ip,
                hostname=req.hostname,
                method=req.method,
                event_type="DOMAIN_BLOCKED",
                reason=decision.reason,
                rule_domain=decision.matched_rule,
            )
            self.db.log_request(
                RequestLog(
                    timestamp=ts,
                    client_ip=client_ip,
                    method=req.method,
                    hostname=req.hostname,
                    path=req.path,
                    status_code=403,
                    response_time_ms=elapsed_ms,
                    bytes_received=0,
                    bytes_sent=len(wire),
                    cache_status="BLOCKED",
                    is_blocked=True,
                ),
                security_event=sec_event,
            )
            return False

        # 2. Cache lookup for eligible GET/HEAD requests
        logger.info(
            "HTTP_TRACE_STAGE host=%s cache_lookup_attempted=True",
            req.hostname,
        )
        lookup = self.cache.lookup(req.method, req.full_url, req.headers)
        if lookup.status in {"HIT", "STALE_HIT"} and lookup.headers is not None and lookup.body is not None:
            logger.info(
                "HTTP_TRACE_DECISION host=%s action=SERVE_CACHE status=%s origin_forwarding_attempted=False",
                req.hostname,
                lookup.status,
            )
            is_stale = lookup.status == "STALE_HIT"
            x_cache_label = "STALE-HIT" if is_stale else "HIT"
            wire = build_http_response(
                status_code=lookup.status_code or 200,
                headers=lookup.headers,
                body=lookup.body,
                keep_alive=req.keep_alive,
                cache_status=x_cache_label,
                head_only=(req.method == "HEAD"),
                extra_headers={"Age": str(lookup.age_seconds)},
            )
            wrote_ok = await safe_write_response(client_writer, wire)
            elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            self.db.log_request(
                RequestLog(
                    timestamp=ts,
                    client_ip=client_ip,
                    method=req.method,
                    hostname=req.hostname,
                    path=req.path,
                    status_code=lookup.status_code or 200,
                    response_time_ms=elapsed_ms,
                    bytes_received=0,
                    bytes_sent=len(wire) if wrote_ok else 0,
                    cache_status=x_cache_label,
                    is_blocked=False,
                    cache_entry_id=lookup.entry_id,
                )
            )
            if is_stale and wrote_ok:
                task = asyncio.create_task(
                    self._background_revalidate(req, lookup.cache_key, lookup.conditional_headers)
                )
                self._bg_tasks.add(task)
                task.add_done_callback(self._bg_tasks.discard)
            return req.keep_alive and wrote_ok

        # 3. Validate destination port & resolve DNS safely (prevents SSRF & DNS rebinding)
        try:
            endpoint = await self.dns_validator.resolve_and_validate(req.hostname, req.port)
        except DNSValidationError as exc:
            is_policy_block = exc.event_type != "DNS_RESOLUTION_FAILED"
            status_code = 403 if is_policy_block else 502
            cache_status = "BLOCKED" if is_policy_block else "ERROR"
            wire = build_error_response(
                status_code,
                exc.reason,
                cache_status=cache_status,
                keep_alive=False,
            )
            await safe_write_response(client_writer, wire)
            elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            sec_event = (
                self.security_logger.create_event(
                    client_ip=client_ip,
                    hostname=req.hostname,
                    method=req.method,
                    event_type=exc.event_type,
                    reason=exc.reason,
                )
                if is_policy_block
                else None
            )
            self.db.log_request(
                RequestLog(
                    timestamp=ts,
                    client_ip=client_ip,
                    method=req.method,
                    hostname=req.hostname,
                    path=req.path,
                    status_code=status_code,
                    response_time_ms=elapsed_ms,
                    bytes_received=0,
                    bytes_sent=len(wire),
                    cache_status=cache_status,
                    is_blocked=is_policy_block,
                ),
                security_event=sec_event,
            )
            return False

        # 4. Connect directly to the validated IP sockaddr
        logger.info(
            "HTTP_TRACE_STAGE host=%s origin_forwarding_attempted=True lookup_status=%s",
            req.hostname,
            lookup.status,
        )
        upstream_reader: asyncio.StreamReader | None = None
        upstream_writer: asyncio.StreamWriter | None = None
        try:
            upstream_reader, upstream_writer = await asyncio.wait_for(
                asyncio.open_connection(
                    host=endpoint.ip_address,
                    port=endpoint.port,
                    family=endpoint.family,
                ),
                timeout=self.connection_timeout,
            )

            extra_headers = (
                lookup.conditional_headers if lookup.status == "REVALIDATE" else None
            )
            upstream_payload = _build_origin_request_bytes(req, extra_headers=extra_headers)
            upstream_writer.write(upstream_payload)
            await upstream_writer.drain()

            origin_resp = await read_origin_response(
                upstream_reader, req.method, timeout=self.connection_timeout
            )
        except asyncio.TimeoutError:
            wire = build_error_response(
                504,
                f"Origin server {req.hostname}:{req.port} timed out",
                cache_status="ERROR",
                keep_alive=False,
            )
            await safe_write_response(client_writer, wire)
            elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            self.db.log_request(
                RequestLog(
                    timestamp=ts,
                    client_ip=client_ip,
                    method=req.method,
                    hostname=req.hostname,
                    path=req.path,
                    status_code=504,
                    response_time_ms=elapsed_ms,
                    bytes_received=0,
                    bytes_sent=len(wire),
                    cache_status="ERROR",
                )
            )
            return False
        except (OSError, ResponseReadError) as exc:
            logger.warning(
                "Upstream error for %s:%s: %s", req.hostname, req.port, exc
            )
            client_msg = (
                "Invalid or unsafe response from origin server"
                if isinstance(exc, ResponseReadError)
                else f"Upstream connection failed for {req.hostname}:{req.port}"
            )
            wire = build_error_response(
                502,
                client_msg,
                cache_status="ERROR",
                keep_alive=False,
            )
            await safe_write_response(client_writer, wire)
            elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            self.db.log_request(
                RequestLog(
                    timestamp=ts,
                    client_ip=client_ip,
                    method=req.method,
                    hostname=req.hostname,
                    path=req.path,
                    status_code=502,
                    response_time_ms=elapsed_ms,
                    bytes_received=0,
                    bytes_sent=len(wire),
                    cache_status="ERROR",
                )
            )
            return False
        finally:
            if upstream_writer is not None:
                upstream_writer.close()
                try:
                    await upstream_writer.wait_closed()
                except OSError:
                    pass

        # 5. Handle 304 Not Modified revalidation
        if lookup.status == "REVALIDATE" and origin_resp.status_code == 304:
            revalidated = self.cache.handle_304(lookup.cache_key, origin_resp.headers_dict)
            if (
                revalidated is not None
                and revalidated.headers is not None
                and revalidated.body is not None
            ):
                wire = build_http_response(
                    status_code=revalidated.status_code or 200,
                    headers=revalidated.headers,
                    body=revalidated.body,
                    keep_alive=req.keep_alive,
                    cache_status="REVALIDATED",
                    head_only=(req.method == "HEAD"),
                )
                wrote_ok = await safe_write_response(client_writer, wire)
                elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
                self.db.log_request(
                    RequestLog(
                        timestamp=ts,
                        client_ip=client_ip,
                        method=req.method,
                        hostname=req.hostname,
                        path=req.path,
                        status_code=revalidated.status_code or 200,
                        response_time_ms=elapsed_ms,
                        bytes_received=origin_resp.raw_byte_count,
                        bytes_sent=len(wire) if wrote_ok else 0,
                        cache_status="REVALIDATED",
                        cache_entry_id=revalidated.entry_id,
                    )
                )
                return req.keep_alive and wrote_ok

        # 6. Cache fresh response if eligible (GET/HEAD) and serve to client
        entry_id = None
        if lookup.status != "BYPASS" and req.method in {"GET", "HEAD"}:
            entry_id = self.cache.store(
                method=req.method,
                hostname=req.hostname,
                url=req.full_url,
                status_code=origin_resp.status_code,
                request_headers=req.headers,
                response_headers=origin_resp.headers_dict,
                body=origin_resp.body,
            )
            final_cache_status = "MISS"
        else:
            final_cache_status = "BYPASS"

        wire = build_http_response(
            status_code=origin_resp.status_code,
            headers=origin_resp.headers_dict,
            body=origin_resp.body,
            reason=origin_resp.reason,
            keep_alive=req.keep_alive,
            cache_status=final_cache_status,
            head_only=(req.method == "HEAD"),
        )
        wrote_ok = await safe_write_response(client_writer, wire)

        elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
        self.db.log_request(
            RequestLog(
                timestamp=ts,
                client_ip=client_ip,
                method=req.method,
                hostname=req.hostname,
                path=req.path,
                status_code=origin_resp.status_code,
                response_time_ms=elapsed_ms,
                bytes_received=origin_resp.raw_byte_count,
                bytes_sent=len(wire) if wrote_ok else 0,
                cache_status=final_cache_status,
                cache_entry_id=entry_id,
            )
        )
        return req.keep_alive and wrote_ok

    async def _background_revalidate(
        self,
        req: ParsedRequest,
        cache_key: str,
        conditional_headers: dict[str, str] | None,
    ) -> None:
        """Asynchronously refresh a stale-while-revalidate entry from origin."""
        if not self.domain_filter.check_domain(req.hostname).allowed:
            return
        upstream_writer: asyncio.StreamWriter | None = None
        try:
            endpoint = await self.dns_validator.resolve_and_validate(req.hostname, req.port)
            upstream_reader, upstream_writer = await asyncio.wait_for(
                asyncio.open_connection(
                    host=endpoint.ip_address,
                    port=endpoint.port,
                    family=endpoint.family,
                ),
                timeout=self.connection_timeout,
            )
            payload = _build_origin_request_bytes(req, extra_headers=conditional_headers)
            upstream_writer.write(payload)
            await upstream_writer.drain()
            origin_resp = await read_origin_response(
                upstream_reader, req.method, timeout=self.connection_timeout
            )
            if origin_resp.status_code == 304:
                self.cache.handle_304(cache_key, origin_resp.headers_dict)
            elif origin_resp.status_code == 200:
                self.cache.store(
                    method=req.method,
                    hostname=req.hostname,
                    url=req.full_url,
                    status_code=origin_resp.status_code,
                    request_headers=req.headers,
                    response_headers=origin_resp.headers_dict,
                    body=origin_resp.body,
                )
        except Exception as exc:
            logger.debug("Background SWR revalidation failed for %s: %s", req.full_url, exc)
        finally:
            if upstream_writer is not None:
                upstream_writer.close()
                try:
                    await upstream_writer.wait_closed()
                except OSError:
                    pass
