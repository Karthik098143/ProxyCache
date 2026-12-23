"""End-to-end encrypted HTTPS CONNECT tunnel (no TLS interception or decryption)."""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Callable, Optional

from database.db_manager import DatabaseManager, utc_now_iso
from database.models import RequestLog
from proxy.request_parser import ParsedRequest
from proxy.response_handler import build_error_response, safe_write_response
from security.dns_validator import DNSValidationError, DNSValidator
from security.domain_filter import DomainFilter
from security.security_logger import SecurityLogger


logger = logging.getLogger("proxycache.https")


async def _relay_stream(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    idle_timeout: float,
) -> int:
    """Relay opaque encrypted bytes between two streams until EOF, error, or idle timeout."""
    total_bytes = 0
    try:
        while True:
            data = await asyncio.wait_for(reader.read(65536), timeout=idle_timeout)
            if not data:
                break
            writer.write(data)
            await writer.drain()
            total_bytes += len(data)
    except (asyncio.TimeoutError, asyncio.CancelledError, ConnectionError, OSError):
        pass
    finally:
        try:
            if writer.can_write_eof():
                writer.write_eof()
        except (OSError, RuntimeError):
            pass
    return total_bytes


class HTTPSTunnelHandler:
    """Establishes opaque TCP tunnels for HTTPS CONNECT without TLS inspection."""

    def __init__(
        self,
        *,
        db: DatabaseManager,
        domain_filter: DomainFilter,
        dns_validator: DNSValidator,
        security_logger: SecurityLogger,
        connection_timeout: float = 15.0,
        idle_timeout: float = 60.0,
        before_request_sync: Optional[Callable[[], None]] = None,
    ) -> None:
        self.db = db
        self.domain_filter = domain_filter
        self.dns_validator = dns_validator
        self.security_logger = security_logger
        self.connection_timeout = connection_timeout
        self.idle_timeout = idle_timeout
        self._before_request_sync = before_request_sync

    async def handle_connect(
        self,
        req: ParsedRequest,
        client_ip: str,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        """Validate destination, establish upstream socket, send 200, and relay bidirectionally."""
        start_ns = time.perf_counter_ns()
        ts = utc_now_iso()

        if self._before_request_sync is not None:
            self._before_request_sync()

        # 1. Domain filtering
        decision = self.domain_filter.check_domain(req.hostname)
        if not decision.allowed:
            wire = build_error_response(
                403,
                f"CONNECT blocked for '{req.hostname}': {decision.reason}",
                cache_status="BLOCKED",
                keep_alive=False,
            )
            await safe_write_response(client_writer, wire)
            elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            sec_event = self.security_logger.create_event(
                client_ip=client_ip,
                hostname=req.hostname,
                method="CONNECT",
                event_type="DOMAIN_BLOCKED",
                reason=decision.reason,
                rule_domain=decision.matched_rule,
            )
            self.db.log_request(
                RequestLog(
                    timestamp=ts,
                    client_ip=client_ip,
                    method="CONNECT",
                    hostname=req.hostname,
                    path=f"{req.hostname}:{req.port}",
                    status_code=403,
                    response_time_ms=elapsed_ms,
                    bytes_received=0,
                    bytes_sent=len(wire),
                    cache_status="BLOCKED",
                    is_blocked=True,
                ),
                security_event=sec_event,
            )
            return

        # 2. DNS & IP validation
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
                    method="CONNECT",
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
                    method="CONNECT",
                    hostname=req.hostname,
                    path=f"{req.hostname}:{req.port}",
                    status_code=status_code,
                    response_time_ms=elapsed_ms,
                    bytes_received=0,
                    bytes_sent=len(wire),
                    cache_status=cache_status,
                    is_blocked=is_policy_block,
                ),
                security_event=sec_event,
            )
            return

        # 3. Open upstream TCP tunnel to pinned IP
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
        except asyncio.TimeoutError:
            wire = build_error_response(
                504,
                f"CONNECT timeout to {req.hostname}:{req.port}",
                cache_status="ERROR",
                keep_alive=False,
            )
            await safe_write_response(client_writer, wire)
            elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            self.db.log_request(
                RequestLog(
                    timestamp=ts,
                    client_ip=client_ip,
                    method="CONNECT",
                    hostname=req.hostname,
                    path=f"{req.hostname}:{req.port}",
                    status_code=504,
                    response_time_ms=elapsed_ms,
                    bytes_received=0,
                    bytes_sent=len(wire),
                    cache_status="ERROR",
                )
            )
            return
        except OSError as exc:
            logger.warning(
                "CONNECT upstream error for %s:%s: %s", req.hostname, req.port, exc
            )
            wire = build_error_response(
                502,
                f"Unable to establish tunnel to {req.hostname}:{req.port}",
                cache_status="ERROR",
                keep_alive=False,
            )
            await safe_write_response(client_writer, wire)
            elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            self.db.log_request(
                RequestLog(
                    timestamp=ts,
                    client_ip=client_ip,
                    method="CONNECT",
                    hostname=req.hostname,
                    path=f"{req.hostname}:{req.port}",
                    status_code=502,
                    response_time_ms=elapsed_ms,
                    bytes_received=0,
                    bytes_sent=len(wire),
                    cache_status="ERROR",
                )
            )
            return

        # 4. Send 200 Connection Established and relay opaque TLS stream bidirectionally
        client_to_upstream = 0
        upstream_to_client = 0
        try:
            if not await safe_write_response(
                client_writer,
                b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: ProxyCache/1.0\r\n\r\n",
            ):
                return

            t_up = asyncio.create_task(
                _relay_stream(client_reader, upstream_writer, self.idle_timeout)
            )
            t_down = asyncio.create_task(
                _relay_stream(upstream_reader, client_writer, self.idle_timeout)
            )

            done, pending = await asyncio.wait(
                {t_up, t_down}, return_when=asyncio.FIRST_COMPLETED
            )
            # Allow brief drain for sibling direction, then cancel if still open
            if pending:
                await asyncio.wait(pending, timeout=0.5)
                for p in pending:
                    if not p.done():
                        p.cancel()
                await asyncio.gather(*pending, return_exceptions=True)

            client_to_upstream = t_up.result() if t_up.done() and not t_up.cancelled() else 0
            upstream_to_client = t_down.result() if t_down.done() and not t_down.cancelled() else 0
        finally:
            if upstream_writer is not None:
                upstream_writer.close()
                try:
                    await upstream_writer.wait_closed()
                except OSError:
                    pass

        elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
        self.db.log_request(
            RequestLog(
                timestamp=ts,
                client_ip=client_ip,
                method="CONNECT",
                hostname=req.hostname,
                path=f"{req.hostname}:{req.port}",
                status_code=200,
                response_time_ms=elapsed_ms,
                bytes_received=upstream_to_client,
                bytes_sent=client_to_upstream + upstream_to_client,
                cache_status="TUNNEL",
                is_blocked=False,
            )
        )
