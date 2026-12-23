"""Asynchronous TCP forward HTTP/HTTPS proxy server."""

from __future__ import annotations

import asyncio
import logging
import os
from typing import Callable, Optional, Sequence

from cache.cache_manager import CacheManager
from config.settings import ProxySettings, load_settings
from database.db_manager import DatabaseManager, utc_now_iso
from database.models import RequestLog
from proxy.connection_manager import ConnectionManager
from proxy.http_handler import HTTPHandler
from proxy.https_tunnel import HTTPSTunnelHandler
from proxy.request_parser import RequestParseError, read_and_parse_request
from proxy.response_handler import build_error_response, safe_write_response
from security.dns_validator import DNSValidator
from security.domain_filter import DomainFilter
from security.rate_limiter import TokenBucketRateLimiter
from security.request_validator import RequestSecurityError, RequestValidator
from security.security_logger import SecurityLogger


logger = logging.getLogger("proxycache.server")


class AsyncProxyServer:
    """Enterprise asynchronous forward HTTP/HTTPS caching proxy server."""

    def __init__(
        self,
        settings: ProxySettings,
        *,
        db: Optional[DatabaseManager] = None,
        dns_resolver: Optional[Callable[[str, int], Sequence[tuple]]] = None,
    ) -> None:
        self.settings = settings
        self.settings.ensure_directories()

        self.db = db or DatabaseManager(settings.db_path)
        self.db.initialize(seed_defaults=True)

        self.security_logger = SecurityLogger()
        self.domain_filter = DomainFilter(
            self.db, enabled=settings.enable_domain_filtering
        )
        self.dns_validator = DNSValidator(
            allow_private_ips=settings.allow_private_ips,
            allow_localhost=settings.allow_localhost,
            allowed_ports=settings.allowed_ports,
            resolver=dns_resolver,
        )
        self.request_validator = RequestValidator(
            allowed_client_networks=settings.allowed_client_networks,
            max_header_size=settings.max_request_header_size,
            max_body_size=settings.max_request_body_size,
        )
        self.cache_manager = CacheManager(
            db=self.db,
            cache_dir=settings.cache_dir,
            max_cache_size_bytes=settings.max_cache_size_bytes,
            max_object_size_bytes=settings.max_cache_object_size_bytes,
            default_ttl_seconds=settings.default_cache_ttl,
            enable_stale_while_revalidate=settings.enable_stale_while_revalidate,
        )
        self.rate_limiter = TokenBucketRateLimiter(
            enabled=settings.enable_rate_limiting,
            requests_per_minute=settings.rate_limit_rpm,
            burst_capacity=settings.rate_limit_burst,
        )
        self.http_handler = HTTPHandler(
            db=self.db,
            cache_manager=self.cache_manager,
            domain_filter=self.domain_filter,
            dns_validator=self.dns_validator,
            security_logger=self.security_logger,
            connection_timeout=settings.connection_timeout,
            before_request_sync=self.sync_runtime_settings,
        )
        self.https_handler = HTTPSTunnelHandler(
            db=self.db,
            domain_filter=self.domain_filter,
            dns_validator=self.dns_validator,
            security_logger=self.security_logger,
            connection_timeout=settings.connection_timeout,
            idle_timeout=settings.tunnel_idle_timeout,
            before_request_sync=self.sync_runtime_settings,
        )
        self.conn_manager = ConnectionManager(
            max_connections=settings.max_concurrent_connections,
            status_file=settings.status_file,
            host=settings.proxy_host,
            port=settings.proxy_port,
        )
        self._server: Optional[asyncio.AbstractServer] = None
        self._heartbeat_task: Optional[asyncio.Task] = None
        self._stopping = False
        self.bound_port: int = settings.proxy_port
        self._initial_db_settings: dict[str, str] = self.db.get_all_settings()

    async def start(self) -> None:
        """Bind listening socket and start accepting client connections."""
        self._stopping = False
        self._server = await asyncio.start_server(
            self._accept_client,
            host=self.settings.proxy_host,
            port=self.settings.proxy_port,
            reuse_address=(os.name != "nt"),
        )
        sockets = self._server.sockets
        if sockets:
            self.bound_port = int(sockets[0].getsockname()[1])
            self.conn_manager.port = self.bound_port
        self.conn_manager.write_status("RUNNING")
        self._heartbeat_task = asyncio.create_task(self._heartbeat_loop())
        logger.info(
            "ProxyCache listening on %s:%d",
            self.settings.proxy_host,
            self.bound_port,
        )

    async def serve_forever(self) -> None:
        if self._server is None:
            await self.start()
        assert self._server is not None
        try:
            await self._server.serve_forever()
        except asyncio.CancelledError:
            pass

    async def stop(self) -> None:
        """Gracefully close listener, drain connections, and mark status STOPPED."""
        self._stopping = True
        if self._heartbeat_task is not None:
            self._heartbeat_task.cancel()
            try:
                await self._heartbeat_task
            except asyncio.CancelledError:
                pass
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
        await self.http_handler.shutdown()
        await self.conn_manager.shutdown(timeout=3.0)
        self.db.close()
        logger.info("ProxyCache stopped gracefully.")

    def sync_runtime_settings(self) -> None:
        """Refresh mutable policy settings from SQLite only when changed by administrator."""
        try:
            current_db = self.db.get_all_settings()
            if current_db == self._initial_db_settings:
                return
            changed = {
                k: v for k, v in current_db.items() if self._initial_db_settings.get(k) != v
            }
            if not changed:
                return
            updated = load_settings(db_overrides=changed, ensure_dirs=False)
            if "enable_domain_filtering" in changed:
                self.domain_filter.set_enabled(updated.enable_domain_filtering)
            if any(
                k in changed
                for k in (
                    "max_cache_size_mb",
                    "max_cache_object_size_mb",
                    "default_cache_ttl",
                    "enable_stale_while_revalidate",
                )
            ):
                self.cache_manager.update_limits(
                    max_cache_size_bytes=updated.max_cache_size_bytes,
                    max_object_size_bytes=updated.max_cache_object_size_bytes,
                    default_ttl_seconds=updated.default_cache_ttl,
                    enable_stale_while_revalidate=updated.enable_stale_while_revalidate,
                )
            if any(k in changed for k in ("enable_rate_limiting", "rate_limit_rpm", "rate_limit_burst")):
                self.rate_limiter.configure(
                    enabled=updated.enable_rate_limiting,
                    requests_per_minute=updated.rate_limit_rpm,
                    burst_capacity=updated.rate_limit_burst,
                )
            if "connection_timeout" in changed:
                self.http_handler.connection_timeout = updated.connection_timeout
                self.https_handler.connection_timeout = updated.connection_timeout
            if "tunnel_idle_timeout" in changed:
                self.https_handler.idle_timeout = updated.tunnel_idle_timeout
            self._initial_db_settings = current_db
        except Exception as exc:
            logger.warning("Failed to sync runtime settings: %s", exc)

    async def _heartbeat_loop(self) -> None:
        while not self._stopping:
            self.sync_runtime_settings()
            self.conn_manager.write_status("RUNNING")
            await asyncio.sleep(3.0)

    def _accept_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        task = asyncio.create_task(self._handle_client_wrapper(reader, writer))
        self.conn_manager.register_task(task)

    async def _handle_client_wrapper(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        peer = writer.get_extra_info("peername")
        client_ip = str(peer[0]) if peer else "unknown"

        # Client network ACL check
        if not self.request_validator.is_client_allowed(client_ip):
            wire = build_error_response(
                403,
                f"Client IP {client_ip} is not in allowed_client_networks",
                cache_status="BLOCKED",
                keep_alive=False,
            )
            await safe_write_response(writer, wire)
            sec_event = self.security_logger.create_event(
                client_ip=client_ip,
                hostname="-",
                method="-",
                event_type="CLIENT_NETWORK_DENIED",
                reason="Client IP outside ALLOWED_CLIENT_NETWORKS",
            )
            self.db.log_request(
                RequestLog(
                    timestamp=utc_now_iso(),
                    client_ip=client_ip,
                    method="CONNECT",
                    hostname="-",
                    path="-",
                    status_code=403,
                    response_time_ms=0.0,
                    bytes_received=0,
                    bytes_sent=len(wire),
                    cache_status="BLOCKED",
                    is_blocked=True,
                ),
                security_event=sec_event,
            )
            writer.close()
            return

        try:
            async with self.conn_manager.semaphore:
                await self._client_loop(client_ip, reader, writer)
        except Exception as exc:
            logger.exception("Unhandled error for client %s: %s", client_ip, exc)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

    async def _client_loop(
        self,
        client_ip: str,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        while not self._stopping:
            try:
                req = await read_and_parse_request(
                    reader,
                    self.request_validator,
                    timeout=self.settings.connection_timeout,
                )
            except (RequestParseError, RequestSecurityError) as exc:
                wire = build_error_response(
                    exc.status_code,
                    exc.message,
                    cache_status="BLOCKED" if exc.status_code == 403 else "ERROR",
                    keep_alive=False,
                )
                await safe_write_response(writer, wire)
                event_type = getattr(exc, "event_type", "MALFORMED_REQUEST")
                sec_event = self.security_logger.create_event(
                    client_ip=client_ip,
                    hostname="-",
                    method="-",
                    event_type=event_type,
                    reason=exc.message,
                )
                self.db.log_request(
                    RequestLog(
                        timestamp=utc_now_iso(),
                        client_ip=client_ip,
                        method="INVALID",
                        hostname="-",
                        path="-",
                        status_code=exc.status_code,
                        response_time_ms=0.0,
                        bytes_received=0,
                        bytes_sent=len(wire),
                        cache_status="ERROR",
                        is_blocked=False,
                    ),
                    security_event=sec_event,
                )
                break
            except (ConnectionError, OSError):
                break

            if req is None:
                break

            rl = self.rate_limiter.allow_request(client_ip)
            if not rl.allowed:
                wire = build_error_response(
                    429,
                    f"Rate limit exceeded for {client_ip}. Retry after {rl.retry_after_seconds}s.",
                    cache_status="RATE_LIMITED",
                    keep_alive=False,
                    extra_headers={"Retry-After": str(rl.retry_after_seconds)},
                )
                await safe_write_response(writer, wire)
                sec_event = self.security_logger.create_event(
                    client_ip=client_ip,
                    hostname=req.hostname,
                    method=req.method,
                    event_type="RATE_LIMIT_EXCEEDED",
                    reason=f"Exceeded {self.rate_limiter.requests_per_minute} req/min policy",
                )
                self.db.log_request(
                    RequestLog(
                        timestamp=utc_now_iso(),
                        client_ip=client_ip,
                        method=req.method,
                        hostname=req.hostname,
                        path=req.path,
                        status_code=429,
                        response_time_ms=0.0,
                        bytes_received=0,
                        bytes_sent=len(wire),
                        cache_status="RATE_LIMITED",
                        is_blocked=True,
                    ),
                    security_event=sec_event,
                )
                break

            if req.method == "CONNECT":
                await self.https_handler.handle_connect(req, client_ip, reader, writer)
                break  # Tunnel takes over socket until close

            keep_alive = await self.http_handler.handle(req, client_ip, writer)
            if not keep_alive:
                break
