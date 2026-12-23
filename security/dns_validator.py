"""DNS resolution and IP security validator (SSRF & DNS rebinding protection)."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from dataclasses import dataclass
from typing import Callable, Iterable, Sequence


@dataclass(frozen=True, slots=True)
class ValidatedEndpoint:
    """A validated upstream socket target bound to a checked IP address."""

    hostname: str
    port: int
    ip_address: str
    family: int
    sockaddr: tuple


class DNSValidationError(Exception):
    """Raised when destination host, port, or resolved IP violates security policy."""

    def __init__(self, reason: str, event_type: str = "DNS_IP_BLOCKED") -> None:
        super().__init__(reason)
        self.reason = reason
        self.event_type = event_type


LOCALHOST_NAMES = frozenset({"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"})


def _unwrap_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Unwrap IPv4-mapped IPv6 addresses (e.g., ::ffff:127.0.0.1) so they cannot bypass IPv4 checks."""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return ip_obj.ipv4_mapped
    return ip_obj


class DNSValidator:
    """Validates destination ports, hostnames, and resolved IP addresses.

    Mitigates DNS rebinding by returning the exact validated IP sockaddr so the
    proxy connects to the checked IP rather than performing a second DNS lookup.
    """

    def __init__(
        self,
        *,
        allow_private_ips: bool = False,
        allow_localhost: bool = False,
        allowed_ports: Iterable[int] = (80, 443, 8080, 8443),
        resolver: Callable[[str, int], Sequence[tuple]] | None = None,
    ) -> None:
        self.allow_private_ips = allow_private_ips
        self.allow_localhost = allow_localhost
        self.allowed_ports = frozenset(int(p) for p in allowed_ports)
        self._custom_resolver = resolver

    def validate_port(self, port: int) -> None:
        if not (1 <= port <= 65535):
            raise DNSValidationError(f"Port {port} out of valid range", event_type="PORT_BLOCKED")
        if self.allowed_ports and port not in self.allowed_ports:
            raise DNSValidationError(
                f"Destination port {port} is not permitted by policy",
                event_type="PORT_BLOCKED",
            )

    def validate_ip(self, ip_str: str) -> None:
        try:
            raw_ip = ipaddress.ip_address(ip_str.split("%")[0])
        except ValueError as exc:
            raise DNSValidationError(f"Invalid IP address '{ip_str}'", event_type="INVALID_IP") from exc

        ip_obj = _unwrap_ip(raw_ip)

        if ip_obj.is_unspecified:
            raise DNSValidationError(
                f"Unspecified IP address '{ip_obj}' is blocked",
                event_type="PRIVATE_IP_BLOCKED",
            )
        if ip_obj.is_multicast:
            raise DNSValidationError(
                f"Multicast IP address '{ip_obj}' is blocked",
                event_type="PRIVATE_IP_BLOCKED",
            )
        if ip_obj.is_loopback and not self.allow_localhost:
            raise DNSValidationError(
                f"Loopback IP address '{ip_obj}' is blocked",
                event_type="LOCALHOST_BLOCKED",
            )
        if ip_obj.is_link_local and not self.allow_private_ips:
            raise DNSValidationError(
                f"Link-local IP address '{ip_obj}' is blocked",
                event_type="LINK_LOCAL_BLOCKED",
            )
        if (ip_obj.is_private or ip_obj.is_reserved) and not ip_obj.is_loopback and not self.allow_private_ips:
            raise DNSValidationError(
                f"Private/reserved IP address '{ip_obj}' is blocked",
                event_type="PRIVATE_IP_BLOCKED",
            )

    async def resolve_and_validate(self, hostname: str, port: int) -> ValidatedEndpoint:
        """Validate hostname & port, resolve DNS asynchronously, validate all IPs, and return pinned endpoint."""
        clean_host = hostname.strip().lower().rstrip(".")
        if clean_host.startswith("[") and clean_host.endswith("]"):
            clean_host = clean_host[1:-1]

        if not clean_host:
            raise DNSValidationError("Empty destination hostname", event_type="INVALID_HOST")

        self.validate_port(port)

        if (clean_host in LOCALHOST_NAMES or clean_host.endswith(".localhost")) and not self.allow_localhost:
            raise DNSValidationError(
                f"Localhost destination '{clean_host}' is blocked",
                event_type="LOCALHOST_BLOCKED",
            )

        # Direct IP literal check
        try:
            ip_obj = ipaddress.ip_address(clean_host)
            self.validate_ip(str(ip_obj))
            family = socket.AF_INET6 if ip_obj.version == 6 else socket.AF_INET
            sockaddr = (str(ip_obj), port, 0, 0) if family == socket.AF_INET6 else (str(ip_obj), port)
            return ValidatedEndpoint(
                hostname=clean_host,
                port=port,
                ip_address=str(ip_obj),
                family=family,
                sockaddr=sockaddr,
            )
        except ValueError:
            pass

        # Resolve DNS without blocking event loop
        loop = asyncio.get_running_loop()
        try:
            if self._custom_resolver is not None:
                addrinfo = await loop.run_in_executor(None, self._custom_resolver, clean_host, port)
            else:
                addrinfo = await loop.getaddrinfo(
                    clean_host,
                    port,
                    family=socket.AF_UNSPEC,
                    type=socket.SOCK_STREAM,
                )
        except socket.gaierror as exc:
            raise DNSValidationError(
                f"DNS resolution failed for '{clean_host}': {exc}",
                event_type="DNS_RESOLUTION_FAILED",
            ) from exc

        if not addrinfo:
            raise DNSValidationError(
                f"DNS returned no records for '{clean_host}'",
                event_type="DNS_RESOLUTION_FAILED",
            )

        # Validate ALL returned addresses to defeat DNS rebinding with mixed records
        validated: list[ValidatedEndpoint] = []
        for entry in addrinfo:
            family, _socktype, _proto, _canonname, sockaddr = entry
            ip_str = str(sockaddr[0])
            self.validate_ip(ip_str)
            validated.append(
                ValidatedEndpoint(
                    hostname=clean_host,
                    port=port,
                    ip_address=ip_str,
                    family=family,
                    sockaddr=sockaddr,
                )
            )

        return validated[0]
