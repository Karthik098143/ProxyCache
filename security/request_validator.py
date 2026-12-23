"""Client network and HTTP request security validation."""

from __future__ import annotations

import ipaddress
import re
from typing import Iterable


SUPPORTED_HTTP_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "CONNECT"})
VALID_HOST_RE = re.compile(r"^[a-zA-Z0-9._\-\[\]:]+$")


class RequestSecurityError(Exception):
    """Raised when a client connection or HTTP request violates security rules."""

    def __init__(self, status_code: int, message: str, event_type: str = "MALFORMED_REQUEST") -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message
        self.event_type = event_type


class RequestValidator:
    """Validates client IP networks, HTTP framing headers, and smuggling indicators."""

    def __init__(
        self,
        *,
        allowed_client_networks: Iterable[str] = ("127.0.0.0/8", "::1/128"),
        max_header_size: int = 65536,
        max_body_size: int = 10 * 1024 * 1024,
    ) -> None:
        self.allowed_networks = [
            ipaddress.ip_network(net, strict=False) for net in allowed_client_networks
        ]
        self.max_header_size = max_header_size
        self.max_body_size = max_body_size

    def is_client_allowed(self, client_ip: str) -> bool:
        if not self.allowed_networks:
            return True
        try:
            addr = ipaddress.ip_address(client_ip.split("%")[0])
        except ValueError:
            return False
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        return any(addr in net for net in self.allowed_networks)

    def validate_method(self, method: str) -> None:
        if method.upper() not in SUPPORTED_HTTP_METHODS:
            raise RequestSecurityError(
                405, f"Unsupported HTTP method: {method}", event_type="UNSUPPORTED_METHOD"
            )

    def validate_headers(
        self,
        *,
        method: str,
        target_host: str,
        raw_headers: list[tuple[str, str]],
    ) -> int:
        """Validate header integrity against request smuggling and header injection.

        Returns parsed Content-Length (0 if absent).
        """
        host_headers: list[str] = []
        content_lengths: list[str] = []
        has_transfer_encoding = False

        for name, value in raw_headers:
            if "\r" in name or "\n" in name or "\x00" in name:
                raise RequestSecurityError(400, "Invalid control character in header name")
            if "\r" in value or "\n" in value or "\x00" in value:
                raise RequestSecurityError(400, "Invalid control character in header value")
            lower_name = name.lower()
            if lower_name == "host":
                host_headers.append(value.strip())
            elif lower_name == "content-length":
                content_lengths.append(value.strip())
            elif lower_name == "transfer-encoding":
                has_transfer_encoding = True

        if len(host_headers) > 1:
            raise RequestSecurityError(
                400, "Multiple Host headers are not permitted", event_type="HOST_HEADER_SMUGGLING"
            )

        if host_headers and target_host:
            raw_h = host_headers[0].strip().lower()
            if raw_h.startswith("["):
                end_br = raw_h.find("]")
                header_host = raw_h[1:end_br] if end_br != -1 else raw_h
            else:
                header_host = raw_h.split(":")[0]
            clean_target = target_host.lower()
            if clean_target.startswith("[") and clean_target.endswith("]"):
                clean_target = clean_target[1:-1]
            if header_host != clean_target:
                raise RequestSecurityError(
                    400,
                    f"Host header '{header_host}' does not match request URI host '{clean_target}'",
                    event_type="HOST_HEADER_MISMATCH",
                )

        if target_host and not VALID_HOST_RE.match(target_host):
            raise RequestSecurityError(
                400, f"Invalid destination hostname '{target_host}'", event_type="INVALID_HOST"
            )

        if has_transfer_encoding and content_lengths:
            raise RequestSecurityError(
                400,
                "Conflicting Transfer-Encoding and Content-Length headers (request smuggling rejected)",
                event_type="REQUEST_SMUGGLING_ATTEMPT",
            )

        content_length = 0
        if content_lengths:
            if len(set(content_lengths)) > 1:
                raise RequestSecurityError(
                    400,
                    "Conflicting Content-Length headers rejected",
                    event_type="REQUEST_SMUGGLING_ATTEMPT",
                )
            raw_cl = content_lengths[0]
            if not (raw_cl.isascii() and raw_cl.isdigit()):
                raise RequestSecurityError(400, "Invalid Content-Length header value")
            content_length = int(raw_cl)
            if content_length > self.max_body_size:
                raise RequestSecurityError(
                    413,
                    f"Request body exceeds limit of {self.max_body_size} bytes",
                    event_type="PAYLOAD_TOO_LARGE",
                )

        if method.upper() == "CONNECT" and content_length > 0:
            raise RequestSecurityError(400, "CONNECT request must not include a body")

        return content_length
