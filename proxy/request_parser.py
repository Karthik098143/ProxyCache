"""HTTP/1.1 forward proxy request parser."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlsplit

from security.request_validator import RequestSecurityError, RequestValidator


@dataclass(slots=True)
class ParsedRequest:
    method: str
    raw_target: str
    version: str
    scheme: str
    hostname: str
    port: int
    path: str
    full_url: str
    raw_headers: list[tuple[str, str]]
    headers: dict[str, str]
    body: bytes
    keep_alive: bool


class RequestParseError(Exception):
    """Raised on malformed HTTP request line or headers."""

    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message


def _parse_host_port(authority: str, default_port: int) -> tuple[str, int]:
    """Extract and strictly validate hostname and port from host[:port] or [ipv6]:port."""
    clean = authority.strip()
    if not clean:
        raise RequestParseError(400, "Empty host authority")
    if "@" in clean:
        raise RequestParseError(400, "Userinfo in host authority is not allowed")
    if clean.startswith("["):
        end_bracket = clean.find("]")
        if end_bracket == -1:
            raise RequestParseError(400, "Malformed IPv6 host authority")
        host = clean[1:end_bracket]
        if not host:
            raise RequestParseError(400, "Empty IPv6 host authority")
        rest = clean[end_bracket + 1 :]
        if rest:
            if not rest.startswith(":"):
                raise RequestParseError(400, "Malformed IPv6 host authority")
            port_str = rest[1:]
            if not (port_str.isascii() and port_str.isdigit()):
                raise RequestParseError(400, "Invalid destination port")
            port = int(port_str)
            if not (1 <= port <= 65535):
                raise RequestParseError(400, "Destination port out of range")
            return host.lower(), port
        return host.lower(), default_port

    if "[" in clean or "]" in clean:
        raise RequestParseError(400, "Malformed host authority")

    if ":" in clean:
        host_part, port_str = clean.rsplit(":", 1)
        if not host_part or ":" in host_part:
            raise RequestParseError(400, "Malformed host authority")
        if not (port_str.isascii() and port_str.isdigit()):
            raise RequestParseError(400, "Invalid destination port")
        port = int(port_str)
        if not (1 <= port <= 65535):
            raise RequestParseError(400, "Destination port out of range")
        return host_part.lower(), port

    return clean.lower(), default_port


async def _read_chunked_body(
    reader: asyncio.StreamReader,
    max_body_size: int,
    timeout: float,
) -> bytes:
    chunks = bytearray()
    while True:
        line = await asyncio.wait_for(reader.readline(), timeout=timeout)
        if not line:
            raise RequestParseError(400, "Unexpected EOF in chunked request body")
        if len(line) > 4096:
            raise RequestParseError(400, "Chunk size header line too long")
        size_part = line.split(b";", 1)[0].strip()
        if not size_part or not all(c in b"0123456789abcdefABCDEF" for c in size_part):
            raise RequestParseError(400, "Invalid chunk size in request body")
        chunk_size = int(size_part, 16)

        if chunk_size == 0:
            # Consume trailing headers with safety limits
            trailer_bytes = 0
            trailer_lines = 0
            while True:
                trailer = await asyncio.wait_for(reader.readline(), timeout=timeout)
                if trailer in (b"\r\n", b"\n", b""):
                    break
                trailer_lines += 1
                trailer_bytes += len(trailer)
                if trailer_lines > 128 or trailer_bytes > 65536:
                    raise RequestParseError(431, "Chunked trailer headers exceed limit")
            break

        if len(chunks) + chunk_size > max_body_size:
            raise RequestParseError(413, "Chunked request body exceeds maximum size")

        try:
            data = await asyncio.wait_for(reader.readexactly(chunk_size), timeout=timeout)
        except asyncio.IncompleteReadError as exc:
            raise RequestParseError(400, "Unexpected EOF in chunked payload") from exc
        chunks.extend(data)
        crlf = await asyncio.wait_for(reader.readline(), timeout=timeout)
        if crlf not in (b"\r\n", b"\n"):
            raise RequestParseError(400, "Missing CRLF after chunk payload")

    return bytes(chunks)


async def read_and_parse_request(
    reader: asyncio.StreamReader,
    validator: RequestValidator,
    timeout: float = 15.0,
) -> Optional[ParsedRequest]:
    """Read and validate one HTTP/1.1 request from stream. Returns None on clean EOF."""
    try:
        request_line_bytes = await asyncio.wait_for(
            reader.readline(), timeout=timeout
        )
    except asyncio.TimeoutError:
        raise RequestParseError(408, "Request timeout waiting for request line")

    if not request_line_bytes:
        return None  # Clean client disconnect

    if len(request_line_bytes) > 8192:
        raise RequestParseError(414, "Request-Line too long")

    try:
        request_line = request_line_bytes.decode("latin-1").rstrip("\r\n")
    except UnicodeDecodeError as exc:
        raise RequestParseError(400, "Invalid encoding in request line") from exc

    if not request_line:
        return None

    parts = request_line.split(" ")
    if len(parts) != 3:
        raise RequestParseError(400, "Malformed HTTP request line")

    method, target, version = parts[0].upper(), parts[1], parts[2].upper()
    if version not in {"HTTP/1.1", "HTTP/1.0"}:
        raise RequestParseError(505, f"Unsupported HTTP version: {version}")

    validator.validate_method(method)

    # Read headers up to max_header_size
    raw_headers: list[tuple[str, str]] = []
    headers_dict: dict[str, str] = {}
    total_header_bytes = len(request_line_bytes)

    while True:
        try:
            line_bytes = await asyncio.wait_for(reader.readline(), timeout=timeout)
        except asyncio.TimeoutError as exc:
            raise RequestParseError(408, "Request header timeout") from exc

        total_header_bytes += len(line_bytes)
        if total_header_bytes > validator.max_header_size:
            raise RequestParseError(431, "Request header fields too large")

        if not line_bytes:
            raise RequestParseError(400, "Unexpected EOF while reading headers")

        if line_bytes in (b"\r\n", b"\n"):
            break

        line = line_bytes.decode("latin-1").rstrip("\r\n")
        if ":" not in line:
            raise RequestParseError(400, "Malformed HTTP header line")

        name, value = line.split(":", 1)
        name = name.strip()
        value = value.strip()
        if not name or any(ch.isspace() for ch in name):
            raise RequestParseError(400, "Invalid HTTP header name")

        raw_headers.append((name, value))
        if name.lower() in {k.lower() for k in headers_dict}:
            existing_key = next(k for k in headers_dict if k.lower() == name.lower())
            headers_dict[existing_key] = f"{headers_dict[existing_key]}, {value}"
        else:
            headers_dict[name] = value

    # Resolve target hostname, port, path, scheme
    if method == "CONNECT":
        hostname, port = _parse_host_port(target, 443)
        scheme = "https"
        path = target
        full_url = f"https://{hostname}:{port}"
    elif target.startswith("http://") or target.startswith("https://"):
        parsed = urlsplit(target)
        scheme = parsed.scheme.lower()
        default_port = 443 if scheme == "https" else 80
        if parsed.username is not None or parsed.password is not None:
            raise RequestParseError(400, "Userinfo in request URI is not allowed")
        if not parsed.netloc:
            raise RequestParseError(400, "Missing host in absolute URI")
        hostname, port = _parse_host_port(parsed.netloc, default_port)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        port_suffix = "" if port == default_port else f":{port}"
        full_url = f"{scheme}://{hostname}{port_suffix}{path}"
    else:
        # Origin-form fallback using Host header
        host_val = next((v for k, v in raw_headers if k.lower() == "host"), None)
        if not host_val:
            raise RequestParseError(400, "Missing Host header")
        hostname, port = _parse_host_port(host_val, 80)
        scheme = "http"
        path = target if target.startswith("/") else f"/{target}"
        port_suffix = "" if port == 80 else f":{port}"
        full_url = f"http://{hostname}{port_suffix}{path}"

    # Security validation on headers & smuggling checks
    content_length = validator.validate_headers(
        method=method,
        target_host=hostname,
        raw_headers=raw_headers,
    )

    # Read request body
    te_val = next((v.lower() for k, v in raw_headers if k.lower() == "transfer-encoding"), "")
    if "chunked" in te_val:
        body = await _read_chunked_body(reader, validator.max_body_size, timeout)
    elif content_length > 0:
        try:
            body = await asyncio.wait_for(
                reader.readexactly(content_length), timeout=timeout
            )
        except asyncio.IncompleteReadError as exc:
            raise RequestParseError(400, "Incomplete request body") from exc
        except asyncio.TimeoutError as exc:
            raise RequestParseError(408, "Timeout reading request body") from exc
    else:
        body = b""

    # Connection persistence determination across all Connection / Proxy-Connection headers
    proxy_conn = next(
        (v.lower() for k, v in headers_dict.items() if k.lower() == "proxy-connection"), ""
    )
    conn_hdr = next((v.lower() for k, v in headers_dict.items() if k.lower() == "connection"), "")
    proxy_tokens = {tok.strip() for tok in proxy_conn.split(",") if tok.strip()}
    conn_tokens = {tok.strip() for tok in conn_hdr.split(",") if tok.strip()}
    all_conn_tokens = proxy_tokens | conn_tokens
    if version == "HTTP/1.1":
        keep_alive = "close" not in all_conn_tokens
    else:
        keep_alive = "keep-alive" in all_conn_tokens and "close" not in all_conn_tokens

    return ParsedRequest(
        method=method,
        raw_target=target,
        version=version,
        scheme=scheme,
        hostname=hostname,
        port=port,
        path=path,
        full_url=full_url,
        raw_headers=raw_headers,
        headers=headers_dict,
        body=body,
        keep_alive=keep_alive,
    )
