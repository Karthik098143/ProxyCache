"""HTTP/1.1 origin response reader and proxy response builder."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Mapping


HTTP_REASON_PHRASES = {
    200: "OK",
    201: "Created",
    204: "No Content",
    301: "Moved Permanently",
    302: "Found",
    304: "Not Modified",
    400: "Bad Request",
    403: "Forbidden",
    404: "Not Found",
    405: "Method Not Allowed",
    408: "Request Timeout",
    413: "Payload Too Large",
    414: "URI Too Long",
    429: "Too Many Requests",
    431: "Request Header Fields Too Large",
    500: "Internal Server Error",
    502: "Bad Gateway",
    504: "Gateway Timeout",
    505: "HTTP Version Not Supported",
}

HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
    }
)


@dataclass(slots=True)
class OriginResponse:
    version: str
    status_code: int
    reason: str
    raw_headers: list[tuple[str, str]]
    headers_dict: dict[str, str]
    body: bytes
    raw_byte_count: int


class ResponseReadError(Exception):
    """Raised when an upstream origin server returns malformed or timed-out data."""


async def _read_chunked_response(
    reader: asyncio.StreamReader,
    timeout: float,
    max_bytes: int = 100 * 1024 * 1024,
) -> tuple[bytes, int]:
    body = bytearray()
    raw_count = 0
    while True:
        line = await asyncio.wait_for(reader.readline(), timeout=timeout)
        if not line:
            raise ResponseReadError("Unexpected EOF in chunked origin response")
        raw_count += len(line)
        if len(line) > 4096:
            raise ResponseReadError("Chunk size header line too long from origin")
        size_token = line.split(b";", 1)[0].strip()
        if not size_token or not all(c in b"0123456789abcdefABCDEF" for c in size_token):
            raise ResponseReadError("Invalid chunk length from origin")
        chunk_len = int(size_token, 16)

        if chunk_len == 0:
            trailer_bytes = 0
            trailer_lines = 0
            while True:
                trailer = await asyncio.wait_for(reader.readline(), timeout=timeout)
                raw_count += len(trailer)
                if trailer in (b"\r\n", b"\n", b""):
                    break
                trailer_lines += 1
                trailer_bytes += len(trailer)
                if trailer_lines > 128 or trailer_bytes > 65536:
                    raise ResponseReadError("Origin chunked trailer headers exceed limit")
            break

        if len(body) + chunk_len > max_bytes:
            raise ResponseReadError("Origin response exceeds maximum size")

        try:
            chunk = await asyncio.wait_for(reader.readexactly(chunk_len), timeout=timeout)
        except asyncio.IncompleteReadError as exc:
            raise ResponseReadError("Origin closed connection inside chunked payload") from exc
        raw_count += len(chunk)
        body.extend(chunk)
        crlf = await asyncio.wait_for(reader.readline(), timeout=timeout)
        raw_count += len(crlf)
        if crlf not in (b"\r\n", b"\n"):
            raise ResponseReadError("Malformed chunk terminator from origin")

    return bytes(body), raw_count


async def safe_write_response(writer: asyncio.StreamWriter, data: bytes) -> bool:
    """Write response bytes to client stream, returning False on abrupt client disconnect."""
    try:
        writer.write(data)
        await writer.drain()
        return True
    except (ConnectionError, OSError):
        return False


def _sanitize_header_text(text: str) -> str:
    """Strip CR, LF, and NUL bytes to prevent HTTP response splitting."""
    return text.replace("\r", "").replace("\n", "").replace("\x00", "")


async def read_origin_response(
    reader: asyncio.StreamReader,
    request_method: str,
    timeout: float = 15.0,
    max_bytes: int = 50 * 1024 * 1024,
) -> OriginResponse:
    """Read and parse a complete HTTP response from an origin server."""
    status_line_bytes = await asyncio.wait_for(reader.readline(), timeout=timeout)
    if not status_line_bytes:
        raise ResponseReadError("Origin closed connection before sending status line")

    raw_bytes = len(status_line_bytes)
    if raw_bytes > 16384:
        raise ResponseReadError("Origin status line exceeds maximum length")
    status_line = status_line_bytes.decode("latin-1").rstrip("\r\n")
    parts = status_line.split(" ", 2)
    if len(parts) < 2 or not (parts[1].isascii() and parts[1].isdigit()):
        raise ResponseReadError(f"Malformed origin status line: {status_line!r}")

    version = parts[0]
    status_code = int(parts[1])
    if not (100 <= status_code <= 599):
        raise ResponseReadError(f"Origin status code out of range: {status_code}")
    reason = parts[2] if len(parts) > 2 else HTTP_REASON_PHRASES.get(status_code, "OK")

    raw_headers: list[tuple[str, str]] = []
    headers_dict: dict[str, str] = {}
    header_bytes = 0
    while True:
        line_bytes = await asyncio.wait_for(reader.readline(), timeout=timeout)
        if not line_bytes:
            raise ResponseReadError("Unexpected EOF reading origin headers")
        raw_bytes += len(line_bytes)
        header_bytes += len(line_bytes)
        if header_bytes > 65536 or len(raw_headers) >= 256:
            raise ResponseReadError("Origin headers exceed safety limits")
        if line_bytes in (b"\r\n", b"\n"):
            break
        line = line_bytes.decode("latin-1").rstrip("\r\n")
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        name = name.strip()
        value = value.strip()
        raw_headers.append((name, value))
        existing = next((k for k in headers_dict if k.lower() == name.lower()), None)
        if existing:
            headers_dict[existing] = f"{headers_dict[existing]}, {value}"
        else:
            headers_dict[name] = value

    # Responses with no body per RFC 9112
    no_body = (
        request_method.upper() == "HEAD"
        or (100 <= status_code < 200)
        or status_code in {204, 304}
    )

    body = b""
    if not no_body:
        te_values = [v.lower() for k, v in raw_headers if k.lower() == "transfer-encoding"]
        cl_values = [v.strip() for k, v in raw_headers if k.lower() == "content-length"]
        has_chunked = any("chunked" in v for v in te_values)

        if has_chunked and cl_values:
            raise ResponseReadError(
                "Ambiguous origin response: both Transfer-Encoding and Content-Length present"
            )
        if len(set(cl_values)) > 1:
            raise ResponseReadError("Conflicting Content-Length headers from origin")

        if has_chunked:
            body, body_raw = await _read_chunked_response(reader, timeout, max_bytes=max_bytes)
            raw_bytes += body_raw
        elif cl_values:
            cl_str = cl_values[0]
            if not (cl_str.isascii() and cl_str.isdigit()):
                raise ResponseReadError("Invalid Content-Length header from origin")
            cl = int(cl_str)
            if cl > max_bytes:
                raise ResponseReadError("Origin response exceeds maximum size")
            try:
                body = await asyncio.wait_for(reader.readexactly(cl), timeout=timeout)
            except asyncio.IncompleteReadError as exc:
                raise ResponseReadError("Origin closed connection before Content-Length complete") from exc
            raw_bytes += len(body)
        else:
            # Read until EOF (origin sends Connection: close)
            chunks = bytearray()
            while True:
                chunk = await asyncio.wait_for(reader.read(65536), timeout=timeout)
                if not chunk:
                    break
                if len(chunks) + len(chunk) > max_bytes:
                    raise ResponseReadError("Origin response exceeds maximum size")
                chunks.extend(chunk)
            body = bytes(chunks)
            raw_bytes += len(body)

    return OriginResponse(
        version=version,
        status_code=status_code,
        reason=reason,
        raw_headers=raw_headers,
        headers_dict=headers_dict,
        body=body,
        raw_byte_count=raw_bytes,
    )


def build_http_response(
    *,
    status_code: int,
    headers: Mapping[str, str],
    body: bytes,
    reason: str | None = None,
    keep_alive: bool = True,
    cache_status: str = "MISS",
    head_only: bool = False,
    extra_headers: Mapping[str, str] | None = None,
) -> bytes:
    """Serialize a clean HTTP/1.1 response for the proxy client."""
    phrase = _sanitize_header_text(reason or HTTP_REASON_PHRASES.get(status_code, "OK"))
    lines = [f"HTTP/1.1 {status_code} {phrase}"]

    dynamic_hop: set[str] = set()
    for name, value in headers.items():
        if name.lower() == "connection":
            for tok in value.split(","):
                tok = tok.strip().lower()
                if tok:
                    dynamic_hop.add(tok)

    seen_cl = False
    extra_lower = {k.lower() for k in extra_headers} if extra_headers else set()
    for name, value in headers.items():
        lower = name.lower()
        if (
            lower in HOP_BY_HOP_HEADERS
            or lower in dynamic_hop
            or lower in {"via", "x-cache"}
            or lower in extra_lower
        ):
            continue
        clean_name = _sanitize_header_text(name)
        clean_val = _sanitize_header_text(value)
        if not clean_name:
            continue
        if lower == "content-length":
            seen_cl = True
            if head_only:
                lines.append(f"Content-Length: {clean_val}")
            continue
        lines.append(f"{clean_name}: {clean_val}")

    if not head_only:
        lines.append(f"Content-Length: {len(body)}")
    elif not seen_cl and status_code not in {204, 304}:
        lines.append(f"Content-Length: {len(body)}")

    if extra_headers:
        for ek, ev in extra_headers.items():
            clean_ek = _sanitize_header_text(ek)
            if clean_ek:
                lines.append(f"{clean_ek}: {_sanitize_header_text(ev)}")

    lines.append("Via: 1.1 ProxyCache")
    lines.append(f"X-Cache: {_sanitize_header_text(cache_status)}")
    lines.append(f"Connection: {'keep-alive' if keep_alive else 'close'}")

    header_bytes = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
    if head_only:
        return header_bytes
    return header_bytes + body


def build_error_response(
    status_code: int,
    message: str,
    *,
    cache_status: str = "ERROR",
    keep_alive: bool = False,
    extra_headers: Mapping[str, str] | None = None,
) -> bytes:
    """Build a clean plain-text HTTP error response."""
    phrase = HTTP_REASON_PHRASES.get(status_code, "Error")
    body = f"ProxyCache {status_code} {phrase}\n{message}\n".encode("utf-8")
    return build_http_response(
        status_code=status_code,
        headers={"Content-Type": "text/plain; charset=utf-8"},
        body=body,
        reason=phrase,
        keep_alive=keep_alive,
        cache_status=cache_status,
        extra_headers=extra_headers,
    )
