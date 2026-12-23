"""Local async mock HTTP and echo-tunnel origin servers for automated tests."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Callable, Optional


@dataclass
class MockHTTPResponse:
    status_code: int = 200
    reason: str = "OK"
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    delay_seconds: float = 0.0


class LocalMockOriginServer:
    """Lightweight asyncio HTTP/1.1 origin server for deterministic testing."""

    def __init__(self) -> None:
        self._server: Optional[asyncio.AbstractServer] = None
        self.port: int = 0
        self.request_count: int = 0
        self.received_requests: list[dict] = []
        self.handler: Callable[[str, str, dict[str, str], bytes], MockHTTPResponse] = (
            self._default_handler
        )

    @staticmethod
    def _default_handler(
        method: str, path: str, headers: dict[str, str], body: bytes
    ) -> MockHTTPResponse:
        return MockHTTPResponse(
            status_code=200,
            headers={"Content-Type": "text/plain", "Cache-Control": "max-age=60"},
            body=f"{method} {path}".encode("utf-8"),
        )

    async def start(self) -> int:
        self._server = await asyncio.start_server(
            self._handle_client, host="127.0.0.1", port=0
        )
        self.port = int(self._server.sockets[0].getsockname()[1])
        return self.port

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            req_line = (await reader.readline()).decode("latin-1").strip()
            if not req_line:
                return
            parts = req_line.split(" ")
            method, path = parts[0].upper(), parts[1]
            headers: dict[str, str] = {}
            while True:
                line = await reader.readline()
                if not line or line in (b"\r\n", b"\n"):
                    break
                decoded = line.decode("latin-1").rstrip("\r\n")
                if ":" in decoded:
                    k, v = decoded.split(":", 1)
                    headers[k.strip()] = v.strip()

            cl = int(headers.get("Content-Length", "0"))
            body = await reader.readexactly(cl) if cl > 0 else b""

            self.request_count += 1
            self.received_requests.append(
                {"method": method, "path": path, "headers": headers, "body": body}
            )

            resp = self.handler(method, path, headers, body)
            if resp.delay_seconds > 0:
                await asyncio.sleep(resp.delay_seconds)

            lines = [f"HTTP/1.1 {resp.status_code} {resp.reason}"]
            has_cl = any(k.lower() == "content-length" for k in resp.headers)
            for k, v in resp.headers.items():
                lines.append(f"{k}: {v}")
            if not has_cl and resp.status_code not in {204, 304}:
                lines.append(f"Content-Length: {len(resp.body)}")
            lines.append("Connection: close")

            payload = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
            if method != "HEAD" and resp.status_code not in {204, 304}:
                payload += resp.body
            writer.write(payload)
            await writer.drain()
        except (OSError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass


class LocalEchoTunnelTarget:
    """Mock TCP server simulating an upstream TLS/HTTPS endpoint for CONNECT tunnel tests."""

    def __init__(self) -> None:
        self._server: Optional[asyncio.AbstractServer] = None
        self.port: int = 0
        self.received_chunks: list[bytes] = []

    async def start(self) -> int:
        self._server = await asyncio.start_server(
            self._handle, host="127.0.0.1", port=0
        )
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
                data = await reader.read(4096)
                if not data:
                    break
                self.received_chunks.append(data)
                writer.write(b"ECHO:" + data)
                await writer.drain()
        except OSError:
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass
