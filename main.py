"""Main entry point for the ProxyCache Forward HTTP/HTTPS Caching Proxy Server."""

from __future__ import annotations

import asyncio
import logging
import signal
import sys

from config.logging_config import setup_logging
from config.settings import load_settings
from database.db_manager import DatabaseManager
from proxy.server import AsyncProxyServer


async def _run_proxy() -> None:
    initial_settings = load_settings()
    db = DatabaseManager(initial_settings.db_path)
    db.initialize(seed_defaults=True)

    # Apply persisted dashboard settings over .env defaults at startup
    db_overrides = db.get_all_settings()
    settings = load_settings(db_overrides=db_overrides)
    setup_logging(settings.log_dir, settings.log_level)

    logger = logging.getLogger("proxycache.main")
    server = AsyncProxyServer(settings, db=db)

    stop_event = asyncio.Event()

    def _request_shutdown() -> None:
        logger.info("Shutdown signal received, stopping ProxyCache...")
        stop_event.set()

    loop = asyncio.get_running_loop()
    signals = [signal.SIGINT, signal.SIGTERM]
    if hasattr(signal, "SIGBREAK"):
        signals.append(signal.SIGBREAK)

    def _on_os_signal(*_args: object) -> None:
        try:
            loop.call_soon_threadsafe(stop_event.set)
        except RuntimeError:
            stop_event.set()

    for sig in signals:
        try:
            loop.add_signal_handler(sig, _request_shutdown)
        except NotImplementedError:
            # Windows ProactorEventLoop does not support add_signal_handler
            signal.signal(sig, _on_os_signal)

    await server.start()
    print(
        f"[ProxyCache] Server running on {settings.proxy_host}:{server.bound_port} "
        f"(Ctrl+C to stop)",
        flush=True,
    )

    try:
        await stop_event.wait()
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        await server.stop()


def main() -> int:
    try:
        asyncio.run(_run_proxy())
        return 0
    except KeyboardInterrupt:
        return 0
    except Exception as exc:
        print(f"[ProxyCache] Fatal startup error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
