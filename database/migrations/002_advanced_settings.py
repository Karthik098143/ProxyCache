"""Migration 002: seed advanced rate-limiting and stale-while-revalidate settings."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone


VERSION = 2
NAME = "advanced_rate_limit_and_swr_settings"


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def upgrade(conn: sqlite3.Connection) -> None:
    """Insert advanced proxy settings idempotently."""
    now = _utc_now()
    advanced_defaults = {
        "enable_rate_limiting": "true",
        "rate_limit_rpm": "240",
        "rate_limit_burst": "60",
        "enable_stale_while_revalidate": "true",
    }
    for key, val in advanced_defaults.items():
        conn.execute(
            """
            INSERT OR IGNORE INTO proxy_settings (setting_key, setting_value, updated_at)
            VALUES (?, ?, ?)
            """,
            (key, val, now),
        )
