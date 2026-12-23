"""Initial migration: seed safe default domain rules and proxy settings."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone


VERSION = 1
NAME = "initial_seed_defaults"


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def upgrade(conn: sqlite3.Connection) -> None:
    """Apply initial default data if tables are empty."""
    now = _utc_now()

    default_blocked = [
        ("malware.example.com", "Reserved test domain simulating malware host", "malware"),
        ("phishing.example.net", "Reserved test domain simulating phishing host", "phishing"),
        ("tracking.example.org", "Reserved test domain simulating ad tracker", "tracking"),
        ("ads.invalid", "RFC 2606 invalid TLD test rule", "advertising"),
    ]
    for domain, reason, category in default_blocked:
        conn.execute(
            """
            INSERT OR IGNORE INTO blocked_domains (domain, reason, category, created_at, enabled)
            VALUES (?, ?, ?, ?, 1)
            """,
            (domain, reason, category, now),
        )

    default_allowed = [
        ("trusted.example.org", "Reserved test domain for allowlist precedence testing",),
    ]
    for (domain, reason) in default_allowed:
        conn.execute(
            """
            INSERT OR IGNORE INTO allowed_domains (domain, reason, created_at, enabled)
            VALUES (?, ?, ?, 1)
            """,
            (domain, reason, now),
        )

    default_settings = {
        "proxy_host": "127.0.0.1",
        "proxy_port": "8080",
        "max_concurrent_connections": "200",
        "connection_timeout": "15.0",
        "tunnel_idle_timeout": "60.0",
        "max_cache_size_mb": "256",
        "default_cache_ttl": "300",
        "max_cache_object_size_mb": "25",
        "enable_domain_filtering": "true",
        "log_level": "INFO",
    }
    for key, val in default_settings.items():
        conn.execute(
            """
            INSERT OR IGNORE INTO proxy_settings (setting_key, setting_value, updated_at)
            VALUES (?, ?, ?)
            """,
            (key, val, now),
        )
