"""Migration 003: remove auto-seeded example.com allowlist entry so users can block example.com cleanly."""

from __future__ import annotations

import sqlite3


VERSION = 3
NAME = "remove_default_example_com_allowlist"


def upgrade(conn: sqlite3.Connection) -> None:
    """Remove only the auto-seeded default example.com allowlist entry if untouched."""
    conn.execute(
        """
        DELETE FROM allowed_domains
        WHERE domain = 'example.com'
          AND reason = 'RFC 2606 reserved documentation domain (trusted default)'
        """
    )
