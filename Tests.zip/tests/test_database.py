"""Tests for SQLite database schema, persistence across restarts, and cache persistence."""

from __future__ import annotations

from pathlib import Path

from cache.cache_manager import CacheManager
from database.db_manager import DatabaseManager


def test_database_and_cache_persistence_across_restarts(tmp_path: Path) -> None:
    db_file = tmp_path / "persist.db"
    cache_dir = tmp_path / "cache"

    # Session 1: initialize, add domain rule, store cache object
    db1 = DatabaseManager(db_file)
    db1.initialize(seed_defaults=True)
    db1.add_blocked_domain("persist-block.test", reason="Persistence check", category="custom")
    cm1 = CacheManager(db=db1, cache_dir=cache_dir)
    entry_id = cm1.store(
        method="GET",
        hostname="persist.example.test",
        url="http://persist.example.test/style.css",
        status_code=200,
        request_headers={"Host": "persist.example.test"},
        response_headers={"Content-Type": "text/css", "Cache-Control": "max-age=600"},
        body=b"h1 { font-size: 2rem; }",
    )
    assert entry_id is not None

    # Session 2: fresh DatabaseManager & CacheManager simulating app restart
    db2 = DatabaseManager(db_file)
    db2.initialize(seed_defaults=True)
    blocked_names = {r["domain"] for r in db2.list_blocked_domains()}
    assert "persist-block.test" in blocked_names
    assert "malware.example.com" in blocked_names

    cm2 = CacheManager(db=db2, cache_dir=cache_dir)
    lookup = cm2.lookup("GET", "http://persist.example.test/style.css", {"Host": "persist.example.test"})
    assert lookup.status == "HIT"
    assert lookup.body == b"h1 { font-size: 2rem; }"
