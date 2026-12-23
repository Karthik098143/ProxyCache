"""LRU cache eviction policy for bounded storage size."""

from __future__ import annotations

import logging

from cache.cache_storage import CacheStorage
from database.db_manager import DatabaseManager


logger = logging.getLogger("proxycache.cache")


class LRUEvictor:
    """Evicts least-recently-used cached objects when total size exceeds max_size_bytes."""

    def __init__(
        self,
        db: DatabaseManager,
        storage: CacheStorage,
        max_size_bytes: int,
    ) -> None:
        self.db = db
        self.storage = storage
        self.max_size_bytes = max_size_bytes

    def update_limit(self, max_size_bytes: int) -> None:
        self.max_size_bytes = max(1024, int(max_size_bytes))

    def ensure_capacity(self, incoming_bytes: int, exclude_key: str | None = None) -> int:
        """Evict LRU entries until (current_bytes + incoming_bytes) <= max_size_bytes.

        Returns the number of evicted entries.
        """
        if incoming_bytes > self.max_size_bytes:
            return 0

        current_total = self.db.get_total_cache_bytes()
        if current_total + incoming_bytes <= self.max_size_bytes:
            return 0

        evicted = 0
        candidates = self.db.get_lru_candidates()
        for row in candidates:
            if current_total + incoming_bytes <= self.max_size_bytes:
                break
            key = str(row["cache_key"])
            if exclude_key and key == exclude_key:
                continue
            size = int(row["content_length"])
            cache_file = self.db.delete_cache_entry(key)
            if cache_file:
                self.storage.delete_file(cache_file, cache_key=key)
            current_total = max(0, current_total - size)
            evicted += 1
            logger.debug("LRU evicted cache_key=%s freed=%d bytes", key, size)

        if evicted > 0:
            self.db.increment_setting_counter("cache_evictions_total", evicted)

        return evicted
