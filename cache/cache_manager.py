"""High-level HTTP cache manager coordinating storage, policy, validation, and LRU eviction."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import logging
import threading
from typing import Any, Mapping, Optional

from cache.cache_policy import (
    calculate_expires_at,
    is_request_cache_eligible,
    is_response_cacheable,
    parse_cache_control,
)
from cache.cache_storage import CacheStorage
from cache.cache_validator import CacheValidator
from cache.eviction import LRUEvictor
from database.db_manager import DatabaseManager, utc_now_iso
from database.models import CacheEntryRecord


logger = logging.getLogger("proxycache.cache")


@dataclass(slots=True)
class CacheLookupResult:
    status: str  # HIT | STALE_HIT | REVALIDATE | MISS | BYPASS
    cache_key: str
    entry_id: Optional[int] = None
    status_code: Optional[int] = None
    headers: Optional[dict[str, str]] = None
    body: Optional[bytes] = None
    conditional_headers: Optional[dict[str, str]] = None
    age_seconds: int = 0


def _get_ci(headers: Mapping[str, str], name: str) -> Optional[str]:
    target = name.lower()
    for k, v in headers.items():
        if k.lower() == target:
            return v
    return None


class CacheManager:
    """Coordinates HTTP caching lifecycle with SQLite metadata and disk payload storage."""

    def __init__(
        self,
        *,
        db: DatabaseManager,
        cache_dir: str | Any,
        max_cache_size_bytes: int = 256 * 1024 * 1024,
        max_object_size_bytes: int = 25 * 1024 * 1024,
        default_ttl_seconds: int = 300,
        enable_stale_while_revalidate: bool = True,
    ) -> None:
        self.db = db
        self.storage = CacheStorage(cache_dir)
        self.evictor = LRUEvictor(db, self.storage, max_cache_size_bytes)
        self.validator = CacheValidator(default_ttl_seconds)
        self.max_object_size_bytes = max_object_size_bytes
        self.default_ttl_seconds = default_ttl_seconds
        self.enable_stale_while_revalidate = bool(enable_stale_while_revalidate)
        self._lock = threading.RLock()

    @staticmethod
    def make_cache_key(method: str, url: str) -> str:
        raw = f"{method.upper()}:{url}".encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    def update_limits(
        self,
        *,
        max_cache_size_bytes: int,
        max_object_size_bytes: int,
        default_ttl_seconds: int,
        enable_stale_while_revalidate: Optional[bool] = None,
    ) -> None:
        with self._lock:
            self.evictor.update_limit(max_cache_size_bytes)
            self.max_object_size_bytes = max_object_size_bytes
            self.default_ttl_seconds = default_ttl_seconds
            self.validator.default_ttl_seconds = default_ttl_seconds
            if enable_stale_while_revalidate is not None:
                self.enable_stale_while_revalidate = bool(enable_stale_while_revalidate)

    def lookup(
        self,
        method: str,
        url: str,
        request_headers: Mapping[str, str],
    ) -> CacheLookupResult:
        """Look up a request in cache and evaluate freshness/revalidation."""
        key = self.make_cache_key(method, url)
        if not is_request_cache_eligible(method, request_headers):
            return CacheLookupResult(status="BYPASS", cache_key=key)

        with self._lock:
            entry = self.db.get_cache_entry(key)
            if not entry:
                return CacheLookupResult(status="MISS", cache_key=key)

            body = self.storage.read_object(entry["cache_file"])
            if body is None:
                # Disk file missing; clean up orphaned DB record
                self.db.delete_cache_entry(key)
                return CacheLookupResult(status="MISS", cache_key=key)

            try:
                headers = json.loads(entry["response_headers"])
                if not isinstance(headers, dict):
                    raise ValueError("response_headers JSON is not a mapping")
            except (TypeError, ValueError, json.JSONDecodeError):
                logger.warning("Corrupted cache metadata for %s; purging entry", key)
                self.db.delete_cache_entry(key)
                self.storage.delete_file(entry["cache_file"], cache_key=key)
                return CacheLookupResult(status="MISS", cache_key=key)

            vary_snapshot = self.storage.read_vary_snapshot(key)
            val = self.validator.evaluate(entry, request_headers, vary_snapshot=vary_snapshot)

            if val.state == "FRESH":
                self.db.touch_cache_entry(key)
                return CacheLookupResult(
                    status="HIT",
                    cache_key=key,
                    entry_id=int(entry["id"]),
                    status_code=int(entry["status_code"]),
                    headers=headers,
                    body=body,
                    age_seconds=val.age_seconds,
                )

            if val.state == "STALE_WHILE_REVALIDATE" and self.enable_stale_while_revalidate:
                self.db.touch_cache_entry(key)
                return CacheLookupResult(
                    status="STALE_HIT",
                    cache_key=key,
                    entry_id=int(entry["id"]),
                    status_code=int(entry["status_code"]),
                    headers=headers,
                    body=body,
                    conditional_headers=val.conditional_headers,
                    age_seconds=val.age_seconds,
                )

            if val.state == "REVALIDATE":
                return CacheLookupResult(
                    status="REVALIDATE",
                    cache_key=key,
                    entry_id=int(entry["id"]),
                    status_code=int(entry["status_code"]),
                    headers=headers,
                    body=body,
                    conditional_headers=val.conditional_headers,
                    age_seconds=val.age_seconds,
                )

            return CacheLookupResult(status="MISS", cache_key=key)

    def store(
        self,
        *,
        method: str,
        hostname: str,
        url: str,
        status_code: int,
        request_headers: Mapping[str, str],
        response_headers: Mapping[str, str],
        body: bytes,
    ) -> Optional[int]:
        """Store an origin response in disk + SQLite if cacheable. Returns entry ID or None."""
        cacheable, reason = is_response_cacheable(
            method=method,
            status_code=status_code,
            request_headers=request_headers,
            response_headers=response_headers,
            body_size=len(body),
            max_object_size_bytes=self.max_object_size_bytes,
        )
        if not cacheable:
            logger.debug("Not caching %s %s: %s", method, url, reason)
            return None

        if len(body) > self.evictor.max_size_bytes:
            logger.debug("Not caching %s %s: object exceeds total cache capacity", method, url)
            return None

        key = self.make_cache_key(method, url)
        # Capture Vary snapshot if Vary header is present
        vary_snapshot: Optional[dict[str, str]] = None
        vary_header = _get_ci(response_headers, "Vary")
        if vary_header:
            vary_snapshot = {}
            for field_name in [f.strip().lower() for f in vary_header.split(",") if f.strip()]:
                vary_snapshot[field_name] = (_get_ci(request_headers, field_name) or "").strip()

        with self._lock:
            self.evictor.ensure_capacity(len(body), exclude_key=key)
            cache_file = self.storage.write_object(key, body, vary_snapshot=vary_snapshot)

            # Verify file truly exists on disk before recording in SQLite
            if not cache_file.exists():
                return None

            now = utc_now_iso()
            expires_at = calculate_expires_at(response_headers, self.default_ttl_seconds)

            # Strip hop-by-hop headers before persisting
            hop_by_hop = {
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
            clean_headers = {
                k: v for k, v in response_headers.items() if k.lower() not in hop_by_hop
            }

            record = CacheEntryRecord(
                cache_key=key,
                hostname=hostname.lower(),
                url=url,
                status_code=int(status_code),
                response_headers=json.dumps(clean_headers),
                cache_file=str(cache_file),
                etag=_get_ci(clean_headers, "ETag"),
                last_modified=_get_ci(clean_headers, "Last-Modified"),
                cache_control=_get_ci(clean_headers, "Cache-Control"),
                expires_at=expires_at,
                content_length=len(body),
                created_at=now,
                last_accessed=now,
            )
            try:
                return self.db.upsert_cache_entry(record)
            except Exception as exc:
                logger.warning("SQLite upsert failed for %s; cleaning up disk file: %s", key, exc)
                self.storage.delete_file(cache_file, cache_key=key)
                return None

    def handle_304(
        self,
        cache_key: str,
        origin_304_headers: Mapping[str, str],
    ) -> Optional[CacheLookupResult]:
        """Update cached entry after 304 Not Modified and return reusable cached response."""
        with self._lock:
            entry = self.db.get_cache_entry(cache_key)
            if not entry:
                return None
            body = self.storage.read_object(entry["cache_file"])
            if body is None:
                self.db.delete_cache_entry(cache_key)
                return None

            try:
                cached_headers = json.loads(entry["response_headers"])
                if not isinstance(cached_headers, dict):
                    raise ValueError("Invalid cached headers")
            except (TypeError, ValueError, json.JSONDecodeError):
                self.db.delete_cache_entry(cache_key)
                self.storage.delete_file(entry["cache_file"], cache_key=cache_key)
                return None

            merged, etag, last_mod, cc, expires_at = self.validator.merge_304_headers(
                cached_headers, origin_304_headers
            )
            merged_cc = parse_cache_control(cc)
            if merged_cc.no_store or merged_cc.private:
                self.db.delete_cache_entry(cache_key)
                self.storage.delete_file(entry["cache_file"], cache_key=cache_key)
            else:
                self.db.update_cache_validation(
                    cache_key,
                    response_headers=json.dumps(merged),
                    etag=etag,
                    last_modified=last_mod,
                    cache_control=cc,
                    expires_at=expires_at,
                )
            return CacheLookupResult(
                status="REVALIDATED",
                cache_key=cache_key,
                entry_id=int(entry["id"]),
                status_code=int(entry["status_code"]),
                headers=merged,
                body=body,
            )

    def invalidate(self, cache_key: str) -> bool:
        """Remove a single object from both database and disk."""
        with self._lock:
            cache_file = self.db.delete_cache_entry(cache_key)
            if cache_file:
                self.storage.delete_file(cache_file, cache_key=cache_key)
                return True
            return False

    def clear_all(self) -> int:
        """Clear all cached objects from SQLite and disk."""
        with self._lock:
            files = self.db.clear_cache_entries()
            for f in files:
                self.storage.delete_file(f)
            self.storage.clear_all_files()
            return len(files)

    def purge_expired(self) -> int:
        """Delete only expired entries from SQLite and disk."""
        with self._lock:
            items = self.db.delete_expired_cache_entries()
            for key, cache_file in items:
                self.storage.delete_file(cache_file, cache_key=key)
            return len(items)

    def list_entries(self, search: Optional[str] = None, limit: int = 500) -> list[dict[str, Any]]:
        entries = self.db.list_cache_entries(search=search, limit=limit)
        now = datetime.now(timezone.utc)
        for e in entries:
            exp_raw = e.get("expires_at")
            is_expired = False
            if exp_raw:
                try:
                    exp_dt = datetime.fromisoformat(str(exp_raw).replace("Z", "+00:00"))
                    is_expired = now >= exp_dt
                except ValueError:
                    is_expired = True
            e["is_expired"] = is_expired
        return entries

    def get_stats(self) -> dict[str, Any]:
        entries = self.list_entries(limit=10000)
        total_bytes = sum(int(e["content_length"]) for e in entries)
        expired_count = sum(1 for e in entries if e["is_expired"])
        return {
            "total_entries": len(entries),
            "expired_entries": expired_count,
            "fresh_entries": len(entries) - expired_count,
            "total_bytes": total_bytes,
            "max_bytes": self.evictor.max_size_bytes,
            "utilization_pct": (
                round((total_bytes / self.evictor.max_size_bytes) * 100.0, 2)
                if self.evictor.max_size_bytes > 0
                else 0.0
            ),
            "evictions_total": self.db.get_setting_int("cache_evictions_total", 0),
        }
