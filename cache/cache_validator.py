"""Cache freshness validation, conditional request headers, and 304 merging."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
from typing import Any, Mapping, Optional

from cache.cache_policy import calculate_expires_at, parse_cache_control


@dataclass(slots=True)
class ValidationResult:
    state: str  # FRESH | STALE_WHILE_REVALIDATE | REVALIDATE | EXPIRED
    conditional_headers: dict[str, str]
    age_seconds: int = 0


def _parse_iso_utc(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _get_ci(headers: Mapping[str, str], name: str) -> Optional[str]:
    target = name.lower()
    for k, v in headers.items():
        if k.lower() == target:
            return v
    return None


class CacheValidator:
    """Evaluates cached entry freshness and constructs conditional revalidation requests."""

    def __init__(self, default_ttl_seconds: int = 300) -> None:
        self.default_ttl_seconds = default_ttl_seconds

    def evaluate(
        self,
        entry: Mapping[str, Any],
        request_headers: Mapping[str, str],
        vary_snapshot: Optional[dict[str, str]] = None,
        now: Optional[datetime] = None,
    ) -> ValidationResult:
        """Determine whether a cached entry is FRESH, needs REVALIDATE, or is EXPIRED."""
        current = now or datetime.now(timezone.utc)

        # Verify Vary header constraints if present
        try:
            stored_headers = json.loads(entry["response_headers"])
            if not isinstance(stored_headers, dict):
                return ValidationResult(state="EXPIRED", conditional_headers={})
        except (TypeError, ValueError, json.JSONDecodeError):
            return ValidationResult(state="EXPIRED", conditional_headers={})
        vary_header = _get_ci(stored_headers, "Vary")
        if vary_header:
            vary_fields = [f.strip().lower() for f in vary_header.split(",") if f.strip()]
            if "*" in vary_fields:
                return ValidationResult(state="EXPIRED", conditional_headers={})
            snapshot = vary_snapshot or {}
            for field_name in vary_fields:
                req_val = (_get_ci(request_headers, field_name) or "").strip()
                snap_val = snapshot.get(field_name, "").strip()
                if req_val != snap_val:
                    return ValidationResult(state="EXPIRED", conditional_headers={})

        req_cc = parse_cache_control(_get_ci(request_headers, "Cache-Control"))
        resp_cc = parse_cache_control(entry.get("cache_control"))

        # Check expiration timestamp
        expires_dt = _parse_iso_utc(entry.get("expires_at"))
        is_fresh = expires_dt is not None and current < expires_dt

        # Request max-age=0 or no-cache forces revalidation
        if req_cc.no_cache or (req_cc.max_age is not None and req_cc.max_age == 0):
            is_fresh = False

        # Response no-cache always requires revalidation before reuse
        if resp_cc.no_cache:
            is_fresh = False

        created_dt = _parse_iso_utc(entry.get("created_at"))
        age_seconds = max(0, int((current - created_dt).total_seconds())) if created_dt is not None else 0

        # Request max-age constraint against entry age
        if is_fresh and req_cc.max_age is not None and created_dt is not None:
            if age_seconds > req_cc.max_age:
                is_fresh = False

        if is_fresh:
            return ValidationResult(state="FRESH", conditional_headers={}, age_seconds=age_seconds)

        # Build conditional headers if validators are available
        cond: dict[str, str] = {}
        if entry.get("etag"):
            cond["If-None-Match"] = str(entry["etag"])
        if entry.get("last_modified"):
            cond["If-Modified-Since"] = str(entry["last_modified"])

        # RFC 5861 stale-while-revalidate window check
        if (
            expires_dt is not None
            and resp_cc.stale_while_revalidate is not None
            and not req_cc.no_cache
            and not resp_cc.no_cache
            and not resp_cc.must_revalidate
        ):
            staleness = (current - expires_dt).total_seconds()
            if 0 <= staleness <= resp_cc.stale_while_revalidate:
                return ValidationResult(
                    state="STALE_WHILE_REVALIDATE",
                    conditional_headers=cond,
                    age_seconds=age_seconds,
                )

        if cond:
            return ValidationResult(state="REVALIDATE", conditional_headers=cond, age_seconds=age_seconds)

        return ValidationResult(state="EXPIRED", conditional_headers={}, age_seconds=age_seconds)

    def merge_304_headers(
        self,
        cached_headers: dict[str, str],
        origin_304_headers: Mapping[str, str],
    ) -> tuple[dict[str, str], Optional[str], Optional[str], Optional[str], Optional[str]]:
        """Merge fresh origin 304 headers into cached headers and compute new expiration."""
        merged = dict(cached_headers)
        existing_lower = {k.lower(): k for k in merged}

        for k, v in origin_304_headers.items():
            kl = k.lower()
            if kl in {"content-length", "connection", "keep-alive", "transfer-encoding"}:
                continue
            if kl in existing_lower:
                merged[existing_lower[kl]] = v
            else:
                merged[k] = v
                existing_lower[kl] = k

        etag = _get_ci(merged, "ETag")
        last_modified = _get_ci(merged, "Last-Modified")
        cache_control = _get_ci(merged, "Cache-Control")
        expires_at = calculate_expires_at(merged, self.default_ttl_seconds)
        return merged, etag, last_modified, cache_control, expires_at
