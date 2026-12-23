"""HTTP caching policy parser and eligibility/freshness calculator (RFC 9111 aligned)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
import re
from typing import Mapping, Optional


CACHEABLE_METHODS = frozenset({"GET", "HEAD"})
CACHEABLE_STATUS_CODES = frozenset({200, 203, 204, 300, 301, 410})
_CC_TOKEN_RE = re.compile(r'([a-zA-Z0-9_-]+)(?:=("[^"]*"|[^,\s]*))?')


@dataclass(slots=True)
class CacheControlDirectives:
    max_age: Optional[int] = None
    s_maxage: Optional[int] = None
    no_cache: bool = False
    no_store: bool = False
    public: bool = False
    private: bool = False
    must_revalidate: bool = False
    immutable: bool = False
    only_if_cached: bool = False
    stale_while_revalidate: Optional[int] = None


def parse_cache_control(header_value: Optional[str]) -> CacheControlDirectives:
    """Parse a Cache-Control header string into structured directives."""
    directives = CacheControlDirectives()
    if not header_value:
        return directives

    for match in _CC_TOKEN_RE.finditer(header_value):
        key = match.group(1).lower()
        raw_val = match.group(2)
        val = raw_val.strip('"') if raw_val is not None else None

        if key == "max-age" and val is not None and val.isascii() and val.isdigit():
            directives.max_age = int(val)
        elif key == "s-maxage" and val is not None and val.isascii() and val.isdigit():
            directives.s_maxage = int(val)
        elif key == "no-cache":
            directives.no_cache = True
        elif key == "no-store":
            directives.no_store = True
        elif key == "public":
            directives.public = True
        elif key == "private":
            directives.private = True
        elif key == "must-revalidate":
            directives.must_revalidate = True
        elif key == "immutable":
            directives.immutable = True
        elif key == "only-if-cached":
            directives.only_if_cached = True
        elif (
            key == "stale-while-revalidate"
            and val is not None
            and val.isascii()
            and val.isdigit()
        ):
            directives.stale_while_revalidate = int(val)

    return directives


def parse_http_date(value: Optional[str]) -> Optional[datetime]:
    """Parse an IMF-fixdate / HTTP date string into UTC datetime."""
    if not value:
        return None
    try:
        dt = parsedate_to_datetime(value.strip())
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except (TypeError, ValueError, IndexError):
        return None


def _get_header_ci(headers: Mapping[str, str], name: str) -> Optional[str]:
    target = name.lower()
    for k, v in headers.items():
        if k.lower() == target:
            return v
    return None


def is_request_cache_eligible(method: str, request_headers: Mapping[str, str]) -> bool:
    """Determine whether an incoming HTTP request may be served from or stored in shared cache."""
    if method.upper() not in CACHEABLE_METHODS:
        return False

    # Partial range requests must bypass full-object cache
    if _get_header_ci(request_headers, "Range") is not None:
        return False

    req_cc = parse_cache_control(_get_header_ci(request_headers, "Cache-Control"))
    if req_cc.no_store:
        return False

    # Do not serve shared cache for authenticated requests unless explicitly public
    if _get_header_ci(request_headers, "Authorization") is not None and not req_cc.public:
        return False

    return True


def is_response_cacheable(
    *,
    method: str,
    status_code: int,
    request_headers: Mapping[str, str],
    response_headers: Mapping[str, str],
    body_size: int,
    max_object_size_bytes: int,
) -> tuple[bool, str]:
    """Evaluate if an HTTP response is eligible for shared proxy caching."""
    if method.upper() not in CACHEABLE_METHODS:
        return False, "Method not cacheable"

    if status_code not in CACHEABLE_STATUS_CODES:
        return False, f"Status {status_code} not cacheable"

    if body_size > max_object_size_bytes:
        return False, "Response exceeds maximum cacheable object size"

    if _get_header_ci(request_headers, "Range") is not None:
        return False, "Range request not cached"

    req_cc = parse_cache_control(_get_header_ci(request_headers, "Cache-Control"))
    if req_cc.no_store:
        return False, "Request Cache-Control: no-store"

    resp_cc = parse_cache_control(_get_header_ci(response_headers, "Cache-Control"))
    if resp_cc.no_store:
        return False, "Response Cache-Control: no-store"

    if resp_cc.private:
        return False, "Response Cache-Control: private"

    if _get_header_ci(response_headers, "Set-Cookie") is not None:
        return False, "Response contains Set-Cookie"

    vary_val = _get_header_ci(response_headers, "Vary")
    if vary_val and any(part.strip() == "*" for part in vary_val.split(",")):
        return False, "Response Vary: * is uncacheable"

    if _get_header_ci(request_headers, "Authorization") is not None:
        if not (resp_cc.public or resp_cc.s_maxage is not None):
            return False, "Authenticated request without public/s-maxage"

    return True, "Cacheable"


def calculate_expires_at(
    response_headers: Mapping[str, str],
    default_ttl_seconds: int,
    now: Optional[datetime] = None,
) -> Optional[str]:
    """Calculate UTC ISO-8601 expiration timestamp from HTTP caching headers."""
    current = now or datetime.now(timezone.utc)
    resp_cc = parse_cache_control(_get_header_ci(response_headers, "Cache-Control"))

    if resp_cc.no_cache:
        # Must revalidate immediately on subsequent use
        return current.strftime("%Y-%m-%dT%H:%M:%SZ")

    if resp_cc.s_maxage is not None:
        exp = current + timedelta(seconds=max(0, resp_cc.s_maxage))
        return exp.strftime("%Y-%m-%dT%H:%M:%SZ")

    if resp_cc.max_age is not None:
        exp = current + timedelta(seconds=max(0, resp_cc.max_age))
        return exp.strftime("%Y-%m-%dT%H:%M:%SZ")

    expires_dt = parse_http_date(_get_header_ci(response_headers, "Expires"))
    if expires_dt is not None:
        date_dt = parse_http_date(_get_header_ci(response_headers, "Date"))
        if date_dt is not None:
            ttl = max(0.0, (expires_dt - date_dt).total_seconds())
            exp = current + timedelta(seconds=ttl)
            return exp.strftime("%Y-%m-%dT%H:%M:%SZ")
        return expires_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    if default_ttl_seconds <= 0:
        return current.strftime("%Y-%m-%dT%H:%M:%SZ")

    exp = current + timedelta(seconds=default_ttl_seconds)
    return exp.strftime("%Y-%m-%dT%H:%M:%SZ")
