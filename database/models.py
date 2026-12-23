"""Typed domain models for ProxyCache database records."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional


@dataclass(slots=True)
class RequestLog:
    timestamp: str
    client_ip: str
    method: str
    hostname: str
    path: str
    status_code: int
    response_time_ms: float
    bytes_received: int
    bytes_sent: int
    cache_status: str
    is_blocked: bool = False
    cache_entry_id: Optional[int] = None
    id: Optional[int] = None


@dataclass(slots=True)
class CacheEntryRecord:
    cache_key: str
    hostname: str
    url: str
    status_code: int
    response_headers: str
    cache_file: str
    etag: Optional[str]
    last_modified: Optional[str]
    cache_control: Optional[str]
    expires_at: Optional[str]
    content_length: int
    created_at: str
    last_accessed: str
    id: Optional[int] = None


@dataclass(slots=True)
class DomainRule:
    domain: str
    reason: str
    created_at: str
    enabled: bool = True
    category: str = "custom"
    id: Optional[int] = None


@dataclass(slots=True)
class SecurityEventRecord:
    timestamp: str
    client_ip: str
    hostname: str
    method: str
    event_type: str
    reason: str
    rule_domain: Optional[str] = None
    request_id: Optional[int] = None
    id: Optional[int] = None
