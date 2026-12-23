"""CSV report generation for traffic logs, bandwidth analytics, and security events."""

from __future__ import annotations

import csv
import io
from typing import Any


def _dicts_to_csv(rows: list[dict[str, Any]], fieldnames: list[str]) -> str:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        writer.writerow(row)
    return buffer.getvalue()


def export_requests_csv(rows: list[dict[str, Any]]) -> str:
    fields = [
        "id",
        "timestamp",
        "client_ip",
        "method",
        "hostname",
        "path",
        "status_code",
        "response_time_ms",
        "bytes_received",
        "bytes_sent",
        "cache_status",
        "is_blocked",
    ]
    return _dicts_to_csv(rows, fields)


def export_bandwidth_csv(rows: list[dict[str, Any]], period_field: str = "date") -> str:
    fields = [
        period_field,
        "total_requests",
        "cache_hits",
        "cache_misses",
        "blocked_requests",
        "origin_bytes",
        "cached_bytes",
        "bandwidth_saved",
        "savings_pct",
    ]
    return _dicts_to_csv(rows, fields)


def export_security_events_csv(rows: list[dict[str, Any]]) -> str:
    fields = [
        "id",
        "timestamp",
        "client_ip",
        "hostname",
        "method",
        "event_type",
        "rule_domain",
        "reason",
    ]
    return _dicts_to_csv(rows, fields)
