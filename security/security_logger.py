"""Security event logger for ProxyCache."""

from __future__ import annotations

import logging
from database.db_manager import utc_now_iso
from database.models import SecurityEventRecord


class SecurityLogger:
    """Structured security event builder and file logger."""

    def __init__(self) -> None:
        self._logger = logging.getLogger("proxycache.security")

    def create_event(
        self,
        *,
        client_ip: str,
        hostname: str,
        method: str,
        event_type: str,
        reason: str,
        rule_domain: str | None = None,
    ) -> SecurityEventRecord:
        self._logger.warning(
            "SECURITY_EVENT type=%s client=%s method=%s host=%s rule=%s reason=%s",
            event_type,
            client_ip,
            method,
            hostname,
            rule_domain or "-",
            reason,
        )
        return SecurityEventRecord(
            timestamp=utc_now_iso(),
            client_ip=client_ip,
            hostname=hostname,
            method=method,
            event_type=event_type,
            reason=reason,
            rule_domain=rule_domain,
        )
