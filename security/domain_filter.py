"""Database-driven domain filtering engine with safe subdomain matching."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Optional

from database.db_manager import DatabaseManager

_VALID_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
_RESERVED_LOCAL_NAMES = frozenset(
    {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback", "broadcasthost", "local"}
)


class DomainValidationError(ValueError):
    """Raised when a user-supplied domain rule is malformed or disallowed."""


def validate_domain_name(domain: str) -> str:
    """Validate and normalize a domain rule; rejects URLs, IPs, localhost, and invalid labels."""
    raw = domain.strip()
    if not raw:
        raise DomainValidationError("Domain name cannot be empty.")
    if "://" in raw or "/" in raw or "?" in raw or "#" in raw or ":" in raw or any(ch.isspace() for ch in raw):
        raise DomainValidationError(
            "Enter a bare domain name (e.g., tracker.example.com) without protocol, port, or path."
        )

    clean = _normalize_domain(raw)
    if not clean or len(clean) > 253:
        raise DomainValidationError("Domain name length is invalid.")

    # Reject IP literals (IPv4 / IPv6)
    try:
        ipaddress.ip_address(clean)
    except ValueError:
        pass
    else:
        raise DomainValidationError("IP addresses cannot be added as domain rules.")

    if clean in _RESERVED_LOCAL_NAMES or clean.endswith(".localhost"):
        raise DomainValidationError("Localhost and loopback names cannot be added to domain rules.")

    if not _VALID_DOMAIN_RE.match(clean):
        raise DomainValidationError(
            f"Invalid domain format '{raw}'. Use a valid hostname such as 'ads.example.com'."
        )

    return clean


@dataclass(frozen=True, slots=True)
class FilterDecision:
    allowed: bool
    reason: str
    matched_rule: Optional[str] = None
    category: Optional[str] = None
    decision_source: str = "default_allow"  # allowlist | blocklist | disabled | default_allow


def _normalize_domain(host: str) -> str:
    clean = host.strip().lower().rstrip(".")
    if clean.startswith("[") and clean.endswith("]"):
        clean = clean[1:-1]
    return clean


def _matches_domain(hostname: str, rule_domain: str) -> bool:
    """Safe domain matching: exact match or strict subdomain boundary match."""
    if not hostname or not rule_domain:
        return False
    return hostname == rule_domain or hostname.endswith("." + rule_domain)


class DomainFilter:
    """Evaluates hostnames against SQLite-persisted allowlist and blocklist rules.

    Precedence policy:
    1. If domain filtering is disabled, all syntactically valid hosts are allowed.
    2. Enabled rules in both `allowed_domains` and `blocked_domains` are checked via
       safe subdomain boundary matching (`host == rule` or `host.endswith('.' + rule)`).
    3. Most-specific matching rule wins (longest matching domain string).
    4. At equal specificity (same domain in both lists), allowlist takes precedence.
    """

    def __init__(self, db: DatabaseManager, enabled: bool = True) -> None:
        self.db = db
        self.enabled = enabled
        self._cached_snap_key: Optional[tuple[int, int]] = None
        self._cached_allowed: list[tuple[str, int, dict]] = []
        self._cached_blocked: list[tuple[str, int, dict]] = []

    def set_enabled(self, enabled: bool) -> None:
        self.enabled = bool(enabled)

    def _get_rules(self) -> tuple[list[tuple[str, int, dict]], list[tuple[str, int, dict]]]:
        snap_key = self.db.get_domain_rules_snapshot_key()
        if snap_key != self._cached_snap_key:
            allowed_raw = self.db.list_allowed_domains(enabled_only=True)
            blocked_raw = self.db.list_blocked_domains(enabled_only=True)
            self._cached_allowed = [
                (norm := _normalize_domain(r["domain"]), len(norm), r)
                for r in allowed_raw
            ]
            self._cached_blocked = [
                (norm := _normalize_domain(r["domain"]), len(norm), r)
                for r in blocked_raw
            ]
            self._cached_snap_key = snap_key
        return self._cached_allowed, self._cached_blocked

    def check_domain(self, hostname: str) -> FilterDecision:
        if not self.enabled:
            return FilterDecision(
                allowed=True,
                reason="Domain filtering is disabled",
                decision_source="disabled",
            )

        clean_host = _normalize_domain(hostname)
        if not clean_host:
            return FilterDecision(
                allowed=False,
                reason="Empty destination hostname",
                decision_source="blocklist",
            )

        allowed_rules, blocked_rules = self._get_rules()

        best_allow: Optional[dict] = None
        best_allow_len = -1
        for rule_dom, rule_len, rule in allowed_rules:
            if _matches_domain(clean_host, rule_dom) and rule_len > best_allow_len:
                best_allow = rule
                best_allow_len = rule_len

        best_block: Optional[dict] = None
        best_block_len = -1
        for rule_dom, rule_len, rule in blocked_rules:
            if _matches_domain(clean_host, rule_dom) and rule_len > best_block_len:
                best_block = rule
                best_block_len = rule_len

        if best_allow and best_block:
            if best_allow_len >= best_block_len:
                return FilterDecision(
                    allowed=True,
                    reason=best_allow.get("reason") or "Matched allowlist rule",
                    matched_rule=best_allow["domain"],
                    decision_source="allowlist",
                )
            return FilterDecision(
                allowed=False,
                reason=best_block.get("reason") or "Blocked by domain policy",
                matched_rule=best_block["domain"],
                category=best_block.get("category", "custom"),
                decision_source="blocklist",
            )

        if best_allow:
            return FilterDecision(
                allowed=True,
                reason=best_allow.get("reason") or "Matched allowlist rule",
                matched_rule=best_allow["domain"],
                decision_source="allowlist",
            )

        if best_block:
            return FilterDecision(
                allowed=False,
                reason=best_block.get("reason") or "Blocked by domain policy",
                matched_rule=best_block["domain"],
                category=best_block.get("category", "custom"),
                decision_source="blocklist",
            )

        return FilterDecision(
            allowed=True,
            reason="No matching blocklist rule",
            decision_source="default_allow",
        )

    # Management helpers synced with DB
    def add_blocked_domain(
        self,
        domain: str,
        reason: str = "",
        category: str = "custom",
        enabled: bool = True,
        *,
        allow_update: bool = True,
    ) -> int:
        clean = validate_domain_name(domain)
        if not allow_update and self.db.blocked_domain_exists(clean):
            raise DomainValidationError(f"Domain '{clean}' already exists in the blocklist.")
        return self.db.add_blocked_domain(clean, reason=reason, category=category, enabled=enabled)

    def remove_blocked_domain(self, domain: str) -> bool:
        return self.db.remove_blocked_domain(domain)

    def toggle_blocked_domain(self, domain: str, enabled: bool) -> bool:
        return self.db.set_blocked_domain_enabled(domain, enabled)

    def add_allowed_domain(
        self,
        domain: str,
        reason: str = "",
        enabled: bool = True,
        *,
        allow_update: bool = True,
    ) -> int:
        clean = validate_domain_name(domain)
        if not allow_update and self.db.allowed_domain_exists(clean):
            raise DomainValidationError(f"Domain '{clean}' already exists in the allowlist.")
        return self.db.add_allowed_domain(clean, reason=reason, enabled=enabled)

    def remove_allowed_domain(self, domain: str) -> bool:
        return self.db.remove_allowed_domain(domain)

    def toggle_allowed_domain(self, domain: str, enabled: bool) -> bool:
        return self.db.set_allowed_domain_enabled(domain, enabled)

    def bulk_import_blocklist_detailed(
        self,
        raw_text: str,
        *,
        category: str = "threat-feed",
        reason: str = "Bulk imported rule",
    ) -> tuple[int, int, int]:
        """Parse plain domains or hosts-file lines, skipping existing duplicates and invalid lines.

        Returns (imported_count, duplicate_count, invalid_count).
        """
        existing = {r["domain"].lower() for r in self.db.list_blocked_domains(enabled_only=False)}
        entries: list[tuple[str, str, str]] = []
        seen: set[str] = set()
        duplicates = 0
        invalid = 0

        for raw_line in raw_text.splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split()
            candidate = (
                parts[-1]
                if len(parts) >= 2 and parts[0] in {"0.0.0.0", "127.0.0.1", "::", "::1"}
                else parts[0]
            )
            try:
                clean = validate_domain_name(candidate)
            except DomainValidationError:
                invalid += 1
                continue

            if clean in seen or clean in existing:
                duplicates += 1
                continue
            seen.add(clean)
            entries.append((clean, reason, category))

        imported = self.db.bulk_add_blocked_domains(entries) if entries else 0
        return imported, duplicates, invalid

    def bulk_import_blocklist(
        self,
        raw_text: str,
        *,
        category: str = "threat-feed",
        reason: str = "Bulk imported rule",
    ) -> tuple[int, int]:
        """Parse plain domains or hosts-file lines (`0.0.0.0 bad.test`) and import atomically.

        Returns (imported_count, skipped_count).
        """
        imported, duplicates, invalid = self.bulk_import_blocklist_detailed(
            raw_text, category=category, reason=reason
        )
        return imported, duplicates + invalid

    def export_blocklist_text(self) -> str:
        """Export enabled blocked domains as newline-separated list."""
        rules = self.db.list_blocked_domains(enabled_only=True)
        return "\n".join(r["domain"] for r in rules)
