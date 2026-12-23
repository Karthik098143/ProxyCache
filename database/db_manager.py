"""SQLite database manager with WAL mode, migrations, and safe concurrent access."""

from __future__ import annotations

import importlib
import sqlite3
import threading
from contextlib import contextmanager
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator, Optional
from urllib.parse import urlsplit

from database.models import CacheEntryRecord, RequestLog, SecurityEventRecord


SCHEMA_PATH = Path(__file__).resolve().parent / "schema.sql"


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_today() -> str:
    """Return current UTC date string YYYY-MM-DD."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def date_to_utc_range(
    target_date: date | str,
    tz_mode: str = "UTC",
    end_date: Optional[date | str] = None,
) -> tuple[str, str]:
    """Convert a date or inclusive [target_date, end_date] range in IST, UTC, or Local tz into [start_utc, end_utc) ISO bounds."""
    if isinstance(target_date, str):
        parsed_start = date.fromisoformat(target_date.strip())
    else:
        parsed_start = target_date

    if end_date is None:
        parsed_end = parsed_start
    elif isinstance(end_date, str):
        parsed_end = date.fromisoformat(end_date.strip())
    else:
        parsed_end = end_date

    if parsed_end < parsed_start:
        parsed_start, parsed_end = parsed_end, parsed_start

    tz_upper = tz_mode.upper()
    if tz_upper in {"IST", "INDIA", "ASIA/KOLKATA"}:
        target_tz = timezone(timedelta(hours=5, minutes=30), name="IST")
        start_local = datetime(parsed_start.year, parsed_start.month, parsed_start.day, 0, 0, 0, tzinfo=target_tz)
        end_local = datetime(parsed_end.year, parsed_end.month, parsed_end.day, 0, 0, 0, tzinfo=target_tz) + timedelta(days=1)
        start_utc = start_local.astimezone(timezone.utc)
        end_utc = end_local.astimezone(timezone.utc)
    elif tz_upper == "LOCAL":
        local_tz = datetime.now().astimezone().tzinfo or timezone.utc
        start_local = datetime(parsed_start.year, parsed_start.month, parsed_start.day, 0, 0, 0, tzinfo=local_tz)
        end_local = datetime(parsed_end.year, parsed_end.month, parsed_end.day, 0, 0, 0, tzinfo=local_tz) + timedelta(days=1)
        start_utc = start_local.astimezone(timezone.utc)
        end_utc = end_local.astimezone(timezone.utc)
    else:
        start_utc = datetime(parsed_start.year, parsed_start.month, parsed_start.day, 0, 0, 0, tzinfo=timezone.utc)
        end_utc = datetime(parsed_end.year, parsed_end.month, parsed_end.day, 0, 0, 0, tzinfo=timezone.utc) + timedelta(days=1)

    return (
        start_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        end_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
    )


def _normalize_host_filter(raw_host: str) -> str:
    cleaned = raw_host.strip().lower()
    if "://" in cleaned:
        parsed = urlsplit(cleaned)
        cleaned = (parsed.hostname or cleaned).lower()
    else:
        cleaned = cleaned.split("/", 1)[0]
        if ":" in cleaned and not cleaned.startswith("["):
            cleaned = cleaned.split(":", 1)[0]
    return cleaned.rstrip(".")


class DatabaseManager:
    """Thread-safe, WAL-enabled SQLite database manager for ProxyCache."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self._lock = threading.RLock()
        self._local = threading.local()
        self._conns: list[sqlite3.Connection] = []
        self._rules_version = 0
        self._initialized = False

    def _open_connection(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=15.0,
            isolation_level=None,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA temp_store=MEMORY;")
        with self._lock:
            self._conns.append(conn)
        return conn

    def _get_thread_connection(self) -> sqlite3.Connection:
        conn: Optional[sqlite3.Connection] = getattr(self._local, "conn", None)
        if conn is not None:
            try:
                # Lightweight check that connection is still open
                conn.in_transaction
                return conn
            except sqlite3.ProgrammingError:
                self._local.conn = None
        conn = self._open_connection()
        self._local.conn = conn
        return conn

    def close(self) -> None:
        """Close all persistent SQLite connections managed by this DatabaseManager."""
        with self._lock:
            conns = self._conns
            self._conns = []
            for conn in conns:
                try:
                    conn.close()
                except sqlite3.Error:
                    pass
            self._local.conn = None

    def _connect(self) -> sqlite3.Connection:
        conn = self._open_connection()
        conn.execute("PRAGMA journal_mode=WAL;")
        return conn

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Provide an atomic SQLite transaction with persistent connection reuse."""
        with self._lock:
            conn = self._get_thread_connection()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                yield conn
                conn.execute("COMMIT;")
            except Exception:
                try:
                    conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
                raise

    @contextmanager
    def read_connection(self) -> Iterator[sqlite3.Connection]:
        """Provide a persistent thread-local read connection."""
        yield self._get_thread_connection()

    def get_domain_rules_snapshot_key(self) -> tuple[int, int]:
        """Return (local_rules_version, sqlite_data_version) to detect intra- or cross-process rule changes."""
        with self.read_connection() as conn:
            row = conn.execute("PRAGMA data_version;").fetchone()
            data_ver = int(row[0]) if row else 0
        return (self._rules_version, data_ver)

    def initialize(self, seed_defaults: bool = True) -> None:
        """Create schema tables, indexes, and run pending migrations."""
        with self._lock:
            schema_sql = SCHEMA_PATH.read_text(encoding="utf-8")
            conn = self._connect()
            try:
                conn.executescript(schema_sql)
                conn.execute("PRAGMA foreign_keys=ON;")
                if seed_defaults:
                    self._run_migrations(conn)
                self._initialized = True
            finally:
                conn.close()

    def _run_migrations(self, conn: sqlite3.Connection) -> None:
        applied = {
            row["version"]
            for row in conn.execute("SELECT version FROM schema_migrations").fetchall()
        }
        migration_modules = [
            "database.migrations.001_initial",
            "database.migrations.002_advanced_settings",
            "database.migrations.003_cleanup_default_allowlist",
        ]
        for mod_name in migration_modules:
            mod = importlib.import_module(mod_name)
            version = int(getattr(mod, "VERSION"))
            name = str(getattr(mod, "NAME"))
            if version not in applied:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    mod.upgrade(conn)
                    conn.execute(
                        "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
                        (version, name, utc_now_iso()),
                    )
                    conn.execute("COMMIT;")
                except Exception:
                    conn.execute("ROLLBACK;")
                    raise

    # ------------------------------------------------------------------
    # Request Logging & Daily Analytics
    # ------------------------------------------------------------------
    def log_request(
        self,
        log: RequestLog,
        security_event: Optional[SecurityEventRecord] = None,
    ) -> int:
        """Persist a request log, update analytics_daily, and optionally insert a security event."""
        day = log.timestamp[:10] if len(log.timestamp) >= 10 else utc_today()
        is_http = log.method.upper() != "CONNECT"
        is_hit = 1 if log.cache_status in {"HIT", "STALE-HIT"} else 0
        is_miss = 1 if log.cache_status == "MISS" else 0
        is_blocked = 1 if log.is_blocked else 0

        origin_bytes = log.bytes_received if is_http else 0
        cached_bytes = log.bytes_sent if (is_http and is_hit) else 0
        if is_http and log.cache_status in {"HIT", "STALE-HIT"}:
            bandwidth_saved = log.bytes_sent
        elif is_http and log.cache_status == "REVALIDATED":
            bandwidth_saved = max(0, log.bytes_sent - log.bytes_received)
        else:
            bandwidth_saved = 0

        with self.transaction() as conn:
            cur = conn.execute(
                """
                INSERT INTO requests (
                    timestamp, client_ip, method, hostname, path, status_code,
                    response_time_ms, bytes_received, bytes_sent, cache_status,
                    is_blocked, cache_entry_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    log.timestamp,
                    log.client_ip,
                    log.method,
                    log.hostname,
                    log.path,
                    log.status_code,
                    round(float(log.response_time_ms), 3),
                    int(log.bytes_received),
                    int(log.bytes_sent),
                    log.cache_status,
                    is_blocked,
                    log.cache_entry_id,
                ),
            )
            request_id = int(cur.lastrowid)

            conn.execute(
                """
                INSERT INTO analytics_daily (
                    date, total_requests, cache_hits, cache_misses,
                    blocked_requests, origin_bytes, cached_bytes, bandwidth_saved
                ) VALUES (?, 1, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(date) DO UPDATE SET
                    total_requests = total_requests + 1,
                    cache_hits = cache_hits + excluded.cache_hits,
                    cache_misses = cache_misses + excluded.cache_misses,
                    blocked_requests = blocked_requests + excluded.blocked_requests,
                    origin_bytes = origin_bytes + excluded.origin_bytes,
                    cached_bytes = cached_bytes + excluded.cached_bytes,
                    bandwidth_saved = bandwidth_saved + excluded.bandwidth_saved
                """,
                (
                    day,
                    is_hit,
                    is_miss,
                    is_blocked,
                    origin_bytes,
                    cached_bytes,
                    bandwidth_saved,
                ),
            )

            if security_event is not None:
                conn.execute(
                    """
                    INSERT INTO security_events (
                        timestamp, client_ip, hostname, method, event_type,
                        reason, rule_domain, request_id
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        security_event.timestamp,
                        security_event.client_ip,
                        security_event.hostname,
                        security_event.method,
                        security_event.event_type,
                        security_event.reason,
                        security_event.rule_domain,
                        request_id,
                    ),
                )
            return request_id

    @staticmethod
    def _build_request_where(
        *,
        hostname: Optional[str] = None,
        method: Optional[str] = None,
        protocol: Optional[str] = None,
        status_code: Optional[int] = None,
        cache_status: Optional[str] = None,
        only_blocked: Optional[bool] = None,
        date_prefix: Optional[str] = None,
        start_utc: Optional[str] = None,
        end_utc: Optional[str] = None,
        search: Optional[str] = None,
    ) -> tuple[str, list[Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if hostname and hostname.strip():
            clean_host = _normalize_host_filter(hostname)
            if "*" in clean_host:
                clauses.append("LOWER(hostname) LIKE ?")
                params.append(clean_host.replace("*", "%"))
            elif "." in clean_host:
                clauses.append("LOWER(hostname) = ?")
                params.append(clean_host)
            else:
                clauses.append("LOWER(hostname) LIKE ?")
                params.append(f"%{clean_host}%")
        if method and method != "ALL":
            clauses.append("method = ?")
            params.append(method.upper())
        if protocol:
            proto_norm = protocol.strip().upper()
            if proto_norm == "HTTP":
                clauses.append("method != 'CONNECT'")
            elif proto_norm in {"HTTPS", "HTTPS CONNECT", "CONNECT"}:
                clauses.append("method = 'CONNECT'")
        if status_code is not None:
            clauses.append("status_code = ?")
            params.append(int(status_code))
        if cache_status and cache_status != "ALL":
            clauses.append("cache_status = ?")
            params.append(cache_status.upper())
        if only_blocked is True:
            clauses.append("is_blocked = 1")
        elif only_blocked is False:
            clauses.append("is_blocked = 0")
        if start_utc and end_utc:
            clauses.append("timestamp >= ? AND timestamp < ?")
            params.extend([start_utc, end_utc])
        elif date_prefix and date_prefix.strip():
            clauses.append("timestamp LIKE ?")
            params.append(f"{date_prefix.strip()}%")
        if search and search.strip():
            clauses.append("(hostname LIKE ? OR path LIKE ? OR client_ip LIKE ?)")
            term = f"%{search.strip()}%"
            params.extend([term, term, term])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        return where_sql, params

    def query_requests(
        self,
        *,
        hostname: Optional[str] = None,
        method: Optional[str] = None,
        protocol: Optional[str] = None,
        status_code: Optional[int] = None,
        cache_status: Optional[str] = None,
        only_blocked: Optional[bool] = None,
        date_prefix: Optional[str] = None,
        start_utc: Optional[str] = None,
        end_utc: Optional[str] = None,
        search: Optional[str] = None,
        limit: int = 200,
        offset: int = 0,
        order_by: str = "timestamp DESC",
    ) -> list[dict[str, Any]]:
        """Query request logs with safe parameterized filtering and sorting."""
        allowed_orders = {
            "timestamp DESC",
            "timestamp ASC",
            "response_time_ms DESC",
            "response_time_ms ASC",
            "bytes_sent DESC",
            "bytes_sent ASC",
            "status_code DESC",
            "status_code ASC",
        }
        safe_order = order_by if order_by in allowed_orders else "timestamp DESC"

        where_sql, params = self._build_request_where(
            hostname=hostname,
            method=method,
            protocol=protocol,
            status_code=status_code,
            cache_status=cache_status,
            only_blocked=only_blocked,
            date_prefix=date_prefix,
            start_utc=start_utc,
            end_utc=end_utc,
            search=search,
        )
        sql = f"SELECT * FROM requests {where_sql} ORDER BY {safe_order} LIMIT ? OFFSET ?"
        params.extend([int(limit), int(offset)])

        with self.read_connection() as conn:
            rows = conn.execute(sql, params).fetchall()
            return [dict(r) for r in rows]

    def count_requests(
        self,
        *,
        hostname: Optional[str] = None,
        method: Optional[str] = None,
        protocol: Optional[str] = None,
        status_code: Optional[int] = None,
        cache_status: Optional[str] = None,
        only_blocked: Optional[bool] = None,
        date_prefix: Optional[str] = None,
        start_utc: Optional[str] = None,
        end_utc: Optional[str] = None,
        search: Optional[str] = None,
    ) -> int:
        where_sql, params = self._build_request_where(
            hostname=hostname,
            method=method,
            protocol=protocol,
            status_code=status_code,
            cache_status=cache_status,
            only_blocked=only_blocked,
            date_prefix=date_prefix,
            start_utc=start_utc,
            end_utc=end_utc,
            search=search,
        )
        with self.read_connection() as conn:
            row = conn.execute(
                f"SELECT COUNT(*) AS cnt FROM requests {where_sql}", params
            ).fetchone()
            return int(row["cnt"]) if row else 0

    def get_filtered_request_stats(
        self,
        *,
        hostname: Optional[str] = None,
        method: Optional[str] = None,
        protocol: Optional[str] = None,
        status_code: Optional[int] = None,
        cache_status: Optional[str] = None,
        only_blocked: Optional[bool] = None,
        date_prefix: Optional[str] = None,
        start_utc: Optional[str] = None,
        end_utc: Optional[str] = None,
        search: Optional[str] = None,
    ) -> dict[str, Any]:
        """Compute aggregate KPI counts across the entire filtered SQLite dataset."""
        where_sql, params = self._build_request_where(
            hostname=hostname,
            method=method,
            protocol=protocol,
            status_code=status_code,
            cache_status=cache_status,
            only_blocked=only_blocked,
            date_prefix=date_prefix,
            start_utc=start_utc,
            end_utc=end_utc,
            search=search,
        )
        with self.read_connection() as conn:
            row = conn.execute(
                f"""
                SELECT
                    COUNT(*) AS total_count,
                    COALESCE(SUM(CASE WHEN is_blocked = 1 THEN 1 ELSE 0 END), 0) AS blocked_count,
                    COALESCE(AVG(response_time_ms), 0.0) AS avg_latency_ms,
                    COALESCE(SUM(bytes_sent), 0) AS total_bytes_sent,
                    COALESCE(SUM(CASE WHEN cache_status IN ('HIT', 'STALE-HIT') THEN 1 ELSE 0 END), 0) AS hit_count,
                    COALESCE(SUM(CASE WHEN cache_status = 'MISS' THEN 1 ELSE 0 END), 0) AS miss_count,
                    COALESCE(SUM(CASE WHEN cache_status = 'REVALIDATED' THEN 1 ELSE 0 END), 0) AS revalidated_count,
                    COALESCE(SUM(CASE WHEN cache_status = 'BYPASS' THEN 1 ELSE 0 END), 0) AS bypass_count,
                    COALESCE(SUM(CASE WHEN cache_status = 'TUNNEL' THEN 1 ELSE 0 END), 0) AS tunnel_count,
                    COALESCE(SUM(CASE WHEN cache_status = 'ERROR' THEN 1 ELSE 0 END), 0) AS error_count
                FROM requests {where_sql}
                """,
                params,
            ).fetchone()
        return {
            "total_count": int(row["total_count"]),
            "blocked_count": int(row["blocked_count"]),
            "avg_latency_ms": round(float(row["avg_latency_ms"]), 2),
            "total_bytes_sent": int(row["total_bytes_sent"]),
            "hit_count": int(row["hit_count"]),
            "miss_count": int(row["miss_count"]),
            "revalidated_count": int(row["revalidated_count"]),
            "bypass_count": int(row["bypass_count"]),
            "tunnel_count": int(row["tunnel_count"]),
            "error_count": int(row["error_count"]),
        }

    # ------------------------------------------------------------------
    # Cache Entries CRUD
    # ------------------------------------------------------------------
    def upsert_cache_entry(self, entry: CacheEntryRecord) -> int:
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO cache_entries (
                    cache_key, hostname, url, status_code, response_headers,
                    cache_file, etag, last_modified, cache_control, expires_at,
                    content_length, created_at, last_accessed
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    hostname = excluded.hostname,
                    url = excluded.url,
                    status_code = excluded.status_code,
                    response_headers = excluded.response_headers,
                    cache_file = excluded.cache_file,
                    etag = excluded.etag,
                    last_modified = excluded.last_modified,
                    cache_control = excluded.cache_control,
                    expires_at = excluded.expires_at,
                    content_length = excluded.content_length,
                    created_at = excluded.created_at,
                    last_accessed = excluded.last_accessed
                """,
                (
                    entry.cache_key,
                    entry.hostname,
                    entry.url,
                    entry.status_code,
                    entry.response_headers,
                    entry.cache_file,
                    entry.etag,
                    entry.last_modified,
                    entry.cache_control,
                    entry.expires_at,
                    entry.content_length,
                    entry.created_at,
                    entry.last_accessed,
                ),
            )
            row = conn.execute(
                "SELECT id FROM cache_entries WHERE cache_key = ?",
                (entry.cache_key,),
            ).fetchone()
            return int(row["id"])

    def get_cache_entry(self, cache_key: str) -> Optional[dict[str, Any]]:
        with self.read_connection() as conn:
            row = conn.execute(
                "SELECT * FROM cache_entries WHERE cache_key = ?", (cache_key,)
            ).fetchone()
            return dict(row) if row else None

    def touch_cache_entry(self, cache_key: str, accessed_at: Optional[str] = None) -> None:
        ts = accessed_at or utc_now_iso()
        with self.transaction() as conn:
            conn.execute(
                "UPDATE cache_entries SET last_accessed = ? WHERE cache_key = ?",
                (ts, cache_key),
            )

    def update_cache_validation(
        self,
        cache_key: str,
        *,
        response_headers: str,
        etag: Optional[str],
        last_modified: Optional[str],
        cache_control: Optional[str],
        expires_at: Optional[str],
    ) -> None:
        now = utc_now_iso()
        with self.transaction() as conn:
            conn.execute(
                """
                UPDATE cache_entries
                SET response_headers = ?, etag = ?, last_modified = ?,
                    cache_control = ?, expires_at = ?, last_accessed = ?
                WHERE cache_key = ?
                """,
                (
                    response_headers,
                    etag,
                    last_modified,
                    cache_control,
                    expires_at,
                    now,
                    cache_key,
                ),
            )

    def delete_cache_entry(self, cache_key: str) -> Optional[str]:
        """Delete a cache entry by key and return its cache_file path if found."""
        with self.transaction() as conn:
            row = conn.execute(
                "SELECT cache_file FROM cache_entries WHERE cache_key = ?",
                (cache_key,),
            ).fetchone()
            if not row:
                return None
            cache_file = str(row["cache_file"])
            conn.execute("DELETE FROM cache_entries WHERE cache_key = ?", (cache_key,))
            return cache_file

    def clear_cache_entries(self) -> list[str]:
        """Remove all cache entries and return all associated cache_file paths."""
        with self.transaction() as conn:
            rows = conn.execute("SELECT cache_file FROM cache_entries").fetchall()
            files = [str(r["cache_file"]) for r in rows]
            conn.execute("DELETE FROM cache_entries")
            return files

    def delete_expired_cache_entries(self, now_iso: Optional[str] = None) -> list[tuple[str, str]]:
        """Delete expired cache entries and return list of (cache_key, cache_file)."""
        cutoff = now_iso or utc_now_iso()
        with self.transaction() as conn:
            rows = conn.execute(
                "SELECT cache_key, cache_file FROM cache_entries WHERE expires_at IS NOT NULL AND expires_at <= ?",
                (cutoff,),
            ).fetchall()
            items = [(str(r["cache_key"]), str(r["cache_file"])) for r in rows]
            if items:
                conn.execute(
                    "DELETE FROM cache_entries WHERE expires_at IS NOT NULL AND expires_at <= ?",
                    (cutoff,),
                )
            return items

    def list_cache_entries(
        self, search: Optional[str] = None, limit: int = 500
    ) -> list[dict[str, Any]]:
        with self.read_connection() as conn:
            if search:
                term = f"%{search.strip()}%"
                rows = conn.execute(
                    """
                    SELECT * FROM cache_entries
                    WHERE hostname LIKE ? OR url LIKE ?
                    ORDER BY last_accessed DESC
                    LIMIT ?
                    """,
                    (term, term, int(limit)),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM cache_entries ORDER BY last_accessed DESC LIMIT ?",
                    (int(limit),),
                ).fetchall()
            return [dict(r) for r in rows]

    def get_lru_candidates(self) -> list[dict[str, Any]]:
        """Return cache entries ordered from least-recently-accessed to most-recently-accessed."""
        with self.read_connection() as conn:
            rows = conn.execute(
                "SELECT id, cache_key, cache_file, content_length, last_accessed FROM cache_entries ORDER BY last_accessed ASC, id ASC"
            ).fetchall()
            return [dict(r) for r in rows]

    def get_total_cache_bytes(self) -> int:
        with self.read_connection() as conn:
            row = conn.execute(
                "SELECT COALESCE(SUM(content_length), 0) AS total FROM cache_entries"
            ).fetchone()
            return int(row["total"]) if row else 0

    # ------------------------------------------------------------------
    # Domain Filtering (Blocked & Allowed)
    # ------------------------------------------------------------------
    def list_blocked_domains(self, enabled_only: bool = False) -> list[dict[str, Any]]:
        sql = "SELECT * FROM blocked_domains"
        if enabled_only:
            sql += " WHERE enabled = 1"
        sql += " ORDER BY created_at DESC, domain ASC"
        with self.read_connection() as conn:
            return [dict(r) for r in conn.execute(sql).fetchall()]

    def list_allowed_domains(self, enabled_only: bool = False) -> list[dict[str, Any]]:
        sql = "SELECT * FROM allowed_domains"
        if enabled_only:
            sql += " WHERE enabled = 1"
        sql += " ORDER BY created_at DESC, domain ASC"
        with self.read_connection() as conn:
            return [dict(r) for r in conn.execute(sql).fetchall()]

    def blocked_domain_exists(self, domain: str) -> bool:
        clean_domain = domain.strip().lower().rstrip(".")
        with self.read_connection() as conn:
            row = conn.execute(
                "SELECT 1 FROM blocked_domains WHERE domain = ?", (clean_domain,)
            ).fetchone()
            return row is not None

    def allowed_domain_exists(self, domain: str) -> bool:
        clean_domain = domain.strip().lower().rstrip(".")
        with self.read_connection() as conn:
            row = conn.execute(
                "SELECT 1 FROM allowed_domains WHERE domain = ?", (clean_domain,)
            ).fetchone()
            return row is not None

    def add_blocked_domain(
        self, domain: str, reason: str = "", category: str = "custom", enabled: bool = True
    ) -> int:
        clean_domain = domain.strip().lower().rstrip(".")
        now = utc_now_iso()
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO blocked_domains (domain, reason, category, created_at, enabled)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(domain) DO UPDATE SET
                    reason = excluded.reason,
                    category = excluded.category,
                    enabled = excluded.enabled
                """,
                (clean_domain, reason.strip(), category.strip() or "custom", now, 1 if enabled else 0),
            )
            row = conn.execute(
                "SELECT id FROM blocked_domains WHERE domain = ?", (clean_domain,)
            ).fetchone()
            self._rules_version += 1
            return int(row["id"])

    def bulk_add_blocked_domains(
        self, entries: list[tuple[str, str, str]]
    ) -> int:
        """Insert or update multiple (domain, reason, category) tuples atomically."""
        now = utc_now_iso()
        count = 0
        with self.transaction() as conn:
            for domain, reason, category in entries:
                clean = domain.strip().lower().rstrip(".")
                if not clean:
                    continue
                conn.execute(
                    """
                    INSERT INTO blocked_domains (domain, reason, category, created_at, enabled)
                    VALUES (?, ?, ?, ?, 1)
                    ON CONFLICT(domain) DO UPDATE SET
                        reason = excluded.reason,
                        category = excluded.category,
                        enabled = 1
                    """,
                    (clean, reason.strip(), category.strip() or "custom", now),
                )
                count += 1
            self._rules_version += 1
        return count

    def remove_blocked_domain(self, domain: str) -> bool:
        clean_domain = domain.strip().lower().rstrip(".")
        with self.transaction() as conn:
            cur = conn.execute(
                "DELETE FROM blocked_domains WHERE domain = ?", (clean_domain,)
            )
            self._rules_version += 1
            return cur.rowcount > 0

    def set_blocked_domain_enabled(self, domain: str, enabled: bool) -> bool:
        clean_domain = domain.strip().lower().rstrip(".")
        with self.transaction() as conn:
            cur = conn.execute(
                "UPDATE blocked_domains SET enabled = ? WHERE domain = ?",
                (1 if enabled else 0, clean_domain),
            )
            self._rules_version += 1
            return cur.rowcount > 0

    def add_allowed_domain(
        self, domain: str, reason: str = "", enabled: bool = True
    ) -> int:
        clean_domain = domain.strip().lower().rstrip(".")
        now = utc_now_iso()
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO allowed_domains (domain, reason, created_at, enabled)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(domain) DO UPDATE SET
                    reason = excluded.reason,
                    enabled = excluded.enabled
                """,
                (clean_domain, reason.strip(), now, 1 if enabled else 0),
            )
            row = conn.execute(
                "SELECT id FROM allowed_domains WHERE domain = ?", (clean_domain,)
            ).fetchone()
            self._rules_version += 1
            return int(row["id"])

    def remove_allowed_domain(self, domain: str) -> bool:
        clean_domain = domain.strip().lower().rstrip(".")
        with self.transaction() as conn:
            cur = conn.execute(
                "DELETE FROM allowed_domains WHERE domain = ?", (clean_domain,)
            )
            self._rules_version += 1
            return cur.rowcount > 0

    def set_allowed_domain_enabled(self, domain: str, enabled: bool) -> bool:
        clean_domain = domain.strip().lower().rstrip(".")
        with self.transaction() as conn:
            cur = conn.execute(
                "UPDATE allowed_domains SET enabled = ? WHERE domain = ?",
                (1 if enabled else 0, clean_domain),
            )
            self._rules_version += 1
            return cur.rowcount > 0

    # ------------------------------------------------------------------
    # Security Events
    # ------------------------------------------------------------------
    def list_security_events(self, limit: int = 200) -> list[dict[str, Any]]:
        with self.read_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM security_events ORDER BY timestamp DESC, id DESC LIMIT ?",
                (int(limit),),
            ).fetchall()
            return [dict(r) for r in rows]

    def count_security_events(self) -> int:
        with self.read_connection() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM security_events").fetchone()
            return int(row["cnt"]) if row else 0

    def increment_setting_counter(self, key: str, delta: int = 1) -> int:
        """Atomically increment an integer telemetry counter in proxy_settings."""
        now = utc_now_iso()
        with self.transaction() as conn:
            row = conn.execute(
                "SELECT setting_value FROM proxy_settings WHERE setting_key = ?", (key,)
            ).fetchone()
            try:
                cur_val = int(row["setting_value"]) if row else 0
            except (TypeError, ValueError):
                cur_val = 0
            new_val = max(0, cur_val + int(delta))
            conn.execute(
                """
                INSERT INTO proxy_settings (setting_key, setting_value, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(setting_key) DO UPDATE SET
                    setting_value = excluded.setting_value,
                    updated_at = excluded.updated_at
                """,
                (key, str(new_val), now),
            )
            return new_val

    def get_setting_int(self, key: str, default: int = 0) -> int:
        with self.read_connection() as conn:
            row = conn.execute(
                "SELECT setting_value FROM proxy_settings WHERE setting_key = ?", (key,)
            ).fetchone()
        if not row:
            return default
        try:
            return int(row["setting_value"])
        except (TypeError, ValueError):
            return default

    # ------------------------------------------------------------------
    # Proxy Settings Key-Value Store
    # ------------------------------------------------------------------
    def get_all_settings(self) -> dict[str, str]:
        with self.read_connection() as conn:
            rows = conn.execute("SELECT setting_key, setting_value FROM proxy_settings").fetchall()
            return {str(r["setting_key"]): str(r["setting_value"]) for r in rows}

    def set_setting(self, key: str, value: str) -> None:
        now = utc_now_iso()
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO proxy_settings (setting_key, setting_value, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(setting_key) DO UPDATE SET
                    setting_value = excluded.setting_value,
                    updated_at = excluded.updated_at
                """,
                (key, str(value), now),
            )

    def update_settings_bulk(self, updates: dict[str, str]) -> None:
        now = utc_now_iso()
        with self.transaction() as conn:
            for key, value in updates.items():
                conn.execute(
                    """
                    INSERT INTO proxy_settings (setting_key, setting_value, updated_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT(setting_key) DO UPDATE SET
                        setting_value = excluded.setting_value,
                        updated_at = excluded.updated_at
                    """,
                    (key, str(value), now),
                )

    # ------------------------------------------------------------------
    # Analytics Queries
    # ------------------------------------------------------------------
    def get_daily_analytics(self, days: int = 30) -> list[dict[str, Any]]:
        with self.read_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM analytics_daily ORDER BY date DESC LIMIT ?",
                (int(days),),
            ).fetchall()
            return [dict(r) for r in reversed(rows)]
