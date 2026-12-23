# ProxyCache — Database Design (`data/proxycache.db`)

## 1. Overview

ProxyCache uses **SQLite 3** configured with:
- `PRAGMA journal_mode = WAL` (Write-Ahead Logging) for concurrent reads by the Streamlit dashboard while the proxy server writes request logs and cache updates.
- `PRAGMA synchronous = NORMAL` and `PRAGMA busy_timeout = 5000` for reliability without lock contention.
- `PRAGMA foreign_keys = ON` for relational integrity.
- Parameterized SQL queries across all methods in `database/db_manager.py`.

---

## 2. Entity-Relationship (ER) Diagram

```mermaid
erDiagram
    cache_entries {
        INTEGER id PK
        TEXT cache_key UK
        TEXT hostname
        TEXT url
        INTEGER status_code
        TEXT response_headers
        TEXT cache_file
        TEXT etag
        TEXT last_modified
        TEXT cache_control
        TEXT expires_at
        INTEGER content_length
        TEXT created_at
        TEXT last_accessed
    }

    requests {
        INTEGER id PK
        TEXT timestamp
        TEXT client_ip
        TEXT method
        TEXT hostname
        TEXT path
        INTEGER status_code
        REAL response_time_ms
        INTEGER bytes_received
        INTEGER bytes_sent
        TEXT cache_status
        INTEGER is_blocked
        INTEGER cache_entry_id FK
    }

    security_events {
        INTEGER id PK
        TEXT timestamp
        TEXT client_ip
        TEXT hostname
        TEXT method
        TEXT event_type
        TEXT reason
        TEXT rule_domain
        INTEGER request_id FK
    }

    blocked_domains {
        INTEGER id PK
        TEXT domain UK
        TEXT reason
        TEXT category
        TEXT created_at
        INTEGER enabled
    }

    allowed_domains {
        INTEGER id PK
        TEXT domain UK
        TEXT reason
        TEXT created_at
        INTEGER enabled
    }

    proxy_settings {
        INTEGER id PK
        TEXT setting_key UK
        TEXT setting_value
        TEXT updated_at
    }

    analytics_daily {
        INTEGER id PK
        TEXT date UK
        INTEGER total_requests
        INTEGER cache_hits
        INTEGER cache_misses
        INTEGER blocked_requests
        INTEGER origin_bytes
        INTEGER cached_bytes
        INTEGER bandwidth_saved
    }

    schema_migrations {
        INTEGER version PK
        TEXT name
        TEXT applied_at
    }

    cache_entries ||--o{ requests : "served for"
    requests ||--o{ security_events : "triggers"
```

---

## 3. Indexes & Performance

- `idx_requests_timestamp` (`timestamp DESC`) — fast paginated logs and time-windowed dashboard queries.
- `idx_requests_hostname`, `idx_requests_cache_status`, `idx_requests_is_blocked`, `idx_requests_method` — instant filtering in Live Traffic Monitor.
- `idx_cache_entries_last_accessed` (`last_accessed ASC`) — $O(\log N)$ lookup of LRU eviction victims.
- `idx_blocked_domains_enabled` & `idx_allowed_domains_enabled` — fast policy lookups.
- `idx_analytics_daily_date` — fast daily/weekly/monthly trend aggregation.

---

## 4. Migrations

Schema creation (`database/schema.sql`) and versioned migrations (`database/migrations/001_initial.py`) run automatically on startup via `DatabaseManager.initialize()`, seeding safe RFC 2606 test domain rules and default runtime settings idempotently.
