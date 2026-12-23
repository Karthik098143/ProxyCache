# ProxyCache — Automated Testing Report

## 1. Test Environment

- **OS:** Windows (`win32`)
- **Python:** `3.12.10` (`ProxyCache\.venv\Scripts\python.exe`)
- **Test Runner:** `pytest 9.2.0` + `pytest-asyncio 1.5.0`
- **Network Isolation:** All proxy/origin tests run against deterministic local `asyncio` mock HTTP and TCP echo servers (`tests/mock_origin.py`) with zero dependency on public internet hosts.

---

## 2. Observed Test Execution Summary

Command executed:
```powershell
ProxyCache\.venv\Scripts\python.exe -m pytest -c ProxyCache\pytest.ini ProxyCache\tests -v
```

| Metric | Count |
| :--- | :---: |
| **Total Tests** | **17** |
| **Passed** | **17** |
| **Failed** | **0** |
| **Skipped** | **0** |
| **Execution Time** | **24.14s** |

---

## 3. Requirement Coverage Matrix

| # | Required Test Area | Implemented Test Function | Status |
| :-: | :--- | :--- | :---: |
| 1 | HTTP GET forwarding | `test_http_get_head_post_forwarding` | PASSED |
| 2 | HTTP HEAD forwarding | `test_http_get_head_post_forwarding` | PASSED |
| 3 | HTTP POST forwarding | `test_http_get_head_post_forwarding` | PASSED |
| 4 | PUT/DELETE/OPTIONS & keep-alive | `test_put_delete_options_and_keep_alive` | PASSED |
| 5 | HTTP cache miss | `test_cache_miss_hit_and_clearing` | PASSED |
| 6 | HTTP cache hit | `test_cache_miss_hit_and_clearing` | PASSED |
| 7 | ETag validation (`304`) | `test_etag_and_last_modified_revalidation` | PASSED |
| 8 | Last-Modified validation (`304`) | `test_etag_and_last_modified_revalidation` | PASSED |
| 9 | Cache-Control `max-age` | `test_no_store_and_expiration` | PASSED |
| 10 | Cache-Control `no-store` / `private` / `Set-Cookie` / `Vary` | `test_no_store_and_expiration`, `test_private_set_cookie_and_vary_policies` | PASSED |
| 11 | Cache expiration | `test_no_store_and_expiration` | PASSED |
| 12 | LRU eviction | `test_lru_eviction` | PASSED |
| 13 | HTTPS CONNECT | `test_https_connect_and_bidirectional_tunnel` | PASSED |
| 14 | Bidirectional tunnel | `test_https_connect_and_bidirectional_tunnel` | PASSED |
| 15 | Blocked domain & subdomain | `test_blocked_and_allowed_domains` | PASSED |
| 16 | Allowed domain precedence | `test_blocked_and_allowed_domains` | PASSED |
| 17 | Private/Loopback/Link-local IP rejection | `test_private_ip_and_dns_rebinding_protection` | PASSED |
| 18 | DNS rebinding protection | `test_private_ip_and_dns_rebinding_protection` | PASSED |
| 19 | Invalid HTTP & request smuggling | `test_invalid_http_and_smuggling_rejection` | PASSED |
| 20 | Database & cache persistence | `test_database_and_cache_persistence_across_restarts` | PASSED |
| 21 | Concurrent clients (15 parallel) | `test_concurrent_clients` | PASSED |
| 22 | Bandwidth calculation & zero denominators | `test_bandwidth_calculations_and_zero_denominators` | PASSED |
| 23 | Dashboard data & Streamlit AppTest (all 7 pages) | `test_dashboard_data_and_csv_exports`, `test_streamlit_dashboard_renders_all_pages` | PASSED |
| 24 | Cache clearing | `test_cache_miss_hit_and_clearing` | PASSED |
| 25 | Connection timeout (`504`) & graceful shutdown | `test_connection_timeout_and_graceful_shutdown` | PASSED |

---

## 4. Issues Found & Resolved During QA

1. **Runtime Settings Override During Startup:** `AsyncProxyServer._heartbeat_loop()` initially re-applied SQLite `proxy_settings` defaults unconditionally on the first tick, overwriting constructor overrides (`connection_timeout` and `update_limits`). Resolved by tracking `_initial_db_settings` and only applying keys modified in SQLite after startup.
2. **IPv6 Host Header Bracket Parsing:** `RequestValidator.validate_headers()` previously split `Host` on the first `:` character, truncating `[::1]:8080` to `[`. Resolved by parsing bracketed IPv6 literals cleanly before stripping optional ports.
