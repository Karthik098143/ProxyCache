# ProxyCache — Enterprise Forward HTTP/HTTPS Caching Proxy Server

**Full Title:** Forward HTTP/HTTPS Caching Proxy Server with Content Filtering & Bandwidth Savings  
**Category:** Computer Networks / Python / Network Security / Web Application  

---

## 1. Abstract

**ProxyCache** is an asynchronous, enterprise-grade forward HTTP/1.1 and HTTPS proxy server built with Python `asyncio`, SQLite (WAL mode), and a dark-themed Streamlit administration dashboard. It intercepts client HTTP traffic, validates destination hosts against a database-driven domain filter and SSRF/DNS-rebinding IP validator, caches eligible static web objects with RFC-aligned freshness and conditional revalidation (`ETag` / `Last-Modified` / `Cache-Control` / `Expires`) and LRU eviction, tunnels encrypted HTTPS traffic end-to-end via `HTTP CONNECT` without TLS interception, and calculates real-time bandwidth savings and traffic analytics.

---

## 2. Problem Statement

Modern networks repeatedly download identical static assets (CSS, JavaScript, images, fonts, HTML), wasting WAN bandwidth and increasing latency. At the same time, unmanaged outbound network access exposes clients to malicious domains and internal SSRF/DNS-rebinding risks, while transparent TLS interception breaks end-to-end encryption trust. Organizations and educational labs need a lightweight, inspectable forward proxy that saves bandwidth on plain HTTP traffic, preserves end-to-end HTTPS encryption, enforces domain and IP security policies, and exposes live operational telemetry.

---

## 3. Project Objectives

1. Implement a real, multi-client asynchronous forward HTTP/1.1 proxy server using Python `asyncio` streams.
2. Cache eligible static HTTP responses on disk with SQLite metadata indexing, conditional revalidation (`304 Not Modified`), and LRU eviction.
3. Implement an end-to-end encrypted `HTTPS CONNECT` tunnel without fake certificates or TLS decryption.
4. Enforce database-driven domain blocklist/allowlist policies, private/loopback/link-local IP rejection, port validation, and DNS rebinding mitigation.
5. Persist request logs, cache metadata, domain rules, configuration, and daily bandwidth aggregates in SQLite (`data/proxycache.db`).
6. Deliver a real-time Streamlit + Plotly enterprise administration dashboard connected directly to the shared backend and database.
7. Verify correctness with an automated `pytest` suite using deterministic local mock origin servers.

---

## 4. Existing System vs. Proposed System

| Aspect | Existing Basic Proxies | Proposed System (**ProxyCache**) |
| :--- | :--- | :--- |
| **Concurrency** | Thread-per-connection blocking I/O | Non-blocking `asyncio` event loop with semaphore bounds |
| **Caching** | None or naive URL-only memory dict | Disk + SQLite persistence, `Cache-Control`, `ETag`, `Last-Modified`, `Vary`, LRU eviction |
| **HTTPS Handling** | Either unsupported or invasive MITM certs | Genuine `HTTP CONNECT` bidirectional tunnel preserving end-to-end TLS |
| **Security** | Static config file, vulnerable to SSRF | Dynamic SQLite allowlist/blocklist + IP-pinned DNS rebinding protection + smuggling checks |
| **Observability** | Plain text log files only | Live Streamlit cybersecurity UI with Plotly charts, cache inspector, and CSV exports |

---

## 5. Quick Start (Windows)

### Prerequisites
- Python **3.10+** (verified on Python `3.12.10`)
- Windows PowerShell

### Automated Setup
```powershell
cd ProxyCache
.\setup_windows.ps1
```

### Manual Setup
```powershell
cd ProxyCache
python -m venv --system-site-packages .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Copy-Item .env.example .env
```

Database initialization (`data/proxycache.db` in SQLite WAL mode with schema migrations and default tables) runs automatically when starting either `main.py` or `app.py`.

### Running the Application (Two Terminals)

**Terminal 1 — Start the Forward Proxy Server (`127.0.0.1:8080`):**
```powershell
cd ProxyCache
.\.venv\Scripts\python.exe main.py
```

**Terminal 2 — Start the Streamlit Admin Dashboard (`http://localhost:8501`):**
```powershell
cd ProxyCache
.\.venv\Scripts\python.exe -m streamlit run app.py
```

### Browser & System Proxy Configuration (Windows 11)
- Open **Windows Settings → Network & internet → Proxy → Manual proxy setup → Edit**
- Turn **Use a proxy server** **On**
- Set **Proxy IP address** to `127.0.0.1` and **Port** to `8080`, then save
- For terminal/CLI verification without changing system settings, use `curl.exe -i -x http://127.0.0.1:8080 ...`

### Quick Demonstration Commands
```powershell
# 1. HTTP Forward & Caching (first: X-Cache: MISS, second: X-Cache: HIT)
curl.exe -i -x http://127.0.0.1:8080 http://example.com/

# 2. HTTPS CONNECT End-to-End Tunnel (returns HTTP/1.1 200 Connection Established)
curl.exe -i -x http://127.0.0.1:8080 https://example.com/

# 3. Domain Blocklist & Private-IP SSRF Protection (returns HTTP/1.1 403 Forbidden)
curl.exe -i -x http://127.0.0.1:8080 http://malware.example.com/
curl.exe -i -x http://127.0.0.1:8080 http://127.0.0.1:8080/
```

### Running Automated Tests & Benchmarks
```powershell
cd ProxyCache
.\.venv\Scripts\python.exe -m pytest -c pytest.ini tests -v
.\.venv\Scripts\python.exe scripts\benchmark.py --tag latest
```

---

## 6. Project Structure

```text
ProxyCache/
├── app.py                   # Streamlit dashboard entry point
├── main.py                  # Async proxy server entry point
├── requirements.txt         # Python dependencies
├── pytest.ini               # Pytest asyncio configuration
├── setup_windows.ps1        # Windows setup helper script
├── .env.example             # Sample environment configuration
├── config/                  # Settings loader & rotating log configuration
├── proxy/                   # Async server, HTTP parser/handler, HTTPS CONNECT tunnel
├── cache/                   # Policy engine, atomic disk storage, validator, LRU eviction
├── security/                # Domain filter, DNS/IP validator, request smuggling guard
├── database/                # SQLite WAL manager, models, schema.sql, migrations
├── analytics/               # Real-time metrics, daily/weekly/monthly trends, CSV export
├── dashboard/               # Enterprise dark theme + 8 interactive Streamlit modules
├── data/                    # Runtime cache payloads, logs, proxycache.db (auto-created)
├── scripts/                 # Deterministic local Phase 5 benchmark runner
├── tests/                   # Local mock origin servers & automated pytest suite
└── docs/                    # Architecture, DB ER design, user manual, testing report
```

---

## 7. Detailed Documentation

- [System Architecture, Diagrams & Algorithms](docs/architecture.md)
- [Database Design & ER Diagram](docs/database_design.md)
- [Installation, User Manual & Viva Demonstration Guide](docs/user_manual.md)
- [Automated Testing Report](docs/testing_report.md)

---

## 8. Limitations

- **Encrypted HTTPS Bodies:** Because ProxyCache preserves end-to-end TLS encryption via `HTTP CONNECT` without MITM decryption or synthetic CA certificates, HTTPS payloads cannot be inspected or cached.
- **Manual Threat Intelligence:** The domain blocklist is administrator-maintained (with safe RFC 2606 test defaults) and is not a replacement for live commercial threat feeds or endpoint antivirus.
- **Single-Node Storage:** Cache files and SQLite state reside on local disk, intended for single-host or departmental deployments.

---

## 9. Future Enhancements

- External threat-feed import (e.g., periodic blocklist sync from verified feeds).
- Prometheus `/metrics` endpoint for external observability stacks.
- Optional Proxy-Authorization (`Basic` / token) authentication for multi-user environments.
- Distributed Redis cache index for clustered multi-node proxy deployments.

---

## 10. Conclusion

ProxyCache demonstrates a production-patterned network proxy combining asynchronous I/O, RFC-aware HTTP caching, end-to-end encrypted HTTPS tunnelling, defense-in-depth SSRF/DNS-rebinding mitigation, persistent SQLite telemetry, and a real-time Streamlit control plane.
