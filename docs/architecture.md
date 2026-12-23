# ProxyCache — System Architecture & Technical Design

## 1. High-Level System Architecture

ProxyCache separates networking, caching, security enforcement, persistence, analytics, and presentation into clean, loosely coupled Python packages sharing a WAL-enabled SQLite database (`data/proxycache.db`) and local disk cache (`data/cache/`).

```mermaid
flowchart TB
    Client["Client Browser / curl / App"] -->|HTTP or HTTPS CONNECT| Proxy["AsyncProxyServer (proxy/server.py)"]

    subgraph SecurityLayer["Security & Validation Layer"]
        ReqVal["RequestValidator\n(Smuggling & ACL)"]
        DomFilter["DomainFilter\n(Allowlist / Blocklist)"]
        DNSVal["DNSValidator\n(Private IP & Rebinding Guard)"]
        SecLog["SecurityLogger"]
    end

    subgraph ProxyPipeline["Request Processing"]
        Parser["RequestParser"]
        HTTP["HTTPHandler"]
        Tunnel["HTTPSTunnelHandler"]
        Resp["ResponseHandler"]
    end

    subgraph CacheEngine["Intelligent Cache Engine"]
        CacheMgr["CacheManager"]
        Policy["CachePolicy\n(Cache-Control / Expires)"]
        Validator["CacheValidator\n(ETag / Last-Modified / 304)"]
        Storage["CacheStorage\n(Atomic Disk Files)"]
        Evictor["LRUEvictor"]
    end

    subgraph DataLayer["Persistence & Analytics"]
        DB["DatabaseManager (SQLite WAL)"]
        Metrics["MetricsEngine & BandwidthAnalytics"]
        Dashboard["Streamlit Enterprise Dashboard (app.py)"]
    end

    Proxy --> Parser --> ReqVal
    ReqVal -->|HTTP| HTTP
    ReqVal -->|CONNECT| Tunnel
    HTTP --> DomFilter --> DNSVal
    Tunnel --> DomFilter --> DNSVal
    HTTP --> CacheMgr
    CacheMgr --> Policy
    CacheMgr --> Validator
    CacheMgr --> Storage
    CacheMgr --> Evictor
    HTTP --> Resp --> Client
    DNSVal -->|Pinned IP| Origin["Upstream Origin Server"]
    Tunnel -->|Opaque TCP Relay| Origin
    HTTP --> DB
    Tunnel --> DB
    SecLog --> DB
    CacheMgr --> DB
    Dashboard --> Metrics --> DB
    Dashboard --> CacheMgr
    Dashboard --> DomFilter
```

---

## 2. Data Flow Diagram (DFD)

```mermaid
flowchart LR
    C((Client)) -->|1. Raw HTTP / CONNECT| P[Proxy Request Parser]
    P -->|2. Validated Request| F{Domain & IP Policy}
    F -->|Blocked 403| SE[(security_events + requests)]
    F -->|Allowed HTTP| CL{Cache Lookup}
    CL -->|FRESH HIT| Disk[(data/cache/*.bin)]
    Disk -->|Cached Payload| C
    CL -->|REVALIDATE| O((Origin Server))
    CL -->|MISS / BYPASS| O
    O -->|304 Not Modified| CV[Cache Validator]
    CV -->|Updated Metadata| DB[(proxycache.db)]
    O -->|200 OK| CS[Cache Storage + LRU]
    CS --> DB
    O -->|HTTP Response| C
    F -->|Allowed CONNECT| T[Bidirectional Tunnel]
    T <-->|Encrypted TLS Bytes| O
    T -->|Tunnel Stats| DB
```

---

## 3. Use Case Diagram

```mermaid
flowchart LR
    User(["Network Client"])
    Admin(["Security / Proxy Administrator"])

    subgraph System["ProxyCache System"]
        UC1(["Browse HTTP via Forward Cache"])
        UC2(["Tunnel HTTPS via CONNECT"])
        UC3(["Monitor Live Traffic & KPIs"])
        UC4(["Inspect & Purge Cache Objects"])
        UC5(["Manage Blocked & Trusted Domains"])
        UC6(["Analyze & Export Bandwidth CSV"])
        UC7(["Configure Proxy Limits & Logging"])
    end

    User --> UC1
    User --> UC2
    Admin --> UC3
    Admin --> UC4
    Admin --> UC5
    Admin --> UC6
    Admin --> UC7
```

---

## 4. Module Descriptions

| Module | Responsibility |
| :--- | :--- |
| `config/settings.py` | Loads `.env` and SQLite settings, validates bounds, creates `data/` directories. |
| `config/logging_config.py` | Configures rotating application (`proxycache.log`) and security (`security.log`) logs. |
| `proxy/server.py` | Asyncio TCP listener, persistent connection loop, concurrency semaphore, live settings sync, graceful shutdown. |
| `proxy/request_parser.py` | Parses absolute-form, authority-form (`CONNECT`), and origin-form HTTP/1.1 requests and chunked/length bodies. |
| `proxy/response_handler.py` | Reads origin HTTP responses (chunked, content-length, close-delimited) and builds `Via`/`X-Cache` responses. |
| `proxy/http_handler.py` | Orchestrates domain checks, cache lookup, DNS validation, upstream fetch, 304 merging, and DB logging. |
| `proxy/https_tunnel.py` | Implements `HTTP CONNECT` validation, `200 Connection Established`, and concurrent bidirectional byte relay. |
| `proxy/connection_manager.py` | Tracks active tasks, enforces max connections, and writes `data/proxy_status.json` heartbeats. |
| `cache/cache_policy.py` | Evaluates cacheable methods/status codes, `Cache-Control`, `Expires`, `Set-Cookie`, `Range`, `Vary`, and `Authorization`. |
| `cache/cache_storage.py` | Atomic `.tmp` -> `os.replace` writes of cached response bodies and `.vary.json` header snapshots. |
| `cache/cache_validator.py` | Determines `FRESH`, `REVALIDATE` (`If-None-Match`, `If-Modified-Since`), or `EXPIRED`, and merges `304` headers. |
| `cache/eviction.py` | Enforces `MAX_CACHE_SIZE_MB` by evicting oldest `last_accessed` records from SQLite and disk. |
| `cache/cache_manager.py` | Unified cache interface connecting policy, storage, validation, eviction, and `DatabaseManager`. |
| `security/domain_filter.py` | Subdomain-safe allowlist/blocklist evaluator with longest-match + allowlist tiebreaker precedence. |
| `security/dns_validator.py` | Async DNS lookup + IPv4/IPv6/mapped-IPv4 validation + pinned sockaddr against DNS rebinding. |
| `security/request_validator.py` | Client CIDR ACLs, HTTP smuggling (`CL`+`TE` conflict, duplicate `Host`), and host mismatch checks. |
| `database/db_manager.py` | Thread-safe SQLite WAL connection manager, atomic transactions, schema migrations, and queries. |
| `analytics/*` | Computes hit ratio, origin vs cached bytes, savings %, daily/weekly/monthly trends, and CSV exports. |
| `dashboard/*` & `app.py` | 7-page dark enterprise Streamlit UI with Plotly visualizations and live backend controls. |

---

## 5. HTTP Caching & ETag Validation Explained

```mermaid
sequenceDiagram
    participant C as Client
    participant P as ProxyCache
    participant O as Origin Server

    C->>P: GET http://cdn.example.com/app.css
    P->>P: Cache Lookup (MISS)
    P->>O: GET /app.css
    O-->>P: 200 OK (ETag: "v1", Cache-Control: max-age=60)
    P->>P: Store body on disk + metadata in SQLite
    P-->>C: 200 OK (X-Cache: MISS)

    Note over C,P: Within 60s (Freshness window)
    C->>P: GET http://cdn.example.com/app.css
    P->>P: Cache Lookup (FRESH HIT)
    P-->>C: 200 OK from disk (X-Cache: HIT, 0 origin bytes)

    Note over C,O: After 60s (Stale entry with ETag)
    C->>P: GET http://cdn.example.com/app.css
    P->>O: GET /app.css (If-None-Match: "v1")
    O-->>P: 304 Not Modified (Cache-Control: max-age=60)
    P->>P: Merge headers, refresh expires_at
    P-->>C: 200 OK from disk (X-Cache: REVALIDATED)
```

### Algorithm Explanations
1. **Freshness Calculation:** `s-maxage` > `max-age` > `Expires - Date` > `DEFAULT_CACHE_TTL`. `Cache-Control: no-cache` forces `expires_at = now` so the object is stored yet revalidated before serving. `no-store`, `private`, `Set-Cookie`, `Range`, and `Vary: *` are never stored.
2. **LRU Eviction:** Before storing a new object of size $S$, if `SUM(content_length) + S > max_cache_size_bytes`, `LRUEvictor` queries `cache_entries ORDER BY last_accessed ASC, id ASC` and deletes both SQLite rows and `.bin` disk files until capacity fits.

---

## 6. HTTPS CONNECT Tunnelling Explained

```mermaid
sequenceDiagram
    participant C as Client Browser
    participant P as ProxyCache
    participant S as HTTPS Server (:443)

    C->>P: CONNECT server.example:443 HTTP/1.1
    P->>P: DomainFilter + DNSValidator (Validate IP & Port)
    P->>S: TCP Connect (Pinned Validated IP)
    S-->>P: TCP Handshake Complete
    P-->>C: 200 Connection Established
    C<<->>S: End-to-End Encrypted TLS Handshake & Application Data (Relayed Opaquely)
```

- **Security Guarantee:** ProxyCache **does not** decrypt TLS, perform MITM inspection, or generate fake certificates. Because TLS ciphertext is opaque, HTTPS responses are never cached and HTTPS tunnel bytes are reported separately from HTTP cache savings.

---

## 7. Security Filtering & DNS Rebinding Protection

1. **Client ACL:** Rejects client sockets outside `ALLOWED_CLIENT_NETWORKS` (default `127.0.0.0/8, ::1/128`).
2. **Request Smuggling Guard:** Rejects requests combining `Transfer-Encoding` and `Content-Length`, conflicting `Content-Length` values, multiple `Host` headers, or `Host` mismatches with the request URI.
3. **Domain Precedence Policy:** Matches exact or strict subdomain boundaries (`host == rule` or `host.endswith("." + rule)`). Longest (most specific) rule wins; on equal length, `allowed_domains` overrides `blocked_domains`.
4. **SSRF & DNS Rebinding Mitigation:** `DNSValidator.resolve_and_validate()` resolves all A/AAAA records asynchronously, unwraps IPv4-mapped IPv6 (`::ffff:127.0.0.1`), blocks loopback (`127.0.0.0/8`, `::1`), private (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`), link-local (`169.254.0.0/16`, `fe80::/10`), and multicast/unspecified IPs, and pins the upstream TCP connection to the validated IP address.
