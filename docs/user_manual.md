# ProxyCache — User Manual, Setup & Viva Guide

## 1. Windows Installation Instructions

1. Open PowerShell and navigate to the `ProxyCache` directory:
   ```powershell
   cd C:\Users\ADMIN\Downloads\ProxyCache
   ```
2. Run the automated setup script (or execute commands manually):
   ```powershell
   .\setup_windows.ps1
   ```
   Manual alternative:
   ```powershell
   python -m venv --system-site-packages .venv
   .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   Copy-Item .env.example .env
   ```

---

## 2. Execution Instructions

Open **two separate PowerShell terminals** inside `ProxyCache\`:

### Terminal 1 — Proxy Server
```powershell
.\.venv\Scripts\python.exe main.py
```
Expected output:
```text
[ProxyCache] Server running on 127.0.0.1:8080 (Ctrl+C to stop)
```

### Terminal 2 — Administration Dashboard
```powershell
.\.venv\Scripts\python.exe -m streamlit run app.py
```
Open **`http://localhost:8501`** in your browser.

---

## 3. Browser, System Proxy & `curl` Configuration

### Option A — Windows 11 System / Browser Proxy (Chrome, Edge)
1. Open **Windows Settings → Network & internet → Proxy → Manual proxy setup → Edit**.
2. Toggle **Use a proxy server** to **On**.
3. Enter IP `127.0.0.1` and Port `8080`, then click **Save** (turn it back Off when finished testing).

### Option B — Testing with `curl`
Configure `curl.exe` directly via `-x http://127.0.0.1:8080`:

```powershell
# Forward HTTP GET (first request: X-Cache: MISS, second: X-Cache: HIT)
curl.exe -i -x http://127.0.0.1:8080 http://example.com/

# Test Blocked Domain (returns 403 Forbidden)
curl.exe -i -x http://127.0.0.1:8080 http://malware.example.com/

# Test Private IP Protection (returns 403 Forbidden)
curl.exe -i -x http://127.0.0.1:8080 http://127.0.0.1:8080/

# Test HTTPS CONNECT Tunnel
curl.exe -i -x http://127.0.0.1:8080 https://example.com/
```

---

## 4. Dashboard Pages & Results Guide

1. **Overview Dashboard:** Displays live server status (`ONLINE`/`OFFLINE`), `127.0.0.1:8080`, active connections, 6 KPI cards, and 5 interactive Plotly charts (traffic timeline, cache hits vs misses, bandwidth savings, status distribution, security events).
2. **Live Traffic Monitor:** Filter traffic by date, hostname, method, status code, cache status, and blocked status.
3. **Cache Management:** Inspect stored objects, response headers, `ETag`, `Expires`, remove individual entries, or purge the entire cache.
4. **Security Center:** Add/remove/toggle blocked and trusted domains, enable/disable filtering, and export security events to CSV.
5. **Bandwidth Analytics:** View Origin vs Cached vs Saved bandwidth, separated HTTPS tunnel volume, daily/weekly/monthly charts, and export CSV reports.
6. **Request Logs:** Search, sort, paginate, inspect JSON details, and export request logs to CSV.
7. **Proxy Testing Console:** Send safe HTTP `GET`, `HEAD`, or `POST` requests through `127.0.0.1:8080` and inspect headers, latency, and `X-Cache` state.
8. **Proxy Configuration:** Update cache limits, TTL, timeouts, concurrency, and logging level with built-in safety validation.

---

## 5. College Project Demonstration & Viva Guide

### Recommended Live Demo Flow (5 Minutes)
1. **Start Both Processes:** Launch `python main.py` and `streamlit run app.py`. Show the Overview Dashboard indicating `PROXY ONLINE` on `127.0.0.1:8080`.
2. **Demonstrate Cache MISS -> HIT:** Run `curl -i -x http://127.0.0.1:8080 http://example.com/` twice. Highlight `X-Cache: MISS` on the first response and `X-Cache: HIT` on the second, then show the Cache Management page listing the stored file and `ETag`/`Cache-Control`.
3. **Demonstrate Security Blocking:** Request `http://malware.example.com/` -> show `403 Forbidden` and the recorded event in Security Center. Request `http://127.0.0.1:8080/` -> show SSRF private-IP blocking.
4. **Demonstrate HTTPS CONNECT:** Request `https://example.com/` -> explain that `200 Connection Established` creates an opaque end-to-end TLS tunnel without decrypting traffic.
5. **Demonstrate Automated Testing:** Run `.\.venv\Scripts\python.exe -m pytest -c pytest.ini tests -v` and show all tests passing against deterministic local mock servers.

### Common Viva Questions & Answers
- **Q: Why doesn't ProxyCache cache HTTPS pages?**  
  A: ProxyCache implements `HTTP CONNECT` tunnelling to preserve end-to-end TLS encryption. Decrypting HTTPS requires TLS interception with synthetic root CAs, which ProxyCache intentionally avoids for security and privacy.
- **Q: How does conditional caching save bandwidth after expiration?**  
  A: When a cached entry expires, ProxyCache sends `If-None-Match` (`ETag`) or `If-Modified-Since` (`Last-Modified`) to the origin. If the origin replies `304 Not Modified`, ProxyCache reuses the cached payload from disk without re-downloading the body.
- **Q: How do you prevent DNS rebinding attacks?**  
  A: `DNSValidator` resolves DNS once, validates every returned IP against private/loopback/link-local blocks (including IPv4-mapped IPv6), and passes the validated IP directly to `asyncio.open_connection()` so no second DNS lookup can swap in `127.0.0.1` or `10.x.x.x`.
- **Q: How do the proxy server and Streamlit dashboard share data safely?**  
  A: Both processes connect to `data/proxycache.db` using SQLite **WAL mode** (`PRAGMA journal_mode=WAL`) with busy timeouts and parameterized transactions.
