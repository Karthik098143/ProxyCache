"""Tests for Live Traffic Monitor SQLite filtering, timezone handling, and accurate cache analytics."""

from __future__ import annotations

from datetime import date
from pathlib import Path

from streamlit.testing.v1 import AppTest

from analytics.metrics import MetricsEngine
from database.db_manager import DatabaseManager, date_to_utc_range
from database.models import RequestLog


def _seed_mixed_traffic(db: DatabaseManager) -> None:
    records = [
        RequestLog("2026-12-13T10:00:00Z", "127.0.0.1", "GET", "example.com", "/", 200, 12.0, 500, 500, "MISS", False),
        RequestLog("2026-12-13T10:01:00Z", "127.0.0.1", "GET", "example.com", "/", 200, 1.5, 0, 500, "HIT", False),
        RequestLog("2026-12-13T11:00:00Z", "127.0.0.1", "GET", "www.google.com", "/", 301, 25.0, 300, 300, "MISS", False),
        RequestLog("2026-12-13T12:00:00Z", "127.0.0.1", "CONNECT", "www.wikipedia.org", "www.wikipedia.org:443", 200, 40.0, 2000, 3500, "TUNNEL", False),
        RequestLog("2026-12-14T09:00:00Z", "127.0.0.1", "GET", "example.com", "/v2", 200, 8.0, 120, 500, "REVALIDATED", False),
        RequestLog("2026-12-14T09:05:00Z", "127.0.0.1", "POST", "example.com", "/submit", 200, 18.0, 400, 400, "BYPASS", False),
        RequestLog("2026-12-14T09:10:00Z", "127.0.0.1", "GET", "malware.example.com", "/bad", 403, 1.0, 0, 180, "BLOCKED", True),
    ]
    for rec in records:
        db.log_request(rec)


def test_sqlite_traffic_filters_and_cache_classification(temp_db: DatabaseManager) -> None:
    _seed_mixed_traffic(temp_db)

    # 1. Hostname filter 'example.com' -> ONLY example.com records appear
    ex_rows = temp_db.query_requests(hostname="example.com")
    assert len(ex_rows) == 4
    assert {r["hostname"] for r in ex_rows} == {"example.com"}

    # 2. Date filter '2026-12-13' UTC -> ONLY 2026-12-13 UTC records appear
    s_utc, e_utc = date_to_utc_range(date(2026, 12, 13), tz_mode="UTC")
    d13_rows = temp_db.query_requests(start_utc=s_utc, end_utc=e_utc)
    assert len(d13_rows) == 4
    assert all(r["timestamp"].startswith("2026-12-13") for r in d13_rows)

    # 3. Cache status filter 'HIT' -> ONLY actual HIT requests appear (not REVALIDATED/TUNNEL)
    hit_rows = temp_db.query_requests(cache_status="HIT")
    assert len(hit_rows) == 1
    assert hit_rows[0]["cache_status"] == "HIT"
    assert hit_rows[0]["hostname"] == "example.com"

    # 4. HTTPS CONNECT classified as TUNNEL, never HIT
    tunnel_rows = temp_db.query_requests(cache_status="TUNNEL")
    assert len(tunnel_rows) == 1
    assert tunnel_rows[0]["method"] == "CONNECT"
    assert tunnel_rows[0]["hostname"] == "www.wikipedia.org"

    # 5. Blocked filter & status_code filter
    blk_rows = temp_db.query_requests(only_blocked=True, status_code=403)
    assert len(blk_rows) == 1
    assert blk_rows[0]["hostname"] == "malware.example.com"

    # 6. MetricsEngine does NOT inflate cache_hits with REVALIDATED or TUNNEL
    summary = MetricsEngine(temp_db).get_summary()
    assert summary["cache_hits"] == 1
    assert summary["revalidated_requests"] == 1
    assert summary["cache_misses"] == 2
    assert summary["cache_bypass"] == 1
    assert summary["https_connect_requests"] == 1
    assert summary["eligible_cache_requests"] == 4
    assert summary["cache_hit_ratio"] == 25.0


def test_live_traffic_monitor_ui_filters_refresh_and_clear(tmp_path: Path, monkeypatch) -> None:
    db_file = tmp_path / "traffic_ui.db"
    monkeypatch.setenv("DB_PATH", str(db_file))
    monkeypatch.setenv("CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setenv("LOG_DIR", str(tmp_path / "logs"))
    monkeypatch.setenv("STATUS_FILE", str(tmp_path / "proxy_status.json"))

    db = DatabaseManager(db_file)
    db.initialize(seed_defaults=True)
    _seed_mixed_traffic(db)

    app_path = str(Path(__file__).resolve().parent.parent / "app.py")
    at = AppTest.from_file(app_path, default_timeout=15)
    at.run()
    at.sidebar.radio[0].set_value("Live Traffic Monitor").run()
    assert not at.exception

    # Unfiltered: all 7 rows visible
    assert len(at.dataframe[0].value) == 7

    # Filter hostname example.com -> only example.com rows appear
    host_input = next(t for t in at.text_input if t.key == "tm_host")
    host_input.set_value("example.com").run()
    df_host = at.dataframe[0].value
    assert len(df_host) == 4
    assert set(df_host["hostname"].tolist()) == {"example.com"}

    # Click Refresh Feed -> retains example.com filter
    refresh_btn = next(b for b in at.button if b.key == "tm_refresh_btn")
    refresh_btn.click().run()
    df_after_refresh = at.dataframe[0].value
    assert len(df_after_refresh) == 4
    assert set(df_after_refresh["hostname"].tolist()) == {"example.com"}

    # Combine with date 2026-12-13 (UTC) -> only 2 example.com rows from 2026-12-13
    date_input = next(d for d in at.date_input if d.key == "tm_date")
    date_input.set_value(date(2026, 12, 13)).run()
    df_date = at.dataframe[0].value
    assert len(df_date) == 2
    assert all(ts.startswith("2026-12-13") for ts in df_date["timestamp_display"])

    # Combine with cache status HIT -> only 1 HIT row
    cache_sel = next(s for s in at.selectbox if s.key == "tm_cache")
    cache_sel.set_value("HIT").run()
    df_hit = at.dataframe[0].value
    assert len(df_hit) == 1
    assert df_hit["cache_status"].iloc[0] == "HIT"
    # Verify Matching Events KPI shows 1
    assert ">1<" in "\n".join(m.value for m in at.markdown)

    # Clear Filters -> all 7 records appear again
    clear_btn = next(b for b in at.button if b.key == "tm_clear_btn")
    clear_btn.click().run()
    assert not at.exception
    assert len(at.dataframe[0].value) == 7
