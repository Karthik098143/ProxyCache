"""Tests for India Standard Time (IST / UTC+05:30) dashboard formatting and filtering."""

from __future__ import annotations

from datetime import date
from pathlib import Path

from streamlit.testing.v1 import AppTest

from dashboard.theme import format_bucket_ist, format_timestamp_ist
from database.db_manager import DatabaseManager, date_to_utc_range
from database.models import RequestLog


def test_ist_formatting_and_utc_range_conversion() -> None:
    assert format_timestamp_ist("2026-12-15T08:30:00Z") == "2026-12-15 14:00:00 IST"
    # Midnight rollover: 19:00 UTC on Dec 14 is 00:30 IST on Dec 15
    assert format_timestamp_ist("2026-12-14T19:00:00Z") == "2026-12-15 00:30:00 IST"
    assert format_bucket_ist("2026-12-14T19:00") == "2026-12-15 00:30"

    start_utc, end_utc = date_to_utc_range(date(2026, 12, 15), tz_mode="IST")
    assert start_utc == "2026-12-14T18:30:00Z"
    assert end_utc == "2026-12-15T18:30:00Z"


def test_dashboard_defaults_to_ist_and_filters_ist_day(tmp_path: Path, monkeypatch) -> None:
    db_file = tmp_path / "ist_dash.db"
    monkeypatch.setenv("DB_PATH", str(db_file))
    monkeypatch.setenv("CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setenv("LOG_DIR", str(tmp_path / "logs"))
    monkeypatch.setenv("STATUS_FILE", str(tmp_path / "proxy_status.json"))

    db = DatabaseManager(db_file)
    db.initialize(seed_defaults=True)
    # 18:00 UTC Dec 14 -> 23:30 IST Dec 14; 19:00 UTC Dec 14 -> 00:30 IST Dec 15
    db.log_request(
        RequestLog("2026-12-14T18:00:00Z", "127.0.0.1", "GET", "dec14-ist.test", "/", 200, 3.0, 100, 100, "MISS", False)
    )
    db.log_request(
        RequestLog("2026-12-14T19:00:00Z", "127.0.0.1", "GET", "dec15-ist.test", "/", 200, 1.0, 0, 100, "HIT", False)
    )

    app_path = str(Path(__file__).resolve().parent.parent / "app.py")
    at = AppTest.from_file(app_path, default_timeout=15)
    at.run()
    assert not at.exception
    assert any("IST" in cap.value for cap in at.sidebar.caption)

    at.sidebar.radio[0].set_value("Live Traffic Monitor").run()
    assert not at.exception
    tz_sel = next(s for s in at.selectbox if s.key == "tm_tz")
    assert tz_sel.value == "IST"

    # Filtering by IST date Dec 15 selects only the 19:00 UTC (00:30 IST Dec 15) row
    from_d = next(d for d in at.date_input if d.key == "tm_date")
    from_d.set_value(date(2026, 12, 15)).run()
    df_ist = at.dataframe[0].value
    assert len(df_ist) == 1
    assert df_ist["hostname"].iloc[0] == "dec15-ist.test"
    assert df_ist["timestamp_display"].iloc[0] == "2026-12-15 00:30:00 IST"
