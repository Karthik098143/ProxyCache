"""Integration tests for Streamlit dashboard pages and backend data sync."""

from __future__ import annotations

from pathlib import Path

from streamlit.testing.v1 import AppTest

from database.db_manager import DatabaseManager, utc_now_iso
from database.models import RequestLog


def test_streamlit_dashboard_renders_all_pages(tmp_path: Path, monkeypatch) -> None:
    db_file = tmp_path / "dash.db"
    cache_dir = tmp_path / "cache"
    log_dir = tmp_path / "logs"
    status_file = tmp_path / "proxy_status.json"

    monkeypatch.setenv("DB_PATH", str(db_file))
    monkeypatch.setenv("CACHE_DIR", str(cache_dir))
    monkeypatch.setenv("LOG_DIR", str(log_dir))
    monkeypatch.setenv("STATUS_FILE", str(status_file))

    db = DatabaseManager(db_file)
    db.initialize(seed_defaults=True)
    db.log_request(
        RequestLog(
            timestamp=utc_now_iso(),
            client_ip="127.0.0.1",
            method="GET",
            hostname="integration.example.test",
            path="/index.html",
            status_code=200,
            response_time_ms=5.0,
            bytes_received=0,
            bytes_sent=512,
            cache_status="HIT",
        )
    )

    app_path = str(Path(__file__).resolve().parent.parent / "app.py")
    at = AppTest.from_file(app_path, default_timeout=15)
    at.run()
    assert not at.exception

    # Cycle through every dashboard page in sidebar radio
    pages = [
        "Live Traffic Monitor",
        "Cache Management",
        "Security Center",
        "Bandwidth Analytics",
        "Request Logs",
        "Proxy Testing Console",
        "Proxy Configuration",
        "Overview Dashboard",
    ]
    for page_name in pages:
        at.sidebar.radio[0].set_value(page_name).run()
        assert not at.exception, f"Dashboard exception on page '{page_name}': {at.exception}"
        for md in at.markdown:
            assert "\n\n    <div" not in md.value, f"Raw indented HTML block found on '{page_name}'"


def test_security_center_counts_toggle_and_tables_sync(tmp_path: Path, monkeypatch) -> None:
    db_file = tmp_path / "sec_dash.db"
    monkeypatch.setenv("DB_PATH", str(db_file))
    monkeypatch.setenv("CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setenv("LOG_DIR", str(tmp_path / "logs"))
    monkeypatch.setenv("STATUS_FILE", str(tmp_path / "proxy_status.json"))

    db = DatabaseManager(db_file)
    db.initialize(seed_defaults=True)
    db.add_blocked_domain("custom-block.example.test", reason="UI test", category="malware")
    expected_blocked = len(db.list_blocked_domains())
    expected_allowed = len(db.list_allowed_domains())

    app_path = str(Path(__file__).resolve().parent.parent / "app.py")
    at = AppTest.from_file(app_path, default_timeout=15)
    at.run()
    at.sidebar.radio[0].set_value("Security Center").run()
    assert not at.exception

    # Verify KPI HTML contains exact DB counts and ENABLED status (no raw HTML blank lines)
    kpi_html = "\n".join(m.value for m in at.markdown)
    assert "ENABLED" in kpi_html
    assert f">{expected_blocked}<" in kpi_html
    assert f">{expected_allowed}<" in kpi_html
    assert "\n\n    <div" not in kpi_html

    # Verify Blocked Domains & Trusted Allowlist tables display ALL DB records
    assert len(at.dataframe) >= 2
    assert len(at.dataframe[0].value) == expected_blocked
    assert len(at.dataframe[1].value) == expected_allowed

    # Toggle Domain Filtering Engine OFF and verify SQLite persists 'false' and UI displays PAUSED
    at.toggle[0].set_value(False).run()
    assert not at.exception
    assert db.get_all_settings()["enable_domain_filtering"] == "false"
    assert "PAUSED" in "\n".join(m.value for m in at.markdown)
