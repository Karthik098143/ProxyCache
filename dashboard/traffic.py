"""Live Traffic Monitor page with timezone-aware SQLite filtering and accurate cache analytics."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from dashboard.theme import (
    format_bytes,
    format_timestamp_tz,
    render_empty_state,
    render_kpi_card,
    render_page_header,
)
from database.db_manager import DatabaseManager, date_to_utc_range


TRAFFIC_FILTER_DEFAULTS = {
    "tm_date": None,
    "tm_date_end": None,
    "tm_tz": "IST",
    "tm_host": "",
    "tm_protocol": "ALL",
    "tm_method": "ALL",
    "tm_status": "",
    "tm_cache": "ALL",
    "tm_blocked": "All",
}


def _clear_traffic_filters() -> None:
    for k, default in TRAFFIC_FILTER_DEFAULTS.items():
        if k != "tm_tz":
            st.session_state[k] = default


def _format_timestamp_tz(ts_iso: str, tz_mode: str) -> str:
    return format_timestamp_tz(ts_iso, tz_mode)


def render_traffic(db: DatabaseManager) -> None:
    render_page_header(
        "Live Traffic Monitor",
        "Inspect forward HTTP requests, HTTPS CONNECT tunnels, cache decisions, and blocked attempts in real time.",
        eyebrow="LIVE PACKET & SESSION TELEMETRY",
    )

    with st.container(border=True):
        f1, f2, f3, f4 = st.columns([1.0, 1.0, 0.8, 1.4])
        with f1:
            date_filter = st.date_input(
                "From Date",
                value=None,
                key="tm_date",
                help="Start calendar date (or single date) in the selected timezone.",
            )
        with f2:
            date_end_filter = st.date_input(
                "To Date (Range)",
                value=None,
                key="tm_date_end",
                help="Optional inclusive end date for multi-day range filtering.",
            )
        with f3:
            tz_mode = st.selectbox(
                "Timezone",
                ["IST", "UTC", "Local"],
                key="tm_tz",
                help="Choose whether Date filters and displayed timestamps use IST (India), UTC, or Local time.",
            )
        with f4:
            host_filter = st.text_input(
                "Hostname",
                placeholder="e.g. example.com",
                key="tm_host",
            )

        f5, f6, f7, f8, f9 = st.columns([1.0, 0.9, 0.85, 1.05, 1.0])
        with f5:
            protocol_filter = st.selectbox(
                "Traffic Type",
                ["ALL", "HTTP", "HTTPS CONNECT"],
                key="tm_protocol",
            )
        with f6:
            method_filter = st.selectbox(
                "Method",
                ["ALL", "GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "CONNECT"],
                key="tm_method",
            )
        with f7:
            status_raw = st.text_input(
                "Status Code",
                placeholder="e.g. 200",
                key="tm_status",
            )
        with f8:
            cache_filter = st.selectbox(
                "Cache Status",
                ["ALL", "HIT", "MISS", "REVALIDATED", "BYPASS", "TUNNEL", "BLOCKED", "ERROR"],
                key="tm_cache",
            )
        with f9:
            blocked_filter = st.selectbox(
                "Security Policy",
                ["All", "Blocked Only", "Allowed Only"],
                key="tm_blocked",
            )

        b1, b2, b3 = st.columns([1.1, 1.1, 4.2])
        with b1:
            if st.button("Refresh Feed", type="primary", key="tm_refresh_btn", width="stretch"):
                st.rerun()
        with b2:
            st.button(
                "Clear Filters",
                on_click=_clear_traffic_filters,
                key="tm_clear_btn",
                width="stretch",
            )
        with b3:
            st.caption(
                f"SQLite query filters active · Displaying up to 250 newest rows ({tz_mode} timestamps)."
            )

    # Validate Status Code filter
    status_clean = status_raw.strip()
    status_code: int | None = None
    if status_clean:
        if status_clean.isdigit():
            status_code = int(status_clean)
        else:
            st.warning(f"Invalid status code '{status_clean}'. Enter a numeric HTTP status code such as 200 or 403.")
            return

    start_utc: str | None = None
    end_utc: str | None = None
    if date_filter is not None and date_end_filter is not None and date_end_filter < date_filter:
        st.warning("To Date cannot be earlier than From Date.")
        return
    if date_filter is not None:
        start_utc, end_utc = date_to_utc_range(date_filter, tz_mode=tz_mode, end_date=date_end_filter)
    elif date_end_filter is not None:
        start_utc, end_utc = date_to_utc_range(date_end_filter, tz_mode=tz_mode)

    only_blocked = (
        True if blocked_filter == "Blocked Only" else (False if blocked_filter == "Allowed Only" else None)
    )
    clean_host = host_filter.strip() or None
    proto_arg = None if protocol_filter == "ALL" else protocol_filter

    # Query SQLite for BOTH full filtered aggregates and display rows
    stats = db.get_filtered_request_stats(
        hostname=clean_host,
        method=method_filter,
        protocol=proto_arg,
        status_code=status_code,
        cache_status=cache_filter,
        only_blocked=only_blocked,
        start_utc=start_utc,
        end_utc=end_utc,
    )
    rows = db.query_requests(
        hostname=clean_host,
        method=method_filter,
        protocol=proto_arg,
        status_code=status_code,
        cache_status=cache_filter,
        only_blocked=only_blocked,
        start_utc=start_utc,
        end_utc=end_utc,
        limit=250,
    )

    k1, k2, k3, k4 = st.columns(4)
    with k1:
        render_kpi_card(
            "Matching Events",
            f"{stats['total_count']:,}",
            f"Showing {len(rows):,} of {stats['total_count']:,}",
            accent="cyan",
        )
    with k2:
        render_kpi_card(
            "Blocked in View",
            f"{stats['blocked_count']:,}",
            "Security policy denials",
            accent="rose",
        )
    with k3:
        render_kpi_card(
            "Avg Latency",
            f"{stats['avg_latency_ms']:.1f} ms",
            "Mean filtered response time",
            accent="amber",
        )
    with k4:
        render_kpi_card(
            "Bytes Transferred",
            format_bytes(stats["total_bytes_sent"]),
            "Filtered client egress",
            accent="blue",
        )

    st.caption(
        f"Filtered Outcome Breakdown — HIT: {stats['hit_count']:,} · MISS: {stats['miss_count']:,} · "
        f"REVALIDATED: {stats['revalidated_count']:,} · BYPASS: {stats['bypass_count']:,} · "
        f"TUNNEL (HTTPS CONNECT): {stats['tunnel_count']:,} · BLOCKED: {stats['blocked_count']:,} · "
        f"ERROR: {stats['error_count']:,}"
    )

    if not rows:
        render_empty_state(
            "No Matching Traffic Records",
            "No records in SQLite match the active filters. Click Clear Filters or route traffic through ProxyCache.",
            "curl -x http://127.0.0.1:8080 http://example.com/",
        )
        return

    df = pd.DataFrame(rows)
    df["timestamp_display"] = df["timestamp"].apply(lambda t: _format_timestamp_tz(t, tz_mode))
    df["bytes_transferred"] = df["bytes_sent"].apply(format_bytes)
    df["policy"] = df["is_blocked"].map({1: "BLOCKED", 0: "ALLOWED"})
    df["response_time_ms"] = df["response_time_ms"].round(2)

    display_cols = [
        "timestamp_display",
        "client_ip",
        "hostname",
        "method",
        "status_code",
        "response_time_ms",
        "cache_status",
        "bytes_transferred",
        "policy",
    ]
    st.dataframe(
        df[display_cols],
        hide_index=True,
        width="stretch",
        column_config={
            "timestamp_display": st.column_config.TextColumn(f"Timestamp ({tz_mode})"),
            "client_ip": st.column_config.TextColumn("Client IP"),
            "hostname": st.column_config.TextColumn("Destination Host"),
            "method": st.column_config.TextColumn("Method", width="small"),
            "status_code": st.column_config.NumberColumn("Status", format="%d", width="small"),
            "response_time_ms": st.column_config.NumberColumn("Latency (ms)", format="%.2f"),
            "cache_status": st.column_config.TextColumn("Cache Outcome"),
            "bytes_transferred": st.column_config.TextColumn("Transferred"),
            "policy": st.column_config.TextColumn("Policy", width="small"),
        },
    )
