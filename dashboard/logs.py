"""Request Logs page with search, pagination, filtering, sorting, inspection, and CSV export."""

from __future__ import annotations

import math

import pandas as pd
import streamlit as st

from analytics.reports import export_requests_csv
from dashboard.theme import (
    format_bytes,
    format_timestamp_ist,
    render_empty_state,
    render_kpi_card,
    render_page_header,
)
from database.db_manager import DatabaseManager


def render_logs(db: DatabaseManager) -> None:
    render_page_header(
        "Request Logs",
        "Search, filter, sort, inspect, and export persisted HTTP and HTTPS CONNECT request history.",
        eyebrow="AUDIT TRAIL & FORENSICS",
    )

    with st.container(border=True):
        c1, c2, c3, c4, c5 = st.columns(5)
        with c1:
            search = st.text_input("Search (Host, Path, IP)", placeholder="index.html")
        with c2:
            method = st.selectbox("Method", ["ALL", "GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "CONNECT"])
        with c3:
            cache_status = st.selectbox(
                "Cache Status", ["ALL", "HIT", "MISS", "REVALIDATED", "BYPASS", "TUNNEL", "BLOCKED", "ERROR"]
            )
        with c4:
            sort_choice = st.selectbox(
                "Sort By",
                [
                    "Newest First (timestamp DESC)",
                    "Oldest First (timestamp ASC)",
                    "Slowest First (response_time_ms DESC)",
                    "Largest Payload (bytes_sent DESC)",
                    "Status Code (status_code DESC)",
                ],
            )
        with c5:
            page_size = st.selectbox("Rows per Page", [25, 50, 100, 250], index=1)

    sort_map = {
        "Newest First (timestamp DESC)": "timestamp DESC",
        "Oldest First (timestamp ASC)": "timestamp ASC",
        "Slowest First (response_time_ms DESC)": "response_time_ms DESC",
        "Largest Payload (bytes_sent DESC)": "bytes_sent DESC",
        "Status Code (status_code DESC)": "status_code DESC",
    }
    order_by = sort_map[sort_choice]

    total_count = db.count_requests(
        method=method,
        cache_status=cache_status,
        search=search or None,
    )
    total_pages = max(1, math.ceil(total_count / page_size))

    p1, p2, p3 = st.columns([1, 2.5, 1.5])
    with p1:
        page = st.number_input("Page", min_value=1, max_value=total_pages, value=1, step=1)
    with p2:
        st.write("")
        st.write("")
        st.caption(f"Page {page} of {total_pages} · {total_count:,} matching records")
    with p3:
        all_for_csv = db.query_requests(
            method=method,
            cache_status=cache_status,
            search=search or None,
            limit=5000,
            offset=0,
            order_by=order_by,
        )
        st.write("")
        st.download_button(
            "Download CSV",
            data=export_requests_csv(all_for_csv),
            file_name="proxycache_request_logs.csv",
            mime="text/csv",
            type="primary",
        )

    offset = (int(page) - 1) * int(page_size)
    rows = db.query_requests(
        method=method,
        cache_status=cache_status,
        search=search or None,
        limit=int(page_size),
        offset=offset,
        order_by=order_by,
    )

    if not rows:
        render_empty_state(
            "No Request Logs Found",
            "Try clearing search terms or filters, or send requests through ProxyCache.",
        )
        return

    df = pd.DataFrame(rows)
    df["timestamp_ist"] = df["timestamp"].apply(format_timestamp_ist)
    df["sent_human"] = df["bytes_sent"].apply(format_bytes)
    df["recv_human"] = df["bytes_received"].apply(format_bytes)
    df["policy"] = df["is_blocked"].map({1: "BLOCKED", 0: "ALLOWED"})
    st.dataframe(
        df[
            [
                "id",
                "timestamp_ist",
                "client_ip",
                "method",
                "hostname",
                "path",
                "status_code",
                "response_time_ms",
                "cache_status",
                "recv_human",
                "sent_human",
                "policy",
            ]
        ],
        hide_index=True,
        width="stretch",
        column_config={
            "id": st.column_config.NumberColumn("ID", width="small"),
            "timestamp_ist": st.column_config.TextColumn("Timestamp (IST)"),
            "client_ip": st.column_config.TextColumn("Client IP"),
            "method": st.column_config.TextColumn("Method", width="small"),
            "hostname": st.column_config.TextColumn("Host"),
            "path": st.column_config.TextColumn("Path"),
            "status_code": st.column_config.NumberColumn("Status", format="%d", width="small"),
            "response_time_ms": st.column_config.NumberColumn("Latency (ms)", format="%.2f"),
            "cache_status": st.column_config.TextColumn("Cache"),
            "recv_human": st.column_config.TextColumn("Origin In"),
            "sent_human": st.column_config.TextColumn("Client Out"),
            "policy": st.column_config.TextColumn("Policy", width="small"),
        },
    )

    st.markdown('<div class="pc-section-title">Detailed Request Inspector</div>', unsafe_allow_html=True)
    row_map = {f"#{r['id']} | {r['method']} {r['hostname']}{r['path']} ({r['status_code']})": r for r in rows}
    sel_key = st.selectbox("Inspect Request Record", list(row_map.keys()))
    sel_row = row_map[sel_key]

    i1, i2, i3, i4 = st.columns(4)
    with i1:
        render_kpi_card("Status / Cache", f"{sel_row['status_code']} · {sel_row['cache_status']}", sel_row["method"], accent="cyan")
    with i2:
        render_kpi_card("Latency", f"{sel_row['response_time_ms']:.2f} ms", sel_row["client_ip"], accent="amber")
    with i3:
        render_kpi_card("Origin Received", format_bytes(sel_row["bytes_received"]), "Upstream -> Proxy", accent="blue")
    with i4:
        render_kpi_card("Client Sent", format_bytes(sel_row["bytes_sent"]), "Proxy -> Client", accent="emerald")

    st.json(sel_row)
