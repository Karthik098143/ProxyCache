"""Cache Management page connected directly to CacheManager and SQLite."""

from __future__ import annotations

import json

import pandas as pd
import plotly.express as px
import streamlit as st

from analytics.bandwidth import BandwidthAnalytics
from analytics.metrics import MetricsEngine
from cache.cache_manager import CacheManager
from config.settings import ProxySettings
from dashboard.theme import (
    PALETTE,
    format_bytes,
    format_timestamp_ist,
    render_empty_state,
    render_kpi_card,
    render_page_header,
    style_plotly_fig,
)
from database.db_manager import DatabaseManager


def render_cache(db: DatabaseManager, settings: ProxySettings) -> None:
    render_page_header(
        "Cache Management",
        "Inspect cached HTTP objects, freshness lifetimes, response headers, and manage disk & SQLite storage.",
        eyebrow="PERSISTENT OBJECT STORE & LRU ENGINE",
    )

    cache_mgr = CacheManager(
        db=db,
        cache_dir=settings.cache_dir,
        max_cache_size_bytes=settings.max_cache_size_bytes,
        max_object_size_bytes=settings.max_cache_object_size_bytes,
        default_ttl_seconds=settings.default_cache_ttl,
    )
    stats = cache_mgr.get_stats()
    metrics = MetricsEngine(db).get_summary()

    c1, c2, c3, c4, c5 = st.columns(5)
    with c1:
        render_kpi_card(
            "Cached Objects",
            f"{stats['total_entries']:,}",
            f"Fresh {stats['fresh_entries']:,} · Expired {stats['expired_entries']:,}",
            accent="cyan",
        )
    with c2:
        render_kpi_card(
            "Cache Storage Used",
            format_bytes(stats["total_bytes"]),
            f"{stats['utilization_pct']:.1f}% of {settings.max_cache_size_mb} MB",
            accent="violet",
            progress_pct=stats["utilization_pct"],
        )
    with c3:
        render_kpi_card(
            "Cache Hit Ratio",
            f"{metrics['cache_hit_ratio']:.1f}%",
            f"HIT {metrics['cache_hits']:,} · MISS {metrics['cache_misses']:,} · 304 {metrics['revalidated_requests']:,}",
            accent="emerald",
            progress_pct=metrics["cache_hit_ratio"],
        )
    with c4:
        render_kpi_card(
            "Bandwidth Saved",
            format_bytes(metrics["estimated_bandwidth_saved"]),
            f"{metrics['bandwidth_savings_pct']:.1f}% HTTP savings",
            accent="blue",
        )
    with c5:
        render_kpi_card(
            "LRU Evictions",
            f"{stats['evictions_total']:,}",
            f"Expired entries: {stats['expired_entries']:,}",
            accent="amber",
        )

    # Action Toolbar
    with st.container(border=True):
        a1, a2, a3, a4 = st.columns([2.8, 0.9, 1.0, 1.0])
        with a1:
            search_q = st.text_input("Search cached URL or hostname", placeholder="style.css or example.com")
        with a2:
            st.write("")
            st.write("")
            if st.button("Refresh View"):
                st.rerun()
        with a3:
            st.write("")
            st.write("")
            if st.button("Purge Expired"):
                purged = cache_mgr.purge_expired()
                st.success(f"Purged {purged} expired cached objects.")
                st.rerun()
        with a4:
            st.write("")
            st.write("")
            if st.button("Clear All Cache", type="primary"):
                removed = cache_mgr.clear_all()
                st.success(f"Cleared {removed} cached objects from SQLite and disk.")
                st.rerun()

    entries = cache_mgr.list_entries(search=search_q or None, limit=500)
    if not entries:
        render_empty_state(
            "Object Cache Is Empty",
            "Cacheable HTTP responses (HTML, CSS, JS, images, fonts) will appear here once fetched through the proxy.",
            "curl -x http://127.0.0.1:8080 http://example.com/",
        )
        return

    df = pd.DataFrame(entries)
    df["size"] = df["content_length"].apply(format_bytes)
    df["state"] = df["is_expired"].map({True: "EXPIRED", False: "FRESH"})
    df["expires_at"] = df["expires_at"].apply(format_timestamp_ist)
    df["last_accessed"] = df["last_accessed"].apply(format_timestamp_ist)

    # Storage & Cache Outcome charts (Domain + Content-Type + Outcome Breakdown)
    ch1, ch2, ch3 = st.columns(3)
    with ch1:
        by_host = df.groupby("hostname", as_index=False)["content_length"].sum().sort_values("content_length", ascending=False).head(8)
        if not by_host.empty:
            fig = px.bar(
                by_host,
                x="content_length",
                y="hostname",
                orientation="h",
                title="Cache Footprint by Domain (Bytes)",
                color_discrete_sequence=[PALETTE["cyan"]],
            )
            fig.update_layout(yaxis=dict(autorange="reversed"))
            st.plotly_chart(style_plotly_fig(fig, height=250), width="stretch")

    with ch2:
        ct_rows = BandwidthAnalytics(db).get_cache_content_types()
        if ct_rows:
            df_ct = pd.DataFrame(ct_rows)
            fig_ct = px.pie(
                df_ct,
                names="content_type",
                values="bytes",
                hole=0.55,
                title="Cache Storage by MIME Type",
                color_discrete_sequence=[
                    PALETTE["cyan"],
                    PALETTE["emerald"],
                    PALETTE["blue"],
                    PALETTE["violet"],
                    PALETTE["amber"],
                ],
            )
            st.plotly_chart(style_plotly_fig(fig_ct, height=250), width="stretch")

    with ch3:
        if metrics["eligible_cache_requests"] > 0:
            outcome_df = pd.DataFrame(
                [
                    {"Outcome": "HIT", "Requests": metrics["cache_hits"]},
                    {"Outcome": "304 REVALIDATED", "Requests": metrics["revalidated_requests"]},
                    {"Outcome": "MISS", "Requests": metrics["cache_misses"]},
                ]
            )
            fig_out = px.bar(
                outcome_df,
                x="Outcome",
                y="Requests",
                color="Outcome",
                title="HTTP Cache & ETag Distribution",
                color_discrete_sequence=[PALETTE["emerald"], PALETTE["cyan"], PALETTE["blue"]],
            )
            st.plotly_chart(style_plotly_fig(fig_out, height=250, show_legend=False), width="stretch")
        else:
            render_empty_state("No Cache Events", "HIT, MISS, and 304 counts appear after HTTP requests.")

    st.dataframe(
        df[
            [
                "hostname",
                "url",
                "status_code",
                "size",
                "state",
                "etag",
                "cache_control",
                "expires_at",
                "last_accessed",
            ]
        ],
        hide_index=True,
        width="stretch",
        column_config={
            "hostname": st.column_config.TextColumn("Host"),
            "url": st.column_config.TextColumn("Cached URL"),
            "status_code": st.column_config.NumberColumn("Status", format="%d", width="small"),
            "size": st.column_config.TextColumn("Size", width="small"),
            "state": st.column_config.TextColumn("Freshness", width="small"),
            "etag": st.column_config.TextColumn("ETag"),
            "cache_control": st.column_config.TextColumn("Cache-Control"),
            "expires_at": st.column_config.TextColumn("Expires (IST)"),
            "last_accessed": st.column_config.TextColumn("Last Accessed (IST)"),
        },
    )

    st.markdown('<div class="pc-section-title">Object & Header Inspector</div>', unsafe_allow_html=True)
    options = {f"{e['url']} ({format_bytes(e['content_length'])})": e for e in entries}
    selected_label = st.selectbox("Select cached object to inspect or purge", list(options.keys()))
    selected = options[selected_label]

    col_meta, col_hdrs = st.columns([1, 1.2])
    with col_meta:
        st.json(
            {
                "cache_key": selected["cache_key"],
                "url": selected["url"],
                "status_code": selected["status_code"],
                "content_length": selected["content_length"],
                "cache_file": selected["cache_file"],
                "etag": selected["etag"],
                "last_modified": selected["last_modified"],
                "expires_at": format_timestamp_ist(selected["expires_at"]),
                "created_at": format_timestamp_ist(selected["created_at"]),
                "last_accessed": format_timestamp_ist(selected["last_accessed"]),
            }
        )
        if st.button("Delete Selected Object", type="primary"):
            if cache_mgr.invalidate(selected["cache_key"]):
                st.success("Removed object from SQLite and disk cache.")
                st.rerun()
            else:
                st.error("Failed to remove object.")

    with col_hdrs:
        try:
            headers_json = json.loads(selected["response_headers"])
        except json.JSONDecodeError:
            headers_json = {"raw": selected["response_headers"]}
        hdr_df = pd.DataFrame(
            [{"Header": k, "Value": v} for k, v in headers_json.items()]
        )
        st.dataframe(hdr_df, hide_index=True, width="stretch")
