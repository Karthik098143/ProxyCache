"""Bandwidth Analytics page reporting origin bytes, cached bytes, and bandwidth saved."""

from __future__ import annotations

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from analytics.bandwidth import BandwidthAnalytics
from analytics.metrics import MetricsEngine
from analytics.reports import export_bandwidth_csv
from dashboard.theme import (
    PALETTE,
    format_bytes,
    render_empty_state,
    render_kpi_card,
    render_page_header,
    style_plotly_fig,
)
from database.db_manager import DatabaseManager


def render_analytics(db: DatabaseManager) -> None:
    render_page_header(
        "Bandwidth Savings & Analytics",
        "Measure origin bytes downloaded, static objects served from cache, bandwidth saved, and separated HTTPS CONNECT tunnel traffic.",
        eyebrow="BANDWIDTH OPTIMIZATION",
    )

    metrics = MetricsEngine(db).get_summary()
    bw = BandwidthAnalytics(db)

    c1, c2, c3, c4, c5 = st.columns(5)
    with c1:
        render_kpi_card(
            "Origin Bandwidth",
            format_bytes(metrics["origin_bytes_downloaded"]),
            f"{metrics['origin_requests']:,} origin fetches",
            accent="blue",
        )
    with c2:
        render_kpi_card(
            "Cached Bandwidth",
            format_bytes(metrics["bytes_served_from_cache"]),
            f"{metrics['cache_hits']:,} cache hits",
            accent="emerald",
        )
    with c3:
        render_kpi_card(
            "Bandwidth Saved",
            format_bytes(metrics["estimated_bandwidth_saved"]),
            "Avoided origin downloads",
            accent="cyan",
        )
    with c4:
        render_kpi_card(
            "Savings Percentage",
            f"{metrics['bandwidth_savings_pct']:.1f}%",
            f"Hit Ratio: {metrics['cache_hit_ratio']:.1f}%",
            accent="violet",
            progress_pct=metrics["bandwidth_savings_pct"],
        )
    with c5:
        render_kpi_card(
            "HTTPS Tunnel Volume",
            format_bytes(metrics["https_tunnel_bytes"]),
            "Encrypted CONNECT (uncached)",
            accent="amber",
        )

    tab_daily, tab_weekly, tab_monthly = st.tabs(["Daily Traffic", "Weekly Traffic", "Monthly Trends"])

    with tab_daily:
        daily = bw.get_daily_trends(days=30)
        if daily:
            df = pd.DataFrame(daily)
            fig = go.Figure()
            fig.add_trace(go.Bar(x=df["date"], y=df["origin_bytes"], name="Origin Bytes", marker_color=PALETTE["blue"]))
            fig.add_trace(go.Bar(x=df["date"], y=df["bandwidth_saved"], name="Bandwidth Saved", marker_color=PALETTE["cyan"]))
            fig.update_layout(barmode="group", title="Daily Origin vs Bandwidth Saved (Last 30 Days)")
            st.plotly_chart(style_plotly_fig(fig), width="stretch")

            st.dataframe(df, hide_index=True, width="stretch")
            st.download_button(
                "Export Daily Bandwidth CSV",
                data=export_bandwidth_csv(daily, period_field="date"),
                file_name="proxycache_daily_bandwidth.csv",
                mime="text/csv",
                type="primary",
            )
        else:
            render_empty_state(
                "No Daily Bandwidth Data",
                "Send HTTP requests through ProxyCache to record origin vs cached byte savings.",
            )

    with tab_weekly:
        weekly = bw.get_weekly_trends(weeks=12)
        if weekly:
            df_w = pd.DataFrame(weekly)
            fig_w = go.Figure()
            fig_w.add_trace(go.Bar(x=df_w["period"], y=df_w["origin_bytes"], name="Origin Bytes", marker_color=PALETTE["blue"]))
            fig_w.add_trace(go.Bar(x=df_w["period"], y=df_w["bandwidth_saved"], name="Bandwidth Saved", marker_color=PALETTE["emerald"]))
            fig_w.update_layout(barmode="group", title="Weekly Bandwidth Trends")
            st.plotly_chart(style_plotly_fig(fig_w), width="stretch")
            st.dataframe(df_w, hide_index=True, width="stretch")
            st.download_button(
                "Export Weekly Bandwidth CSV",
                data=export_bandwidth_csv(weekly, period_field="period"),
                file_name="proxycache_weekly_bandwidth.csv",
                mime="text/csv",
            )
        else:
            render_empty_state("No Weekly Analytics Available", "Weekly rollups populate from daily telemetry.")

    with tab_monthly:
        monthly = bw.get_monthly_trends(months=12)
        if monthly:
            df_m = pd.DataFrame(monthly)
            fig_m = go.Figure()
            fig_m.add_trace(go.Bar(x=df_m["period"], y=df_m["origin_bytes"], name="Origin Bytes", marker_color=PALETTE["violet"]))
            fig_m.add_trace(go.Bar(x=df_m["period"], y=df_m["bandwidth_saved"], name="Bandwidth Saved", marker_color=PALETTE["cyan"]))
            fig_m.update_layout(barmode="group", title="Monthly Bandwidth Trends")
            st.plotly_chart(style_plotly_fig(fig_m), width="stretch")
            st.dataframe(df_m, hide_index=True, width="stretch")
            st.download_button(
                "Export Monthly Bandwidth CSV",
                data=export_bandwidth_csv(monthly, period_field="period"),
                file_name="proxycache_monthly_bandwidth.csv",
                mime="text/csv",
            )
        else:
            render_empty_state("No Monthly Analytics Available", "Monthly rollups populate from daily telemetry.")
