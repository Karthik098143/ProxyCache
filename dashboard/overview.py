"""Overview Dashboard focused on ProxyCache's core objectives: HTTP/HTTPS forwarding, ETag/Cache-Control caching, domain filtering, and bandwidth savings."""

from __future__ import annotations

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from analytics.bandwidth import BandwidthAnalytics
from analytics.metrics import MetricsEngine
from config.settings import ProxySettings
from dashboard.theme import (
    PALETTE,
    format_bucket_ist,
    format_bytes,
    get_proxy_runtime_status,
    render_empty_state,
    render_kpi_card,
    render_page_header,
    style_plotly_fig,
)
from database.db_manager import DatabaseManager


def render_overview(db: DatabaseManager, settings: ProxySettings) -> None:
    runtime = get_proxy_runtime_status(settings)
    metrics = MetricsEngine(db).get_summary()
    analytics = BandwidthAnalytics(db)

    status_badge = (
        '<span class="pc-badge-online"><span class="pc-pulse-dot"></span>ONLINE</span>'
        if runtime["online"]
        else '<span class="pc-badge-offline"><span class="pc-offline-dot"></span>OFFLINE</span>'
    )
    hint_chip = (
        f'<span class="pc-tele-chip">PID {runtime["pid"]} · Active {runtime["active_connections"]}/{settings.max_concurrent_connections}</span>'
        if runtime["online"] and runtime["pid"]
        else '<span class="pc-tele-chip" style="color:#22d3ee;">Run: python main.py</span>'
    )
    hero_right = (
        f'{status_badge}'
        f'<span class="pc-tele-chip" style="color:#38bdf8;">{runtime["host"]}:{runtime["port"]}</span>'
        f'<span class="pc-tele-chip">HTTP {metrics["http_requests"]:,} · CONNECT {metrics["https_connect_requests"]:,}</span>'
        f'{hint_chip}'
    )

    render_page_header(
        "ProxyCache Overview",
        "Forward HTTP/HTTPS caching proxy with ETag & Cache-Control validation, HTTPS CONNECT tunnelling, malicious domain filtering, and bandwidth savings.",
        eyebrow="FORWARD HTTP/HTTPS CACHING PROXY",
        right_html=hero_right,
    )

    # Core Project KPIs
    c1, c2, c3, c4, c5, c6 = st.columns(6)
    with c1:
        render_kpi_card(
            "Total Requests",
            f"{metrics['total_requests']:,}",
            f"HTTP {metrics['http_requests']:,} · CONNECT {metrics['https_connect_requests']:,}",
            accent="cyan",
        )
    with c2:
        render_kpi_card(
            "Cache Hit Ratio",
            f"{metrics['cache_hit_ratio']:.1f}%",
            f"{metrics['cache_hits']:,} hits / {metrics['eligible_cache_requests']:,} cacheable",
            accent="emerald",
            progress_pct=metrics["cache_hit_ratio"],
        )
    with c3:
        render_kpi_card(
            "Bandwidth Saved",
            format_bytes(metrics["estimated_bandwidth_saved"]),
            f"{metrics['bandwidth_savings_pct']:.1f}% HTTP savings",
            accent="blue",
            progress_pct=metrics["bandwidth_savings_pct"],
        )
    with c4:
        render_kpi_card(
            "Blocked Requests",
            f"{metrics['blocked_requests']:,}",
            "Content filtering & IP policy",
            accent="rose",
        )
    with c5:
        util_pct = (
            (metrics["cache_storage_bytes"] / settings.max_cache_size_bytes) * 100.0
            if settings.max_cache_size_bytes > 0
            else 0.0
        )
        render_kpi_card(
            "Cache Storage",
            format_bytes(metrics["cache_storage_bytes"]),
            f"{metrics['cache_entry_count']:,} cached objects",
            accent="violet",
            progress_pct=util_pct,
        )
    with c6:
        render_kpi_card(
            "Avg Response Time",
            f"{metrics['avg_response_time_ms']:.1f} ms",
            f"Tunnel: {format_bytes(metrics['https_tunnel_bytes'])}",
            accent="amber",
        )

    # Main Bento Row: Traffic Activity (left) + Cache Efficiency & Core Counts (right)
    col_left, col_right = st.columns([1.55, 1])

    with col_left:
        timeline = analytics.get_requests_timeline(limit_buckets=60)
        if timeline:
            df_t = pd.DataFrame(timeline)
            df_t["bucket_ist"] = df_t["bucket"].apply(format_bucket_ist)
            fig = go.Figure()
            fig.add_trace(
                go.Scatter(
                    x=df_t["bucket_ist"],
                    y=df_t["total_requests"],
                    mode="lines+markers",
                    name="Total Requests",
                    line=dict(color=PALETTE["cyan"], width=2.8, shape="spline"),
                    marker=dict(size=5, color=PALETTE["cyan"]),
                    fill="tozeroy",
                    fillcolor="rgba(34, 211, 238, 0.12)",
                )
            )
            fig.add_trace(
                go.Scatter(
                    x=df_t["bucket_ist"],
                    y=df_t["cache_hits"],
                    mode="lines",
                    name="Cache Hits",
                    line=dict(color=PALETTE["emerald"], width=2.2, shape="spline"),
                )
            )
            fig.add_trace(
                go.Scatter(
                    x=df_t["bucket_ist"],
                    y=df_t["blocked_requests"],
                    mode="lines",
                    name="Blocked",
                    line=dict(color=PALETTE["rose"], width=2, dash="dot"),
                )
            )
            fig.update_layout(title="Requests Over Time (IST)")
            st.plotly_chart(style_plotly_fig(fig, height=380), width="stretch")
        else:
            render_empty_state(
                "No Traffic Recorded Yet",
                "Send HTTP or HTTPS requests through 127.0.0.1:8080 to see live proxy activity.",
                "curl -x http://127.0.0.1:8080 http://example.com/",
            )

    with col_right:
        with st.container(border=True):
            if metrics["eligible_cache_requests"] > 0:
                fig_pie = go.Figure(
                    data=[
                        go.Pie(
                            labels=["Cache Hits (HIT)", "304 Revalidated", "Cache Misses (MISS)"],
                            values=[
                                metrics["cache_hits"],
                                metrics["revalidated_requests"],
                                metrics["cache_misses"],
                            ],
                            hole=0.70,
                            marker=dict(
                                colors=[PALETTE["emerald"], PALETTE["cyan"], PALETTE["blue"]],
                                line=dict(color="#060913", width=2),
                            ),
                            textinfo="percent",
                        )
                    ]
                )
                fig_pie.update_layout(
                    title="Cache Outcome Breakdown",
                    annotations=[
                        dict(
                            text=f"<b>{metrics['cache_hit_ratio']:.1f}%</b><br><span style='font-size:11px;color:#7c8ea6'>Hit Ratio</span>",
                            x=0.5,
                            y=0.5,
                            font=dict(size=18, color="#f8fafc"),
                            showarrow=False,
                        )
                    ],
                )
                st.plotly_chart(style_plotly_fig(fig_pie, height=235), width="stretch")
            else:
                render_empty_state(
                    "No Cacheable Traffic Yet",
                    "Issue HTTP GET requests to measure cache hits vs misses.",
                )

            st.markdown(
                "".join(
                    [
                        '<div class="pc-metric-grid">',
                        '<div class="pc-mini-tile">',
                        '<div class="pc-mini-label">Cache HIT / MISS / 304</div>',
                        f'<div class="pc-mini-val"><span style="color:#34d399;">{metrics["cache_hits"]:,}</span> · <span style="color:#3b82f6;">{metrics["cache_misses"]:,}</span> · <span style="color:#22d3ee;">{metrics["revalidated_requests"]:,}</span></div>',
                        "</div>",
                        '<div class="pc-mini-tile">',
                        '<div class="pc-mini-label">Origin Downloaded</div>',
                        f'<div class="pc-mini-val">{format_bytes(metrics["origin_bytes_downloaded"])}</div>',
                        "</div>",
                        '<div class="pc-mini-tile">',
                        '<div class="pc-mini-label">Served From Cache</div>',
                        f'<div class="pc-mini-val" style="color:#34d399;">{format_bytes(metrics["bytes_served_from_cache"])}</div>',
                        "</div>",
                        '<div class="pc-mini-tile">',
                        '<div class="pc-mini-label">HTTPS CONNECT</div>',
                        f'<div class="pc-mini-val">{metrics["https_connect_requests"]:,} tunnels · <span style="color:#22d3ee;">{format_bytes(metrics["https_tunnel_bytes"])}</span></div>',
                        "</div>",
                        "</div>",
                    ]
                ),
                unsafe_allow_html=True,
            )

    # Secondary Row: Bandwidth Savings, HTTP Status Distribution, Security Events
    col_a, col_b, col_c = st.columns(3)

    with col_a:
        daily = analytics.get_daily_trends(days=14)
        if daily:
            df_d = pd.DataFrame(daily)
            fig_bw = go.Figure()
            fig_bw.add_trace(
                go.Bar(
                    x=df_d["date"],
                    y=df_d["origin_bytes"],
                    name="Origin Bytes",
                    marker_color=PALETTE["blue"],
                )
            )
            fig_bw.add_trace(
                go.Bar(
                    x=df_d["date"],
                    y=df_d["bandwidth_saved"],
                    name="Bandwidth Saved",
                    marker_color=PALETTE["cyan"],
                )
            )
            fig_bw.update_layout(barmode="group", title="Bandwidth Savings (Last 14d)")
            st.plotly_chart(style_plotly_fig(fig_bw, height=300), width="stretch")
        else:
            render_empty_state("No Bandwidth History", "Origin vs cached byte totals appear here.")

    with col_b:
        statuses = analytics.get_status_distribution()
        if statuses:
            df_s = pd.DataFrame(statuses)
            df_s["status_code"] = df_s["status_code"].astype(str)
            fig_st = px.bar(
                df_s,
                x="status_code",
                y="count",
                color="status_code",
                title="HTTP Status Distribution",
                color_discrete_sequence=[
                    PALETTE["emerald"],
                    PALETTE["cyan"],
                    PALETTE["amber"],
                    PALETTE["rose"],
                    PALETTE["violet"],
                ],
            )
            st.plotly_chart(style_plotly_fig(fig_st, height=300, show_legend=False), width="stretch")
        else:
            render_empty_state("No Status Codes", "HTTP response status distribution appears here.")

    with col_c:
        sec = analytics.get_security_event_breakdown()
        if sec:
            df_sec = pd.DataFrame(sec)
            fig_sec = px.bar(
                df_sec,
                x="count",
                y="event_type",
                orientation="h",
                title="Security Events",
                color_discrete_sequence=[PALETTE["rose"]],
            )
            st.plotly_chart(style_plotly_fig(fig_sec, height=300, show_legend=False), width="stretch")
        else:
            render_empty_state("Zero Security Alerts", "No blocked domains or policy rejections recorded.")
