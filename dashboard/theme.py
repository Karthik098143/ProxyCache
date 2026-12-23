"""Next-gen enterprise NOC/SOC dark glassmorphic design system and telemetry helpers."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import html
import json
import socket
from typing import Any

import plotly.graph_objects as go
import streamlit as st

from config.settings import ProxySettings

IST_TZ = timezone(timedelta(hours=5, minutes=30), name="IST")


def format_timestamp_tz(ts_iso: Any, tz_mode: str = "IST") -> str:
    """Format an ISO-8601 UTC timestamp into IST (India), UTC, or Local display string."""
    if ts_iso is None or str(ts_iso).strip() == "":
        return "—"
    raw = str(ts_iso).strip()
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        mode = tz_mode.upper()
        if mode in {"IST", "INDIA", "ASIA/KOLKATA"}:
            return dt.astimezone(IST_TZ).strftime("%Y-%m-%d %H:%M:%S IST")
        if mode == "LOCAL":
            local_dt = dt.astimezone()
            return local_dt.strftime("%Y-%m-%d %H:%M:%S %Z")
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
    except ValueError:
        return raw


def format_timestamp_ist(ts_iso: Any) -> str:
    """Format an ISO-8601 UTC timestamp in India Standard Time (UTC+05:30)."""
    return format_timestamp_tz(ts_iso, "IST")


def format_bucket_ist(bucket: str) -> str:
    """Convert a UTC chart bucket ('YYYY-MM-DDTHH:MM' or 'HH:MM:SS') into IST display label."""
    raw = str(bucket or "").strip()
    if not raw:
        return raw
    try:
        if "T" in raw or "-" in raw:
            dt = datetime.fromisoformat(raw.replace(" ", "T")).replace(tzinfo=timezone.utc)
            return dt.astimezone(IST_TZ).strftime("%Y-%m-%d %H:%M")
        dt = datetime.strptime(raw, "%H:%M:%S").replace(
            year=2000, month=1, day=1, tzinfo=timezone.utc
        )
        return dt.astimezone(IST_TZ).strftime("%H:%M:%S")
    except ValueError:
        return raw


PALETTE = {
    "bg_primary": "#060913",
    "bg_card": "rgba(13, 19, 34, 0.82)",
    "bg_card_solid": "#0d1322",
    "border": "rgba(255, 255, 255, 0.08)",
    "cyan": "#22d3ee",
    "blue": "#3b82f6",
    "indigo": "#818cf8",
    "emerald": "#34d399",
    "amber": "#fbbf24",
    "rose": "#fb7185",
    "violet": "#a78bfa",
    "text_primary": "#f8fafc",
    "text_muted": "#7c8ea6",
}

ACCENT_MAP = {
    "cyan": ("#22d3ee", "rgba(34, 211, 238, 0.14)"),
    "emerald": ("#34d399", "rgba(52, 211, 153, 0.14)"),
    "blue": ("#3b82f6", "rgba(59, 130, 246, 0.14)"),
    "amber": ("#fbbf24", "rgba(251, 191, 36, 0.14)"),
    "rose": ("#fb7185", "rgba(251, 113, 133, 0.14)"),
    "violet": ("#a78bfa", "rgba(167, 139, 250, 0.14)"),
}

SVG_ICONS = {
    "cyan": '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>',
    "emerald": '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>',
    "blue": '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>',
    "rose": '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>',
    "violet": '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/></svg>',
    "amber": '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>',
}


def format_bytes(num_bytes: int | float) -> str:
    """Format byte counts into human-readable units."""
    val = float(num_bytes or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(val) < 1024.0:
            return f"{val:.2f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{val:.2f} PB"


def get_proxy_runtime_status(settings: ProxySettings) -> dict[str, Any]:
    """Determine live proxy server status via status file and non-intrusive TCP check."""
    info: dict[str, Any] = {
        "online": False,
        "status_label": "OFFLINE",
        "host": settings.proxy_host,
        "port": settings.proxy_port,
        "pid": None,
        "active_connections": 0,
        "total_accepted": 0,
        "started_at": None,
        "last_heartbeat": None,
    }

    if settings.status_file.exists():
        try:
            data = json.loads(settings.status_file.read_text(encoding="utf-8"))
            info.update(
                {
                    "host": data.get("host", settings.proxy_host),
                    "port": int(data.get("port", settings.proxy_port)),
                    "pid": data.get("pid"),
                    "active_connections": int(data.get("active_connections", 0)),
                    "total_accepted": int(data.get("total_accepted", 0)),
                    "started_at": data.get("started_at"),
                    "last_heartbeat": data.get("last_heartbeat"),
                }
            )
            if data.get("status") == "RUNNING" and data.get("last_heartbeat"):
                hb = datetime.fromisoformat(
                    str(data["last_heartbeat"]).replace("Z", "+00:00")
                )
                age = (datetime.now(timezone.utc) - hb).total_seconds()
                if age <= 12.0:
                    info["online"] = True
                    info["status_label"] = "ONLINE"
                    return info
        except (OSError, ValueError, json.JSONDecodeError):
            pass

    probe_host = "127.0.0.1" if info["host"] == "0.0.0.0" else str(info["host"])
    try:
        with socket.create_connection((probe_host, int(info["port"])), timeout=0.25):
            info["online"] = True
            info["status_label"] = "ONLINE"
    except OSError:
        info["online"] = False
        info["status_label"] = "OFFLINE"

    return info


def apply_enterprise_theme() -> None:
    """Inject modern glassmorphic NOC/SOC design system CSS into Streamlit."""
    st.markdown(
        """
        <style>
        @import url('https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600;700&display=swap');

        :root {
            --pc-bg: #060913;
            --pc-surface: rgba(13, 19, 34, 0.80);
            --pc-surface-solid: #0d1322;
            --pc-border: rgba(255, 255, 255, 0.08);
            --pc-border-hover: rgba(34, 211, 238, 0.35);
            --pc-cyan: #22d3ee;
            --pc-blue: #3b82f6;
            --pc-text: #f8fafc;
            --pc-muted: #7c8ea6;
        }

        html, body, [class*="css"] {
            font-family: 'Plus Jakarta Sans', -apple-system, BlinkMacSystemFont, sans-serif;
            color: var(--pc-text);
        }

        .stApp {
            background:
                radial-gradient(1100px 520px at 15% -10%, rgba(34, 211, 238, 0.10), transparent 58%),
                radial-gradient(900px 480px at 92% -4%, rgba(99, 102, 241, 0.09), transparent 55%),
                linear-gradient(180deg, #060913 0%, #04070f 100%);
        }

        .block-container {
            padding-top: 1.8rem;
            padding-bottom: 2.2rem;
            max-width: 1480px;
        }

        [data-testid="stHeader"] {
            background: transparent !important;
            height: 2.2rem !important;
        }
        [data-testid="stAppDeployButton"],
        [data-testid="stToolbar"] {
            display: none !important;
        }
        #MainMenu { visibility: hidden; }
        footer { visibility: hidden; }

        /* Custom Scrollbars */
        ::-webkit-scrollbar { width: 6px; height: 6px; }
        ::-webkit-scrollbar-track { background: #060913; }
        ::-webkit-scrollbar-thumb { background: rgba(148, 163, 184, 0.22); border-radius: 999px; }
        ::-webkit-scrollbar-thumb:hover { background: rgba(34, 211, 238, 0.45); }

        /* Sidebar Shell */
        [data-testid="stSidebar"] {
            background: linear-gradient(180deg, #080d1a 0%, #050811 100%);
            border-right: 1px solid rgba(255, 255, 255, 0.07);
        }

        /* Hide raw radio dots in sidebar to create modern clean navigation items */
        [data-testid="stSidebar"] [role="radiogroup"] {
            gap: 5px;
        }
        [data-testid="stSidebar"] [role="radiogroup"] > label > div:first-child {
            display: none !important;
        }
        [data-testid="stSidebar"] [role="radiogroup"] > label {
            background: transparent;
            border: 1px solid transparent;
            border-radius: 10px;
            padding: 9px 13px;
            margin: 0;
            cursor: pointer;
            transition: all 0.16s cubic-bezier(0.4, 0, 0.2, 1);
        }
        [data-testid="stSidebar"] [role="radiogroup"] > label p {
            font-size: 0.87rem !important;
            font-weight: 500 !important;
            color: #94a3b8 !important;
        }
        [data-testid="stSidebar"] [role="radiogroup"] > label:hover {
            background: rgba(255, 255, 255, 0.04);
            border-color: rgba(255, 255, 255, 0.08);
        }
        [data-testid="stSidebar"] [role="radiogroup"] > label:hover p {
            color: #f8fafc !important;
        }
        [data-testid="stSidebar"] [role="radiogroup"] > label:has(input:checked) {
            background: linear-gradient(90deg, rgba(34, 211, 238, 0.15) 0%, rgba(59, 130, 246, 0.07) 100%);
            border: 1px solid rgba(34, 211, 238, 0.30);
            box-shadow: inset 3px 0 0 #22d3ee, 0 4px 14px rgba(0, 0, 0, 0.25);
        }
        [data-testid="stSidebar"] [role="radiogroup"] > label:has(input:checked) p {
            color: #ffffff !important;
            font-weight: 600 !important;
        }

        /* Unified Hero Command Header */
        .pc-hero {
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 16px;
            background: linear-gradient(135deg, rgba(13, 19, 34, 0.90) 0%, rgba(17, 25, 45, 0.78) 100%);
            backdrop-filter: blur(14px);
            border: 1px solid rgba(255, 255, 255, 0.08);
            border-radius: 16px;
            padding: 18px 24px;
            margin-bottom: 16px;
            box-shadow: 0 12px 32px rgba(0, 0, 0, 0.36);
        }

        .pc-hero-eyebrow {
            font-size: 0.67rem;
            font-weight: 700;
            letter-spacing: 0.14em;
            text-transform: uppercase;
            color: #22d3ee;
            margin-bottom: 4px;
        }

        .pc-hero-title {
            font-size: 1.52rem;
            font-weight: 800;
            color: #f8fafc;
            letter-spacing: -0.03em;
            line-height: 1.15;
            margin: 0;
        }

        .pc-hero-subtitle {
            font-size: 0.85rem;
            color: #7c8ea6;
            margin-top: 4px;
        }

        .pc-hero-telemetry {
            display: flex;
            align-items: center;
            flex-wrap: wrap;
            gap: 10px;
        }

        .pc-tele-chip {
            background: rgba(6, 9, 19, 0.65);
            border: 1px solid rgba(255, 255, 255, 0.08);
            border-radius: 10px;
            padding: 7px 12px;
            font-family: 'JetBrains Mono', monospace;
            font-size: 0.76rem;
            color: #cbd5e1;
        }

        /* Glassmorphic KPI Cards */
        .pc-kpi-card {
            position: relative;
            background: linear-gradient(160deg, rgba(15, 23, 42, 0.85) 0%, rgba(10, 15, 29, 0.92) 100%);
            backdrop-filter: blur(10px);
            border: 1px solid rgba(255, 255, 255, 0.08);
            border-radius: 14px;
            padding: 16px 18px;
            box-shadow: 0 8px 24px rgba(0, 0, 0, 0.25);
            transition: border-color 0.2s ease, transform 0.18s ease, box-shadow 0.2s ease;
            margin-bottom: 12px;
        }

        .pc-kpi-card:hover {
            border-color: rgba(34, 211, 238, 0.35);
            transform: translateY(-2px);
            box-shadow: 0 12px 28px rgba(0, 0, 0, 0.38);
        }

        .pc-kpi-head {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 10px;
        }

        .pc-kpi-label {
            font-size: 0.71rem;
            text-transform: uppercase;
            letter-spacing: 0.08em;
            color: #7c8ea6;
            font-weight: 700;
        }

        .pc-kpi-icon {
            width: 28px;
            height: 28px;
            border-radius: 8px;
            display: flex;
            align-items: center;
            justify-content: center;
        }

        .pc-kpi-value {
            font-family: 'JetBrains Mono', monospace;
            font-variant-numeric: tabular-nums;
            font-size: 1.62rem;
            font-weight: 700;
            color: #f8fafc;
            line-height: 1.15;
            letter-spacing: -0.025em;
        }

        .pc-kpi-sub {
            font-size: 0.76rem;
            color: #94a3b8;
            margin-top: 8px;
            font-weight: 500;
        }

        /* Compact Latency Strip inside Cards */
        .pc-metric-grid {
            display: grid;
            grid-template-columns: repeat(2, 1fr);
            gap: 8px;
            margin-top: 8px;
        }

        .pc-mini-tile {
            background: rgba(6, 9, 19, 0.58);
            border: 1px solid rgba(255, 255, 255, 0.06);
            border-radius: 10px;
            padding: 9px 11px;
        }

        .pc-mini-label {
            font-size: 0.66rem;
            text-transform: uppercase;
            letter-spacing: 0.08em;
            color: #64748b;
            font-weight: 700;
        }

        .pc-mini-val {
            font-family: 'JetBrains Mono', monospace;
            font-variant-numeric: tabular-nums;
            font-size: 0.92rem;
            font-weight: 700;
            color: #e2e8f0;
            margin-top: 2px;
        }

        /* Status Badges */
        @keyframes pcPulse {
            0% { box-shadow: 0 0 0 0 rgba(52, 211, 153, 0.65); }
            70% { box-shadow: 0 0 0 7px rgba(52, 211, 153, 0); }
            100% { box-shadow: 0 0 0 0 rgba(52, 211, 153, 0); }
        }

        .pc-badge-online {
            display: inline-flex;
            align-items: center;
            gap: 7px;
            background: rgba(16, 185, 129, 0.14);
            color: #34d399;
            border: 1px solid rgba(52, 211, 153, 0.35);
            border-radius: 999px;
            padding: 4px 11px;
            font-size: 0.71rem;
            font-weight: 700;
            letter-spacing: 0.07em;
        }

        .pc-pulse-dot {
            width: 7px;
            height: 7px;
            border-radius: 50%;
            background: #34d399;
            animation: pcPulse 2s infinite;
        }

        .pc-badge-offline {
            display: inline-flex;
            align-items: center;
            gap: 7px;
            background: rgba(244, 63, 94, 0.14);
            color: #fb7185;
            border: 1px solid rgba(251, 113, 133, 0.35);
            border-radius: 999px;
            padding: 4px 11px;
            font-size: 0.71rem;
            font-weight: 700;
            letter-spacing: 0.07em;
        }

        .pc-offline-dot {
            width: 7px;
            height: 7px;
            border-radius: 50%;
            background: #fb7185;
        }

        .pc-section-title {
            font-size: 0.92rem;
            font-weight: 700;
            color: #e2e8f0;
            letter-spacing: -0.01em;
            margin: 14px 0 10px 0;
            display: flex;
            align-items: center;
            gap: 8px;
        }

        .pc-section-title::before {
            content: "";
            display: inline-block;
            width: 3px;
            height: 14px;
            border-radius: 2px;
            background: #22d3ee;
        }

        .pc-empty-card {
            background: rgba(13, 19, 34, 0.65);
            border: 1px dashed rgba(34, 211, 238, 0.24);
            border-radius: 14px;
            padding: 26px 20px;
            text-align: center;
            margin: 6px 0 14px 0;
        }

        .pc-empty-title {
            font-size: 0.96rem;
            font-weight: 700;
            color: #e2e8f0;
            margin-bottom: 5px;
        }

        .pc-empty-desc {
            font-size: 0.83rem;
            color: #7c8ea6;
            margin-bottom: 10px;
        }

        .pc-code-pill {
            display: inline-block;
            font-family: 'JetBrains Mono', monospace;
            font-size: 0.77rem;
            background: rgba(6, 9, 19, 0.85);
            color: #22d3ee;
            border: 1px solid rgba(34, 211, 238, 0.25);
            border-radius: 8px;
            padding: 5px 11px;
        }

        .pc-progress-wrap {
            background: rgba(6, 9, 19, 0.8);
            border: 1px solid rgba(255, 255, 255, 0.06);
            border-radius: 999px;
            height: 7px;
            overflow: hidden;
            margin-top: 8px;
        }

        .pc-progress-fill {
            height: 100%;
            border-radius: 999px;
            background: linear-gradient(90deg, #3b82f6, #22d3ee);
        }

        /* Segmented Modern Tabs */
        .stTabs [data-baseweb="tab-list"] {
            background: rgba(13, 19, 34, 0.75);
            border: 1px solid rgba(255, 255, 255, 0.08);
            border-radius: 11px;
            padding: 4px;
            gap: 4px;
        }
        .stTabs [data-baseweb="tab"] {
            background: transparent;
            border-radius: 8px;
            padding: 7px 15px;
            color: #94a3b8;
            font-weight: 600;
            font-size: 0.84rem;
            border: none !important;
        }
        .stTabs [aria-selected="true"] {
            background: linear-gradient(135deg, rgba(34, 211, 238, 0.16), rgba(59, 130, 246, 0.14)) !important;
            color: #f8fafc !important;
            border: 1px solid rgba(34, 211, 238, 0.28) !important;
        }
        .stTabs [data-baseweb="tab-highlight"] {
            display: none !important;
        }

        /* Buttons */
        .stButton > button, .stDownloadButton > button {
            border-radius: 9px;
            border: 1px solid rgba(255, 255, 255, 0.12);
            background: rgba(15, 23, 42, 0.85);
            color: #e2e8f0;
            font-weight: 600;
            font-size: 0.83rem;
            transition: all 0.15s ease;
        }
        .stButton > button:hover, .stDownloadButton > button:hover {
            border-color: rgba(34, 211, 238, 0.45);
            color: #ffffff;
        }
        .stButton > button[kind="primary"], .stDownloadButton > button[kind="primary"] {
            background: linear-gradient(135deg, #0ea5e9 0%, #22d3ee 100%);
            color: #04111f;
            border: none;
            font-weight: 700;
            box-shadow: 0 4px 14px rgba(34, 211, 238, 0.25);
        }

        /* Containers & Dataframes */
        [data-testid="stVerticalBlockBorderWrapper"] > div {
            border-color: rgba(255, 255, 255, 0.08) !important;
            background: rgba(13, 19, 34, 0.55);
            border-radius: 14px !important;
        }

        [data-testid="stDataFrame"] {
            border: 1px solid rgba(255, 255, 255, 0.08);
            border-radius: 12px;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def render_page_header(
    title: str,
    subtitle: str,
    eyebrow: str = "PROXYCACHE CONTROL PLANE",
    right_html: str = "",
) -> None:
    right_block = f'<div class="pc-hero-telemetry">{right_html}</div>' if right_html else ""
    markup = (
        '<div class="pc-hero">'
        "<div>"
        f'<div class="pc-hero-eyebrow">{html.escape(eyebrow)}</div>'
        f'<div class="pc-hero-title">{html.escape(title)}</div>'
        f'<div class="pc-hero-subtitle">{html.escape(subtitle)}</div>'
        "</div>"
        f"{right_block}"
        "</div>"
    )
    st.markdown(markup, unsafe_allow_html=True)


def render_kpi_card(
    label: str,
    value: str,
    subtext: str = "",
    accent: str = "cyan",
    progress_pct: float | None = None,
) -> None:
    color, glow = ACCENT_MAP.get(accent, ACCENT_MAP["cyan"])
    icon_svg = SVG_ICONS.get(accent, SVG_ICONS["cyan"])
    sub_html = f'<div class="pc-kpi-sub">{html.escape(subtext)}</div>' if subtext else ""
    prog_html = ""
    if progress_pct is not None:
        clamped = max(0.0, min(100.0, float(progress_pct)))
        prog_html = (
            '<div class="pc-progress-wrap">'
            f'<div class="pc-progress-fill" style="width:{clamped:.1f}%;background:{color};"></div>'
            "</div>"
        )
    markup = (
        '<div class="pc-kpi-card">'
        '<div class="pc-kpi-head">'
        f'<span class="pc-kpi-label">{html.escape(label)}</span>'
        f'<span class="pc-kpi-icon" style="background:{glow};color:{color};">{icon_svg}</span>'
        "</div>"
        f'<div class="pc-kpi-value">{html.escape(value)}</div>'
        f"{prog_html}"
        f"{sub_html}"
        "</div>"
    )
    st.markdown(markup, unsafe_allow_html=True)


def render_empty_state(title: str, description: str, command_hint: str = "") -> None:
    cmd_html = f'<div class="pc-code-pill">{html.escape(command_hint)}</div>' if command_hint else ""
    markup = (
        '<div class="pc-empty-card">'
        f'<div class="pc-empty-title">{html.escape(title)}</div>'
        f'<div class="pc-empty-desc">{html.escape(description)}</div>'
        f"{cmd_html}"
        "</div>"
    )
    st.markdown(markup, unsafe_allow_html=True)


def style_plotly_fig(fig: go.Figure, height: int = 330, show_legend: bool = True) -> go.Figure:
    fig.update_layout(
        height=height,
        showlegend=show_legend,
        paper_bgcolor="rgba(13, 19, 34, 0.78)",
        plot_bgcolor="rgba(6, 9, 19, 0.45)",
        font=dict(family="Plus Jakarta Sans, Inter, sans-serif", color="#cbd5e1", size=12),
        title=dict(
            font=dict(size=14, color="#f8fafc", family="Plus Jakarta Sans, Inter, sans-serif"),
            x=0.025,
            xanchor="left",
            y=0.95,
            yanchor="top",
        ),
        hovermode="x unified",
        hoverlabel=dict(
            bgcolor="#0d1322",
            bordercolor="rgba(34, 211, 238, 0.4)",
            font=dict(color="#f8fafc", size=12),
        ),
        margin=dict(l=18, r=18, t=48, b=50 if show_legend else 22),
        legend=dict(
            bgcolor="rgba(0,0,0,0)",
            orientation="h",
            yanchor="top",
            y=-0.14,
            xanchor="center",
            x=0.5,
            font=dict(size=11, color="#94a3b8"),
        ),
        xaxis=dict(
            gridcolor="rgba(255, 255, 255, 0.05)",
            zeroline=False,
            tickfont=dict(color="#7c8ea6", size=11),
        ),
        yaxis=dict(
            gridcolor="rgba(255, 255, 255, 0.05)",
            zeroline=False,
            tickfont=dict(color="#7c8ea6", size=11),
        ),
    )
    return fig
