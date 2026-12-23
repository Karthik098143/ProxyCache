"""Streamlit Administration Dashboard entry point for ProxyCache."""

from __future__ import annotations

from datetime import datetime, timezone

import streamlit as st

from analytics.metrics import MetricsEngine
from config.settings import load_settings
from dashboard.analytics import render_analytics
from dashboard.cache import render_cache
from dashboard.logs import render_logs
from dashboard.overview import render_overview
from dashboard.security import render_security
from dashboard.settings import render_settings
from dashboard.testing_console import render_testing_console
from dashboard.theme import (
    IST_TZ,
    apply_enterprise_theme,
    format_bytes,
    get_proxy_runtime_status,
)
from dashboard.traffic import render_traffic
from database.db_manager import DatabaseManager


st.set_page_config(
    page_title="ProxyCache · Enterprise Caching Proxy",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


_INITIALIZED_DBS: set[str] = set()


def _get_db(db_path: str) -> DatabaseManager:
    db = DatabaseManager(db_path)
    if db_path not in _INITIALIZED_DBS:
        db.initialize(seed_defaults=True)
        _INITIALIZED_DBS.add(db_path)
    return db


def main() -> None:
    apply_enterprise_theme()
    base_settings = load_settings()
    db = _get_db(str(base_settings.db_path))
    settings = load_settings(db_overrides=db.get_all_settings())
    runtime = get_proxy_runtime_status(settings)
    summary = MetricsEngine(db).get_summary()

    with st.sidebar:
        # Brand Logo
        st.markdown(
            """
            <div style="display:flex;align-items:center;gap:12px;padding:4px 4px 14px 4px;">
                <div style="width:38px;height:38px;border-radius:11px;background:linear-gradient(135deg,#0ea5e9,#22d3ee);display:flex;align-items:center;justify-content:center;box-shadow:0 6px 18px rgba(34,211,238,0.28);">
                    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#04111f" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round">
                        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
                        <path d="M9 12l2 2 4-4"/>
                    </svg>
                </div>
                <div>
                    <div style="font-size:1.22rem;font-weight:800;letter-spacing:-0.03em;color:#f8fafc;line-height:1.1;">
                        Proxy<span style="color:#22d3ee;">Cache</span>
                    </div>
                    <div style="font-size:0.68rem;color:#64748b;font-weight:700;letter-spacing:0.08em;margin-top:2px;">
                        HTTP/HTTPS CACHING PROXY
                    </div>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        badge = (
            '<span class="pc-badge-online"><span class="pc-pulse-dot"></span>PROXY ONLINE</span>'
            if runtime["online"]
            else '<span class="pc-badge-offline"><span class="pc-offline-dot"></span>PROXY OFFLINE</span>'
        )
        st.markdown(
            f"""
            <div style="background:rgba(13,19,34,0.85);border:1px solid rgba(255,255,255,0.08);border-radius:12px;padding:12px 13px;margin-bottom:16px;">
                <div style="display:flex;justify-content:space-between;align-items:center;">
                    {badge}
                    <span style="font-family:'JetBrains Mono',monospace;font-size:0.72rem;color:#7c8ea6;">:{runtime['port']}</span>
                </div>
                <div style="font-family:'JetBrains Mono',monospace;font-size:0.76rem;color:#cbd5e1;margin-top:9px;">
                    {runtime['host']}:{runtime['port']}
                </div>
                <div style="display:grid;grid-template-columns:repeat(3,1fr);gap:6px;margin-top:10px;padding-top:9px;border-top:1px solid rgba(255,255,255,0.07);text-align:center;">
                    <div>
                        <div style="font-size:0.62rem;color:#64748b;font-weight:700;">REQS</div>
                        <div style="font-family:'JetBrains Mono',monospace;font-size:0.8rem;font-weight:700;color:#f8fafc;">{summary['total_requests']:,}</div>
                    </div>
                    <div>
                        <div style="font-size:0.62rem;color:#64748b;font-weight:700;">HIT</div>
                        <div style="font-family:'JetBrains Mono',monospace;font-size:0.8rem;font-weight:700;color:#34d399;">{summary['cache_hit_ratio']:.0f}%</div>
                    </div>
                    <div>
                        <div style="font-size:0.62rem;color:#64748b;font-weight:700;">SAVED</div>
                        <div style="font-family:'JetBrains Mono',monospace;font-size:0.8rem;font-weight:700;color:#22d3ee;">{format_bytes(summary['estimated_bandwidth_saved'])}</div>
                    </div>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        st.markdown(
            '<div style="font-size:0.66rem;font-weight:700;letter-spacing:0.13em;color:#64748b;margin:0 0 6px 6px;">MODULES</div>',
            unsafe_allow_html=True,
        )
        page = st.radio(
            "Navigation",
            [
                "Overview Dashboard",
                "Live Traffic Monitor",
                "Cache Management",
                "Security Center",
                "Bandwidth Analytics",
                "Request Logs",
                "Proxy Testing Console",
                "Proxy Configuration",
            ],
            label_visibility="collapsed",
        )

        st.markdown("<div style='height:12px;'></div>", unsafe_allow_html=True)
        if st.button("Sync Live Telemetry", type="primary", width="stretch"):
            st.rerun()
        now_ist = datetime.now(IST_TZ).strftime("%d %b %Y %H:%M:%S IST")
        st.caption(f"SQLite WAL · Synced {now_ist}")

    if page == "Overview Dashboard":
        render_overview(db, settings)
    elif page == "Live Traffic Monitor":
        render_traffic(db)
    elif page == "Cache Management":
        render_cache(db, settings)
    elif page == "Security Center":
        render_security(db, settings)
    elif page == "Bandwidth Analytics":
        render_analytics(db)
    elif page == "Request Logs":
        render_logs(db)
    elif page == "Proxy Testing Console":
        render_testing_console(db, settings)
    elif page == "Proxy Configuration":
        render_settings(db, settings)


if __name__ == "__main__":
    main()
