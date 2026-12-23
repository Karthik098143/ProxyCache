"""Proxy Configuration page for core proxy, cache, and content-filtering settings."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from config.settings import ProxySettings, load_settings
from dashboard.theme import render_page_header
from database.db_manager import DatabaseManager


def render_settings(db: DatabaseManager, settings: ProxySettings) -> None:
    render_page_header(
        "Proxy Configuration",
        "Configure proxy host/port, cache size, Cache-Control default TTL, connection timeouts, concurrency, and domain filtering.",
        eyebrow="PROXY CONFIGURATION",
    )

    db_overrides = db.get_all_settings()
    current = load_settings(db_overrides=db_overrides, ensure_dirs=False)

    st.info(
        "Cache size, default TTL, timeouts, and domain filtering sync automatically to the running proxy server. Host and port changes require restarting `python main.py`."
    )

    with st.form("proxy_config_form"):
        col1, col2 = st.columns(2)
        with col1:
            st.markdown('<div class="pc-section-title">Proxy & Cache Settings</div>', unsafe_allow_html=True)
            proxy_host = st.text_input("Proxy Host", value=current.proxy_host)
            proxy_port = st.number_input("Proxy Port", min_value=1024, max_value=65535, value=int(current.proxy_port), step=1)
            max_cache_size_mb = st.number_input("Max Cache Size (MB)", min_value=1, max_value=102400, value=int(current.max_cache_size_mb), step=16)
            default_cache_ttl = st.number_input("Default Cache TTL (seconds)", min_value=0, max_value=86400, value=int(current.default_cache_ttl), step=30)

        with col2:
            st.markdown('<div class="pc-section-title">Connections, Logging & Filtering</div>', unsafe_allow_html=True)
            connection_timeout = st.number_input("Connection Timeout (seconds)", min_value=1.0, max_value=300.0, value=float(current.connection_timeout), step=1.0)
            max_concurrent = st.number_input("Max Concurrent Connections", min_value=1, max_value=5000, value=int(current.max_concurrent_connections), step=10)
            log_level = st.selectbox(
                "Logging Level",
                ["DEBUG", "INFO", "WARNING", "ERROR"],
                index=["DEBUG", "INFO", "WARNING", "ERROR"].index(
                    current.log_level if current.log_level in {"DEBUG", "INFO", "WARNING", "ERROR"} else "INFO"
                ),
            )
            enable_filtering = st.checkbox("Enable Domain Filtering", value=bool(current.enable_domain_filtering))

        allow_non_loopback = st.checkbox(
            "Confirm non-loopback bind (only enable if listening beyond 127.0.0.1 is intentional)",
            value=(current.proxy_host not in {"127.0.0.1", "localhost", "::1"}),
        )

        submitted = st.form_submit_button("Save Configuration", type="primary")
        if submitted:
            clean_host = proxy_host.strip()
            if clean_host not in {"127.0.0.1", "localhost", "::1"} and not allow_non_loopback:
                st.error(
                    "Unsafe configuration blocked: binding to a non-loopback address requires explicit confirmation."
                )
                return

            proposed = {
                "proxy_host": clean_host,
                "proxy_port": str(int(proxy_port)),
                "max_cache_size_mb": str(int(max_cache_size_mb)),
                "default_cache_ttl": str(int(default_cache_ttl)),
                "connection_timeout": str(float(connection_timeout)),
                "max_concurrent_connections": str(int(max_concurrent)),
                "log_level": log_level,
                "enable_domain_filtering": "true" if enable_filtering else "false",
            }
            try:
                load_settings(db_overrides=proposed, ensure_dirs=False)
                db.update_settings_bulk(proposed)
                st.success("Configuration validated and saved to SQLite (`proxy_settings`).")
            except ValueError as exc:
                st.error(f"Validation error: {exc}")

    st.markdown('<div class="pc-section-title">Enforced Network Security Policy</div>', unsafe_allow_html=True)
    guardrails = [
        {"Protection": "Private IPv4/IPv6 Blocking", "State": "ENFORCED" if not current.allow_private_ips else "RELAXED", "Detail": "Blocks private, reserved, and link-local destinations"},
        {"Protection": "Localhost Loopback Blocking", "State": "ENFORCED" if not current.allow_localhost else "RELAXED", "Detail": "Rejects 127.0.0.0/8, ::1, and localhost"},
        {"Protection": "Allowed Client Networks", "State": "RESTRICTED", "Detail": ", ".join(current.allowed_client_networks)},
        {"Protection": "Permitted Destination Ports", "State": "WHITELISTED", "Detail": ", ".join(str(p) for p in current.allowed_ports)},
    ]
    st.dataframe(pd.DataFrame(guardrails), hide_index=True, width="stretch")
