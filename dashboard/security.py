"""Security Center page for malicious domain filtering, allowlist management, and blocked event history."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from analytics.reports import export_security_events_csv
from config.settings import ProxySettings
from dashboard.theme import (
    format_timestamp_ist,
    render_empty_state,
    render_kpi_card,
    render_page_header,
)
from database.db_manager import DatabaseManager
from security.domain_filter import DomainFilter, DomainValidationError, validate_domain_name


def render_security(db: DatabaseManager, settings: ProxySettings) -> None:
    db_settings = db.get_all_settings()
    filtering_enabled = (
        db_settings.get("enable_domain_filtering", str(settings.enable_domain_filtering)).lower()
        == "true"
    )
    domain_filter = DomainFilter(db, enabled=filtering_enabled)

    blocked = db.list_blocked_domains(enabled_only=False)
    allowed = db.list_allowed_domains(enabled_only=False)
    events_total = db.count_security_events()
    events = db.list_security_events(limit=300)

    active_blocked = sum(1 for r in blocked if int(r.get("enabled", 0)) == 1)
    inactive_blocked = len(blocked) - active_blocked
    active_allowed = sum(1 for r in allowed if int(r.get("enabled", 0)) == 1)
    inactive_allowed = len(allowed) - active_allowed

    status_chip = (
        '<span class="pc-badge-online"><span class="pc-pulse-dot"></span>FILTERING ENABLED</span>'
        if filtering_enabled
        else '<span class="pc-badge-offline"><span class="pc-offline-dot"></span>FILTERING PAUSED</span>'
    )
    render_page_header(
        "Security Center",
        "Block malicious domains, manage trusted allowlist entries, and inspect blocked request events.",
        eyebrow="CONTENT FILTERING & DOMAIN SECURITY",
        right_html=status_chip,
    )

    c1, c2, c3, c4 = st.columns(4)
    with c1:
        render_kpi_card(
            "Filtering Engine",
            "ENABLED" if filtering_enabled else "PAUSED",
            "Enforcing domain rules" if filtering_enabled else "User block rules bypassed",
            accent="emerald" if filtering_enabled else "amber",
        )
    with c2:
        render_kpi_card(
            "Blocked Domains",
            f"{len(blocked):,}",
            f"{active_blocked} enabled · {inactive_blocked} disabled",
            accent="rose",
        )
    with c3:
        render_kpi_card(
            "Trusted Domains",
            f"{len(allowed):,}",
            f"{active_allowed} enabled · {inactive_allowed} disabled",
            accent="cyan",
        )
    with c4:
        render_kpi_card(
            "Blocked Attempts",
            f"{events_total:,}",
            "Recorded security denials",
            accent="amber",
        )

    with st.container(border=True):
        t1, t2, t3 = st.columns([1.4, 1.8, 1.0])
        with t1:
            new_toggle = st.toggle(
                "Enable Domain Filtering Engine",
                value=filtering_enabled,
                key="sec_domain_filtering_toggle",
            )
            if new_toggle != filtering_enabled:
                db.set_setting("enable_domain_filtering", "true" if new_toggle else "false")
                st.success(
                    "Domain Filtering Engine ENABLED in SQLite."
                    if new_toggle
                    else "Domain Filtering Engine PAUSED in SQLite."
                )
                st.rerun()
        with t2:
            search_domain = st.text_input(
                "Search domain rules",
                placeholder="Search e.g. example.com",
                key="sec_search_domain",
            )
        with t3:
            rule_state_filter = st.selectbox(
                "Rule State",
                ["All Rules", "Enabled Only", "Disabled Only"],
                key="sec_rule_state_filter",
            )

    if not filtering_enabled:
        st.warning(
            "Domain Filtering Engine is currently **PAUSED**: user-configured domain block rules are bypassed. Mandatory private-IP and localhost protections remain enforced."
        )

    search_q = search_domain.strip().lower()

    def _apply_filters(rows: list[dict]) -> list[dict]:
        out = rows
        if rule_state_filter == "Enabled Only":
            out = [r for r in out if int(r.get("enabled", 0)) == 1]
        elif rule_state_filter == "Disabled Only":
            out = [r for r in out if int(r.get("enabled", 0)) == 0]
        if search_q:
            out = [
                r
                for r in out
                if search_q in str(r.get("domain", "")).lower()
                or search_q in str(r.get("reason", "")).lower()
                or search_q in str(r.get("category", "")).lower()
            ]
        return out

    tab_block, tab_allow, tab_events = st.tabs(
        ["Blocked Domains", "Trusted Allowlist", "Security Event History"]
    )

    with tab_block:
        with st.form("add_blocked_form", clear_on_submit=True):
            b1, b2, b3, b4 = st.columns([2, 2, 1.2, 1])
            with b1:
                b_dom = st.text_input("Domain to Block", placeholder="malware.example.com")
            with b2:
                b_reason = st.text_input("Reason", placeholder="Malicious / blocked host")
            with b3:
                b_cat = st.selectbox("Category", ["malware", "phishing", "tracking", "advertising", "custom"])
            with b4:
                st.write("")
                st.write("")
                submitted_b = st.form_submit_button("Add Rule", type="primary")
            remove_allow_conflict = st.checkbox(
                "Remove matching Trusted Allowlist rule if present (ensures block takes immediate effect)",
                value=True,
                key="sec_remove_allow_conflict",
            )
            if submitted_b:
                try:
                    clean_dom = validate_domain_name(b_dom)
                    domain_filter.add_blocked_domain(
                        clean_dom,
                        reason=b_reason or f"Blocked ({b_cat})",
                        category=b_cat,
                        allow_update=False,
                    )
                    if db.allowed_domain_exists(clean_dom):
                        if remove_allow_conflict:
                            domain_filter.remove_allowed_domain(clean_dom)
                            st.success(
                                f"Added '{clean_dom}' ({b_cat}) to blocklist and removed conflicting Trusted Allowlist entry."
                            )
                        else:
                            st.warning(
                                f"Added '{clean_dom}' to blocklist. Note: it also exists in Trusted Allowlist, which takes precedence at equal specificity."
                            )
                    else:
                        st.success(f"Added '{clean_dom}' ({b_cat}) to blocklist.")
                    st.rerun()
                except DomainValidationError as exc:
                    st.error(str(exc))

        conflicting_domains = sorted(
            {
                r["domain"]
                for r in blocked
                if int(r.get("enabled", 0)) == 1
            }
            & {
                r["domain"]
                for r in allowed
                if int(r.get("enabled", 0)) == 1
            }
        )
        if conflicting_domains:
            st.warning(
                f"Allowlist override active for: {', '.join(conflicting_domains)} — these domains are enabled in both Blocked Domains and Trusted Allowlist (Trusted Allowlist takes precedence unless removed/disabled)."
            )

        filtered_blocked = _apply_filters(blocked)
        if filtered_blocked:
            st.caption(f"Displaying {len(filtered_blocked)} of {len(blocked)} blocked domain rules.")
            df_b = pd.DataFrame(filtered_blocked)
            df_b["status"] = df_b["enabled"].map({1: "ENABLED", 0: "DISABLED"}).fillna("DISABLED")
            df_b["reason_display"] = df_b["reason"].apply(lambda v: v if str(v).strip() else "—")
            df_b["created_at"] = df_b["created_at"].apply(format_timestamp_ist)
            st.dataframe(
                df_b[["domain", "category", "reason_display", "status", "created_at"]],
                hide_index=True,
                width="stretch",
                column_config={
                    "domain": st.column_config.TextColumn("Blocked Domain"),
                    "category": st.column_config.TextColumn("Category", width="small"),
                    "reason_display": st.column_config.TextColumn("Policy Reason"),
                    "status": st.column_config.TextColumn("State", width="small"),
                    "created_at": st.column_config.TextColumn("Created (IST)"),
                },
            )

            rm1, rm2, rm3 = st.columns([3, 1, 1])
            with rm1:
                sel_b = st.selectbox("Manage blocked rule", [r["domain"] for r in filtered_blocked], key="sel_b")
            with rm2:
                st.write("")
                st.write("")
                cur_row = next(r for r in filtered_blocked if r["domain"] == sel_b)
                toggle_label = "Disable Rule" if int(cur_row["enabled"]) == 1 else "Enable Rule"
                if st.button(toggle_label, key="toggle_b"):
                    domain_filter.toggle_blocked_domain(sel_b, not bool(int(cur_row["enabled"])))
                    st.rerun()
            with rm3:
                st.write("")
                st.write("")
                if st.button("Remove Rule", key="del_b"):
                    domain_filter.remove_blocked_domain(sel_b)
                    st.success(f"Removed '{sel_b}'.")
                    st.rerun()
        elif blocked:
            render_empty_state(
                "No Rules Match Current Filter",
                f"There are {len(blocked)} blocked rules in SQLite, but none match the active search or state filter.",
            )
        else:
            render_empty_state("No Blocked Rules Configured", "Add a domain rule above to block malicious destinations.")

    with tab_allow:
        st.caption(
            "Precedence Policy: 1) Mandatory private-IP and localhost guards are always enforced. "
            "2) Most-specific matching rule wins. 3) At equal specificity, Trusted Allowlist overrides Blocklist."
        )
        with st.form("add_allowed_form", clear_on_submit=True):
            a1, a2, a3 = st.columns([2, 3, 1])
            with a1:
                a_dom = st.text_input("Trusted Domain", placeholder="trusted.example.org")
            with a2:
                a_reason = st.text_input("Reason", placeholder="Approved trusted domain")
            with a3:
                st.write("")
                st.write("")
                submitted_a = st.form_submit_button("Add Trusted", type="primary")
            if submitted_a:
                try:
                    clean_dom = validate_domain_name(a_dom)
                    domain_filter.add_allowed_domain(
                        clean_dom,
                        reason=a_reason or "Trusted allowlist rule",
                        allow_update=False,
                    )
                    st.success(f"Added '{clean_dom}' to Trusted Allowlist.")
                    st.rerun()
                except DomainValidationError as exc:
                    st.error(str(exc))

        filtered_allowed = _apply_filters(allowed)
        if filtered_allowed:
            st.caption(f"Displaying {len(filtered_allowed)} of {len(allowed)} trusted domain rules.")
            df_a = pd.DataFrame(filtered_allowed)
            df_a["status"] = df_a["enabled"].map({1: "ENABLED", 0: "DISABLED"}).fillna("DISABLED")
            df_a["reason_display"] = df_a["reason"].apply(lambda v: v if str(v).strip() else "—")
            df_a["created_at"] = df_a["created_at"].apply(format_timestamp_ist)
            st.dataframe(
                df_a[["domain", "reason_display", "status", "created_at"]],
                hide_index=True,
                width="stretch",
                column_config={
                    "domain": st.column_config.TextColumn("Trusted Domain"),
                    "reason_display": st.column_config.TextColumn("Reason"),
                    "status": st.column_config.TextColumn("State", width="small"),
                    "created_at": st.column_config.TextColumn("Created (IST)"),
                },
            )

            ra1, ra2, ra3 = st.columns([3, 1, 1])
            with ra1:
                sel_a = st.selectbox("Manage allowlist rule", [r["domain"] for r in filtered_allowed], key="sel_a")
            with ra2:
                st.write("")
                st.write("")
                cur_a = next(r for r in filtered_allowed if r["domain"] == sel_a)
                if st.button("Disable" if int(cur_a["enabled"]) == 1 else "Enable", key="toggle_a"):
                    domain_filter.toggle_allowed_domain(sel_a, not bool(int(cur_a["enabled"])))
                    st.rerun()
            with ra3:
                st.write("")
                st.write("")
                if st.button("Remove Trusted", key="del_a"):
                    domain_filter.remove_allowed_domain(sel_a)
                    st.success(f"Removed '{sel_a}'.")
                    st.rerun()
        elif allowed:
            render_empty_state(
                "No Trusted Rules Match Current Filter",
                f"There are {len(allowed)} trusted rules in SQLite, but none match the active search or state filter.",
            )
        else:
            render_empty_state("No Allowlist Rules Configured", "Add a trusted domain above.")

    with tab_events:
        if events:
            event_types = sorted({str(e["event_type"]) for e in events})
            sel_ev_type = st.selectbox("Filter Event Type", ["ALL", *event_types], key="sec_event_type_filter")
            filtered_events = (
                events if sel_ev_type == "ALL" else [e for e in events if e["event_type"] == sel_ev_type]
            )
            st.caption(f"Showing {len(filtered_events)} of {len(events)} blocked security events.")
            df_ev = pd.DataFrame(filtered_events)
            df_ev["timestamp"] = df_ev["timestamp"].apply(format_timestamp_ist)
            st.dataframe(
                df_ev[["timestamp", "client_ip", "method", "hostname", "event_type", "rule_domain", "reason"]],
                hide_index=True,
                width="stretch",
                column_config={
                    "timestamp": st.column_config.TextColumn("Timestamp (IST)"),
                    "client_ip": st.column_config.TextColumn("Client IP"),
                    "method": st.column_config.TextColumn("Method", width="small"),
                    "hostname": st.column_config.TextColumn("Destination"),
                    "event_type": st.column_config.TextColumn("Event Type"),
                    "rule_domain": st.column_config.TextColumn("Matched Rule"),
                    "reason": st.column_config.TextColumn("Block Reason"),
                },
            )
            st.download_button(
                "Export Security Events CSV",
                data=export_security_events_csv(filtered_events),
                file_name="proxycache_security_events.csv",
                mime="text/csv",
                type="primary",
            )
        else:
            render_empty_state(
                "No Security Denials Recorded",
                "Blocked domain attempts and private-IP rejections will appear here.",
            )
