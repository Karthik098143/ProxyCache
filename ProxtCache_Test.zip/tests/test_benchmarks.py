"""Automated benchmark verification and optimization correctness tests (Phase 5)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from database.db_manager import DatabaseManager
from scripts.benchmark import run_benchmark_suite, write_reports
from security.domain_filter import DomainFilter


@pytest.mark.asyncio
async def test_benchmark_suite_and_report_exports(tmp_path: Path) -> None:
    report = await run_benchmark_suite(
        small_bytes=512,
        medium_bytes=4096,
        large_bytes=16384,
        http_iterations=3,
        concurrency_iterations=4,
        connect_iterations=3,
        concurrency_levels=(1, 5),
    )

    assert report["environment"]["active_connections_after_run"] == 0
    assert "sqlite" in report["micro_benchmarks"]
    assert "cache" in report["micro_benchmarks"]

    summary = report["dashboard_metrics_summary"]
    assert summary["total_requests"] > 0
    assert summary["cache_hits"] > 0
    assert summary["revalidated_requests"] > 0
    assert summary["cache_misses"] > 0
    assert summary["https_connect_requests"] > 0
    assert summary["estimated_bandwidth_saved"] > 0
    assert 0.0 < summary["bandwidth_savings_pct"] < 100.0
    assert summary["cache_hit_ratio"] > 0.0

    # Every scenario must achieve 100% deterministic local success
    scenarios = report["scenarios"]
    assert len(scenarios) > 0
    for row in scenarios:
        assert row["success_rate_pct"] == 100.0, f"Scenario failed: {row}"
        assert row["avg_ms"] >= 0.0
        assert row["p95_ms"] >= row["p50_ms"]

    # Verify JSON and CSV exports
    json_path, csv_path = write_reports(report, tmp_path / "bench_out", "test")
    assert json_path.exists()
    assert csv_path.exists()
    parsed = json.loads(json_path.read_text(encoding="utf-8"))
    assert len(parsed["scenarios"]) == len(scenarios)


def test_domain_filter_snapshot_cache_sees_cross_connection_updates(tmp_path: Path) -> None:
    db_path = tmp_path / "cross_conn_filter.db"
    db_proxy = DatabaseManager(db_path)
    db_proxy.initialize()
    db_dashboard = DatabaseManager(db_path)

    df = DomainFilter(db_proxy, enabled=True)
    try:
        # Warm snapshot cache
        assert df.check_domain("ads.cross-test.example").allowed is True

        # Separate DB connection simulates Security Center adding a block rule
        db_dashboard.add_blocked_domain("cross-test.example", reason="cross-conn", category="ads")

        decision = df.check_domain("ads.cross-test.example")
        assert decision.allowed is False
        assert decision.matched_rule == "cross-test.example"

        # Same-DB mutation via DomainFilter also invalidates immediately
        df.remove_blocked_domain("cross-test.example")
        assert df.check_domain("ads.cross-test.example").allowed is True
    finally:
        db_proxy.close()
        db_dashboard.close()
