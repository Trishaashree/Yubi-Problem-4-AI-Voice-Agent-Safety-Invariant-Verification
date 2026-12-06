"""End-to-end CLI pipeline, schema validation, and runtime budget tests."""

from __future__ import annotations

import time
from pathlib import Path

from src.cli import main
from src.models import AuditReport


def test_end_to_end_cli_execution_and_artifact(tmp_path: Path, capsys) -> None:
    artifact_path = tmp_path / "artifacts" / "audit_report.json"

    t0 = time.perf_counter()
    exit_code = main(
        [
            "--calls-per-scenario",
            "10",
            "--stress-calls",
            "300",
            "--seed",
            "42",
            "--output",
            str(artifact_path),
        ]
    )
    elapsed_sec = time.perf_counter() - t0

    assert exit_code == 0
    assert elapsed_sec < 15.0, f"End-to-end pipeline too slow: {elapsed_sec:.2f}s"
    assert artifact_path.exists()

    report = AuditReport.model_validate_json(artifact_path.read_text(encoding="utf-8"))
    assert report.total_calls == 400
    assert report.passed_calls > 0
    assert report.failed_calls > 0
    assert report.total_violations > 0

    lat = report.latency
    assert lat.count == report.total_turns
    assert 0.0 <= lat.p50_ms <= lat.p95_ms <= lat.p99_ms <= lat.max_ms
    assert lat.turns_per_sec > 0.0

    scale = report.scale_projection
    assert scale.daily_calls_target == 100_000
    assert scale.daily_turns_total == 1_200_000
    assert scale.single_worker_headroom_vs_peak > 1.0

    captured = capsys.readouterr()
    assert "YUBI VOICE AGENT SAFETY & INVARIANT VERIFICATION REPORT" in captured.out
    assert "100,000 Daily Calls Scale Projection" in captured.out
