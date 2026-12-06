"""Command-line interface for running voice agent invariant verification and scale benchmarks."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from src.engine import VerificationEngine
from src.models import AuditReport
from src.simulator import generate_benchmark_suite, generate_stress_batch


def _format_summary(report: AuditReport, output_path: Path) -> str:
    lat = report.latency
    scale = report.scale_projection
    lines = [
        "=" * 72,
        "YUBI VOICE AGENT SAFETY & INVARIANT VERIFICATION REPORT",
        "=" * 72,
        f"Total Calls Verified : {report.total_calls:,}",
        f"  Passed Calls       : {report.passed_calls:,}",
        f"  Failed Calls       : {report.failed_calls:,}",
        f"Total Turns Verified : {report.total_turns:,}",
        f"  Duplicates Skipped : {report.duplicates_skipped:,}",
        f"  Out-of-Order Turns : {report.out_of_order_turns:,}",
        f"Total Violations     : {report.total_violations:,}",
        "",
        "Violations by Invariant:",
    ]
    if report.violations_by_invariant:
        for inv_id, count in report.violations_by_invariant.items():
            lines.append(f"  - {inv_id:<24}: {count:,}")
    else:
        lines.append("  - None")

    lines.extend(
        [
            "",
            "Violations by Severity:",
            *[f"  - {sev:<24}: {cnt:,}" for sev, cnt in report.violations_by_severity.items()],
            "",
            "Per-Turn Latency & Throughput:",
            f"  - mean                   : {lat.mean_ms:.4f} ms",
            f"  - p50                    : {lat.p50_ms:.4f} ms",
            f"  - p95                    : {lat.p95_ms:.4f} ms",
            f"  - p99                    : {lat.p99_ms:.4f} ms",
            f"  - max                    : {lat.max_ms:.4f} ms",
            f"  - throughput             : {lat.turns_per_sec:,.2f} turns/sec",
            "",
            "100,000 Daily Calls Scale Projection (12 turns/call = 1.2M turns/day):",
            f"  - avg daily rate         : {scale.avg_turns_per_sec:,.2f} turns/sec",
            f"  - {scale.peak_burst_multiplier:.1f}x peak burst rate    : {scale.peak_burst_turns_per_sec:,.2f} turns/sec",
            f"  - 1-worker capacity      : {scale.single_worker_capacity_tps:,.2f} turns/sec",
            f"  - headroom vs peak       : {scale.single_worker_headroom_vs_peak:,.2f}x",
            f"  - daily CPU time         : {scale.estimated_daily_cpu_seconds:,.2f} CPU-sec/day",
            f"  - workers needed @ peak  : {scale.workers_needed_for_peak}",
            "",
            "Scenario Breakdown:",
        ]
    )
    for scenario, stats in report.scenario_breakdown.items():
        lines.append(
            f"  - {scenario:<30} total={stats['total']:<4} "
            f"passed={stats['passed']:<4} failed={stats['failed']:<4} "
            f"violations={stats['violations']}"
        )
    lines.extend(
        [
            "",
            f"JSON Report Artifact : {output_path}",
            "=" * 72,
        ]
    )
    return "\n".join(lines)


def run_pipeline(
    calls_per_scenario: int = 25,
    stress_calls: int = 750,
    seed: int = 42,
    output_path: Path = Path("artifacts/audit_report.json"),
) -> AuditReport:
    """Generate synthetic normal + adversarial calls, verify invariants, and persist JSON report."""
    suite = generate_benchmark_suite(calls_per_scenario=calls_per_scenario, seed=seed)
    if stress_calls > 0:
        suite.extend(generate_stress_batch(n_calls=stress_calls, seed=seed + 1))

    engine = VerificationEngine()
    report, _ = engine.verify_batch(suite)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    return report


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run AI Voice Agent Safety & Invariant Verification benchmark."
    )
    parser.add_argument(
        "--calls-per-scenario",
        type=int,
        default=25,
        help="Number of synthetic calls per scenario in the balanced suite (default: 25).",
    )
    parser.add_argument(
        "--stress-calls",
        type=int,
        default=750,
        help="Additional high-volume mixed calls for scale benchmarking (default: 750).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Deterministic PRNG seed for synthetic transcript generation (default: 42).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("artifacts/audit_report.json"),
        help="Path to write the JSON audit report artifact.",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    try:
        args = parse_args(argv)
        report = run_pipeline(
            calls_per_scenario=args.calls_per_scenario,
            stress_calls=args.stress_calls,
            seed=args.seed,
            output_path=args.output,
        )
        print(_format_summary(report, args.output))
        return 0
    except Exception as exc:  # pragma: no cover - unexpected internal failure guard
        print(f"ERROR: Verification pipeline failed unexpectedly: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
