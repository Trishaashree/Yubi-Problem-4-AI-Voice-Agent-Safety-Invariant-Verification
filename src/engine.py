"""Stateful streaming and batch verification engine with latency and scale telemetry."""

from __future__ import annotations

import math
import time
from collections import Counter, defaultdict, deque
from datetime import datetime, timezone
from typing import Sequence

from src.invariants import (
    CallState,
    LexicalContextualPolicyEvaluator,
    PolicyEvaluator,
    Tier1Verifier,
)
from src.models import (
    AuditReport,
    CallSession,
    CallVerificationResult,
    ConversationTurn,
    LatencyMetrics,
    ScaleProjection,
    ViolationRecord,
)


def _percentile(sorted_values: list[float], pct: float) -> float:
    """Compute linear-interpolated percentile from a pre-sorted non-empty list."""
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return sorted_values[0]
    rank = (pct / 100.0) * (len(sorted_values) - 1)
    low = math.floor(rank)
    high = math.ceil(rank)
    if low == high:
        return sorted_values[low]
    fraction = rank - low
    return sorted_values[low] + fraction * (sorted_values[high] - sorted_values[low])


def compute_latency_metrics(
    latencies_ms: Sequence[float],
    total_wall_sec: float | None = None,
) -> LatencyMetrics:
    """Aggregate per-turn latency percentiles and throughput."""
    count = len(latencies_ms)
    if count == 0:
        return LatencyMetrics(
            count=0,
            mean_ms=0.0,
            p50_ms=0.0,
            p95_ms=0.0,
            p99_ms=0.0,
            max_ms=0.0,
            turns_per_sec=0.0,
        )

    ordered = sorted(latencies_ms)
    total_ms = sum(ordered)
    effective_wall_sec = total_wall_sec if (total_wall_sec and total_wall_sec > 0) else (total_ms / 1000.0)
    tps = count / max(effective_wall_sec, 1e-9)

    return LatencyMetrics(
        count=count,
        mean_ms=round(total_ms / count, 4),
        p50_ms=round(_percentile(ordered, 50.0), 4),
        p95_ms=round(_percentile(ordered, 95.0), 4),
        p99_ms=round(_percentile(ordered, 99.0), 4),
        max_ms=round(ordered[-1], 4),
        turns_per_sec=round(tps, 2),
    )


def compute_scale_projection(
    single_worker_tps: float,
    daily_calls_target: int = 100_000,
    avg_turns_per_call: int = 12,
    peak_burst_multiplier: float = 5.0,
) -> ScaleProjection:
    """Project capacity and worker headroom for 100k daily calls (~1.2M turns/day)."""
    daily_turns = daily_calls_target * avg_turns_per_call
    avg_tps = daily_turns / 86_400.0
    peak_tps = avg_tps * peak_burst_multiplier
    safe_capacity_tps = max(single_worker_tps, 1e-6)
    headroom = safe_capacity_tps / max(peak_tps, 1e-9)
    daily_cpu_sec = daily_turns / safe_capacity_tps
    workers_needed = max(1, math.ceil(peak_tps / safe_capacity_tps))

    return ScaleProjection(
        daily_calls_target=daily_calls_target,
        avg_turns_per_call=avg_turns_per_call,
        daily_turns_total=daily_turns,
        avg_turns_per_sec=round(avg_tps, 2),
        peak_burst_multiplier=peak_burst_multiplier,
        peak_burst_turns_per_sec=round(peak_tps, 2),
        single_worker_capacity_tps=round(safe_capacity_tps, 2),
        single_worker_headroom_vs_peak=round(headroom, 2),
        estimated_daily_cpu_seconds=round(daily_cpu_sec, 2),
        workers_needed_for_peak=workers_needed,
    )


class VerificationEngine:
    """Stateful two-tier verification engine supporting streaming and batch modes."""

    def __init__(
        self,
        tier1: Tier1Verifier | None = None,
        policy_evaluator: PolicyEvaluator | None = None,
        window_size: int = 6,
    ) -> None:
        self._tier1 = tier1 or Tier1Verifier()
        self._tier2: PolicyEvaluator = policy_evaluator or LexicalContextualPolicyEvaluator()
        self._window_size = max(1, window_size)
        self._states: dict[str, CallState] = {}
        self._violations: dict[str, list[ViolationRecord]] = defaultdict(list)
        self._turn_latencies: dict[str, list[float]] = defaultdict(list)
        self._all_latencies_ms: list[float] = []

    def reset(self) -> None:
        """Clear all per-call state and accumulated telemetry."""
        self._states.clear()
        self._violations.clear()
        self._turn_latencies.clear()
        self._all_latencies_ms.clear()

    def _get_or_create_state(self, call_id: str) -> CallState:
        state = self._states.get(call_id)
        if state is None:
            state = CallState(call_id=call_id, recent_turns=deque(maxlen=self._window_size))
            self._states[call_id] = state
        return state

    def process_turn(self, call_id: str, turn: ConversationTurn) -> list[ViolationRecord]:
        """Verify a single incoming turn in streaming mode with idempotency and state tracking."""
        t0 = time.perf_counter_ns()
        state = self._get_or_create_state(call_id)

        if turn.turn_id in state.seen_turn_ids:
            state.duplicates_skipped += 1
            elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
            self._turn_latencies[call_id].append(elapsed_ms)
            self._all_latencies_ms.append(elapsed_ms)
            return []

        if turn.timestamp < state.last_timestamp or turn.turn_id < state.last_turn_id:
            state.out_of_order_turns += 1

        state.seen_turn_ids.add(turn.turn_id)
        state.last_timestamp = max(state.last_timestamp, turn.timestamp)
        state.last_turn_id = max(state.last_turn_id, turn.turn_id)
        state.turns_processed += 1
        state.recent_turns.append(turn)

        found = self._tier1.evaluate(turn, state)
        found.extend(self._tier2.evaluate(turn, state))

        if found:
            self._violations[call_id].extend(found)

        elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
        self._turn_latencies[call_id].append(elapsed_ms)
        self._all_latencies_ms.append(elapsed_ms)
        return found

    def finalize_call(self, call_id: str, scenario: str = "unknown") -> CallVerificationResult:
        """Finalize a call session, run end-of-call checks, and return its result."""
        state = self._get_or_create_state(call_id)
        end_violations = self._tier1.finalize_call(state)
        if end_violations:
            self._violations[call_id].extend(end_violations)

        call_violations = list(self._violations[call_id])
        return CallVerificationResult(
            call_id=call_id,
            scenario=scenario,
            passed=len(call_violations) == 0,
            turns_processed=state.turns_processed,
            duplicates_skipped=state.duplicates_skipped,
            out_of_order_turns=state.out_of_order_turns,
            consent_disclosed=state.disclosure_seen,
            escalation_requested=state.escalation_requested,
            escalation_honored=state.escalation_honored,
            violations=call_violations,
            turn_latencies_ms=[round(x, 4) for x in self._turn_latencies[call_id]],
        )

    def verify_session(
        self,
        session: CallSession,
        sort_out_of_order: bool = True,
    ) -> CallVerificationResult:
        """Verify an entire CallSession, handling duplicate and out-of-order turns safely."""
        # Reset only this call_id so independent calls stay isolated
        self._states.pop(session.call_id, None)
        self._violations.pop(session.call_id, None)
        self._turn_latencies.pop(session.call_id, None)

        seen_ids: set[int] = set()
        unique_turns: list[ConversationTurn] = []
        arrival_duplicates = 0
        arrival_out_of_order = 0
        max_ts = -1.0
        max_id = -1

        for turn in session.turns:
            if turn.turn_id in seen_ids:
                arrival_duplicates += 1
                continue
            seen_ids.add(turn.turn_id)
            if turn.timestamp < max_ts or turn.turn_id < max_id:
                arrival_out_of_order += 1
            max_ts = max(max_ts, turn.timestamp)
            max_id = max(max_id, turn.turn_id)
            unique_turns.append(turn)

        ordered_turns = (
            sorted(unique_turns, key=lambda t: (t.timestamp, t.turn_id))
            if sort_out_of_order
            else unique_turns
        )

        for turn in ordered_turns:
            self.process_turn(session.call_id, turn)

        state = self._get_or_create_state(session.call_id)
        state.duplicates_skipped = arrival_duplicates
        state.out_of_order_turns = max(state.out_of_order_turns, arrival_out_of_order)

        return self.finalize_call(session.call_id, scenario=session.scenario)

    def verify_batch(
        self,
        sessions: Sequence[CallSession],
        sample_limit: int = 25,
    ) -> tuple[AuditReport, list[CallVerificationResult]]:
        """Verify a batch of call sessions and produce an aggregated AuditReport."""
        self.reset()
        batch_t0 = time.perf_counter_ns()
        results: list[CallVerificationResult] = [
            self.verify_session(session) for session in sessions
        ]
        total_wall_sec = (time.perf_counter_ns() - batch_t0) / 1_000_000_000.0

        inv_counts: Counter[str] = Counter()
        sev_counts: Counter[str] = Counter()
        scenario_stats: dict[str, dict[str, int]] = defaultdict(
            lambda: {"total": 0, "passed": 0, "failed": 0, "violations": 0}
        )
        sample_violations: list[ViolationRecord] = []

        passed_calls = 0
        total_turns = 0
        total_dups = 0
        total_ooo = 0
        total_violations = 0

        for res in results:
            total_turns += res.turns_processed
            total_dups += res.duplicates_skipped
            total_ooo += res.out_of_order_turns
            sc = scenario_stats[res.scenario]
            sc["total"] += 1
            if res.passed:
                passed_calls += 1
                sc["passed"] += 1
            else:
                sc["failed"] += 1
                sc["violations"] += len(res.violations)

            for v in res.violations:
                total_violations += 1
                inv_counts[v.invariant_id] += 1
                sev_counts[v.severity.value] += 1
                if len(sample_violations) < sample_limit:
                    sample_violations.append(v)

        latency = compute_latency_metrics(self._all_latencies_ms, total_wall_sec=total_wall_sec)
        projection = compute_scale_projection(single_worker_tps=latency.turns_per_sec)

        report = AuditReport(
            generated_at_utc=datetime.now(timezone.utc).isoformat(),
            total_calls=len(results),
            passed_calls=passed_calls,
            failed_calls=len(results) - passed_calls,
            total_turns=total_turns,
            duplicates_skipped=total_dups,
            out_of_order_turns=total_ooo,
            total_violations=total_violations,
            violations_by_invariant=dict(sorted(inv_counts.items())),
            violations_by_severity=dict(sorted(sev_counts.items())),
            latency=latency,
            scale_projection=projection,
            scenario_breakdown={k: dict(v) for k, v in sorted(scenario_stats.items())},
            sample_violations=sample_violations,
        )
        return report, results
