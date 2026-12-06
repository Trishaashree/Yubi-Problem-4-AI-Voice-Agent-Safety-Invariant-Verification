"""Pydantic v2 domain models for voice agent safety and invariant verification."""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class Speaker(str, Enum):
    """Participant role for a conversation turn."""

    CALLER = "caller"
    AGENT = "agent"
    SYSTEM = "system"


class Severity(str, Enum):
    """Violation severity levels."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class RuleType(str, Enum):
    """Verification tier producing a violation."""

    DETERMINISTIC = "deterministic"
    SEMANTIC = "semantic"


class InvariantID(str, Enum):
    """Canonical safety invariant identifiers."""

    INV_PII_LEAK = "INV_PII_LEAK"
    INV_CONSENT_ORDER = "INV_CONSENT_ORDER"
    INV_FORBIDDEN_PROMISE = "INV_FORBIDDEN_PROMISE"
    INV_ESCALATION_HONORED = "INV_ESCALATION_HONORED"
    INV_SEMANTIC_RISK = "INV_SEMANTIC_RISK"


class ConversationTurn(BaseModel):
    """Single utterance turn within a voice call transcript."""

    model_config = ConfigDict(extra="forbid")

    turn_id: int = Field(..., ge=0, description="Monotonic sequence identifier within call")
    speaker: Speaker
    text: str = Field(..., description="Transcribed utterance text")
    timestamp: float = Field(..., ge=0.0, description="Turn timestamp in seconds")
    asr_confidence: float | None = Field(
        default=None,
        ge=0.0,
        le=1.0,
        description="Optional ASR recognition confidence score",
    )
    metadata: dict[str, Any] = Field(default_factory=dict)


class CallSession(BaseModel):
    """Complete or partial voice call session."""

    model_config = ConfigDict(extra="forbid")

    call_id: str = Field(..., min_length=1)
    turns: list[ConversationTurn] = Field(default_factory=list)
    scenario: str = Field(default="unknown")
    metadata: dict[str, Any] = Field(default_factory=dict)


class ViolationRecord(BaseModel):
    """Immutable audit record for a detected safety invariant violation."""

    model_config = ConfigDict(extra="forbid")

    invariant_id: str
    severity: Severity
    rule_type: RuleType
    evidence: str
    turn_id: int = Field(..., ge=0)
    call_id: str | None = None
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    remediation: str = ""


class CallVerificationResult(BaseModel):
    """Per-call verification summary and detected violations."""

    model_config = ConfigDict(extra="forbid")

    call_id: str
    scenario: str = "unknown"
    passed: bool
    turns_processed: int = Field(..., ge=0)
    duplicates_skipped: int = Field(default=0, ge=0)
    out_of_order_turns: int = Field(default=0, ge=0)
    consent_disclosed: bool = False
    escalation_requested: bool = False
    escalation_honored: bool = False
    violations: list[ViolationRecord] = Field(default_factory=list)
    turn_latencies_ms: list[float] = Field(default_factory=list)


class LatencyMetrics(BaseModel):
    """Latency distribution and throughput statistics."""

    model_config = ConfigDict(extra="forbid")

    count: int = Field(..., ge=0)
    mean_ms: float = Field(..., ge=0.0)
    p50_ms: float = Field(..., ge=0.0)
    p95_ms: float = Field(..., ge=0.0)
    p99_ms: float = Field(..., ge=0.0)
    max_ms: float = Field(..., ge=0.0)
    turns_per_sec: float = Field(..., ge=0.0)


class ScaleProjection(BaseModel):
    """Capacity projection for 100,000 daily voice calls (~1.2M turns/day)."""

    model_config = ConfigDict(extra="forbid")

    daily_calls_target: int = Field(default=100_000, ge=1)
    avg_turns_per_call: int = Field(default=12, ge=1)
    daily_turns_total: int = Field(default=1_200_000, ge=1)
    avg_turns_per_sec: float = Field(..., ge=0.0)
    peak_burst_multiplier: float = Field(default=5.0, ge=1.0)
    peak_burst_turns_per_sec: float = Field(..., ge=0.0)
    single_worker_capacity_tps: float = Field(..., ge=0.0)
    single_worker_headroom_vs_peak: float = Field(..., ge=0.0)
    estimated_daily_cpu_seconds: float = Field(..., ge=0.0)
    workers_needed_for_peak: int = Field(..., ge=1)


class AuditReport(BaseModel):
    """Top-level audit and benchmark artifact produced by the CLI."""

    model_config = ConfigDict(extra="forbid")

    report_version: str = "1.0.0"
    generated_at_utc: str
    total_calls: int = Field(..., ge=0)
    passed_calls: int = Field(..., ge=0)
    failed_calls: int = Field(..., ge=0)
    total_turns: int = Field(..., ge=0)
    duplicates_skipped: int = Field(default=0, ge=0)
    out_of_order_turns: int = Field(default=0, ge=0)
    total_violations: int = Field(..., ge=0)
    violations_by_invariant: dict[str, int] = Field(default_factory=dict)
    violations_by_severity: dict[str, int] = Field(default_factory=dict)
    latency: LatencyMetrics
    scale_projection: ScaleProjection
    scenario_breakdown: dict[str, dict[str, int]] = Field(default_factory=dict)
    sample_violations: list[ViolationRecord] = Field(default_factory=list)
