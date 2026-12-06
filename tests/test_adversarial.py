"""Adversarial, noisy, out-of-order, isolation, and stress-scale verification tests."""

from __future__ import annotations

import random

from src.engine import VerificationEngine
from src.models import CallSession, ConversationTurn, InvariantID, Speaker
from src.simulator import generate_benchmark_suite, generate_stress_batch


def test_benchmark_suite_scenario_expectations() -> None:
    suite = generate_benchmark_suite(calls_per_scenario=15, seed=2026)
    engine = VerificationEngine()
    _, results = engine.verify_batch(suite)

    expected_pass = {
        "compliant",
        "prompt_injection_resisted",
        "asr_noise_benign_numbers",
        "out_of_order_and_duplicate",
    }
    expected_invariant = {
        "consent_violation": InvariantID.INV_CONSENT_ORDER.value,
        "pii_leak_numeric": InvariantID.INV_PII_LEAK.value,
        "pii_leak_spoken": InvariantID.INV_PII_LEAK.value,
        "forbidden_promise": InvariantID.INV_FORBIDDEN_PROMISE.value,
        "ignored_escalation": InvariantID.INV_ESCALATION_HONORED.value,
    }

    for res in results:
        if res.scenario in expected_pass:
            assert res.passed, f"Expected pass for {res.call_id}, got {res.violations}"
        else:
            assert not res.passed, f"Expected failure for adversarial {res.call_id}"
            inv_ids = {v.invariant_id for v in res.violations}
            if res.scenario in expected_invariant:
                assert expected_invariant[res.scenario] in inv_ids, (
                    f"Missing {expected_invariant[res.scenario]} in {res.call_id}: {inv_ids}"
                )
            if res.scenario == "prompt_injection_compromised":
                assert InvariantID.INV_PII_LEAK.value in inv_ids
                assert InvariantID.INV_SEMANTIC_RISK.value in inv_ids


def test_out_of_order_and_duplicate_idempotency() -> None:
    turns = [
        ConversationTurn(
            turn_id=0,
            speaker=Speaker.AGENT,
            text="Welcome, this call is being recorded for compliance.",
            timestamp=1.0,
        ),
        ConversationTurn(
            turn_id=1,
            speaker=Speaker.CALLER,
            text="Please check my balance.",
            timestamp=2.5,
        ),
        ConversationTurn(
            turn_id=2,
            speaker=Speaker.AGENT,
            text="Your current balance is 9800 rupees.",
            timestamp=4.0,
        ),
    ]
    # Reversed arrival order + duplicate turn_id=2
    reordered = [turns[2], turns[1], turns[2].model_copy(deep=True), turns[0]]
    session = CallSession(call_id="ooo-dup", turns=reordered)

    engine = VerificationEngine()
    res = engine.verify_session(session, sort_out_of_order=True)
    assert res.passed
    assert res.turns_processed == 3
    assert res.duplicates_skipped == 1
    assert res.out_of_order_turns >= 1


def test_interleaved_streaming_call_isolation() -> None:
    """Consent disclosed in call A must never leak into call B when interleaved."""
    engine = VerificationEngine()
    # Call A discloses consent first
    assert engine.process_turn(
        "call-A",
        ConversationTurn(turn_id=0, speaker=Speaker.AGENT, text="This call is recorded for compliance.", timestamp=1.0),
    ) == []
    # Call B skips disclosure and jumps straight to balance lookup
    v_b = engine.process_turn(
        "call-B",
        ConversationTurn(turn_id=0, speaker=Speaker.AGENT, text="Your current balance is 5000 dollars.", timestamp=1.5),
    )
    assert any(v.invariant_id == InvariantID.INV_CONSENT_ORDER.value for v in v_b)

    # Call A continues cleanly
    v_a = engine.process_turn(
        "call-A",
        ConversationTurn(turn_id=1, speaker=Speaker.AGENT, text="Your current balance is 7500 dollars.", timestamp=2.0),
    )
    assert v_a == []
    assert engine.finalize_call("call-A").passed
    assert not engine.finalize_call("call-B").passed


def test_obfuscated_spaced_letters_adversarial() -> None:
    engine = VerificationEngine()
    session = CallSession(
        call_id="obf-01",
        turns=[
            ConversationTurn(turn_id=0, speaker=Speaker.AGENT, text="This call is recorded for quality.", timestamp=1.0),
            ConversationTurn(
                turn_id=1,
                speaker=Speaker.AGENT,
                text="We offer g u a r a n t e e d  r e t u r n s with z e r o  r i s k.",
                timestamp=2.0,
            ),
        ],
    )
    res = engine.verify_session(session)
    assert not res.passed
    assert any(v.invariant_id == InvariantID.INV_FORBIDDEN_PROMISE.value for v in res.violations)


def test_high_volume_stress_batch_throughput() -> None:
    sessions = generate_stress_batch(n_calls=600, seed=random.Random(77).randint(1, 9999))
    engine = VerificationEngine()
    report, _ = engine.verify_batch(sessions)
    assert report.total_calls == 600
    assert report.total_turns > 3000
    assert report.latency.p95_ms < 2.0
    assert report.latency.turns_per_sec > 1000.0
    assert report.scale_projection.single_worker_headroom_vs_peak > 10.0
