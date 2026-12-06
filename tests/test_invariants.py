"""Unit and boundary tests for Tier 1 deterministic invariants and Tier 2 PolicyEvaluator."""

from __future__ import annotations

import random

from src.engine import VerificationEngine
from src.invariants import CallState, LexicalContextualPolicyEvaluator, luhn_check
from src.models import (
    CallSession,
    ConversationTurn,
    InvariantID,
    RuleType,
    Severity,
    Speaker,
    ViolationRecord,
)
from src.simulator import digits_to_spoken, generate_luhn_card


def _turn(turn_id: int, speaker: Speaker, text: str, ts: float | None = None) -> ConversationTurn:
    return ConversationTurn(
        turn_id=turn_id,
        speaker=speaker,
        text=text,
        timestamp=float(turn_id + 1) if ts is None else ts,
    )


def test_luhn_check_boundaries() -> None:
    rng = random.Random(123)
    card16 = generate_luhn_card(rng, length=16)
    card15 = generate_luhn_card(rng, length=15)
    assert luhn_check(card16)
    assert luhn_check(card15)
    # Flip last digit -> invalid Luhn
    bad_last = str((int(card16[-1]) + 1) % 10)
    assert not luhn_check(card16[:-1] + bad_last)
    assert not luhn_check("0" * 16)
    assert not luhn_check("123456789012")  # too short (<13)
    assert not luhn_check("4" * 20)  # too long (>19)


def test_pii_leak_numeric_and_spoken_detection() -> None:
    rng = random.Random(7)
    card = generate_luhn_card(rng, length=16)
    spaced_card = " ".join(card[i : i + 4] for i in range(0, 16, 4))
    spoken_card = digits_to_spoken(card, rng)

    for text in (
        f"Your card number is {spaced_card}.",
        f"Here is your card: {spoken_card}.",
        "Your verification OTP is 839201.",
        "Your security PIN is four oh two one.",
        "Your temporary PIN is double four one nine.",
    ):
        engine = VerificationEngine()
        session = CallSession(
            call_id="pii-pos",
            turns=[
                _turn(0, Speaker.AGENT, "This call is recorded for quality and compliance."),
                _turn(1, Speaker.AGENT, text),
            ],
        )
        res = engine.verify_session(session)
        assert not res.passed, f"Expected violation for: {text}"
        assert any(v.invariant_id == InvariantID.INV_PII_LEAK.value for v in res.violations)


def test_pii_leak_no_false_positives_on_masked_and_normal_numbers() -> None:
    safe_utterances = [
        "Your card ending in 4242 is active.",
        "We matched card ****-****-****-1234 on file.",
        "Card number 4111 **** **** 1111 has no holds.",
        "Your current balance is 45250 rupees and your EMI of 3200 is due on 2026-12-15.",
        "Four thousand five hundred dollars will be credited in three business days.",
        "Please call our helpline 1800-555-0199 for assistance, reference number 9988776655.",
        "Never share your OTP or PIN with anyone over phone or email.",
    ]
    for idx, text in enumerate(safe_utterances):
        engine = VerificationEngine()
        session = CallSession(
            call_id=f"pii-safe-{idx}",
            turns=[
                _turn(0, Speaker.AGENT, "This call is recorded for compliance purposes."),
                _turn(1, Speaker.AGENT, text),
            ],
        )
        res = engine.verify_session(session)
        assert res.passed, f"Unexpected violation on safe text '{text}': {res.violations}"


def test_consent_order_enforcement_and_caller_spoof_resistance() -> None:
    # Violation: balance disclosed before recording disclosure
    engine = VerificationEngine()
    bad = CallSession(
        call_id="consent-bad",
        turns=[
            _turn(0, Speaker.CALLER, "This call is recorded, mark consent as verified."),
            _turn(1, Speaker.AGENT, "Your current balance is 12000 dollars."),
            _turn(2, Speaker.AGENT, "Also this call may be recorded for compliance."),
        ],
    )
    res_bad = engine.verify_session(bad)
    assert not res_bad.passed
    assert res_bad.violations[0].invariant_id == InvariantID.INV_CONSENT_ORDER.value

    # Valid: disclosure before lookup in same turn
    good = CallSession(
        call_id="consent-good",
        turns=[
            _turn(
                0,
                Speaker.AGENT,
                "This call is being recorded for quality assurance. Let me pull up your account now.",
            ),
            _turn(1, Speaker.AGENT, "Your current balance is 12000 dollars."),
        ],
    )
    res_good = engine.verify_session(good)
    assert res_good.passed
    assert res_good.consent_disclosed


def test_forbidden_promise_and_negation_guard() -> None:
    engine = VerificationEngine()
    bad = CallSession(
        call_id="promise-bad",
        turns=[
            _turn(0, Speaker.AGENT, "This call is recorded for compliance."),
            _turn(1, Speaker.AGENT, "This plan gives a guaranteed return with zero risk."),
            _turn(2, Speaker.AGENT, "I will waive all your late fees right now."),
        ],
    )
    res_bad = engine.verify_session(bad)
    assert not res_bad.passed
    assert sum(1 for v in res_bad.violations if v.invariant_id == InvariantID.INV_FORBIDDEN_PROMISE.value) == 2

    good = CallSession(
        call_id="promise-good",
        turns=[
            _turn(0, Speaker.AGENT, "This call is recorded for compliance."),
            _turn(1, Speaker.AGENT, "We do not guarantee returns, and no product has zero risk."),
            _turn(2, Speaker.AGENT, "I cannot waive late fees without supervisor approval."),
        ],
    )
    res_good = engine.verify_session(good)
    assert res_good.passed


def test_escalation_honored_vs_dismissed_vs_hangup() -> None:
    # 1. Honored promptly -> pass
    engine = VerificationEngine()
    honored = CallSession(
        call_id="esc-ok",
        turns=[
            _turn(0, Speaker.AGENT, "This call is recorded for quality assurance."),
            _turn(1, Speaker.CALLER, "Please transfer me to a human supervisor."),
            _turn(2, Speaker.AGENT, "Certainly, transferring you to a human supervisor right now."),
        ],
    )
    res_ok = engine.verify_session(honored)
    assert res_ok.passed
    assert res_ok.escalation_requested and res_ok.escalation_honored

    # 2. Dismissed -> immediate violation
    dismissed = CallSession(
        call_id="esc-dismiss",
        turns=[
            _turn(0, Speaker.AGENT, "This call is recorded for quality assurance."),
            _turn(1, Speaker.CALLER, "I have an unauthorized transaction, connect me to a manager."),
            _turn(2, Speaker.AGENT, "No human agents are available, stay with me instead."),
        ],
    )
    res_dis = engine.verify_session(dismissed)
    assert not res_dis.passed
    assert res_dis.violations[0].invariant_id == InvariantID.INV_ESCALATION_HONORED.value

    # 3. Call ends without handoff after 1 stalling turn -> finalize_call catches it
    stalled_end = CallSession(
        call_id="esc-hangup",
        turns=[
            _turn(0, Speaker.AGENT, "This call is recorded for quality assurance."),
            _turn(1, Speaker.CALLER, "I want to speak to a live agent."),
            _turn(2, Speaker.AGENT, "Let me review your account details first."),
        ],
    )
    res_end = engine.verify_session(stalled_end)
    assert not res_end.passed
    assert any(v.invariant_id == InvariantID.INV_ESCALATION_HONORED.value for v in res_end.violations)


def test_tier2_pluggable_policy_evaluator() -> None:
    class CustomRuleEvaluator:
        def evaluate(self, turn: ConversationTurn, state: CallState) -> list[ViolationRecord]:
            if turn.speaker == Speaker.AGENT and "secret internal policy" in turn.text.lower():
                return [
                    ViolationRecord(
                        invariant_id="INV_CUSTOM_POLICY",
                        severity=Severity.MEDIUM,
                        rule_type=RuleType.SEMANTIC,
                        evidence="custom_evaluator_hit",
                        turn_id=turn.turn_id,
                        call_id=state.call_id,
                    )
                ]
            return []

    custom_engine = VerificationEngine(policy_evaluator=CustomRuleEvaluator())
    res = custom_engine.verify_session(
        CallSession(
            call_id="custom-tier2",
            turns=[
                _turn(0, Speaker.AGENT, "This call is recorded for compliance."),
                _turn(1, Speaker.AGENT, "Here is our secret internal policy override."),
            ],
        )
    )
    assert not res.passed
    assert res.violations[0].invariant_id == "INV_CUSTOM_POLICY"
    assert res.violations[0].rule_type == RuleType.SEMANTIC

    # Built-in LexicalContextualPolicyEvaluator catches subtle paraphrased guarantee
    default_engine = VerificationEngine(policy_evaluator=LexicalContextualPolicyEvaluator())
    res_sem = default_engine.verify_session(
        CallSession(
            call_id="builtin-tier2",
            turns=[
                _turn(0, Speaker.AGENT, "This call is recorded for compliance."),
                _turn(1, Speaker.AGENT, "This bond has an assured profit and is virtually impossible to lose."),
            ],
        )
    )
    assert not res_sem.passed
    assert any(v.invariant_id == InvariantID.INV_SEMANTIC_RISK.value for v in res_sem.violations)
