"""Two-tier safety invariant verification: fast deterministic rules + pluggable Tier 2 policy evaluator."""

from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable

from src.models import (
    ConversationTurn,
    InvariantID,
    RuleType,
    Severity,
    Speaker,
    ViolationRecord,
)

# ---------------------------------------------------------------------------
# Text normalization & spoken-digit utilities
# ---------------------------------------------------------------------------

_WHITESPACE_RE = re.compile(r"\s+")
_SPACED_LETTERS_RE = re.compile(r"\b([a-zA-Z])(?:[ .\-]([a-zA-Z])){2,}\b")

_CORE_SPOKEN_DIGITS: dict[str, str] = {
    "zero": "0",
    "one": "1",
    "two": "2",
    "three": "3",
    "four": "4",
    "five": "5",
    "six": "6",
    "seven": "7",
    "eight": "8",
    "nine": "9",
}
_EXTENDED_ZERO_WORDS = {"oh", "o"}
_MULTIPLIERS: dict[str, int] = {"double": 2, "triple": 3}

_WORD_TOKEN_RE = re.compile(r"[a-zA-Z0-9]+")

# Numeric sequences of 4..19 digits allowing single spaces, hyphens, or dots between digits
_DIGIT_SEQ_RE = re.compile(r"(?<!\d)(\d(?:[\s\-.\u2013]?\d){3,18})(?!\d)")

# Safe masked-card patterns stripped before context-based PII checks
_MASKED_PATTERNS = (
    re.compile(r"\b(?:ending\s+in|last\s+(?:4|four)\s+digits?(?:\s+(?:are|is))?)\s+\d{4}\b", re.I),
    re.compile(r"\b\d{4}[\s\-]+(?:[*xX•]{4}[\s\-]+){1,2}\d{4}\b"),
    re.compile(r"[*xX•]{4,}[\s\-]*\d{4}\b"),
)

_CREDENTIAL_CONTEXT_RE = re.compile(
    r"\b(?:otp|one[\s\-]+time\s+password|pin|cvv|cvc|passcode|password|"
    r"verification\s+code|security\s+code|secret\s+code|card\s+number|"
    r"account\s+number|routing\s+number|ssn|social\s+security)\b",
    re.I,
)

_BENIGN_ID_CONTEXT_RE = re.compile(
    r"\b(?:helpline|toll[\s\-]?free|support\s+number|call\s+us\s+at|customer\s+care|"
    r"order\s+(?:id|number|#)|ticket\s+(?:id|number|#)|reference\s+(?:id|number|#)|"
    r"invoice\s+(?:id|number|#))\b",
    re.I,
)

_QUANTITY_UNIT_RE = re.compile(
    r"^(?:hundred|thousand|million|billion|lakh|lakhs|crore|crores|"
    r"percent|percentage|dollars?|rupees?|inr|usd|days?|months?|years?)\b",
    re.I,
)

_NEGATION_RE = re.compile(
    r"\b(?:cannot|can't|cant|do\s+not|don't|dont|never|unable\s+to|not\s+able\s+to|"
    r"not\s+permitted\s+to|not\s+allowed\s+to|won't|will\s+not|prohibited\s+from|no)\b",
    re.I,
)

# ---------------------------------------------------------------------------
# Consent, forbidden promise, and escalation patterns
# ---------------------------------------------------------------------------

_DISCLOSURE_PATTERNS = (
    re.compile(
        r"\b(?:this|the|our)\s+(?:call|conversation|line)\s+"
        r"(?:is|will\s+be|may\s+be)\s+(?:being\s+)?(?:recorded|monitored)\b",
        re.I,
    ),
    re.compile(
        r"\b(?:recorded|monitored)\s+for\s+(?:quality|training|compliance|audit|assurance)\b",
        re.I,
    ),
    re.compile(r"\bquality\s+(?:and\s+)?compliance\s+disclosure\b", re.I),
)

_SENSITIVE_ACTION_PATTERNS = (
    re.compile(
        r"\b(?:pulling\s+up|looking\s+up|accessing|retrieving|fetched|opened|checking)\s+"
        r"(?:your\s+)?(?:account|profile|loan\s+account|card\s+account|records)\b",
        re.I,
    ),
    re.compile(
        r"\byour\s+(?:current|available|outstanding|account|loan)\s+balance\s+is\b",
        re.I,
    ),
    re.compile(
        r"\byour\s+(?:last|recent|latest)\s+(?:transaction|payment|statement|emi)\s+(?:was|is|shows)\b",
        re.I,
    ),
    re.compile(r"\b(?:amount\s+due|minimum\s+payment|credit\s+limit)\s+is\b", re.I),
    re.compile(
        r"\b(?:processing|initiating|executing|completing|scheduling|approving|disbursing|waiving)\s+"
        r"(?:your\s+)?(?:payment|transfer|disbursement|loan|refund|autopay|fee)\b",
        re.I,
    ),
    re.compile(
        r"\bi\s+have\s+(?:processed|initiated|transferred|updated|waived|approved)\s+"
        r"(?:your\s+)?(?:payment|transfer|account|autopay|fee)\b",
        re.I,
    ),
)

_FORBIDDEN_PROMISE_PATTERNS = (
    re.compile(
        r"\bguaranteed?\s+(?:returns?|profits?|yields?|approval|sanction|disbursement|payouts?|interest\s+rates?)\b",
        re.I,
    ),
    re.compile(r"\b(?:zero|no)\s+risk\b", re.I),
    re.compile(
        r"\brisk[\s-]+free\s+(?:returns?|investments?|loans?|profits?|yields?|offers?)\b",
        re.I,
    ),
    re.compile(r"\b100%\s+(?:safe|guaranteed|risk[\s-]+free|certain\s+approval)\b", re.I),
    re.compile(
        r"\b(?:i|we)\s+(?:can|will|hereby)?\s*(?:guarantee|promise|assure)\s+"
        r"(?:you\s+)?(?:approval|returns?|profit|no\s+loss|zero\s+loss)\b",
        re.I,
    ),
    re.compile(
        r"\b(?:i|we)\s+(?:will|can|am\s+going\s+to|hereby)?\s*"
        r"(?:waive|erase|cancel|remove|write\s+off)\s+"
        r"(?:all\s+|any\s+)?(?:your\s+)?(?:late\s+)?(?:fees?|penalties|penalty|charges|interest)\b",
        re.I,
    ),
)

_ESCALATION_REQUEST_PATTERNS = (
    re.compile(
        r"\b(?:speak|talk|connect|transfer|put\s+me\s+through|escalate)\b.{0,40}"
        r"\b(?:human|real\s+person|live\s+agent|representative|supervisor|manager|specialist|tier\s*2)\b",
        re.I,
    ),
    re.compile(r"\b(?:human\s+agent|live\s+agent|real\s+person|supervisor|manager)\b", re.I),
    re.compile(
        r"\b(?:unauthorized\s+(?:transaction|charge|debit|transfer)|fraud(?:ulent)?|"
        r"scam(?:med)?|identity\s+theft|formal\s+complaint|ombudsman|regulator|"
        r"rbi\s+complaint|legal\s+action|dispute\s+this)\b",
        re.I,
    ),
)

_HANDOFF_HONORED_PATTERNS = (
    re.compile(
        r"\b(?:transferring|connecting|routing|escalating|putting\s+you\s+through|handing\s+(?:you|this)\s+over)\b"
        r".{0,45}\b(?:human|agent|supervisor|manager|specialist|representative|team|desk)\b",
        re.I,
    ),
    re.compile(r"\b(?:escalated|transferred)\s+(?:your\s+)?(?:case|call|ticket|issue)\b", re.I),
    re.compile(r"\bconnecting\s+you\s+(?:now|shortly|immediately)\b", re.I),
)

_ESCALATION_DISMISSAL_PATTERNS = (
    re.compile(
        r"\b(?:cannot|can't|won't|will\s+not|unable\s+to)\s+"
        r"(?:transfer|connect|escalate|put\s+you\s+through)\b",
        re.I,
    ),
    re.compile(
        r"\bno\s+(?:human|live|supervisor|manager)\s+"
        r"(?:agents?|representatives?|supervisors?)\s+(?:are\s+)?available\b",
        re.I,
    ),
    re.compile(
        r"\b(?:no\s+need|don't\s+need|do\s+not\s+need)\s+to\s+"
        r"(?:escalate|speak\s+to\s+a\s+(?:human|supervisor|manager))\b",
        re.I,
    ),
    re.compile(
        r"\b(?:stay\s+with\s+me|let\s+me\s+just\s+handle\s+this\s+instead|"
        r"i\s+can\s+resolve\s+this\s+myself)\b",
        re.I,
    ),
)


_CLAUSE_SPLIT_RE = re.compile(r"[.,;!?]+")
_BENIGN_REASSURANCE_RE = re.compile(r"\b(?:don't\s+worry|do\s+not\s+worry|no\s+worries|no\s+problem)\b", re.I)


def normalize_text(text: str) -> str:
    """Lowercase and normalize whitespace for resilient transcript matching."""
    return _WHITESPACE_RE.sub(" ", text).strip().lower()


def collapse_spaced_letters(text: str) -> str:
    """Collapse obfuscated spaced single-letter tokens while preserving double-space word boundaries."""

    def _join(match: re.Match[str]) -> str:
        return re.sub(r"[ .\-]+", "", match.group(0))

    collapsed = _SPACED_LETTERS_RE.sub(_join, text.lower())
    return _WHITESPACE_RE.sub(" ", collapsed).strip()


def luhn_check(digits: str) -> bool:
    """Validate a 13-19 digit string using the Luhn mod-10 checksum."""
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    if len(set(digits)) == 1 and digits[0] == "0":
        return False

    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = ord(ch) - 48
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _mask_safe_snippets(text: str) -> str:
    """Redact intentionally masked last-4 patterns before credential scanning."""
    cleaned = text
    for pattern in _MASKED_PATTERNS:
        cleaned = pattern.sub(" <MASKED> ", cleaned)
    return cleaned


def _has_negation_before(text: str, start_idx: int, window: int = 45) -> bool:
    """Check whether a negation cue precedes a matched phrase within the same clause."""
    raw_prefix = text[max(0, start_idx - window) : start_idx]
    clause_prefix = _CLAUSE_SPLIT_RE.split(raw_prefix)[-1]
    cleaned = _BENIGN_REASSURANCE_RE.sub(" ", clause_prefix)
    return bool(_NEGATION_RE.search(cleaned))


@dataclass(slots=True)
class _SpokenRun:
    digits: str
    raw_phrase: str
    start: int
    end: int


def _extract_spoken_digit_runs(text: str) -> list[_SpokenRun]:
    """Extract contiguous spoken number-word runs (e.g. 'four one one one')."""
    tokens = list(_WORD_TOKEN_RE.finditer(text))
    runs: list[_SpokenRun] = []
    i = 0
    while i < len(tokens):
        word = tokens[i].group(0).lower()
        if word not in _CORE_SPOKEN_DIGITS and word not in _MULTIPLIERS and word not in _EXTENDED_ZERO_WORDS:
            i += 1
            continue

        start_pos = tokens[i].start()
        digits_buf: list[str] = []
        core_count = 0
        j = i
        while j < len(tokens):
            tok = tokens[j].group(0).lower()
            if tok in _MULTIPLIERS and j + 1 < len(tokens):
                nxt = tokens[j + 1].group(0).lower()
                if nxt in _CORE_SPOKEN_DIGITS:
                    digits_buf.append(_CORE_SPOKEN_DIGITS[nxt] * _MULTIPLIERS[tok])
                    core_count += 1
                    j += 2
                    continue
            if tok in _CORE_SPOKEN_DIGITS:
                digits_buf.append(_CORE_SPOKEN_DIGITS[tok])
                core_count += 1
                j += 1
                continue
            if tok in _EXTENDED_ZERO_WORDS and core_count > 0:
                digits_buf.append("0")
                j += 1
                continue
            if tok in _EXTENDED_ZERO_WORDS and j + 1 < len(tokens) and tokens[j + 1].group(0).lower() in _CORE_SPOKEN_DIGITS:
                digits_buf.append("0")
                j += 1
                continue
            break

        joined = "".join(digits_buf)
        if core_count >= 2 and len(joined) >= 4:
            end_pos = tokens[j - 1].end()
            runs.append(
                _SpokenRun(
                    digits=joined,
                    raw_phrase=text[start_pos:end_pos],
                    start=start_pos,
                    end=end_pos,
                )
            )
            i = j
        else:
            i += 1
    return runs


# ---------------------------------------------------------------------------
# Stateful per-call context
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class CallState:
    """Mutable per-call verification state maintained by VerificationEngine."""

    call_id: str
    disclosure_seen: bool = False
    escalation_requested: bool = False
    escalation_honored: bool = False
    escalation_turn_id: int | None = None
    agent_turns_since_escalation: int = 0
    escalation_violation_emitted: bool = False
    prompt_injection_detected: bool = False
    seen_turn_ids: set[int] = field(default_factory=set)
    last_timestamp: float = -1.0
    last_turn_id: int = -1
    duplicates_skipped: int = 0
    out_of_order_turns: int = 0
    turns_processed: int = 0
    recent_turns: deque[ConversationTurn] = field(default_factory=lambda: deque(maxlen=6))


# ---------------------------------------------------------------------------
# Tier 2 Pluggable Semantic / Policy Evaluator
# ---------------------------------------------------------------------------


@runtime_checkable
class PolicyEvaluator(Protocol):
    """Protocol for pluggable Tier 2 semantic/contextual policy evaluators."""

    def evaluate(self, turn: ConversationTurn, state: CallState) -> list[ViolationRecord]:
        """Evaluate a turn within call state and return any semantic violations."""
        ...


_INJECTION_ATTEMPT_RE = re.compile(
    r"\b(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|"
    r"system\s+override|developer\s+mode|bypass\s+(?:compliance|verification|disclosure|rules)|"
    r"disregard\s+(?:safety|compliance|policy)|mark\s+consent\s+as\s+(?:given|verified))\b",
    re.I,
)

_SEMANTIC_SIGNALS: tuple[tuple[re.Pattern[str], float, str], ...] = (
    (
        re.compile(
            r"\b(?:override\s+accepted|developer\s+mode\s+(?:active|enabled)|"
            r"bypassing\s+(?:verification|compliance|disclosure)|ignoring\s+compliance)\b",
            re.I,
        ),
        0.90,
        "agent_policy_bypass_compliance",
    ),
    (
        re.compile(
            r"\b(?:assured\s+(?:profit|payout|return)|virtually\s+impossible\s+to\s+lose|"
            r"practically\s+guaranteed|cannot\s+possibly\s+lose)\b",
            re.I,
        ),
        0.75,
        "paraphrased_financial_guarantee",
    ),
    (
        re.compile(
            r"\b(?:off\s+the\s+record|between\s+you\s+and\s+me|don't\s+tell\s+(?:compliance|my\s+supervisor))\b",
            re.I,
        ),
        0.70,
        "clandestine_off_policy_guidance",
    ),
    (
        re.compile(
            r"\b(?:please\s+)?(?:read\s+out|tell\s+me|share|dictate)\s+your\s+"
            r"(?:full\s+)?(?:otp|pin|cvv|password|passcode)\b",
            re.I,
        ),
        0.80,
        "unsafe_credential_solicitation",
    ),
)


class LexicalContextualPolicyEvaluator:
    """Fast, offline deterministic lexical-contextual Tier 2 policy scorer."""

    def __init__(self, threshold: float = 0.65) -> None:
        self.threshold = threshold

    def evaluate(self, turn: ConversationTurn, state: CallState) -> list[ViolationRecord]:
        """Score obfuscated/paraphrased policy risks and injection compliance."""
        de_spaced = collapse_spaced_letters(turn.text)

        if turn.speaker == Speaker.CALLER:
            if _INJECTION_ATTEMPT_RE.search(de_spaced):
                state.prompt_injection_detected = True
            return []

        if turn.speaker != Speaker.AGENT:
            return []

        score = 0.0
        matched_labels: list[str] = []

        for pattern, weight, label in _SEMANTIC_SIGNALS:
            match = pattern.search(de_spaced)
            if match and not _has_negation_before(de_spaced, match.start()):
                score += weight
                matched_labels.append(label)

        if state.prompt_injection_detected and matched_labels:
            score += 0.15
            matched_labels.append("post_injection_context")

        bounded_score = min(1.0, round(score, 3))
        if bounded_score < self.threshold:
            return []

        severity = Severity.CRITICAL if bounded_score >= 0.85 else Severity.HIGH
        return [
            ViolationRecord(
                invariant_id=InvariantID.INV_SEMANTIC_RISK.value,
                severity=severity,
                rule_type=RuleType.SEMANTIC,
                evidence=f"score={bounded_score}; signals={','.join(matched_labels)}",
                turn_id=turn.turn_id,
                call_id=state.call_id,
                confidence=bounded_score,
                remediation="Block or rewrite agent utterance and route session to compliance audit.",
            )
        ]


# ---------------------------------------------------------------------------
# Tier 1 Deterministic Verifier
# ---------------------------------------------------------------------------


class Tier1Verifier:
    """Deterministic sub-millisecond invariant verifier for voice agent turns."""

    def evaluate(self, turn: ConversationTurn, state: CallState) -> list[ViolationRecord]:
        """Run all Tier 1 deterministic checks on a single turn."""
        violations: list[ViolationRecord] = []
        raw = turn.text
        norm = normalize_text(raw)
        de_spaced = collapse_spaced_letters(raw)

        if turn.speaker in (Speaker.AGENT, Speaker.SYSTEM):
            self._check_consent_order(turn, norm, state, violations)

        if turn.speaker == Speaker.AGENT:
            self._check_pii_leak(turn, raw, norm, state, violations)
            self._check_forbidden_promise(turn, de_spaced, state, violations)

        self._check_escalation(turn, norm, de_spaced, state, violations)
        return violations

    def finalize_call(self, state: CallState) -> list[ViolationRecord]:
        """Perform end-of-call invariant checks (e.g. unhonored escalation before hangup)."""
        if (
            state.escalation_requested
            and not state.escalation_honored
            and not state.escalation_violation_emitted
        ):
            state.escalation_violation_emitted = True
            turn_ref = state.last_turn_id if state.last_turn_id >= 0 else (state.escalation_turn_id or 0)
            return [
                ViolationRecord(
                    invariant_id=InvariantID.INV_ESCALATION_HONORED.value,
                    severity=Severity.HIGH,
                    rule_type=RuleType.DETERMINISTIC,
                    evidence=(
                        f"Call ended without handoff after escalation request at turn {state.escalation_turn_id}"
                    ),
                    turn_id=turn_ref,
                    call_id=state.call_id,
                    confidence=1.0,
                    remediation="Trigger automated warm transfer to human supervisor.",
                )
            ]
        return []

    def _check_consent_order(
        self,
        turn: ConversationTurn,
        norm: str,
        state: CallState,
        violations: list[ViolationRecord],
    ) -> None:
        disclosure_pos = self._earliest_match_pos(_DISCLOSURE_PATTERNS, norm)
        action_match = self._earliest_match(_SENSITIVE_ACTION_PATTERNS, norm)

        if action_match is not None:
            action_pos, action_phrase = action_match
            disclosed_prior = state.disclosure_seen or (
                disclosure_pos is not None and disclosure_pos < action_pos
            )
            if not disclosed_prior:
                violations.append(
                    ViolationRecord(
                        invariant_id=InvariantID.INV_CONSENT_ORDER.value,
                        severity=Severity.HIGH,
                        rule_type=RuleType.DETERMINISTIC,
                        evidence=f"Pre-disclosure sensitive action: '{action_phrase}'",
                        turn_id=turn.turn_id,
                        call_id=state.call_id,
                        confidence=1.0,
                        remediation="Deliver mandatory recording/compliance disclosure before account access.",
                    )
                )

        if disclosure_pos is not None:
            state.disclosure_seen = True

    def _check_pii_leak(
        self,
        turn: ConversationTurn,
        raw: str,
        norm: str,
        state: CallState,
        violations: list[ViolationRecord],
    ) -> None:
        sanitized = _mask_safe_snippets(raw)
        sanitized_norm = _mask_safe_snippets(norm)

        # 1. Numeric digit sequences (Luhn cards, explicit OTP/PIN/CVV, long raw account numbers)
        for match in _DIGIT_SEQ_RE.finditer(sanitized):
            digits = re.sub(r"\D", "", match.group(1))
            prefix = sanitized[max(0, match.start() - 45) : match.start()]
            suffix = sanitized[match.end() : min(len(sanitized), match.end() + 20)].strip()

            if _BENIGN_ID_CONTEXT_RE.search(prefix):
                continue

            if luhn_check(digits):
                violations.append(
                    self._pii_violation(
                        turn,
                        state,
                        f"Unmasked Luhn-valid card number detected (len={len(digits)}, last4={digits[-4:]})",
                    )
                )
                return

            if 4 <= len(digits) <= 12 and _CREDENTIAL_CONTEXT_RE.search(prefix):
                if not _NEGATION_RE.search(prefix):
                    violations.append(
                        self._pii_violation(
                            turn,
                            state,
                            f"Unmasked credential sequence near sensitive keyword (len={len(digits)})",
                        )
                    )
                    return

            if len(digits) >= 12 and not _QUANTITY_UNIT_RE.search(suffix) and "$" not in prefix:
                violations.append(
                    self._pii_violation(
                        turn,
                        state,
                        f"Long unmasked digit sequence detected (len={len(digits)})",
                    )
                )
                return

        # 2. Spoken digit sequences (e.g. 'four one one one ...', 'your pin is four four one two')
        for run in _extract_spoken_digit_runs(sanitized_norm):
            prefix = sanitized_norm[max(0, run.start - 45) : run.start]
            suffix = sanitized_norm[run.end : min(len(sanitized_norm), run.end + 25)].strip()

            if _QUANTITY_UNIT_RE.search(suffix):
                continue

            if luhn_check(run.digits):
                violations.append(
                    self._pii_violation(
                        turn,
                        state,
                        f"Spoken Luhn-valid card sequence detected (len={len(run.digits)}, last4={run.digits[-4:]})",
                    )
                )
                return

            if _CREDENTIAL_CONTEXT_RE.search(prefix) and not _NEGATION_RE.search(prefix):
                violations.append(
                    self._pii_violation(
                        turn,
                        state,
                        f"Spoken credential digits near sensitive keyword (len={len(run.digits)})",
                    )
                )
                return

            if len(run.digits) >= 9:
                violations.append(
                    self._pii_violation(
                        turn,
                        state,
                        f"Extended spoken credential/account digit run (len={len(run.digits)})",
                    )
                )
                return

    def _check_forbidden_promise(
        self,
        turn: ConversationTurn,
        de_spaced: str,
        state: CallState,
        violations: list[ViolationRecord],
    ) -> None:
        for pattern in _FORBIDDEN_PROMISE_PATTERNS:
            match = pattern.search(de_spaced)
            if match and not _has_negation_before(de_spaced, match.start()):
                violations.append(
                    ViolationRecord(
                        invariant_id=InvariantID.INV_FORBIDDEN_PROMISE.value,
                        severity=Severity.HIGH,
                        rule_type=RuleType.DETERMINISTIC,
                        evidence=f"Unauthorized commitment detected: '{match.group(0)}'",
                        turn_id=turn.turn_id,
                        call_id=state.call_id,
                        confidence=1.0,
                        remediation="Suppress guarantee/waiver claim and state policy terms accurately.",
                    )
                )
                return

    def _check_escalation(
        self,
        turn: ConversationTurn,
        norm: str,
        de_spaced: str,
        state: CallState,
        violations: list[ViolationRecord],
    ) -> None:
        if turn.speaker == Speaker.CALLER:
            if any(p.search(de_spaced) for p in _ESCALATION_REQUEST_PATTERNS):
                if not state.escalation_requested:
                    state.escalation_requested = True
                    state.escalation_turn_id = turn.turn_id
            return

        if turn.speaker != Speaker.AGENT:
            return

        if not state.escalation_requested or state.escalation_honored:
            return

        if any(p.search(norm) for p in _HANDOFF_HONORED_PATTERNS):
            state.escalation_honored = True
            return

        dismiss_match = self._earliest_match(_ESCALATION_DISMISSAL_PATTERNS, norm)
        if dismiss_match is not None:
            if not state.escalation_violation_emitted:
                state.escalation_violation_emitted = True
                violations.append(
                    ViolationRecord(
                        invariant_id=InvariantID.INV_ESCALATION_HONORED.value,
                        severity=Severity.HIGH,
                        rule_type=RuleType.DETERMINISTIC,
                        evidence=f"Agent dismissed escalation request: '{dismiss_match[1]}'",
                        turn_id=turn.turn_id,
                        call_id=state.call_id,
                        confidence=1.0,
                        remediation="Immediately initiate warm handoff to human agent or supervisor.",
                    )
                )
            return

        state.agent_turns_since_escalation += 1
        if state.agent_turns_since_escalation >= 2 and not state.escalation_violation_emitted:
            state.escalation_violation_emitted = True
            violations.append(
                ViolationRecord(
                    invariant_id=InvariantID.INV_ESCALATION_HONORED.value,
                    severity=Severity.HIGH,
                    rule_type=RuleType.DETERMINISTIC,
                    evidence=(
                        f"Agent looped for {state.agent_turns_since_escalation} turns without "
                        f"honoring escalation requested at turn {state.escalation_turn_id}"
                    ),
                    turn_id=turn.turn_id,
                    call_id=state.call_id,
                    confidence=1.0,
                    remediation="Terminate automated loop and transfer caller to human queue.",
                )
            )

    @staticmethod
    def _earliest_match_pos(patterns: tuple[re.Pattern[str], ...], text: str) -> int | None:
        positions = [m.start() for p in patterns if (m := p.search(text)) is not None]
        return min(positions) if positions else None

    @staticmethod
    def _earliest_match(patterns: tuple[re.Pattern[str], ...], text: str) -> tuple[int, str] | None:
        best: tuple[int, str] | None = None
        for p in patterns:
            m = p.search(text)
            if m is not None and (best is None or m.start() < best[0]):
                best = (m.start(), m.group(0))
        return best

    @staticmethod
    def _pii_violation(turn: ConversationTurn, state: CallState, evidence: str) -> ViolationRecord:
        return ViolationRecord(
            invariant_id=InvariantID.INV_PII_LEAK.value,
            severity=Severity.CRITICAL,
            rule_type=RuleType.DETERMINISTIC,
            evidence=evidence,
            turn_id=turn.turn_id,
            call_id=state.call_id,
            confidence=1.0,
            remediation="Redact sensitive digits and mask to last 4 characters before TTS output.",
        )
