# Problem 4 - AI Voice Agent Safety & Invariant Verification

- **Candidate Name:** Trishaa Shree KR
- **Institution & Roll Identifier:** Vellore Institute of Technology | 23BCE1817
- **GitHub Repository Link:** https://github.com/Trishaashree/Yubi-Problem-4-AI-Voice-Agent-Safety-Invariant-Verification
- **Target Commit Hash:** 52df53a7fcce7b11038ce546a835f87d0fa79925

## 1. Problem Definition

Financial AI voice agents handle regulated workflows where a single unsafe utterance causes compliance breaches, PII exposure, or unfulfilled customer escalations. Challenges include noisy Automatic Speech Recognition (ASR) transcripts (spoken number words, casing/spacing jitter), adversarial prompt injections inside caller speech, out-of-order/duplicated streaming events, and strict sub-millisecond latency budgets at 100,000+ daily calls.

## 2. Solution Approach with usecase

**Operator Flow:**
1. Voice gateway streams or batches `ConversationTurn` events into `VerificationEngine`.
2. Each turn passes Tier 1 deterministic checks (`INV_PII_LEAK`, `INV_CONSENT_ORDER`, `INV_FORBIDDEN_PROMISE`, `INV_ESCALATION_HONORED`) and Tier 2 `PolicyEvaluator` contextual scoring.
3. Violations return actionable `ViolationRecord` objects with `remediation` directives (redact TTS, block guarantee, warm-transfer); batch audits write `artifacts/audit_report.json`.

**Trade-off Rationale:** Pairing deterministic finite-state guards with a lightweight pluggable semantic scorer achieves deterministic compliance guarantees and zero-network offline execution while retaining an interface for heavier LLM judges asynchronously.

## 3. User Interface Design wherever applicable

The CLI (`python -m src.cli`) outputs a structured console report summarizing call pass/fail counts, invariant/severity breakdowns, latency percentiles (`mean`, `p50`, `p95`, `p99`, `max`), throughput, 100k-call headroom, and per-scenario accuracy. Simultaneously, it persists a Pydantic-validated `AuditReport` JSON artifact (`artifacts/audit_report.json`) containing `latency`, `scale_projection`, `scenario_breakdown`, and `sample_violations`.

## 4. System Architecture & Technical Approach

Let a call session $C = [t_0, \dots, t_{n-1}]$ map to per-call state $S_c = (\text{disclosure\_seen}, \text{escalation\_state}, \text{seen\_ids}, W_6)$, where $W_6$ is a bounded `deque(maxlen=6)` sliding window ($O(1)$ space per turn).

- **Tier 1 (Deterministic):** Compiled regex automata, Luhn mod-10 validation ($13$–$19$ digits), and finite-state transitions enforce non-negotiable rules in $O(|t_i|)$ time.
- **Tier 2 (Semantic):** `PolicyEvaluator` protocol implemented via `LexicalContextualPolicyEvaluator` accumulates weighted lexical-contextual risk across $W_6$ (post-injection drift, paraphrased guarantees, credential solicitation).
- **100k-Call Math:** $100{,}000 \text{ calls/day} \times 12 \text{ turns/call} = 1{,}200{,}000 \text{ turns/day}$, averaging $13.89 \text{ turns/sec}$ and $69.44 \text{ turns/sec}$ at $5\times$ peak burst.

## 5. Invariants, Concurrency & Edge Conditions

- **Invariants:** `INV_PII_LEAK` (Luhn cards, OTP/PIN/CVV, spoken digits excluding masked last-4/currency/dates), `INV_CONSENT_ORDER` (disclosure before lookup/balance/action; caller cannot spoof consent), `INV_FORBIDDEN_PROMISE` (guarantees/waivers with clause-scoped negation guard), `INV_ESCALATION_HONORED` (handoff enforced on human request or fraud dispute, including hangup finalization).
- **Concurrency & Isolation:** `VerificationEngine` keys `CallState` strictly by `call_id`, preventing interleaved cross-call contamination.
- **Edge Cases:** Duplicate `turn_id` arrivals are skipped idempotently; out-of-order batch turns are sorted by `(timestamp, turn_id)` while preserving reorder counters; spaced-letter obfuscation (`"g u a r a n t e e d"`) is collapsed pre-normalization.

## 6. Empirical Benchmarks & Performance Metrics

Measured locally on Windows Python 3.11.9 (`pydantic==2.10.6`, `pytest==8.3.5`) across 1,000 dynamically synthesized calls (7,179 turns across 10 normal/adversarial scenarios):

- **Accuracy:** 536/536 compliant/noisy/resisted calls passed (0 false positives); 464/464 adversarial calls caught (560 violations). `pytest` (13 tests) passed in 0.72 s.
- **Latency & Throughput:** `mean = 0.0464 ms`, `p50 = 0.0385 ms`, `p95 = 0.1126 ms`, `p99 = 0.1672 ms`, `max = 0.6853 ms`, throughput `20,342.31 turns/sec`.
- **100k/Day Projection:** At `69.44 TPS` ($5\times$ burst), a single worker provides `292.93x` headroom and consumes `58.99 CPU-sec/day` (`1` worker required).

## 7. Trade-Off Analysis & Scalability Limits

- **Space vs. Speed:** Bounding `recent_turns` to 6 turns keeps memory $O(1)$ per active call, trading long-range multi-minute semantic memory for predictable tail latency.
- **Deterministic vs. Semantic Coverage:** Offline lexical scoring avoids LLM network latency and container bloat, though novel paraphrases outside curated risk lexicons require plugging in an embedding/LLM `PolicyEvaluator`.
- **10x Scale Bottlenecks ($12\text{M turns/day}$, $694\text{ TPS}$ peak):** Single-process Python GIL and unbounded `_states` dict growth over long uptimes become bottlenecks. Remediation: partition streams by `call_id` across stateless workers backed by Redis TTL state stores and evict finalized `CallState` entries.

## 8. AI Assistance Audit Log

AI coding assistance (Gemini) was used to scaffold modules, tests, and regex patterns. **Concrete Bug Caught & Fixed:** During adversarial testing (`call-forbidden_promise-00062`), `"Don't worry, I will waive all your late fees..."` falsely passed because `_has_negation_before` scanned a raw 45-character prefix and treated `"Don't"` in `"Don't worry,"` as a negation of `"waive"`. Separately, `collapse_spaced_letters` normalized whitespace before collapsing spaced letters, fusing `"g u a r a n t e e d  r e t u r n s"` into `"guaranteedreturns"`. **Fix:** Scoped negation lookup to the current punctuation-delimited clause excluding benign reassurances, and collapsed single-separator letter runs prior to whitespace normalization; verified via `pytest`.
