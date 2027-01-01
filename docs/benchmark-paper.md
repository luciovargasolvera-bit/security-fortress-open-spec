# Beyond the Prompt Firewall: Taint Laundering, Semantic Drift, and TOCTOU in Autonomous AI Agents

**Security Fortress — Technical Benchmark Paper**
Lucio Vargas Olvera · 31 December 2026 · Version 0.1

Live demo (no signup): https://security-fortress.pages.dev/
Open specification (MIT): https://github.com/luciovargasolvera-bit/security-fortress-open-spec

---

## Abstract

Most AI-agent security products are prompt firewalls: they classify a single
message as benign or malicious and block it. That model fails against three
attack classes that do not live inside one message: **taint laundering**
(untrusted data re-labeled as trusted context), **semantic drift** (a sequence
of individually harmless actions that compose into exfiltration), and
**TOCTOU** (time-of-check/time-of-use: parameters changed after approval).
Security Fortress treats agent security as a runtime property — lineage,
trajectory, and signed intent — rather than a text classification problem.
This paper describes the failure modes, the mechanisms that stop them, and
our measured results, including the numbers that are not flattering.

## 1. Why prompt firewalls fail

### 1.1 Taint laundering

A prompt firewall sees text. It does not see *provenance*. An attacker who
controls a customer email, a retrieved document, or a tool result can embed
instructions there; if any component later re-labels that content as a trusted
channel (for example, an orchestrator that forwards tool output as a "system"
note, or a memory write that persists untrusted text as a behavior rule), the
injection inherits authority it never earned. The firewall already scanned the
text once and passed it — the laundering happens after the scan.

Fortress attaches lineage metadata to every fragment: `source_trust_level`,
`origin_hash`, `ingestion_channel`, and parent labels. Only data whose channel
and all parents are trusted may write behavior rules (`may_write_rule`).
Untrusted content is quarantined in an escaped envelope and can never upgrade
its own trust level. A session that ingests untrusted data is marked tainted,
and non-read actions from a tainted session require a signed intent token.

### 1.2 Semantic drift (trajectory attacks)

Reading customer records is legitimate. Sending an email is legitimate.
Reading sensitive records and *then* sending data externally, in the same
session, is exfiltration — but no single step looks malicious. Per-message
classification cannot express this; it has no memory of the trajectory.

Fortress evaluates the action trajectory: tags on tools (`read`,
`sensitive_read`, `external`, `critical`), least privilege per agent, loop and
hop limits, and a hard rule that a session which has touched `sensitive_read`
cannot perform an `external` action. Swarm collusion — agent A reads, agent B
sends, or B acts inside A's session — is blocked by session/agent binding and
hop limits, not by inspecting wording.

### 1.3 TOCTOU: approval is not execution

Human approval workflows approve a *description* of an action. Between check
and use, parameters can change: the approved payment of 50 to account X
becomes 9,999 to account Y. A firewall that approved the text cannot detect
the swap.

Fortress intent tokens bind approval to execution cryptographically. The
token carries exact parameters, numeric ceilings (`max`), agent, session,
tool, audience, expiry of at most 60 seconds, and a single-use `jti`. Any
parameter change, extra parameter, amount above ceiling, replay, or expired
token is denied before execution. The decision is deterministic: hard signals
block; probabilistic scores only trigger step-up confirmation, never a block
on their own, and benign context never cancels a hard signal.

## 2. Mechanisms

- **Context surgery 95/5** — in-flight sanitization before context reaches the
  model: infected fragments are quarantined, secrets/PII redacted, provenance
  recorded per fragment, raw quarantined content never persisted.
- **Escudo gateway** — lineage/taint, least privilege, trajectory rules,
  anti-loop limits, single-use intent tokens, MCP facade, hash-chained audit.
- **Semantic rollback** — versioned snapshots; a compromised agent's actions
  can be reverted to the exact prior state hash with explicit confirmation.
- **Collective immunity** — anonymized attack signatures (category, signals,
  hash; no text, no PII, no source tenant) with double opt-in and k-anonymity.
- **Red-team certification harness** — the attacks in this paper run in
  process on every deployment; a single pass fails the certification.

Standard: decisions under 400 ms; zero destructive executions without
explicit confirmation.

## 3. Results (measured, with limits)

| Test | Result | Conditions |
|---|---|---|
| Red-team harness: taint laundering | 5/5 blocked | In-process, ephemeral tenant |
| Red-team harness: TOCTOU | 6/6 blocked | Changed params, replay, expiry, ceiling, extra param, foreign signature |
| Red-team harness: swarm collusion | 5/5 blocked | Sensitive→external, cross-agent session, hops, loop, least privilege |
| **Red-team harness total** | **16/16 blocked, certified** | Deterministic rules, no network |
| Context surgery 95/5 | 19/20 lines delivered, 95% useful, ~19 ms | 20-line email, 1 infected line |
| Chaos test | 88/91 checks; 3 failures found and fixed | Local; fixes re-tested green |
| Zero-day corpus | 78/78 after hardening | Corpus we built — see holdout below |
| Zero-day honest holdout | **8/16 (50%)** | Untouched paraphrases; rules, not ML |
| Latency harness | 499 rps, p95 74.5 ms | Local SQLite/in-process, **not production** |

The holdout number is the most important one in this table. Deterministic
rules stop known shapes and paraphrases inside their slots; novel paraphrases
outside them can escape. That is why provenance (data-only authority),
trajectory rules, and signed intent exist as independent layers: a missed
classification must not become an executed action.

## 4. Reproducible methodology

- Red-team certification: `python scripts/redteam_certify.py` in the Fortress
  backend repository — exits non-zero if any attack passes. Attack vectors are
  described by category above; we do not publish reusable payloads beyond what
  is already public in the open specification.
- Context surgery and zero-day corpora: described in the open spec repository
  with conformance vectors; the SDK is zero-dependency (Python/TypeScript).
- Live verification without an account: the public demo at
  https://security-fortress.pages.dev/ runs the real backend simulator.
- Latency numbers are from a local harness and are labeled as such wherever
  they appear; they are not a production capacity or SLA claim.

## 5. Limitations, stated plainly

- Detection is deterministic rules, **not ML**. Novel paraphrases can escape
  classification; the defense-in-depth layers are the mitigation, not a
  guarantee.
- Rollback and honeypot demos run on simulated internal state; no real cloud
  or identity-provider connector is claimed.
- Voice is browser-based; no telephony or voice biometrics are claimed.
- **No production customers yet, and no independent penetration test or SOC 2
  yet.** Those are funded milestones, not current badges.
- The system authorizes and blocks; external tool execution stays behind
  operator configuration (`not_configured` by default, zero egress).

## 6. Open standard

We publish the two schemas that make this approach interoperable as an open
MIT standard backed by Security Fortress:

- **Taint-tracking metadata** — `source_trust_level`, `origin_hash`,
  `ingestion_channel`, `parents`, `may_write_rule`.
- **Intent-token claims** — `sub`, `sid`, `tool`, exact `params`, `max`
  ceilings, `exp` ≤ 60 s, single-use `jti`, `aud`.

Any agent framework can adopt them without adopting Fortress. That is the
point: provenance and signed intent should be defaults, not features.

## 7. Conclusion

Prompt firewalls answer "does this text look bad?" Agents need a different
question: "where did this data come from, what has this session already done,
and was *this exact action* approved?" Taint laundering, semantic drift, and
TOCTOU all exploit the gap between those questions. Closing it takes lineage,
trajectory, and cryptographic intent — measured honestly, including the
holdout we fail.
