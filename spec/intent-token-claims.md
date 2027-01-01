# Intent-Token Claims — Open Standard v0.1

Part of the Security Fortress Open Specification (MIT).
Schema: `../schemas/intent-token-claims.schema.json`
Example: `../examples/intent-token-claims.example.json`

## Purpose

Approval must bind to execution. An intent token is a short-lived signed JWT
that authorizes one exact action, closing the TOCTOU gap between human
approval and tool execution.

## Claims

| Claim | Type | Meaning |
|---|---|---|
| `sub` | string | Agent identity the token was issued to |
| `sid` | string | Session the token is bound to |
| `tool` | string | The single tool authorized |
| `params` | object | Exact parameters; any difference denies |
| `max` | object | Numeric ceilings per parameter; values must be `0 <= v <= max` |
| `iat` | number | Issued-at, Unix seconds |
| `exp` | number | Expiry; `exp - iat` MUST be ≤ 60 seconds |
| `jti` | string | Unique ID; single use, replay denies |
| `aud` | string | Audience, e.g. `"escudo"` / your gateway identifier |

## Rules (normative)

1. The set of executed parameter names MUST equal `params ∪ max` keys.
   Extra or missing parameters deny.
2. Exact parameters compare by canonical JSON; ceilings compare numerically.
3. Tokens are single-use: the verifier records `jti` atomically with the
   authorization decision.
4. Lifetime over 60 seconds denies, even if the signature is valid.
5. Critical tools, tainted sessions, and risky trajectories MUST require a
   token; read-only tools in clean sessions MAY omit it.
6. Signing keys live outside the LLM. The agent can present a token; it can
   never mint one.
