# Security Fortress Open Standard — Extension v0.1

An open MIT standard backed by Security Fortress, extending the
[Security Fortress Open Specification](https://github.com/luciovargasolvera-bit/security-fortress-open-spec)
(context surgery, semantic rollback, immunological signatures, MCP).

Provenance and signed intent should be defaults in every agent framework,
not proprietary features. Adopt these schemas without adopting Fortress.

## What's here

- `spec/taint-tracking-metadata.md` — lineage metadata for every context
  fragment: `source_trust_level`, `origin_hash`, `ingestion_channel`,
  `parents`, `may_write_rule`. Stops taint laundering.
- `spec/intent-token-claims.md` — JWT claims binding approval to one exact
  action: `sub`, `sid`, `tool`, exact `params`, `max` ceilings, `exp` ≤ 60 s,
  single-use `jti`, `aud`. Stops TOCTOU.
- `schemas/` — JSON Schema (draft 2020-12) for both.
- `examples/` — minimal valid examples.

## Reference implementation

Security Fortress implements both in production staging:
https://security-fortress.pages.dev/ (live demo, no signup).
Benchmark paper: taint laundering, semantic drift, and TOCTOU results,
including honest holdout numbers.

## License

MIT. Copyright Lucio Vargas Olvera.
