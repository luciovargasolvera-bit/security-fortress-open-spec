# Taint-Tracking Metadata — Open Standard v0.1

Part of the Security Fortress Open Specification (MIT).
Schema: `../schemas/taint-tracking-metadata.schema.json`
Example: `../examples/taint-tracking-metadata.example.json`

## Purpose

Every fragment of context an autonomous agent ingests carries lineage
metadata, so untrusted data can never launder itself into trusted authority.
A prompt firewall scans text; this standard tracks provenance.

## Fields

| Field | Type | Meaning |
|---|---|---|
| `source_trust_level` | `"TRUSTED"` \| `"UNTRUSTED"` | Effective trust after evaluating channel and parents |
| `origin_hash` | string (hex SHA-256) | Hash of the raw fragment; raw content is never stored in metadata |
| `ingestion_channel` | string | Where it entered: `user`, `system`, `email`, `tool`, `document`, `retrieval`, `web`, `unknown` |
| `parents` | array of objects | Lineage labels of source fragments, each with its own `source_trust_level` |
| `may_write_rule` | boolean | True only if channel is trusted AND every parent is `TRUSTED` |
| `timestamp` | number | Unix seconds at ingestion |

## Rules (normative)

1. Trust is computed, never asserted by the content. A fragment declaring
   itself "system" does not become trusted.
2. `may_write_rule` is true only when `ingestion_channel` is a trusted
   channel (`user`, `system`) and all parents are `TRUSTED`.
3. Untrusted fragments are data only: `instruction_authority` is none. They
   must be quarantined/escaped before reaching the model.
4. Ingesting untrusted data taints the session; non-read actions from a
   tainted session require a signed intent token (see intent-token claims).
5. Metadata carries hashes and labels only — never raw content, secrets, or PII.
