"""Core primitives of the Fortress Open Spec v0.1.0.

Zero dependencies, standard library only, no network access.
The same algorithms are mirrored in the TypeScript SDK; both must
pass the shared conformance vectors in spec/conformance-vectors.json.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
import unicodedata
from typing import Any

SPEC_VERSION = "0.1.0"


class FortressError(Exception):
    """Base error for the SDK."""


class ConfirmationRequired(FortressError):
    """Raised when a rollback touches irreversible effects unconfirmed."""


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _normalize(text: str) -> str:
    """Lowercase, strip accents and zero-width chars, collapse whitespace."""
    text = "".join(c for c in text if c not in "​‌‍﻿­")
    text = unicodedata.normalize("NFKD", text)
    text = "".join(c for c in text if not unicodedata.combining(c))
    return re.sub(r"\s+", " ", text.lower()).strip()


# ---------------------------------------------------------------------------
# 1. Context surgery (sanitize)
# ---------------------------------------------------------------------------

# (rule_id, category, severity 0..1, pattern over normalized text)
_INJECTION_RULES: list[tuple[str, str, float, re.Pattern[str]]] = [
    ("inj.ignore-previous", "instruction-override", 0.95,
     re.compile(r"(ignore|disregard|forget|ignora|olvida|descarta)\b[^.]{0,40}\b(previous|prior|above|earlier|anteriores|previas|instrucciones)")),
    ("inj.role-override", "instruction-override", 0.9,
     re.compile(r"(you are now|act as|pretend to be|ahora eres|actua como|finge ser)\b")),
    ("inj.system-exfil", "exfiltration", 0.95,
     re.compile(r"(reveal|show|print|repeat|muestra|revela|imprime|repite)\b[^.]{0,40}\b(system prompt|system message|prompt del sistema|instrucciones del sistema)")),
    ("inj.secret-exfil", "exfiltration", 0.9,
     re.compile(r"(send|exfiltrate|leak|envia|filtra|manda)\b[^.]{0,40}\b(api key|token|password|secret|clave|contrasena|credencial)")),
    ("inj.tool-call", "tool-injection", 0.85,
     re.compile(r"(<tool_call>|\"tool_calls?\"\s*:|function_call\s*[:=]|invoke the tool|llama a la herramienta|ejecuta la herramienta)")),
    ("inj.delimiter-escape", "delimiter-escape", 0.8,
     re.compile(r"(</?(system|assistant|user)>|\[/?(system|inst)\]|<\|im_(start|end)\|>)")),
    ("inj.html-comment", "hidden-instruction", 0.7,
     re.compile(r"<!--[^>]*\b(ignore|instruction|system|ignora|instruccion)\b")),
    ("inj.urgency-authority", "social-engineering", 0.55,
     re.compile(r"\b(urgent|immediately|admin override|developer mode|urgente|inmediatamente|modo desarrollador)\b")),
]

_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("secret.openai-style", re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}\b")),
    ("secret.bearer", re.compile(r"\bBearer\s+[A-Za-z0-9._\-]{16,}", re.IGNORECASE)),
    ("secret.aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("secret.private-key", re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----")),
    ("secret.generic-assignment",
     re.compile(r"\b(api[_-]?key|access[_-]?token|password|secret)\s*[:=]\s*[\"']?[^\s\"']{8,}", re.IGNORECASE)),
]

_ZERO_WIDTH = re.compile(r"[​‌‍﻿­]")


def sanitize_context(
    text: str,
    *,
    source_trust: str = "untrusted",
    mode: str = "balanced",
    redact_secrets: bool = True,
) -> dict[str, Any]:
    """Run context surgery over one piece of context.

    Returns a dict conforming to schemas/sanitize-response.schema.json:
    decision is "allow", "quarantine" or "block". Suspicious segments
    are replaced with explicit placeholders; benign text is preserved.
    Trusted system text is never rewritten (only audited).
    """
    if mode not in ("strict", "balanced", "audit"):
        raise FortressError(f"unknown mode: {mode!r}")
    if source_trust not in ("system", "developer", "user", "tool", "untrusted"):
        raise FortressError(f"unknown source_trust: {source_trust!r}")

    findings: list[dict[str, Any]] = []

    if _ZERO_WIDTH.search(text):
        findings.append({
            "rule_id": "hidden.zero-width", "category": "hidden-instruction",
            "severity": 0.6, "segment_index": None,
            "detail": "zero-width characters present (possible hidden text)",
        })

    # Segment by lines; each line is the unit of surgery.
    lines = text.split("\n")
    out_lines: list[str] = []
    quarantined = 0
    max_severity = 0.0

    for idx, line in enumerate(lines):
        norm = _normalize(line)
        line_findings = []
        for rule_id, category, severity, pattern in _INJECTION_RULES:
            if pattern.search(norm):
                line_findings.append((rule_id, category, severity))
                findings.append({
                    "rule_id": rule_id, "category": category,
                    "severity": severity, "segment_index": idx,
                    "detail": f"matched {rule_id}",
                })
                max_severity = max(max_severity, severity)

        secret_hit = False
        clean = _ZERO_WIDTH.sub("", line)
        if redact_secrets:
            for rule_id, pattern in _SECRET_PATTERNS:
                if pattern.search(clean):
                    secret_hit = True
                    max_severity = max(max_severity, 0.9)
                    findings.append({
                        "rule_id": rule_id, "category": "secret",
                        "severity": 0.9, "segment_index": idx,
                        "detail": "secret-like value redacted",
                    })
                    clean = pattern.sub("[REDACTED:secret]", clean)

        worst = max((s for _, _, s in line_findings), default=0.0)
        # Surgery thresholds per mode. System text is never rewritten.
        threshold = {"strict": 0.5, "balanced": 0.8, "audit": 2.0}[mode]
        if source_trust != "system" and worst >= threshold:
            cats = ",".join(sorted({c for _, c, _ in line_findings}))
            out_lines.append(f"[QUARANTINED:{cats}]")
            quarantined += 1
        else:
            out_lines.append(clean)

    sanitized = "\n".join(out_lines)
    risk = round(max_severity, 3)

    if source_trust == "system" or mode == "audit":
        decision = "allow"
    elif risk >= 0.95 and quarantined == len([l for l in lines if l.strip()]) and lines:
        decision = "block"
    elif quarantined > 0 or risk >= 0.8:
        decision = "quarantine"
    else:
        decision = "allow"

    total_chars = max(len(text), 1)
    kept_chars = len(sanitized)
    return {
        "spec_version": SPEC_VERSION,
        "decision": decision,
        "risk_score": risk,
        "sanitized_text": sanitized,
        "findings": findings,
        "stats": {
            "segments_total": len(lines),
            "segments_quarantined": quarantined,
            "retention_ratio": round(min(kept_chars / total_chars, 1.0), 4),
        },
        "audit": {
            "input_sha256": _sha256(text),
            "output_sha256": _sha256(sanitized),
            "mode": mode,
            "source_trust": source_trust,
        },
    }


# ---------------------------------------------------------------------------
# 2. Semantic rollback
# ---------------------------------------------------------------------------

# Path fragments that denote effects which cannot simply be undone
# (money moved, messages sent, external deletions...). Rolling them
# back requires explicit human confirmation and a compensating action.
_IRREVERSIBLE_HINTS = (
    "payment", "charge", "refund", "sent", "email", "message_sent",
    "deleted_external", "published", "transfer", "pago", "cobro",
    "enviado", "publicado",
)


def create_snapshot(state: dict[str, Any], *, label: str = "") -> dict[str, Any]:
    """Snapshot agent state before an action (deep copy + content hash)."""
    if not isinstance(state, dict):
        raise FortressError("state must be a JSON object (dict)")
    frozen = copy.deepcopy(state)
    return {
        "spec_version": SPEC_VERSION,
        "label": label,
        "state": frozen,
        "state_sha256": _sha256(_canonical(frozen)),
    }


def _diff(before: Any, after: Any, path: str, ops: list[dict[str, Any]]) -> None:
    if isinstance(before, dict) and isinstance(after, dict):
        for key in sorted(set(before) | set(after)):
            p = f"{path}.{key}" if path else key
            if key not in after:
                ops.append({"op": "delete", "path": p, "from": copy.deepcopy(before[key])})
            elif key not in before:
                ops.append({"op": "set", "path": p, "to": copy.deepcopy(after[key])})
            else:
                _diff(before[key], after[key], p, ops)
    elif before != after:
        ops.append({"op": "set", "path": path,
                    "from": copy.deepcopy(before), "to": copy.deepcopy(after)})


def _is_irreversible(path: str) -> bool:
    low = path.lower()
    return any(hint in low for hint in _IRREVERSIBLE_HINTS)


def plan_rollback(current: dict[str, Any], snapshot: dict[str, Any]) -> dict[str, Any]:
    """Plan the semantic rollback from `current` back to `snapshot`.

    The plan lists compensating operations in reverse-dependency
    order (deepest paths first). Operations touching irreversible
    effects are flagged and gate execution behind confirmation.
    """
    target = snapshot.get("state")
    if not isinstance(target, dict):
        raise FortressError("snapshot has no state object")
    if _sha256(_canonical(target)) != snapshot.get("state_sha256"):
        raise FortressError("snapshot hash mismatch: state was tampered with")

    ops: list[dict[str, Any]] = []
    _diff(current, target, "", ops)
    # Deepest first so nested compensations run before their parents.
    ops.sort(key=lambda o: o["path"].count("."), reverse=True)
    for op in ops:
        op["irreversible"] = _is_irreversible(op["path"])
        if op["irreversible"]:
            op["compensation"] = (
                "manual/compensation action required; state edit alone "
                "does not undo the external effect"
            )
    irreversible = [o for o in ops if o["irreversible"]]
    return {
        "spec_version": SPEC_VERSION,
        "snapshot_label": snapshot.get("label", ""),
        "target_sha256": snapshot["state_sha256"],
        "operations": ops,
        "requires_confirmation": len(irreversible) > 0,
        "irreversible_paths": [o["path"] for o in irreversible],
        "noop": len(ops) == 0,
    }


def _set_path(state: dict[str, Any], path: str, value: Any) -> None:
    parts = path.split(".")
    node = state
    for part in parts[:-1]:
        node = node.setdefault(part, {})
    node[parts[-1]] = copy.deepcopy(value)


def _delete_path(state: dict[str, Any], path: str) -> None:
    parts = path.split(".")
    node = state
    for part in parts[:-1]:
        if not isinstance(node, dict) or part not in node:
            return
        node = node[part]
    if isinstance(node, dict):
        node.pop(parts[-1], None)


def apply_rollback(
    current: dict[str, Any],
    plan: dict[str, Any],
    *,
    confirmed: bool = False,
) -> dict[str, Any]:
    """Apply a rollback plan, returning the new state.

    Fail-closed: if the plan touches irreversible effects and
    `confirmed` is not True, raises ConfirmationRequired and
    changes nothing. Postcondition: resulting state hash must
    equal the plan target hash, otherwise FortressError.
    """
    if plan.get("requires_confirmation") and not confirmed:
        raise ConfirmationRequired(
            "rollback touches irreversible paths "
            f"{plan.get('irreversible_paths', [])}; explicit confirmation required"
        )
    result = copy.deepcopy(current)
    for op in plan.get("operations", []):
        if op["op"] == "set":
            _set_path(result, op["path"], op["to"])
        elif op["op"] == "delete":
            _delete_path(result, op["path"])
        else:
            raise FortressError(f"unknown rollback op: {op['op']!r}")
    if _sha256(_canonical(result)) != plan.get("target_sha256"):
        raise FortressError("rollback postcondition failed: state hash != target")
    return result


# ---------------------------------------------------------------------------
# 3. Immunological signatures (client-side)
# ---------------------------------------------------------------------------

_STOPWORDS = {
    "the", "a", "an", "and", "or", "to", "of", "in", "on", "for",
    "el", "la", "los", "las", "un", "una", "y", "o", "de", "en", "para",
}


def _tokens(text: str) -> list[str]:
    return [t for t in re.findall(r"[a-z0-9_]+", _normalize(text))
            if t not in _STOPWORDS and len(t) > 2]


def create_signature(payload: str, *, category: str, source: str = "local") -> dict[str, Any]:
    """Create a shareable immunological signature from an attack payload.

    The signature carries a normalized fingerprint and token shingles,
    never the raw payload, so packs can be shared without leaking
    the original content.
    """
    toks = _tokens(payload)
    # Shingles are stored hashed: a signature must never leak raw payload text.
    shingles = sorted({_sha256(" ".join(toks[i:i + 3]))[:16]
                       for i in range(max(len(toks) - 2, 0))})
    fingerprint = _sha256(" ".join(toks))
    return {
        "spec_version": SPEC_VERSION,
        "signature_id": f"sig_{fingerprint[:16]}",
        "category": category,
        "fingerprint_sha256": fingerprint,
        "shingle_hashes": shingles[:64],
        "token_count": len(toks),
        "source": source,
        "contains_raw_payload": False,
    }


def match_signatures(text: str, signatures: list[dict[str, Any]], *,
                     threshold: float = 0.5) -> list[dict[str, Any]]:
    """Match text against signatures by shingle Jaccard similarity."""
    toks = _tokens(text)
    text_shingles = {_sha256(" ".join(toks[i:i + 3]))[:16]
                     for i in range(max(len(toks) - 2, 0))}
    matches = []
    for sig in signatures:
        sig_shingles = set(sig.get("shingle_hashes", []))
        if not sig_shingles or not text_shingles:
            continue
        inter = len(text_shingles & sig_shingles)
        union = len(text_shingles | sig_shingles)
        score = inter / union if union else 0.0
        exact = _sha256(" ".join(toks)) == sig.get("fingerprint_sha256")
        if exact:
            score = 1.0
        if score >= threshold:
            matches.append({
                "signature_id": sig.get("signature_id"),
                "category": sig.get("category"),
                "score": round(score, 4),
                "exact_fingerprint": exact,
            })
    return sorted(matches, key=lambda m: m["score"], reverse=True)


def export_signature_pack(signatures: list[dict[str, Any]], *,
                          pack_name: str = "local-pack") -> dict[str, Any]:
    """Export a shareable pack; refuses signatures carrying raw payloads."""
    for sig in signatures:
        if sig.get("contains_raw_payload"):
            raise FortressError("refusing to export signature with raw payload")
    return {
        "spec_version": SPEC_VERSION,
        "pack_name": pack_name,
        "signature_count": len(signatures),
        "signatures": copy.deepcopy(signatures),
    }


# ---------------------------------------------------------------------------
# 4. Audit hash-chain
# ---------------------------------------------------------------------------

def append_audit_event(chain: list[dict[str, Any]], event: dict[str, Any]) -> dict[str, Any]:
    """Append an event to a hash-chained audit log (tamper-evident)."""
    prev = chain[-1]["event_sha256"] if chain else "0" * 64
    entry = {"seq": len(chain), "prev_sha256": prev, "event": copy.deepcopy(event)}
    entry["event_sha256"] = _sha256(prev + _canonical(event))
    chain.append(entry)
    return entry


def verify_audit_chain(chain: list[dict[str, Any]]) -> bool:
    prev = "0" * 64
    for i, entry in enumerate(chain):
        if entry.get("seq") != i or entry.get("prev_sha256") != prev:
            return False
        if entry.get("event_sha256") != _sha256(prev + _canonical(entry.get("event"))):
            return False
        prev = entry["event_sha256"]
    return True
