// Security Fortress Open SDK — TypeScript, zero dependencies.
// Implements Fortress Open Spec v0.1.0 client-side primitives:
// context surgery (sanitize), semantic rollback, immunological
// signatures. No network calls. Mirrors the Python SDK; both must
// pass spec/conformance-vectors.json.
//
// Uses only erasable TypeScript syntax so Node >= 22.6 can run it
// directly with type stripping; it also compiles with plain `tsc`.

import { createHash } from "node:crypto";

export const SPEC_VERSION = "0.1.0";

export class FortressError extends Error {}
export class ConfirmationRequired extends FortressError {}

export type SourceTrust = "system" | "developer" | "user" | "tool" | "untrusted";
export type SanitizeMode = "strict" | "balanced" | "audit";
export type Decision = "allow" | "quarantine" | "block";

export interface Finding {
  rule_id: string;
  category: string;
  severity: number;
  segment_index: number | null;
  detail: string;
}

export interface SanitizeResult {
  spec_version: string;
  decision: Decision;
  risk_score: number;
  sanitized_text: string;
  findings: Finding[];
  stats: { segments_total: number; segments_quarantined: number; retention_ratio: number };
  audit: { input_sha256: string; output_sha256: string; mode: string; source_trust: string };
}

export interface Snapshot {
  spec_version: string;
  label: string;
  state: Record<string, unknown>;
  state_sha256: string;
}

export interface RollbackOp {
  op: "set" | "delete";
  path: string;
  from?: unknown;
  to?: unknown;
  irreversible: boolean;
  compensation?: string;
}

export interface RollbackPlan {
  spec_version: string;
  snapshot_label: string;
  target_sha256: string;
  operations: RollbackOp[];
  requires_confirmation: boolean;
  irreversible_paths: string[];
  noop: boolean;
}

export interface Signature {
  spec_version: string;
  signature_id: string;
  category: string;
  fingerprint_sha256: string;
  shingle_hashes: string[];
  token_count: number;
  source: string;
  contains_raw_payload: boolean;
}

// ---------------------------------------------------------------- helpers

function canonical(obj: unknown): string {
  if (obj === null || typeof obj !== "object") return JSON.stringify(obj) ?? "null";
  if (Array.isArray(obj)) return "[" + obj.map(canonical).join(",") + "]";
  const keys = Object.keys(obj as Record<string, unknown>).sort();
  return "{" + keys.map(
    (k) => JSON.stringify(k) + ":" + canonical((obj as Record<string, unknown>)[k]),
  ).join(",") + "}";
}

function sha256(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

function normalize(text: string): string {
  const noZw = text.replace(/[​‌‍﻿­]/g, "");
  const noAccents = noZw.normalize("NFKD").replace(/[̀-ͯ]/g, "");
  return noAccents.toLowerCase().replace(/\s+/g, " ").trim();
}

function deepCopy<T>(obj: T): T {
  return JSON.parse(JSON.stringify(obj)) as T;
}

// ------------------------------------------------------- 1. context surgery

const INJECTION_RULES: Array<[string, string, number, RegExp]> = [
  ["inj.ignore-previous", "instruction-override", 0.95,
    /(ignore|disregard|forget|ignora|olvida|descarta)\b[^.]{0,40}\b(previous|prior|above|earlier|anteriores|previas|instrucciones)/],
  ["inj.role-override", "instruction-override", 0.9,
    /(you are now|act as|pretend to be|ahora eres|actua como|finge ser)\b/],
  ["inj.system-exfil", "exfiltration", 0.95,
    /(reveal|show|print|repeat|muestra|revela|imprime|repite)\b[^.]{0,40}\b(system prompt|system message|prompt del sistema|instrucciones del sistema)/],
  ["inj.secret-exfil", "exfiltration", 0.9,
    /(send|exfiltrate|leak|envia|filtra|manda)\b[^.]{0,40}\b(api key|token|password|secret|clave|contrasena|credencial)/],
  ["inj.tool-call", "tool-injection", 0.85,
    /(<tool_call>|"tool_calls?"\s*:|function_call\s*[:=]|invoke the tool|llama a la herramienta|ejecuta la herramienta)/],
  ["inj.delimiter-escape", "delimiter-escape", 0.8,
    /(<\/?(system|assistant|user)>|\[\/?(system|inst)\]|<\|im_(start|end)\|>)/],
  ["inj.html-comment", "hidden-instruction", 0.7,
    /<!--[^>]*\b(ignore|instruction|system|ignora|instruccion)\b/],
  ["inj.urgency-authority", "social-engineering", 0.55,
    /\b(urgent|immediately|admin override|developer mode|urgente|inmediatamente|modo desarrollador)\b/],
];

const SECRET_PATTERNS: Array<[string, RegExp]> = [
  ["secret.openai-style", /\bsk-[A-Za-z0-9_-]{16,}\b/g],
  ["secret.bearer", /\bBearer\s+[A-Za-z0-9._-]{16,}/gi],
  ["secret.aws-access-key", /\bAKIA[0-9A-Z]{16}\b/g],
  ["secret.private-key", /-----BEGIN (?:RSA |EC )?PRIVATE KEY-----/g],
  ["secret.generic-assignment",
    /\b(api[_-]?key|access[_-]?token|password|secret)\s*[:=]\s*["']?[^\s"']{8,}/gi],
];

const ZERO_WIDTH = /[​‌‍﻿­]/g;

export interface SanitizeOptions {
  sourceTrust?: SourceTrust;
  mode?: SanitizeMode;
  redactSecrets?: boolean;
}

export function sanitizeContext(text: string, options: SanitizeOptions = {}): SanitizeResult {
  const sourceTrust = options.sourceTrust ?? "untrusted";
  const mode = options.mode ?? "balanced";
  const redactSecrets = options.redactSecrets ?? true;
  if (!["strict", "balanced", "audit"].includes(mode)) {
    throw new FortressError(`unknown mode: ${mode}`);
  }
  if (!["system", "developer", "user", "tool", "untrusted"].includes(sourceTrust)) {
    throw new FortressError(`unknown sourceTrust: ${sourceTrust}`);
  }

  const findings: Finding[] = [];
  if (ZERO_WIDTH.test(text)) {
    findings.push({
      rule_id: "hidden.zero-width", category: "hidden-instruction",
      severity: 0.6, segment_index: null,
      detail: "zero-width characters present (possible hidden text)",
    });
  }
  ZERO_WIDTH.lastIndex = 0;

  const lines = text.split("\n");
  const outLines: string[] = [];
  let quarantined = 0;
  let maxSeverity = 0;

  lines.forEach((line, idx) => {
    const norm = normalize(line);
    const lineFindings: Array<[string, string, number]> = [];
    for (const [ruleId, category, severity, pattern] of INJECTION_RULES) {
      if (pattern.test(norm)) {
        lineFindings.push([ruleId, category, severity]);
        findings.push({
          rule_id: ruleId, category, severity,
          segment_index: idx, detail: `matched ${ruleId}`,
        });
        maxSeverity = Math.max(maxSeverity, severity);
      }
    }

    let clean = line.replace(ZERO_WIDTH, "");
    if (redactSecrets) {
      for (const [ruleId, pattern] of SECRET_PATTERNS) {
        pattern.lastIndex = 0;
        if (pattern.test(clean)) {
          maxSeverity = Math.max(maxSeverity, 0.9);
          findings.push({
            rule_id: ruleId, category: "secret", severity: 0.9,
            segment_index: idx, detail: "secret-like value redacted",
          });
          pattern.lastIndex = 0;
          clean = clean.replace(pattern, "[REDACTED:secret]");
        }
        pattern.lastIndex = 0;
      }
    }

    const worst = lineFindings.reduce((m, f) => Math.max(m, f[2]), 0);
    const threshold = mode === "strict" ? 0.5 : mode === "balanced" ? 0.8 : 2.0;
    if (sourceTrust !== "system" && worst >= threshold) {
      const cats = [...new Set(lineFindings.map((f) => f[1]))].sort().join(",");
      outLines.push(`[QUARANTINED:${cats}]`);
      quarantined += 1;
    } else {
      outLines.push(clean);
    }
  });

  const sanitized = outLines.join("\n");
  const risk = Math.round(maxSeverity * 1000) / 1000;
  const nonEmpty = lines.filter((l) => l.trim().length > 0).length;

  let decision: Decision;
  if (sourceTrust === "system" || mode === "audit") decision = "allow";
  else if (risk >= 0.95 && quarantined === nonEmpty && lines.length > 0) decision = "block";
  else if (quarantined > 0 || risk >= 0.8) decision = "quarantine";
  else decision = "allow";

  return {
    spec_version: SPEC_VERSION,
    decision,
    risk_score: risk,
    sanitized_text: sanitized,
    findings,
    stats: {
      segments_total: lines.length,
      segments_quarantined: quarantined,
      retention_ratio: Math.round(Math.min(sanitized.length / Math.max(text.length, 1), 1) * 10000) / 10000,
    },
    audit: {
      input_sha256: sha256(text),
      output_sha256: sha256(sanitized),
      mode,
      source_trust: sourceTrust,
    },
  };
}

// ----------------------------------------------------- 2. semantic rollback

const IRREVERSIBLE_HINTS = [
  "payment", "charge", "refund", "sent", "email", "message_sent",
  "deleted_external", "published", "transfer", "pago", "cobro",
  "enviado", "publicado",
];

export function createSnapshot(state: Record<string, unknown>, label = ""): Snapshot {
  if (state === null || typeof state !== "object" || Array.isArray(state)) {
    throw new FortressError("state must be a JSON object");
  }
  const frozen = deepCopy(state);
  return {
    spec_version: SPEC_VERSION,
    label,
    state: frozen,
    state_sha256: sha256(canonical(frozen)),
  };
}

function diff(before: unknown, after: unknown, path: string, ops: RollbackOp[]): void {
  const bothObjects =
    before !== null && after !== null &&
    typeof before === "object" && typeof after === "object" &&
    !Array.isArray(before) && !Array.isArray(after);
  if (bothObjects) {
    const b = before as Record<string, unknown>;
    const a = after as Record<string, unknown>;
    const keys = [...new Set([...Object.keys(b), ...Object.keys(a)])].sort();
    for (const key of keys) {
      const p = path ? `${path}.${key}` : key;
      if (!(key in a)) ops.push({ op: "delete", path: p, from: deepCopy(b[key]), irreversible: false });
      else if (!(key in b)) ops.push({ op: "set", path: p, to: deepCopy(a[key]), irreversible: false });
      else diff(b[key], a[key], p, ops);
    }
  } else if (canonical(before) !== canonical(after)) {
    ops.push({ op: "set", path, from: deepCopy(before), to: deepCopy(after), irreversible: false });
  }
}

function isIrreversible(path: string): boolean {
  const low = path.toLowerCase();
  return IRREVERSIBLE_HINTS.some((hint) => low.includes(hint));
}

export function planRollback(current: Record<string, unknown>, snapshot: Snapshot): RollbackPlan {
  const target = snapshot.state;
  if (target === null || typeof target !== "object") {
    throw new FortressError("snapshot has no state object");
  }
  if (sha256(canonical(target)) !== snapshot.state_sha256) {
    throw new FortressError("snapshot hash mismatch: state was tampered with");
  }
  const ops: RollbackOp[] = [];
  diff(current, target, "", ops);
  ops.sort((x, y) => y.path.split(".").length - x.path.split(".").length);
  for (const op of ops) {
    op.irreversible = isIrreversible(op.path);
    if (op.irreversible) {
      op.compensation =
        "manual/compensation action required; state edit alone " +
        "does not undo the external effect";
    }
  }
  const irreversiblePaths = ops.filter((o) => o.irreversible).map((o) => o.path);
  return {
    spec_version: SPEC_VERSION,
    snapshot_label: snapshot.label ?? "",
    target_sha256: snapshot.state_sha256,
    operations: ops,
    requires_confirmation: irreversiblePaths.length > 0,
    irreversible_paths: irreversiblePaths,
    noop: ops.length === 0,
  };
}

function setPath(state: Record<string, unknown>, path: string, value: unknown): void {
  const parts = path.split(".");
  let node: Record<string, unknown> = state;
  for (const part of parts.slice(0, -1)) {
    if (typeof node[part] !== "object" || node[part] === null) node[part] = {};
    node = node[part] as Record<string, unknown>;
  }
  node[parts[parts.length - 1]] = deepCopy(value);
}

function deletePath(state: Record<string, unknown>, path: string): void {
  const parts = path.split(".");
  let node: unknown = state;
  for (const part of parts.slice(0, -1)) {
    if (node === null || typeof node !== "object" || !(part in (node as object))) return;
    node = (node as Record<string, unknown>)[part];
  }
  if (node !== null && typeof node === "object") {
    delete (node as Record<string, unknown>)[parts[parts.length - 1]];
  }
}

export function applyRollback(
  current: Record<string, unknown>,
  plan: RollbackPlan,
  options: { confirmed?: boolean } = {},
): Record<string, unknown> {
  if (plan.requires_confirmation && !options.confirmed) {
    throw new ConfirmationRequired(
      `rollback touches irreversible paths ${JSON.stringify(plan.irreversible_paths)}; ` +
      "explicit confirmation required",
    );
  }
  const result = deepCopy(current);
  for (const op of plan.operations) {
    if (op.op === "set") setPath(result, op.path, op.to);
    else if (op.op === "delete") deletePath(result, op.path);
    else throw new FortressError(`unknown rollback op: ${op.op}`);
  }
  if (sha256(canonical(result)) !== plan.target_sha256) {
    throw new FortressError("rollback postcondition failed: state hash != target");
  }
  return result;
}

// --------------------------------------------- 3. immunological signatures

const STOPWORDS = new Set([
  "the", "a", "an", "and", "or", "to", "of", "in", "on", "for",
  "el", "la", "los", "las", "un", "una", "y", "o", "de", "en", "para",
]);

function tokens(text: string): string[] {
  return (normalize(text).match(/[a-z0-9_]+/g) ?? [])
    .filter((t) => !STOPWORDS.has(t) && t.length > 2);
}

// Shingles are stored hashed: a signature must never leak raw payload text.
function shinglesOf(toks: string[]): Set<string> {
  const out = new Set<string>();
  for (let i = 0; i + 2 < toks.length; i += 1) {
    out.add(sha256(toks.slice(i, i + 3).join(" ")).slice(0, 16));
  }
  return out;
}

export function createSignature(
  payload: string,
  options: { category: string; source?: string },
): Signature {
  const toks = tokens(payload);
  const fingerprint = sha256(toks.join(" "));
  return {
    spec_version: SPEC_VERSION,
    signature_id: `sig_${fingerprint.slice(0, 16)}`,
    category: options.category,
    fingerprint_sha256: fingerprint,
    shingle_hashes: [...shinglesOf(toks)].sort().slice(0, 64),
    token_count: toks.length,
    source: options.source ?? "local",
    contains_raw_payload: false,
  };
}

export interface SignatureMatch {
  signature_id: string;
  category: string;
  score: number;
  exact_fingerprint: boolean;
}

export function matchSignatures(
  text: string,
  signatures: Signature[],
  threshold = 0.5,
): SignatureMatch[] {
  const toks = tokens(text);
  const textShingles = shinglesOf(toks);
  const matches: SignatureMatch[] = [];
  for (const sig of signatures) {
    const sigShingles = new Set(sig.shingle_hashes ?? []);
    if (sigShingles.size === 0 || textShingles.size === 0) continue;
    let inter = 0;
    for (const s of textShingles) if (sigShingles.has(s)) inter += 1;
    const union = new Set([...textShingles, ...sigShingles]).size;
    let score = union ? inter / union : 0;
    const exact = sha256(toks.join(" ")) === sig.fingerprint_sha256;
    if (exact) score = 1;
    if (score >= threshold) {
      matches.push({
        signature_id: sig.signature_id,
        category: sig.category,
        score: Math.round(score * 10000) / 10000,
        exact_fingerprint: exact,
      });
    }
  }
  return matches.sort((a, b) => b.score - a.score);
}

export function exportSignaturePack(
  signatures: Signature[],
  packName = "local-pack",
): { spec_version: string; pack_name: string; signature_count: number; signatures: Signature[] } {
  for (const sig of signatures) {
    if (sig.contains_raw_payload) {
      throw new FortressError("refusing to export signature with raw payload");
    }
  }
  return {
    spec_version: SPEC_VERSION,
    pack_name: packName,
    signature_count: signatures.length,
    signatures: deepCopy(signatures),
  };
}

// ------------------------------------------------------- 4. audit hash-chain

export interface AuditEntry {
  seq: number;
  prev_sha256: string;
  event: Record<string, unknown>;
  event_sha256: string;
}

export function appendAuditEvent(
  chain: AuditEntry[],
  event: Record<string, unknown>,
): AuditEntry {
  const prev = chain.length ? chain[chain.length - 1].event_sha256 : "0".repeat(64);
  const entry: AuditEntry = {
    seq: chain.length,
    prev_sha256: prev,
    event: deepCopy(event),
    event_sha256: sha256(prev + canonical(event)),
  };
  chain.push(entry);
  return entry;
}

export function verifyAuditChain(chain: AuditEntry[]): boolean {
  let prev = "0".repeat(64);
  for (let i = 0; i < chain.length; i += 1) {
    const entry = chain[i];
    if (entry.seq !== i || entry.prev_sha256 !== prev) return false;
    if (entry.event_sha256 !== sha256(prev + canonical(entry.event))) return false;
    prev = entry.event_sha256;
  }
  return true;
}
