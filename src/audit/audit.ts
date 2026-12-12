import { createHash, createHmac } from 'node:crypto';
import { appendFileSync, existsSync, readFileSync } from 'node:fs';
import type { Logger } from 'pino';

/**
 * Security audit trail.
 *
 * Every authentication decision, token lifecycle event, tool invocation and
 * rate-limit hit becomes one structured event. When AUDIT_LOG_FILE is set,
 * events are appended as JSON lines and chained: each record carries the hash
 * of the previous record, so deleting or editing a line breaks the chain and
 * `npm run audit:verify` reports where. With AUDIT_HMAC_KEY the chain is keyed,
 * so an attacker with write access cannot simply recompute it.
 *
 * Secrets never enter the audit log: tokens appear only as short SHA-256
 * fingerprints and tool arguments are recorded as a hash plus their keys.
 */

export type AuditEventType =
  | 'auth.token_rejected'
  | 'auth.insufficient_scope'
  | 'oauth.client_registered'
  | 'oauth.authorize_denied'
  | 'oauth.login_failed'
  | 'oauth.code_issued'
  | 'oauth.token_issued'
  | 'oauth.token_refreshed'
  | 'oauth.refresh_replay_within_grace'
  | 'oauth.refresh_reuse_detected'
  | 'oauth.token_revoked'
  | 'oauth.token_error'
  | 'mcp.tool_call'
  | 'ratelimit.exceeded'
  | 'http.request_rejected';

export interface AuditEvent {
  type: AuditEventType;
  outcome: 'success' | 'failure' | 'denied';
  /** End user (token `sub`). */
  subject?: string;
  clientId?: string;
  ip?: string;
  requestId?: string;
  [key: string]: unknown;
}

export interface AuditRecord extends AuditEvent {
  ts: string;
  seq: number;
  prev: string;
  hash: string;
}

export interface AuditSink {
  write(event: AuditEvent): AuditRecord;
}

const GENESIS = '0'.repeat(64);

export function fingerprint(secret: string): string {
  return createHash('sha256').update(secret).digest('hex').slice(0, 16);
}

export function hashRecord(body: Omit<AuditRecord, 'hash'>, hmacKey?: string): string {
  const canonical = JSON.stringify(body);
  return hmacKey
    ? createHmac('sha256', hmacKey).update(canonical).digest('hex')
    : createHash('sha256').update(canonical).digest('hex');
}

export class AuditLog implements AuditSink {
  private prev = GENESIS;
  private seq = 0;
  /** Recent records kept in memory (useful for tests and an admin endpoint). */
  readonly recent: AuditRecord[] = [];

  constructor(
    private readonly logger: Logger,
    private readonly file?: string,
    private readonly hmacKey?: string,
    private readonly keepRecent = 500
  ) {
    if (file && existsSync(file)) this.resumeChain(file);
  }

  write(event: AuditEvent): AuditRecord {
    const body = { ts: new Date().toISOString(), seq: ++this.seq, ...event, prev: this.prev };
    const hash = hashRecord(body, this.hmacKey);
    const record = { ...body, hash } as AuditRecord;
    this.prev = hash;
    if (this.file) {
      // Synchronous append: an audit event must be durable before we answer the request.
      appendFileSync(this.file, JSON.stringify(record) + '\n', { mode: 0o600 });
    }
    this.logger.info({ audit: record }, `audit ${event.type}`);
    this.recent.push(record);
    if (this.recent.length > this.keepRecent) this.recent.shift();
    return record;
  }

  private resumeChain(file: string): void {
    const lines = readFileSync(file, 'utf8').trim().split('\n').filter(Boolean);
    const last = lines.at(-1);
    if (!last) return;
    const rec = JSON.parse(last) as AuditRecord;
    this.prev = rec.hash;
    this.seq = rec.seq;
  }
}

export interface VerifyResult {
  ok: boolean;
  records: number;
  brokenAt?: number;
  reason?: string;
}

/** Verify an audit log file's hash chain. */
export function verifyAuditChain(contents: string, hmacKey?: string): VerifyResult {
  const lines = contents.split('\n').filter(Boolean);
  let prev = GENESIS;
  let expectedSeq: number | undefined;
  for (let i = 0; i < lines.length; i++) {
    let rec: AuditRecord;
    try {
      rec = JSON.parse(lines[i]!) as AuditRecord;
    } catch {
      return { ok: false, records: lines.length, brokenAt: i + 1, reason: 'unparseable line' };
    }
    const { hash, ...body } = rec;
    if (i === 0) {
      prev = rec.prev; // allow a log that starts mid-chain (rotated files)
      expectedSeq = rec.seq;
    }
    if (rec.prev !== prev) return { ok: false, records: lines.length, brokenAt: i + 1, reason: 'prev hash mismatch (line removed or reordered)' };
    if (rec.seq !== expectedSeq) return { ok: false, records: lines.length, brokenAt: i + 1, reason: 'sequence gap' };
    if (hashRecord(body, hmacKey) !== hash) return { ok: false, records: lines.length, brokenAt: i + 1, reason: 'record hash mismatch (line edited)' };
    prev = hash;
    expectedSeq = rec.seq + 1;
  }
  return { ok: true, records: lines.length };
}
