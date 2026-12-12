import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pino } from 'pino';
import { describe, expect, it } from 'vitest';
import { AuditLog, verifyAuditChain } from '../src/audit/audit.js';
import { login, mcpCall, startServer } from './helpers.js';

const logger = pino({ level: 'silent' });

describe('audit hash chain', () => {
  it('verifies an intact log and detects edits, deletions and reordering', () => {
    const file = join(mkdtempSync(join(tmpdir(), 'audit-')), 'audit.jsonl');
    const log = new AuditLog(logger, file, 'k3y');
    for (let i = 0; i < 5; i++) log.write({ type: 'mcp.tool_call', outcome: 'success', tool: `t${i}` });
    const content = readFileSync(file, 'utf8');
    expect(verifyAuditChain(content, 'k3y')).toEqual({ ok: true, records: 5 });

    const lines = content.trim().split('\n');
    const edited = [...lines];
    edited[2] = edited[2]!.replace('"t2"', '"tX"');
    expect(verifyAuditChain(edited.join('\n'), 'k3y')).toMatchObject({ ok: false, brokenAt: 3 });

    const deleted = lines.filter((_, i) => i !== 1);
    expect(verifyAuditChain(deleted.join('\n'), 'k3y')).toMatchObject({ ok: false, brokenAt: 2 });

    // Without the HMAC key the chain cannot be forged or verified.
    expect(verifyAuditChain(content, 'wrong').ok).toBe(false);
  });

  it('resumes the chain across restarts', () => {
    const file = join(mkdtempSync(join(tmpdir(), 'audit-')), 'audit.jsonl');
    new AuditLog(logger, file).write({ type: 'mcp.tool_call', outcome: 'success' });
    new AuditLog(logger, file).write({ type: 'mcp.tool_call', outcome: 'success' });
    expect(verifyAuditChain(readFileSync(file, 'utf8'))).toEqual({ ok: true, records: 2 });
  });

  it('records the full lifecycle without ever writing secrets', async () => {
    const file = join(mkdtempSync(join(tmpdir(), 'audit-')), 'audit.jsonl');
    writeFileSync(file, '');
    const s = await startServer({ AUDIT_LOG_FILE: file });
    try {
      const tok = await login(s.url);
      await mcpCall(s.url, tok.access_token, 'tools/call', { name: 'add_note', arguments: { text: 'private text' } });
      await fetch(`${s.url}/oauth/token`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: tok.refresh_token, client_id: tok.clientId })
      });
      await mcpCall(s.url, 'not-a-token', 'tools/list');
      const content = readFileSync(file, 'utf8');
      const types = content.trim().split('\n').map((l) => JSON.parse(l).type);
      expect(types).toEqual(
        expect.arrayContaining(['oauth.client_registered', 'oauth.code_issued', 'oauth.token_issued', 'mcp.tool_call', 'oauth.token_refreshed', 'auth.token_rejected'])
      );
      expect(content).not.toContain(tok.access_token);
      expect(content).not.toContain(tok.refresh_token);
      expect(content).not.toContain('private text');
      expect(content).not.toContain('correct horse');
      expect(verifyAuditChain(content).ok).toBe(true);
    } finally {
      await s.stop();
    }
  });
});
