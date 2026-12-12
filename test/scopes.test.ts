import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { expandScopes } from '../src/auth/scopes.js';
import { login, mcpCall, startServer, type TestServer } from './helpers.js';

describe('scope hierarchy', () => {
  it('expands broader scopes to the narrower ones they imply', () => {
    expect(expandScopes(['admin']).sort()).toEqual(['admin', 'notes:read', 'notes:write']);
    expect(expandScopes(['notes:write']).sort()).toEqual(['notes:read', 'notes:write']);
    expect(expandScopes(['notes:read'])).toEqual(['notes:read']);
  });
});

describe('per-tool scope challenges (step-up authorization)', () => {
  let s: TestServer;
  beforeAll(async () => {
    s = await startServer();
  });
  afterAll(() => s.stop());

  it('answers 403 insufficient_scope with the required scope when a tool needs more', async () => {
    const tok = await login(s.url, { scope: 'notes:read' });
    const res = await mcpCall(s.url, tok.access_token, 'tools/call', { name: 'add_note', arguments: { text: 'x' } });
    expect(res.status).toBe(403);
    const h = res.headers.get('www-authenticate')!;
    expect(h).toContain('error="insufficient_scope"');
    expect(h).toContain('scope="notes:write"');
    expect(h).toContain('resource_metadata=');
    expect(s.audit.recent.some((r) => r.type === 'auth.insufficient_scope')).toBe(true);
  });

  it('lets a broader scope satisfy a narrower requirement', async () => {
    const tok = await login(s.url, { scope: 'notes:write' });
    const res = await mcpCall(s.url, tok.access_token, 'tools/call', { name: 'list_notes', arguments: {} });
    expect(res.status).toBe(200);
    expect(res.body.result.isError).toBeFalsy();
  });

  it('requires admin for destructive tools, and admin implies everything', async () => {
    const writer = await login(s.url, { scope: 'notes:write' });
    expect((await mcpCall(s.url, writer.access_token, 'tools/call', { name: 'delete_all_notes', arguments: { confirm: true } })).status).toBe(403);
    const admin = await login(s.url, { scope: 'admin' });
    const ok = await mcpCall(s.url, admin.access_token, 'tools/call', { name: 'delete_all_notes', arguments: { confirm: true } });
    expect(ok.status).toBe(200);
    expect(ok.body.result.content[0].text).toMatch(/Deleted/);
  });

  it('keeps each user’s data separate', async () => {
    const a = await login(s.url, { username: 'alice' });
    await mcpCall(s.url, a.access_token, 'tools/call', { name: 'add_note', arguments: { text: 'alice-secret' } });
    const r = await login(s.url, { username: 'reader', scope: 'notes:read' });
    const res = await mcpCall(s.url, r.access_token, 'tools/call', { name: 'list_notes', arguments: {} });
    expect(res.body.result.content[0].text).not.toContain('alice-secret');
  });
});
