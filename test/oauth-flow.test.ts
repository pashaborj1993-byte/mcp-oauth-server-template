import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { approveInBrowser, login, mcpCall, pkce, REDIRECT_URI, registerClient, startServer, tokenRequest, type TestServer } from './helpers.js';

let s: TestServer;
beforeAll(async () => {
  s = await startServer();
});
afterAll(() => s.stop());

function authorizeUrl(clientId: string, challenge: string, extra: Record<string, string> = {}) {
  const u = new URL(`${s.url}/oauth/authorize`);
  u.search = new URLSearchParams({
    response_type: 'code',
    client_id: clientId,
    redirect_uri: REDIRECT_URI,
    code_challenge: challenge,
    code_challenge_method: 'S256',
    state: 'st4te',
    scope: 'notes:read',
    resource: `${s.url}/mcp`,
    ...extra
  }).toString();
  return u.toString();
}

describe('authorization code + PKCE flow', () => {
  it('logs in, gets tokens and calls tools', async () => {
    const tok = await login(s.url);
    expect(tok.access_token.split('.')).toHaveLength(3);
    expect(tok.refresh_token).toBeTruthy();
    expect(tok.scope).toBe('notes:read notes:write');

    const init = await mcpCall(s.url, tok.access_token, 'initialize', {
      protocolVersion: '2025-11-25',
      capabilities: {},
      clientInfo: { name: 'test', version: '1' }
    });
    expect(init.status).toBe(200);
    expect(init.body.result.serverInfo.name).toBe('mcp-oauth-template');

    const list = await mcpCall(s.url, tok.access_token, 'tools/list');
    expect(list.body.result.tools.map((t: { name: string }) => t.name)).toEqual(
      expect.arrayContaining(['whoami', 'list_notes', 'add_note', 'delete_all_notes'])
    );

    const add = await mcpCall(s.url, tok.access_token, 'tools/call', { name: 'add_note', arguments: { text: 'hello' } });
    expect(add.body.result.content[0].text).toMatch(/Saved note/);
    const notes = await mcpCall(s.url, tok.access_token, 'tools/call', { name: 'list_notes', arguments: {} });
    expect(notes.body.result.content[0].text).toContain('hello');

    const who = await mcpCall(s.url, tok.access_token, 'tools/call', { name: 'whoami', arguments: {} });
    expect(who.body.result.structuredContent.subject).toBe('alice');
    expect(who.headers.get('ratelimit-limit')).toBeTruthy();
  });

  it('returns state and iss (RFC 9207) on the redirect', async () => {
    const { client_id } = await registerClient(s.url);
    const { challenge } = pkce();
    const cb = await approveInBrowser(authorizeUrl(client_id, challenge));
    expect(cb.searchParams.get('state')).toBe('st4te');
    expect(cb.searchParams.get('iss')).toBe(s.url);
    expect(cb.searchParams.get('code')).toBeTruthy();
  });

  it('rejects a wrong PKCE verifier', async () => {
    const { client_id } = await registerClient(s.url);
    const { challenge } = pkce();
    const cb = await approveInBrowser(authorizeUrl(client_id, challenge));
    const res = await tokenRequest(s.url, {
      grant_type: 'authorization_code',
      code: cb.searchParams.get('code')!,
      code_verifier: pkce().verifier,
      redirect_uri: REDIRECT_URI,
      client_id
    });
    expect(res.status).toBe(400);
    expect(res.body.error).toBe('invalid_grant');
  });

  it('refuses plain PKCE and missing PKCE', async () => {
    const { client_id } = await registerClient(s.url);
    const plain = await approveInBrowser(authorizeUrl(client_id, 'a'.repeat(43), { code_challenge_method: 'plain' }));
    expect(plain.searchParams.get('error')).toBe('invalid_request');
    expect(plain.searchParams.get('iss')).toBe(s.url);
    const u = new URL(authorizeUrl(client_id, 'x'));
    u.searchParams.delete('code_challenge');
    const res = await fetch(u, { redirect: 'manual' });
    expect(new URL(res.headers.get('location')!).searchParams.get('error')).toBe('invalid_request');
  });

  it('a replayed authorization code fails and revokes the tokens it produced', async () => {
    const { client_id } = await registerClient(s.url);
    const { verifier, challenge } = pkce();
    const cb = await approveInBrowser(authorizeUrl(client_id, challenge));
    const params = { grant_type: 'authorization_code', code: cb.searchParams.get('code')!, code_verifier: verifier, redirect_uri: REDIRECT_URI, client_id };
    const first = await tokenRequest(s.url, params);
    expect(first.status).toBe(200);
    const second = await tokenRequest(s.url, params);
    expect(second.body.error).toBe('invalid_grant');
    // Tokens from the first exchange are now dead.
    const call = await mcpCall(s.url, first.body.access_token, 'tools/list');
    expect(call.status).toBe(401);
    const refresh = await tokenRequest(s.url, { grant_type: 'refresh_token', refresh_token: first.body.refresh_token, client_id });
    expect(refresh.body.error).toBe('invalid_grant');
  });

  it('never redirects to an unregistered redirect_uri', async () => {
    const { client_id } = await registerClient(s.url);
    const res = await fetch(authorizeUrl(client_id, pkce().challenge, { redirect_uri: 'https://evil.example/cb' }), { redirect: 'manual' });
    expect(res.status).toBe(400);
    expect(res.headers.get('location')).toBeNull();
  });

  it('accepts any port for a registered loopback redirect URI (RFC 8252)', async () => {
    const { client_id } = await registerClient(s.url);
    const res = await fetch(authorizeUrl(client_id, pkce().challenge, { redirect_uri: 'http://127.0.0.1:51234/callback' }), { redirect: 'manual' });
    expect(res.status).toBe(200);
  });

  it('rejects tokens for a different resource (RFC 8707)', async () => {
    const { client_id } = await registerClient(s.url);
    const cb = await approveInBrowser(authorizeUrl(client_id, pkce().challenge, { resource: 'https://other.example/mcp' }));
    expect(cb.searchParams.get('error')).toBe('invalid_target');
  });

  it('rejects unknown scopes', async () => {
    const { client_id } = await registerClient(s.url);
    const cb = await approveInBrowser(authorizeUrl(client_id, pkce().challenge, { scope: 'notes:read root' }));
    expect(cb.searchParams.get('error')).toBe('invalid_scope');
  });

  it('handles deny and wrong password', async () => {
    const { client_id } = await registerClient(s.url);
    const denied = await approveInBrowser(authorizeUrl(client_id, pkce().challenge), 'alice', 'x', 'deny');
    expect(denied.searchParams.get('error')).toBe('access_denied');
    await expect(approveInBrowser(authorizeUrl(client_id, pkce().challenge), 'alice', 'wrong')).rejects.toThrow(/401/);
    const failures = s.audit.recent.filter((r) => r.type === 'oauth.login_failed');
    expect(failures.length).toBeGreaterThan(0);
  });

  it('only grants scopes the user is allowed to grant', async () => {
    const tok = await login(s.url, { username: 'reader', scope: 'notes:read notes:write' });
    expect(tok.scope).toBe('notes:read');
  });

  it('serves a consent page with anti-framing and no-store headers', async () => {
    const { client_id } = await registerClient(s.url);
    const res = await fetch(authorizeUrl(client_id, pkce().challenge));
    expect(res.headers.get('content-security-policy')).toContain("frame-ancestors 'none'");
    expect(res.headers.get('x-frame-options')).toBe('DENY');
    expect(res.headers.get('cache-control')).toContain('no-store');
    const html = await res.text();
    expect(html).toContain('Test Client');
    expect(html).toContain('not verified');
  });

  it('rejects DCR with dangerous redirect URIs', async () => {
    for (const uri of ['http://evil.example/cb', 'javascript:alert(1)', 'https://ok.example/cb#frag']) {
      const res = await fetch(`${s.url}/oauth/register`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ redirect_uris: [uri] })
      });
      expect(res.status, uri).toBe(400);
    }
  });

  it('revokes a refresh token (RFC 7009) and the session with it', async () => {
    const tok = await login(s.url);
    const res = await fetch(`${s.url}/oauth/revoke`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ token: tok.refresh_token, client_id: tok.clientId })
    });
    expect(res.status).toBe(200);
    expect((await mcpCall(s.url, tok.access_token, 'tools/list')).status).toBe(401);
  });
});
