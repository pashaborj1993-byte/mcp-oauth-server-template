import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { startServer, type TestServer } from './helpers.js';

let s: TestServer;
beforeAll(async () => {
  s = await startServer();
});
afterAll(() => s.stop());

describe('discovery (RFC 9728 / RFC 8414)', () => {
  it('answers an unauthenticated MCP request with 401 and a resource_metadata + scope challenge', async () => {
    const res = await fetch(`${s.url}/mcp`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });
    expect(res.status).toBe(401);
    const h = res.headers.get('www-authenticate')!;
    expect(h).toMatch(/^Bearer /);
    expect(h).toContain(`resource_metadata="${s.url}/.well-known/oauth-protected-resource/mcp"`);
    expect(h).toContain('scope="notes:read"');
  });

  it('serves Protected Resource Metadata at the path-inserted and root well-known URIs', async () => {
    for (const path of ['/.well-known/oauth-protected-resource/mcp', '/.well-known/oauth-protected-resource']) {
      const res = await fetch(s.url + path);
      expect(res.status).toBe(200);
      const prm = await res.json();
      expect(prm.resource).toBe(`${s.url}/mcp`);
      expect(prm.authorization_servers).toEqual([s.url]);
      expect(prm.scopes_supported).toContain('notes:read');
      expect(prm.scopes_supported).not.toContain('offline_access');
    }
  });

  it('serves Authorization Server Metadata whose issuer matches exactly', async () => {
    const meta = await (await fetch(`${s.url}/.well-known/oauth-authorization-server`)).json();
    expect(meta.issuer).toBe(s.url);
    expect(meta.code_challenge_methods_supported).toEqual(['S256']);
    expect(meta.authorization_response_iss_parameter_supported).toBe(true);
    expect(meta.client_id_metadata_document_supported).toBe(true);
    expect(meta.grant_types_supported).toEqual(['authorization_code', 'refresh_token']);
    expect(meta.response_types_supported).toEqual(['code']);
  });

  it('publishes only public keys in the JWKS', async () => {
    const jwks = await (await fetch(`${s.url}/oauth/jwks`)).json();
    expect(jwks.keys.length).toBeGreaterThan(0);
    for (const k of jwks.keys) expect(k.d).toBeUndefined();
  });

  it('rejects requests for a foreign Host header (DNS rebinding)', async () => {
    const { request } = await import('node:http');
    const port = new URL(s.url).port;
    const status = await new Promise<number>((resolve, reject) => {
      const req = request({ host: '127.0.0.1', port, path: '/.well-known/oauth-protected-resource', headers: { host: 'evil.example' } }, (res) => {
        res.resume();
        resolve(res.statusCode!);
      });
      req.on('error', reject);
      req.end();
    });
    expect(status).toBe(403);
  });

  it('rejects browser requests from an untrusted Origin', async () => {
    const res = await fetch(`${s.url}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', origin: 'https://evil.example' },
      body: '{}'
    });
    expect(res.status).toBe(403);
  });

  it('sets baseline security headers', async () => {
    const res = await fetch(`${s.url}/healthz`);
    expect(res.headers.get('x-content-type-options')).toBe('nosniff');
    expect(res.headers.get('x-request-id')).toBeTruthy();
  });
});
