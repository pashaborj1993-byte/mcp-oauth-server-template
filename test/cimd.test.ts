import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { isPrivateAddress } from '../src/as/clients.js';
import { approveInBrowser, pkce, REDIRECT_URI, startServer, tokenRequest, type TestServer } from './helpers.js';

const CLIENT_ID = 'https://client.example.com/oauth/metadata.json';
const docs: Record<string, unknown> = {
  [CLIENT_ID]: { client_id: CLIENT_ID, client_name: 'Metadata Client', redirect_uris: [REDIRECT_URI], token_endpoint_auth_method: 'none' },
  'https://client.example.com/mismatch.json': { client_id: 'https://someone-else.example/meta.json', redirect_uris: [REDIRECT_URI] },
  'https://client.example.com/secret.json': { client_id: 'https://client.example.com/secret.json', redirect_uris: [REDIRECT_URI], client_secret: 'x' }
};

let s: TestServer;
const realFetch = globalThis.fetch;

beforeAll(async () => {
  // Intercept fetches to client.example.com (the CIMD host) and pass everything else through.
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input instanceof Request ? input.url : input);
    if (url.startsWith('https://client.example.com/')) {
      const doc = docs[url];
      return doc ? new Response(JSON.stringify(doc), { headers: { 'content-type': 'application/json' } }) : new Response('not found', { status: 404 });
    }
    return realFetch(input, init);
  }) as typeof fetch;
  s = await startServer();
});
afterAll(async () => {
  globalThis.fetch = realFetch;
  await s.stop();
});

function authorizeUrl(clientId: string, challenge: string) {
  const u = new URL(`${s.url}/oauth/authorize`);
  u.search = new URLSearchParams({ response_type: 'code', client_id: clientId, redirect_uri: REDIRECT_URI, code_challenge: challenge, code_challenge_method: 'S256', scope: 'notes:read' }).toString();
  return u.toString();
}

describe('Client ID Metadata Documents', () => {
  it('authorizes a client identified by its metadata URL, without registration', async () => {
    const page = await (await fetch(authorizeUrl(CLIENT_ID, pkce().challenge))).text();
    expect(page).toContain('Metadata Client');
    expect(page).toContain('Verified by its domain');
    expect(page).toContain('client.example.com');

    const { verifier, challenge } = pkce();
    const cb = await approveInBrowser(authorizeUrl(CLIENT_ID, challenge));
    const tok = await tokenRequest(s.url, { grant_type: 'authorization_code', code: cb.searchParams.get('code')!, code_verifier: verifier, redirect_uri: REDIRECT_URI, client_id: CLIENT_ID });
    expect(tok.status).toBe(200);
  });

  it('rejects a document whose client_id does not match its URL', async () => {
    const res = await fetch(authorizeUrl('https://client.example.com/mismatch.json', pkce().challenge));
    expect(res.status).toBe(400);
    expect(await res.text()).toContain('does not match');
  });

  it('rejects documents that contain a client secret', async () => {
    const res = await fetch(authorizeUrl('https://client.example.com/secret.json', pkce().challenge));
    expect(res.status).toBe(400);
  });

  it('rejects unreachable documents', async () => {
    const res = await fetch(authorizeUrl('https://client.example.com/missing.json', pkce().challenge));
    expect(res.status).toBe(400);
  });
});

describe('SSRF guard', () => {
  it.each(['127.0.0.1', '10.1.2.3', '172.16.0.1', '192.168.1.1', '169.254.169.254', '100.64.0.1', '::1', 'fd00::1', 'fe80::1', '::ffff:127.0.0.1', '0.0.0.0'])(
    'treats %s as private',
    (ip) => expect(isPrivateAddress(ip)).toBe(true)
  );
  it.each(['8.8.8.8', '1.1.1.1', '2606:4700:4700::1111'])('treats %s as public', (ip) => expect(isPrivateAddress(ip)).toBe(false));
});
