/**
 * Interoperability test: the official MCP TypeScript client SDK (v2) runs the
 * full spec-defined OAuth flow against this server: 401 discovery, Protected
 * Resource Metadata, AS metadata with issuer check, client registration, PKCE,
 * RFC 9207 iss validation, token exchange, tool calls, automatic refresh and
 * scope step-up.
 */
import { Client, StreamableHTTPClientTransport, UnauthorizedError, type OAuthClientProvider } from '@modelcontextprotocol/client';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { approveInBrowser, REDIRECT_URI, startServer, type TestServer } from './helpers.js';

class TestProvider implements OAuthClientProvider {
  clientInfo: any;
  storedTokens: any;
  verifier = '';
  lastAuthUrl?: URL;
  constructor(private readonly scope = 'notes:read') {}
  get redirectUrl() {
    return REDIRECT_URI;
  }
  get clientMetadata() {
    return {
      client_name: 'SDK Interop Client',
      redirect_uris: [REDIRECT_URI],
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: 'none',
      scope: this.scope
    } as any;
  }
  clientInformation() {
    return this.clientInfo;
  }
  saveClientInformation(info: any) {
    this.clientInfo = info;
  }
  tokens() {
    return this.storedTokens;
  }
  saveTokens(t: any) {
    this.storedTokens = t;
  }
  redirectToAuthorization(url: URL) {
    this.lastAuthUrl = url;
  }
  saveCodeVerifier(v: string) {
    this.verifier = v;
  }
  codeVerifier() {
    return this.verifier;
  }
}

let s: TestServer;
beforeAll(async () => {
  s = await startServer();
});
afterAll(() => s.stop());

async function connect(provider: TestProvider) {
  const client = new Client({ name: 'interop', version: '1.0.0' });
  await client.connect(new StreamableHTTPClientTransport(new URL(`${s.url}/mcp`), { authProvider: provider }));
  return client;
}

async function authorize(provider: TestProvider) {
  const transport = new StreamableHTTPClientTransport(new URL(`${s.url}/mcp`), { authProvider: provider });
  const client = new Client({ name: 'interop', version: '1.0.0' });
  await expect(client.connect(transport)).rejects.toBeInstanceOf(UnauthorizedError);
  expect(provider.lastAuthUrl).toBeDefined();
  const cb = await approveInBrowser(provider.lastAuthUrl!.toString());
  await transport.finishAuth(cb.searchParams);
  await transport.close().catch(() => undefined);
}

describe('official MCP client SDK against this server', () => {
  it('completes discovery + OAuth and calls tools', async () => {
    const provider = new TestProvider('notes:read notes:write');
    await authorize(provider);
    const authUrl = provider.lastAuthUrl!;
    expect(authUrl.searchParams.get('code_challenge_method')).toBe('S256');
    expect(authUrl.searchParams.get('resource')).toBe(`${s.url}/mcp`);
    expect(provider.storedTokens.refresh_token).toBeTruthy();

    // Per the spec's scope selection strategy the client asked for the scope in
    // the 401 challenge (the minimal base scope), not everything it might need.
    expect(provider.storedTokens.scope).toBe('notes:read');

    const client = await connect(provider);
    const tools = await client.listTools();
    expect(tools.tools.map((t) => t.name)).toContain('add_note');
    const res = await client.callTool({ name: 'list_notes', arguments: {} });
    expect((res.content as any)[0].text).toBe('No notes yet.');
    await client.close();
  });

  it('refreshes transparently when the access token is rejected', async () => {
    const provider = new TestProvider('notes:read');
    await authorize(provider);
    const oldRefresh = provider.storedTokens.refresh_token;
    provider.storedTokens = { ...provider.storedTokens, access_token: 'stale-token' };

    const client = await connect(provider);
    const res = await client.callTool({ name: 'whoami', arguments: {} });
    expect((res.structuredContent as any).subject).toBe('alice');
    expect(provider.storedTokens.refresh_token).not.toBe(oldRefresh);
    expect(s.audit.recent.some((r) => r.type === 'oauth.token_refreshed')).toBe(true);
    await client.close();
  });

  it('triggers step-up authorization with the union of scopes on insufficient_scope', async () => {
    const provider = new TestProvider('notes:read');
    await authorize(provider);
    provider.lastAuthUrl = undefined;
    const client = await connect(provider);
    await expect(client.callTool({ name: 'add_note', arguments: { text: 'x' } })).rejects.toThrow();
    expect(provider.lastAuthUrl).toBeDefined();
    const scopes = provider.lastAuthUrl!.searchParams.get('scope')!.split(' ');
    expect(scopes).toEqual(expect.arrayContaining(['notes:read', 'notes:write']));
    await client.close().catch(() => undefined);

    // The user approves the broader scope; the retried call now succeeds.
    const cb = await approveInBrowser(provider.lastAuthUrl!.toString());
    const transport = new StreamableHTTPClientTransport(new URL(`${s.url}/mcp`), { authProvider: provider });
    await transport.finishAuth(cb.searchParams);
    const upgraded = await connect(provider);
    const res = await upgraded.callTool({ name: 'add_note', arguments: { text: 'after step-up' } });
    expect((res.content as any)[0].text).toMatch(/Saved note/);
    await upgraded.close();
  });
});
