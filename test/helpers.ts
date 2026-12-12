import { serve, type ServerType } from '@hono/node-server';
import { createHash, randomBytes } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import { pino } from 'pino';
import { createApp } from '../src/app.js';
import { hashPassword } from '../src/as/crypto.js';
import { AuditLog } from '../src/audit/audit.js';
import { loadConfig } from '../src/config.js';

export const PASSWORD = 'correct horse battery staple';
let aliceHash: Promise<string> | undefined;

export interface TestServer {
  url: string;
  audit: AuditLog;
  stop: () => Promise<void>;
}

/** Start the real HTTP server on an ephemeral port. */
export async function startServer(env: Record<string, string> = {}): Promise<TestServer> {
  aliceHash ??= hashPassword(PASSWORD);
  const hash = await aliceHash;
  // Bind first to learn the port, because PUBLIC_URL must be known before createApp.
  let server: ServerType | undefined;
  let fetchHandler: (req: Request) => Response | Promise<Response> = () => new Response('starting', { status: 503 });
  const port = await new Promise<number>((resolve) => {
    server = serve({ fetch: (req: Request) => fetchHandler(req), hostname: '127.0.0.1', port: 0 }, (info) => resolve((info as AddressInfo).port));
  });
  const url = `http://localhost:${port}`;
  const config = loadConfig({
    NODE_ENV: 'test',
    PUBLIC_URL: url,
    LOG_LEVEL: 'silent',
    AS_USERS: `alice:${hash},reader:${hash}`,
    AS_USER_SCOPES: 'reader=notes:read',
    RATE_LIMIT_AUTH_BURST: '1000',
    RATE_LIMIT_AUTH_PER_MINUTE: '6000',
    RATE_LIMIT_MCP_BURST: '1000',
    ...env
  });
  const logger = pino({ level: 'silent' });
  const audit = new AuditLog(logger, config.AUDIT_LOG_FILE, config.AUDIT_HMAC_KEY);
  const built = await createApp(config, logger, { audit, cimdAllowPrivateNetwork: true });
  fetchHandler = built.app.fetch;
  return {
    url,
    audit,
    stop: async () => {
      await built.close();
      await new Promise<void>((r) => server!.close(() => r()));
    }
  };
}

export function pkce() {
  const verifier = randomBytes(32).toString('base64url');
  const challenge = createHash('sha256').update(verifier).digest('base64url');
  return { verifier, challenge };
}

export const REDIRECT_URI = 'http://127.0.0.1:8976/callback';

export async function registerClient(url: string, extra: Record<string, unknown> = {}) {
  const res = await fetch(`${url}/oauth/register`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ client_name: 'Test Client', redirect_uris: [REDIRECT_URI], token_endpoint_auth_method: 'none', ...extra })
  });
  if (res.status !== 201) throw new Error(`register failed ${res.status}: ${await res.text()}`);
  return (await res.json()) as { client_id: string };
}

/** Drive the browser part of the flow: load consent page, submit credentials, return the redirect URL. */
export async function approveInBrowser(authorizeUrl: string, username = 'alice', password = PASSWORD, action = 'approve'): Promise<URL> {
  const page = await fetch(authorizeUrl, { redirect: 'manual' });
  if (page.status !== 200) {
    const loc = page.headers.get('location');
    if (loc) return new URL(loc);
    throw new Error(`authorize GET ${page.status}: ${await page.text()}`);
  }
  const html = await page.text();
  const requestId = /name="request_id" value="([^"]+)"/.exec(html)?.[1];
  if (!requestId) throw new Error('no request_id in consent page');
  const post = await fetch(new URL('/oauth/authorize', authorizeUrl), {
    method: 'POST',
    redirect: 'manual',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ request_id: requestId, username, password, action })
  });
  const loc = post.headers.get('location');
  if (!loc) throw new Error(`authorize POST ${post.status}: ${await post.text()}`);
  return new URL(loc);
}

export async function tokenRequest(url: string, params: Record<string, string>) {
  const res = await fetch(`${url}/oauth/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams(params)
  });
  return { status: res.status, body: (await res.json()) as Record<string, any> };
}

/** Full authorization-code + PKCE flow, returns the token response. */
export async function login(url: string, opts: { scope?: string; username?: string; clientId?: string } = {}) {
  const clientId = opts.clientId ?? (await registerClient(url)).client_id;
  const { verifier, challenge } = pkce();
  const authorize = new URL(`${url}/oauth/authorize`);
  authorize.search = new URLSearchParams({
    response_type: 'code',
    client_id: clientId,
    redirect_uri: REDIRECT_URI,
    code_challenge: challenge,
    code_challenge_method: 'S256',
    state: 'xyz',
    scope: opts.scope ?? 'notes:read notes:write',
    resource: `${url}/mcp`
  }).toString();
  const cb = await approveInBrowser(authorize.toString(), opts.username);
  const code = cb.searchParams.get('code');
  if (!code) throw new Error(`no code: ${cb}`);
  const tok = await tokenRequest(url, {
    grant_type: 'authorization_code',
    code,
    code_verifier: verifier,
    redirect_uri: REDIRECT_URI,
    client_id: clientId,
    resource: `${url}/mcp`
  });
  if (tok.status !== 200) throw new Error(`token failed: ${JSON.stringify(tok.body)}`);
  return { clientId, ...tok.body } as { clientId: string; access_token: string; refresh_token: string; scope: string; expires_in: number };
}

let rpcId = 0;
/** Minimal 2025-11-25 style JSON-RPC call over Streamable HTTP (stateless). */
export async function mcpCall(url: string, token: string | undefined, method: string, params: Record<string, unknown> = {}) {
  const headers: Record<string, string> = {
    'content-type': 'application/json',
    accept: 'application/json, text/event-stream',
    'mcp-protocol-version': '2025-11-25'
  };
  if (token) headers.authorization = `Bearer ${token}`;
  const res = await fetch(`${url}/mcp`, { method: 'POST', headers, body: JSON.stringify({ jsonrpc: '2.0', id: ++rpcId, method, params }) });
  const text = await res.text();
  let body: any;
  if ((res.headers.get('content-type') ?? '').includes('text/event-stream')) {
    const data = text.split('\n').filter((l) => l.startsWith('data:')).map((l) => l.slice(5).trim());
    body = data.length ? JSON.parse(data[data.length - 1]!) : undefined;
  } else {
    body = text ? JSON.parse(text) : undefined;
  }
  return { status: res.status, headers: res.headers, body };
}
