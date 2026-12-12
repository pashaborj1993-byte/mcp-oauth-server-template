import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import { z } from 'zod';
import type { AuthStore, RegisteredClient } from '../store/authStore.js';
import { randomToken, sha256 } from './crypto.js';

/**
 * Client identification for the embedded authorization server, in the order
 * of preference of the MCP 2026-07-28 spec:
 *
 *  1. Client ID Metadata Documents: the client_id is an HTTPS URL that serves
 *     the client's metadata. No registration round-trip and the client's
 *     identity is its domain.
 *  2. Pre-registered (static) clients from configuration.
 *  3. Dynamic Client Registration (RFC 7591), deprecated but still used.
 */

export class ClientError extends Error {
  constructor(
    public readonly code: 'invalid_client' | 'invalid_client_metadata' | 'invalid_redirect_uri' | 'invalid_request',
    message: string
  ) {
    super(message);
  }
}

/** RFC 8252 loopback hosts. */
const LOOPBACK = new Set(['127.0.0.1', '[::1]', 'localhost']);

export function isAcceptableRedirectUri(uri: string): boolean {
  let u: URL;
  try {
    u = new URL(uri);
  } catch {
    return false;
  }
  if (u.hash) return false;
  if (u.protocol === 'https:') return true;
  if (u.protocol === 'http:') return LOOPBACK.has(u.hostname);
  // Private-use URI schemes for native apps must be reverse-domain (contain a dot), RFC 8252 7.1.
  return /^[a-z][a-z0-9+.-]*\.[a-z0-9+.-]+:$/i.test(u.protocol);
}

/**
 * Exact string match, except loopback redirect URIs where any port is accepted
 * (RFC 8252 7.3 / OAuth 2.1), because native apps bind an ephemeral port.
 */
export function redirectUriMatches(registered: string[], requested: string): boolean {
  if (registered.includes(requested)) return true;
  let req: URL;
  try {
    req = new URL(requested);
  } catch {
    return false;
  }
  if (req.protocol !== 'http:' || !LOOPBACK.has(req.hostname)) return false;
  return registered.some((r) => {
    try {
      const reg = new URL(r);
      return (
        reg.protocol === 'http:' &&
        reg.hostname === req.hostname &&
        reg.pathname === req.pathname &&
        reg.search === req.search
      );
    } catch {
      return false;
    }
  });
}

const ClientMetadataSchema = z.object({
  redirect_uris: z.array(z.string()).min(1).max(10),
  client_name: z.string().max(100).optional(),
  client_uri: z.url().optional(),
  logo_uri: z.url().optional(),
  grant_types: z.array(z.string()).optional(),
  response_types: z.array(z.string()).optional(),
  token_endpoint_auth_method: z.enum(['none', 'client_secret_basic', 'client_secret_post']).optional(),
  scope: z.string().max(1000).optional()
});

function normalizeMetadata(raw: unknown): z.infer<typeof ClientMetadataSchema> {
  const parsed = ClientMetadataSchema.safeParse(raw);
  if (!parsed.success) {
    throw new ClientError('invalid_client_metadata', parsed.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; '));
  }
  const m = parsed.data;
  for (const uri of m.redirect_uris) {
    if (!isAcceptableRedirectUri(uri)) throw new ClientError('invalid_redirect_uri', `Redirect URI not allowed: ${uri}`);
  }
  const grants = m.grant_types ?? ['authorization_code', 'refresh_token'];
  if (grants.some((g) => !['authorization_code', 'refresh_token'].includes(g))) {
    throw new ClientError('invalid_client_metadata', 'Only authorization_code and refresh_token grants are supported');
  }
  if ((m.response_types ?? ['code']).some((r) => r !== 'code')) {
    throw new ClientError('invalid_client_metadata', 'Only response_type "code" is supported');
  }
  return { ...m, grant_types: grants, response_types: ['code'] };
}

export interface ClientRegistryOptions {
  store: AuthStore;
  enableDcr: boolean;
  enableCimd: boolean;
  cimdAllowedHosts: string[];
  staticClients?: string;
  /** Allow non-public addresses for CIMD fetches (tests only). */
  cimdAllowPrivateNetwork?: boolean;
  fetchImpl?: typeof fetch;
}

interface CachedCimd {
  client: RegisteredClient;
  expires: number;
}

export class ClientRegistry {
  private readonly cimdCache = new Map<string, CachedCimd>();
  private readonly fetchImpl: typeof fetch;

  constructor(private readonly opts: ClientRegistryOptions) {
    this.fetchImpl = opts.fetchImpl ?? fetch;
  }

  async init(): Promise<void> {
    if (!this.opts.staticClients) return;
    const list = JSON.parse(this.opts.staticClients) as unknown[];
    for (const raw of list) {
      const obj = raw as Record<string, unknown>;
      if (typeof obj.client_id !== 'string') throw new Error('AS_STATIC_CLIENTS entries need a client_id');
      const m = normalizeMetadata(obj);
      const secret = typeof obj.client_secret === 'string' ? obj.client_secret : undefined;
      await this.opts.store.saveClient({
        client_id: obj.client_id,
        client_name: m.client_name,
        client_uri: m.client_uri,
        logo_uri: m.logo_uri,
        redirect_uris: m.redirect_uris,
        grant_types: m.grant_types!,
        response_types: m.response_types!,
        token_endpoint_auth_method: m.token_endpoint_auth_method ?? (secret ? 'client_secret_basic' : 'none'),
        client_secret_hash: secret ? sha256(secret) : undefined,
        scope: m.scope,
        registration: 'static'
      });
    }
  }

  isCimdClientId(clientId: string): boolean {
    if (!this.opts.enableCimd) return false;
    try {
      const u = new URL(clientId);
      return u.protocol === 'https:' && u.pathname.length > 1;
    } catch {
      return false;
    }
  }

  async resolve(clientId: string): Promise<RegisteredClient> {
    if (this.isCimdClientId(clientId)) return this.resolveCimd(clientId);
    const c = await this.opts.store.getClient(clientId);
    if (!c) throw new ClientError('invalid_client', 'Unknown client_id');
    return c;
  }

  /** RFC 7591 Dynamic Client Registration. Returns the registration response body. */
  async register(raw: unknown): Promise<Record<string, unknown>> {
    if (!this.opts.enableDcr) throw new ClientError('invalid_request', 'Dynamic client registration is disabled');
    const m = normalizeMetadata(raw);
    const method = m.token_endpoint_auth_method ?? 'none';
    const clientId = `dyn_${randomToken(16)}`;
    const secret = method === 'none' ? undefined : randomToken(32);
    const now = Math.floor(Date.now() / 1000);
    const client: RegisteredClient = {
      client_id: clientId,
      client_name: m.client_name,
      client_uri: m.client_uri,
      logo_uri: m.logo_uri,
      redirect_uris: m.redirect_uris,
      grant_types: m.grant_types!,
      response_types: m.response_types!,
      token_endpoint_auth_method: method,
      client_secret_hash: secret ? sha256(secret) : undefined,
      client_id_issued_at: now,
      scope: m.scope,
      registration: 'dynamic'
    };
    await this.opts.store.saveClient(client);
    const { client_secret_hash, registration, ...publicFields } = client;
    void client_secret_hash; void registration;
    return { ...publicFields, ...(secret ? { client_secret: secret, client_secret_expires_at: 0 } : {}) };
  }

  private async resolveCimd(clientId: string): Promise<RegisteredClient> {
    const cached = this.cimdCache.get(clientId);
    if (cached && cached.expires > Date.now()) return cached.client;

    const url = new URL(clientId);
    if (this.opts.cimdAllowedHosts.length && !this.opts.cimdAllowedHosts.includes(url.hostname)) {
      throw new ClientError('invalid_client', `Client metadata host ${url.hostname} is not allowed`);
    }
    if (!this.opts.cimdAllowPrivateNetwork) await assertPublicHost(url.hostname);

    let res: Response;
    try {
      res = await this.fetchImpl(url, {
        headers: { accept: 'application/json' },
        redirect: 'error', // never follow redirects to another (possibly internal) host
        signal: AbortSignal.timeout(5000)
      });
    } catch (err) {
      throw new ClientError('invalid_client', `Could not fetch client metadata document: ${(err as Error).message}`);
    }
    if (!res.ok) throw new ClientError('invalid_client', `Client metadata document returned HTTP ${res.status}`);
    const text = await readLimited(res, 32 * 1024);
    let doc: Record<string, unknown>;
    try {
      doc = JSON.parse(text) as Record<string, unknown>;
    } catch {
      throw new ClientError('invalid_client', 'Client metadata document is not valid JSON');
    }
    if (doc.client_id !== clientId) {
      throw new ClientError('invalid_client', 'client_id in metadata document does not match its URL');
    }
    if ('client_secret' in doc || 'client_secret_expires_at' in doc) {
      throw new ClientError('invalid_client', 'Client metadata documents must not contain a client secret');
    }
    const m = normalizeMetadata(doc);
    if ((m.token_endpoint_auth_method ?? 'none') !== 'none') {
      throw new ClientError('invalid_client', 'Only public clients (token_endpoint_auth_method "none") are supported via metadata documents');
    }
    const client: RegisteredClient = {
      client_id: clientId,
      client_name: m.client_name,
      client_uri: m.client_uri,
      logo_uri: m.logo_uri,
      redirect_uris: m.redirect_uris,
      grant_types: m.grant_types!,
      response_types: m.response_types!,
      token_endpoint_auth_method: 'none',
      scope: m.scope,
      registration: 'metadata_document'
    };
    this.cimdCache.set(clientId, { client, expires: Date.now() + cacheTtlMs(res.headers.get('cache-control')) });
    if (this.cimdCache.size > 1000) this.cimdCache.delete(this.cimdCache.keys().next().value!);
    return client;
  }
}

function cacheTtlMs(cacheControl: string | null): number {
  const m = /max-age=(\d+)/.exec(cacheControl ?? '');
  const secs = m ? Number(m[1]) : 3600;
  return Math.min(Math.max(secs, 300), 86400) * 1000;
}

async function readLimited(res: Response, max: number): Promise<string> {
  const reader = res.body?.getReader();
  if (!reader) return '';
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > max) {
      await reader.cancel();
      throw new ClientError('invalid_client', 'Client metadata document too large');
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString('utf8');
}

/** SSRF guard: refuse hosts that resolve to loopback, private, link-local or otherwise non-public ranges. */
export async function assertPublicHost(hostname: string): Promise<void> {
  const host = hostname.replace(/^\[|\]$/g, '');
  const addrs = isIP(host) ? [{ address: host }] : await lookup(host, { all: true, verbatim: true }).catch(() => []);
  if (addrs.length === 0) throw new ClientError('invalid_client', `Cannot resolve ${hostname}`);
  for (const { address } of addrs) {
    if (isPrivateAddress(address)) throw new ClientError('invalid_client', `Client metadata host ${hostname} resolves to a non-public address`);
  }
}

export function isPrivateAddress(ip: string): boolean {
  if (isIP(ip) === 4) {
    const [a, b] = ip.split('.').map(Number) as [number, number];
    return (
      a === 0 || a === 10 || a === 127 || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 198 && (b === 18 || b === 19)) || a >= 224
    );
  }
  const v6 = ip.toLowerCase();
  if (v6 === '::' || v6 === '::1') return true;
  if (v6.startsWith('::ffff:')) return isPrivateAddress(v6.slice(7));
  return /^(fc|fd|fe8|fe9|fea|feb|ff)/.test(v6);
}
