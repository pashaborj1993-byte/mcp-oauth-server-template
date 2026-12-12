import { Hono, type Context } from 'hono';
import type { AuditSink } from '../audit/audit.js';
import { ALL_SCOPES, SCOPES_SUPPORTED, isValidScopeToken } from '../auth/scopes.js';
import type { RateLimiter } from '../security/rateLimit.js';
import { rateLimitHeaders } from '../security/rateLimit.js';
import type { AuthStore, PendingAuthorization, RegisteredClient } from '../store/authStore.js';
import { ClientError, redirectUriMatches, type ClientRegistry } from './clients.js';
import { randomToken, safeEqual, sha256 } from './crypto.js';
import type { SigningKeys } from './keys.js';
import { consentPage, errorPage } from './pages.js';
import { sameResource, TokenError, type TokenService } from './tokens.js';
import type { UserDirectory } from './users.js';

export interface AuthorizationServerDeps {
  issuer: string;
  resource: string;
  keys: SigningKeys;
  store: AuthStore;
  clients: ClientRegistry;
  tokens: TokenService;
  users: UserDirectory;
  audit: AuditSink;
  loginLimiter: RateLimiter;
  authCodeTtl: number;
  enableDcr: boolean;
  enableCimd: boolean;
  clientIp: (c: Context) => string;
}

export const AS_PATHS = {
  authorize: '/oauth/authorize',
  token: '/oauth/token',
  register: '/oauth/register',
  revoke: '/oauth/revoke',
  jwks: '/oauth/jwks'
} as const;

/** RFC 8414 Authorization Server Metadata for the embedded AS. */
export function authorizationServerMetadata(d: Pick<AuthorizationServerDeps, 'issuer' | 'keys' | 'enableDcr' | 'enableCimd'>) {
  const base = d.issuer;
  return {
    issuer: base,
    authorization_endpoint: base + AS_PATHS.authorize,
    token_endpoint: base + AS_PATHS.token,
    revocation_endpoint: base + AS_PATHS.revoke,
    jwks_uri: base + AS_PATHS.jwks,
    ...(d.enableDcr ? { registration_endpoint: base + AS_PATHS.register } : {}),
    response_types_supported: ['code'],
    response_modes_supported: ['query'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    code_challenge_methods_supported: ['S256'],
    token_endpoint_auth_methods_supported: ['none', 'client_secret_basic', 'client_secret_post'],
    revocation_endpoint_auth_methods_supported: ['none', 'client_secret_basic', 'client_secret_post'],
    scopes_supported: ALL_SCOPES,
    authorization_response_iss_parameter_supported: true,
    client_id_metadata_document_supported: d.enableCimd,
    access_token_signing_alg_values_supported: [d.keys.alg]
  };
}

const NO_STORE = { 'Cache-Control': 'no-store', Pragma: 'no-cache' };

function htmlHeaders(redirectOrigin?: string) {
  const formAction = ["'self'", redirectOrigin].filter(Boolean).join(' ');
  return {
    ...NO_STORE,
    'Content-Type': 'text/html; charset=utf-8',
    'Content-Security-Policy': `default-src 'none'; style-src 'unsafe-inline'; img-src https: data:; form-action ${formAction}; frame-ancestors 'none'; base-uri 'none'`,
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer'
  };
}

function oauthError(c: Context, status: number, error: string, description: string, extra: Record<string, string> = {}) {
  return c.json({ error, error_description: description }, status as 400, { ...NO_STORE, ...extra });
}

export function createAuthorizationServer(d: AuthorizationServerDeps): Hono {
  const app = new Hono();
  const metadata = authorizationServerMetadata(d);

  app.get('/.well-known/oauth-authorization-server', (c) =>
    c.json(metadata, 200, { 'Access-Control-Allow-Origin': '*', 'Cache-Control': 'public, max-age=3600' })
  );
  app.get(AS_PATHS.jwks, (c) =>
    c.json(d.keys.jwks, 200, { 'Access-Control-Allow-Origin': '*', 'Cache-Control': 'public, max-age=300' })
  );

  // ---------------- authorization endpoint ----------------

  /** Validate an authorization request. Returns a Response for errors or the pending request. */
  async function validateAuthorizeRequest(c: Context, q: Record<string, string | undefined>): Promise<Response | { pending: PendingAuthorization; client: RegisteredClient }> {
    const clientId = q.client_id;
    if (!clientId) return c.html(errorPage('Missing client_id', 'The application did not identify itself.'), 400, htmlHeaders());

    let client: RegisteredClient;
    try {
      client = await d.clients.resolve(clientId);
    } catch (err) {
      const msg = err instanceof ClientError ? err.message : 'Client lookup failed';
      return c.html(errorPage('Unknown application', msg), 400, htmlHeaders());
    }

    // Until the redirect URI is validated we must never redirect (open redirector defence).
    const redirectUri = q.redirect_uri ?? (client.redirect_uris.length === 1 ? client.redirect_uris[0] : undefined);
    if (!redirectUri || !redirectUriMatches(client.redirect_uris, redirectUri)) {
      return c.html(errorPage('Invalid redirect URI', 'The redirect URI is not registered for this application.'), 400, htmlHeaders());
    }

    const redirectError = (error: string, description: string) => {
      const u = new URL(redirectUri);
      u.searchParams.set('error', error);
      u.searchParams.set('error_description', description);
      if (q.state) u.searchParams.set('state', q.state);
      u.searchParams.set('iss', d.issuer);
      return c.redirect(u.toString(), 302);
    };

    if (q.response_type !== 'code') return redirectError('unsupported_response_type', 'Only response_type=code is supported');
    if (!q.code_challenge) return redirectError('invalid_request', 'PKCE code_challenge is required');
    if ((q.code_challenge_method ?? 'plain') !== 'S256') return redirectError('invalid_request', 'code_challenge_method must be S256');
    if (!/^[A-Za-z0-9\-._~]{43,128}$/.test(q.code_challenge)) return redirectError('invalid_request', 'Malformed code_challenge');

    // RFC 8707: tokens are bound to this MCP server. Absent = this server (lenient for older clients).
    const resource = q.resource ?? d.resource;
    if (!sameResource(resource, d.resource)) return redirectError('invalid_target', 'This authorization server only issues tokens for ' + d.resource);

    const requested = (q.scope ?? '').split(/\s+/).filter(Boolean).filter((s) => s !== 'offline_access');
    if (requested.some((s) => !isValidScopeToken(s) || !ALL_SCOPES.includes(s))) {
      return redirectError('invalid_scope', 'Unknown scope requested');
    }
    const scopes = requested.length ? [...new Set(requested)] : SCOPES_SUPPORTED;

    const pending: PendingAuthorization = {
      id: randomToken(24),
      clientId: client.client_id,
      redirectUri,
      state: q.state,
      codeChallenge: q.code_challenge,
      scopes,
      resource: d.resource,
      expiresAt: Math.floor(Date.now() / 1000) + 600
    };
    return { pending, client };
  }

  app.get(AS_PATHS.authorize, async (c) => {
    const res = await validateAuthorizeRequest(c, c.req.query());
    if (res instanceof Response) return res;
    await d.store.savePending(res.pending);
    return c.html(consentPage({ client: res.client, pending: res.pending, action: AS_PATHS.authorize }), 200, htmlHeaders(redirectOrigin(res.pending.redirectUri)));
  });

  app.post(AS_PATHS.authorize, async (c) => {
    const form = await c.req.parseBody();
    const id = typeof form.request_id === 'string' ? form.request_id : '';
    const pending = await d.store.peekPending(id);
    if (!pending) return c.html(errorPage('Request expired', 'Please go back to the application and start the sign-in again.'), 400, htmlHeaders());
    const client = await d.clients.resolve(pending.clientId).catch(() => undefined);
    if (!client) return c.html(errorPage('Unknown application', 'The application is no longer registered.'), 400, htmlHeaders());
    const ip = d.clientIp(c);
    const finish = (params: Record<string, string>) => {
      const u = new URL(pending.redirectUri);
      for (const [k, v] of Object.entries(params)) u.searchParams.set(k, v);
      if (pending.state) u.searchParams.set('state', pending.state);
      u.searchParams.set('iss', d.issuer); // RFC 9207 mix-up defence
      return c.redirect(u.toString(), 302);
    };

    if (form.action === 'deny') {
      await d.store.takePending(id);
      d.audit.write({ type: 'oauth.authorize_denied', outcome: 'denied', clientId: client.client_id, ip });
      return finish({ error: 'access_denied', error_description: 'The user denied the request' });
    }

    const username = typeof form.username === 'string' ? form.username.trim().slice(0, 200) : '';
    const password = typeof form.password === 'string' ? form.password : '';
    // Brute-force protection: only failed attempts consume the per-username budget.
    const loginKey = `login:${username.toLowerCase()}`;
    const limit = d.loginLimiter.check(loginKey);
    if (!limit.allowed) {
      d.audit.write({ type: 'ratelimit.exceeded', outcome: 'denied', bucket: 'login', ip, username });
      return c.html(consentPage({ client, pending, action: AS_PATHS.authorize, error: 'Too many attempts. Try again later.' }), 429, { ...htmlHeaders(redirectOrigin(pending.redirectUri)), ...rateLimitHeaders(limit) });
    }

    const subject = await d.users.authenticate(username, password);
    if (!subject) {
      d.loginLimiter.consume(loginKey);
      d.audit.write({ type: 'oauth.login_failed', outcome: 'failure', clientId: client.client_id, ip, username });
      return c.html(consentPage({ client, pending, action: AS_PATHS.authorize, error: 'Wrong username or password.' }), 401, htmlHeaders(redirectOrigin(pending.redirectUri)));
    }

    // Only grant scopes the user is allowed to grant.
    const allowed = new Set(d.users.allowedScopes(subject));
    const granted = pending.scopes.filter((s) => allowed.has(s));
    if (granted.length === 0) {
      await d.store.takePending(id);
      d.audit.write({ type: 'oauth.authorize_denied', outcome: 'denied', clientId: client.client_id, subject, ip, reason: 'no_permitted_scopes' });
      return finish({ error: 'invalid_scope', error_description: 'You are not allowed to grant any of the requested scopes' });
    }

    if (!(await d.store.takePending(id))) {
      return c.html(errorPage('Request expired', 'Please start the sign-in again.'), 400, htmlHeaders());
    }
    const code = randomToken(32);
    await d.store.saveCode({
      codeHash: sha256(code),
      clientId: client.client_id,
      redirectUri: pending.redirectUri,
      codeChallenge: pending.codeChallenge,
      subject,
      scopes: granted,
      resource: pending.resource,
      expiresAt: Math.floor(Date.now() / 1000) + d.authCodeTtl,
      used: false
    });
    d.audit.write({ type: 'oauth.code_issued', outcome: 'success', clientId: client.client_id, subject, scopes: granted, ip });
    return finish({ code });
  });

  // ---------------- token endpoint ----------------

  async function authenticateClient(c: Context, form: Record<string, string>): Promise<RegisteredClient> {
    let clientId = form.client_id;
    let secret = form.client_secret;
    let method: 'none' | 'client_secret_basic' | 'client_secret_post' = secret ? 'client_secret_post' : 'none';
    const auth = c.req.header('authorization');
    if (auth?.toLowerCase().startsWith('basic ')) {
      const decoded = Buffer.from(auth.slice(6), 'base64').toString();
      const i = decoded.indexOf(':');
      if (i < 0) throw new TokenError('invalid_client', 'Malformed Basic credentials', 401);
      clientId = decodeURIComponent(decoded.slice(0, i));
      secret = decodeURIComponent(decoded.slice(i + 1));
      method = 'client_secret_basic';
    }
    if (!clientId) throw new TokenError('invalid_client', 'client_id is required', 401);
    let client: RegisteredClient;
    try {
      client = await d.clients.resolve(clientId);
    } catch {
      throw new TokenError('invalid_client', 'Unknown client', 401);
    }
    if (client.token_endpoint_auth_method === 'none') {
      if (method !== 'none') throw new TokenError('invalid_client', 'This client is public and must not send a secret', 401);
      return client;
    }
    if (!secret || !client.client_secret_hash || !safeEqual(sha256(secret), client.client_secret_hash)) {
      throw new TokenError('invalid_client', 'Client authentication failed', 401);
    }
    return client;
  }

  app.post(AS_PATHS.token, async (c) => {
    const form = (await c.req.parseBody()) as Record<string, string>;
    const ctx = { ip: d.clientIp(c) };
    try {
      const client = await authenticateClient(c, form);
      if (!client.grant_types.includes(form.grant_type ?? '')) {
        throw new TokenError('unsupported_grant_type', 'grant_type not allowed for this client');
      }
      let body;
      if (form.grant_type === 'authorization_code') body = await d.tokens.exchangeCode(client, form, ctx);
      else if (form.grant_type === 'refresh_token') body = await d.tokens.refresh(client, form, ctx);
      else throw new TokenError('unsupported_grant_type', 'Unsupported grant_type');
      return c.json(body, 200, NO_STORE);
    } catch (err) {
      if (err instanceof TokenError) {
        d.audit.write({ type: 'oauth.token_error', outcome: 'failure', error: err.code, reason: err.message, grant: form.grant_type, clientId: form.client_id, ...ctx });
        return oauthError(c, err.status, err.code, err.message, err.status === 401 ? { 'WWW-Authenticate': 'Basic realm="oauth"' } : {});
      }
      throw err;
    }
  });

  // ---------------- revocation (RFC 7009) ----------------

  app.post(AS_PATHS.revoke, async (c) => {
    const form = (await c.req.parseBody()) as Record<string, string>;
    try {
      const client = await authenticateClient(c, form);
      if (!form.token) return oauthError(c, 400, 'invalid_request', 'token is required');
      await d.tokens.revoke(client, form.token, form.token_type_hint, { ip: d.clientIp(c) });
      return c.body(null, 200, NO_STORE);
    } catch (err) {
      if (err instanceof TokenError) return oauthError(c, err.status, err.code, err.message);
      throw err;
    }
  });

  // ---------------- dynamic client registration (RFC 7591) ----------------

  if (d.enableDcr) {
    app.post(AS_PATHS.register, async (c) => {
      let body: unknown;
      try {
        body = await c.req.json();
      } catch {
        return oauthError(c, 400, 'invalid_client_metadata', 'Body must be JSON');
      }
      try {
        const reg = await d.clients.register(body);
        d.audit.write({ type: 'oauth.client_registered', outcome: 'success', clientId: String(reg.client_id), clientName: reg.client_name, redirectUris: reg.redirect_uris, ip: d.clientIp(c) });
        return c.json(reg, 201, NO_STORE);
      } catch (err) {
        if (err instanceof ClientError) return oauthError(c, 400, err.code, err.message);
        throw err;
      }
    });
  }

  return app;
}

function redirectOrigin(uri: string): string | undefined {
  try {
    const u = new URL(uri);
    return u.protocol === 'http:' || u.protocol === 'https:' ? u.origin : u.protocol;
  } catch {
    return undefined;
  }
}
