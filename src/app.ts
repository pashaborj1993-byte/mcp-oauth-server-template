import { getConnInfo } from '@hono/node-server/conninfo';
import {
  bearerAuthChallengeResponse,
  createMcpHandler,
  getOAuthProtectedResourceMetadataUrl,
  hostHeaderValidationResponse,
  OAuthError,
  originValidationResponse,
  verifyBearerToken,
  type AuthInfo
} from '@modelcontextprotocol/server';
import { Hono, type Context } from 'hono';
import { bodyLimit } from 'hono/body-limit';
import type { Logger } from 'pino';
import { ClientRegistry } from './as/clients.js';
import { loadSigningKeys } from './as/keys.js';
import { createAuthorizationServer } from './as/routes.js';
import { TokenService } from './as/tokens.js';
import { StaticUserDirectory, type UserDirectory } from './as/users.js';
import { hashPassword, randomToken } from './as/crypto.js';
import { AuditLog, type AuditSink } from './audit/audit.js';
import { BASE_SCOPES, SCOPES_SUPPORTED } from './auth/scopes.js';
import { discoverAuthorizationServer, JwtAccessTokenVerifier, localKeys, remoteKeys } from './auth/verifier.js';
import { canonicalResource, type Config } from './config.js';
import { buildMcpServer } from './mcp/server.js';
import { NotesRepository } from './mcp/notes.js';
import { NoopLimiter, rateLimitHeaders, TokenBucketLimiter, type RateLimiter } from './security/rateLimit.js';
import { InMemoryAuthStore, type AuthStore } from './store/authStore.js';

export interface AppOverrides {
  store?: AuthStore;
  audit?: AuditSink;
  users?: UserDirectory;
  fetchImpl?: typeof fetch;
  /** Tests: allow CIMD documents on localhost. */
  cimdAllowPrivateNetwork?: boolean;
}

export interface BuiltApp {
  app: Hono;
  audit: AuditSink;
  close: () => Promise<void>;
}

export async function createApp(config: Config, logger: Logger, overrides: AppOverrides = {}): Promise<BuiltApp> {
  const audit = overrides.audit ?? new AuditLog(logger.child({ component: 'audit' }), config.AUDIT_LOG_FILE, config.AUDIT_HMAC_KEY);
  const resource = canonicalResource(config.resourceUrl);
  const resourceMetadataUrl = getOAuthProtectedResourceMetadataUrl(config.resourceUrl);
  const app = new Hono();

  // ---------- client IP (only trust X-Forwarded-For from configured proxies) ----------
  const clientIp = (c: Context): string => {
    if (config.TRUST_PROXY_HOPS > 0) {
      const xff = c.req.header('x-forwarded-for');
      if (xff) {
        const hops = xff.split(',').map((s) => s.trim()).filter(Boolean);
        const ip = hops[Math.max(0, hops.length - config.TRUST_PROXY_HOPS)];
        if (ip) return ip;
      }
    }
    try {
      return getConnInfo(c).remote.address ?? 'unknown';
    } catch {
      return 'unknown';
    }
  };

  // ---------- rate limiters ----------
  const mcpLimiter: RateLimiter = config.RATE_LIMIT_ENABLED
    ? new TokenBucketLimiter(config.RATE_LIMIT_MCP_PER_MINUTE, config.RATE_LIMIT_MCP_BURST)
    : new NoopLimiter();
  const ipLimiter: RateLimiter = config.RATE_LIMIT_ENABLED
    ? new TokenBucketLimiter(config.RATE_LIMIT_AUTH_PER_MINUTE, config.RATE_LIMIT_AUTH_BURST)
    : new NoopLimiter();
  const loginLimiter: RateLimiter = config.RATE_LIMIT_ENABLED ? new TokenBucketLimiter(10, 5) : new NoopLimiter();

  const tooMany = (c: Context, bucket: string, d: ReturnType<RateLimiter['consume']>, extra: Record<string, unknown> = {}) => {
    audit.write({ type: 'ratelimit.exceeded', outcome: 'denied', bucket, ip: clientIp(c), path: c.req.path, ...extra });
    return c.json({ error: 'rate_limited', error_description: `Too many requests. Retry in ${d.retryAfter}s.` }, 429, rateLimitHeaders(d));
  };

  // ---------- baseline middleware ----------
  app.use('*', async (c, next) => {
    const requestId = c.req.header('x-request-id')?.slice(0, 100) || randomToken(9);
    c.set('requestId' as never, requestId as never);
    const started = Date.now();
    await next();
    c.header('X-Request-Id', requestId);
    c.header('X-Content-Type-Options', 'nosniff');
    c.header('Referrer-Policy', 'no-referrer');
    if (config.PUBLIC_URL.startsWith('https://')) c.header('Strict-Transport-Security', 'max-age=63072000; includeSubDomains');
    logger.debug({ requestId, method: c.req.method, path: c.req.path, status: c.res.status, ms: Date.now() - started }, 'request');
  });

  // DNS-rebinding protection: only answer for our own hostnames.
  app.use('*', async (c, next) => {
    if (c.req.path === '/healthz') return next();
    const rejected = hostHeaderValidationResponse(c.req.raw, config.allowedHosts);
    if (rejected) {
      audit.write({ type: 'http.request_rejected', outcome: 'denied', reason: 'host_not_allowed', host: c.req.header('host'), ip: clientIp(c) });
      return rejected;
    }
    return next();
  });

  app.use(
    '*',
    bodyLimit({
      maxSize: config.MAX_BODY_BYTES,
      onError: (c) => c.json({ error: 'payload_too_large' }, 413)
    })
  );

  // ---------- health ----------
  app.get('/healthz', (c) => c.json({ status: 'ok' }));
  app.get('/readyz', (c) => c.json({ status: 'ready' }));

  // ---------- token verification ----------
  let verifier: JwtAccessTokenVerifier;
  let authorizationServers: string[];

  if (config.AUTH_MODE === 'embedded') {
    const keys = await loadSigningKeys(config.AS_SIGNING_KEY, config.AS_PREVIOUS_PUBLIC_KEYS);
    if (keys.ephemeral) logger.warn('No AS_SIGNING_KEY set: using an ephemeral key. All tokens become invalid on restart. Run `npm run gen:key`.');
    const store = overrides.store ?? new InMemoryAuthStore();
    let users = overrides.users;
    if (!users) {
      const dir = new StaticUserDirectory(config.AS_USERS, config.AS_USER_SCOPES);
      if (dir.size === 0 && config.NODE_ENV !== 'production') {
        const pw = randomToken(12);
        users = new StaticUserDirectory([`dev:${await hashPassword(pw)}`]);
        logger.warn({ username: 'dev', devPassword: pw }, 'No AS_USERS configured: created a temporary development user (never in production)');
      } else users = dir;
    }
    const clients = new ClientRegistry({
      store,
      enableDcr: config.AS_ENABLE_DCR,
      enableCimd: config.AS_ENABLE_CIMD,
      cimdAllowedHosts: config.AS_CIMD_ALLOWED_HOSTS,
      staticClients: config.AS_STATIC_CLIENTS,
      cimdAllowPrivateNetwork: overrides.cimdAllowPrivateNetwork,
      fetchImpl: overrides.fetchImpl
    });
    await clients.init();
    const tokens = new TokenService({
      issuer: config.issuer,
      keys,
      store,
      audit,
      accessTokenTtl: config.ACCESS_TOKEN_TTL,
      refreshTokenTtl: config.REFRESH_TOKEN_TTL,
      refreshTokenAbsoluteTtl: config.REFRESH_TOKEN_ABSOLUTE_TTL,
      refreshReuseGrace: config.REFRESH_REUSE_GRACE
    });
    verifier = new JwtAccessTokenVerifier({
      issuer: config.issuer,
      audience: config.audience,
      algorithms: [keys.alg],
      keys: localKeys(keys.jwks),
      requireAtJwtType: true,
      clockTolerance: 5,
      isRevoked: (p) => tokens.isAccessTokenRevoked(p)
    });
    authorizationServers = [config.issuer];

    // Per-IP limit on every OAuth endpoint (registration and token are the usual abuse targets).
    app.use('/oauth/*', async (c, next) => {
      if (c.req.method === 'GET' && c.req.path.endsWith('/jwks')) return next();
      const d = ipLimiter.consume(`ip:${clientIp(c)}`);
      if (!d.allowed) return tooMany(c, 'oauth_ip', d);
      return next();
    });
    app.route(
      '/',
      createAuthorizationServer({
        issuer: config.issuer,
        resource,
        keys,
        store,
        clients,
        tokens,
        users,
        audit,
        loginLimiter,
        authCodeTtl: config.AUTH_CODE_TTL,
        enableDcr: config.AS_ENABLE_DCR,
        enableCimd: config.AS_ENABLE_CIMD,
        clientIp
      })
    );
  } else {
    let jwksUrl = config.AUTH_JWKS_URL;
    if (!jwksUrl) {
      const meta = await discoverAuthorizationServer(config.issuer, overrides.fetchImpl);
      if (!meta.jwks_uri) throw new Error(`Authorization server ${config.issuer} publishes no jwks_uri; set AUTH_JWKS_URL`);
      jwksUrl = meta.jwks_uri;
    }
    verifier = new JwtAccessTokenVerifier({
      issuer: config.issuer,
      audience: config.audience,
      algorithms: config.AUTH_ALGORITHMS,
      keys: remoteKeys(jwksUrl),
      scopeClaim: config.AUTH_SCOPE_CLAIM
    });
    authorizationServers = [config.issuer];
  }

  // ---------- RFC 9728 Protected Resource Metadata ----------
  const prm = {
    resource,
    authorization_servers: authorizationServers,
    scopes_supported: SCOPES_SUPPORTED,
    bearer_methods_supported: ['header'],
    resource_name: config.SERVER_NAME,
    resource_documentation: config.PUBLIC_URL.replace(/\/+$/, '') + '/'
  };
  const prmPath = new URL(resourceMetadataUrl).pathname;
  for (const path of new Set([prmPath, '/.well-known/oauth-protected-resource'])) {
    app.get(path, (c) => c.json(prm, 200, { 'Access-Control-Allow-Origin': '*', 'Cache-Control': 'public, max-age=3600' }));
  }

  // ---------- MCP endpoint ----------
  const notes = new NotesRepository();
  const handler = createMcpHandler(({ authInfo }) => buildMcpServer({ name: config.SERVER_NAME, version: config.SERVER_VERSION, audit, notes }, authInfo), {
    onerror: (err) => logger.warn({ err: err.message }, 'mcp handler error')
  });
  const allowedOrigins = config.ALLOWED_ORIGINS.map((o) => {
    try {
      return new URL(o).hostname;
    } catch {
      return o;
    }
  });

  app.all(config.MCP_PATH, async (c) => {
    const ip = clientIp(c);

    // Browsers send Origin; reject cross-site requests unless explicitly allowed (CSRF / DNS rebinding).
    if (c.req.header('origin')) {
      const bad = originValidationResponse(c.req.raw, [...config.allowedHosts, ...allowedOrigins]);
      if (bad) {
        audit.write({ type: 'http.request_rejected', outcome: 'denied', reason: 'origin_not_allowed', origin: c.req.header('origin'), ip });
        return bad;
      }
    }

    let authInfo: AuthInfo;
    try {
      authInfo = await verifyBearerToken(c.req.header('authorization'), {
        verifier,
        requiredScopes: BASE_SCOPES,
        resourceMetadataUrl,
        expectedResource: new URL(resource)
      });
    } catch (err) {
      // Unauthenticated traffic is limited per IP so token guessing is slow.
      const d = ipLimiter.consume(`ip:${ip}`);
      if (!d.allowed) return tooMany(c, 'mcp_unauthenticated', d);
      const insufficient = err instanceof OAuthError && err.code === 'insufficient_scope';
      const hadToken = !!c.req.header('authorization');
      if (hadToken) {
        audit.write({
          type: insufficient ? 'auth.insufficient_scope' : 'auth.token_rejected',
          outcome: 'denied',
          reason: err instanceof Error ? err.message : 'unknown',
          ip
        });
      }
      return bearerAuthChallengeResponse(err, { requiredScopes: BASE_SCOPES, resourceMetadataUrl });
    }

    const subject = String(authInfo.extra?.sub ?? 'unknown');
    const d = mcpLimiter.consume(`mcp:${subject}:${authInfo.clientId}`);
    if (!d.allowed) return tooMany(c, 'mcp_user', d, { subject, clientId: authInfo.clientId });

    const res = await handler.fetch(c.req.raw, { authInfo });
    if (res.status === 403) {
      audit.write({ type: 'auth.insufficient_scope', outcome: 'denied', subject, clientId: authInfo.clientId, ip, challenge: res.headers.get('www-authenticate') });
    }
    for (const [k, v] of Object.entries(rateLimitHeaders(d))) res.headers.set(k, v);
    return res;
  });

  app.get('/', (c) =>
    c.json({
      name: config.SERVER_NAME,
      version: config.SERVER_VERSION,
      mcp_endpoint: resource,
      protected_resource_metadata: resourceMetadataUrl,
      authorization_servers: authorizationServers
    })
  );

  app.notFound((c) => c.json({ error: 'not_found' }, 404));
  app.onError((err, c) => {
    logger.error({ err, requestId: c.get('requestId' as never) }, 'unhandled error');
    return c.json({ error: 'server_error' }, 500);
  });

  return { app, audit, close: () => handler.close() };
}
