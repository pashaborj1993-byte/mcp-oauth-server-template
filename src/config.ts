import { z } from 'zod';

/**
 * All configuration comes from environment variables and is validated once at
 * startup. A misconfigured server refuses to start instead of failing open.
 */

const bool = z
  .enum(['true', 'false', '1', '0', 'yes', 'no'])
  .transform((v) => v === 'true' || v === '1' || v === 'yes');

const csv = z
  .string()
  .transform((v) =>
    v
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
  );

/** Durations like "30s", "15m", "12h", "30d" or a bare number of seconds. */
const duration = z.string().transform((v, ctx) => {
  const m = /^(\d+)\s*([smhd]?)$/.exec(v.trim());
  if (!m) {
    ctx.addIssue({ code: 'custom', message: `Invalid duration "${v}" (use e.g. 30s, 15m, 12h, 30d)` });
    return z.NEVER;
  }
  const n = Number(m[1]);
  const unit = m[2] || 's';
  const mult = { s: 1, m: 60, h: 3600, d: 86400 }[unit as 's' | 'm' | 'h' | 'd'];
  return n * mult;
});

const EnvSchema = z
  .object({
    NODE_ENV: z.enum(['development', 'production', 'test']).default('development'),
    HOST: z.string().default('0.0.0.0'),
    PORT: z.coerce.number().int().min(1).max(65535).default(3000),
    /** Public base URL clients use to reach this server, e.g. https://mcp.example.com */
    PUBLIC_URL: z.url().default('http://localhost:3000'),
    /** Path of the MCP endpoint. The canonical resource URI is PUBLIC_URL + MCP_PATH. */
    MCP_PATH: z.string().startsWith('/').default('/mcp'),
    SERVER_NAME: z.string().default('mcp-oauth-template'),
    SERVER_VERSION: z.string().default('1.0.0'),

    /** "embedded": this process is also the OAuth 2.1 authorization server.
     *  "external": tokens come from an external IdP (Auth0, Keycloak, Entra ID, Okta, ...). */
    AUTH_MODE: z.enum(['embedded', 'external']).default('embedded'),

    // ---- external mode ----
    AUTH_ISSUER: z.url().optional(),
    /** Optional. Discovered from the issuer's metadata when omitted. */
    AUTH_JWKS_URL: z.url().optional(),
    /** Expected `aud` claim. Defaults to the canonical resource URI (RFC 8707). */
    AUTH_AUDIENCE: z.string().optional(),
    AUTH_ALGORITHMS: csv.default(['RS256', 'ES256', 'PS256', 'EdDSA']),
    /** Name of the claim holding scopes. `scope` (space separated) and `scp` (array) are both understood. */
    AUTH_SCOPE_CLAIM: z.string().default('scope'),

    // ---- embedded authorization server ----
    /** Private signing key as a JWK (JSON string). Generate with `npm run gen:key`. */
    AS_SIGNING_KEY: z.string().optional(),
    /** Previous public keys (JSON array of JWKs) still published in JWKS during key rotation. */
    AS_PREVIOUS_PUBLIC_KEYS: z.string().optional(),
    /** Comma-separated `username:scrypt$...` entries. Generate hashes with `npm run hash:password`. */
    AS_USERS: csv.default([]),
    /** Scopes each user may grant: `alice=notes:read notes:write;bob=notes:read`. Default: all scopes. */
    AS_USER_SCOPES: z.string().optional(),
    ACCESS_TOKEN_TTL: duration.default(600),
    REFRESH_TOKEN_TTL: duration.default(30 * 86400),
    REFRESH_TOKEN_ABSOLUTE_TTL: duration.default(90 * 86400),
    /** Window in which a just-rotated refresh token may be replayed (e.g. a client retry after a
     *  dropped response) and receives the same successor tokens instead of a family revocation. */
    REFRESH_REUSE_GRACE: duration.default(60),
    AUTH_CODE_TTL: duration.default(60),
    /** Dynamic Client Registration (RFC 7591). Deprecated in MCP 2026-07-28 but many clients still use it. */
    AS_ENABLE_DCR: bool.default(true),
    /** OAuth Client ID Metadata Documents (preferred client registration in MCP 2026-07-28). */
    AS_ENABLE_CIMD: bool.default(true),
    /** Pre-registered clients as JSON: [{"client_id":"...","redirect_uris":["..."],"client_name":"..."}] */
    AS_STATIC_CLIENTS: z.string().optional(),
    /** Hostnames allowed in CIMD client_id URLs. Empty = any public HTTPS host. */
    AS_CIMD_ALLOWED_HOSTS: csv.default([]),

    // ---- HTTP hardening ----
    /** Hostnames accepted in the Host header (DNS-rebinding protection). Defaults to PUBLIC_URL's host. */
    ALLOWED_HOSTS: csv.optional(),
    /** Browser origins allowed to call the MCP endpoint. Non-browser clients send no Origin and are unaffected. */
    ALLOWED_ORIGINS: csv.default([]),
    /** Number of reverse proxies in front of this server whose X-Forwarded-For can be trusted. */
    TRUST_PROXY_HOPS: z.coerce.number().int().min(0).default(0),
    MAX_BODY_BYTES: z.coerce.number().int().positive().default(1_000_000),

    // ---- rate limiting (token bucket) ----
    RATE_LIMIT_ENABLED: bool.default(true),
    /** Authenticated MCP traffic, per user+client. */
    RATE_LIMIT_MCP_PER_MINUTE: z.coerce.number().int().positive().default(120),
    RATE_LIMIT_MCP_BURST: z.coerce.number().int().positive().default(30),
    /** OAuth endpoints and unauthenticated traffic, per client IP. */
    RATE_LIMIT_AUTH_PER_MINUTE: z.coerce.number().int().positive().default(30),
    RATE_LIMIT_AUTH_BURST: z.coerce.number().int().positive().default(10),

    // ---- logging ----
    LOG_LEVEL: z.enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent']).default('info'),
    /** Append-only JSONL audit log with a SHA-256 hash chain. Empty = audit events go to stdout only. */
    AUDIT_LOG_FILE: z.string().optional(),
    /** Optional HMAC key so the audit hash chain cannot be recomputed by someone who edits the file. */
    AUDIT_HMAC_KEY: z.string().optional()
  })
  .superRefine((env, ctx) => {
    if (env.AUTH_MODE === 'external' && !env.AUTH_ISSUER) {
      ctx.addIssue({ code: 'custom', path: ['AUTH_ISSUER'], message: 'AUTH_ISSUER is required when AUTH_MODE=external' });
    }
    if (env.NODE_ENV === 'production') {
      if (!env.PUBLIC_URL.startsWith('https://')) {
        ctx.addIssue({ code: 'custom', path: ['PUBLIC_URL'], message: 'PUBLIC_URL must be https in production' });
      }
      if (env.AUTH_MODE === 'embedded' && !env.AS_SIGNING_KEY) {
        ctx.addIssue({
          code: 'custom',
          path: ['AS_SIGNING_KEY'],
          message: 'AS_SIGNING_KEY is required in production (an ephemeral key would log everyone out on restart)'
        });
      }
      if (env.AUTH_MODE === 'embedded' && env.AS_USERS.length === 0) {
        ctx.addIssue({ code: 'custom', path: ['AS_USERS'], message: 'AS_USERS must define at least one user in production' });
      }
    }
    if (env.REFRESH_TOKEN_ABSOLUTE_TTL < env.REFRESH_TOKEN_TTL) {
      ctx.addIssue({
        code: 'custom',
        path: ['REFRESH_TOKEN_ABSOLUTE_TTL'],
        message: 'REFRESH_TOKEN_ABSOLUTE_TTL must be >= REFRESH_TOKEN_TTL'
      });
    }
  });

export type Env = z.infer<typeof EnvSchema>;

export interface Config extends Env {
  /** Canonical MCP server URI (RFC 8707 resource indicator), no trailing slash. */
  resourceUrl: URL;
  /** Issuer identifier of the authorization server we trust. */
  issuer: string;
  /** Expected token audience. */
  audience: string;
  allowedHosts: string[];
}

export function loadConfig(source: Record<string, string | undefined> = process.env): Config {
  // Treat empty strings as unset so `FOO=` in an .env file falls back to the default.
  const cleaned = Object.fromEntries(Object.entries(source).filter(([, v]) => v !== undefined && v !== ''));
  const parsed = EnvSchema.safeParse(cleaned);
  if (!parsed.success) {
    const details = parsed.error.issues.map((i) => `  - ${i.path.join('.') || '(root)'}: ${i.message}`).join('\n');
    throw new Error(`Invalid configuration:\n${details}`);
  }
  const env = parsed.data;
  const base = env.PUBLIC_URL.replace(/\/+$/, '');
  const resourceUrl = new URL(base + (env.MCP_PATH === '/' ? '' : env.MCP_PATH));
  const issuer = env.AUTH_MODE === 'embedded' ? base : env.AUTH_ISSUER!;
  return {
    ...env,
    resourceUrl,
    issuer,
    audience: env.AUTH_AUDIENCE ?? canonicalResource(resourceUrl),
    allowedHosts: env.ALLOWED_HOSTS ?? [new URL(base).hostname]
  };
}

/** Canonical string form of a resource URI: lowercase scheme/host, no fragment, no trailing slash. */
export function canonicalResource(url: URL | string): string {
  const u = new URL(url.toString());
  u.hash = '';
  let s = u.toString();
  if (s.endsWith('/') && u.pathname !== '/') s = s.slice(0, -1);
  if (u.pathname === '/' && !u.search) s = s.slice(0, -1);
  return s;
}
