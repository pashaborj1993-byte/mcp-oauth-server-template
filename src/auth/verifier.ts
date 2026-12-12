import {
  createLocalJWKSet,
  createRemoteJWKSet,
  errors as joseErrors,
  jwtVerify,
  type JSONWebKeySet,
  type JWTPayload,
  type JWTVerifyGetKey
} from 'jose';
import { OAuthError, OAuthErrorCode, type AuthInfo, type OAuthTokenVerifier } from '@modelcontextprotocol/server';
import { expandScopes, parseScopeString } from './scopes.js';

export interface JwtVerifierOptions {
  issuer: string;
  /** Expected audience: the canonical resource URI of this MCP server. */
  audience: string;
  algorithms: string[];
  keys: JWTVerifyGetKey;
  scopeClaim?: string;
  /** Require the RFC 9068 `at+jwt` type header (true for the embedded AS). */
  requireAtJwtType?: boolean;
  /** Clock skew tolerance in seconds. */
  clockTolerance?: number;
  /** Optional hook to reject revoked tokens (by `jti`, session id, ...). */
  isRevoked?: (payload: JWTPayload) => boolean | Promise<boolean>;
}

/**
 * Validates JWT access tokens as an OAuth 2.1 resource server:
 * signature (against an algorithm allowlist), issuer, audience (RFC 8707 /
 * MCP "token audience binding"), expiry, not-before, and optional revocation.
 *
 * The returned AuthInfo carries the *expanded* scope set (see scopes.ts) so
 * hierarchy-aware checks are simple membership tests downstream.
 */
export class JwtAccessTokenVerifier implements OAuthTokenVerifier {
  private readonly audiences: string[];

  constructor(private readonly opts: JwtVerifierOptions) {
    // Accept the canonical form with and without a trailing slash; the spec
    // says implementations SHOULD be robust to that difference.
    const a = opts.audience.replace(/\/+$/, '');
    this.audiences = [a, a + '/'];
  }

  async verifyAccessToken(token: string): Promise<AuthInfo> {
    let payload: JWTPayload;
    let typ: string | undefined;
    try {
      const res = await jwtVerify(token, this.opts.keys, {
        issuer: this.opts.issuer,
        audience: this.audiences,
        algorithms: this.opts.algorithms,
        clockTolerance: this.opts.clockTolerance ?? 30,
        requiredClaims: ['exp', 'sub']
      });
      payload = res.payload;
      typ = res.protectedHeader.typ;
    } catch (err) {
      throw new OAuthError(OAuthErrorCode.InvalidToken, describeJoseError(err));
    }

    if (this.opts.requireAtJwtType && typ?.toLowerCase() !== 'at+jwt' && typ?.toLowerCase() !== 'application/at+jwt') {
      throw new OAuthError(OAuthErrorCode.InvalidToken, 'Token is not an access token (typ must be at+jwt)');
    }
    if (this.opts.isRevoked && (await this.opts.isRevoked(payload))) {
      throw new OAuthError(OAuthErrorCode.InvalidToken, 'Token has been revoked');
    }

    const claim = this.opts.scopeClaim ?? 'scope';
    const granted = parseScopeString(payload[claim] ?? payload.scope ?? payload.scp);
    const clientId = str(payload.client_id) ?? str(payload.azp) ?? str(payload.cid) ?? 'unknown';

    return {
      token,
      clientId,
      scopes: expandScopes(granted),
      expiresAt: payload.exp,
      resource: new URL(this.audiences[0]!),
      extra: {
        sub: payload.sub,
        jti: payload.jti,
        grantedScopes: granted
      }
    };
  }
}

function str(v: unknown): string | undefined {
  return typeof v === 'string' && v.length > 0 ? v : undefined;
}

function describeJoseError(err: unknown): string {
  if (err instanceof joseErrors.JWTExpired) return 'Token expired';
  if (err instanceof joseErrors.JWTClaimValidationFailed) {
    if (err.claim === 'aud') return 'Token was not issued for this resource (audience mismatch)';
    if (err.claim === 'iss') return 'Token issuer is not trusted';
    return `Invalid token claim: ${err.claim}`;
  }
  if (err instanceof joseErrors.JWSSignatureVerificationFailed) return 'Invalid token signature';
  if (err instanceof joseErrors.JOSEAlgNotAllowed) return 'Token signing algorithm not allowed';
  if (err instanceof joseErrors.JWKSNoMatchingKey) return 'No matching signing key';
  if (err instanceof joseErrors.JWSInvalid || err instanceof joseErrors.JWTInvalid) return 'Malformed token';
  return 'Invalid token';
}

/** JWKS from a JSON document held in memory (embedded authorization server). */
export function localKeys(jwks: JSONWebKeySet): JWTVerifyGetKey {
  return createLocalJWKSet(jwks);
}

/**
 * JWKS fetched from the external IdP. jose caches keys, refetches on an unknown
 * `kid` (so IdP key rotation does not cause an outage) with a cooldown so a
 * flood of bogus `kid`s cannot hammer the IdP.
 */
export function remoteKeys(jwksUrl: string): JWTVerifyGetKey {
  return createRemoteJWKSet(new URL(jwksUrl), {
    cooldownDuration: 30_000,
    cacheMaxAge: 10 * 60_000,
    timeoutDuration: 5_000
  });
}

/**
 * Discover authorization server metadata using the order mandated by the MCP
 * spec (RFC 8414 path insertion, then OIDC path insertion, then OIDC
 * appending) and validate that `issuer` matches exactly (mix-up defence).
 */
export async function discoverAuthorizationServer(
  issuer: string,
  fetchImpl: typeof fetch = fetch
): Promise<Record<string, unknown> & { issuer: string; jwks_uri?: string }> {
  const u = new URL(issuer);
  const path = u.pathname.replace(/\/+$/, '');
  const origin = u.origin;
  const candidates = path
    ? [
        `${origin}/.well-known/oauth-authorization-server${path}`,
        `${origin}/.well-known/openid-configuration${path}`,
        `${origin}${path}/.well-known/openid-configuration`
      ]
    : [`${origin}/.well-known/oauth-authorization-server`, `${origin}/.well-known/openid-configuration`];

  const errors: string[] = [];
  for (const url of candidates) {
    try {
      const res = await fetchImpl(url, { headers: { accept: 'application/json' }, signal: AbortSignal.timeout(5000) });
      if (!res.ok) {
        errors.push(`${url}: HTTP ${res.status}`);
        continue;
      }
      const meta = (await res.json()) as Record<string, unknown>;
      if (meta.issuer !== issuer) {
        throw new Error(`issuer mismatch at ${url}: expected "${issuer}", got "${String(meta.issuer)}"`);
      }
      return meta as Record<string, unknown> & { issuer: string; jwks_uri?: string };
    } catch (err) {
      if (err instanceof Error && err.message.startsWith('issuer mismatch')) throw err;
      errors.push(`${url}: ${(err as Error).message}`);
    }
  }
  throw new Error(`Could not discover authorization server metadata for ${issuer}:\n  ${errors.join('\n  ')}`);
}
