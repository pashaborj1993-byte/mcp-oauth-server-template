import { SignJWT } from 'jose';
import type { AuditSink } from '../audit/audit.js';
import { fingerprint } from '../audit/audit.js';
import type { AuthStore, RefreshTokenRecord, RegisteredClient } from '../store/authStore.js';
import { randomToken, sha256, verifyPkceS256 } from './crypto.js';
import type { SigningKeys } from './keys.js';

export class TokenError extends Error {
  constructor(
    public readonly code: 'invalid_grant' | 'invalid_request' | 'invalid_scope' | 'invalid_client' | 'unsupported_grant_type' | 'invalid_target',
    message: string,
    public readonly status = 400
  ) {
    super(message);
  }
}

export interface TokenServiceOptions {
  issuer: string;
  keys: SigningKeys;
  store: AuthStore;
  audit: AuditSink;
  accessTokenTtl: number;
  refreshTokenTtl: number;
  refreshTokenAbsoluteTtl: number;
  refreshReuseGrace: number;
  /** Maximum replays of one rotated refresh token inside the grace window. */
  maxGraceReplays?: number;
  now?: () => number;
}

export interface TokenResponse {
  access_token: string;
  token_type: 'Bearer';
  expires_in: number;
  refresh_token: string;
  scope: string;
}

interface Context {
  ip?: string;
  requestId?: string;
}

/**
 * Issues, refreshes and revokes tokens.
 *
 * Refresh tokens are opaque, single-use and rotated on every refresh
 * (OAuth 2.1 §4.3.1 for public clients). Each login starts a token *family*
 * with an absolute lifetime. Reliability rules, because "the connector keeps
 * logging me out" is the top complaint about remote MCP servers:
 *
 *  - Sliding expiry: every refresh extends the session up to the family's
 *    absolute lifetime, so active users are never logged out early.
 *  - Grace window: if a client presents a refresh token that was rotated less
 *    than REFRESH_REUSE_GRACE seconds ago (the response was lost, or two
 *    requests raced), it gets a fresh, valid token pair instead of being
 *    logged out. Limited to a few replays per token.
 *  - Outside the window, reuse of a rotated token is treated as theft: the
 *    whole family is revoked, including access tokens minted from it.
 *  - Errors are precise (`invalid_grant` only when the grant is really dead)
 *    so clients know when to re-authenticate and when to retry.
 */
export class TokenService {
  private readonly now: () => number;
  private readonly maxGraceReplays: number;

  constructor(private readonly o: TokenServiceOptions) {
    this.now = o.now ?? (() => Math.floor(Date.now() / 1000));
    this.maxGraceReplays = o.maxGraceReplays ?? 3;
  }

  async exchangeCode(
    client: RegisteredClient,
    params: { code?: string; redirect_uri?: string; code_verifier?: string; resource?: string },
    ctx: Context = {}
  ): Promise<TokenResponse> {
    if (!params.code || !params.code_verifier || !params.redirect_uri) {
      throw new TokenError('invalid_request', 'code, code_verifier and redirect_uri are required');
    }
    const codeHash = sha256(params.code);
    const rec = await this.o.store.getCode(codeHash);
    const t = this.now();
    if (!rec) throw new TokenError('invalid_grant', 'Unknown authorization code');

    if (rec.used) {
      // OAuth 2.1 §4.1.3: a replayed code SHOULD revoke tokens issued from it.
      if (rec.familyId) await this.o.store.revokeFamily(rec.familyId, 'authorization_code_replay');
      this.o.audit.write({
        type: 'oauth.token_error',
        outcome: 'denied',
        reason: 'authorization_code_replay',
        clientId: client.client_id,
        subject: rec.subject,
        familyId: rec.familyId,
        ...ctx
      });
      throw new TokenError('invalid_grant', 'Authorization code already used');
    }
    if (rec.expiresAt <= t) throw new TokenError('invalid_grant', 'Authorization code expired');
    if (rec.clientId !== client.client_id) throw new TokenError('invalid_grant', 'Authorization code was issued to another client');
    if (rec.redirectUri !== params.redirect_uri) throw new TokenError('invalid_grant', 'redirect_uri does not match the authorization request');
    if (!verifyPkceS256(params.code_verifier, rec.codeChallenge)) throw new TokenError('invalid_grant', 'PKCE verification failed');
    if (params.resource !== undefined && !sameResource(params.resource, rec.resource)) {
      throw new TokenError('invalid_target', 'resource does not match the authorization request');
    }

    const familyId = randomToken(16);
    if (!(await this.o.store.markCodeUsed(codeHash, familyId))) {
      throw new TokenError('invalid_grant', 'Authorization code already used');
    }
    await this.o.store.saveFamily({
      familyId,
      clientId: client.client_id,
      subject: rec.subject,
      createdAt: t,
      expiresAt: t + this.o.refreshTokenAbsoluteTtl,
      revoked: false
    });

    const out = await this.mint({ familyId, clientId: client.client_id, subject: rec.subject, scopes: rec.scopes, resource: rec.resource });
    this.o.audit.write({
      type: 'oauth.token_issued',
      outcome: 'success',
      grant: 'authorization_code',
      clientId: client.client_id,
      subject: rec.subject,
      scopes: rec.scopes,
      familyId,
      ...ctx
    });
    return out;
  }

  async refresh(
    client: RegisteredClient,
    params: { refresh_token?: string; scope?: string; resource?: string },
    ctx: Context = {}
  ): Promise<TokenResponse> {
    if (!params.refresh_token) throw new TokenError('invalid_request', 'refresh_token is required');
    const tokenHash = sha256(params.refresh_token);
    const rec = await this.o.store.getRefreshToken(tokenHash);
    const t = this.now();
    const fp = fingerprint(params.refresh_token);

    if (!rec) throw new TokenError('invalid_grant', 'Unknown or expired refresh token');
    if (rec.clientId !== client.client_id) {
      throw new TokenError('invalid_grant', 'Refresh token was issued to another client');
    }

    const family = await this.o.store.getFamily(rec.familyId);
    if (!family || family.revoked || rec.status === 'revoked') {
      throw new TokenError('invalid_grant', 'Session has been revoked; please sign in again');
    }
    if (family.expiresAt <= t) throw new TokenError('invalid_grant', 'Session reached its maximum lifetime; please sign in again');
    if (rec.expiresAt <= t) throw new TokenError('invalid_grant', 'Refresh token expired; please sign in again');

    const scopes = this.narrowScopes(rec, params.scope);
    if (params.resource !== undefined && !sameResource(params.resource, rec.resource)) {
      throw new TokenError('invalid_target', 'resource does not match the original grant');
    }

    if (rec.status === 'rotated') {
      const age = t - (rec.rotatedAt ?? 0);
      if (age <= this.o.refreshReuseGrace) {
        const replays = await this.o.store.incrementGraceReplays(tokenHash);
        if (replays <= this.maxGraceReplays) {
          this.o.audit.write({
            type: 'oauth.refresh_replay_within_grace',
            outcome: 'success',
            clientId: client.client_id,
            subject: rec.subject,
            familyId: rec.familyId,
            tokenFp: fp,
            secondsSinceRotation: age,
            replays,
            ...ctx
          });
          return this.mint({ familyId: rec.familyId, clientId: rec.clientId, subject: rec.subject, scopes, resource: rec.resource });
        }
      }
      await this.o.store.revokeFamily(rec.familyId, 'refresh_token_reuse');
      this.o.audit.write({
        type: 'oauth.refresh_reuse_detected',
        outcome: 'denied',
        clientId: client.client_id,
        subject: rec.subject,
        familyId: rec.familyId,
        tokenFp: fp,
        secondsSinceRotation: age,
        ...ctx
      });
      throw new TokenError('invalid_grant', 'Refresh token was already used; session revoked for safety. Please sign in again');
    }

    if (!(await this.o.store.markRotated(tokenHash, t))) {
      // Lost a race with a concurrent refresh of the same token: retry as a replay.
      return this.refresh(client, params, ctx);
    }
    const out = await this.mint({ familyId: rec.familyId, clientId: rec.clientId, subject: rec.subject, scopes, resource: rec.resource });
    this.o.audit.write({
      type: 'oauth.token_refreshed',
      outcome: 'success',
      clientId: client.client_id,
      subject: rec.subject,
      familyId: rec.familyId,
      tokenFp: fp,
      scopes,
      ...ctx
    });
    return out;
  }

  /** RFC 7009. Always succeeds from the caller's point of view. */
  async revoke(client: RegisteredClient, token: string, hint: string | undefined, ctx: Context = {}): Promise<void> {
    if (hint !== 'access_token') {
      const rec = await this.o.store.getRefreshToken(sha256(token));
      if (rec && rec.clientId === client.client_id) {
        await this.o.store.revokeFamily(rec.familyId, 'revoked_by_client');
        this.o.audit.write({ type: 'oauth.token_revoked', outcome: 'success', kind: 'refresh_token', clientId: client.client_id, subject: rec.subject, familyId: rec.familyId, ...ctx });
        return;
      }
    }
    // Access tokens are JWTs: decode without trusting, then blocklist the jti until it expires.
    const parts = token.split('.');
    if (parts.length === 3) {
      try {
        const payload = JSON.parse(Buffer.from(parts[1]!, 'base64url').toString()) as { jti?: string; exp?: number; client_id?: string; sub?: string };
        if (payload.jti && payload.exp && payload.client_id === client.client_id) {
          await this.o.store.revokeJti(payload.jti, payload.exp);
          this.o.audit.write({ type: 'oauth.token_revoked', outcome: 'success', kind: 'access_token', clientId: client.client_id, subject: payload.sub, ...ctx });
        }
      } catch {
        /* not ours: ignore per RFC 7009 */
      }
    }
  }

  /** Revocation check used by the access-token verifier. */
  async isAccessTokenRevoked(payload: { jti?: string; sid?: unknown }): Promise<boolean> {
    if (payload.jti && (await this.o.store.isJtiRevoked(payload.jti))) return true;
    if (typeof payload.sid === 'string') {
      const fam = await this.o.store.getFamily(payload.sid);
      if (!fam || fam.revoked) return true;
    }
    return false;
  }

  private narrowScopes(rec: RefreshTokenRecord, requested?: string): string[] {
    if (!requested) return rec.scopes;
    const want = requested.split(/\s+/).filter(Boolean).filter((s) => s !== 'offline_access');
    const extra = want.filter((s) => !rec.scopes.includes(s));
    if (extra.length) throw new TokenError('invalid_scope', `Refresh cannot add scopes not originally granted: ${extra.join(' ')}`);
    return want.length ? want : rec.scopes;
  }

  private async mint(g: { familyId: string; clientId: string; subject: string; scopes: string[]; resource: string }): Promise<TokenResponse> {
    const t = this.now();
    const family = await this.o.store.getFamily(g.familyId);
    const familyExpires = family?.expiresAt ?? t + this.o.refreshTokenAbsoluteTtl;
    const scope = g.scopes.join(' ');

    const accessToken = await new SignJWT({ scope, client_id: g.clientId, sid: g.familyId })
      .setProtectedHeader({ alg: this.o.keys.alg, kid: this.o.keys.kid, typ: 'at+jwt' })
      .setIssuer(this.o.issuer)
      .setSubject(g.subject)
      .setAudience(g.resource)
      .setIssuedAt(t)
      .setNotBefore(t)
      .setExpirationTime(Math.min(t + this.o.accessTokenTtl, familyExpires))
      .setJti(randomToken(16))
      .sign(this.o.keys.privateKey);

    const refreshToken = randomToken(32);
    await this.o.store.saveRefreshToken({
      tokenHash: sha256(refreshToken),
      familyId: g.familyId,
      clientId: g.clientId,
      subject: g.subject,
      scopes: g.scopes,
      resource: g.resource,
      createdAt: t,
      expiresAt: Math.min(t + this.o.refreshTokenTtl, familyExpires),
      status: 'active',
      graceReplays: 0
    });

    return {
      access_token: accessToken,
      token_type: 'Bearer',
      expires_in: Math.min(this.o.accessTokenTtl, familyExpires - t),
      refresh_token: refreshToken,
      scope
    };
  }
}

export function sameResource(a: string, b: string): boolean {
  const norm = (s: string) => {
    try {
      const u = new URL(s);
      u.hash = '';
      return u.toString().replace(/\/+$/, '');
    } catch {
      return s;
    }
  };
  return norm(a) === norm(b);
}
