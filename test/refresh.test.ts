import { beforeEach, describe, expect, it } from 'vitest';
import { pino } from 'pino';
import { AuditLog } from '../src/audit/audit.js';
import { sha256 } from '../src/as/crypto.js';
import { loadSigningKeys } from '../src/as/keys.js';
import { TokenError, TokenService } from '../src/as/tokens.js';
import { InMemoryAuthStore, type RegisteredClient } from '../src/store/authStore.js';
import { pkce } from './helpers.js';

const RESOURCE = 'https://mcp.example.com/mcp';
const client: RegisteredClient = {
  client_id: 'c1',
  redirect_uris: ['https://app.example/cb'],
  grant_types: ['authorization_code', 'refresh_token'],
  response_types: ['code'],
  token_endpoint_auth_method: 'none',
  registration: 'static'
};
const other: RegisteredClient = { ...client, client_id: 'c2' };

let clock: number;
let store: InMemoryAuthStore;
let audit: AuditLog;
let svc: TokenService;

async function issue(scopes = ['notes:read', 'notes:write']) {
  const { verifier, challenge } = pkce();
  const code = 'code-' + Math.random();
  await store.saveCode({
    codeHash: sha256(code),
    clientId: 'c1',
    redirectUri: 'https://app.example/cb',
    codeChallenge: challenge,
    subject: 'alice',
    scopes,
    resource: RESOURCE,
    expiresAt: clock + 60,
    used: false
  });
  return svc.exchangeCode(client, { code, code_verifier: verifier, redirect_uri: 'https://app.example/cb', resource: RESOURCE });
}

beforeEach(async () => {
  clock = 1_800_000_000;
  const now = () => clock;
  store = new InMemoryAuthStore(now);
  audit = new AuditLog(pino({ level: 'silent' }));
  svc = new TokenService({
    issuer: 'https://mcp.example.com',
    keys: await loadSigningKeys(),
    store,
    audit,
    accessTokenTtl: 600,
    refreshTokenTtl: 7 * 86400,
    refreshTokenAbsoluteTtl: 30 * 86400,
    refreshReuseGrace: 60,
    now
  });
});

describe('refresh token rotation', () => {
  it('rotates on every refresh', async () => {
    const t1 = await issue();
    const t2 = await svc.refresh(client, { refresh_token: t1.refresh_token });
    expect(t2.refresh_token).not.toBe(t1.refresh_token);
    const t3 = await svc.refresh(client, { refresh_token: t2.refresh_token });
    expect(t3.access_token).toBeTruthy();
  });

  it('tolerates a replay inside the grace window (lost response / racing requests)', async () => {
    const t1 = await issue();
    const t2 = await svc.refresh(client, { refresh_token: t1.refresh_token });
    clock += 20;
    const replay = await svc.refresh(client, { refresh_token: t1.refresh_token });
    expect(replay.refresh_token).not.toBe(t2.refresh_token);
    // Both successors stay usable: the client that received t2 is not logged out.
    await expect(svc.refresh(client, { refresh_token: t2.refresh_token })).resolves.toBeTruthy();
    await expect(svc.refresh(client, { refresh_token: replay.refresh_token })).resolves.toBeTruthy();
    expect(audit.recent.some((r) => r.type === 'oauth.refresh_replay_within_grace')).toBe(true);
  });

  it('limits grace replays', async () => {
    const t1 = await issue();
    await svc.refresh(client, { refresh_token: t1.refresh_token });
    for (let i = 0; i < 3; i++) await svc.refresh(client, { refresh_token: t1.refresh_token });
    await expect(svc.refresh(client, { refresh_token: t1.refresh_token })).rejects.toThrow(/already used/);
  });

  it('treats reuse after the grace window as theft and revokes the whole family', async () => {
    const t1 = await issue();
    const t2 = await svc.refresh(client, { refresh_token: t1.refresh_token });
    clock += 61;
    await expect(svc.refresh(client, { refresh_token: t1.refresh_token })).rejects.toMatchObject({ code: 'invalid_grant' });
    await expect(svc.refresh(client, { refresh_token: t2.refresh_token })).rejects.toThrow(/revoked/);
    const payload = JSON.parse(Buffer.from(t2.access_token.split('.')[1]!, 'base64url').toString());
    expect(await svc.isAccessTokenRevoked(payload)).toBe(true);
    expect(audit.recent.some((r) => r.type === 'oauth.refresh_reuse_detected')).toBe(true);
  });

  it('binds refresh tokens to their client', async () => {
    const t1 = await issue();
    await expect(svc.refresh(other, { refresh_token: t1.refresh_token })).rejects.toThrow(/another client/);
  });

  it('allows down-scoping but not up-scoping', async () => {
    const t1 = await issue(['notes:read']);
    await expect(svc.refresh(client, { refresh_token: t1.refresh_token, scope: 'notes:read admin' })).rejects.toMatchObject({ code: 'invalid_scope' });
    const t2 = await issue(['notes:read', 'notes:write']);
    const narrowed = await svc.refresh(client, { refresh_token: t2.refresh_token, scope: 'notes:read offline_access' });
    expect(narrowed.scope).toBe('notes:read');
  });

  it('rejects a refresh for another resource', async () => {
    const t1 = await issue();
    await expect(svc.refresh(client, { refresh_token: t1.refresh_token, resource: 'https://evil.example/mcp' })).rejects.toMatchObject({ code: 'invalid_target' });
  });

  it('slides the refresh expiry while the user is active', async () => {
    let t = await issue();
    // Refresh every 6 days for 24 days: each token alone would expire after 7 days.
    for (let i = 0; i < 4; i++) {
      clock += 6 * 86400;
      t = await svc.refresh(client, { refresh_token: t.refresh_token });
    }
    expect(t.access_token).toBeTruthy();
  });

  it('expires an idle refresh token', async () => {
    const t = await issue();
    clock += 7 * 86400 + 1;
    await expect(svc.refresh(client, { refresh_token: t.refresh_token })).rejects.toThrow(/expired/);
  });

  it('enforces the absolute session lifetime', async () => {
    let t = await issue();
    for (let i = 0; i < 4; i++) {
      clock += 6 * 86400;
      t = await svc.refresh(client, { refresh_token: t.refresh_token });
    }
    // Day 24: the latest refresh token is capped at the session end (day 30), not day 31.
    clock += 6 * 86400 + 3600; // day 30 + 1h
    await expect(svc.refresh(client, { refresh_token: t.refresh_token })).rejects.toBeInstanceOf(TokenError);
  });

  it('caps access token lifetime at the end of the session', async () => {
    let t = await issue();
    for (let i = 0; i < 4; i++) {
      clock += 7 * 86400 - 10;
      t = await svc.refresh(client, { refresh_token: t.refresh_token });
    }
    // Session ends at day 30; we are at ~day 28 so a full 600s token is fine.
    expect(t.expires_in).toBe(600);
    clock += 2 * 86400 - 100 + 40;
    t = await svc.refresh(client, { refresh_token: t.refresh_token });
    expect(t.expires_in).toBeLessThan(600);
  });

  it('handles concurrent refreshes of the same token without logging the user out', async () => {
    const t1 = await issue();
    const results = await Promise.allSettled([1, 2, 3].map(() => svc.refresh(client, { refresh_token: t1.refresh_token })));
    expect(results.every((r) => r.status === 'fulfilled')).toBe(true);
  });

  it('does not store refresh tokens in plaintext', async () => {
    const t1 = await issue();
    expect(await store.getRefreshToken(t1.refresh_token)).toBeUndefined();
    expect(await store.getRefreshToken(sha256(t1.refresh_token))).toBeTruthy();
  });
});
