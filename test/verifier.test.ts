import { exportJWK, generateKeyPair, SignJWT, UnsecuredJWT } from 'jose';
import { beforeAll, describe, expect, it } from 'vitest';
import { discoverAuthorizationServer, JwtAccessTokenVerifier, localKeys } from '../src/auth/verifier.js';

const ISS = 'https://auth.example.com';
const AUD = 'https://mcp.example.com/mcp';
let priv: CryptoKey;
let verifier: JwtAccessTokenVerifier;
let otherPriv: CryptoKey;

beforeAll(async () => {
  const kp = await generateKeyPair('ES256');
  priv = kp.privateKey;
  otherPriv = (await generateKeyPair('ES256')).privateKey;
  const jwk = { ...(await exportJWK(kp.publicKey)), kid: 'k1', alg: 'ES256' };
  verifier = new JwtAccessTokenVerifier({ issuer: ISS, audience: AUD, algorithms: ['ES256'], keys: localKeys({ keys: [jwk] }), requireAtJwtType: true });
});

function token(claims: Record<string, unknown> = {}, opts: { key?: CryptoKey; typ?: string; exp?: string | number } = {}) {
  const now = Math.floor(Date.now() / 1000);
  return new SignJWT({ scope: 'notes:write', client_id: 'c1', ...claims })
    .setProtectedHeader({ alg: 'ES256', kid: 'k1', typ: opts.typ ?? 'at+jwt' })
    .setIssuer((claims.iss as string) ?? ISS)
    .setAudience((claims.aud as string) ?? AUD)
    .setSubject('alice')
    .setIssuedAt(now)
    .setExpirationTime(opts.exp ?? now + 300)
    .sign(opts.key ?? priv);
}

describe('JwtAccessTokenVerifier', () => {
  it('accepts a valid token and expands scopes', async () => {
    const info = await verifier.verifyAccessToken(await token());
    expect(info.clientId).toBe('c1');
    expect(info.scopes.sort()).toEqual(['notes:read', 'notes:write']);
    expect(info.resource?.toString()).toBe(AUD);
    expect(info.extra?.sub).toBe('alice');
  });

  it('accepts the audience with a trailing slash', async () => {
    await expect(verifier.verifyAccessToken(await token({ aud: AUD + '/' }))).resolves.toBeTruthy();
  });

  it.each([
    ['wrong audience', { aud: 'https://other.example/mcp' }, {}, /audience/],
    ['wrong issuer', { iss: 'https://evil.example' }, {}, /issuer/],
    ['expired', {}, { exp: Math.floor(Date.now() / 1000) - 120 }, /expired/],
    ['wrong typ (ID token passed as access token)', {}, { typ: 'JWT' }, /at\+jwt/]
  ])('rejects %s', async (_name, claims, opts, msg) => {
    await expect(verifier.verifyAccessToken(await token(claims, opts))).rejects.toThrow(msg);
  });

  it('rejects a token signed by another key', async () => {
    await expect(verifier.verifyAccessToken(await token({}, { key: otherPriv }))).rejects.toThrow(/signature/);
  });

  it('rejects alg=none', async () => {
    const unsigned = new UnsecuredJWT({ scope: 'admin' }).setIssuer(ISS).setAudience(AUD).setSubject('x').setExpirationTime('5m').encode();
    await expect(verifier.verifyAccessToken(unsigned)).rejects.toThrow();
  });

  it('rejects garbage', async () => {
    await expect(verifier.verifyAccessToken('abc.def.ghi')).rejects.toThrow();
  });
});

describe('authorization server discovery (MCP order + issuer check)', () => {
  it('tries RFC 8414 path insertion, OIDC path insertion, then OIDC appending', async () => {
    const tried: string[] = [];
    const fakeFetch = (async (url: string) => {
      tried.push(String(url));
      if (String(url) === 'https://auth.example.com/tenant1/.well-known/openid-configuration') {
        return new Response(JSON.stringify({ issuer: 'https://auth.example.com/tenant1', jwks_uri: 'https://auth.example.com/jwks' }));
      }
      return new Response('nope', { status: 404 });
    }) as unknown as typeof fetch;
    const meta = await discoverAuthorizationServer('https://auth.example.com/tenant1', fakeFetch);
    expect(meta.jwks_uri).toBe('https://auth.example.com/jwks');
    expect(tried).toEqual([
      'https://auth.example.com/.well-known/oauth-authorization-server/tenant1',
      'https://auth.example.com/.well-known/openid-configuration/tenant1',
      'https://auth.example.com/tenant1/.well-known/openid-configuration'
    ]);
  });

  it('refuses metadata whose issuer does not match (mix-up attack)', async () => {
    const fakeFetch = (async () => new Response(JSON.stringify({ issuer: 'https://honest.example' }))) as unknown as typeof fetch;
    await expect(discoverAuthorizationServer('https://attacker.example', fakeFetch)).rejects.toThrow(/issuer mismatch/);
  });
});
