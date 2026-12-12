import { exportJWK, generateKeyPair, importJWK, type CryptoKey, type JWK } from 'jose';
import { randomToken } from './crypto.js';

export interface SigningKeys {
  privateKey: CryptoKey;
  kid: string;
  alg: string;
  /** Public JWKS: the current key plus any previous keys kept during rotation. */
  jwks: { keys: JWK[] };
  ephemeral: boolean;
}

const SUPPORTED_ALGS = ['ES256', 'RS256', 'PS256', 'EdDSA'];

export async function loadSigningKeys(privateJwkJson?: string, previousPublicJson?: string): Promise<SigningKeys> {
  const previous: JWK[] = previousPublicJson ? (JSON.parse(previousPublicJson) as JWK[]) : [];
  for (const k of previous) {
    if ('d' in k || 'p' in k) throw new Error('AS_PREVIOUS_PUBLIC_KEYS must contain public keys only');
  }

  if (!privateJwkJson) {
    const { privateKey, publicKey } = await generateKeyPair('ES256', { extractable: true });
    const kid = `ephemeral-${randomToken(6)}`;
    const pub = { ...(await exportJWK(publicKey)), kid, alg: 'ES256', use: 'sig' };
    return { privateKey, kid, alg: 'ES256', jwks: { keys: [pub, ...previous] }, ephemeral: true };
  }

  const jwk = JSON.parse(privateJwkJson) as JWK;
  if (!jwk.d) throw new Error('AS_SIGNING_KEY must be a private JWK (missing "d")');
  const alg = jwk.alg ?? (jwk.kty === 'EC' ? 'ES256' : jwk.kty === 'OKP' ? 'EdDSA' : 'RS256');
  if (!SUPPORTED_ALGS.includes(alg)) throw new Error(`Unsupported signing alg ${alg}`);
  if (!jwk.kid) throw new Error('AS_SIGNING_KEY must have a "kid" so keys can be rotated');
  const privateKey = (await importJWK(jwk, alg)) as CryptoKey;
  const { d, p, q, dp, dq, qi, ...pubFields } = jwk;
  void d; void p; void q; void dp; void dq; void qi;
  const pub: JWK = { ...pubFields, alg, use: 'sig' };
  return { privateKey, kid: jwk.kid, alg, jwks: { keys: [pub, ...previous] }, ephemeral: false };
}

export async function generateSigningJwk(alg = 'ES256'): Promise<JWK> {
  const { privateKey } = await generateKeyPair(alg, { extractable: true });
  const jwk = await exportJWK(privateKey);
  const date = new Date().toISOString().slice(0, 10);
  return { ...jwk, alg, use: 'sig', kid: `${date}-${randomToken(4)}` };
}
