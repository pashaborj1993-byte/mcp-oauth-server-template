/**
 * Persistence for the embedded authorization server.
 *
 * The in-memory implementation is fine for a single replica and for tests.
 * For multiple replicas or zero-downtime deploys implement AuthStore on Redis
 * or Postgres; every method is small and maps to one key or row. Secrets
 * (authorization codes, refresh tokens, client secrets) are only ever stored
 * as SHA-256 hashes.
 */

export interface RegisteredClient {
  client_id: string;
  client_name?: string;
  client_uri?: string;
  logo_uri?: string;
  redirect_uris: string[];
  grant_types: string[];
  response_types: string[];
  token_endpoint_auth_method: 'none' | 'client_secret_basic' | 'client_secret_post';
  /** SHA-256 of the client secret, for confidential clients. */
  client_secret_hash?: string;
  client_id_issued_at?: number;
  scope?: string;
  /** How the client came to be known. Shown on the consent screen. */
  registration: 'static' | 'dynamic' | 'metadata_document';
}

export interface AuthorizationCodeRecord {
  codeHash: string;
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  subject: string;
  scopes: string[];
  resource: string;
  expiresAt: number;
  used: boolean;
  /** Refresh-token family minted from this code, so a replayed code can revoke it. */
  familyId?: string;
}

export interface RefreshTokenRecord {
  tokenHash: string;
  familyId: string;
  clientId: string;
  subject: string;
  scopes: string[];
  resource: string;
  createdAt: number;
  /** Sliding expiry of this individual token. */
  expiresAt: number;
  status: 'active' | 'rotated' | 'revoked';
  rotatedAt?: number;
  /** How many times this token was replayed inside the grace window. */
  graceReplays: number;
}

export interface TokenFamily {
  familyId: string;
  clientId: string;
  subject: string;
  createdAt: number;
  /** Absolute lifetime: no refresh beyond this point, the user must log in again. */
  expiresAt: number;
  revoked: boolean;
  revokedReason?: string;
}

export interface PendingAuthorization {
  id: string;
  clientId: string;
  redirectUri: string;
  state?: string;
  codeChallenge: string;
  scopes: string[];
  resource: string;
  expiresAt: number;
}

export interface AuthStore {
  getClient(clientId: string): Promise<RegisteredClient | undefined>;
  saveClient(client: RegisteredClient): Promise<void>;

  savePending(p: PendingAuthorization): Promise<void>;
  /** Returns and deletes (single use). */
  takePending(id: string): Promise<PendingAuthorization | undefined>;
  peekPending(id: string): Promise<PendingAuthorization | undefined>;

  saveCode(rec: AuthorizationCodeRecord): Promise<void>;
  getCode(codeHash: string): Promise<AuthorizationCodeRecord | undefined>;
  /** Atomically mark a code used. Returns false if it was already used (replay). */
  markCodeUsed(codeHash: string, familyId: string): Promise<boolean>;

  saveFamily(f: TokenFamily): Promise<void>;
  getFamily(familyId: string): Promise<TokenFamily | undefined>;
  revokeFamily(familyId: string, reason: string): Promise<void>;

  saveRefreshToken(rec: RefreshTokenRecord): Promise<void>;
  getRefreshToken(tokenHash: string): Promise<RefreshTokenRecord | undefined>;
  /**
   * Atomically transition active -> rotated. Returns false when the token was
   * not active (a concurrent request rotated it first).
   */
  markRotated(tokenHash: string, at: number): Promise<boolean>;
  incrementGraceReplays(tokenHash: string): Promise<number>;

  revokeJti(jti: string, until: number): Promise<void>;
  isJtiRevoked(jti: string): Promise<boolean>;
}

export class InMemoryAuthStore implements AuthStore {
  private clients = new Map<string, RegisteredClient>();
  private pending = new Map<string, PendingAuthorization>();
  private codes = new Map<string, AuthorizationCodeRecord>();
  private families = new Map<string, TokenFamily>();
  private refresh = new Map<string, RefreshTokenRecord>();
  private revokedJtis = new Map<string, number>();
  private lastSweep = 0;

  constructor(private readonly now: () => number = () => Math.floor(Date.now() / 1000)) {}

  async getClient(id: string) {
    return this.clients.get(id);
  }
  async saveClient(c: RegisteredClient) {
    this.clients.set(c.client_id, c);
  }

  async savePending(p: PendingAuthorization) {
    this.sweep();
    this.pending.set(p.id, p);
  }
  async takePending(id: string) {
    const p = this.pending.get(id);
    this.pending.delete(id);
    return p && p.expiresAt > this.now() ? p : undefined;
  }
  async peekPending(id: string) {
    const p = this.pending.get(id);
    return p && p.expiresAt > this.now() ? p : undefined;
  }

  async saveCode(rec: AuthorizationCodeRecord) {
    this.sweep();
    this.codes.set(rec.codeHash, rec);
  }
  async getCode(h: string) {
    return this.codes.get(h);
  }
  async markCodeUsed(h: string, familyId: string) {
    const c = this.codes.get(h);
    if (!c || c.used) return false;
    c.used = true;
    c.familyId = familyId;
    return true;
  }

  async saveFamily(f: TokenFamily) {
    this.families.set(f.familyId, f);
  }
  async getFamily(id: string) {
    return this.families.get(id);
  }
  async revokeFamily(id: string, reason: string) {
    const f = this.families.get(id);
    if (f) {
      f.revoked = true;
      f.revokedReason = reason;
    }
    for (const r of this.refresh.values()) if (r.familyId === id) r.status = 'revoked';
  }

  async saveRefreshToken(rec: RefreshTokenRecord) {
    this.sweep();
    this.refresh.set(rec.tokenHash, rec);
  }
  async getRefreshToken(h: string) {
    return this.refresh.get(h);
  }
  async markRotated(h: string, at: number) {
    const r = this.refresh.get(h);
    if (!r || r.status !== 'active') return false;
    r.status = 'rotated';
    r.rotatedAt = at;
    return true;
  }
  async incrementGraceReplays(h: string) {
    const r = this.refresh.get(h);
    if (!r) return Infinity;
    return ++r.graceReplays;
  }

  async revokeJti(jti: string, until: number) {
    this.revokedJtis.set(jti, until);
  }
  async isJtiRevoked(jti: string) {
    const until = this.revokedJtis.get(jti);
    return until !== undefined && until > this.now();
  }

  /** Drop expired records so memory stays bounded. */
  private sweep() {
    const t = this.now();
    if (t - this.lastSweep < 60) return;
    this.lastSweep = t;
    for (const [k, v] of this.pending) if (v.expiresAt <= t) this.pending.delete(k);
    // Keep used codes a little longer than their TTL so replays are still detected.
    for (const [k, v] of this.codes) if (v.expiresAt + 600 <= t) this.codes.delete(k);
    for (const [k, v] of this.refresh) if (v.expiresAt <= t) this.refresh.delete(k);
    for (const [k, v] of this.families) if (v.expiresAt <= t) this.families.delete(k);
    for (const [k, v] of this.revokedJtis) if (v <= t) this.revokedJtis.delete(k);
  }
}
