import { getDummyHash, verifyPassword } from './crypto.js';
import { ALL_SCOPES } from '../auth/scopes.js';

/**
 * Minimal user directory for the embedded authorization server. Replace
 * `UserDirectory` with your real identity source (database, LDAP, upstream
 * OIDC login) — the authorization server only needs `authenticate` and
 * `allowedScopes`.
 */
export interface UserDirectory {
  authenticate(username: string, password: string): Promise<string | undefined>;
  allowedScopes(subject: string): string[];
}

export class StaticUserDirectory implements UserDirectory {
  private readonly users = new Map<string, string>();
  private readonly scopes = new Map<string, string[]>();

  constructor(entries: string[], userScopes?: string) {
    for (const e of entries) {
      const i = e.indexOf(':');
      if (i <= 0) throw new Error(`Invalid AS_USERS entry (expected username:scrypt$...): ${e.slice(0, 20)}`);
      const name = e.slice(0, i);
      const hash = e.slice(i + 1);
      if (!hash.startsWith('scrypt$')) throw new Error(`AS_USERS entry for "${name}" must use a scrypt hash (npm run hash:password)`);
      this.users.set(name, hash);
    }
    for (const part of (userScopes ?? '').split(';').map((s) => s.trim()).filter(Boolean)) {
      const [name, list] = part.split('=');
      if (name && list) this.scopes.set(name.trim(), list.trim().split(/\s+/));
    }
  }

  get size(): number {
    return this.users.size;
  }

  async authenticate(username: string, password: string): Promise<string | undefined> {
    const hash = this.users.get(username);
    // Always run scrypt so response time doesn't reveal whether the user exists.
    const ok = await verifyPassword(password, hash ?? (await getDummyHash()));
    return hash && ok ? username : undefined;
  }

  allowedScopes(subject: string): string[] {
    return this.scopes.get(subject) ?? ALL_SCOPES;
  }
}
