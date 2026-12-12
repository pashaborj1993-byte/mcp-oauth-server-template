/**
 * Scope model.
 *
 * The MCP spec requires servers to "account for scope hierarchies, where a
 * broader scope implies narrower ones". We do that once, when a token is
 * verified: the token's granted scopes are expanded to everything they imply,
 * so every later check (the HTTP gate and per-tool scope challenges) can be a
 * plain set-membership test.
 *
 * Edit SCOPES and IMPLIES for your own server.
 */

export const SCOPES = {
  /** Read the caller's notes. Minimal scope for basic functionality. */
  NOTES_READ: 'notes:read',
  /** Create and change notes. */
  NOTES_WRITE: 'notes:write',
  /** Destructive and administrative operations. */
  ADMIN: 'admin'
} as const;

export type Scope = (typeof SCOPES)[keyof typeof SCOPES];

/** Scopes required on every authenticated request (advertised in the 401 challenge). */
export const BASE_SCOPES: string[] = [SCOPES.NOTES_READ];

/** Advertised as `scopes_supported` in Protected Resource Metadata: the minimal set for basic use.
 *  Broader scopes are requested on demand through step-up (403 insufficient_scope). */
export const SCOPES_SUPPORTED: string[] = [SCOPES.NOTES_READ, SCOPES.NOTES_WRITE];

/** Every scope the embedded authorization server can grant. */
export const ALL_SCOPES: string[] = Object.values(SCOPES);

/** broader -> narrower scopes it directly implies */
export const IMPLIES: Record<string, string[]> = {
  [SCOPES.ADMIN]: [SCOPES.NOTES_WRITE],
  [SCOPES.NOTES_WRITE]: [SCOPES.NOTES_READ]
};

export function expandScopes(granted: Iterable<string>, implies: Record<string, string[]> = IMPLIES): string[] {
  const out = new Set<string>();
  const stack = [...granted];
  while (stack.length) {
    const s = stack.pop()!;
    if (out.has(s)) continue;
    out.add(s);
    for (const n of implies[s] ?? []) stack.push(n);
  }
  return [...out];
}

export function parseScopeString(scope: unknown): string[] {
  if (Array.isArray(scope)) return scope.filter((s): s is string => typeof s === 'string');
  if (typeof scope === 'string') return scope.split(/\s+/).filter(Boolean);
  return [];
}

/** RFC 6749 scope-token: %x21 / %x23-5B / %x5D-7E */
export function isValidScopeToken(s: string): boolean {
  return /^[\x21\x23-\x5B\x5D-\x7E]+$/.test(s);
}
