import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { TokenBucketLimiter } from '../src/security/rateLimit.js';
import { login, mcpCall, startServer, type TestServer } from './helpers.js';

describe('token bucket', () => {
  it('allows a burst, then refills at the configured rate', () => {
    let t = 0;
    const l = new TokenBucketLimiter(60, 3, () => t); // 1 per second, burst 3
    expect(l.consume('k').allowed).toBe(true);
    expect(l.consume('k').allowed).toBe(true);
    expect(l.consume('k').allowed).toBe(true);
    const denied = l.consume('k');
    expect(denied.allowed).toBe(false);
    expect(denied.retryAfter).toBe(1);
    t += 1000;
    expect(l.consume('k').allowed).toBe(true);
    expect(l.consume('other').allowed).toBe(true);
  });

  it('evicts idle buckets so memory stays bounded', () => {
    let t = 0;
    const l = new TokenBucketLimiter(60, 1, () => t, 10);
    for (let i = 0; i < 50; i++) l.consume(`k${i}`);
    expect((l as unknown as { buckets: Map<string, unknown> }).buckets.size).toBeLessThanOrEqual(10);
  });
});

describe('rate limiting over HTTP', () => {
  let s: TestServer;
  beforeAll(async () => {
    s = await startServer({ RATE_LIMIT_MCP_BURST: '3', RATE_LIMIT_MCP_PER_MINUTE: '1', RATE_LIMIT_AUTH_BURST: '200', RATE_LIMIT_AUTH_PER_MINUTE: '600' });
  });
  afterAll(() => s.stop());

  it('limits authenticated MCP traffic per user and client with 429 + Retry-After', async () => {
    const tok = await login(s.url);
    const statuses: number[] = [];
    let last;
    for (let i = 0; i < 5; i++) {
      last = await mcpCall(s.url, tok.access_token, 'tools/list');
      statuses.push(last.status);
    }
    expect(statuses.slice(0, 3)).toEqual([200, 200, 200]);
    expect(statuses[4]).toBe(429);
    expect(Number(last!.headers.get('retry-after'))).toBeGreaterThan(0);
    expect(s.audit.recent.some((r) => r.type === 'ratelimit.exceeded' && r.subject === 'alice')).toBe(true);
  });
});

describe('rate limiting OAuth endpoints per IP', () => {
  let s: TestServer;
  beforeAll(async () => {
    s = await startServer({ RATE_LIMIT_AUTH_BURST: '3', RATE_LIMIT_AUTH_PER_MINUTE: '1' });
  });
  afterAll(() => s.stop());

  it('throttles client registration floods', async () => {
    const statuses: number[] = [];
    for (let i = 0; i < 5; i++) {
      const res = await fetch(`${s.url}/oauth/register`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ redirect_uris: ['http://127.0.0.1/cb'] })
      });
      statuses.push(res.status);
    }
    expect(statuses.filter((x) => x === 201)).toHaveLength(3);
    expect(statuses.at(-1)).toBe(429);
  });
});
