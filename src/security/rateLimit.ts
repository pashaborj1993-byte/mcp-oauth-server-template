/**
 * Token-bucket rate limiting.
 *
 * The store interface is deliberately tiny so the in-memory implementation can
 * be swapped for Redis (or your gateway's limiter) when you run more than one
 * replica. The in-memory store evicts idle buckets so it cannot grow without
 * bound under a key-spraying attack.
 */

export interface RateLimitDecision {
  allowed: boolean;
  limit: number;
  remaining: number;
  /** Seconds until one more request is allowed (0 when allowed). */
  retryAfter: number;
  /** Seconds until the bucket is full again. */
  reset: number;
}

export interface RateLimiter {
  consume(key: string, cost?: number): RateLimitDecision;
  /** Would one more request be allowed? Does not consume. */
  check(key: string): RateLimitDecision;
}

interface Bucket {
  tokens: number;
  updated: number;
}

export class TokenBucketLimiter implements RateLimiter {
  private readonly buckets = new Map<string, Bucket>();
  private readonly ratePerMs: number;
  private lastSweep: number;

  constructor(
    private readonly perMinute: number,
    private readonly burst: number,
    private readonly now: () => number = Date.now,
    private readonly maxKeys = 100_000
  ) {
    this.ratePerMs = perMinute / 60_000;
    this.lastSweep = now();
  }

  consume(key: string, cost = 1): RateLimitDecision {
    const t = this.now();
    this.sweep(t);
    let b = this.buckets.get(key);
    if (!b) {
      b = { tokens: this.burst, updated: t };
      this.buckets.set(key, b);
    } else {
      b.tokens = Math.min(this.burst, b.tokens + (t - b.updated) * this.ratePerMs);
      b.updated = t;
    }
    const reset = Math.ceil((this.burst - b.tokens) / this.ratePerMs / 1000);
    if (cost === 0) {
      const ok = b.tokens >= 1;
      return { allowed: ok, limit: this.burst, remaining: Math.floor(b.tokens), retryAfter: ok ? 0 : Math.max(1, Math.ceil((1 - b.tokens) / this.ratePerMs / 1000)), reset };
    }
    if (b.tokens >= cost) {
      b.tokens -= cost;
      return { allowed: true, limit: this.burst, remaining: Math.floor(b.tokens), retryAfter: 0, reset };
    }
    const retryAfter = Math.max(1, Math.ceil((cost - b.tokens) / this.ratePerMs / 1000));
    return { allowed: false, limit: this.burst, remaining: 0, retryAfter, reset };
  }

  check(key: string): RateLimitDecision {
    return this.consume(key, 0);
  }

  private sweep(t: number): void {
    // Every minute (or when oversized) drop buckets that have fully refilled.
    if (t - this.lastSweep < 60_000 && this.buckets.size < this.maxKeys) return;
    this.lastSweep = t;
    const fullAfterMs = this.burst / this.ratePerMs;
    for (const [k, b] of this.buckets) {
      if (t - b.updated >= fullAfterMs) this.buckets.delete(k);
    }
    // Still oversized: drop oldest entries (Map preserves insertion order).
    while (this.buckets.size >= this.maxKeys) {
      const first = this.buckets.keys().next().value;
      if (first === undefined) break;
      this.buckets.delete(first);
    }
  }
}

export class NoopLimiter implements RateLimiter {
  check(): RateLimitDecision {
    return this.consume();
  }
  consume(): RateLimitDecision {
    return { allowed: true, limit: Infinity, remaining: Infinity, retryAfter: 0, reset: 0 };
  }
}

/** IETF draft-ietf-httpapi-ratelimit-headers style headers plus Retry-After. */
export function rateLimitHeaders(d: RateLimitDecision): Record<string, string> {
  if (!Number.isFinite(d.limit)) return {};
  const h: Record<string, string> = {
    'RateLimit-Limit': String(d.limit),
    'RateLimit-Remaining': String(d.remaining),
    'RateLimit-Reset': String(d.reset)
  };
  if (!d.allowed) h['Retry-After'] = String(d.retryAfter);
  return h;
}
