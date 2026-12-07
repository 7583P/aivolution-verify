export class SlidingWindowRateLimiter {
  private readonly hits = new Map<string, number[]>();

  constructor(
    private readonly maxRequests: number,
    private readonly windowMs: number,
    private readonly maxTrackedKeys = 10_000
  ) {}

  public check(key: string, now = Date.now()): { allowed: boolean; remaining: number; retryAfterMs: number } {
    const cutoff = now - this.windowMs;
    const existing = this.hits.get(key);
    const timestamps = existing ? existing.filter((t) => t > cutoff) : [];

    if (timestamps.length >= this.maxRequests) {
      const oldest = timestamps[0] ?? now;
      this.hits.set(key, timestamps);
      return {
        allowed: false,
        remaining: 0,
        retryAfterMs: Math.max(0, oldest + this.windowMs - now)
      };
    }

    if (this.hits.size >= this.maxTrackedKeys && !this.hits.has(key)) {
      const oldestKey = this.hits.keys().next().value;
      if (oldestKey) this.hits.delete(oldestKey);
    }

    timestamps.push(now);
    this.hits.set(key, timestamps);
    return {
      allowed: true,
      remaining: Math.max(0, this.maxRequests - timestamps.length),
      retryAfterMs: 0
    };
  }
}

/**
 * Defense-in-depth CSRF verification for mutating browser POST requests (fixes CSRF/session hijacking audit item).
 * Rejects cross-site browser requests where Origin or Sec-Fetch-Site does not match Host.
 */
export function verifySameOriginCsrf(params: {
  origin: string | null;
  host: string | null;
  secFetchSite: string | null;
}): { allowed: boolean; reason?: string } {
  const { origin, host, secFetchSite } = params;
  if (secFetchSite && !['same-origin', 'none'].includes(secFetchSite.toLowerCase())) {
    return { allowed: false, reason: `CSRF BLOCK: Cross-site or cross-subdomain request rejected (Sec-Fetch-Site=${secFetchSite}).` };
  }
  if (origin && host) {
    try {
      const originHost = new URL(origin).host.toLowerCase();
      if (originHost !== host.toLowerCase()) {
        return {
          allowed: false,
          reason: `CSRF BLOCK: Origin host (${originHost}) does not match request host (${host}).`
        };
      }
    } catch {
      return { allowed: false, reason: 'CSRF BLOCK: Malformed Origin header.' };
    }
  }
  return { allowed: true };
}

export function buildStrictCspHeader(connectSources: string[] = []): string {
  const connect = ["'self'", 'https://api.devnet.solana.com', 'wss://api.devnet.solana.com', ...connectSources].join(' ');
  return [
    "default-src 'self'",
    "base-uri 'self'",
    "object-src 'none'",
    "frame-ancestors 'none'",
    "img-src 'self' data: blob:",
    "font-src 'self' data:",
    "style-src 'self' 'unsafe-inline'",
    "script-src 'self' 'unsafe-inline'",
    `connect-src ${connect}`
  ].join('; ');
}
