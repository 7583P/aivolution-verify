/**
 * Browser & Node compatible SSRF defense using binary IPv4 (uint32) and IPv6 (128-bit BigInt)
 * IANA RFC 6890 special-purpose CIDR filtering (closes V05-H5), plus bounded BruteForceGuard.
 */

function parseIpv4Uint32(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let val = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    val = (val * 256 + n) >>> 0;
  }
  return val >>> 0;
}

function ipv4InCidr(ipUint: number, baseStr: string, prefixLen: number): boolean {
  const base = parseIpv4Uint32(baseStr);
  if (base === null) return false;
  const mask = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0;
  return (ipUint & mask) === (base & mask);
}

const BLOCKED_IPV4_CIDRS: Array<[string, number]> = [
  ['0.0.0.0', 8],          // "This host" RFC 1122
  ['10.0.0.0', 8],         // Private RFC 1918
  ['100.64.0.0', 10],      // CGNAT RFC 6598
  ['127.0.0.0', 8],        // Loopback RFC 1122
  ['169.254.0.0', 16],     // Link-Local RFC 3927
  ['172.16.0.0', 12],      // Private RFC 1918
  ['192.0.0.0', 24],       // IETF Protocol Assignments
  ['192.0.2.0', 24],       // TEST-NET-1
  ['192.88.99.0', 24],     // 6to4 Relay Anycast
  ['192.168.0.0', 16],     // Private RFC 1918
  ['198.18.0.0', 15],      // Benchmarking RFC 2544
  ['198.51.100.0', 24],    // TEST-NET-2
  ['203.0.113.0', 24],     // TEST-NET-3
  ['224.0.0.0', 4],        // Multicast
  ['240.0.0.0', 4]         // Reserved + Broadcast (255.255.255.255)
];

function parseIpv6BigInt(raw: string): bigint | null {
  const clean = raw.replace(/^\[|\]$/g, '').split('%')[0]!.toLowerCase();
  if (!clean.includes(':')) return null;

  // Handle embedded dotted IPv4 tail (e.g. ::ffff:127.0.0.1 or 64:ff9b::10.0.0.1)
  let normalized = clean;
  const lastColon = normalized.lastIndexOf(':');
  const tail = normalized.slice(lastColon + 1);
  if (tail.includes('.')) {
    const v4 = parseIpv4Uint32(tail);
    if (v4 === null) return null;
    const hi = ((v4 >>> 16) & 0xffff).toString(16);
    const lo = (v4 & 0xffff).toString(16);
    normalized = `${normalized.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const dblSplit = normalized.split('::');
  if (dblSplit.length > 2) return null;
  const left = dblSplit[0] ? dblSplit[0].split(':') : [];
  const right = dblSplit.length === 2 && dblSplit[1] ? dblSplit[1].split(':') : [];
  const missing = 8 - (left.length + right.length);
  if (dblSplit.length === 1 && missing !== 0) return null;
  if (dblSplit.length === 2 && missing < 0) return null;

  const groups = [...left, ...Array<string>(missing).fill('0'), ...right];
  if (groups.length !== 8) return null;
  let result = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    result = (result << 16n) | BigInt(parseInt(g, 16));
  }
  return result;
}

function ipv6InCidr(ip: bigint, baseStr: string, prefixLen: number): boolean {
  const base = parseIpv6BigInt(baseStr);
  if (base === null) return false;
  const shift = BigInt(128 - prefixLen);
  return (ip >> shift) === (base >> shift);
}

const BLOCKED_IPV6_CIDRS: Array<[string, number]> = [
  ['::', 128],             // Unspecified
  ['::1', 128],            // Loopback
  ['::ffff:0:0', 96],      // IPv4-mapped IPv6
  ['::ffff:0:0:0', 96],    // IPv4-translated
  ['64:ff9b::', 96],       // NAT64 Well-Known Prefix
  ['64:ff9b:1::', 48],     // NAT64 Local-Use
  ['100::', 64],           // Discard-Only RFC 6666
  ['2001::', 32],          // Teredo
  ['2001:db8::', 32],      // Documentation
  ['2002::', 16],          // 6to4
  ['fc00::', 7],           // Unique Local Address (fc00::/7)
  ['fe80::', 10],          // Link-Local (fe80:: - febf::)
  ['ff00::', 8]            // Multicast
];

const INTERNAL_HOST_PATTERNS: RegExp[] = [
  /^localhost$/i,
  /\.local$/i,
  /\.internal$/i,
  /\.localhost$/i,
  /\.home\.arpa$/i
];

export function isPrivateOrNonGlobalHost(hostOrIp: string): boolean {
  const clean = hostOrIp.trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  if (!clean) return true;
  if (INTERNAL_HOST_PATTERNS.some((p) => p.test(clean))) return true;

  const v4 = parseIpv4Uint32(clean);
  if (v4 !== null) {
    return BLOCKED_IPV4_CIDRS.some(([base, prefix]) => ipv4InCidr(v4, base, prefix));
  }

  const v6 = parseIpv6BigInt(clean);
  if (v6 !== null) {
    return BLOCKED_IPV6_CIDRS.some(([base, prefix]) => ipv6InCidr(v6, base, prefix));
  }

  return false;
}

export function validateExternalAgentUrl(rawUrl: string): { valid: boolean; reason?: string } {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { valid: false, reason: 'Invalid URL format.' };
  }
  if (parsed.protocol !== 'https:') {
    return { valid: false, reason: 'SSRF GUARD: External agents MUST use HTTPS (plain HTTP rejected).' };
  }
  if (parsed.username || parsed.password) {
    return { valid: false, reason: 'SSRF GUARD: Embedded credentials in URL are prohibited.' };
  }
  const host = parsed.hostname.toLowerCase();
  if (isPrivateOrNonGlobalHost(host)) {
    return {
      valid: false,
      reason: `SSRF GUARD: Private, loopback, CGNAT, link-local, multicast, or internal host rejected (${host}).`
    };
  }
  if (parsed.port && !['443', '8443'].includes(parsed.port)) {
    return { valid: false, reason: `SSRF GUARD: Non-standard HTTPS port rejected (${parsed.port}).` };
  }
  return { valid: true };
}

export class BruteForceGuard {
  private readonly failures = new Map<string, number[]>();

  constructor(
    private readonly maxFailures = 5,
    private readonly windowMs = 15 * 60_000,
    private readonly maxTrackedKeys = 10_000
  ) {}

  public isLocked(key: string, now = Date.now()): { locked: boolean; retryAfterMs: number } {
    const existing = this.failures.get(key);
    if (!existing) return { locked: false, retryAfterMs: 0 };
    const cutoff = now - this.windowMs;
    const recent = existing.filter((t) => t > cutoff);
    if (recent.length === 0) {
      this.failures.delete(key);
      return { locked: false, retryAfterMs: 0 };
    }
    this.failures.set(key, recent);
    if (recent.length >= this.maxFailures) {
      return { locked: true, retryAfterMs: Math.max(0, (recent[0] ?? now) + this.windowMs - now) };
    }
    return { locked: false, retryAfterMs: 0 };
  }

  public recordFailure(key: string, now = Date.now()): void {
    if (this.failures.size >= this.maxTrackedKeys && !this.failures.has(key)) {
      const oldestKey = this.failures.keys().next().value;
      if (oldestKey) this.failures.delete(oldestKey);
    }
    const cutoff = now - this.windowMs;
    const recent = (this.failures.get(key) ?? []).filter((t) => t > cutoff);
    recent.push(now);
    this.failures.set(key, recent);
  }

  public recordSuccess(key: string): void {
    this.failures.delete(key);
  }
}
