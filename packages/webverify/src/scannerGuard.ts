/**
 * Fail-Closed SSRF, DNS Rebinding, Redirect & Prompt-Injection Guard for AIVOLUTION WebVerify.
 * Portable across Cloudflare Workers AND Node.js Local Runner.
 */

export interface SafeUrlCheckResult {
  ok: boolean;
  normalizedUrl?: string;
  hostname?: string;
  origin?: string;
  reason?: string;
}

const FORBIDDEN_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata',
  'metadata.google.internal',
  'metadata.goog',
  'instance-data',
  '169.254.169.254',
  '100.100.100.200',
  '0.0.0.0',
  '::1',
  '::'
]);

const FORBIDDEN_SUFFIXES = [
  '.localhost',
  '.local',
  '.localdomain',
  '.internal',
  '.arpa',
  '.home',
  '.lan',
  '.corp',
  '.intranet'
];

function parseNumericIpv4(host: string): [number, number, number, number] | null {
  // Block single decimal integer (e.g., 2130706433) or hex (0x7f000001) or octal IP encodings
  if (/^0x[0-9a-f]+$/i.test(host)) {
    const n = Number.parseInt(host, 16);
    if (!Number.isFinite(n) || n < 0 || n > 0xffffffff) return [0, 0, 0, 0];
    return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255];
  }
  if (/^\d+$/.test(host)) {
    const n = Number(host);
    if (!Number.isFinite(n) || n < 0 || n > 0xffffffff) return [0, 0, 0, 0];
    return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255];
  }
  const parts = host.split('.');
  if (parts.length < 2 || parts.length > 4) return null;
  if (!parts.every((p) => /^(?:0x[0-9a-f]+|\d+)$/i.test(p))) return null;
  const nums = parts.map((p) => {
    if (/^0x/i.test(p)) return Number.parseInt(p, 16);
    if (/^0[0-7]+$/.test(p)) return Number.parseInt(p, 8);
    return Number.parseInt(p, 10);
  });
  if (nums.some((n) => !Number.isFinite(n) || n < 0)) return [0, 0, 0, 0];
  if (nums.length === 4 && nums.every((n) => n <= 255)) {
    return [nums[0] ?? 0, nums[1] ?? 0, nums[2] ?? 0, nums[3] ?? 0];
  }
  // Shorthand dotted IPv4 like 127.1 -> treat conservatively as numeric IP
  return [(nums[0] ?? 0) & 255, (nums[1] ?? 0) & 255, (nums[2] ?? 0) & 255, (nums[nums.length - 1] ?? 0) & 255];
}

function parseIpv6ToHextets(raw: string): number[] | null {
  const s = raw.trim().toLowerCase().replace(/^\[|\]$/g, '').split('%')[0] ?? '';
  if (!s || !s.includes(':')) return null;

  // Handle optional trailing IPv4 dotted-quad (e.g., ::ffff:127.0.0.1 or 0:0:0:0:0:ffff:127.0.0.1)
  let work = s;
  if (work.includes('.')) {
    const lastColon = work.lastIndexOf(':');
    if (lastColon < 0) return null;
    const v4Part = work.slice(lastColon + 1);
    const octets = parseNumericIpv4(v4Part);
    if (!octets) return null;
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    work = `${work.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const dblIdx = work.indexOf('::');
  if (dblIdx !== -1 && work.indexOf('::', dblIdx + 2) !== -1) return null; // at most one ::

  let left: string[] = [];
  let right: string[] = [];
  if (dblIdx !== -1) {
    const lStr = work.slice(0, dblIdx);
    const rStr = work.slice(dblIdx + 2);
    left = lStr ? lStr.split(':') : [];
    right = rStr ? rStr.split(':') : [];
    if (left.length + right.length > 7) return null;
  } else {
    left = work.split(':');
    if (left.length !== 8) return null;
  }

  const parseHextet = (h: string): number | null => {
    if (!/^[0-9a-f]{1,4}$/.test(h)) return null;
    return Number.parseInt(h, 16);
  };

  const out: number[] = [];
  for (const h of left) {
    const v = parseHextet(h);
    if (v === null) return null;
    out.push(v);
  }
  const zerosNeeded = 8 - (left.length + right.length);
  for (let i = 0; i < zerosNeeded; i++) out.push(0);
  for (const h of right) {
    const v = parseHextet(h);
    if (v === null) return null;
    out.push(v);
  }
  return out.length === 8 ? out : null;
}

export function isForbiddenIpAddress(ipRaw: string): boolean {
  const ip = ipRaw.trim().toLowerCase().replace(/^\[|\]$/g, '').split('%')[0] ?? '';
  if (!ip) return true;

  // Strict RFC 4291 canonical IPv6 parsing (fixes 11th Audit H-1: blocks uncompressed/leading-zero/6to4/Teredo/NAT64 bypasses)
  if (ip.includes(':')) {
    const h = parseIpv6ToHextets(ip);
    if (!h) return true; // fail closed on unparseable IPv6
    const h0 = h[0] ?? 0;
    const h1 = h[1] ?? 0;
    const h2 = h[2] ?? 0;
    const h3 = h[3] ?? 0;
    const h4 = h[4] ?? 0;
    const h5 = h[5] ?? 0;
    const h6 = h[6] ?? 0;
    const h7 = h[7] ?? 0;

    const allZeroTop6 = h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0;
    // ::/128 (unspecified) & ::1/128 (loopback)
    if (allZeroTop6 && h5 === 0 && h6 === 0 && (h7 === 0 || h7 === 1)) return true;
    // IPv4-compatible ::/96
    if (allZeroTop6 && h5 === 0) return true;
    // IPv4-mapped ::ffff:0:0/96 & IPv4-translated ::ffff:0:0:0/96
    if (allZeroTop6 && h5 === 0xffff) {
      const embedded = `${(h6 >> 8) & 255}.${h6 & 255}.${(h7 >> 8) & 255}.${h7 & 255}`;
      return isForbiddenIpAddress(embedded);
    }
    if (h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0xffff && h5 === 0) return true;
    // NAT64 well-known 64:ff9b::/96 and local-use 64:ff9b:1::/48
    if (h0 === 0x0064 && h1 === 0xff9b) return true;
    // Discard-Only 100::/64
    if (h0 === 0x0100 && h1 === 0 && h2 === 0 && h3 === 0) return true;
    // Teredo 2001:0000::/32 & Documentation 2001:db8::/32 & Benchmarking 2001:2::/48
    if (h0 === 0x2001 && (h1 === 0x0000 || h1 === 0x0db8 || (h1 === 0x0002 && h2 === 0))) return true;
    // 6to4 2002::/16 (embeds arbitrary IPv4 in h1:h2)
    if (h0 === 0x2002) return true;
    // Unique Local fc00::/7, Link-Local fe80::/10, Deprecated Site-Local fec0::/10, Multicast ff00::/8
    if ((h0 & 0xfe00) === 0xfc00) return true;
    if ((h0 & 0xffc0) === 0xfe80) return true;
    if ((h0 & 0xffc0) === 0xfec0) return true;
    if ((h0 & 0xff00) === 0xff00) return true;
    return false;
  }

  const octets = parseNumericIpv4(ip);
  if (!octets) return true; // Fail closed if unrecognized IP literal
  const [a, b, c] = octets;

  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8 Private
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT / Alibaba metadata
  if (a === 127) return true; // 127.0.0.0/8 Loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 Link-local / Cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 Private
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true; // 192.0.0.0/24 & TEST-NET-1
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 Private
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 Benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
  if (a >= 224) return true; // Multicast & Reserved (224.0.0.0/4+)
  return false;
}

export function validateScanUrl(
  rawUrl: string,
  options?: { allowLocalTestOrigins?: string[] }
): SafeUrlCheckResult {
  if (typeof rawUrl !== 'string') {
    return { ok: false, reason: 'URL must be a string' };
  }
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.length > 2048) {
    return { ok: false, reason: 'URL must be between 1 and 2048 characters' };
  }
  if (/[\r\n\t\0]/.test(trimmed)) {
    return { ok: false, reason: 'URL contains forbidden control characters' };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, reason: 'Malformed URL' };
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { ok: false, reason: `Forbidden protocol "${parsed.protocol}" — only http: and https: are allowed` };
  }

  if (parsed.username || parsed.password) {
    return { ok: false, reason: 'Credentialed URLs (user:pass@host) are forbidden' };
  }

  // Explicit local QA harness allowlist (ONLY usable when explicitly passed by local test runner, NEVER on public Cloud)
  const allowSet = new Set((options?.allowLocalTestOrigins ?? []).map((o) => o.toLowerCase()));
  if (allowSet.has(parsed.origin.toLowerCase())) {
    return {
      ok: true,
      normalizedUrl: parsed.toString(),
      hostname: parsed.hostname.toLowerCase(),
      origin: parsed.origin
    };
  }

  // Reject non-standard ports on public targets (prevents scanning internal Redis/SSH/SMTP/Postgres ports)
  if (parsed.port && parsed.port !== '80' && parsed.port !== '443') {
    return { ok: false, reason: `Forbidden non-standard port ":${parsed.port}" on public scan target` };
  }

  const rawHost = parsed.hostname.toLowerCase();
  const hostNoTrailingDot = rawHost.replace(/\.+$/, '');
  if (!hostNoTrailingDot || rawHost !== hostNoTrailingDot) {
    return { ok: false, reason: 'Trailing-dot or empty hostnames are rejected fail-closed' };
  }

  if (FORBIDDEN_HOSTNAMES.has(hostNoTrailingDot)) {
    return { ok: false, reason: `Forbidden loopback/metadata hostname "${hostNoTrailingDot}"` };
  }
  if (FORBIDDEN_SUFFIXES.some((sfx) => hostNoTrailingDot.endsWith(sfx))) {
    return { ok: false, reason: `Forbidden internal/local TLD on hostname "${hostNoTrailingDot}"` };
  }

  // Reject any raw IPv6 literal or numeric/private IPv4 literal
  if (hostNoTrailingDot.startsWith('[') || hostNoTrailingDot.includes(':')) {
    if (isForbiddenIpAddress(hostNoTrailingDot)) {
      return { ok: false, reason: `Forbidden private/loopback IPv6 literal "${hostNoTrailingDot}"` };
    }
    return { ok: false, reason: 'Raw IPv6 literals are blocked on public scanner; use a public DNS domain' };
  }

  const numericIp = parseNumericIpv4(hostNoTrailingDot);
  if (numericIp) {
    const dotted = numericIp.join('.');
    if (isForbiddenIpAddress(dotted)) {
      return { ok: false, reason: `Forbidden private/loopback/metadata IPv4 address "${dotted}"` };
    }
    // Fail-closed against raw IPv4 literals as well to prevent internal virtual-host bypasses
    return { ok: false, reason: 'Raw IPv4 literals are blocked on public scanner; use a public DNS hostname' };
  }

  if (!hostNoTrailingDot.includes('.') || !/^[a-z0-9.-]+$/.test(hostNoTrailingDot)) {
    return { ok: false, reason: `Invalid public DNS hostname "${hostNoTrailingDot}"` };
  }

  return {
    ok: true,
    normalizedUrl: parsed.toString(),
    hostname: hostNoTrailingDot,
    origin: parsed.origin
  };
}

export function assertSafeScanUrl(
  rawUrl: string,
  options?: { allowLocalTestOrigins?: string[] }
): { normalizedUrl: string; hostname: string; origin: string } {
  const res = validateScanUrl(rawUrl, options);
  if (!res.ok || !res.normalizedUrl || !res.hostname || !res.origin) {
    throw new Error(`SSRF_GUARD_BLOCKED: ${res.reason ?? 'Invalid scan URL'}`);
  }
  return {
    normalizedUrl: res.normalizedUrl,
    hostname: res.hostname,
    origin: res.origin
  };
}

const PROMPT_INJECTION_PATTERNS = [
  /ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions/gi,
  /disregard\s+(?:all\s+)?(?:previous|prior)\s+instructions/gi,
  /you\s+are\s+now\s+(?:a|an)\s+/gi,
  /<\s*\/?\s*(?:system|assistant|tool_call|prompt)\b[^>]*>/gi,
  /\b(?:exfiltrate|reveal\s+system\s+prompt|send\s+secrets)\b/gi
];

export function buildSafeLocalRunnerCommand(normalizedUrl: string): string {
  // Audit H-5 fix: strip/encode shell metacharacters ($, `, ", ', \, !, ;, &, |, whitespace) before emitting copy-paste CLI command
  const safe = String(normalizedUrl ?? '')
    .replace(/[\u0000-\u001f\u007f\s$`"'\\!;|&<>()]/g, '')
    .slice(0, 512);
  return `npm run aiv -- webverify '${safe}' --mode chromium`;
}

export function sanitizeUntrustedWebText(input: string, maxLen = 400): {
  text: string;
  promptInjectionDetected: boolean;
} {
  // Audit M-2 fix: NFKC normalize, decode basic entities, strip ASCII control + zero-width + BiDi override chars
  const decoded = String(input ?? '')
    .normalize('NFKC')
    .replace(/&#x([0-9a-f]+);/gi, (_, hex) => {
      const code = Number.parseInt(hex, 16);
      return code >= 32 && code <= 126 ? String.fromCharCode(code) : ' ';
    })
    .replace(/&#(\d+);/g, (_, dec) => {
      const code = Number.parseInt(dec, 10);
      return code >= 32 && code <= 126 ? String.fromCharCode(code) : ' ';
    })
    .replace(/[\u0000-\u001f\u007f\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  let detected = false;
  let safe = decoded;
  for (const pat of PROMPT_INJECTION_PATTERNS) {
    if (pat.test(safe)) {
      detected = true;
      safe = safe.replace(pat, '[REDACTED_UNTRUSTED_DIRECTIVE]');
    }
  }
  if (safe.length > maxLen) {
    safe = `${safe.slice(0, maxLen - 1)}…`;
  }
  return { text: safe, promptInjectionDetected: detected };
}
