const SENSITIVE_KEY_PATTERN = /(secret|private|seed|mnemonic|password|token|apikey|api_key|authorization|cookie)/i;
const BYTE_ARRAY_KEYPAIR_PATTERN = /\[\s*\d{1,3}(\s*,\s*\d{1,3}){31,63}\s*\]/g;
const TOKEN_PREFIX_PATTERN = /\b(gho_|ghp_|sk-[a-zA-Z0-9]{16,}|AIza[0-9A-Za-z_-]{30,}|Bearer\s+[A-Za-z0-9._-]{16,})\S*/g;

export function redactString(value: string): string {
  return value
    .replace(BYTE_ARRAY_KEYPAIR_PATTERN, '[REDACTED_KEYPAIR_BYTES]')
    .replace(TOKEN_PREFIX_PATTERN, '[REDACTED_SECRET_TOKEN]');
}

export function redactObject(data: unknown, seen = new WeakSet<object>(), depth = 0): unknown {
  if (depth > 8) return '[MAX_DEPTH]';
  if (typeof data === 'string') return redactString(data);
  if (data && typeof data === 'object') {
    if (seen.has(data)) return '[CIRCULAR_REF]';
    seen.add(data);
    if (Array.isArray(data)) {
      if (data.length >= 32 && data.length <= 64 && data.every((x) => typeof x === 'number' && x >= 0 && x <= 255)) {
        return '[REDACTED_KEYPAIR_BYTES]';
      }
      return data.map((item) => redactObject(item, seen, depth + 1));
    }
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(data)) {
      out[k] = SENSITIVE_KEY_PATTERN.test(k) ? '[REDACTED]' : redactObject(v, seen, depth + 1);
    }
    return out;
  }
  return data;
}

export function safeLog(level: 'INFO' | 'WARN' | 'ERROR', message: string, meta?: unknown): void {
  const entry = {
    ts: new Date().toISOString(),
    level,
    message: redactString(message),
    ...(meta !== undefined ? { meta: redactObject(meta) } : {})
  };
  const line = JSON.stringify(entry);
  if (level === 'ERROR') {
    console.error(line);
  } else {
    console.log(line);
  }
}
