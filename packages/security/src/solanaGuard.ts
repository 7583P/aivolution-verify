const BASE58_REGEX = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;

export type AllowedCluster = 'devnet' | 'testnet' | 'localnet';

const ALLOWED_DEVNET_HOSTS = new Set([
  'api.devnet.solana.com',
  'api.testnet.solana.com',
  'localhost',
  '127.0.0.1'
]);

export function isValidSolanaAddress(address: string): boolean {
  if (typeof address !== 'string') return false;
  const trimmed = address.trim();
  return BASE58_REGEX.test(trimmed);
}

/**
 * Strict URL-parsed Devnet-only RPC guard (fixes substring bypass H-1).
 * Requires https: for remote endpoints (http: allowed ONLY on exact localhost/127.0.0.1)
 * and rejects any mainnet host or unrecognized RPC domain.
 */
export function assertDevnetOnlyRpc(rpcUrl: string): void {
  let parsed: URL;
  try {
    parsed = new URL(rpcUrl.trim());
  } catch {
    throw new Error(`SECURITY BLOCK: Invalid RPC URL (${rpcUrl}).`);
  }

  if (parsed.username || parsed.password) {
    throw new Error('SECURITY BLOCK: Embedded credentials in RPC URL are forbidden.');
  }

  const host = parsed.hostname.toLowerCase();
  if (host.includes('mainnet')) {
    throw new Error(
      `SECURITY BLOCK: Mainnet RPC hostname rejected (${host}). AIVOLUTION is strictly restricted to Solana Devnet.`
    );
  }

  const isLocal = host === 'localhost' || host === '127.0.0.1';
  if (isLocal) {
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new Error(`SECURITY BLOCK: Unsupported local RPC scheme (${parsed.protocol}).`);
    }
    return;
  }

  if (parsed.protocol !== 'https:') {
    throw new Error(
      `SECURITY BLOCK: Non-HTTPS remote RPC endpoint rejected (${rpcUrl}). Only TLS Solana Devnet RPCs are allowed.`
    );
  }

  if (parsed.port && parsed.port !== '443') {
    throw new Error(`SECURITY BLOCK: Non-standard remote RPC port rejected (${parsed.port}).`);
  }

  const isAllowlisted =
    ALLOWED_DEVNET_HOSTS.has(host) ||
    host.endsWith('.devnet.solana.com') ||
    host === 'devnet.helius-rpc.com';

  if (!isAllowlisted) {
    throw new Error(
      `SECURITY BLOCK: Unrecognized or non-allowlisted RPC host (${host}). Only official Solana Devnet RPCs are permitted.`
    );
  }
}

/**
 * Strict Devnet-only RPC guard (V12-H2): rejects testnet, localhost, 127.0.0.1, embedded credentials, and non-443 ports.
 */
export function assertStrictDevnetRpc(rpcUrl: string): void {
  assertDevnetOnlyRpc(rpcUrl);
  const parsed = new URL(rpcUrl.trim());
  const host = parsed.hostname.toLowerCase();
  if (
    host === 'localhost' ||
    host === '127.0.0.1' ||
    host === 'api.testnet.solana.com' ||
    host.includes('testnet')
  ) {
    throw new Error(`SECURITY BLOCK: Strict Devnet RPC guard rejected non-Devnet host (${host}).`);
  }
}

export function verifyCanonicalMint(candidateMint: string, canonicalMint: string): {
  valid: boolean;
  reason?: string;
} {
  if (!isValidSolanaAddress(candidateMint)) {
    return { valid: false, reason: 'Candidate mint is not a valid Base58 Solana address.' };
  }
  if (!isValidSolanaAddress(canonicalMint)) {
    return { valid: false, reason: 'Canonical mint configuration is missing or invalid.' };
  }
  if (candidateMint.trim() !== canonicalMint.trim()) {
    return {
      valid: false,
      reason: 'ASSET SPOOFING WARNING: Candidate mint address does NOT match the pinned canonical Devnet AIV mint.'
    };
  }
  return { valid: true };
}
