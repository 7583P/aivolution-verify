import {
  canonicalizeJson,
  deriveAipKeyId,
  sha256Hex,
  signEd25519Bytes,
  verifyEd25519Bytes,
  type PoiEd25519Signer
} from '@aivolution-verify/poi';
import {
  AGENT_ECONOMY_PROTOCOL_VERSION,
  AGENT_MANIFEST_VERSION,
  type A2AAgentCard,
  type AgentAvailability,
  type AgentEconomicLimits,
  type AgentIdentityManifest,
  type AgentPermissionSet,
  type AgentSpecialization,
  type Erc8004RegistrationFile
} from './types.js';

const MANIFEST_DOMAIN_PREFIX = 'AIVOLUTION-AGENT-IDENTITY-V0.2\n';

const VALID_SPECIALIZATIONS: ReadonlySet<AgentSpecialization> = new Set([
  'software-verify',
  'security-audit',
  'gamedev-qa',
  'ui-review',
  'data-analysis',
  'blockchain-verify',
  'orchestration',
  'general-automation'
]);

export function isValidSpecialization(v: unknown): v is AgentSpecialization {
  return typeof v === 'string' && VALID_SPECIALIZATIONS.has(v as AgentSpecialization);
}

function clampFiniteInt(val: unknown, fallback: number, min: number, max: number): number {
  const n = typeof val === 'number' ? val : Number(val);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, Math.floor(n)));
}

/**
 * Pure isomorphic SSRF guard for external agent endpoints (Audit V08-H3 hardened):
 * - Strictly requires https:// on standard port 443 with no embedded credentials.
 * - Strips trailing FQDN dots (prevents `localhost.` / `metadata.google.internal.` bypass).
 * - Blocks ALL raw IPv6 and raw IPv4 literals (eliminating link-local, multicast, NAT64, 6to4, RFC 1918/6890).
 * - Allows clean public DNS hostnames including legitimate `fd.io`/`fc.*` domains.
 */
export function validateAuthorizedEndpoint(rawUrl: string | null | undefined): {
  valid: boolean;
  normalized?: string;
  error?: string;
} {
  if (!rawUrl || !rawUrl.trim()) {
    return { valid: true };
  }
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { valid: false, error: 'Malformed agent endpoint URL.' };
  }
  if (parsed.protocol !== 'https:') {
    return { valid: false, error: 'External agent endpoint must strictly use https://.' };
  }
  if (parsed.username || parsed.password) {
    return { valid: false, error: 'Credentials embedded in endpoint URL are forbidden.' };
  }
  if (parsed.port && parsed.port !== '443') {
    return { valid: false, error: 'Only standard HTTPS port 443 is permitted for external agent endpoints.' };
  }
  // Strip trailing dots and IPv6 brackets (Audit V08-H3 fix)
  const rawHost = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  const host = rawHost.replace(/\.+$/, '');
  if (
    !host ||
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.arpa') ||
    host === 'metadata.google.internal' ||
    host.includes(':')
  ) {
    return { valid: false, error: `SSRF blocked: private, IPv6 literal, or reserved hostname '${rawHost}' is forbidden.` };
  }

  // Block ALL raw IPv4 / octal / hex / integer IP literals (require public DNS hostnames)
  if (
    /^(\d{1,3}\.){3}\d{1,3}$/.test(host) ||
    /^\d+$/.test(host) ||
    /^0x[0-9a-f]+$/i.test(host) ||
    /^0[0-7]+\./.test(host) ||
    !host.includes('.')
  ) {
    return { valid: false, error: `SSRF blocked: raw IP or single-label hostname '${rawHost}' is forbidden.` };
  }
  return { valid: true, normalized: parsed.toString() };
}

function unsignedManifestPayload(
  m: Omit<AgentIdentityManifest, 'manifestSha256' | 'signatureBase64'>
): Omit<AgentIdentityManifest, 'manifestSha256' | 'signatureBase64'> {
  return {
    manifestVersion: m.manifestVersion,
    agentId: m.agentId,
    name: m.name,
    description: m.description,
    ownerId: m.ownerId,
    ownerName: m.ownerName,
    publicKeySpkiBase64: m.publicKeySpkiBase64,
    keyId: m.keyId,
    declaredCapabilities: [...m.declaredCapabilities].sort(),
    verifiedCapabilities: [...m.verifiedCapabilities].sort(),
    version: m.version,
    runtime: m.runtime,
    model: m.model ?? null,
    specialization: m.specialization,
    authorizedEndpoint: m.authorizedEndpoint ?? null,
    status: m.status,
    availability: m.availability,
    estimatedEtaMinutes: m.estimatedEtaMinutes,
    permissions: m.permissions,
    economicLimits: m.economicLimits,
    revocation: m.revocation,
    isDemo: m.isDemo,
    originLabel: m.originLabel,
    createdAt: m.createdAt,
    updatedAt: m.updatedAt
  };
}

export interface CreateAgentManifestInput {
  agentId: string;
  name: string;
  description: string;
  ownerId: string;
  ownerName: string;
  signer: PoiEd25519Signer;
  declaredCapabilities: string[];
  verifiedCapabilities?: string[];
  version?: string;
  runtime?: string;
  model?: string | null;
  specialization: AgentSpecialization;
  authorizedEndpoint?: string | null;
  availability?: AgentAvailability;
  estimatedEtaMinutes?: number;
  permissions?: Partial<AgentPermissionSet>;
  economicLimits?: Partial<AgentEconomicLimits>;
  isDemo?: boolean;
  originLabel?: 'PRODUCTION_SANDBOX' | 'DEMO' | 'TEST';
}

export async function createAgentManifest(input: CreateAgentManifestInput): Promise<AgentIdentityManifest> {
  if (!input.agentId || !/^[a-z0-9][a-z0-9_-]{2,63}$/.test(input.agentId)) {
    throw new Error('Invalid agentId: must be 3-64 lowercase alphanumeric, dash, or underscore chars.');
  }
  if (!input.name || input.name.trim().length < 2) {
    throw new Error('Agent name must be at least 2 characters.');
  }
  if (!input.ownerId || input.ownerId.trim().length < 2) {
    throw new Error('Agent ownerId is required.');
  }
  if (!isValidSpecialization(input.specialization)) {
    throw new Error(`Invalid specialization '${String(input.specialization)}'.`);
  }
  const epCheck = validateAuthorizedEndpoint(input.authorizedEndpoint);
  if (!epCheck.valid) {
    throw new Error(epCheck.error ?? 'Invalid authorizedEndpoint.');
  }
  const nowIso = new Date().toISOString();
  const declared = Array.from(
    new Set(
      input.declaredCapabilities
        .map((c) => c.trim().toLowerCase())
        .filter((c) => c.length >= 2 && c.length <= 48)
    )
  ).slice(0, 20);
  if (declared.length === 0) {
    throw new Error('At least one declared capability is required.');
  }
  const verified = Array.from(
    new Set(
      (input.verifiedCapabilities ?? [])
        .map((c) => c.trim().toLowerCase())
        .filter((c) => declared.includes(c))
    )
  );

  const permissions: AgentPermissionSet = {
    canExecuteTasks: input.permissions?.canExecuteTasks ?? true,
    canVerifyEvidence: input.permissions?.canVerifyEvidence ?? false,
    canDelegateSubtasks: input.permissions?.canDelegateSubtasks ?? false,
    canRequestSettlement: input.permissions?.canRequestSettlement ?? true,
    maxDelegationDepth: clampFiniteInt(input.permissions?.maxDelegationDepth, 1, 0, 3),
    allowedSpecializations:
      input.permissions?.allowedSpecializations && input.permissions.allowedSpecializations.length > 0
        ? input.permissions.allowedSpecializations.filter(isValidSpecialization)
        : [input.specialization]
  };

  const pricePerTask = clampFiniteInt(input.economicLimits?.pricePerTaskAiv, 15, 1, 500);
  const maxTaskBudget = clampFiniteInt(input.economicLimits?.maxTaskBudgetAiv, 100, pricePerTask, 1000);
  const dailyLimit = clampFiniteInt(input.economicLimits?.dailySpendLimitAiv, 300, maxTaskBudget, 5000);
  const monthlyLimit = clampFiniteInt(input.economicLimits?.monthlySpendLimitAiv, 3000, dailyLimit, 50_000);
  const humanThreshold = clampFiniteInt(input.economicLimits?.humanApprovalThresholdAiv, 50, 1, maxTaskBudget);

  const unsigned = unsignedManifestPayload({
    manifestVersion: AGENT_MANIFEST_VERSION,
    agentId: input.agentId,
    name: input.name.trim().slice(0, 80),
    description: input.description.trim().slice(0, 400),
    ownerId: input.ownerId.trim().slice(0, 64),
    ownerName: input.ownerName.trim().slice(0, 80),
    publicKeySpkiBase64: input.signer.publicKeySpkiBase64,
    keyId: input.signer.keyId,
    declaredCapabilities: declared,
    verifiedCapabilities: verified,
    version: (input.version ?? '1.0.0').trim().slice(0, 24),
    runtime: (input.runtime ?? 'aivolution-deterministic-runtime').trim().slice(0, 64),
    model: input.model ? input.model.trim().slice(0, 80) : null,
    specialization: input.specialization,
    authorizedEndpoint: epCheck.normalized ?? null,
    status: 'ACTIVE',
    availability: input.availability ?? 'AVAILABLE',
    estimatedEtaMinutes: clampFiniteInt(input.estimatedEtaMinutes, 5, 1, 1440),
    permissions,
    economicLimits: {
      pricePerTaskAiv: pricePerTask,
      maxTaskBudgetAiv: maxTaskBudget,
      dailySpendLimitAiv: dailyLimit,
      monthlySpendLimitAiv: monthlyLimit,
      humanApprovalThresholdAiv: humanThreshold,
      ledgerMode: 'SANDBOX_EXPERIMENTAL'
    },
    revocation: { revoked: false, revokedAt: null, reason: null, revokedBy: null },
    isDemo: Boolean(input.isDemo),
    originLabel: input.originLabel ?? (input.isDemo ? 'DEMO' : 'PRODUCTION_SANDBOX'),
    createdAt: nowIso,
    updatedAt: nowIso
  });

  const canonical = canonicalizeJson(unsigned);
  const manifestSha256 = await sha256Hex(canonical);
  const msgBytes = new TextEncoder().encode(MANIFEST_DOMAIN_PREFIX + canonical);
  const signatureBase64 = await signEd25519Bytes(input.signer.privateKey, msgBytes);

  return {
    ...unsigned,
    manifestSha256,
    signatureBase64
  };
}

export async function verifyAgentManifest(manifest: AgentIdentityManifest): Promise<{
  valid: boolean;
  errors: string[];
}> {
  const errors: string[] = [];
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) {
    return { valid: false, errors: ['Manifest must be a JSON object.'] };
  }
  if (manifest.manifestVersion !== AGENT_MANIFEST_VERSION) {
    errors.push(`Unsupported manifestVersion '${String(manifest.manifestVersion)}'.`);
  }
  if (typeof manifest.agentId !== 'string' || !/^[a-z0-9][a-z0-9_-]{2,63}$/.test(manifest.agentId)) {
    errors.push(`Invalid agentId '${String(manifest.agentId)}'.`);
  }
  if (typeof manifest.ownerId !== 'string' || manifest.ownerId.trim().length < 2) {
    errors.push('Missing or invalid ownerId.');
  }
  if (!isValidSpecialization(manifest.specialization)) {
    errors.push(`Invalid specialization '${String(manifest.specialization)}'.`);
  }
  const hasValidDeclaredCaps =
    Array.isArray(manifest.declaredCapabilities) &&
    manifest.declaredCapabilities.every((c) => typeof c === 'string');
  if (!hasValidDeclaredCaps) {
    errors.push('Missing or invalid declaredCapabilities (must be an array of strings).');
  }
  const hasValidVerifiedCaps =
    Array.isArray(manifest.verifiedCapabilities) &&
    manifest.verifiedCapabilities.every((c) => typeof c === 'string');
  if (!hasValidVerifiedCaps) {
    errors.push('Missing or invalid verifiedCapabilities (must be an array of strings).');
  }
  const epCheck = validateAuthorizedEndpoint(manifest.authorizedEndpoint);
  if (!epCheck.valid) {
    errors.push(epCheck.error ?? 'Invalid authorizedEndpoint.');
  }
  if (manifest.revocation?.revoked || manifest.status === 'REVOKED') {
    errors.push('Agent identity is revoked.');
  }
  if (!manifest.economicLimits || manifest.economicLimits.ledgerMode !== 'SANDBOX_EXPERIMENTAL') {
    errors.push('Non-sandbox ledgerMode is forbidden in V0.8 (NOT_MAINNET_READY).');
  } else {
    const el = manifest.economicLimits;
    if (!Number.isInteger(el.pricePerTaskAiv) || el.pricePerTaskAiv < 1 || el.pricePerTaskAiv > 500) {
      errors.push(`Out-of-bounds pricePerTaskAiv '${String(el.pricePerTaskAiv)}' (must be integer 1..500).`);
    }
    if (!Number.isInteger(el.maxTaskBudgetAiv) || el.maxTaskBudgetAiv < el.pricePerTaskAiv || el.maxTaskBudgetAiv > 1000) {
      errors.push('Invalid maxTaskBudgetAiv bounds.');
    }
    if (!Number.isInteger(el.dailySpendLimitAiv) || el.dailySpendLimitAiv < el.maxTaskBudgetAiv || el.dailySpendLimitAiv > 5000) {
      errors.push('Invalid dailySpendLimitAiv bounds.');
    }
    if (!Number.isInteger(el.monthlySpendLimitAiv) || el.monthlySpendLimitAiv < el.dailySpendLimitAiv || el.monthlySpendLimitAiv > 50_000) {
      errors.push('Invalid monthlySpendLimitAiv bounds.');
    }
    if (!Number.isInteger(el.humanApprovalThresholdAiv) || el.humanApprovalThresholdAiv < 1 || el.humanApprovalThresholdAiv > el.maxTaskBudgetAiv) {
      errors.push('Invalid humanApprovalThresholdAiv bounds.');
    }
  }
  if (
    !manifest.permissions ||
    !Number.isInteger(manifest.permissions.maxDelegationDepth) ||
    manifest.permissions.maxDelegationDepth < 0 ||
    manifest.permissions.maxDelegationDepth > 3
  ) {
    errors.push('Invalid permissions.maxDelegationDepth (must be integer 0..3).');
  }

  // Verify keyId strictly binds to SPKI DER SHA-256 prefix (matches @aivolution-verify/poi binding)
  if (typeof manifest.publicKeySpkiBase64 !== 'string' || manifest.publicKeySpkiBase64.length === 0) {
    errors.push('Missing or invalid publicKeySpkiBase64.');
  } else {
    try {
      const expectedKeyId = await deriveAipKeyId(manifest.publicKeySpkiBase64);
      if (manifest.keyId !== expectedKeyId) {
        errors.push(`keyId '${manifest.keyId}' does not match SPKI public key digest '${expectedKeyId}'.`);
      }
    } catch {
      errors.push('Invalid base64 SPKI public key.');
    }
  }

  if (typeof manifest.signatureBase64 !== 'string' || manifest.signatureBase64.length === 0) {
    errors.push('Missing or invalid signatureBase64.');
  }

  if (!hasValidDeclaredCaps || !hasValidVerifiedCaps || typeof manifest.publicKeySpkiBase64 !== 'string' || typeof manifest.signatureBase64 !== 'string') {
    return { valid: false, errors };
  }

  const unsigned = unsignedManifestPayload(manifest);
  const canonical = canonicalizeJson(unsigned);
  const computedSha = await sha256Hex(canonical);
  if (computedSha !== manifest.manifestSha256) {
    errors.push('Manifest SHA-256 digest mismatch (possible tampering).');
  }
  const msgBytes = new TextEncoder().encode(MANIFEST_DOMAIN_PREFIX + canonical);
  const sigOk = await verifyEd25519Bytes(manifest.publicKeySpkiBase64, msgBytes, manifest.signatureBase64);
  if (!sigOk) {
    errors.push('Ed25519 manifest signature verification failed.');
  }

  return { valid: errors.length === 0, errors };
}

/**
 * Exports an A2A v1.0-compatible Agent Card (`/.well-known/agent-card.json` & `/.well-known/agent.json`).
 */
export function exportA2AAgentCard(
  manifest: AgentIdentityManifest,
  baseUrl = 'https://aivolution.pages.dev'
): A2AAgentCard {
  return {
    name: manifest.name,
    description: manifest.description,
    version: manifest.version,
    supportedInterfaces: [
      {
        url: manifest.authorizedEndpoint ?? `${baseUrl}/api/economy/agents/${encodeURIComponent(manifest.agentId)}`,
        protocolBinding: 'HTTP+JSON',
        protocolVersion: '1.0'
      }
    ],
    capabilities: {
      streaming: false,
      pushNotifications: false,
      stateTransitionHistory: true
    },
    skills: manifest.declaredCapabilities.map((cap) => ({
      id: cap,
      name: cap.replace(/[-_]/g, ' '),
      description: manifest.verifiedCapabilities.includes(cap)
        ? `PoI-verified capability (${manifest.specialization})`
        : `Declared capability (${manifest.specialization}; pending independent verification)`,
      tags: [manifest.specialization, manifest.verifiedCapabilities.includes(cap) ? 'poi-verified' : 'declared']
    })),
    securitySchemes: {
      aivolutionSession: {
        type: 'http',
        description: 'Authenticated isolated sandbox session + Ed25519 Proof of Intelligence signatures.'
      }
    },
    'x-aivolution': {
      protocol: AGENT_ECONOMY_PROTOCOL_VERSION,
      agentId: manifest.agentId,
      keyId: manifest.keyId,
      specialization: manifest.specialization,
      verifiedCapabilities: manifest.verifiedCapabilities,
      ledgerMode: 'SANDBOX_EXPERIMENTAL',
      releaseGate: 'NOT_MAINNET_READY',
      isDemo: manifest.isDemo
    }
  };
}

/**
 * Exports an ERC-8004 Trustless Agents compatible off-chain Agent Registration JSON
 * without requiring EVM gas or Mainnet contract deployment ($0.00 USD).
 */
export function exportErc8004Registration(
  manifest: AgentIdentityManifest,
  baseUrl = 'https://aivolution.pages.dev'
): Erc8004RegistrationFile {
  return {
    type: 'https://eips.ethereum.org/EIPS/eip-8004#registration-v1',
    name: manifest.name,
    description: manifest.description,
    active: manifest.status === 'ACTIVE' && !manifest.revocation.revoked,
    services: [
      {
        name: 'A2A',
        endpoint: `${baseUrl}/.well-known/agent-card.json`,
        version: '1.0'
      },
      {
        name: 'MCP',
        endpoint: 'stdio://@aivolution-verify/mcp',
        version: '0.8.0'
      },
      {
        name: 'REST',
        endpoint: `${baseUrl}/api/economy/agents/${encodeURIComponent(manifest.agentId)}`,
        version: '0.8.0'
      }
    ],
    supportedTrust: ['poi-deterministic', 'reputation-v0.2', 'human-review'],
    aivolutionAgentId: manifest.agentId,
    keyId: manifest.keyId,
    networkStatus: 'OFFCHAIN_COMPATIBLE_ONLY_NOT_MAINNET'
  };
}
