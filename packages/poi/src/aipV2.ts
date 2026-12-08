/**
 * Advanced AIP Protocol v0.2 (100% Backwards-Compatible with AIP v0.1).
 * Explicitly binds task, acceptance criteria, executor, verifier, evidence, artifacts, versions,
 * environment, result, timestamp, Ed25519 signature, trust level, scope & explicit limitations.
 * Never claims a valid signature proves subjective truth, never stores private data on-chain,
 * and never presents PoI as a blockchain consensus protocol.
 */
import { canonicalizeJson } from './canonical.js';

export const AIP_V2_SCHEMA_VERSION = 'aivolution.aip/v0.2';

export interface AipV2Payload {
  schemaVersion: typeof AIP_V2_SCHEMA_VERSION;
  proofId: string;
  task: {
    taskId: string;
    domain: 'webverify' | 'gameverify' | 'appverify' | 'agentverify' | 'software';
    summary: string;
  };
  acceptanceCriteria: Array<{ id: string; description: string; mandatory: boolean; passed: boolean }>;
  executor: {
    id: string;
    organization: string;
    version: string;
    publicKeySpkiBase64?: string;
  };
  verifier: {
    id: string;
    organization: string;
    version: string;
    publicKeySpkiBase64: string;
    technicalIndependence: boolean;
    organizationalIndependence: boolean;
  };
  evidence: Array<{ id: string; kind: string; sha256: string; status: string }>;
  artifacts: Array<{ name: string; sha256: string; bytes: number }>;
  environment: {
    runtime: string;
    os: string;
    hardware?: string;
    analyzerVersion: string;
  };
  result: {
    overallStatus: 'PASS' | 'FAIL' | 'WARNING' | 'BLOCKED';
    releaseApproved: boolean;
    score: number | null;
  };
  trustLevel:
    | 'L1_SELF_REPORTED'
    | 'L2_SIGNED_SELF_REPORTED'
    | 'L3_CLOUD_OR_TECH_INDEPENDENT'
    | 'L4_ORG_INDEPENDENT_OR_CI'
    | 'L5_HUMAN_AUDITED';
  scope: string;
  limitations: string[];
  disclaimers: {
    signatureProvesIntegrityOnly: true;
    privateDataOnChain: false;
    isBlockchainConsensus: false;
  };
  solanaDevnetHashAnchor?: {
    network: 'solana-devnet';
    merkleRootSha256: string;
    txSignature: string | null;
    status: 'NOT_ANCHORED' | 'ANCHORED_DEVNET_EXPERIMENTAL';
  };
  issuedAt: string;
}

export interface SignedAipV2Certificate {
  payload: AipV2Payload;
  payloadSha256: string;
  signature: {
    algorithm: 'Ed25519';
    domainSeparator: 'AIVOLUTION-AIP-V0.2';
    keyId: string;
    publicKeySpkiBase64: string;
    signatureHex: string;
  };
}

async function sha256HexAip(str: string): Promise<string> {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(str));
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function hexToBytes(hex: string): Uint8Array {
  if (!/^[a-f0-9]+$/i.test(hex) || hex.length % 2 !== 0) {
    throw new Error('Invalid hex string');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export async function signAipV2Certificate(
  payload: AipV2Payload,
  privateKey: CryptoKey,
  keyId: string,
  publicKeySpkiBase64: string
): Promise<SignedAipV2Certificate> {
  const canonical = canonicalizeJson(payload);
  const payloadSha256 = await sha256HexAip(canonical);
  const domainMsg = new TextEncoder().encode(`AIVOLUTION-AIP-V0.2\n${payloadSha256}`);
  const sigBuf = await crypto.subtle.sign('Ed25519', privateKey, domainMsg);
  return {
    payload,
    payloadSha256,
    signature: {
      algorithm: 'Ed25519',
      domainSeparator: 'AIVOLUTION-AIP-V0.2',
      keyId,
      publicKeySpkiBase64,
      signatureHex: bytesToHex(new Uint8Array(sigBuf))
    }
  };
}

export async function verifyAipV2Offline(cert: SignedAipV2Certificate): Promise<{
  valid: boolean;
  checks: Record<string, boolean>;
  errors: string[];
}> {
  const errors: string[] = [];
  const checks: Record<string, boolean> = {
    schemaVersion: cert?.payload?.schemaVersion === AIP_V2_SCHEMA_VERSION,
    algorithmAndDomain:
      cert?.signature?.algorithm === 'Ed25519' && cert?.signature?.domainSeparator === 'AIVOLUTION-AIP-V0.2',
    disclaimersIntact:
      cert?.payload?.disclaimers?.signatureProvesIntegrityOnly === true &&
      cert?.payload?.disclaimers?.privateDataOnChain === false &&
      cert?.payload?.disclaimers?.isBlockchainConsensus === false,
    digestMatchesCanonical: false,
    signatureKeyMatchesVerifier:
      Boolean(cert?.signature?.publicKeySpkiBase64) &&
      cert?.signature?.publicKeySpkiBase64 === cert?.payload?.verifier?.publicKeySpkiBase64,
    antiSelfElevation: true,
    ed25519SignatureValid: false
  };

  if (!checks.schemaVersion) errors.push('Invalid AIP v0.2 schemaVersion');
  if (!checks.algorithmAndDomain) errors.push('Invalid AIP v0.2 signature algorithm or domainSeparator');
  if (!checks.disclaimersIntact) errors.push('Mandatory epistemic/privacy disclaimers missing or altered');
  if (!checks.signatureKeyMatchesVerifier) errors.push('Signer public key does not match declared verifier public key');

  // Anti-self-elevation: case-insensitive party & org checks
  const exId = (cert?.payload?.executor?.id ?? '').trim().toLowerCase();
  const vnId = (cert?.payload?.verifier?.id ?? '').trim().toLowerCase();
  const exOrg = (cert?.payload?.executor?.organization ?? '').trim().toLowerCase();
  const vnOrg = (cert?.payload?.verifier?.organization ?? '').trim().toLowerCase();
  const sameParty =
    (Boolean(exId) && exId === vnId) ||
    (Boolean(cert?.payload?.executor?.publicKeySpkiBase64) &&
      cert.payload.executor.publicKeySpkiBase64!.trim() === (cert?.payload?.verifier?.publicKeySpkiBase64 ?? '').trim());
  const sameOrg = !exOrg || !vnOrg || exOrg === vnOrg;

  if (
    sameParty &&
    (cert.payload.trustLevel === 'L3_CLOUD_OR_TECH_INDEPENDENT' ||
      cert.payload.trustLevel === 'L4_ORG_INDEPENDENT_OR_CI' ||
      cert.payload.trustLevel === 'L5_HUMAN_AUDITED' ||
      cert.payload.verifier.technicalIndependence === true)
  ) {
    checks.antiSelfElevation = false;
    errors.push('Self-reported executor cannot elevate trustLevel to L3/L4/L5 or claim technicalIndependence');
  }
  if (
    sameOrg &&
    (cert.payload.verifier.organizationalIndependence === true ||
      cert.payload.trustLevel === 'L4_ORG_INDEPENDENT_OR_CI')
  ) {
    checks.antiSelfElevation = false;
    errors.push('Same-organization verifier cannot claim organizationalIndependence or L4_ORG_INDEPENDENT_OR_CI');
  }

  try {
    const recomputed = await sha256HexAip(canonicalizeJson(cert.payload));
    checks.digestMatchesCanonical = recomputed === cert.payloadSha256;
    if (!checks.digestMatchesCanonical) errors.push('Canonical payload SHA-256 digest mismatch (tampered payload)');

    const pubBytes = base64ToBytes(cert.signature.publicKeySpkiBase64);
    const pubKey = await crypto.subtle.importKey('spki', pubBytes, { name: 'Ed25519' }, false, ['verify']);
    const domainMsg = new TextEncoder().encode(`AIVOLUTION-AIP-V0.2\n${cert.payloadSha256}`);
    const sigBytes = hexToBytes(cert.signature.signatureHex);
    if (sigBytes.length !== 64) {
      errors.push('Invalid Ed25519 signature byte length (expected 64 bytes)');
    } else {
      checks.ed25519SignatureValid = await crypto.subtle.verify('Ed25519', pubKey, sigBytes, domainMsg);
      if (!checks.ed25519SignatureValid) errors.push('Ed25519 cryptographic signature invalid');
    }
  } catch (err) {
    errors.push(`Cryptographic verification error: ${err instanceof Error ? err.message : String(err)}`);
  }

  return {
    valid: Object.values(checks).every(Boolean) && errors.length === 0,
    checks,
    errors
  };
}
