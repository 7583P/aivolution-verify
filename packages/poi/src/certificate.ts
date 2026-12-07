import {
  PoiEd25519Signer,
  base64ToBytes,
  bytesToBase64,
  canonicalizeJson,
  deriveAipKeyId,
  dssePreAuthEncode,
  randomHex,
  sha256Hex,
  signEd25519Bytes,
  verifyEd25519Bytes,
  verifyMerkleInclusion
} from './canonical.js';
import { computePoiScore } from './scoring.js';
import {
  AIP_EPISTEMIC_NOTICE,
  AIP_INTOTO_PREDICATE_TYPE,
  AIP_SCHEMA_VERSION,
  AIP_SIGNING_DOMAIN,
  AipUnsignedPayload,
  AivolutionIntelligenceProof,
  BlockchainAnchorRef,
  DSSE_PAYLOAD_TYPE,
  DsseEnvelopeV1,
  INTOTO_STATEMENT_TYPE,
  InTotoStatementV1,
  POI_PROTOCOL_VERSION,
  PoiActorIdentity,
  PoiArtifactRef,
  PoiCodeContext,
  PoiExecutionEnvironment,
  PoiOutcome,
  PoiRequirementResult,
  PoiScoreReport,
  ReproducibilityLevel,
  VerificationResultsBundle,
  VerifierTrustTier
} from './types.js';

const VALID_OUTCOMES = new Set<PoiOutcome>([
  'VERIFIED',
  'PARTIALLY_VERIFIED',
  'INSUFFICIENT_EVIDENCE',
  'NOT_VERIFIED',
  'REJECTED'
]);

const VALID_TRUST_TIERS = new Set<VerifierTrustTier>([
  'LOCAL_SELF_REPORTED',
  'CI_ATTESTED',
  'INDEPENDENT_VERIFIER',
  'EXTERNALLY_CORROBORATED'
]);

const VALID_REPRO_LEVELS = new Set<ReproducibilityLevel>([
  'NONE',
  'DECLARED',
  'REPRODUCED_LOCAL',
  'CI_INDEPENDENT'
]);

const ALLOWED_PROOF_TOP_KEYS = new Set([
  'proofId',
  'protocolVersion',
  'schemaVersion',
  'nonce',
  'taskId',
  'visibility',
  'outcome',
  'trustTier',
  'selfVerified',
  'requester',
  'executor',
  'verifier',
  'requirements',
  'acceptanceCriteria',
  'digests',
  'artifacts',
  'codeContext',
  'environment',
  'verificationResults',
  'score',
  'reproducibilityLevel',
  'verificationCoverage',
  'limitations',
  'pendingRisks',
  'issuedAt',
  'expiresAt',
  'revocation',
  'blockchainAnchor',
  'epistemicNotice',
  'payloadSha256',
  'signature'
]);

const ALLOWED_SIGNATURE_KEYS = new Set([
  'algorithm',
  'domain',
  'keyId',
  'publicKeySpkiBase64',
  'signatureBase64'
]);

const BASE58_TX_SIG_RE = /^[1-9A-HJ-NP-Za-km-z]{64,88}$/;

export interface CreateIntelligenceProofParams {
  proofId?: string;
  taskId: string;
  visibility?: 'public' | 'private';
  requester: PoiActorIdentity;
  executor: PoiActorIdentity;
  verifier: Omit<PoiActorIdentity, 'keyId' | 'publicKeySpkiBase64'>;
  signer: PoiEd25519Signer;
  trustTier: VerifierTrustTier;
  requirements: PoiRequirementResult[];
  acceptanceCriteria: string[];
  inputsSha256: string;
  outputsSha256: string;
  artifacts: PoiArtifactRef[];
  codeContext: PoiCodeContext;
  environment: PoiExecutionEnvironment;
  verificationResults: VerificationResultsBundle;
  score: PoiScoreReport;
  reproducibilityLevel: ReproducibilityLevel;
  limitations?: string[];
  pendingRisks?: string[];
  issuedAt?: string;
  expiresAt?: string | null;
  blockchainAnchor?: BlockchainAnchorRef | null;
}

function isHexSha256(val: unknown): val is string {
  return typeof val === 'string' && /^[0-9a-f]{64}$/i.test(val);
}

function normalizeId(raw: unknown): string {
  return typeof raw === 'string' ? raw.trim().toLowerCase() : '';
}

function computeCoverage(requirements: PoiRequirementResult[]) {
  const totalRequirements = requirements.length;
  const verifiedCount = requirements.filter((r) => r.status === 'PASS').length;
  const failedCount = requirements.filter((r) => r.status === 'FAIL').length;
  const naCount = requirements.filter((r) => r.status === 'N/A').length;
  const unverifiedCount = requirements.filter((r) => r.status === 'UNVERIFIED').length;
  const applicable = totalRequirements - naCount;
  const coveragePercent =
    applicable > 0 ? Math.round((verifiedCount / applicable) * 10000) / 100 : 0;
  return {
    totalRequirements,
    verifiedCount,
    failedCount,
    naCount,
    unverifiedCount,
    coveragePercent
  };
}

function domainPrefixedBytes(canonicalPayload: string): Uint8Array {
  return new TextEncoder().encode(`${AIP_SIGNING_DOMAIN}\n${canonicalPayload}`);
}

export function extractUnsignedPayload(proof: AivolutionIntelligenceProof): AipUnsignedPayload {
  return {
    proofId: proof.proofId,
    protocolVersion: proof.protocolVersion,
    schemaVersion: proof.schemaVersion,
    nonce: proof.nonce,
    taskId: proof.taskId,
    visibility: proof.visibility,
    outcome: proof.outcome,
    trustTier: proof.trustTier,
    selfVerified: proof.selfVerified,
    requester: proof.requester,
    executor: proof.executor,
    verifier: proof.verifier,
    requirements: proof.requirements,
    acceptanceCriteria: proof.acceptanceCriteria,
    digests: proof.digests,
    artifacts: proof.artifacts,
    codeContext: proof.codeContext,
    environment: proof.environment,
    verificationResults: proof.verificationResults,
    score: proof.score,
    reproducibilityLevel: proof.reproducibilityLevel,
    verificationCoverage: proof.verificationCoverage,
    limitations: proof.limitations,
    pendingRisks: proof.pendingRisks,
    issuedAt: proof.issuedAt,
    expiresAt: proof.expiresAt,
    revocation: proof.revocation,
    blockchainAnchor: proof.blockchainAnchor,
    epistemicNotice: proof.epistemicNotice
  };
}

/**
 * Generates and signs an AIVOLUTION Intelligence Proof (AIP v0.1).
 * Automatically enforces separation-of-duties downgrade if executor === verifier
 * and enforces non-compensatory outcome boundaries from the ScoreReport.
 */
export async function createIntelligenceProof(
  params: CreateIntelligenceProofParams
): Promise<AivolutionIntelligenceProof> {
  if (!isHexSha256(params.inputsSha256) || !isHexSha256(params.outputsSha256)) {
    throw new Error('inputsSha256 and outputsSha256 must be valid 64-char hex SHA-256 digests.');
  }
  if (params.artifacts.length > 100) {
    throw new Error('Artifact list exceeds maximum cap of 100 entries.');
  }
  if (params.requirements.length > 50) {
    throw new Error('Requirements list exceeds maximum cap of 50 entries.');
  }
  for (const r of params.requirements) {
    if (r.status === 'N/A' && (!r.justification || r.justification.trim().length < 3)) {
      throw new Error(`Requirement '${r.id}' marked N/A MUST include a written justification.`);
    }
  }

  const sameActor =
    normalizeId(params.executor.id) === normalizeId(params.verifier.id) ||
    (params.executor.publicKeySpkiBase64 !== undefined &&
      params.executor.publicKeySpkiBase64 === params.signer.publicKeySpkiBase64) ||
    (params.executor.keyId !== undefined && params.executor.keyId === params.signer.keyId);

  const selfVerified = sameActor || params.trustTier === 'LOCAL_SELF_REPORTED';
  const effectiveTrustTier: VerifierTrustTier = selfVerified
    ? 'LOCAL_SELF_REPORTED'
    : params.trustTier;

  const outcome: PoiOutcome = params.score.recommendedOutcome;
  const evidenceManifestSha256 = await sha256Hex(
    canonicalizeJson({
      artifacts: params.artifacts,
      verificationResults: params.verificationResults,
      codeContext: params.codeContext
    })
  );

  const limitations = [...(params.limitations ?? [])];
  if (selfVerified && !limitations.some((l) => l.toLowerCase().includes('self-verified'))) {
    limitations.push(
      'Self-verified evidence: verifier shares execution environment or identity with executor; not independently corroborated.'
    );
  }
  if (limitations.length === 0) {
    limitations.push(
      'Verification scope is strictly bounded to the recorded requirements, tool versions, and artifact hashes.'
    );
  }

  const unsigned: AipUnsignedPayload = {
    proofId: params.proofId ?? `aip_${randomHex(12)}`,
    protocolVersion: POI_PROTOCOL_VERSION,
    schemaVersion: AIP_SCHEMA_VERSION,
    nonce: randomHex(16),
    taskId: params.taskId,
    visibility: params.visibility ?? 'public',
    outcome,
    trustTier: effectiveTrustTier,
    selfVerified,
    requester: params.requester,
    executor: params.executor,
    verifier: {
      ...params.verifier,
      keyId: params.signer.keyId,
      publicKeySpkiBase64: params.signer.publicKeySpkiBase64
    },
    requirements: params.requirements,
    acceptanceCriteria: params.acceptanceCriteria,
    digests: {
      inputsSha256: params.inputsSha256.toLowerCase(),
      outputsSha256: params.outputsSha256.toLowerCase(),
      evidenceManifestSha256
    },
    artifacts: params.artifacts,
    codeContext: params.codeContext,
    environment: params.environment,
    verificationResults: params.verificationResults,
    score: params.score,
    reproducibilityLevel: params.reproducibilityLevel,
    verificationCoverage: computeCoverage(params.requirements),
    limitations,
    pendingRisks: params.pendingRisks ?? [],
    issuedAt: params.issuedAt ?? new Date().toISOString(),
    expiresAt: params.expiresAt ?? null,
    revocation: { status: 'ACTIVE' },
    blockchainAnchor: params.blockchainAnchor ?? null,
    epistemicNotice: AIP_EPISTEMIC_NOTICE
  };

  const canonical = canonicalizeJson(unsigned);
  const payloadSha256 = await sha256Hex(canonical);
  const signatureBase64 = await signEd25519Bytes(
    params.signer.privateKey,
    domainPrefixedBytes(canonical)
  );

  return {
    ...unsigned,
    payloadSha256,
    signature: {
      algorithm: 'Ed25519',
      domain: AIP_SIGNING_DOMAIN,
      keyId: params.signer.keyId,
      publicKeySpkiBase64: params.signer.publicKeySpkiBase64,
      signatureBase64
    }
  };
}

export interface VerifyProofOptions {
  /** Fail-closed list of trusted verifier SPKI Base64 public keys. If provided, signer MUST be in this list. */
  trustedVerifierPublicKeys?: string[];
  /** When true, any trustTier above LOCAL_SELF_REPORTED MUST be signed by a key in trustedVerifierPublicKeys. */
  requireTrustedKeyForElevatedTiers?: boolean;
  /** Current ISO timestamp override for deterministic expiration testing. */
  now?: string;
  /** External revocation registry of revoked proofIds. */
  revokedProofIds?: Set<string> | string[];
  /** External revocation registry of revoked signer keyIds. */
  revokedKeyIds?: Set<string> | string[];
  /** Previously seen nonces to guard against certificate replay. */
  seenNonces?: Set<string> | string[];
  /** Actual artifact digests recomputed from disk/outputs to verify against proof.artifacts. */
  actualArtifacts?: Array<{ path: string; sha256: string; sizeBytes?: number }>;
  /** Expected inputsSha256 or outputsSha256 if verifying binding against known inputs/outputs. */
  expectedInputsSha256?: string;
  expectedOutputsSha256?: string;
}

export interface VerifyProofResult {
  valid: boolean;
  checks: {
    schemaOk: boolean;
    keyBindingOk: boolean;
    payloadDigestOk: boolean;
    signatureOk: boolean;
    signerTrusted: boolean;
    separationOfDutiesOk: boolean;
    claimConsistencyOk: boolean;
    notExpired: boolean;
    notRevoked: boolean;
    notReplayed: boolean;
    artifactsIntact: boolean;
    blockchainMerkleOk: boolean;
  };
  errors: string[];
  warnings: string[];
}

function validatePredicateClaims(unsigned: AipUnsignedPayload): { ok: boolean; errors: string[] } {
  const errors: string[] = [];

  if (!VALID_OUTCOMES.has(unsigned.outcome)) {
    errors.push(`Invalid outcome enum: ${String(unsigned.outcome)}`);
    return { ok: false, errors };
  }

  // Recompute non-compensatory score & release gates directly from raw verificationResults (fixes Audit C-1)
  const results = unsigned.verificationResults ?? {};
  const hasBuild = Boolean(results.build);
  const hasTests = Boolean(results.tests);
  const hasArtifacts = Boolean(results.artifactIntegrity);

  // Detect any internal contradictions inside verificationResults
  if (results.build && (results.build.exitCode !== 0 || results.build.errorCount > 0) && results.build.status !== 'FAIL') {
    errors.push('Claim consistency violation: build has non-zero exitCode/errors yet status is not FAIL.');
  }
  if (results.tests && (results.tests.failed > 0 || results.tests.errors > 0 || results.tests.inconsistencyDetected) && results.tests.status !== 'FAIL') {
    errors.push('Claim consistency violation: tests have failures/inconsistencies yet status is not FAIL.');
  }
  if (results.security && (results.security.secretsDetected > 0 || results.security.criticalFindings > 0) && results.security.status !== 'FAIL') {
    errors.push('Claim consistency violation: security has exposed secrets/critical findings yet status is not FAIL.');
  }
  if (results.artifactIntegrity && (results.artifactIntegrity.mismatchedPaths.length > 0 || results.artifactIntegrity.missingPaths.length > 0) && results.artifactIntegrity.status !== 'FAIL') {
    errors.push('Claim consistency violation: artifactIntegrity has mismatched/missing paths yet status is not FAIL.');
  }

  const recomputed = computePoiScore({
    results,
    requirements: unsigned.requirements,
    trustTier: unsigned.trustTier,
    reproducibilityLevel: unsigned.reproducibilityLevel,
    requireBuild: hasBuild,
    requireTests: hasTests,
    requireArtifacts: hasArtifacts
  });

  // Check mandatory gate presence and pass/fail agreement
  const claimedGates = new Map(
    (unsigned.score?.releaseGates ?? []).map((g) => [g.gateId, g])
  );
  for (const expectedGate of recomputed.releaseGates) {
    const claimed = claimedGates.get(expectedGate.gateId);
    if (!claimed) {
      errors.push(`Claim consistency violation: missing required release gate '${expectedGate.gateId}'.`);
      continue;
    }
    if (expectedGate.mandatory && !expectedGate.passed && claimed.passed) {
      errors.push(`Claim consistency violation: gate '${expectedGate.gateId}' claimed PASS despite failing evidence.`);
    }
  }

  // Outcome rank: VERIFIED > PARTIALLY_VERIFIED > INSUFFICIENT_EVIDENCE / NOT_VERIFIED > REJECTED
  const outcomeRank: Record<PoiOutcome, number> = {
    REJECTED: 0,
    NOT_VERIFIED: 1,
    INSUFFICIENT_EVIDENCE: 1,
    PARTIALLY_VERIFIED: 2,
    VERIFIED: 3
  };
  if (outcomeRank[unsigned.outcome] > outcomeRank[recomputed.recommendedOutcome]) {
    errors.push(
      `Claim consistency violation: certificate claims '${unsigned.outcome}' but underlying evidence only supports '${recomputed.recommendedOutcome}'.`
    );
  }

  // Verify coverage numbers match requirements
  const expectedCov = computeCoverage(unsigned.requirements);
  if (
    !unsigned.verificationCoverage ||
    unsigned.verificationCoverage.totalRequirements !== expectedCov.totalRequirements ||
    unsigned.verificationCoverage.verifiedCount !== expectedCov.verifiedCount ||
    unsigned.verificationCoverage.failedCount !== expectedCov.failedCount ||
    unsigned.verificationCoverage.naCount !== expectedCov.naCount
  ) {
    errors.push('Claim consistency violation: verificationCoverage does not match requirements array.');
  }

  const unverifiedNaWithoutReason = unsigned.requirements.some(
    (r) => r.status === 'N/A' && (!r.justification || r.justification.trim().length < 3)
  );
  if (unverifiedNaWithoutReason) {
    errors.push('Requirement marked N/A without mandatory justification.');
  }

  return { ok: errors.length === 0, errors };
}

export async function verifyIntelligenceProof(
  proof: AivolutionIntelligenceProof,
  options: VerifyProofOptions = {}
): Promise<VerifyProofResult> {
  const errors: string[] = [];
  const warnings: string[] = [];

  const checks = {
    schemaOk: true,
    keyBindingOk: false,
    payloadDigestOk: false,
    signatureOk: false,
    signerTrusted: true,
    separationOfDutiesOk: true,
    claimConsistencyOk: true,
    notExpired: true,
    notRevoked: true,
    notReplayed: true,
    artifactsIntact: true,
    blockchainMerkleOk: true
  };

  // 1. Strict schema, type, unknown-field, and bounds check (fixes Audit H-4 & M-1)
  if (
    !proof ||
    typeof proof !== 'object' ||
    Array.isArray(proof) ||
    proof.protocolVersion !== POI_PROTOCOL_VERSION ||
    proof.schemaVersion !== AIP_SCHEMA_VERSION ||
    typeof proof.proofId !== 'string' ||
    proof.proofId.length < 4 ||
    proof.proofId.length > 96 ||
    typeof proof.taskId !== 'string' ||
    proof.taskId.length < 2 ||
    typeof proof.nonce !== 'string' ||
    proof.nonce.length < 16 ||
    proof.nonce.length > 128 ||
    !VALID_OUTCOMES.has(proof.outcome) ||
    !VALID_TRUST_TIERS.has(proof.trustTier) ||
    !VALID_REPRO_LEVELS.has(proof.reproducibilityLevel) ||
    typeof proof.selfVerified !== 'boolean' ||
    !proof.requester ||
    typeof proof.requester.id !== 'string' ||
    !proof.executor ||
    typeof proof.executor.id !== 'string' ||
    !proof.verifier ||
    typeof proof.verifier.id !== 'string' ||
    typeof proof.verifier.keyId !== 'string' ||
    typeof proof.verifier.publicKeySpkiBase64 !== 'string' ||
    !Array.isArray(proof.requirements) ||
    proof.requirements.length > 50 ||
    !Array.isArray(proof.artifacts) ||
    proof.artifacts.length > 100 ||
    !Array.isArray(proof.acceptanceCriteria) ||
    !Array.isArray(proof.limitations) ||
    !Array.isArray(proof.pendingRisks) ||
    !proof.score ||
    !Array.isArray(proof.score.releaseGates) ||
    !proof.revocation ||
    (proof.revocation.status !== 'ACTIVE' && proof.revocation.status !== 'REVOKED') ||
    !proof.signature ||
    typeof proof.signature !== 'object' ||
    proof.signature.algorithm !== 'Ed25519' ||
    proof.signature.domain !== AIP_SIGNING_DOMAIN ||
    typeof proof.signature.keyId !== 'string' ||
    typeof proof.signature.publicKeySpkiBase64 !== 'string' ||
    typeof proof.signature.signatureBase64 !== 'string' ||
    !isHexSha256(proof.payloadSha256) ||
    !isHexSha256(proof.digests?.inputsSha256) ||
    !isHexSha256(proof.digests?.outputsSha256) ||
    !isHexSha256(proof.digests?.evidenceManifestSha256)
  ) {
    checks.schemaOk = false;
    errors.push('Invalid AIP v0.1 schema, types, bounds, version, domain, or digest format.');
    return { valid: false, checks, errors, warnings };
  }

  // Reject unexpected top-level or signature fields (prevents unsigned field smuggling — Audit H-4)
  for (const k of Object.keys(proof)) {
    if (!ALLOWED_PROOF_TOP_KEYS.has(k)) {
      checks.schemaOk = false;
      errors.push(`Unexpected top-level property rejected: '${k}'.`);
    }
  }
  for (const k of Object.keys(proof.signature)) {
    if (!ALLOWED_SIGNATURE_KEYS.has(k)) {
      checks.schemaOk = false;
      errors.push(`Unexpected signature property rejected: '${k}'.`);
    }
  }
  // Audit V07-C1 fix: validate strict types on every artifact entry (no string/HTML in sizeBytes)
  for (const art of proof.artifacts) {
    if (
      !art ||
      typeof art !== 'object' ||
      typeof art.path !== 'string' ||
      typeof art.sha256 !== 'string' ||
      typeof art.sizeBytes !== 'number' ||
      !Number.isFinite(art.sizeBytes) ||
      art.sizeBytes < 0
    ) {
      checks.schemaOk = false;
      errors.push('Invalid artifact entry: path, sha256, and finite non-negative numeric sizeBytes are required.');
      break;
    }
  }
  if (!checks.schemaOk) {
    return { valid: false, checks, errors, warnings };
  }

  // 2. Canonical Base64 + SPKI DER byte-digest key binding check (fixes Audit C-2)
  let derivedKeyId = '';
  try {
    derivedKeyId = await deriveAipKeyId(proof.signature.publicKeySpkiBase64);
    checks.keyBindingOk =
      derivedKeyId === proof.signature.keyId &&
      derivedKeyId === proof.verifier.keyId &&
      proof.signature.publicKeySpkiBase64 === proof.verifier.publicKeySpkiBase64;
  } catch (err) {
    checks.keyBindingOk = false;
    errors.push(`Invalid SPKI public key encoding: ${err instanceof Error ? err.message : String(err)}`);
  }
  if (!checks.keyBindingOk && errors.length === 0) {
    errors.push('Signer keyId or verifier public key does not match canonical SPKI byte binding.');
  }

  // 3. Canonical payload digest check
  let canonical = '';
  try {
    canonical = canonicalizeJson(extractUnsignedPayload(proof));
    const recomputedPayloadHash = await sha256Hex(canonical);
    checks.payloadDigestOk = recomputedPayloadHash === proof.payloadSha256.toLowerCase();
    if (!checks.payloadDigestOk) {
      errors.push('Canonical payload SHA-256 mismatch (certificate tampering detected).');
    }

    const recomputedEvidenceHash = await sha256Hex(
      canonicalizeJson({
        artifacts: proof.artifacts,
        verificationResults: proof.verificationResults,
        codeContext: proof.codeContext
      })
    );
    if (recomputedEvidenceHash !== proof.digests.evidenceManifestSha256.toLowerCase()) {
      checks.payloadDigestOk = false;
      errors.push('Evidence manifest SHA-256 does not match embedded verification results/artifacts.');
    }
  } catch (err) {
    checks.payloadDigestOk = false;
    errors.push(`Canonicalization failed: ${err instanceof Error ? err.message : String(err)}`);
  }

  // 4. Domain-separated Ed25519 signature verification
  if (canonical && checks.keyBindingOk) {
    checks.signatureOk = await verifyEd25519Bytes(
      proof.signature.publicKeySpkiBase64,
      domainPrefixedBytes(canonical),
      proof.signature.signatureBase64
    );
    if (!checks.signatureOk) {
      errors.push('Invalid Ed25519 signature over domain-separated canonical AIP payload.');
    }
  }

  // 5. Trusted signer allowlist check (canonical SPKI keyId matching — fixes Audit C-2 & C-3)
  const trustedKeyIds = new Set<string>();
  if (options.trustedVerifierPublicKeys && options.trustedVerifierPublicKeys.length > 0) {
    for (const tk of options.trustedVerifierPublicKeys) {
      try {
        trustedKeyIds.add(await deriveAipKeyId(tk));
      } catch {
        // ignore invalid trusted key config entry
      }
    }
    checks.signerTrusted = Boolean(derivedKeyId) && trustedKeyIds.has(derivedKeyId);
    if (!checks.signerTrusted) {
      errors.push('Signer public key is NOT in the trusted verifier key set.');
    }
  } else if (options.requireTrustedKeyForElevatedTiers && proof.trustTier !== 'LOCAL_SELF_REPORTED') {
    checks.signerTrusted = false;
    errors.push(
      `Trust tier '${proof.trustTier}' requires a registered trusted verifier key; anonymous self-signed keys may only issue LOCAL_SELF_REPORTED.`
    );
  }

  // 6. Bidirectional Separation-of-Duties check (fixes Audit C-3)
  const sameActor =
    normalizeId(proof.executor.id) === normalizeId(proof.verifier.id) ||
    (proof.executor.publicKeySpkiBase64 !== undefined &&
      proof.executor.publicKeySpkiBase64 === proof.verifier.publicKeySpkiBase64) ||
    (proof.executor.keyId !== undefined && proof.executor.keyId === proof.verifier.keyId);

  const bidirectionalOk = proof.selfVerified === (proof.trustTier === 'LOCAL_SELF_REPORTED');
  if (!bidirectionalOk) {
    checks.separationOfDutiesOk = false;
    errors.push(
      `Trust-tier consistency violation: selfVerified (${proof.selfVerified}) must match trustTier === 'LOCAL_SELF_REPORTED' (${proof.trustTier}).`
    );
  }
  if (sameActor && (!proof.selfVerified || proof.trustTier !== 'LOCAL_SELF_REPORTED')) {
    checks.separationOfDutiesOk = false;
    errors.push(
      'Separation-of-duties violation: executor and verifier share identity/key without LOCAL_SELF_REPORTED + selfVerified=true.'
    );
  }
  if (proof.selfVerified) {
    warnings.push(
      'This certificate is self-verified (LOCAL_SELF_REPORTED) and does not represent independent third-party verification.'
    );
  }

  // 7. Full Recomputed Non-Compensatory Claim Consistency Check (fixes Audit C-1)
  const claimCheck = validatePredicateClaims(extractUnsignedPayload(proof));
  if (!claimCheck.ok) {
    checks.claimConsistencyOk = false;
    errors.push(...claimCheck.errors);
  }
  if (
    options.expectedInputsSha256 &&
    options.expectedInputsSha256.toLowerCase() !== proof.digests.inputsSha256.toLowerCase()
  ) {
    checks.claimConsistencyOk = false;
    errors.push('Input digest mismatch against expected inputsSha256.');
  }
  if (
    options.expectedOutputsSha256 &&
    options.expectedOutputsSha256.toLowerCase() !== proof.digests.outputsSha256.toLowerCase()
  ) {
    checks.claimConsistencyOk = false;
    errors.push('Output digest mismatch against expected outputsSha256.');
  }

  // 8. Expiration check
  const nowMs = Date.parse(options.now ?? new Date().toISOString());
  if (!Number.isFinite(nowMs)) {
    checks.notExpired = false;
    errors.push('Invalid current verification timestamp.');
  } else if (proof.expiresAt !== null) {
    const expMs = Date.parse(proof.expiresAt);
    if (!Number.isFinite(expMs) || nowMs > expMs) {
      checks.notExpired = false;
      errors.push(`Certificate expired at ${proof.expiresAt}.`);
    }
  }

  // 9. Revocation check (checks canonical derivedKeyId as well as signature.keyId — fixes Audit C-2)
  const revokedProofSet =
    options.revokedProofIds instanceof Set
      ? options.revokedProofIds
      : new Set(options.revokedProofIds ?? []);
  const revokedKeySet =
    options.revokedKeyIds instanceof Set
      ? options.revokedKeyIds
      : new Set(options.revokedKeyIds ?? []);

  if (
    proof.revocation.status === 'REVOKED' ||
    revokedProofSet.has(proof.proofId) ||
    revokedKeySet.has(proof.signature.keyId) ||
    (derivedKeyId && revokedKeySet.has(derivedKeyId))
  ) {
    checks.notRevoked = false;
    errors.push('Certificate or its signing key has been REVOKED.');
  }

  // 10. Replay nonce check
  const seenNonceSet =
    options.seenNonces instanceof Set ? options.seenNonces : new Set(options.seenNonces ?? []);
  if (seenNonceSet.has(proof.nonce)) {
    checks.notReplayed = false;
    errors.push(`Replay detected: nonce '${proof.nonce}' has already been consumed.`);
  }

  // 11. Artifact integrity re-verification (fixes Audit C-4: fail-closed even when actualArtifacts is empty [])
  if (options.actualArtifacts !== undefined) {
    const actualMap = new Map(options.actualArtifacts.map((a) => [a.path, a]));
    for (const declared of proof.artifacts) {
      const actual = actualMap.get(declared.path);
      if (!actual) {
        checks.artifactsIntact = false;
        errors.push(`Declared artifact missing during verification: ${declared.path}`);
        continue;
      }
      if (actual.sha256.toLowerCase() !== declared.sha256.toLowerCase()) {
        checks.artifactsIntact = false;
        errors.push(`Artifact SHA-256 mismatch (tampering/substitution detected): ${declared.path}`);
      }
      if (actual.sizeBytes !== undefined && actual.sizeBytes !== declared.sizeBytes) {
        checks.artifactsIntact = false;
        errors.push(`Artifact size mismatch for ${declared.path}: expected ${declared.sizeBytes}, got ${actual.sizeBytes}`);
      }
    }
  }

  // 12. Optional Solana Devnet Merkle inclusion & Base58 signature check (fixes Audit M-1 & M-3)
  if (proof.blockchainAnchor !== null && proof.blockchainAnchor !== undefined) {
    const anchor = proof.blockchainAnchor;
    if (
      typeof anchor !== 'object' ||
      anchor.network !== 'solana-devnet' ||
      typeof anchor.txSignature !== 'string' ||
      !BASE58_TX_SIG_RE.test(anchor.txSignature) ||
      typeof anchor.leafHash !== 'string' ||
      typeof anchor.merkleRoot !== 'string' ||
      !Array.isArray(anchor.merkleProof) ||
      anchor.merkleProof.length > 64
    ) {
      checks.blockchainMerkleOk = false;
      errors.push('Malformed blockchainAnchor fields or invalid Solana Base58 txSignature.');
    } else if (anchor.leafHash.toLowerCase() !== proof.payloadSha256.toLowerCase()) {
      checks.blockchainMerkleOk = false;
      errors.push('Blockchain anchor leafHash does not match proof payloadSha256.');
    } else {
      const included = await verifyMerkleInclusion(
        anchor.leafHash,
        anchor.merkleProof,
        anchor.merkleRoot
      );
      if (!included) {
        checks.blockchainMerkleOk = false;
        errors.push('Blockchain anchor Merkle inclusion proof failed cryptographic verification.');
      }
    }
  }

  const valid =
    checks.schemaOk &&
    checks.keyBindingOk &&
    checks.payloadDigestOk &&
    checks.signatureOk &&
    checks.signerTrusted &&
    checks.separationOfDutiesOk &&
    checks.claimConsistencyOk &&
    checks.notExpired &&
    checks.notRevoked &&
    checks.notReplayed &&
    checks.artifactsIntact &&
    checks.blockchainMerkleOk;

  return { valid, checks, errors, warnings };
}

/**
 * Exports an AIP v0.1 certificate as a standard in-toto Statement v1 wrapped in a DSSE v1 envelope.
 */
export async function exportAsInTotoDsse(
  proof: AivolutionIntelligenceProof,
  signer: PoiEd25519Signer
): Promise<{ statement: InTotoStatementV1; envelope: DsseEnvelopeV1 }> {
  const unsigned = extractUnsignedPayload(proof);
  const subjects =
    proof.artifacts.length > 0
      ? proof.artifacts.map((a) => ({ name: a.path, digest: { sha256: a.sha256.toLowerCase() } }))
      : [{ name: proof.taskId, digest: { sha256: proof.digests.outputsSha256.toLowerCase() } }];

  const statement: InTotoStatementV1 = {
    _type: INTOTO_STATEMENT_TYPE,
    subject: subjects,
    predicateType: AIP_INTOTO_PREDICATE_TYPE,
    predicate: unsigned
  };

  const payloadBytes = new TextEncoder().encode(canonicalizeJson(statement));
  const pae = dssePreAuthEncode(DSSE_PAYLOAD_TYPE, payloadBytes);
  const sig = await signEd25519Bytes(signer.privateKey, pae);

  const envelope: DsseEnvelopeV1 = {
    payloadType: DSSE_PAYLOAD_TYPE,
    payload: bytesToBase64(payloadBytes),
    signatures: [
      {
        keyid: signer.keyId,
        sig,
        publicKeySpkiBase64: signer.publicKeySpkiBase64
      }
    ]
  };

  return { statement, envelope };
}

/**
 * Verifies an in-toto Statement v1 wrapped in a DSSE v1 envelope offline (fixes Audit C-2, M-1, L-1).
 */
export async function verifyInTotoDsseEnvelope(
  envelope: DsseEnvelopeV1,
  expectedPublicKeySpkiBase64?: string
): Promise<{ valid: boolean; statement?: InTotoStatementV1; error?: string }> {
  if (
    !envelope ||
    typeof envelope !== 'object' ||
    envelope.payloadType !== DSSE_PAYLOAD_TYPE ||
    typeof envelope.payload !== 'string' ||
    !Array.isArray(envelope.signatures) ||
    envelope.signatures.length === 0
  ) {
    return { valid: false, error: 'Invalid DSSE v1 envelope structure.' };
  }

  let payloadBytes: Uint8Array;
  try {
    payloadBytes = base64ToBytes(envelope.payload);
  } catch {
    return { valid: false, error: 'Invalid canonical Base64 in DSSE payload.' };
  }
  const pae = dssePreAuthEncode(envelope.payloadType, payloadBytes);

  let verifiedAnySig = false;
  for (const sigEntry of envelope.signatures) {
    const pubKey = expectedPublicKeySpkiBase64 ?? sigEntry.publicKeySpkiBase64;
    if (!pubKey) continue;
    try {
      const derivedKeyId = await deriveAipKeyId(pubKey);
      if (sigEntry.keyid !== derivedKeyId) continue;
      if (expectedPublicKeySpkiBase64 && sigEntry.publicKeySpkiBase64) {
        const embeddedKeyId = await deriveAipKeyId(sigEntry.publicKeySpkiBase64);
        if (embeddedKeyId !== derivedKeyId) continue;
      }
      if (await verifyEd25519Bytes(pubKey, pae, sigEntry.sig)) {
        verifiedAnySig = true;
        break;
      }
    } catch {
      continue;
    }
  }

  if (!verifiedAnySig) {
    return { valid: false, error: 'No valid trusted Ed25519 DSSE v1 signature found.' };
  }

  try {
    const statement = JSON.parse(new TextDecoder().decode(payloadBytes)) as InTotoStatementV1;
    if (
      !statement ||
      statement._type !== INTOTO_STATEMENT_TYPE ||
      statement.predicateType !== AIP_INTOTO_PREDICATE_TYPE ||
      !Array.isArray(statement.subject) ||
      !statement.predicate
    ) {
      return { valid: false, error: 'Unexpected in-toto statement type, subject, or predicateType.' };
    }

    // Cross-verify subject digests against predicate artifacts/outputsSha256 (fixes Audit L-1)
    const pred = statement.predicate;
    if (pred.artifacts.length > 0) {
      for (const art of pred.artifacts) {
        const sub = statement.subject.find((s) => s.name === art.path);
        if (!sub || sub.digest?.sha256?.toLowerCase() !== art.sha256.toLowerCase()) {
          return {
            valid: false,
            error: `DSSE subject digest mismatch for artifact '${art.path}'.`
          };
        }
      }
    }
    const claimCheck = validatePredicateClaims(pred);
    if (!claimCheck.ok) {
      return { valid: false, error: `DSSE predicate failed PoI claim consistency: ${claimCheck.errors.join('; ')}` };
    }

    return { valid: true, statement };
  } catch {
    return { valid: false, error: 'Failed to decode DSSE in-toto JSON payload.' };
  }
}

function escapeXml(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Generates a truthful, scope-bounded verifiable SVG badge that updates dynamically on revocation.
 * Never emits hype claims like "100% secure" or "bug-free".
 */
export function renderVerifiableProofBadgeSvg(params: {
  proofId: string;
  outcome: PoiOutcome;
  trustTier: VerifierTrustTier;
  revoked: boolean;
}): string {
  const label = 'AIVOLUTION PoI';
  let statusText = `${params.outcome} · ${params.trustTier === 'LOCAL_SELF_REPORTED' ? 'SELF' : params.trustTier === 'CI_ATTESTED' ? 'CI' : 'VERIFIED'}`;
  let accent = '#10b981';

  if (params.revoked) {
    statusText = 'REVOKED';
    accent = '#ef4444';
  } else if (params.outcome === 'REJECTED') {
    statusText = 'REJECTED';
    accent = '#ef4444';
  } else if (params.outcome === 'PARTIALLY_VERIFIED') {
    statusText = `PARTIAL · ${params.trustTier === 'LOCAL_SELF_REPORTED' ? 'SELF' : 'SCOPE'}`;
    accent = '#f59e0b';
  } else if (params.outcome === 'INSUFFICIENT_EVIDENCE' || params.outcome === 'NOT_VERIFIED') {
    statusText = 'INSUFFICIENT EVIDENCE';
    accent = '#64748b';
  } else if (params.trustTier === 'LOCAL_SELF_REPORTED') {
    accent = '#06b6d4';
  }

  const leftW = 112;
  const rightW = Math.max(135, statusText.length * 7 + 20);
  const totalW = leftW + rightW;

  return `<svg xmlns="http://www.w3.org/2000/svg" width="${totalW}" height="24" role="img" aria-label="${escapeXml(label)}: ${escapeXml(statusText)} (${escapeXml(params.proofId)})">
  <title>${escapeXml(label)} — ${escapeXml(statusText)} (${escapeXml(params.proofId)})</title>
  <rect width="${totalW}" height="24" rx="5" fill="#0f172a"/>
  <rect x="${leftW}" width="${rightW}" height="24" rx="5" fill="${accent}"/>
  <rect x="${leftW}" width="6" height="24" fill="${accent}"/>
  <g fill="#f8fafc" text-anchor="middle" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="11" font-weight="700">
    <text x="${leftW / 2}" y="16">${escapeXml(label)}</text>
    <text x="${leftW + rightW / 2}" y="16" fill="#020617">${escapeXml(statusText)}</text>
  </g>
</svg>`;
}
