import {
  evaluateReleaseGatePolicy,
  getReleaseGatePreset,
  RELEASE_GATE_PRESETS,
  TRUST_LEVEL_ORDER,
  validateTrustLevelClaim,
  verifyIntelligenceProof,
  type AivolutionIntelligenceProof,
  type GameVerifyResult,
  type HumanReviewEvidence,
  type IndependentReproductionEvidence,
  type ReleaseGatePolicy,
  type VerificationTrustLevel
} from '@aivolution-verify/poi';
import type { AgentIdentityManifest, MarketTaskRecord, TaskMarketState } from './types.js';

const SETTLEMENT_ELIGIBLE_STATES: ReadonlySet<TaskMarketState> = new Set([
  'VERIFYING',
  'REVIEW_REQUIRED',
  'ACCEPTED'
]);

export interface ProofSettlementEvaluationInput {
  task: MarketTaskRecord;
  proof: AivolutionIntelligenceProof;
  claimedTrustLevel: VerificationTrustLevel;
  grossSettleAiv: number;
  expectedArtifacts?: Array<{ path: string; sha256: string; sizeBytes: number }>;
  executorAgent?: AgentIdentityManifest | null;
  verifierAgent?: AgentIdentityManifest | null;
  revokedProofIds?: Set<string>;
  revokedKeyIds?: Set<string>;
  consumedNonces?: Set<string>;
  reproduction?: IndependentReproductionEvidence | null;
  humanReview?: HumanReviewEvidence | null;
  gameVerify?: GameVerifyResult | null;
  customPolicy?: ReleaseGatePolicy | null;
  allowPartialSettlement?: boolean;
  nowIso?: string;
}

export interface ProofSettlementDecision {
  approvedForSettlement: boolean;
  decision: 'SETTLE_APPROVED' | 'HUMAN_REVIEW_REQUIRED' | 'SETTLEMENT_BLOCKED';
  effectiveTrustLevel: VerificationTrustLevel;
  blockingReasons: string[];
  warnings: string[];
  epistemicNotice: string;
}

/**
 * 11-Point Fail-Closed Proof-Based Settlement Gate (Audit V08-C4 hardened):
 * - Strictly WHITELISTS eligible pre-settlement states (blocks EXPIRED, REJECTED, OPEN, DISPUTED, SETTLED, etc.).
 * - Requires registered verifierAgent with canVerifyEvidence=true AND binds proof.verifier.id, proof.signature.keyId,
 *   and proof.verifier.publicKeySpkiBase64 strictly to verifierAgent (eliminates throwaway keypair forgery).
 * - Binds proof.requester.id === task.requesterId and passes trustedCiOrVerifierKeyIds into validateTrustLevelClaim.
 * - Fails closed on malformed proof.expiresAt OR expired task.deadlineAt.
 * - Blocks executor owner self-approval on subjective/human review gates.
 */
export async function evaluateProofBasedSettlement(
  input: ProofSettlementEvaluationInput
): Promise<ProofSettlementDecision> {
  const {
    task,
    proof,
    claimedTrustLevel,
    grossSettleAiv,
    expectedArtifacts,
    executorAgent,
    verifierAgent,
    revokedProofIds,
    revokedKeyIds,
    consumedNonces,
    reproduction,
    humanReview,
    gameVerify,
    customPolicy,
    allowPartialSettlement,
    nowIso
  } = input;

  const blockingReasons: string[] = [];
  const warnings: string[] = [];
  const nowMs = nowIso ? Date.parse(nowIso) : Date.now();
  if (Number.isNaN(nowMs)) {
    blockingReasons.push('Invalid evaluation timestamp nowIso (fail-closed).');
  }
  const norm = (s: string | null | undefined) => (s ?? '').trim().toLowerCase();

  // 1. Strict state whitelist & amount validity
  if (!SETTLEMENT_ELIGIBLE_STATES.has(task.state)) {
    blockingReasons.push(
      `Task '${task.taskId}' in state '${task.state}' is not eligible for settlement (must be VERIFYING, REVIEW_REQUIRED, or ACCEPTED).`
    );
  }
  const escrowRemaining = task.escrowedAiv - task.settledAiv - task.refundedAiv;
  if (!Number.isInteger(grossSettleAiv) || grossSettleAiv < 2 || grossSettleAiv > escrowRemaining) {
    blockingReasons.push(
      `Invalid settlement amount (${grossSettleAiv} AIV): must be an integer in [2, remaining escrow ${escrowRemaining} AIV].`
    );
  }
  const deadlineMs = Date.parse(task.deadlineAt);
  if (Number.isNaN(deadlineMs) || nowMs > deadlineMs) {
    blockingReasons.push(`Task deadline '${task.deadlineAt}' is invalid or has expired.`);
  }

  // 2. Mandatory verifierAgent identity, permission & cryptographic key binding (Audit V08-C4 fix)
  if (!verifierAgent) {
    blockingReasons.push('Registered verifierAgent manifest is required for proof-based settlement.');
  } else {
    if (verifierAgent.status !== 'ACTIVE' || verifierAgent.revocation.revoked) {
      blockingReasons.push(`Verifier agent '${verifierAgent.agentId}' is revoked or inactive.`);
    }
    if (!verifierAgent.permissions.canVerifyEvidence) {
      blockingReasons.push(`Verifier agent '${verifierAgent.agentId}' lacks canVerifyEvidence permission.`);
    }
    if (norm(proof.verifier.id) !== norm(verifierAgent.agentId)) {
      blockingReasons.push(
        `Verifier mismatch: proof verifier '${proof.verifier.id}' !== registered verifier '${verifierAgent.agentId}'.`
      );
    }
    if (task.verifierId && norm(task.verifierId) !== norm(verifierAgent.agentId)) {
      blockingReasons.push(
        `Task verifier mismatch: task.verifierId '${task.verifierId}' !== verifierAgent '${verifierAgent.agentId}'.`
      );
    }
    if (proof.signature.keyId !== verifierAgent.keyId || proof.verifier.keyId !== verifierAgent.keyId) {
      blockingReasons.push(
        `Verifier keyId forgery blocked: proof keyId '${proof.signature.keyId}' !== registered verifier keyId '${verifierAgent.keyId}'.`
      );
    }
    if (proof.verifier.publicKeySpkiBase64 !== verifierAgent.publicKeySpkiBase64) {
      blockingReasons.push('Verifier public key mismatch (throwaway keypair forgery blocked).');
    }
  }

  // 3. Cryptographic certificate verification (full claim/score recomputation + pinned verifier key)
  const proofVerify = await verifyIntelligenceProof(proof, {
    revokedProofIds,
    revokedKeyIds,
    seenNonces: consumedNonces,
    actualArtifacts: expectedArtifacts,
    trustedVerifierPublicKeys: verifierAgent ? [verifierAgent.publicKeySpkiBase64] : undefined,
    requireTrustedKeyForElevatedTiers: true,
    now: Number.isNaN(nowMs) ? new Date().toISOString() : new Date(nowMs).toISOString()
  });
  if (!proofVerify.valid) {
    blockingReasons.push(...proofVerify.errors.map((e) => `AIP verification failed: ${e}`));
  }

  // 4. Proof outcome gate
  if (proof.outcome === 'REJECTED' || proof.outcome === 'NOT_VERIFIED' || proof.outcome === 'INSUFFICIENT_EVIDENCE') {
    blockingReasons.push(`Proof outcome '${proof.outcome}' is not eligible for settlement.`);
  }
  if (proof.outcome === 'PARTIALLY_VERIFIED' && !allowPartialSettlement) {
    blockingReasons.push('PARTIALLY_VERIFIED proof requires explicit partial-settlement policy and human review.');
  }

  // 5. Task ID, requester & executor binding
  if (proof.taskId !== task.taskId) {
    blockingReasons.push(
      `Cross-task certificate reuse blocked: proof.taskId '${proof.taskId}' !== task.taskId '${task.taskId}'.`
    );
  }
  if (norm(proof.requester.id) !== norm(task.requesterId)) {
    blockingReasons.push(
      `Requester mismatch: proof requester '${proof.requester.id}' !== task requester '${task.requesterId}'.`
    );
  }
  if (task.executorId && norm(proof.executor.id) !== norm(task.executorId)) {
    blockingReasons.push(
      `Executor mismatch: proof executor '${proof.executor.id}' !== task executor '${task.executorId}'.`
    );
  }
  if (executorAgent && (executorAgent.status !== 'ACTIVE' || executorAgent.revocation.revoked)) {
    blockingReasons.push(`Executor agent '${executorAgent.agentId}' is revoked or inactive.`);
  }
  if (
    executorAgent &&
    verifierAgent &&
    norm(executorAgent.ownerId) === norm(verifierAgent.ownerId)
  ) {
    blockingReasons.push('Verifier owner matches executor owner (conflict of interest / self-certification).');
  }

  // 6. Expiry (fail-closed on NaN) & nonce anti-replay
  const expMs = proof.expiresAt ? Date.parse(proof.expiresAt) : NaN;
  if (Number.isNaN(expMs) || expMs <= nowMs) {
    blockingReasons.push(`Certificate expiresAt '${String(proof.expiresAt)}' is missing, malformed, or expired.`);
  }
  if (consumedNonces?.has(proof.nonce)) {
    blockingReasons.push(`Replay blocked: certificate nonce '${proof.nonce}' was already settled.`);
  }

  // 7. Trust level anti-elevation validation with trusted verifier keyId pinned
  const trustCheck = validateTrustLevelClaim({
    claimedLevel: claimedTrustLevel,
    proof,
    signatureValid: proofVerify.valid,
    reproduction,
    humanReview,
    trustedCiOrVerifierKeyIds: verifierAgent ? new Set([verifierAgent.keyId]) : undefined
  });
  warnings.push(...trustCheck.warnings);
  if (!trustCheck.valid) {
    blockingReasons.push(...trustCheck.errors);
  }
  if (TRUST_LEVEL_ORDER[trustCheck.effectiveLevel] < TRUST_LEVEL_ORDER[task.minTrustLevel]) {
    blockingReasons.push(
      `Effective trust level '${trustCheck.effectiveLevel}' is below task requirement '${task.minTrustLevel}'.`
    );
  }

  // 8. Configurable non-compensatory Release Gate Policy check (reject executor OR executorOwner self-approval)
  const humanApproved =
    Boolean(humanReview) &&
    (humanReview!.decision === 'APPROVED' || humanReview!.decision === 'APPROVED_WITH_LIMITATIONS') &&
    humanReview!.reviewerId.trim().length >= 2 &&
    norm(humanReview!.reviewerId) !== norm(proof.executor.id) &&
    (!task.executorOwnerId || norm(humanReview!.reviewerId) !== norm(task.executorOwnerId)) &&
    (!executorAgent || norm(humanReview!.reviewerId) !== norm(executorAgent.ownerId)) &&
    humanReview!.notes.trim().length >= 8;

  const policy: ReleaseGatePolicy =
    customPolicy ??
    getReleaseGatePreset(task.verificationPolicyPreset) ??
    RELEASE_GATE_PRESETS['indie-software-default'];
  const gateEval = evaluateReleaseGatePolicy({
    policy,
    results: proof.verificationResults,
    gameVerify: gameVerify ?? null,
    trustLevel: trustCheck.effectiveLevel,
    humanReviewApproved: humanApproved
  });
  if (!gateEval.releaseApproved) {
    blockingReasons.push(...gateEval.blockingReasons);
  }

  if (blockingReasons.length > 0) {
    return {
      approvedForSettlement: false,
      decision: 'SETTLEMENT_BLOCKED',
      effectiveTrustLevel: trustCheck.effectiveLevel,
      blockingReasons,
      warnings,
      epistemicNotice:
        'A cryptographic signature or SHA-256 hash verifies integrity and provenance only; it never guarantees absolute absence of software defects.'
    };
  }

  // 9. Subjective criteria or mandatory human review gate
  const needsHuman =
    task.subjectiveCriteria ||
    task.requiresHumanApproval ||
    task.state === 'REVIEW_REQUIRED' ||
    proof.outcome === 'PARTIALLY_VERIFIED';
  if (needsHuman && !humanApproved) {
    return {
      approvedForSettlement: false,
      decision: 'HUMAN_REVIEW_REQUIRED',
      effectiveTrustLevel: trustCheck.effectiveLevel,
      blockingReasons: [
        'Task contains subjective criteria, partial verification, or mandatory human approval gate; distinct human sign-off (not executor or executor owner) required before settlement.'
      ],
      warnings,
      epistemicNotice:
        'Subjective or partial deliverables are never auto-settled without explicit human approval.'
    };
  }

  return {
    approvedForSettlement: true,
    decision: 'SETTLE_APPROVED',
    effectiveTrustLevel: trustCheck.effectiveLevel,
    blockingReasons: [],
    warnings,
    epistemicNotice:
      'Settlement approved based on deterministic Proof of Intelligence criteria satisfied under declared trust scope — never a guarantee of absolute perfection.'
  };
}
