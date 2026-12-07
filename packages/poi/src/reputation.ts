import { canonicalizeJson } from './canonical.js';
import { AivolutionIntelligenceProof, VerifierTrustTier } from './types.js';

export interface AgentReputationProfile {
  agentId: string;
  publicKeySpkiBase64?: string;
  specializations: string[];
  firstSeenAt: string;
  lastActiveAt: string;
  totalTasksEvaluated: number;
  independentVerifiedCount: number;
  selfVerifiedCount: number;
  partiallyVerifiedCount: number;
  rejectedCount: number;
  disputedCount: number;
  revokedCount: number;
  contextualSuccessRate: number; // 0..1 computed strictly from trusted independent outcomes + revocations
  reproducibilityAvg: number; // 0..100
  sybilAndCollusionWarnings: string[];
  tokenBalanceWeight: 0; // Explicitly NEVER weighted by AIV balance
}

export interface ReputationComputationInput {
  agentId: string;
  specializations?: string[];
  proofs: AivolutionIntelligenceProof[];
  revokedProofIds?: Set<string>;
  disputedTaskIds?: Set<string>;
  /** When supplied, only verifiers in this trusted keyId set count toward independent reputation (fixes Audit C-3). */
  trustedVerifierKeyIds?: Set<string>;
  now?: string;
}

/**
 * Computes AIVOLUTION Intelligence Reputation v0.1 profile for an executing agent (hardened for Audit C-3 & M-5):
 *  - Token balance weight is ALWAYS 0 (reputation cannot be bought).
 *  - Self-verified (LOCAL_SELF_REPORTED) proofs are tracked transparently but EXCLUDED from independent success rate & collusion denominators.
 *  - Duplicate evidence submissions (normalized excluding ephemeral buildId) are deduplicated and flagged.
 *  - Revoked certificates penalize contextualSuccessRate.
 *  - Unregistered verifiers cannot poison victim agent reputations when trustedVerifierKeyIds is enforced.
 */
export function computeAgentReputation(input: ReputationComputationInput): AgentReputationProfile {
  const revokedSet = input.revokedProofIds ?? new Set<string>();
  const disputedSet = input.disputedTaskIds ?? new Set<string>();
  const trustedKeys = input.trustedVerifierKeyIds;
  const nowMs = Date.parse(input.now ?? new Date().toISOString());
  const normAgent = input.agentId.trim().toLowerCase();

  const agentProofs = input.proofs.filter((p) => p.executor.id.trim().toLowerCase() === normAgent);

  const warnings: string[] = [];
  const seenEvidence = new Set<string>();
  const verifierCounts = new Map<string, number>();

  let independentVerifiedCount = 0;
  let selfVerifiedCount = 0;
  let independentPartialCount = 0;
  let independentRejectedCount = 0;
  let disputedCount = 0;
  let revokedCount = 0;
  let reproSum = 0;
  let reproCount = 0;
  let duplicateEvidenceCount = 0;

  let firstSeenAt = new Date(nowMs).toISOString();
  let lastActiveAt = firstSeenAt;
  let publicKeySpkiBase64: string | undefined;

  const validTimestamps = agentProofs
    .map((p) => p.issuedAt)
    .filter((ts) => {
      const ms = Date.parse(ts);
      return Number.isFinite(ms) && ms <= nowMs + 300_000; // reject future-dated timestamps (>5m skew)
    })
    .sort();
  if (validTimestamps.length > 0) {
    firstSeenAt = validTimestamps[0]!;
    lastActiveAt = validTimestamps[validTimestamps.length - 1]!;
  }
  if (agentProofs.length > 0) {
    publicKeySpkiBase64 = agentProofs[agentProofs.length - 1]!.executor.publicKeySpkiBase64;
  }

  for (const p of agentProofs) {
    const isRevoked = p.revocation.status === 'REVOKED' || revokedSet.has(p.proofId);
    const isIndependentTier = !p.selfVerified && p.trustTier !== 'LOCAL_SELF_REPORTED';
    const verifierAuthorized = !trustedKeys || trustedKeys.has(p.verifier.keyId);

    // Prevent unauthenticated Sybil verifiers from poisoning a victim agent's reputation (Audit C-3)
    if (isIndependentTier && !verifierAuthorized) {
      continue;
    }

    if (isRevoked) {
      revokedCount++;
      continue;
    }
    if (disputedSet.has(p.taskId)) {
      disputedCount++;
    }

    // Deduplicate over stable artifact & verification results (excluding ephemeral codeContext.buildId — Audit M-5)
    const stableEvidenceKey = canonicalizeJson({
      outputsSha256: p.digests.outputsSha256,
      artifacts: p.artifacts.map((a) => `${a.path}:${a.sha256}`),
      buildExit: p.verificationResults.build?.exitCode ?? null,
      testCounts: p.verificationResults.tests
        ? `${p.verificationResults.tests.total}:${p.verificationResults.tests.passed}:${p.verificationResults.tests.failed}`
        : null
    });

    if (seenEvidence.has(stableEvidenceKey)) {
      duplicateEvidenceCount++;
      continue;
    }
    seenEvidence.add(stableEvidenceKey);

    if (isIndependentTier) {
      verifierCounts.set(p.verifier.id, (verifierCounts.get(p.verifier.id) ?? 0) + 1);
      if (p.outcome === 'VERIFIED') independentVerifiedCount++;
      else if (p.outcome === 'PARTIALLY_VERIFIED') independentPartialCount++;
      else if (p.outcome === 'REJECTED') independentRejectedCount++;
    } else if (p.outcome === 'VERIFIED') {
      selfVerifiedCount++;
    }

    if (p.score.dimensions.reproducibility.score !== null) {
      reproSum += p.score.dimensions.reproducibility.score;
      reproCount++;
    }
  }

  if (duplicateEvidenceCount > 0) {
    warnings.push(
      `Deduplicated ${duplicateEvidenceCount} repeated evidence/output submission(s) (anti-farming guard).`
    );
  }
  if (revokedCount > 0) {
    warnings.push(`${revokedCount} revoked certificate(s) recorded and penalized in success rate.`);
  }

  const totalIndependentEvaluated =
    independentVerifiedCount + independentPartialCount + independentRejectedCount + revokedCount;

  if (totalIndependentEvaluated >= 5) {
    for (const [verId, count] of verifierCounts.entries()) {
      if (count / totalIndependentEvaluated > 0.8) {
        warnings.push(
          `Collusion watch: ${Math.round((count / totalIndependentEvaluated) * 100)}% of independent verifications came from a single verifier (${verId}).`
        );
      }
    }
  }

  const contextualSuccessRate =
    totalIndependentEvaluated > 0
      ? Math.round((independentVerifiedCount / totalIndependentEvaluated) * 10000) / 10000
      : 0;

  return {
    agentId: input.agentId,
    publicKeySpkiBase64,
    specializations: input.specializations ?? [],
    firstSeenAt,
    lastActiveAt,
    totalTasksEvaluated: seenEvidence.size,
    independentVerifiedCount,
    selfVerifiedCount,
    partiallyVerifiedCount: independentPartialCount,
    rejectedCount: independentRejectedCount,
    disputedCount,
    revokedCount,
    contextualSuccessRate,
    reproducibilityAvg: reproCount > 0 ? Math.round(reproSum / reproCount) : 0,
    sybilAndCollusionWarnings: warnings,
    tokenBalanceWeight: 0
  };
}

export function isIndependentTrustTier(tier: VerifierTrustTier): boolean {
  return (
    tier === 'CI_ATTESTED' ||
    tier === 'INDEPENDENT_VERIFIER' ||
    tier === 'EXTERNALLY_CORROBORATED'
  );
}
