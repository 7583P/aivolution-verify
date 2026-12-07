import { AivolutionIntelligenceProof, VerifierTrustTier } from './types.js';

/**
 * V0.7 6-Level Independent Verification Trust Model (hardened for Audit V07-C2).
 * Strict epistemic rule: A cryptographic signature NEVER automatically elevates a
 * self-reported declaration into independent verification.
 */
export type VerificationTrustLevel =
  | 'SELF_REPORTED'
  | 'SIGNED_SELF_REPORTED'
  | 'ARTIFACT_VERIFIED'
  | 'CI_ATTESTED'
  | 'INDEPENDENTLY_REPRODUCED'
  | 'HUMAN_REVIEWED';

export const TRUST_LEVEL_ORDER: Record<VerificationTrustLevel, number> = {
  SELF_REPORTED: 1,
  SIGNED_SELF_REPORTED: 2,
  ARTIFACT_VERIFIED: 3,
  CI_ATTESTED: 4,
  INDEPENDENTLY_REPRODUCED: 5,
  HUMAN_REVIEWED: 6
};

export function isValidTrustLevel(val: unknown): val is VerificationTrustLevel {
  return typeof val === 'string' && Object.prototype.hasOwnProperty.call(TRUST_LEVEL_ORDER, val);
}

export interface TrustLevelDescriptor {
  level: VerificationTrustLevel;
  rank: number;
  label: string;
  independent: boolean;
  whatItProves: string;
  limitations: string;
}

export const TRUST_LEVEL_SPECS: Record<VerificationTrustLevel, TrustLevelDescriptor> = {
  SELF_REPORTED: {
    level: 'SELF_REPORTED',
    rank: 1,
    label: 'L1 · Self-Reported',
    independent: false,
    whatItProves: 'Executor declared verification claims without cryptographic attestation or external review.',
    limitations: 'Zero cryptographic integrity, zero independence; trivially alterable.'
  },
  SIGNED_SELF_REPORTED: {
    level: 'SIGNED_SELF_REPORTED',
    rank: 2,
    label: 'L2 · Signed Self-Reported',
    independent: false,
    whatItProves: 'Payload and declared artifact SHA-256 digests were intact at local signing time by the executor.',
    limitations: 'Executor controlled the execution environment, compiler, and logs; NOT independent evidence.'
  },
  ARTIFACT_VERIFIED: {
    level: 'ARTIFACT_VERIFIED',
    rank: 3,
    label: 'L3 · Artifact Verified',
    independent: true,
    whatItProves: 'A distinct verifier re-hashed submitted artifacts and validated report arithmetic/schema integrity.',
    limitations: 'Does not prove artifacts were compiled from clean unmodified source without rebuilding.'
  },
  CI_ATTESTED: {
    level: 'CI_ATTESTED',
    rank: 4,
    label: 'L4 · CI Attested',
    independent: true,
    whatItProves: 'Commands executed inside an ephemeral hosted CI runner (e.g. GitHub Actions) tied to a recorded Git commit SHA.',
    limitations: 'Trust relies on CI workflow review and branch protection; private repo GitHub Sigstore attestations require paid GitHub plans.'
  },
  INDEPENDENTLY_REPRODUCED: {
    level: 'INDEPENDENTLY_REPRODUCED',
    rank: 5,
    label: 'L5 · Independently Reproduced',
    independent: true,
    whatItProves: 'A separate verifier identity with a distinct Ed25519 key rebuilt/re-tested the commit in an isolated clean environment and verified matching outcomes.',
    limitations: 'Proves reproducibility for the checked requirements and declared toolchain only; not a human penetration test.'
  },
  HUMAN_REVIEWED: {
    level: 'HUMAN_REVIEWED',
    rank: 6,
    label: 'L6 · Human Reviewed',
    independent: true,
    whatItProves: 'Deterministic evidence was additionally audited and signed off by a qualified human reviewer distinct from the executor.',
    limitations: 'Bounded by human scope and review depth; never an absolute guarantee of zero defects.'
  }
};

export type IndependentReproductionScope =
  | 'LOCAL_ISOLATED_ENVIRONMENT'
  | 'CI_EPHEMERAL_RUNNER'
  | 'EXTERNAL_INDEPENDENT_ORG';

export interface IndependentReproductionEvidence {
  originalProofId: string;
  originalExecutorId: string;
  reproducerId: string;
  reproducerKeyId: string;
  isolatedWorkspace: boolean;
  commitSha: string;
  reproducedAt: string;
  buildMatched: boolean;
  testsMatched: boolean;
  artifactsChecked: number;
  artifactsMatched: number;
  environmentSummary: string;
  /** V0.8 epistemic refinement: strictly distinguishes local isolated clone from external third-party org verification. */
  reproductionScope?: IndependentReproductionScope;
  executorOrganizationId?: string;
  reproducerOrganizationId?: string;
}

export interface HumanReviewEvidence {
  reviewerId: string;
  reviewerName?: string;
  reviewedAt: string;
  decision: 'APPROVED' | 'APPROVED_WITH_LIMITATIONS' | 'REJECTED';
  notes: string;
}

export interface TrustLevelValidationResult {
  valid: boolean;
  effectiveLevel: VerificationTrustLevel;
  descriptor: TrustLevelDescriptor;
  externalOrganizationVerified: boolean;
  reproductionScope?: IndependentReproductionScope;
  errors: string[];
  warnings: string[];
}

function norm(s: string | undefined): string {
  return (s ?? '').trim().toLowerCase();
}

export function mapLegacyTrustTierToV07(
  tier: VerifierTrustTier,
  selfVerified: boolean,
  opts?: {
    hasSignature?: boolean;
    executorId?: string;
    reproduction?: IndependentReproductionEvidence | null;
    humanReview?: HumanReviewEvidence | null;
  }
): VerificationTrustLevel {
  if (opts?.hasSignature === false) return 'SELF_REPORTED';
  if (selfVerified || tier === 'LOCAL_SELF_REPORTED') return 'SIGNED_SELF_REPORTED';
  const hr = opts?.humanReview;
  if (
    hr &&
    (hr.decision === 'APPROVED' || hr.decision === 'APPROVED_WITH_LIMITATIONS') &&
    hr.reviewerId.trim().length > 0 &&
    hr.notes.trim().length >= 8 &&
    (!opts?.executorId || norm(hr.reviewerId) !== norm(opts.executorId))
  ) {
    return 'HUMAN_REVIEWED';
  }
  const rep = opts?.reproduction;
  if (
    rep &&
    rep.isolatedWorkspace === true &&
    rep.buildMatched === true &&
    rep.testsMatched === true &&
    rep.reproducerId.trim().length > 0 &&
    rep.artifactsChecked > 0 &&
    rep.artifactsMatched === rep.artifactsChecked &&
    (!opts?.executorId || norm(rep.reproducerId) !== norm(opts.executorId))
  ) {
    return 'INDEPENDENTLY_REPRODUCED';
  }
  if (tier === 'CI_ATTESTED') return 'CI_ATTESTED';
  if (tier === 'INDEPENDENT_VERIFIER' || tier === 'EXTERNALLY_CORROBORATED') return 'ARTIFACT_VERIFIED';
  return 'SIGNED_SELF_REPORTED';
}

/**
 * Enforces strict anti-elevation rules across the 6-tier trust model (Audit V07-C2 hardened):
 * - Rejects unknown/prototype claimedLevel values fail-closed.
 * - A cryptographic signature NEVER elevates executor === verifier above SIGNED_SELF_REPORTED.
 * - INDEPENDENTLY_REPRODUCED requires non-empty distinct reproducer bound to proof verifier/keyId/commitSha/artifacts.
 * - HUMAN_REVIEWED requires non-empty distinct reviewerId, substantive notes, and allowlisted decision.
 */
export function validateTrustLevelClaim(params: {
  claimedLevel: VerificationTrustLevel;
  proof: AivolutionIntelligenceProof;
  signatureValid: boolean;
  reproduction?: IndependentReproductionEvidence | null;
  humanReview?: HumanReviewEvidence | null;
  trustedCiOrVerifierKeyIds?: Set<string>;
  requireExternalOrg?: boolean;
}): TrustLevelValidationResult {
  const errors: string[] = [];
  const warnings: string[] = [];
  let externalOrganizationVerified = false;
  const { claimedLevel, proof, signatureValid, reproduction, humanReview } = params;

  if (!isValidTrustLevel(claimedLevel)) {
    return {
      valid: false,
      effectiveLevel: 'SELF_REPORTED',
      descriptor: TRUST_LEVEL_SPECS.SELF_REPORTED,
      externalOrganizationVerified: false,
      errors: [`Invalid or unrecognized VerificationTrustLevel: '${String(claimedLevel)}'.`],
      warnings
    };
  }

  const sameActor =
    norm(proof.executor.id) === norm(proof.verifier.id) ||
    (proof.executor.keyId !== undefined && proof.executor.keyId === proof.verifier.keyId) ||
    (proof.executor.publicKeySpkiBase64 !== undefined &&
      proof.executor.publicKeySpkiBase64 === proof.verifier.publicKeySpkiBase64);

  if (!signatureValid) {
    if (claimedLevel !== 'SELF_REPORTED') {
      errors.push(
        `Trust elevation blocked: cannot claim '${claimedLevel}' without a valid Ed25519 signature.`
      );
    }
    return {
      valid: errors.length === 0,
      effectiveLevel: 'SELF_REPORTED',
      descriptor: TRUST_LEVEL_SPECS.SELF_REPORTED,
      externalOrganizationVerified: false,
      errors,
      warnings
    };
  }

  if (sameActor || proof.selfVerified) {
    if (TRUST_LEVEL_ORDER[claimedLevel] > TRUST_LEVEL_ORDER.SIGNED_SELF_REPORTED) {
      errors.push(
        `Anti-elevation policy violation: executor '${proof.executor.id}' signed its own work; cryptographic signature caps trust at SIGNED_SELF_REPORTED (cannot claim '${claimedLevel}').`
      );
    }
    warnings.push(TRUST_LEVEL_SPECS.SIGNED_SELF_REPORTED.limitations);
    return {
      valid: errors.length === 0,
      effectiveLevel: 'SIGNED_SELF_REPORTED',
      descriptor: TRUST_LEVEL_SPECS.SIGNED_SELF_REPORTED,
      externalOrganizationVerified: false,
      errors,
      warnings
    };
  }

  if (params.trustedCiOrVerifierKeyIds && TRUST_LEVEL_ORDER[claimedLevel] >= TRUST_LEVEL_ORDER.CI_ATTESTED) {
    if (!params.trustedCiOrVerifierKeyIds.has(proof.verifier.keyId)) {
      errors.push(
        `Trust level '${claimedLevel}' requires a registered trusted CI/verifier keyId; '${proof.verifier.keyId}' is unregistered.`
      );
    }
  }

  if (claimedLevel === 'CI_ATTESTED' && !proof.environment.ciProvider) {
    errors.push('CI_ATTESTED requires declared environment.ciProvider metadata (e.g. github-actions).');
  }

  if (claimedLevel === 'INDEPENDENTLY_REPRODUCED') {
    if (!reproduction) {
      errors.push('INDEPENDENTLY_REPRODUCED requires attached IndependentReproductionEvidence.');
    } else {
      if (!reproduction.reproducerId || reproduction.reproducerId.trim().length < 2) {
        errors.push('Reproducer identity must be non-empty.');
      }
      if (
        norm(reproduction.reproducerId) === norm(proof.executor.id) ||
        norm(reproduction.reproducerId) === norm(reproduction.originalExecutorId)
      ) {
        errors.push('Reproducer identity must be distinct from the original executor.');
      }
      if (norm(reproduction.reproducerId) !== norm(proof.verifier.id)) {
        errors.push('Reproducer identity must match the signed proof verifier.id.');
      }
      if (reproduction.reproducerKeyId !== proof.verifier.keyId) {
        errors.push('Reproducer keyId must match the signed proof verifier.keyId.');
      }
      if (proof.codeContext.commitSha && reproduction.commitSha !== proof.codeContext.commitSha) {
        errors.push('Reproducer commitSha must exactly match proof.codeContext.commitSha.');
      }
      if (!reproduction.isolatedWorkspace) {
        errors.push('INDEPENDENTLY_REPRODUCED requires isolatedWorkspace=true (separate clean checkout/environment).');
      }
      if (!reproduction.buildMatched || !reproduction.testsMatched) {
        errors.push('Independent reproduction failed to match build or test outcomes.');
      }
      if (
        reproduction.artifactsChecked <= 0 ||
        reproduction.artifactsChecked < proof.artifacts.length ||
        reproduction.artifactsMatched !== reproduction.artifactsChecked
      ) {
        errors.push('Independent reproduction artifact digest match incomplete.');
      }

      // V0.8 Section 3 epistemic rule: switching keys on the same host/org NEVER equals external org independence
      const scope: IndependentReproductionScope = reproduction.reproductionScope ?? 'LOCAL_ISOLATED_ENVIRONMENT';
      const hasDistinctOrgs =
        Boolean(reproduction.executorOrganizationId?.trim()) &&
        Boolean(reproduction.reproducerOrganizationId?.trim()) &&
        norm(reproduction.executorOrganizationId) !== norm(reproduction.reproducerOrganizationId);

      if (scope === 'EXTERNAL_INDEPENDENT_ORG') {
        if (!hasDistinctOrgs) {
          errors.push(
            'EXTERNAL_INDEPENDENT_ORG reproduction requires distinct non-empty executorOrganizationId and reproducerOrganizationId; using a second key within the same org is insufficient.'
          );
        } else {
          externalOrganizationVerified = true;
        }
      } else {
        externalOrganizationVerified = false;
        warnings.push(
          `${scope} reproduction confirms clean-checkout build/test reproducibility on a controlled workspace, NOT independent third-party organizational verification; using a second keypair alone never establishes organizational independence.`
        );
        if (params.requireExternalOrg) {
          errors.push(
            `Policy requires EXTERNAL_INDEPENDENT_ORG verification; '${scope}' reproduction is insufficient.`
          );
        }
      }
    }
  }

  if (claimedLevel === 'HUMAN_REVIEWED') {
    if (!humanReview) {
      errors.push('HUMAN_REVIEWED requires attached HumanReviewEvidence.');
    } else {
      if (!humanReview.reviewerId || humanReview.reviewerId.trim().length < 2) {
        errors.push('Human reviewer identity must be non-empty.');
      }
      if (norm(humanReview.reviewerId) === norm(proof.executor.id)) {
        errors.push('Human reviewer cannot be the same identity as the executor.');
      }
      if (!humanReview.notes || humanReview.notes.trim().length < 8) {
        errors.push('Human review requires substantive written notes (min 8 chars).');
      }
      if (humanReview.decision !== 'APPROVED' && humanReview.decision !== 'APPROVED_WITH_LIMITATIONS') {
        errors.push(`Human reviewer decision '${String(humanReview.decision)}' is not an approved decision.`);
      }
    }
  }

  const effectiveLevel: VerificationTrustLevel =
    errors.length === 0 ? claimedLevel : 'SIGNED_SELF_REPORTED';

  return {
    valid: errors.length === 0,
    effectiveLevel,
    descriptor: TRUST_LEVEL_SPECS[effectiveLevel],
    externalOrganizationVerified: errors.length === 0 && externalOrganizationVerified,
    reproductionScope: reproduction?.reproductionScope,
    errors,
    warnings
  };
}
