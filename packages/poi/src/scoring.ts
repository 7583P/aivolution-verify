import {
  PoiDimensionScore,
  PoiOutcome,
  PoiRequirementResult,
  PoiScoreReport,
  ReleaseGateEvaluation,
  ReproducibilityLevel,
  VerificationResultsBundle,
  VerifierTrustTier
} from './types.js';

export interface ComputePoiScoreInput {
  results: VerificationResultsBundle;
  requirements: PoiRequirementResult[];
  trustTier: VerifierTrustTier;
  reproducibilityLevel: ReproducibilityLevel;
  requireBuild?: boolean;
  requireTests?: boolean;
  requireArtifacts?: boolean;
}

function clamp(n: number): number {
  return Math.max(0, Math.min(100, Math.round(n)));
}

/**
 * Computes transparent 8-dimension Proof of Intelligence Score + non-compensatory Release Gates.
 * Prohibits masking critical failures with an opaque average and forbids AI-only positive certification.
 */
export function computePoiScore(input: ComputePoiScoreInput): PoiScoreReport {
  const { results, requirements } = input;
  const requireBuild = input.requireBuild ?? true;
  const requireTests = input.requireTests ?? true;
  const requireArtifacts = input.requireArtifacts ?? true;

  const hasDeterministicEvidence = Boolean(
    results.build ||
      results.tests ||
      results.security ||
      results.performance ||
      results.visual ||
      results.artifactIntegrity
  );

  // --- Release Gates (Non-Compensatory) ---
  const releaseGates: ReleaseGateEvaluation[] = [];

  // Gate 1: No AI-Only Evidence
  releaseGates.push({
    gateId: 'GATE_NO_AI_ONLY_EVIDENCE',
    mandatory: true,
    passed: hasDeterministicEvidence,
    status: hasDeterministicEvidence ? 'PASS' : 'FAIL',
    reason: hasDeterministicEvidence
      ? 'At least one deterministic verifier produced structured evidence.'
      : 'REJECTED: Positive certification cannot be issued from AI advisory claims alone.'
  });

  // Gate 2: Build Must Compile
  if (requireBuild) {
    const buildOk = Boolean(results.build && results.build.exitCode === 0 && results.build.errorCount === 0);
    releaseGates.push({
      gateId: 'GATE_BUILD_COMPILES',
      mandatory: true,
      passed: buildOk,
      status: buildOk ? 'PASS' : 'FAIL',
      reason: !results.build
        ? 'Build verification evidence missing (required).'
        : buildOk
          ? 'Build compiled cleanly with exit code 0 and 0 errors.'
          : `Build failed (exit=${results.build.exitCode}, errors=${results.build.errorCount}).`
    });
  } else {
    releaseGates.push({
      gateId: 'GATE_BUILD_COMPILES',
      mandatory: false,
      passed: true,
      status: 'N/A',
      reason: 'Build verification explicitly marked not applicable for this task type.'
    });
  }

  // Gate 3: Non-Trivial Tests
  if (requireTests) {
    const t = results.tests;
    const testsOk = Boolean(
      t &&
        t.total > 0 &&
        t.passed > 0 &&
        t.failed === 0 &&
        t.errors === 0 &&
        !t.trivialOrEmptyDetected &&
        !t.inconsistencyDetected
    );
    releaseGates.push({
      gateId: 'GATE_TESTS_NON_TRIVIAL',
      mandatory: true,
      passed: testsOk,
      status: testsOk ? 'PASS' : 'FAIL',
      reason: !t
        ? 'Test verification evidence missing (required).'
        : testsOk
          ? `${t.passed}/${t.total} non-trivial tests passed with verified report consistency.`
          : t.summary
    });
  } else {
    releaseGates.push({
      gateId: 'GATE_TESTS_NON_TRIVIAL',
      mandatory: false,
      passed: true,
      status: 'N/A',
      reason: 'Test suite explicitly marked not applicable for this task type.'
    });
  }

  // Gate 4: Zero Exposed Secrets
  if (results.security) {
    const secOk = results.security.secretsDetected === 0 && results.security.criticalFindings === 0;
    releaseGates.push({
      gateId: 'GATE_ZERO_EXPOSED_SECRETS',
      mandatory: true,
      passed: secOk,
      status: secOk ? 'PASS' : 'FAIL',
      reason: secOk
        ? '0 exposed secrets and 0 critical static findings detected.'
        : `Blocked: ${results.security.secretsDetected} secrets / ${results.security.criticalFindings} critical findings.`
    });
  } else {
    releaseGates.push({
      gateId: 'GATE_ZERO_EXPOSED_SECRETS',
      mandatory: false,
      passed: true,
      status: 'N/A',
      reason: 'Security scanner not supplied; documented as verification limitation.'
    });
  }

  // Gate 5: Artifact Integrity
  if (requireArtifacts) {
    const artOk = Boolean(results.artifactIntegrity && results.artifactIntegrity.status === 'PASS');
    releaseGates.push({
      gateId: 'GATE_ARTIFACT_INTEGRITY',
      mandatory: true,
      passed: artOk,
      status: artOk ? 'PASS' : 'FAIL',
      reason: !results.artifactIntegrity
        ? 'Artifact integrity verification missing (required).'
        : artOk
          ? `All ${results.artifactIntegrity.verifiedCount} artifacts matched SHA-256 and byte sizes.`
          : results.artifactIntegrity.summary
    });
  } else {
    releaseGates.push({
      gateId: 'GATE_ARTIFACT_INTEGRITY',
      mandatory: false,
      passed: true,
      status: 'N/A',
      reason: 'Artifact integrity gate marked not applicable.'
    });
  }

  // Gate 6: Mandatory Requirements (Audit L-1 fix: mandatory requirements CANNOT be waived with N/A)
  const mandatoryReqs = requirements.filter((r) => r.mandatory);
  const failedMandatoryReqs = mandatoryReqs.filter((r) => r.status === 'FAIL');
  const unverifiedMandatoryReqs = mandatoryReqs.filter((r) => r.status === 'UNVERIFIED' || r.status === 'N/A');
  const reqGateOk = failedMandatoryReqs.length === 0 && unverifiedMandatoryReqs.length === 0;
  releaseGates.push({
    gateId: 'GATE_MANDATORY_REQUIREMENTS',
    mandatory: mandatoryReqs.length > 0,
    passed: reqGateOk,
    status: mandatoryReqs.length === 0 ? 'N/A' : reqGateOk ? 'PASS' : 'FAIL',
    reason:
      mandatoryReqs.length === 0
        ? 'No mandatory requirements declared.'
        : reqGateOk
          ? `All ${mandatoryReqs.length} mandatory requirements satisfied.`
          : `${failedMandatoryReqs.length} failed and ${unverifiedMandatoryReqs.length} unverified/N/A mandatory requirement(s).`
  });

  const allMandatoryGatesPassed = releaseGates.every((g) => !g.mandatory || g.passed);

  // --- 8 Independent Dimension Scores ---
  const buildScoreVal = results.build
    ? results.build.exitCode === 0 && results.build.errorCount === 0
      ? clamp(100 - Math.min(20, results.build.warningCount * 2))
      : 0
    : null;

  const testScoreVal = results.tests
    ? results.tests.inconsistencyDetected || results.tests.failed > 0 || results.tests.errors > 0
      ? 0
      : results.tests.trivialOrEmptyDetected
        ? 10
        : clamp((results.tests.passed / Math.max(1, results.tests.total)) * 100)
    : null;

  const correctness: PoiDimensionScore =
    buildScoreVal === null && testScoreVal === null
      ? {
          score: null,
          status: 'INSUFFICIENT_EVIDENCE',
          evidenceOrigin: 'NONE',
          justification: 'Neither build nor test deterministic evidence was provided.'
        }
      : {
          score:
            buildScoreVal !== null && testScoreVal !== null
              ? buildScoreVal === 0 || testScoreVal === 0
                ? Math.min(buildScoreVal, testScoreVal)
                : clamp(buildScoreVal * 0.4 + testScoreVal * 0.6)
              : (buildScoreVal ?? testScoreVal),
          status: 'SCORED',
          evidenceOrigin: results.tests?.evidenceOrigin ?? results.build?.evidenceOrigin ?? 'VERIFIER_REPRODUCED',
          justification: `Derived from deterministic build (${buildScoreVal ?? 'N/A'}) and test (${testScoreVal ?? 'N/A'}) outcomes.`
        };

  const applicableReqs = requirements.filter((r) => r.status !== 'N/A');
  const passedReqs = applicableReqs.filter((r) => r.status === 'PASS').length;
  const requirementsCoverage: PoiDimensionScore =
    applicableReqs.length === 0
      ? {
          score: null,
          status: 'N/A',
          evidenceOrigin: 'NONE',
          justification: 'No applicable requirements supplied for coverage scoring.'
        }
      : {
          score: clamp((passedReqs / applicableReqs.length) * 100),
          status: 'SCORED',
          evidenceOrigin: 'VERIFIER_REPRODUCED',
          justification: `${passedReqs}/${applicableReqs.length} applicable requirements passed (${requirements.length - applicableReqs.length} N/A with justification).`
        };

  const testEvidence: PoiDimensionScore = results.tests
    ? {
        score: testScoreVal,
        status: results.tests.status === 'INSUFFICIENT_EVIDENCE' ? 'INSUFFICIENT_EVIDENCE' : 'SCORED',
        evidenceOrigin: results.tests.evidenceOrigin,
        justification: results.tests.summary
      }
    : {
        score: null,
        status: 'N/A',
        evidenceOrigin: 'NONE',
        justification: 'No test report supplied.'
      };

  const securityEvidence: PoiDimensionScore = results.security
    ? {
        score:
          results.security.secretsDetected > 0 || results.security.criticalFindings > 0
            ? 0
            : clamp(
                100 -
                  results.security.highFindings * 20 -
                  results.security.mediumFindings * 5 -
                  (results.security.sbomPresent ? 0 : 10)
              ),
        status: 'SCORED',
        evidenceOrigin: results.security.evidenceOrigin,
        justification: results.security.summary
      }
    : {
        score: null,
        status: 'N/A',
        evidenceOrigin: 'NONE',
        justification: 'Security scan not executed for this proof.'
      };

  const performanceEvidence: PoiDimensionScore = results.performance
    ? {
        score:
          results.performance.status === 'INSUFFICIENT_EVIDENCE'
            ? null
            : results.performance.status === 'FAIL'
              ? clamp(Math.min(40, results.performance.stabilityScore))
              : clamp(results.performance.stabilityScore),
        status:
          results.performance.status === 'INSUFFICIENT_EVIDENCE' ? 'INSUFFICIENT_EVIDENCE' : 'SCORED',
        evidenceOrigin: results.performance.evidenceOrigin,
        justification: results.performance.summary
      }
    : {
        score: null,
        status: 'N/A',
        evidenceOrigin: 'NONE',
        justification: 'Performance telemetry not requested/applicable for this task.'
      };

  const reproMap: Record<ReproducibilityLevel, number> = {
    NONE: 10,
    DECLARED: 45,
    REPRODUCED_LOCAL: 75,
    CI_INDEPENDENT: 95
  };
  const reproducibility: PoiDimensionScore = {
    score: reproMap[input.reproducibilityLevel],
    status: 'SCORED',
    evidenceOrigin:
      input.reproducibilityLevel === 'CI_INDEPENDENT'
        ? 'EXTERNALLY_CORROBORATED'
        : 'VERIFIER_REPRODUCED',
    justification: `Reproducibility level: ${input.reproducibilityLevel}.`
  };

  const artifactIntegrity: PoiDimensionScore = results.artifactIntegrity
    ? {
        score:
          results.artifactIntegrity.status === 'PASS'
            ? 100
            : results.artifactIntegrity.status === 'INSUFFICIENT_EVIDENCE'
              ? null
              : 0,
        status:
          results.artifactIntegrity.status === 'INSUFFICIENT_EVIDENCE'
            ? 'INSUFFICIENT_EVIDENCE'
            : 'SCORED',
        evidenceOrigin: results.artifactIntegrity.evidenceOrigin,
        justification: results.artifactIntegrity.summary
      }
    : {
        score: null,
        status: 'N/A',
        evidenceOrigin: 'NONE',
        justification: 'Artifact integrity verifier not executed.'
      };

  const trustConfidenceMap: Record<VerifierTrustTier, number> = {
    LOCAL_SELF_REPORTED: 45,
    CI_ATTESTED: 80,
    INDEPENDENT_VERIFIER: 90,
    EXTERNALLY_CORROBORATED: 98
  };
  const verifierConfidence: PoiDimensionScore = {
    score: hasDeterministicEvidence ? trustConfidenceMap[input.trustTier] : 0,
    status: hasDeterministicEvidence ? 'SCORED' : 'INSUFFICIENT_EVIDENCE',
    evidenceOrigin:
      input.trustTier === 'LOCAL_SELF_REPORTED' ? 'EXECUTOR_REPORTED' : 'VERIFIER_REPRODUCED',
    justification: `Trust tier ${input.trustTier}; deterministic verifiers present=${hasDeterministicEvidence}.`
  };

  // --- Final Non-Compensatory Outcome Classification ---
  let recommendedOutcome: PoiOutcome = 'VERIFIED';

  const hasHardFailure =
    (results.build && results.build.status === 'FAIL') ||
    (results.tests && results.tests.status === 'FAIL') ||
    (results.security && results.security.status === 'FAIL') ||
    (results.artifactIntegrity && results.artifactIntegrity.status === 'FAIL') ||
    failedMandatoryReqs.length > 0;

  const hasInsufficientEvidence =
    !hasDeterministicEvidence ||
    (results.tests && results.tests.status === 'INSUFFICIENT_EVIDENCE') ||
    (results.artifactIntegrity && results.artifactIntegrity.status === 'INSUFFICIENT_EVIDENCE');

  const hasPartialConditions =
    (results.performance && (results.performance.status === 'FAIL' || results.performance.status === 'INSUFFICIENT_EVIDENCE')) ||
    (results.visual && (results.visual.status === 'FAIL' || results.visual.status === 'INSUFFICIENT_EVIDENCE')) ||
    (results.tests && results.tests.status === 'WARN') ||
    (results.security && results.security.status === 'WARN') ||
    unverifiedMandatoryReqs.length > 0 ||
    !results.security;

  if (hasHardFailure) {
    recommendedOutcome = 'REJECTED';
  } else if (hasInsufficientEvidence || !allMandatoryGatesPassed) {
    recommendedOutcome = hasDeterministicEvidence ? 'INSUFFICIENT_EVIDENCE' : 'NOT_VERIFIED';
  } else if (hasPartialConditions) {
    recommendedOutcome = 'PARTIALLY_VERIFIED';
  } else {
    recommendedOutcome = 'VERIFIED';
  }

  return {
    dimensions: {
      correctness,
      requirementsCoverage,
      testEvidence,
      securityEvidence,
      performanceEvidence,
      reproducibility,
      artifactIntegrity,
      verifierConfidence
    },
    releaseGates,
    allMandatoryGatesPassed,
    recommendedOutcome,
    nonCompensatoryNotice:
      'Scores are independent per dimension. Mandatory release gates are non-compensatory: a failed build, leaked secret, tampered artifact, or trivial test suite cannot be masked by high scores in other dimensions.'
  };
}
