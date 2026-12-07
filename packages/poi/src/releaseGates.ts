import { GameVerifyResult } from './gameVerify.js';
import { TRUST_LEVEL_ORDER, VerificationTrustLevel, isValidTrustLevel } from './trustModel.js';
import { VerificationResultsBundle } from './types.js';

export type GateStatus =
  | 'PASS'
  | 'FAIL'
  | 'PARTIAL'
  | 'BLOCKED'
  | 'NOT_RUN'
  | 'N/A'
  | 'INSUFFICIENT_EVIDENCE';

export interface ReleaseGatePolicy {
  policyVersion: 'aivolution.gates/v0.1';
  name: string;
  rules: {
    requireBuildPass: boolean;
    maxCriticalSecurityFindings: number;
    maxExposedSecrets: number;
    requireSbom?: boolean;
    requireMandatoryTestsPass: boolean;
    minExecutedTests: number;
    maxSkippedTests: number;
    forbidSkippedAsPass: boolean;
    requireArtifactIntegrity: boolean;
    minFpsAvg?: number;
    minFpsOnePercentLow?: number;
    minFpsZeroPointOnePercentLow?: number;
    maxRegressionPercent?: number;
    maxRuntimeErrors?: number;
    blockOnIncompatiblePerfBaseline?: boolean;
    minTrustLevel: VerificationTrustLevel;
    requireHumanReview: boolean;
  };
  naJustifications?: Record<string, string>;
}

export interface EvaluatedPolicyRule {
  ruleId: string;
  mandatory: boolean;
  status: GateStatus;
  reason: string;
}

export interface ReleaseGatePolicyEvaluation {
  policyName: string;
  overallStatus: GateStatus;
  releaseApproved: boolean;
  rules: EvaluatedPolicyRule[];
  blockingReasons: string[];
  nonCompensatoryNotice: string;
}

export const RELEASE_GATE_PRESETS: Record<
  'indie-software-default' | 'gamedev-release-strict' | 'enterprise-independent',
  ReleaseGatePolicy
> = {
  'indie-software-default': {
    policyVersion: 'aivolution.gates/v0.1',
    name: 'indie-software-default',
    rules: {
      requireBuildPass: true,
      maxCriticalSecurityFindings: 0,
      maxExposedSecrets: 0,
      requireSbom: false,
      requireMandatoryTestsPass: true,
      minExecutedTests: 1,
      maxSkippedTests: 0,
      forbidSkippedAsPass: true,
      requireArtifactIntegrity: true,
      minTrustLevel: 'SIGNED_SELF_REPORTED',
      requireHumanReview: false
    }
  },
  'gamedev-release-strict': {
    policyVersion: 'aivolution.gates/v0.1',
    name: 'gamedev-release-strict',
    rules: {
      requireBuildPass: true,
      maxCriticalSecurityFindings: 0,
      maxExposedSecrets: 0,
      requireSbom: false,
      requireMandatoryTestsPass: true,
      minExecutedTests: 1,
      maxSkippedTests: 0,
      forbidSkippedAsPass: true,
      requireArtifactIntegrity: true,
      minFpsAvg: 60,
      minFpsOnePercentLow: 45,
      minFpsZeroPointOnePercentLow: 30,
      maxRegressionPercent: 10,
      maxRuntimeErrors: 0,
      blockOnIncompatiblePerfBaseline: true,
      minTrustLevel: 'SIGNED_SELF_REPORTED',
      requireHumanReview: false
    }
  },
  'enterprise-independent': {
    policyVersion: 'aivolution.gates/v0.1',
    name: 'enterprise-independent',
    rules: {
      requireBuildPass: true,
      maxCriticalSecurityFindings: 0,
      maxExposedSecrets: 0,
      requireSbom: true,
      requireMandatoryTestsPass: true,
      minExecutedTests: 5,
      maxSkippedTests: 0,
      forbidSkippedAsPass: true,
      requireArtifactIntegrity: true,
      minTrustLevel: 'INDEPENDENTLY_REPRODUCED',
      requireHumanReview: true
    }
  }
};

export function getReleaseGatePreset(name: string): ReleaseGatePolicy | null {
  if (Object.prototype.hasOwnProperty.call(RELEASE_GATE_PRESETS, name)) {
    return RELEASE_GATE_PRESETS[name as keyof typeof RELEASE_GATE_PRESETS];
  }
  return null;
}

/**
 * Normalizes any custom policy with fail-closed safe defaults so missing/undefined fields
 * can NEVER disable mandatory gates (fixes Audit V07-H1).
 */
export function sanitizeReleaseGatePolicy(raw: Partial<ReleaseGatePolicy> | null | undefined): ReleaseGatePolicy {
  const def = RELEASE_GATE_PRESETS['indie-software-default'].rules;
  const r = (raw?.rules ?? {}) as Partial<ReleaseGatePolicy['rules']>;
  const safeName =
    typeof raw?.name === 'string' && raw.name.trim().length > 0
      ? Object.prototype.hasOwnProperty.call(RELEASE_GATE_PRESETS, raw.name.trim())
        ? raw.name.trim()
        : `custom:${raw.name.trim().slice(0, 48)}`
      : 'custom:policy';
  return {
    policyVersion: 'aivolution.gates/v0.1',
    name: safeName,
    rules: {
      requireBuildPass: r.requireBuildPass ?? def.requireBuildPass,
      maxCriticalSecurityFindings:
        typeof r.maxCriticalSecurityFindings === 'number' && Number.isFinite(r.maxCriticalSecurityFindings) && r.maxCriticalSecurityFindings >= 0
          ? r.maxCriticalSecurityFindings
          : def.maxCriticalSecurityFindings,
      maxExposedSecrets:
        typeof r.maxExposedSecrets === 'number' && Number.isFinite(r.maxExposedSecrets) && r.maxExposedSecrets >= 0
          ? r.maxExposedSecrets
          : def.maxExposedSecrets,
      requireSbom: r.requireSbom ?? def.requireSbom,
      requireMandatoryTestsPass: r.requireMandatoryTestsPass ?? def.requireMandatoryTestsPass,
      minExecutedTests:
        typeof r.minExecutedTests === 'number' && Number.isFinite(r.minExecutedTests) && r.minExecutedTests >= 0
          ? r.minExecutedTests
          : def.minExecutedTests,
      maxSkippedTests:
        typeof r.maxSkippedTests === 'number' && Number.isFinite(r.maxSkippedTests) && r.maxSkippedTests >= 0
          ? r.maxSkippedTests
          : def.maxSkippedTests,
      forbidSkippedAsPass: r.forbidSkippedAsPass ?? true,
      requireArtifactIntegrity: r.requireArtifactIntegrity ?? def.requireArtifactIntegrity,
      minFpsAvg: typeof r.minFpsAvg === 'number' && Number.isFinite(r.minFpsAvg) ? r.minFpsAvg : undefined,
      minFpsOnePercentLow:
        typeof r.minFpsOnePercentLow === 'number' && Number.isFinite(r.minFpsOnePercentLow)
          ? r.minFpsOnePercentLow
          : undefined,
      minFpsZeroPointOnePercentLow:
        typeof r.minFpsZeroPointOnePercentLow === 'number' && Number.isFinite(r.minFpsZeroPointOnePercentLow)
          ? r.minFpsZeroPointOnePercentLow
          : undefined,
      maxRegressionPercent:
        typeof r.maxRegressionPercent === 'number' && Number.isFinite(r.maxRegressionPercent) && r.maxRegressionPercent >= 0
          ? r.maxRegressionPercent
          : undefined,
      maxRuntimeErrors:
        typeof r.maxRuntimeErrors === 'number' && Number.isFinite(r.maxRuntimeErrors) && r.maxRuntimeErrors >= 0
          ? r.maxRuntimeErrors
          : undefined,
      blockOnIncompatiblePerfBaseline: r.blockOnIncompatiblePerfBaseline ?? true,
      minTrustLevel: isValidTrustLevel(r.minTrustLevel) ? r.minTrustLevel : def.minTrustLevel,
      requireHumanReview: r.requireHumanReview ?? false
    },
    naJustifications: raw?.naJustifications
  };
}

/**
 * Evaluates a configurable non-compensatory ReleaseGatePolicy against verification evidence.
 * High scores in other areas can NEVER override a failed mandatory rule; skipped tests never become PASS.
 */
export function evaluateReleaseGatePolicy(params: {
  policy: ReleaseGatePolicy;
  results: VerificationResultsBundle;
  gameVerify?: GameVerifyResult | null;
  trustLevel: VerificationTrustLevel;
  humanReviewApproved?: boolean;
}): ReleaseGatePolicyEvaluation {
  const policy = sanitizeReleaseGatePolicy(params.policy);
  const { results, gameVerify, humanReviewApproved } = params;
  const trustLevel: VerificationTrustLevel = isValidTrustLevel(params.trustLevel)
    ? params.trustLevel
    : 'SELF_REPORTED';
  const r = policy.rules;
  const evaluated: EvaluatedPolicyRule[] = [];
  const blockingReasons: string[] = [];

  const pushRule = (rule: EvaluatedPolicyRule) => {
    evaluated.push(rule);
    if (
      rule.mandatory &&
      (rule.status === 'FAIL' ||
        rule.status === 'BLOCKED' ||
        rule.status === 'NOT_RUN' ||
        rule.status === 'INSUFFICIENT_EVIDENCE')
    ) {
      blockingReasons.push(`[${rule.ruleId}:${rule.status}] ${rule.reason}`);
    }
  };

  // 1. Mandatory Build Gate
  if (r.requireBuildPass) {
    const b = results.build ?? gameVerify?.build;
    if (!b) {
      pushRule({
        ruleId: 'BUILD_COMPILATION',
        mandatory: true,
        status: 'NOT_RUN',
        reason: 'Mandatory build verification evidence was not supplied.'
      });
    } else if (b.exitCode === 0 && b.errorCount === 0) {
      pushRule({
        ruleId: 'BUILD_COMPILATION',
        mandatory: true,
        status: 'PASS',
        reason: b.summary
      });
    } else {
      pushRule({
        ruleId: 'BUILD_COMPILATION',
        mandatory: true,
        status: 'FAIL',
        reason: b.summary
      });
    }
  } else {
    pushRule({
      ruleId: 'BUILD_COMPILATION',
      mandatory: false,
      status: 'N/A',
      reason: policy.naJustifications?.BUILD_COMPILATION ?? 'Build rule disabled by policy.'
    });
  }

  // 2. Security & Zero Secrets Gate
  if (!results.security) {
    pushRule({
      ruleId: 'SECURITY_CRITICAL_AND_SECRETS',
      mandatory: r.maxExposedSecrets === 0 && r.requireSbom === true,
      status: r.requireSbom ? 'NOT_RUN' : 'PARTIAL',
      reason: 'Security scanner evidence not provided.'
    });
  } else if (
    results.security.secretsDetected > r.maxExposedSecrets ||
    results.security.criticalFindings > r.maxCriticalSecurityFindings
  ) {
    pushRule({
      ruleId: 'SECURITY_CRITICAL_AND_SECRETS',
      mandatory: true,
      status: 'FAIL',
      reason: `Security threshold violated: secrets=${results.security.secretsDetected}, critical=${results.security.criticalFindings}.`
    });
  } else if (r.requireSbom && !results.security.sbomPresent) {
    pushRule({
      ruleId: 'SECURITY_CRITICAL_AND_SECRETS',
      mandatory: true,
      status: 'FAIL',
      reason: 'Policy requires an attached CycloneDX/SPDX SBOM.'
    });
  } else {
    pushRule({
      ruleId: 'SECURITY_CRITICAL_AND_SECRETS',
      mandatory: true,
      status: 'PASS',
      reason: results.security.summary
    });
  }

  // 3. Mandatory Tests Gate (Skipped tests NEVER converted to PASS; validates BOTH EditMode AND PlayMode — Audit V07-H1)
  if (r.requireMandatoryTestsPass) {
    const suites = [results.tests, gameVerify?.editModeTests, gameVerify?.playModeTests].filter(
      (s): s is NonNullable<typeof s> => Boolean(s)
    );
    if (suites.length === 0) {
      pushRule({
        ruleId: 'MANDATORY_TESTS',
        mandatory: true,
        status: 'NOT_RUN',
        reason: 'Mandatory test verification evidence was not supplied.'
      });
    } else {
      const anyFail = suites.find((t) => t.inconsistencyDetected || t.failed > 0 || t.errors > 0 || t.status === 'FAIL');
      const totalPassed = suites.reduce((acc, t) => acc + t.passed, 0);
      const totalSkipped = suites.reduce((acc, t) => acc + t.skipped, 0);
      const anyTrivial = suites.some((t) => t.trivialOrEmptyDetected);

      if (anyFail) {
        pushRule({
          ruleId: 'MANDATORY_TESTS',
          mandatory: true,
          status: 'FAIL',
          reason: anyFail.summary
        });
      } else if (anyTrivial || totalPassed < r.minExecutedTests) {
        pushRule({
          ruleId: 'MANDATORY_TESTS',
          mandatory: true,
          status: 'INSUFFICIENT_EVIDENCE',
          reason: `Insufficient real test evidence: passed=${totalPassed}, minRequired=${r.minExecutedTests}, trivial=${anyTrivial}.`
        });
      } else if (r.forbidSkippedAsPass && totalSkipped > r.maxSkippedTests) {
        pushRule({
          ruleId: 'MANDATORY_TESTS',
          mandatory: true,
          status: 'FAIL',
          reason: `Policy forbids converting skipped tests to PASS: ${totalSkipped} skipped exceeds maxSkippedTests=${r.maxSkippedTests}.`
        });
      } else {
        pushRule({
          ruleId: 'MANDATORY_TESTS',
          mandatory: true,
          status: totalSkipped > 0 ? 'PARTIAL' : 'PASS',
          reason: `${totalPassed} test(s) passed across ${suites.length} suite(s) (${totalSkipped} skipped).`
        });
      }
    }
  }

  // 4. Artifact Integrity Gate
  if (r.requireArtifactIntegrity) {
    const art = results.artifactIntegrity;
    const binStatus = gameVerify?.binariesStatus;
    if (!art && (!binStatus || binStatus === 'N/A')) {
      pushRule({
        ruleId: 'ARTIFACT_INTEGRITY',
        mandatory: true,
        status: 'NOT_RUN',
        reason: 'Artifact SHA-256 integrity evidence missing.'
      });
    } else if ((art && art.status === 'FAIL') || binStatus === 'FAIL') {
      pushRule({
        ruleId: 'ARTIFACT_INTEGRITY',
        mandatory: true,
        status: 'FAIL',
        reason: art?.summary ?? 'Game binary EXE/AAB integrity mismatch.'
      });
    } else if (art && art.status === 'INSUFFICIENT_EVIDENCE') {
      pushRule({
        ruleId: 'ARTIFACT_INTEGRITY',
        mandatory: true,
        status: 'INSUFFICIENT_EVIDENCE',
        reason: art.summary
      });
    } else {
      pushRule({
        ruleId: 'ARTIFACT_INTEGRITY',
        mandatory: true,
        status: 'PASS',
        reason: art?.summary ?? 'All declared binary artifacts verified.'
      });
    }
  }

  // 5. Performance & GameVerify Regression Gate (Audit V07-H1: enforces policy maxRegressionPercent + non-PASS statuses + results.performance thresholds)
  const hasPerfThreshold =
    r.minFpsAvg !== undefined ||
    r.minFpsOnePercentLow !== undefined ||
    r.minFpsZeroPointOnePercentLow !== undefined ||
    r.maxRegressionPercent !== undefined ||
    r.maxRuntimeErrors !== undefined;

  if (hasPerfThreshold || gameVerify || results.performance) {
    if (gameVerify) {
      const d = gameVerify.baselineComparison.deltas;
      const policyRegExceeded =
        r.maxRegressionPercent !== undefined &&
        ((d.fpsAvgDeltaPercent !== undefined && -d.fpsAvgDeltaPercent > r.maxRegressionPercent) ||
          (d.fpsOnePercentLowDeltaPercent !== undefined && -d.fpsOnePercentLowDeltaPercent > r.maxRegressionPercent) ||
          (d.fpsZeroPointOnePercentLowDeltaPercent !== undefined &&
            -d.fpsZeroPointOnePercentLowDeltaPercent > r.maxRegressionPercent) ||
          (d.frameTimeDeltaPercent !== undefined && d.frameTimeDeltaPercent > r.maxRegressionPercent) ||
          (d.memoryDeltaPercent !== undefined && d.memoryDeltaPercent > r.maxRegressionPercent));

      if (!gameVerify.baselineComparison.environmentCompatible && r.blockOnIncompatiblePerfBaseline !== false) {
        pushRule({
          ruleId: 'PERFORMANCE_AND_GAMEVERIFY',
          mandatory: true,
          status: 'BLOCKED',
          reason: `Incompatible baseline environment: ${gameVerify.baselineComparison.incompatibilityReasons.join(' ')}`
        });
      } else if (
        gameVerify.status === 'FAIL' ||
        gameVerify.status === 'BLOCKED' ||
        gameVerify.status === 'INSUFFICIENT_EVIDENCE' ||
        policyRegExceeded ||
        (r.minFpsAvg !== undefined && gameVerify.performance.fpsAvg < r.minFpsAvg) ||
        (r.minFpsOnePercentLow !== undefined && gameVerify.performance.fpsOnePercentLow < r.minFpsOnePercentLow) ||
        (r.minFpsZeroPointOnePercentLow !== undefined &&
          gameVerify.performance.fpsZeroPointOnePercentLow < r.minFpsZeroPointOnePercentLow) ||
        (r.maxRuntimeErrors !== undefined && gameVerify.performance.runtimeErrorsCount > r.maxRuntimeErrors)
      ) {
        pushRule({
          ruleId: 'PERFORMANCE_AND_GAMEVERIFY',
          mandatory: true,
          status: gameVerify.status === 'BLOCKED' ? 'BLOCKED' : 'FAIL',
          reason: policyRegExceeded
            ? `Policy maxRegressionPercent (${r.maxRegressionPercent}%) exceeded by baseline delta.`
            : gameVerify.summary
        });
      } else {
        pushRule({
          ruleId: 'PERFORMANCE_AND_GAMEVERIFY',
          mandatory: true,
          status: gameVerify.status === 'PARTIAL' ? 'PARTIAL' : 'PASS',
          reason: gameVerify.summary
        });
      }
    } else if (results.performance) {
      const rp = results.performance;
      const perfThresholdFail =
        (r.minFpsAvg !== undefined && (rp.fpsAvg === undefined || rp.fpsAvg < r.minFpsAvg)) ||
        (r.minFpsOnePercentLow !== undefined &&
          (rp.fpsOnePercentLow === undefined || rp.fpsOnePercentLow < r.minFpsOnePercentLow));
      pushRule({
        ruleId: 'PERFORMANCE_AND_GAMEVERIFY',
        mandatory: hasPerfThreshold,
        status:
          rp.status === 'FAIL' || perfThresholdFail
            ? 'FAIL'
            : rp.status === 'INSUFFICIENT_EVIDENCE'
              ? 'INSUFFICIENT_EVIDENCE'
              : 'PASS',
        reason: perfThresholdFail ? 'Performance telemetry failed policy FPS thresholds.' : rp.summary
      });
    } else if (hasPerfThreshold) {
      pushRule({
        ruleId: 'PERFORMANCE_AND_GAMEVERIFY',
        mandatory: true,
        status: 'NOT_RUN',
        reason: 'Policy mandates performance/FPS verification but no telemetry was supplied.'
      });
    }
  }

  // 6. Minimum Verification Trust Level Gate
  const meetsTrust = TRUST_LEVEL_ORDER[trustLevel] >= TRUST_LEVEL_ORDER[r.minTrustLevel];
  pushRule({
    ruleId: 'MINIMUM_TRUST_LEVEL',
    mandatory: true,
    status: meetsTrust ? 'PASS' : 'BLOCKED',
    reason: meetsTrust
      ? `Trust level '${trustLevel}' meets or exceeds minimum '${r.minTrustLevel}'.`
      : `Trust level '${trustLevel}' is below policy minimum '${r.minTrustLevel}'.`
  });

  // 7. Human Review Gate
  if (r.requireHumanReview) {
    pushRule({
      ruleId: 'HUMAN_REVIEW',
      mandatory: true,
      status: humanReviewApproved ? 'PASS' : 'BLOCKED',
      reason: humanReviewApproved
        ? 'Human reviewer sign-off recorded.'
        : 'Policy requires explicit human reviewer sign-off before release.'
    });
  }

  let overallStatus: GateStatus = 'PASS';
  if (evaluated.some((x) => x.mandatory && x.status === 'FAIL')) {
    overallStatus = 'FAIL';
  } else if (evaluated.some((x) => x.mandatory && x.status === 'BLOCKED')) {
    overallStatus = 'BLOCKED';
  } else if (evaluated.some((x) => x.mandatory && x.status === 'INSUFFICIENT_EVIDENCE')) {
    overallStatus = 'INSUFFICIENT_EVIDENCE';
  } else if (evaluated.some((x) => x.mandatory && x.status === 'NOT_RUN')) {
    overallStatus = 'NOT_RUN';
  } else if (evaluated.some((x) => x.status === 'PARTIAL')) {
    overallStatus = 'PARTIAL';
  }

  return {
    policyName: policy.name,
    overallStatus,
    releaseApproved: overallStatus === 'PASS',
    rules: evaluated,
    blockingReasons,
    nonCompensatoryNotice:
      'Release gate evaluation is strictly non-compensatory: no high score can mask a failed mandatory gate, and skipped tests are never converted to PASS.'
  };
}
