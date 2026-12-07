import {
  BuildVerificationResult,
  EvidenceOrigin,
  PoiArtifactRef,
  TestVerificationResult,
  VisualRegressionResult
} from './types.js';
import {
  runBuildVerifier,
  runTestVerifier,
  runVisualRegressionVerifier
} from './verifiers.js';

export interface GameExecutionContext {
  gameName: string;
  gameVersion: string;
  engine: string; // e.g. 'Unity 2022.3.40f1', 'Unity 6000.0', 'Godot 4.3'
  platform: 'windows-x64' | 'android-arm64' | 'linux-x64' | 'macos-arm64' | 'webgl';
  hardwareProfile: {
    cpu: string;
    gpu: string;
    ramGb: number;
    os: string;
  };
  resolution: string; // e.g. '1920x1080'
  graphicsPreset: 'low' | 'medium' | 'high' | 'ultra' | 'custom';
  sceneOrBenchmark: string;
  durationSeconds: number;
}

export interface GamePerformanceTelemetry {
  fpsAvg: number;
  fpsOnePercentLow: number;
  fpsZeroPointOnePercentLow: number;
  frameTimeMsAvg: number;
  frameTimeMsP99?: number;
  memoryMbPeak: number;
  loadTimeMs?: number;
  runtimeErrorsCount: number;
  crashCount: number;
}

export interface GamePhysicsEvidence {
  checksPassed: number;
  checksFailed: number;
  maxDriftUnits?: number;
  allowedMaxDriftUnits?: number;
  tunnelingIncidents: number;
}

export interface GameBotEvidence {
  botsSimulated: number;
  completionRatePercent: number;
  minCompletionRatePercent?: number;
  stuckBotsCount: number;
  illegalActionsCount: number;
}

export interface GamePersistenceEvidence {
  saveLoadRoundTripsPassed: number;
  saveLoadRoundTripsFailed: number;
  corruptedSavesCount: number;
  schemaMigrationVerified: boolean;
}

export interface GameBinaryIntegrityCheck {
  path: string;
  kind: 'windows_exe' | 'android_aab' | 'android_apk' | 'asset_bundle';
  declaredSha256: string;
  observedSha256: string;
  declaredSizeBytes: number;
  observedSizeBytes: number;
}

export interface GameVerifyInput {
  context: GameExecutionContext;
  build: {
    exitCode: number;
    errorCount?: number;
    warningCount?: number;
    durationMs: number;
    compilerVersion?: string;
    artifactsProduced?: number;
  };
  editModeXml?: string;
  playModeXml?: string;
  performance: GamePerformanceTelemetry;
  baseline?: {
    context: GameExecutionContext;
    performance: GamePerformanceTelemetry;
  };
  thresholds?: {
    minFpsAvg?: number;
    minFpsOnePercentLow?: number;
    minFpsZeroPointOnePercentLow?: number;
    maxFrameTimeMsAvg?: number;
    maxMemoryMbPeak?: number;
    maxRegressionPercent?: number;
    blockOnIncompatibleBaseline?: boolean;
  };
  physics?: GamePhysicsEvidence;
  bots?: GameBotEvidence;
  visual?: {
    screenshotsChecked: number;
    resolutionsChecked: string[];
    maxDiffPercent: number;
    allowedDiffPercent?: number;
    layoutOverflowPx: number;
    brokenImagesCount: number;
    consoleErrorsCount: number;
  };
  binaries?: GameBinaryIntegrityCheck[];
  persistence?: GamePersistenceEvidence;
  evidenceOrigin?: EvidenceOrigin;
}

export interface GameBaselineComparison {
  compared: boolean;
  environmentCompatible: boolean;
  incompatibilityReasons: string[];
  deltas: {
    fpsAvgDeltaPercent?: number;
    fpsOnePercentLowDeltaPercent?: number;
    fpsZeroPointOnePercentLowDeltaPercent?: number;
    frameTimeDeltaPercent?: number;
    memoryDeltaPercent?: number;
  };
  regressions: string[];
}

export interface GameVerifyResult {
  status: 'PASS' | 'FAIL' | 'PARTIAL' | 'BLOCKED' | 'INSUFFICIENT_EVIDENCE';
  evidenceOrigin: EvidenceOrigin;
  context: GameExecutionContext;
  build: BuildVerificationResult;
  editModeTests: TestVerificationResult | null;
  playModeTests: TestVerificationResult | null;
  performance: GamePerformanceTelemetry & {
    stabilityIndex: number; // 0..100 derived from 1% low & 0.1% low vs avg
    status: 'PASS' | 'FAIL';
  };
  baselineComparison: GameBaselineComparison;
  physicsStatus: 'PASS' | 'FAIL' | 'N/A';
  botsStatus: 'PASS' | 'FAIL' | 'N/A';
  visual: VisualRegressionResult | null;
  binariesStatus: 'PASS' | 'FAIL' | 'N/A';
  binaryArtifacts: PoiArtifactRef[];
  persistenceStatus: 'PASS' | 'FAIL' | 'N/A';
  issues: string[];
  warnings: string[];
  limitations: string[];
  summary: string;
}

function isFiniteNonNeg(v: unknown): v is number {
  return typeof v === 'number' && Number.isFinite(v) && v >= 0;
}

function checkContextCompatibility(
  cur: GameExecutionContext,
  base: GameExecutionContext
): { compatible: boolean; reasons: string[] } {
  const reasons: string[] = [];
  if (cur.platform !== base.platform) {
    reasons.push(`Platform mismatch: current='${cur.platform}' vs baseline='${base.platform}'.`);
  }
  if (cur.engine.trim().toLowerCase() !== base.engine.trim().toLowerCase()) {
    reasons.push(`Engine mismatch: current='${cur.engine}' vs baseline='${base.engine}'.`);
  }
  if (cur.resolution.trim().toLowerCase() !== base.resolution.trim().toLowerCase()) {
    reasons.push(`Resolution mismatch: current='${cur.resolution}' vs baseline='${base.resolution}'.`);
  }
  if (cur.graphicsPreset !== base.graphicsPreset) {
    reasons.push(`Graphics preset mismatch: current='${cur.graphicsPreset}' vs baseline='${base.graphicsPreset}'.`);
  }
  if (cur.hardwareProfile.gpu.trim().toLowerCase() !== base.hardwareProfile.gpu.trim().toLowerCase()) {
    reasons.push(`GPU mismatch: current='${cur.hardwareProfile.gpu}' vs baseline='${base.hardwareProfile.gpu}'.`);
  }
  if (cur.hardwareProfile.cpu.trim().toLowerCase() !== base.hardwareProfile.cpu.trim().toLowerCase()) {
    reasons.push(`CPU mismatch: current='${cur.hardwareProfile.cpu}' vs baseline='${base.hardwareProfile.cpu}'.`);
  }
  if (cur.hardwareProfile.ramGb !== base.hardwareProfile.ramGb) {
    reasons.push(`RAM mismatch: current=${cur.hardwareProfile.ramGb}GB vs baseline=${base.hardwareProfile.ramGb}GB.`);
  }
  if (cur.hardwareProfile.os.trim().toLowerCase() !== base.hardwareProfile.os.trim().toLowerCase()) {
    reasons.push(`OS mismatch: current='${cur.hardwareProfile.os}' vs baseline='${base.hardwareProfile.os}'.`);
  }
  if (cur.sceneOrBenchmark.trim().toLowerCase() !== base.sceneOrBenchmark.trim().toLowerCase()) {
    reasons.push(`Scene/benchmark mismatch: current='${cur.sceneOrBenchmark}' vs baseline='${base.sceneOrBenchmark}'.`);
  }
  if (Math.abs(cur.durationSeconds - base.durationSeconds) > Math.max(5, base.durationSeconds * 0.2)) {
    reasons.push(`Benchmark duration mismatch: current=${cur.durationSeconds}s vs baseline=${base.durationSeconds}s.`);
  }
  return { compatible: reasons.length === 0, reasons };
}

/**
 * AIVOLUTION GameVerify deterministic verification engine (V0.7).
 * Verifies compilation, Unity EditMode/PlayMode, FPS/1%/0.1% low, frame time, memory,
 * stability, physics, bots, visual regression, EXE/AAB integrity, persistence, runtime errors,
 * and hardware/resolution-compatible baseline comparisons.
 */
export function runGameVerifier(input: GameVerifyInput): GameVerifyResult {
  const origin = input.evidenceOrigin ?? 'VERIFIER_REPRODUCED';
  const issues: string[] = [];
  const warnings: string[] = [];
  const limitations = [
    `Performance and runtime checks apply strictly to ${input.context.gameName} v${input.context.gameVersion} on ${input.context.platform} (${input.context.resolution}, ${input.context.graphicsPreset}, GPU=${input.context.hardwareProfile.gpu}, ${input.context.durationSeconds}s).`,
    'GameVerify does not prove absence of gameplay bugs outside the executed EditMode/PlayMode suites and benchmark scenes.'
  ];

  // Validate mandatory context fields
  if (
    !input.context.gameName.trim() ||
    !input.context.gameVersion.trim() ||
    !input.context.resolution.trim() ||
    !input.context.hardwareProfile.gpu.trim() ||
    !isFiniteNonNeg(input.context.durationSeconds) ||
    input.context.durationSeconds <= 0
  ) {
    issues.push('Incomplete or invalid GameExecutionContext (hardware, resolution, graphics preset, version, durationSeconds > 0 required).');
  }

  // 1. Compilation
  const build = runBuildVerifier({
    exitCode: input.build.exitCode,
    errorCount: input.build.errorCount,
    warningCount: input.build.warningCount,
    durationMs: input.build.durationMs,
    compilerVersion: input.build.compilerVersion ?? input.context.engine,
    artifactsProduced: input.build.artifactsProduced ?? input.binaries?.length ?? 0,
    evidenceOrigin: origin
  });
  if (build.status === 'FAIL') issues.push(...build.issues);

  // 2. Unity EditMode & PlayMode Tests
  const editModeTests = input.editModeXml
    ? runTestVerifier({ format: 'unity', rawContent: input.editModeXml, evidenceOrigin: origin })
    : null;
  if (editModeTests && editModeTests.status !== 'PASS') {
    issues.push(`EditMode tests ${editModeTests.status}: ${editModeTests.summary}`);
  }

  const playModeTests = input.playModeXml
    ? runTestVerifier({ format: 'unity', rawContent: input.playModeXml, evidenceOrigin: origin })
    : null;
  if (playModeTests && playModeTests.status !== 'PASS') {
    issues.push(`PlayMode tests ${playModeTests.status}: ${playModeTests.summary}`);
  }

  // 3. Performance, 1% low, 0.1% low, frame time, memory, runtime errors (Audit V07-C1 & V07-H2 hardened)
  const p = input.performance;
  const t = input.thresholds ?? {};
  const maxRegPct = isFiniteNonNeg(t.maxRegressionPercent) ? t.maxRegressionPercent : 15;
  let perfOk = true;

  if (
    !p ||
    !isFiniteNonNeg(p.fpsAvg) ||
    p.fpsAvg <= 0 ||
    !isFiniteNonNeg(p.fpsOnePercentLow) ||
    !isFiniteNonNeg(p.fpsZeroPointOnePercentLow) ||
    !isFiniteNonNeg(p.frameTimeMsAvg) ||
    !isFiniteNonNeg(p.memoryMbPeak) ||
    !isFiniteNonNeg(p.runtimeErrorsCount) ||
    !isFiniteNonNeg(p.crashCount)
  ) {
    perfOk = false;
    issues.push('Invalid non-finite, zero FPS, or negative GameVerify performance telemetry rejected (fail-closed).');
  } else {
    // Audit V09-H4 fix: fail closed if any provided performance threshold is non-finite or negative
    const thresholdFields: Array<[string, number | undefined]> = [
      ['minFpsAvg', t.minFpsAvg],
      ['minFpsOnePercentLow', t.minFpsOnePercentLow],
      ['minFpsZeroPointOnePercentLow', t.minFpsZeroPointOnePercentLow],
      ['maxFrameTimeMsAvg', t.maxFrameTimeMsAvg],
      ['maxMemoryMbPeak', t.maxMemoryMbPeak],
      ['maxRegressionPercent', t.maxRegressionPercent]
    ];
    for (const [label, val] of thresholdFields) {
      if (val !== undefined && !isFiniteNonNeg(val)) {
        perfOk = false;
        issues.push(`Invalid non-finite or negative GameVerify threshold '${label}' rejected (fail-closed).`);
      }
    }
    if (p.fpsOnePercentLow > p.fpsAvg + 0.1 || p.fpsZeroPointOnePercentLow > p.fpsOnePercentLow + 0.1) {
      perfOk = false;
      issues.push('Impossible FPS percentile ordering: 0.1% low <= 1% low <= avg FPS invariant violated.');
    }
    if (t.minFpsAvg !== undefined && p.fpsAvg < t.minFpsAvg) {
      perfOk = false;
      issues.push(`FPS avg ${p.fpsAvg} below threshold ${t.minFpsAvg}.`);
    }
    if (t.minFpsOnePercentLow !== undefined && p.fpsOnePercentLow < t.minFpsOnePercentLow) {
      perfOk = false;
      issues.push(`1% low FPS ${p.fpsOnePercentLow} below threshold ${t.minFpsOnePercentLow}.`);
    }
    if (
      t.minFpsZeroPointOnePercentLow !== undefined &&
      p.fpsZeroPointOnePercentLow < t.minFpsZeroPointOnePercentLow
    ) {
      perfOk = false;
      issues.push(
        `0.1% low FPS ${p.fpsZeroPointOnePercentLow} below threshold ${t.minFpsZeroPointOnePercentLow}.`
      );
    }
    if (t.maxFrameTimeMsAvg !== undefined && p.frameTimeMsAvg > t.maxFrameTimeMsAvg) {
      perfOk = false;
      issues.push(`Avg frame time ${p.frameTimeMsAvg}ms exceeds limit ${t.maxFrameTimeMsAvg}ms.`);
    }
    if (t.maxMemoryMbPeak !== undefined && p.memoryMbPeak > t.maxMemoryMbPeak) {
      perfOk = false;
      issues.push(`Peak memory ${p.memoryMbPeak}MB exceeds limit ${t.maxMemoryMbPeak}MB.`);
    }
    if (p.runtimeErrorsCount > 0) {
      perfOk = false;
      issues.push(`${p.runtimeErrorsCount} runtime error(s) recorded during game verification.`);
    }
    if (p.crashCount > 0) {
      perfOk = false;
      issues.push(`${p.crashCount} crash/ANR incident(s) recorded.`);
    }
  }

  const stabilityIndex =
    p.fpsAvg > 0 && Number.isFinite(p.fpsOnePercentLow) && Number.isFinite(p.fpsZeroPointOnePercentLow)
      ? Math.max(
          0,
          Math.min(
            100,
            Math.round(((p.fpsOnePercentLow / p.fpsAvg) * 0.6 + (p.fpsZeroPointOnePercentLow / p.fpsAvg) * 0.4) * 100)
          )
        )
      : 0;

  // 4. Hardware/Resolution-Aware Baseline Comparison
  const baselineComparison: GameBaselineComparison = {
    compared: Boolean(input.baseline),
    environmentCompatible: true,
    incompatibilityReasons: [],
    deltas: {},
    regressions: []
  };

  if (input.baseline) {
    const compat = checkContextCompatibility(input.context, input.baseline.context);
    baselineComparison.environmentCompatible = compat.compatible;
    baselineComparison.incompatibilityReasons = compat.reasons;

    if (!compat.compatible) {
      warnings.push(
        `INCOMPATIBLE_ENVIRONMENT_COMPARISON: Baseline conditions differ (${compat.reasons.join(' ')})`
      );
      if (t.blockOnIncompatibleBaseline !== false) {
        issues.push(
          `Blocked incompatible baseline comparison: ${compat.reasons.join(' ')}`
        );
      }
    }

    const bp = input.baseline.performance;
    if (
      !bp ||
      !isFiniteNonNeg(bp.fpsAvg) ||
      bp.fpsAvg <= 0 ||
      !isFiniteNonNeg(bp.fpsOnePercentLow) ||
      !isFiniteNonNeg(bp.fpsZeroPointOnePercentLow) ||
      !isFiniteNonNeg(bp.frameTimeMsAvg) ||
      !isFiniteNonNeg(bp.memoryMbPeak)
    ) {
      perfOk = false;
      issues.push('Invalid baseline performance telemetry rejected (fail-closed).');
    } else {
      if (bp.fpsAvg > 0 && isFiniteNonNeg(p.fpsAvg)) {
        const delta = ((p.fpsAvg - bp.fpsAvg) / bp.fpsAvg) * 100;
        baselineComparison.deltas.fpsAvgDeltaPercent = Math.round(delta * 100) / 100;
        if (-delta > maxRegPct) {
          baselineComparison.regressions.push(
            `FPS avg regressed ${(-delta).toFixed(1)}% (${p.fpsAvg} vs ${bp.fpsAvg}).`
          );
        }
      }
      if (bp.fpsOnePercentLow > 0 && isFiniteNonNeg(p.fpsOnePercentLow)) {
        const delta = ((p.fpsOnePercentLow - bp.fpsOnePercentLow) / bp.fpsOnePercentLow) * 100;
        baselineComparison.deltas.fpsOnePercentLowDeltaPercent = Math.round(delta * 100) / 100;
        if (-delta > maxRegPct) {
          baselineComparison.regressions.push(
            `1% low FPS regressed ${(-delta).toFixed(1)}% (${p.fpsOnePercentLow} vs ${bp.fpsOnePercentLow}).`
          );
        }
      }
      if (bp.fpsZeroPointOnePercentLow > 0 && isFiniteNonNeg(p.fpsZeroPointOnePercentLow)) {
        const delta =
          ((p.fpsZeroPointOnePercentLow - bp.fpsZeroPointOnePercentLow) / bp.fpsZeroPointOnePercentLow) * 100;
        baselineComparison.deltas.fpsZeroPointOnePercentLowDeltaPercent = Math.round(delta * 100) / 100;
        if (-delta > maxRegPct) {
          baselineComparison.regressions.push(
            `0.1% low FPS regressed ${(-delta).toFixed(1)}% (${p.fpsZeroPointOnePercentLow} vs ${bp.fpsZeroPointOnePercentLow}).`
          );
        }
      }
      if (bp.frameTimeMsAvg > 0 && isFiniteNonNeg(p.frameTimeMsAvg)) {
        const delta = ((p.frameTimeMsAvg - bp.frameTimeMsAvg) / bp.frameTimeMsAvg) * 100;
        baselineComparison.deltas.frameTimeDeltaPercent = Math.round(delta * 100) / 100;
        if (delta > maxRegPct) {
          baselineComparison.regressions.push(
            `Frame time regressed +${delta.toFixed(1)}% (${p.frameTimeMsAvg}ms vs ${bp.frameTimeMsAvg}ms).`
          );
        }
      }
      if (bp.memoryMbPeak > 0 && isFiniteNonNeg(p.memoryMbPeak)) {
        const delta = ((p.memoryMbPeak - bp.memoryMbPeak) / bp.memoryMbPeak) * 100;
        baselineComparison.deltas.memoryDeltaPercent = Math.round(delta * 100) / 100;
        if (delta > maxRegPct) {
          baselineComparison.regressions.push(
            `Peak memory regressed +${delta.toFixed(1)}% (${p.memoryMbPeak}MB vs ${bp.memoryMbPeak}MB).`
          );
        }
      }
      if (baselineComparison.regressions.length > 0) {
        perfOk = false;
        issues.push(...baselineComparison.regressions);
      }
    }
  }

  // 5. Physics verification (Audit V07-H2 strict numeric checks)
  let physicsStatus: GameVerifyResult['physicsStatus'] = 'N/A';
  if (input.physics) {
    const ph = input.physics;
    const validPh =
      isFiniteNonNeg(ph.checksPassed) &&
      isFiniteNonNeg(ph.checksFailed) &&
      isFiniteNonNeg(ph.tunnelingIncidents) &&
      (ph.maxDriftUnits === undefined || isFiniteNonNeg(ph.maxDriftUnits));
    const driftExceeded =
      ph.maxDriftUnits !== undefined &&
      ph.allowedMaxDriftUnits !== undefined &&
      ph.maxDriftUnits > ph.allowedMaxDriftUnits;
    if (!validPh || ph.checksFailed > 0 || ph.tunnelingIncidents > 0 || driftExceeded || ph.checksPassed <= 0) {
      physicsStatus = 'FAIL';
      issues.push(
        !validPh
          ? 'Invalid non-finite or negative physics metrics rejected.'
          : `Physics verification failed (passed=${ph.checksPassed}, failed=${ph.checksFailed}, tunneling=${ph.tunnelingIncidents}${driftExceeded ? `, drift=${ph.maxDriftUnits}>${ph.allowedMaxDriftUnits}` : ''}).`
      );
    } else {
      physicsStatus = 'PASS';
    }
  }

  // 6. Bot behavior verification (Audit V07-H2 strict numeric checks — empty {} fails closed!)
  let botsStatus: GameVerifyResult['botsStatus'] = 'N/A';
  if (input.bots) {
    const b = input.bots;
    const minRate = isFiniteNonNeg(b.minCompletionRatePercent) ? b.minCompletionRatePercent : 90;
    const validBots =
      isFiniteNonNeg(b.botsSimulated) &&
      isFiniteNonNeg(b.completionRatePercent) &&
      isFiniteNonNeg(b.stuckBotsCount) &&
      isFiniteNonNeg(b.illegalActionsCount);
    if (
      !validBots ||
      b.botsSimulated <= 0 ||
      b.stuckBotsCount > 0 ||
      b.illegalActionsCount > 0 ||
      b.completionRatePercent < minRate
    ) {
      botsStatus = 'FAIL';
      issues.push(
        !validBots
          ? 'Invalid or empty bot verification metrics rejected.'
          : `Bot verification failed (completion=${b.completionRatePercent}%<${minRate}%, stuck=${b.stuckBotsCount}, illegal=${b.illegalActionsCount}).`
      );
    } else {
      botsStatus = 'PASS';
    }
  }

  // 7. Visual regression
  const visual = input.visual
    ? runVisualRegressionVerifier({ ...input.visual, evidenceOrigin: origin })
    : null;
  if (visual && visual.status !== 'PASS') {
    issues.push(...visual.issues);
  }

  // 8. Windows EXE & Android AAB binary integrity
  let binariesStatus: GameVerifyResult['binariesStatus'] = 'N/A';
  const binaryArtifacts: PoiArtifactRef[] = [];
  if (input.binaries && input.binaries.length > 0) {
    let allBinOk = true;
    for (const bin of input.binaries) {
      const validHex =
        typeof bin.declaredSha256 === 'string' &&
        typeof bin.observedSha256 === 'string' &&
        /^[0-9a-f]{64}$/i.test(bin.declaredSha256) &&
        /^[0-9a-f]{64}$/i.test(bin.observedSha256);
      const match =
        validHex &&
        bin.declaredSha256.toLowerCase() === bin.observedSha256.toLowerCase() &&
        isFiniteNonNeg(bin.declaredSizeBytes) &&
        isFiniteNonNeg(bin.observedSizeBytes) &&
        bin.declaredSizeBytes === bin.observedSizeBytes &&
        bin.declaredSizeBytes > 0;
      if (!match) {
        allBinOk = false;
        issues.push(`Binary integrity mismatch for ${bin.kind} '${String(bin.path)}'.`);
      }
      binaryArtifacts.push({
        path: String(bin.path ?? ''),
        sha256: typeof bin.observedSha256 === 'string' ? bin.observedSha256.toLowerCase() : '',
        sizeBytes: isFiniteNonNeg(bin.observedSizeBytes) ? bin.observedSizeBytes : 0,
        role: 'build_output',
        mediaType: bin.kind === 'android_aab' ? 'application/vnd.android.aab' : 'application/octet-stream'
      });
    }
    binariesStatus = allBinOk ? 'PASS' : 'FAIL';
  }

  // 9. Data persistence (Audit V07-H2 strict checks — empty {} & schemaMigrationVerified=false fail!)
  let persistenceStatus: GameVerifyResult['persistenceStatus'] = 'N/A';
  if (input.persistence) {
    const ps = input.persistence;
    const validPs =
      isFiniteNonNeg(ps.saveLoadRoundTripsPassed) &&
      isFiniteNonNeg(ps.saveLoadRoundTripsFailed) &&
      isFiniteNonNeg(ps.corruptedSavesCount) &&
      typeof ps.schemaMigrationVerified === 'boolean';
    if (
      !validPs ||
      ps.saveLoadRoundTripsFailed > 0 ||
      ps.corruptedSavesCount > 0 ||
      ps.saveLoadRoundTripsPassed <= 0 ||
      !ps.schemaMigrationVerified
    ) {
      persistenceStatus = 'FAIL';
      issues.push(
        !validPs
          ? 'Invalid or empty persistence verification metrics rejected.'
          : `Persistence verification failed (passed=${ps.saveLoadRoundTripsPassed}, failed=${ps.saveLoadRoundTripsFailed}, corrupted=${ps.corruptedSavesCount}, schemaMigration=${ps.schemaMigrationVerified}).`
      );
    } else {
      persistenceStatus = 'PASS';
    }
  }

  // Determine final GameVerify status
  let status: GameVerifyResult['status'] = 'PASS';
  if (
    build.status === 'FAIL' ||
    !perfOk ||
    binariesStatus === 'FAIL' ||
    physicsStatus === 'FAIL' ||
    botsStatus === 'FAIL' ||
    persistenceStatus === 'FAIL' ||
    (editModeTests && editModeTests.status === 'FAIL') ||
    (playModeTests && playModeTests.status === 'FAIL') ||
    (visual && visual.status === 'FAIL')
  ) {
    status = 'FAIL';
  } else if (!baselineComparison.environmentCompatible && t.blockOnIncompatibleBaseline !== false) {
    status = 'BLOCKED';
  } else if (issues.length > 0) {
    status = 'FAIL';
  } else if (warnings.length > 0) {
    status = 'PARTIAL';
  }

  // Sanitize returned numeric telemetry to finite non-negative numbers (prevents unsanitized string persistence — Audit V07-C1)
  const sanitizedPerf: GamePerformanceTelemetry = {
    fpsAvg: isFiniteNonNeg(p?.fpsAvg) ? p.fpsAvg : 0,
    fpsOnePercentLow: isFiniteNonNeg(p?.fpsOnePercentLow) ? p.fpsOnePercentLow : 0,
    fpsZeroPointOnePercentLow: isFiniteNonNeg(p?.fpsZeroPointOnePercentLow) ? p.fpsZeroPointOnePercentLow : 0,
    frameTimeMsAvg: isFiniteNonNeg(p?.frameTimeMsAvg) ? p.frameTimeMsAvg : 0,
    frameTimeMsP99: isFiniteNonNeg(p?.frameTimeMsP99) ? p.frameTimeMsP99 : undefined,
    memoryMbPeak: isFiniteNonNeg(p?.memoryMbPeak) ? p.memoryMbPeak : 0,
    loadTimeMs: isFiniteNonNeg(p?.loadTimeMs) ? p.loadTimeMs : undefined,
    runtimeErrorsCount: isFiniteNonNeg(p?.runtimeErrorsCount) ? Math.floor(p.runtimeErrorsCount) : 0,
    crashCount: isFiniteNonNeg(p?.crashCount) ? Math.floor(p.crashCount) : 0
  };

  return {
    status,
    evidenceOrigin: origin,
    context: input.context,
    build,
    editModeTests,
    playModeTests,
    performance: {
      ...sanitizedPerf,
      stabilityIndex,
      status: perfOk ? 'PASS' : 'FAIL'
    },
    baselineComparison,
    physicsStatus,
    botsStatus,
    visual,
    binariesStatus,
    binaryArtifacts,
    persistenceStatus,
    issues,
    warnings,
    limitations,
    summary:
      status === 'PASS'
        ? `GameVerify PASS for ${input.context.gameName} v${input.context.gameVersion}: ${p.fpsAvg} FPS avg (${p.fpsOnePercentLow} 1% low, ${p.fpsZeroPointOnePercentLow} 0.1% low, stability ${stabilityIndex}/100, 0 runtime errors).`
        : `GameVerify ${status} for ${input.context.gameName} v${input.context.gameVersion}: ${issues[0] ?? warnings[0] ?? 'check issues'}`
  };
}
