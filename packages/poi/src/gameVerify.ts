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
  engine: string; // e.g. 'Unity 2022.3.40f1', 'Godot 4.3', 'Unreal Engine 5.4', 'HTML5 WebGL'
  engineFamily?: 'unity' | 'godot' | 'unreal' | 'web-game' | 'custom';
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
  stutteringEventsCount?: number;
  stutterRatioPct?: number;
  cpuUsagePct?: number;
  gpuUsagePct?: number;
  sceneLoadTimeMs?: number;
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

function cleanGvStr(v: unknown, maxLen = 120): string {
  if (typeof v !== 'string') return '';
  return v.replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, maxLen);
}

function sanitizeGameContext(raw: unknown): { context: GameExecutionContext; valid: boolean } {
  const obj = raw && typeof raw === 'object' ? (raw as Record<string, unknown>) : {};
  const hw = obj.hardwareProfile && typeof obj.hardwareProfile === 'object' ? (obj.hardwareProfile as Record<string, unknown>) : {};
  const allowedPlatforms = ['windows-x64', 'android-arm64', 'linux-x64', 'macos-arm64', 'webgl'] as const;
  const allowedPresets = ['low', 'medium', 'high', 'ultra', 'custom'] as const;
  const allowedFamilies = ['unity', 'godot', 'unreal', 'web-game', 'custom'] as const;

  const platformOk = typeof obj.platform === 'string' && (allowedPlatforms as readonly string[]).includes(obj.platform);
  const presetOk = typeof obj.graphicsPreset === 'string' && (allowedPresets as readonly string[]).includes(obj.graphicsPreset);
  const familyOk =
    obj.engineFamily === undefined ||
    (typeof obj.engineFamily === 'string' && (allowedFamilies as readonly string[]).includes(obj.engineFamily));

  const context: GameExecutionContext = {
    gameName: cleanGvStr(obj.gameName, 120),
    gameVersion: cleanGvStr(obj.gameVersion, 60),
    engine: cleanGvStr(obj.engine, 80),
    engineFamily: familyOk ? (obj.engineFamily as GameExecutionContext['engineFamily']) : undefined,
    platform: platformOk ? (obj.platform as GameExecutionContext['platform']) : 'windows-x64',
    hardwareProfile: {
      cpu: cleanGvStr(hw.cpu, 100),
      gpu: cleanGvStr(hw.gpu, 100),
      ramGb: isFiniteNonNeg(hw.ramGb) ? hw.ramGb : 0,
      os: cleanGvStr(hw.os, 80)
    },
    resolution: cleanGvStr(obj.resolution, 40),
    graphicsPreset: presetOk ? (obj.graphicsPreset as GameExecutionContext['graphicsPreset']) : 'custom',
    sceneOrBenchmark: cleanGvStr(obj.sceneOrBenchmark, 120),
    durationSeconds: isFiniteNonNeg(obj.durationSeconds) ? obj.durationSeconds : 0
  };

  const valid =
    Boolean(context.gameName) &&
    Boolean(context.gameVersion) &&
    Boolean(context.resolution) &&
    Boolean(context.hardwareProfile.gpu) &&
    platformOk &&
    presetOk &&
    familyOk &&
    context.durationSeconds > 0;
  return { context, valid };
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
  if (
    !isFiniteNonNeg(base.durationSeconds) ||
    base.durationSeconds <= 0 ||
    Math.abs(cur.durationSeconds - base.durationSeconds) > Math.max(5, base.durationSeconds * 0.2)
  ) {
    reasons.push(`Benchmark duration mismatch: current=${cur.durationSeconds}s vs baseline=${base.durationSeconds}s.`);
  }
  return { compatible: reasons.length === 0, reasons };
}

/**
 * AIVOLUTION GameVerify deterministic verification engine (V0.7 + V1.2 Advanced Hardening).
 * Verifies compilation, Unity/Godot/Unreal/WebGL tests, FPS/1%/0.1% low, frame time, stuttering,
 * CPU/GPU, scene load, memory, stability, physics, bots, visual regression, EXE/AAB integrity,
 * persistence, runtime errors, and hardware/resolution-compatible baseline comparisons.
 */
export function runGameVerifier(input: GameVerifyInput): GameVerifyResult {
  const safeInput = input && typeof input === 'object' ? input : ({} as GameVerifyInput);
  const origin = safeInput.evidenceOrigin ?? 'VERIFIER_REPRODUCED';
  const issues: string[] = [];
  const warnings: string[] = [];
  const { context: ctx, valid: ctxValid } = sanitizeGameContext(safeInput.context);
  const limitations = [
    `Performance and runtime checks apply strictly to ${ctx.gameName || 'unknown'} v${ctx.gameVersion || '0'} on ${ctx.platform} (${ctx.resolution || 'unspecified'}, ${ctx.graphicsPreset}, GPU=${ctx.hardwareProfile.gpu || 'unspecified'}, ${ctx.durationSeconds}s).`,
    'GameVerify does not prove absence of gameplay bugs outside the executed EditMode/PlayMode suites and benchmark scenes.'
  ];

  // Validate mandatory context fields (Audit V12-H4 null-safe & sanitized)
  if (!ctxValid) {
    issues.push('Incomplete or invalid GameExecutionContext (hardware, resolution, graphics preset, version, durationSeconds > 0 required).');
  }

  // 1. Compilation
  const safeBuild = safeInput.build && typeof safeInput.build === 'object' ? safeInput.build : { exitCode: -1, durationMs: 0 };
  const safeBinaries = Array.isArray(safeInput.binaries) ? safeInput.binaries.slice(0, 64) : [];
  if (safeInput.binaries !== undefined && (!Array.isArray(safeInput.binaries) || safeInput.binaries.length > 64)) {
    issues.push('Invalid or oversized binaries list (>64 entries rejected fail-closed).');
  }
  const build = runBuildVerifier({
    exitCode: safeBuild.exitCode,
    errorCount: safeBuild.errorCount,
    warningCount: safeBuild.warningCount,
    durationMs: safeBuild.durationMs,
    compilerVersion: safeBuild.compilerVersion ?? ctx.engine,
    artifactsProduced: safeBuild.artifactsProduced ?? safeBinaries.length,
    evidenceOrigin: origin
  });
  if (build.status === 'FAIL') issues.push(...build.issues);

  // 2. Unity EditMode & PlayMode Tests
  const editModeTests = typeof safeInput.editModeXml === 'string' && safeInput.editModeXml
    ? runTestVerifier({ format: 'unity', rawContent: safeInput.editModeXml, evidenceOrigin: origin })
    : null;
  if (editModeTests && editModeTests.status !== 'PASS') {
    issues.push(`EditMode tests ${editModeTests.status}: ${editModeTests.summary}`);
  }

  const playModeTests = typeof safeInput.playModeXml === 'string' && safeInput.playModeXml
    ? runTestVerifier({ format: 'unity', rawContent: safeInput.playModeXml, evidenceOrigin: origin })
    : null;
  if (playModeTests && playModeTests.status !== 'PASS') {
    issues.push(`PlayMode tests ${playModeTests.status}: ${playModeTests.summary}`);
  }

  // 3. Performance, 1% low, 0.1% low, frame time, memory, runtime errors (Audit V07-C1, V07-H2 & V12-H4 hardened)
  const p = safeInput.performance && typeof safeInput.performance === 'object' ? safeInput.performance : null;
  const t = safeInput.thresholds && typeof safeInput.thresholds === 'object' ? safeInput.thresholds : {};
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
    // Audit V12-H4: validate optional P99 frame time & loadTimeMs fail-closed when supplied
    if (p.frameTimeMsP99 !== undefined && !isFiniteNonNeg(p.frameTimeMsP99)) {
      perfOk = false;
      issues.push('Invalid non-finite or negative frameTimeMsP99 rejected (fail-closed).');
    }
    if (p.loadTimeMs !== undefined && !isFiniteNonNeg(p.loadTimeMs)) {
      perfOk = false;
      issues.push('Invalid non-finite or negative loadTimeMs rejected (fail-closed).');
    }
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
    p && isFiniteNonNeg(p.fpsAvg) && p.fpsAvg > 0 && isFiniteNonNeg(p.fpsOnePercentLow) && isFiniteNonNeg(p.fpsZeroPointOnePercentLow)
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
    compared: Boolean(safeInput.baseline),
    environmentCompatible: true,
    incompatibilityReasons: [],
    deltas: {},
    regressions: []
  };

  if (safeInput.baseline && typeof safeInput.baseline === 'object') {
    const { context: baseCtx, valid: baseCtxValid } = sanitizeGameContext(safeInput.baseline.context);
    const compat = baseCtxValid
      ? checkContextCompatibility(ctx, baseCtx)
      : { compatible: false, reasons: ['Invalid or incomplete baseline GameExecutionContext.'] };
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

    const bp = safeInput.baseline.performance;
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
    } else if (p) {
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

  // V1.2 Extended Stuttering, CPU/GPU & Scene Load Telemetry Checks (Audit V12-H4 null-safe & strict integer/range)
  if (p) {
    if (p.stutteringEventsCount !== undefined) {
      if (!isFiniteNonNeg(p.stutteringEventsCount) || !Number.isInteger(p.stutteringEventsCount)) {
        perfOk = false;
        issues.push('Invalid non-integer stutteringEventsCount rejected (fail-closed).');
      } else if (p.stutteringEventsCount > 10) {
        perfOk = false;
        issues.push(`Excessive frame stuttering detected (${p.stutteringEventsCount} stutter spikes > 10 limit).`);
      }
    }
    if (p.stutterRatioPct !== undefined) {
      if (!isFiniteNonNeg(p.stutterRatioPct) || p.stutterRatioPct > 100) {
        perfOk = false;
        issues.push('Invalid stutterRatioPct (must be in [0, 100]).');
      } else if (p.stutterRatioPct > 5) {
        perfOk = false;
        issues.push(`High stutter ratio (${p.stutterRatioPct}% > 5% threshold).`);
      }
    }
    if (p.cpuUsagePct !== undefined && (!isFiniteNonNeg(p.cpuUsagePct) || p.cpuUsagePct > 100)) {
      perfOk = false;
      issues.push('Invalid cpuUsagePct (must be in [0, 100]).');
    }
    if (p.gpuUsagePct !== undefined && (!isFiniteNonNeg(p.gpuUsagePct) || p.gpuUsagePct > 100)) {
      perfOk = false;
      issues.push('Invalid gpuUsagePct (must be in [0, 100]).');
    }
    if (p.sceneLoadTimeMs !== undefined) {
      if (!isFiniteNonNeg(p.sceneLoadTimeMs)) {
        perfOk = false;
        issues.push('Invalid non-finite sceneLoadTimeMs rejected.');
      } else if (p.sceneLoadTimeMs > 30_000) {
        perfOk = false;
        issues.push(`Excessive scene load time (${p.sceneLoadTimeMs}ms > 30000ms fail threshold).`);
      } else if (p.sceneLoadTimeMs > 15_000) {
        warnings.push(`Slow scene load time (${p.sceneLoadTimeMs}ms > 15000ms target).`);
      }
    }
  }

  // 5. Physics verification (Audit V07-H2 & V12-H4 strict numeric checks including allowedMaxDriftUnits)
  let physicsStatus: GameVerifyResult['physicsStatus'] = 'N/A';
  if (safeInput.physics) {
    const ph = safeInput.physics;
    const validPh =
      isFiniteNonNeg(ph.checksPassed) &&
      isFiniteNonNeg(ph.checksFailed) &&
      isFiniteNonNeg(ph.tunnelingIncidents) &&
      (ph.maxDriftUnits === undefined || isFiniteNonNeg(ph.maxDriftUnits)) &&
      (ph.allowedMaxDriftUnits === undefined || isFiniteNonNeg(ph.allowedMaxDriftUnits));
    const driftExceeded =
      validPh &&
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

  // 6. Bot behavior verification (Audit V07-H2 & V12-H4 strict numeric checks — minCompletionRatePercent in (0, 100] & completionRate <= 100)
  let botsStatus: GameVerifyResult['botsStatus'] = 'N/A';
  if (safeInput.bots) {
    const b = safeInput.bots;
    const minRateValid =
      b.minCompletionRatePercent === undefined ||
      (isFiniteNonNeg(b.minCompletionRatePercent) && b.minCompletionRatePercent > 0 && b.minCompletionRatePercent <= 100);
    const minRate = b.minCompletionRatePercent === undefined ? 90 : b.minCompletionRatePercent;
    const validBots =
      minRateValid &&
      isFiniteNonNeg(b.botsSimulated) &&
      isFiniteNonNeg(b.completionRatePercent) &&
      b.completionRatePercent <= 100 &&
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
          ? 'Invalid or out-of-range bot verification metrics rejected.'
          : `Bot verification failed (completion=${b.completionRatePercent}%<${minRate}%, stuck=${b.stuckBotsCount}, illegal=${b.illegalActionsCount}).`
      );
    } else {
      botsStatus = 'PASS';
    }
  }

  // 7. Visual regression
  const visual = safeInput.visual
    ? runVisualRegressionVerifier({ ...safeInput.visual, evidenceOrigin: origin })
    : null;
  if (visual && visual.status !== 'PASS') {
    issues.push(...visual.issues);
  }

  // 8. Windows EXE & Android AAB binary integrity (capped at 64 entries)
  let binariesStatus: GameVerifyResult['binariesStatus'] = 'N/A';
  const binaryArtifacts: PoiArtifactRef[] = [];
  if (safeBinaries.length > 0) {
    let allBinOk = true;
    for (const bin of safeBinaries) {
      const validHex =
        bin &&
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
        issues.push(`Binary integrity mismatch for ${cleanGvStr(bin?.kind, 32)} '${cleanGvStr(bin?.path, 120)}'.`);
      }
      binaryArtifacts.push({
        path: cleanGvStr(bin?.path, 160),
        sha256: typeof bin?.observedSha256 === 'string' ? bin.observedSha256.toLowerCase() : '',
        sizeBytes: isFiniteNonNeg(bin?.observedSizeBytes) ? bin.observedSizeBytes : 0,
        role: 'build_output',
        mediaType: bin?.kind === 'android_aab' ? 'application/vnd.android.aab' : 'application/octet-stream'
      });
    }
    binariesStatus = allBinOk ? 'PASS' : 'FAIL';
  }

  // 9. Data persistence (Audit V07-H2 strict checks — empty {} & schemaMigrationVerified=false fail!)
  let persistenceStatus: GameVerifyResult['persistenceStatus'] = 'N/A';
  if (safeInput.persistence) {
    const ps = safeInput.persistence;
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

  // Sanitize returned numeric telemetry including ALL V1.2 extended fields (Audit V07-C1 & V12-H4)
  const sanitizedPerf: GamePerformanceTelemetry = {
    fpsAvg: isFiniteNonNeg(p?.fpsAvg) ? p!.fpsAvg : 0,
    fpsOnePercentLow: isFiniteNonNeg(p?.fpsOnePercentLow) ? p!.fpsOnePercentLow : 0,
    fpsZeroPointOnePercentLow: isFiniteNonNeg(p?.fpsZeroPointOnePercentLow) ? p!.fpsZeroPointOnePercentLow : 0,
    frameTimeMsAvg: isFiniteNonNeg(p?.frameTimeMsAvg) ? p!.frameTimeMsAvg : 0,
    frameTimeMsP99: isFiniteNonNeg(p?.frameTimeMsP99) ? p!.frameTimeMsP99 : undefined,
    stutteringEventsCount:
      isFiniteNonNeg(p?.stutteringEventsCount) && Number.isInteger(p!.stutteringEventsCount)
        ? p!.stutteringEventsCount
        : undefined,
    stutterRatioPct: isFiniteNonNeg(p?.stutterRatioPct) && p!.stutterRatioPct <= 100 ? p!.stutterRatioPct : undefined,
    cpuUsagePct: isFiniteNonNeg(p?.cpuUsagePct) && p!.cpuUsagePct <= 100 ? p!.cpuUsagePct : undefined,
    gpuUsagePct: isFiniteNonNeg(p?.gpuUsagePct) && p!.gpuUsagePct <= 100 ? p!.gpuUsagePct : undefined,
    sceneLoadTimeMs: isFiniteNonNeg(p?.sceneLoadTimeMs) ? p!.sceneLoadTimeMs : undefined,
    memoryMbPeak: isFiniteNonNeg(p?.memoryMbPeak) ? p!.memoryMbPeak : 0,
    loadTimeMs: isFiniteNonNeg(p?.loadTimeMs) ? p!.loadTimeMs : undefined,
    runtimeErrorsCount: isFiniteNonNeg(p?.runtimeErrorsCount) ? Math.floor(p!.runtimeErrorsCount) : 0,
    crashCount: isFiniteNonNeg(p?.crashCount) ? Math.floor(p!.crashCount) : 0
  };

  return {
    status,
    evidenceOrigin: origin,
    context: ctx,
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
        ? `GameVerify PASS for ${ctx.gameName} v${ctx.gameVersion}: ${sanitizedPerf.fpsAvg} FPS avg (${sanitizedPerf.fpsOnePercentLow} 1% low, ${sanitizedPerf.fpsZeroPointOnePercentLow} 0.1% low, stability ${stabilityIndex}/100, 0 runtime errors).`
        : `GameVerify ${status} for ${ctx.gameName || 'unknown'} v${ctx.gameVersion || '0'}: ${issues[0] ?? warnings[0] ?? 'check issues'}`
  };
}
