import {
  GameExecutionContext,
  GameVerifyInput,
  RELEASE_GATE_PRESETS,
  ReleaseGatePolicy,
  runGameVerifier
} from '@aivolution-verify/poi';

export interface DeveloperIntegrationAdapter {
  id: string;
  ecosystem: string;
  testFormat: string;
  binaryTypes: string[];
  zeroBlockchainOnboardingCmd: string;
  ciSnippet: string;
}

export const DEVELOPER_INTEGRATION_ADAPTERS: DeveloperIntegrationAdapter[] = [
  {
    id: 'unity-test-framework',
    ecosystem: 'Unity Test Framework (EditMode & PlayMode)',
    testFormat: 'unity',
    binaryTypes: ['windows_exe', 'android_aab'],
    zeroBlockchainOnboardingCmd:
      'npm run aiv -- verify game --input telemetry.json --editmode EditMode.xml --playmode PlayMode.xml',
    ciSnippet: 'Unity.exe -batchmode -nographics -runTests -testPlatform PlayMode -testResults PlayMode.xml'
  },
  {
    id: 'nunit',
    ecosystem: 'NUnit 3 (C# / Mono / Game Tools)',
    testFormat: 'nunit',
    binaryTypes: ['windows_exe'],
    zeroBlockchainOnboardingCmd: 'npm run aiv -- verify tests --format nunit --input TestResult.xml',
    ciSnippet: 'nunit3-console.exe MyTests.dll --result=TestResult.xml'
  },
  {
    id: 'dotnet-trx',
    ecosystem: '.NET 8/9/10 (`dotnet test` TRX)',
    testFormat: 'trx',
    binaryTypes: ['windows_exe'],
    zeroBlockchainOnboardingCmd: 'npm run aiv -- verify tests --format trx --input TestResults/results.trx',
    ciSnippet: 'dotnet test --logger "trx;LogFileName=results.trx"'
  },
  {
    id: 'nodejs-tap',
    ecosystem: 'Node.js Native Test Runner (TAP 13/14)',
    testFormat: 'tap',
    binaryTypes: ['source_manifest'],
    zeroBlockchainOnboardingCmd: 'npm run aiv -- verify tests --format tap --input tests.tap',
    ciSnippet: 'node --test > tests.tap'
  },
  {
    id: 'vitest',
    ecosystem: 'Vitest (TypeScript / React / Vite)',
    testFormat: 'vitest',
    binaryTypes: ['build_output'],
    zeroBlockchainOnboardingCmd: 'npm run aiv -- verify tests --format vitest --input vitest-report.json',
    ciSnippet: 'npx vitest run --reporter=json --outputFile=vitest-report.json'
  },
  {
    id: 'playwright',
    ecosystem: 'Playwright E2E & Visual Regression',
    testFormat: 'playwright',
    binaryTypes: ['screenshot'],
    zeroBlockchainOnboardingCmd: 'npm run aiv -- verify tests --format playwright --input playwright-report.json',
    ciSnippet: 'npx playwright test --reporter=json > playwright-report.json'
  },
  {
    id: 'github-actions',
    ecosystem: 'GitHub Actions CI Connector',
    testFormat: 'tap',
    binaryTypes: ['build_output', 'sbom'],
    zeroBlockchainOnboardingCmd: 'npm run aiv -- proof generate --ci --out .aivolution/ci-proof.aip.json',
    ciSnippet: 'uses: ./.github/workflows/aivolution-verify-poi.yml (permissions: contents: read)'
  },
  {
    id: 'windows-exe',
    ecosystem: 'Windows Applications (.exe / .msi)',
    testFormat: 'trx',
    binaryTypes: ['windows_exe'],
    zeroBlockchainOnboardingCmd: 'npm run aiv -- verify artifact --files dist/App.exe',
    ciSnippet: 'npm run aiv -- verify artifact --files dist/App.exe --json'
  },
  {
    id: 'android-aab',
    ecosystem: 'Android Builds (.aab / .apk)',
    testFormat: 'junit',
    binaryTypes: ['android_aab', 'android_apk'],
    zeroBlockchainOnboardingCmd: 'npm run aiv -- verify artifact --files app/build/outputs/bundle/release/app-release.aab',
    ciSnippet: './gradlew bundleRelease && npm run aiv -- verify artifact --files app-release.aab'
  }
];

export interface OwnerGameAdapterPreset {
  slug: string;
  gameName: string;
  genreFocus: string;
  recommendedPlatform: GameExecutionContext['platform'];
  recommendedPolicy: ReleaseGatePolicy;
  keyVerificationSignals: string[];
  privacyNotice: string;
}

/**
 * Authorized read-only adapter presets for the owner's video game portfolio.
 * NEVER reads, scans, or modifies external repositories; intended solely for explicit opt-in owner QA fixtures.
 */
export const OWNER_GAME_ADAPTER_PRESETS: OwnerGameAdapterPreset[] = [
  {
    slug: 'hill-adventurer',
    gameName: 'Hill Adventurer',
    genreFocus: 'Physics-driven hill climb & terrain traversal',
    recommendedPlatform: 'windows-x64',
    recommendedPolicy: RELEASE_GATE_PRESETS['gamedev-release-strict'],
    keyVerificationSignals: ['Unity EditMode/PlayMode', 'Physics drift & tunneling = 0', '60 FPS / 45 1% low / 30 0.1% low', 'Save/load persistence', 'EXE & AAB SHA-256'],
    privacyNotice: 'Preset adapter only — external repository untouched; requires explicit owner fixture invocation.'
  },
  {
    slug: 'rythmy',
    gameName: 'Rythmy',
    genreFocus: 'Rhythm timing precision & low frame-time jitter',
    recommendedPlatform: 'android-arm64',
    recommendedPolicy: {
      ...RELEASE_GATE_PRESETS['gamedev-release-strict'],
      name: 'rythmy-low-jitter-policy',
      rules: {
        ...RELEASE_GATE_PRESETS['gamedev-release-strict'].rules,
        minFpsAvg: 60,
        minFpsOnePercentLow: 55,
        minFpsZeroPointOnePercentLow: 48,
        maxRegressionPercent: 5
      }
    },
    keyVerificationSignals: ['Ultra-tight 0.1% low FPS >= 48', 'Frame-time stability', 'PlayMode beat-sync tests', 'Android AAB SHA-256'],
    privacyNotice: 'Preset adapter only — external repository untouched; requires explicit owner fixture invocation.'
  },
  {
    slug: 'new-year-fireworks-playground',
    gameName: 'New Year Fireworks Playground',
    genreFocus: 'High particle-count visual & memory stress stability',
    recommendedPlatform: 'windows-x64',
    recommendedPolicy: RELEASE_GATE_PRESETS['gamedev-release-strict'],
    keyVerificationSignals: ['Peak memory MB cap', 'Particle burst 1% & 0.1% low stability', 'Visual regression & resolution scaling', '0 runtime errors'],
    privacyNotice: 'Preset adapter only — external repository untouched; requires explicit owner fixture invocation.'
  },
  {
    slug: 'sky-pulse',
    gameName: 'Sky Pulse',
    genreFocus: 'High-speed arcade action & procedural spawn determinism',
    recommendedPlatform: 'windows-x64',
    recommendedPolicy: RELEASE_GATE_PRESETS['gamedev-release-strict'],
    keyVerificationSignals: ['EditMode/PlayMode spawn checks', 'Bot obstacle completion rate', '60 FPS stability', 'EXE & AAB SHA-256'],
    privacyNotice: 'Preset adapter only — external repository untouched; requires explicit owner fixture invocation.'
  },
  {
    slug: 'capricho-kart',
    gameName: 'Capricho Kart',
    genreFocus: 'Kart physics, AI racing bots & track benchmarks',
    recommendedPlatform: 'windows-x64',
    recommendedPolicy: RELEASE_GATE_PRESETS['gamedev-release-strict'],
    keyVerificationSignals: ['Vehicle physics drift/tunneling checks', 'AI racing bot stuck=0 & completion>=95%', 'Track FPS/1%/0.1% low baseline', 'Save persistence'],
    privacyNotice: 'Preset adapter only — external repository untouched; requires explicit owner fixture invocation.'
  }
];

/**
 * Generates synthetic fixture GameVerify result for Demo 2 (Video Game Regression Detected).
 */
export function runSyntheticGameRegressionDemo() {
  const baseCtx: GameExecutionContext = {
    gameName: 'Capricho Kart (Synthetic QA Fixture)',
    gameVersion: '0.9.0-baseline',
    engine: 'Unity 2022.3.40f1',
    platform: 'windows-x64',
    hardwareProfile: { cpu: 'Ryzen 7 5800X', gpu: 'RTX 3060 12GB', ramGb: 32, os: 'Windows 11' },
    resolution: '1920x1080',
    graphicsPreset: 'high',
    sceneOrBenchmark: 'CoastalTrack_Lap3_8Bots',
    durationSeconds: 120
  };
  const curCtx: GameExecutionContext = { ...baseCtx, gameVersion: '0.9.1-rc1' };

  const input: GameVerifyInput = {
    context: curCtx,
    build: { exitCode: 0, errorCount: 0, warningCount: 1, durationMs: 4200, artifactsProduced: 1 },
    editModeXml:
      '<test-run total="4" passed="4" failed="0" skipped="0" duration="0.8"><test-case name="KartSteer" result="Passed"/><test-case name="DriftMath" result="Passed"/><test-case name="SaveSchema" result="Passed"/><test-case name="TrackLoader" result="Passed"/></test-run>',
    playModeXml:
      '<test-run total="2" passed="1" failed="1" skipped="0" duration="14.2"><test-case name="LapFinish" result="Passed"/><test-case name="BotNavMesh" result="Failed"/></test-run>',
    performance: {
      fpsAvg: 42.5,
      fpsOnePercentLow: 27.0,
      fpsZeroPointOnePercentLow: 18.5,
      frameTimeMsAvg: 23.5,
      frameTimeMsP99: 48.2,
      memoryMbPeak: 1890,
      runtimeErrorsCount: 2,
      crashCount: 0
    },
    baseline: {
      context: baseCtx,
      performance: {
        fpsAvg: 60.0,
        fpsOnePercentLow: 52.0,
        fpsZeroPointOnePercentLow: 44.0,
        frameTimeMsAvg: 16.4,
        frameTimeMsP99: 21.0,
        memoryMbPeak: 1280,
        runtimeErrorsCount: 0,
        crashCount: 0
      }
    },
    thresholds: {
      minFpsAvg: 58,
      minFpsOnePercentLow: 45,
      minFpsZeroPointOnePercentLow: 30,
      maxRegressionPercent: 10,
      blockOnIncompatibleBaseline: true
    },
    physics: { checksPassed: 9, checksFailed: 1, maxDriftUnits: 0.42, allowedMaxDriftUnits: 0.05, tunnelingIncidents: 1 },
    bots: { botsSimulated: 8, completionRatePercent: 75, minCompletionRatePercent: 95, stuckBotsCount: 2, illegalActionsCount: 0 },
    persistence: { saveLoadRoundTripsPassed: 5, saveLoadRoundTripsFailed: 0, corruptedSavesCount: 0, schemaMigrationVerified: true },
    evidenceOrigin: 'VERIFIER_REPRODUCED'
  };

  return runGameVerifier(input);
}
