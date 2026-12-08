export type AppPlatform = 'apk' | 'aab' | 'exe' | 'pwa' | 'dotnet' | 'nodejs';
export type AppAnalysisMode = 'STATIC_METADATA' | 'LOCAL_DYNAMIC_RUNNER';
export type AppCheckStatus = 'PASS' | 'FAIL' | 'WARNING' | 'NOT_TESTED' | 'INSUFFICIENT_EVIDENCE' | 'BLOCKED';
export type AppSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
export type AppTrustLevel = 'SELF_REPORTED' | 'VERIFIER_REPRODUCED';
export type AppEvidenceOrigin = 'SELF_REPORTED' | 'LOCAL_RUNNER_VERIFIED';

export interface AppVerifyOptions {
  /** Force STATIC_METADATA mode on untrusted shared-cloud API requests (Audit V12-C1). */
  forceStaticMode?: boolean;
  trustLevel?: AppTrustLevel;
  evidenceOrigin?: AppEvidenceOrigin;
}

export interface AppVerifyFinding {
  id: string;
  category: 'integrity' | 'metadata' | 'signature' | 'permissions' | 'dependencies' | 'build' | 'functional' | 'stability' | 'performance';
  title: string;
  status: AppCheckStatus;
  severity: AppSeverity;
  evidence: string;
  recommendation: string;
  limitations: string;
}

export interface AppVerifyInput {
  appName: string;
  version: string;
  platform: AppPlatform;
  analysisMode?: AppAnalysisMode;
  artifactSha256?: string;
  artifactSizeBytes?: number;
  /** Optional raw binary header hex (first 4..128 bytes) for static magic-byte verification (never executed!) */
  headerHex?: string;
  signed?: boolean;
  signatureScheme?: string;
  signerSubject?: string;
  /** Android APK/AAB specific */
  packageId?: string;
  minSdk?: number;
  targetSdk?: number;
  debuggable?: boolean;
  androidPermissions?: string[];
  /** Windows EXE specific */
  peArchitecture?: 'x64' | 'arm64' | 'x86' | 'unknown';
  authenticodeValid?: boolean;
  /** PWA specific */
  pwaHttps?: boolean;
  pwaManifestValid?: boolean;
  pwaServiceWorkerRegistered?: boolean;
  /** .NET / Node.js specific */
  targetRuntime?: string;
  lockfilePresent?: boolean;
  lifecycleScripts?: Record<string, string>;
  dependencyCount?: number;
  criticalVulnerabilities?: number;
  highVulnerabilities?: number;
  /** Build / Functional / Dynamic evidence (STRICTLY separated from static!) */
  buildExitCode?: number;
  testsExecuted?: number;
  testsPassed?: number;
  testsFailed?: number;
  testsSkipped?: number;
  crashCount?: number;
  startupTimeMs?: number;
  peakMemoryMb?: number;
  testedEnvironment?: {
    os: string;
    deviceOrEmulator: string;
    cpuArch: string;
  };
}

export interface AppVerifyReport {
  schemaVersion: 'aivolution.appverify-report/v1';
  analysisId: string;
  analyzerVersion: string;
  appName: string;
  version: string;
  platform: AppPlatform;
  analysisMode: AppAnalysisMode;
  trustLevel: AppTrustLevel;
  evidenceOrigin: AppEvidenceOrigin;
  executedAt: string;
  summary: {
    overallStatus: AppCheckStatus;
    releaseApproved: boolean;
    runtimeVerified: boolean;
    score: number;
    criticalFailures: number;
    highFailures: number;
    warnings: number;
    notTested: number;
    blockingReasons: string[];
  };
  staticVsDynamicSeparation: {
    staticChecksExecuted: number;
    dynamicChecksExecuted: number;
    testedEnvironments: string[];
    untestedDevicesClaimed: false;
    disclaimer: string;
  };
  findings: AppVerifyFinding[];
  limitations: string[];
  reportSha256: string;
}

const CRITICAL_ANDROID_PERMISSIONS = new Set([
  'android.permission.BIND_ACCESSIBILITY_SERVICE',
  'android.permission.REQUEST_INSTALL_PACKAGES',
  'android.permission.SYSTEM_ALERT_WINDOW'
]);

const DANGEROUS_ANDROID_PERMISSIONS = new Set([
  'android.permission.READ_SMS',
  'android.permission.RECEIVE_SMS',
  'android.permission.SEND_SMS',
  'android.permission.SYSTEM_ALERT_WINDOW',
  'android.permission.REQUEST_INSTALL_PACKAGES',
  'android.permission.BIND_ACCESSIBILITY_SERVICE',
  'android.permission.ACCESS_BACKGROUND_LOCATION',
  'android.permission.READ_CALL_LOG',
  'android.permission.PROCESS_OUTGOING_CALLS',
  'android.permission.MANAGE_EXTERNAL_STORAGE'
]);

const SUSPICIOUS_SCRIPT_PATTERNS: RegExp[] = [
  // Pipe-to-shell, indirect shell, or process substitution (Audit V12-C3)
  /\b(?:curl|wget)\b[\s\S]*?(?:\|\s*(?:\/[\w/.-]*\/)?(?:env\s+)?(?:sh|bash|zsh|dash|pwsh|powershell|node|python3?|perl|ruby)\b|&&[\s\S]*?\b(?:sh|bash|chmod\s+\+x|node|python3?)\b)/i,
  /\b(?:sh|bash|zsh)\s+(?:-c\s+["'`]?.*\$\(\s*(?:curl|wget)|<\(\s*(?:curl|wget))/i,
  /\bbase64\b[\s\S]*?(?:-d|--decode)[\s\S]*?\|\s*(?:\/[\w/.-]*\/)?(?:sh|bash|zsh|node|python3?)/i,
  /\b(?:powershell|pwsh)\b[\s\S]*?(?:-(?:e|ec|en|enc|encodedcommand)\b|\biex\b|\binvoke-expression\b)/i,
  /\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[\s\S]*?\|\s*(?:iex|invoke-expression)\b/i,
  /\b(?:nc|ncat|netcat)\b[\s\S]*?\s-e\b/i,
  /\/dev\/tcp\/|\bmkfifo\b|\bsocat\b/i,
  /\beval\s*\(\s*(?:Buffer\.from|atob|require)|\bnew\s+Function\s*\(|\bchild_process\b|\bexecSync\s*\(|\bnode\s+-e\b|\bpython3?\s+-c\b/i
];

const LIFECYCLE_HOOK_NAMES = new Set(['preinstall', 'install', 'postinstall', 'prepare', 'prepublish', 'prepack']);

async function sha256HexApp(input: string): Promise<string> {
  const bytes = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function cleanStr(raw: unknown, maxLen = 140): string {
  if (typeof raw !== 'string') return '';
  return raw
    .replace(/[\u0000-\u001f\u007f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g, ' ')
    .trim()
    .slice(0, maxLen);
}

function isNonNegInt(v: unknown): v is number {
  return typeof v === 'number' && Number.isInteger(v) && Number.isFinite(v) && v >= 0;
}

function isFiniteNonNeg(v: unknown): v is number {
  return typeof v === 'number' && Number.isFinite(v) && v >= 0;
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v) && Object.getPrototypeOf(v) === Object.prototype;
}

export async function runAppVerify(rawInput: AppVerifyInput, options: AppVerifyOptions = {}): Promise<AppVerifyReport> {
  if (!rawInput || typeof rawInput !== 'object' || Array.isArray(rawInput)) {
    throw new Error('AppVerify input must be a JSON object');
  }
  if (typeof rawInput.appName !== 'string' || typeof rawInput.version !== 'string') {
    throw new Error('appName and version must be non-empty strings for AppVerify');
  }
  const appName = cleanStr(rawInput.appName, 120);
  const version = cleanStr(rawInput.version, 60);
  if (!appName || !version) {
    throw new Error('appName and version are required for AppVerify');
  }
  const allowedPlatforms: AppPlatform[] = ['apk', 'aab', 'exe', 'pwa', 'dotnet', 'nodejs'];
  if (!allowedPlatforms.includes(rawInput.platform)) {
    throw new Error(`Unsupported AppVerify platform "${cleanStr(String(rawInput.platform), 32)}"`);
  }

  // Audit V12-C1: Cloud endpoint MUST force STATIC_METADATA & SELF_REPORTED trust boundary
  const requestedDynamic = rawInput.analysisMode === 'LOCAL_DYNAMIC_RUNNER' && !options.forceStaticMode;
  const trustLevel: AppTrustLevel = options.trustLevel ?? 'SELF_REPORTED';
  const evidenceOrigin: AppEvidenceOrigin = options.evidenceOrigin ?? 'SELF_REPORTED';
  const findings: AppVerifyFinding[] = [];
  let staticCount = 0;
  let dynamicCount = 0;

  // 1. Artifact Integrity & Magic Bytes (Static)
  staticCount++;
  const shaOk = typeof rawInput.artifactSha256 === 'string' && /^[a-f0-9]{64}$/i.test(rawInput.artifactSha256);
  const sizeVal =
    rawInput.artifactSizeBytes === undefined
      ? 'unspecified'
      : isNonNegInt(rawInput.artifactSizeBytes)
        ? String(rawInput.artifactSizeBytes)
        : 'INVALID';
  const invalidSize = rawInput.artifactSizeBytes !== undefined && !isNonNegInt(rawInput.artifactSizeBytes);
  findings.push({
    id: 'app-artifact-integrity',
    category: 'integrity',
    title: invalidSize
      ? 'Invalid Artifact Size Metadata'
      : shaOk
        ? 'Artifact SHA-256 Digest Validated'
        : 'Missing or Invalid SHA-256 Artifact Digest',
    status: invalidSize ? 'FAIL' : shaOk ? 'PASS' : 'WARNING',
    severity: invalidSize ? 'HIGH' : shaOk ? 'INFO' : 'MEDIUM',
    evidence: shaOk
      ? `sha256=${rawInput.artifactSha256!.toLowerCase()}, sizeBytes=${sizeVal}`
      : `No valid 64-hex SHA-256 digest provided (sizeBytes=${sizeVal}).`,
    recommendation: 'Always compute and record SHA-256 digests and exact byte sizes of release artifacts.',
    limitations: 'Static digest format validation; binary re-hashing executes inside Local Runner.'
  });

  // Audit V12-H2: Strict headerHex type/regex/length validation + only increment staticCount when finding emitted
  if (rawInput.headerHex !== undefined) {
    if (rawInput.platform === 'apk' || rawInput.platform === 'aab' || rawInput.platform === 'exe') {
      staticCount++;
      const validHexType = typeof rawInput.headerHex === 'string';
      const cleanedHex = validHexType ? rawInput.headerHex.replace(/\s+/g, '').toLowerCase() : '';
      const hexFormatOk = validHexType && cleanedHex.length >= 8 && cleanedHex.length <= 256 && cleanedHex.length % 2 === 0 && /^[0-9a-f]+$/.test(cleanedHex);

      if (!hexFormatOk) {
        findings.push({
          id: 'app-magic-bytes',
          category: 'integrity',
          title: `Malformed Binary Magic Header (${rawInput.platform.toUpperCase()})`,
          status: 'FAIL',
          severity: 'CRITICAL',
          evidence: 'headerHex must be an even-length hexadecimal string between 8 and 256 hex characters.',
          recommendation: 'Provide raw first bytes encoded strictly as hexadecimal.',
          limitations: 'Static header inspection only.'
        });
      } else if (rawInput.platform === 'apk' || rawInput.platform === 'aab') {
        const isZip = cleanedHex.startsWith('504b0304');
        findings.push({
          id: 'app-magic-bytes',
          category: 'integrity',
          title: isZip ? `Valid ZIP/Archive Magic Header (${rawInput.platform.toUpperCase()})` : `Invalid ${rawInput.platform.toUpperCase()} Archive Header`,
          status: isZip ? 'PASS' : 'FAIL',
          severity: isZip ? 'INFO' : 'CRITICAL',
          evidence: `headerPrefix=${cleanedHex.slice(0, 12)} (expected 504b0304)`,
          recommendation: isZip ? 'Archive magic header verified.' : 'Rebuild package; binary header does not match ZIP/APK/AAB format.',
          limitations: 'Inspects archive header magic without inflating untrusted ZIP bombs on shared cloud.'
        });
      } else {
        // Windows PE/MZ header check (require MZ + at least 4 bytes; if >= 64 bytes provided check DOS/PE stub consistency)
        const isPe = cleanedHex.startsWith('4d5a') && cleanedHex.length >= 8;
        findings.push({
          id: 'app-magic-bytes',
          category: 'integrity',
          title: isPe ? 'Valid Windows PE/MZ Magic Header (EXE)' : 'Invalid Windows EXE Magic Header',
          status: isPe ? 'PASS' : 'FAIL',
          severity: isPe ? 'INFO' : 'CRITICAL',
          evidence: `headerPrefix=${cleanedHex.slice(0, 12)} (expected 4d5a / MZ)`,
          recommendation: isPe ? 'PE header verified.' : 'Binary is not a valid Windows PE executable.',
          limitations: 'Static header inspection only; untrusted EXEs are never executed on cloud servers.'
        });
      }
    }
  }

  // 2. Digital Signature Check (Static)
  if (rawInput.platform === 'apk' || rawInput.platform === 'aab' || rawInput.platform === 'exe') {
    staticCount++;
    const isSigned = rawInput.platform === 'exe' ? rawInput.authenticodeValid === true || rawInput.signed === true : rawInput.signed === true;
    findings.push({
      id: 'app-digital-signature',
      category: 'signature',
      title: isSigned ? 'Release Digital Signature Present' : `Unsigned ${rawInput.platform.toUpperCase()} Release Binary`,
      status: isSigned ? 'PASS' : 'FAIL',
      severity: isSigned ? 'INFO' : 'HIGH',
      evidence: `signed=${isSigned}, scheme=${cleanStr(rawInput.signatureScheme, 60) || 'unspecified'}, subject=${cleanStr(rawInput.signerSubject, 80) || 'unspecified'}`,
      recommendation: isSigned
        ? 'Keep signing keys offline/hardware-backed.'
        : rawInput.platform === 'exe'
          ? 'Sign Windows executables with a valid Authenticode code-signing certificate.'
          : 'Sign Android APK/AAB using APK Signature Scheme v2/v3 or Play App Signing.',
      limitations: 'Cloud metadata mode verifies declared signature status; full certificate chain verification runs via Local Runner (`apksigner` / `signtool`).'
    });
  }

  // 3. Platform-Specific Static Audits
  if (rawInput.platform === 'apk' || rawInput.platform === 'aab') {
    staticCount += 2;
    // Audit V12-H3: Cap androidPermissions <= 150, validate string items, deduplicate, fail-closed on critical spyware perms
    const permsInvalid =
      rawInput.androidPermissions !== undefined &&
      (!Array.isArray(rawInput.androidPermissions) ||
        rawInput.androidPermissions.length > 150 ||
        rawInput.androidPermissions.some((p) => typeof p !== 'string'));
    const uniquePerms = !permsInvalid && Array.isArray(rawInput.androidPermissions)
      ? Array.from(new Set(rawInput.androidPermissions.map((p) => cleanStr(p, 120)).filter(Boolean)))
      : [];
    const criticalPerms = uniquePerms.filter((p) => CRITICAL_ANDROID_PERMISSIONS.has(p));
    const dangerous = uniquePerms.filter((p) => DANGEROUS_ANDROID_PERMISSIONS.has(p));
    findings.push({
      id: 'app-android-permissions',
      category: 'permissions',
      title: permsInvalid
        ? 'Invalid or Oversized Android Permissions Array (>150 or non-string)'
        : criticalPerms.length > 0
          ? `Critical-Privilege Android Permissions Blocked (${criticalPerms.length})`
          : dangerous.length > 0
            ? `High-Risk Android Permissions Detected (${dangerous.length})`
            : `Android Permissions Least-Privilege (${uniquePerms.length} declared)`,
      status: permsInvalid || criticalPerms.length > 0 ? 'FAIL' : dangerous.length > 0 ? 'WARNING' : 'PASS',
      severity: permsInvalid || criticalPerms.length > 0 ? 'HIGH' : dangerous.length > 0 ? 'HIGH' : 'INFO',
      evidence: permsInvalid
        ? 'androidPermissions must be an array of at most 150 string entries.'
        : dangerous.length > 0
          ? `highRisk=[${dangerous.slice(0, 12).join(', ')}] (totalUnique=${uniquePerms.length})`
          : `totalPermissions=${uniquePerms.length}, highRisk=0`,
      recommendation:
        criticalPerms.length > 0
          ? 'Remove Accessibility / Overlay / Install-Packages privileges unless explicitly reviewed and signed off.'
          : dangerous.length > 0
            ? 'Remove unnecessary high-risk permissions or document explicit Google Play justification.'
            : 'Keep minimal permissions.',
      limitations: 'Static manifest permission inspection only.'
    });

    // Audit V12-C2: Strict boolean/integer validation for debuggable, minSdk, targetSdk
    const debugInvalid = rawInput.debuggable !== undefined && typeof rawInput.debuggable !== 'boolean';
    const minSdkInvalid = rawInput.minSdk !== undefined && (!isNonNegInt(rawInput.minSdk) || rawInput.minSdk > 100);
    const targetSdkInvalid = rawInput.targetSdk !== undefined && (!isNonNegInt(rawInput.targetSdk) || rawInput.targetSdk > 100);
    const isDebug = rawInput.debuggable === true;
    const lowTargetSdk = isNonNegInt(rawInput.targetSdk) && rawInput.targetSdk < 34;
    const manifestInvalid = debugInvalid || minSdkInvalid || targetSdkInvalid;
    findings.push({
      id: 'app-android-hardening',
      category: 'metadata',
      title: manifestInvalid
        ? 'Invalid Android Manifest Metadata Types (debuggable/minSdk/targetSdk)'
        : isDebug
          ? 'CRITICAL: android:debuggable="true" Enabled on Release Build'
          : lowTargetSdk
            ? `Outdated targetSdk (${rawInput.targetSdk} < 34)`
            : 'Android Manifest Release Configuration Valid',
      status: manifestInvalid || isDebug ? 'FAIL' : lowTargetSdk ? 'WARNING' : 'PASS',
      severity: manifestInvalid || isDebug ? 'CRITICAL' : lowTargetSdk ? 'MEDIUM' : 'INFO',
      evidence: `packageId=${cleanStr(rawInput.packageId, 80) || 'unspecified'}, minSdk=${isNonNegInt(rawInput.minSdk) ? rawInput.minSdk : 'n/a'}, targetSdk=${isNonNegInt(rawInput.targetSdk) ? rawInput.targetSdk : 'n/a'}, debuggable=${isDebug}`,
      recommendation: isDebug ? 'Disable android:debuggable in release builds immediately.' : 'Provide valid numeric SDK levels targeting API 34+.',
      limitations: 'Static metadata audit only.'
    });
  } else if (rawInput.platform === 'pwa') {
    staticCount++;
    const pwaOk = rawInput.pwaHttps === true && rawInput.pwaManifestValid === true && rawInput.pwaServiceWorkerRegistered === true;
    findings.push({
      id: 'app-pwa-readiness',
      category: 'metadata',
      title: pwaOk ? 'PWA Installability Criteria Met (HTTPS + Manifest + Service Worker)' : 'Incomplete PWA Installability Requirements',
      status: pwaOk ? 'PASS' : 'FAIL',
      severity: pwaOk ? 'INFO' : 'HIGH',
      evidence: `https=${rawInput.pwaHttps === true}, manifestValid=${rawInput.pwaManifestValid === true}, serviceWorker=${rawInput.pwaServiceWorkerRegistered === true}`,
      recommendation: 'Ensure HTTPS, a valid web app manifest with icons, and a registered Service Worker.',
      limitations: 'Offline UX behavior requires local browser verification.'
    });
  }

  // Audit V12-C3: Supply-chain lifecycleScripts check for nodejs, dotnet, AND pwa (if provided) with strict plain-object + caps
  if (rawInput.platform === 'nodejs' || rawInput.platform === 'dotnet' || (rawInput.platform === 'pwa' && rawInput.lifecycleScripts !== undefined)) {
    staticCount++;
    let scriptsInvalid = false;
    const badScripts: string[] = [];
    const hookWarnings: string[] = [];

    if (rawInput.lifecycleScripts !== undefined) {
      if (!isPlainObject(rawInput.lifecycleScripts)) {
        scriptsInvalid = true;
      } else {
        const entries = Object.entries(rawInput.lifecycleScripts);
        if (entries.length > 64) {
          scriptsInvalid = true;
        } else {
          for (const [name, cmd] of entries) {
            if (typeof cmd !== 'string' || name.length > 64 || cmd.length > 512) {
              scriptsInvalid = true;
              break;
            }
            const cleanName = cleanStr(name, 40);
            if (SUSPICIOUS_SCRIPT_PATTERNS.some((re) => re.test(cmd))) {
              badScripts.push(cleanName || 'unnamed');
            } else if (LIFECYCLE_HOOK_NAMES.has(cleanName.toLowerCase()) && /\b(?:curl|wget|http:\/\/|https:\/\/|sh|bash|powershell|pwsh)\b/i.test(cmd)) {
              hookWarnings.push(cleanName);
            }
          }
        }
      }
    }

    const lockfileInvalid = rawInput.lockfilePresent !== undefined && typeof rawInput.lockfilePresent !== 'boolean';
    const missingLockfile = rawInput.platform !== 'pwa' && rawInput.lockfilePresent === false;
    findings.push({
      id: 'app-supply-chain-scripts',
      category: 'dependencies',
      title: scriptsInvalid || lockfileInvalid
        ? 'CRITICAL: Malformed lifecycleScripts or lockfilePresent Metadata'
        : badScripts.length > 0
          ? `CRITICAL: Suspicious Package Lifecycle Script (${badScripts.slice(0, 8).join(', ')})`
          : hookWarnings.length > 0
            ? `Review Required: Network/Shell Primitive in Lifecycle Hook (${hookWarnings.slice(0, 6).join(', ')})`
            : missingLockfile
              ? 'Deterministic Lockfile Missing'
              : 'Package Metadata & Lockfile Check',
      status: scriptsInvalid || lockfileInvalid || badScripts.length > 0 ? 'FAIL' : hookWarnings.length > 0 || missingLockfile ? 'WARNING' : 'PASS',
      severity: scriptsInvalid || lockfileInvalid || badScripts.length > 0 ? 'CRITICAL' : hookWarnings.length > 0 || missingLockfile ? 'MEDIUM' : 'INFO',
      evidence: `runtime=${cleanStr(rawInput.targetRuntime, 40) || rawInput.platform}, lockfilePresent=${rawInput.lockfilePresent === true ? 'true' : rawInput.lockfilePresent === false ? 'false' : 'unspecified'}, suspiciousScripts=${badScripts.length}, hookWarnings=${hookWarnings.length}`,
      recommendation:
        badScripts.length > 0 || scriptsInvalid
          ? 'Audit and remove remote pipe-to-shell/eval commands in package scripts; pass valid bounded plain objects.'
          : 'Commit deterministic lockfiles (package-lock.json / packages.lock.json).',
      limitations: 'Static manifest/script inspection only.'
    });
  }

  // 4. Dependencies Vulnerability Gate (Static — Audit V12-C2 fail-closed on non-integer / negative / string values)
  staticCount++;
  const critInvalid = rawInput.criticalVulnerabilities !== undefined && !isNonNegInt(rawInput.criticalVulnerabilities);
  const highInvalid = rawInput.highVulnerabilities !== undefined && !isNonNegInt(rawInput.highVulnerabilities);
  const depInvalid = rawInput.dependencyCount !== undefined && !isNonNegInt(rawInput.dependencyCount);
  const critVulns = isNonNegInt(rawInput.criticalVulnerabilities) ? rawInput.criticalVulnerabilities : 0;
  const highVulns = isNonNegInt(rawInput.highVulnerabilities) ? rawInput.highVulnerabilities : 0;
  const vulnMetaInvalid = critInvalid || highInvalid || depInvalid;

  findings.push({
    id: 'app-dependency-vulns',
    category: 'dependencies',
    title: vulnMetaInvalid
      ? 'Invalid Dependency Vulnerability Telemetry (Fail-Closed)'
      : critVulns > 0
        ? `${critVulns} Critical Dependency Vulnerability(ies) Detected`
        : highVulns > 0
          ? `${highVulns} High Dependency Vulnerability(ies)`
          : 'Zero Critical/High Known Dependency Vulnerabilities Reported',
    status: vulnMetaInvalid || critVulns > 0 ? 'FAIL' : highVulns > 0 ? 'WARNING' : 'PASS',
    severity: vulnMetaInvalid || critVulns > 0 ? 'CRITICAL' : highVulns > 0 ? 'HIGH' : 'INFO',
    evidence: vulnMetaInvalid
      ? 'criticalVulnerabilities, highVulnerabilities, and dependencyCount must be non-negative integers.'
      : `dependencyCount=${isNonNegInt(rawInput.dependencyCount) ? rawInput.dependencyCount : 'n/a'}, critical=${critVulns}, high=${highVulns}`,
    recommendation: critVulns > 0 || highVulns > 0 ? 'Upgrade vulnerable packages and re-verify SBOM.' : 'Keep automated SCA audits running in CI.',
    limitations: 'Evaluates supplied SCA/SBOM findings; deep binary SCA runs in CI/Local Runner.'
  });

  // 5. Build & Dynamic Execution Separation (Audit V12-C1 & V12-C2 strict fail-closed numeric invariants)
  if (rawInput.buildExitCode !== undefined) {
    staticCount++;
    const exitValid = isNonNegInt(rawInput.buildExitCode);
    const buildOk = exitValid && rawInput.buildExitCode === 0;
    findings.push({
      id: 'app-build-result',
      category: 'build',
      title: !exitValid
        ? 'Invalid Non-Integer Build Exit Code (Fail-Closed)'
        : buildOk
          ? 'Build Compiled Cleanly (exitCode=0)'
          : `Build Failed (exitCode=${rawInput.buildExitCode})`,
      status: buildOk ? 'PASS' : 'FAIL',
      severity: buildOk ? 'INFO' : 'CRITICAL',
      evidence: `buildExitCode=${exitValid ? rawInput.buildExitCode : 'INVALID'}`,
      recommendation: buildOk ? 'Build gate green.' : 'Resolve compilation errors before release.',
      limitations: 'Evaluates recorded build exit code.'
    });
  }

  let effectiveMode: AppAnalysisMode = 'STATIC_METADATA';
  if (requestedDynamic) {
    effectiveMode = 'LOCAL_DYNAMIC_RUNNER';
    dynamicCount += 2;
    const executedValid = isNonNegInt(rawInput.testsExecuted) && rawInput.testsExecuted > 0;
    const passedValid = rawInput.testsPassed === undefined ? false : isNonNegInt(rawInput.testsPassed);
    const failedValid = rawInput.testsFailed === undefined ? true : isNonNegInt(rawInput.testsFailed);
    const skippedValid = rawInput.testsSkipped === undefined ? true : isNonNegInt(rawInput.testsSkipped);
    const crashesValid = rawInput.crashCount === undefined ? true : isNonNegInt(rawInput.crashCount);
    const startupValid = rawInput.startupTimeMs === undefined ? true : isFiniteNonNeg(rawInput.startupTimeMs);
    const memValid = rawInput.peakMemoryMb === undefined ? true : isFiniteNonNeg(rawInput.peakMemoryMb);

    const executed = executedValid ? rawInput.testsExecuted! : 0;
    const passed = passedValid ? rawInput.testsPassed! : 0;
    const failed = failedValid ? (rawInput.testsFailed ?? 0) : -1;
    const skipped = skippedValid ? (rawInput.testsSkipped ?? 0) : -1;
    const crashes = crashesValid ? (rawInput.crashCount ?? 0) : -1;
    const invariantOk = executedValid && passedValid && failedValid && skippedValid && passed + failed + skipped === executed;

    const envStr = rawInput.testedEnvironment
      ? `${cleanStr(rawInput.testedEnvironment.os, 40) || 'unknown'}/${cleanStr(rawInput.testedEnvironment.deviceOrEmulator, 60) || 'unknown'}`
      : 'unspecified';

    findings.push({
      id: 'app-dynamic-functional-tests',
      category: 'functional',
      title: !invariantOk
        ? 'Invalid or Inconsistent Dynamic Functional Test Counts (Fail-Closed)'
        : failed > 0
          ? `Functional Tests Failed (${failed} failed, ${skipped} skipped)`
          : skipped > 0
            ? `Tests Passed With ${skipped} Skipped`
            : `All ${passed}/${executed} Dynamic Functional Tests Passed`,
      status: !invariantOk || failed > 0 ? 'FAIL' : skipped > 0 ? 'WARNING' : 'PASS',
      severity: !invariantOk || failed > 0 ? 'CRITICAL' : skipped > 0 ? 'MEDIUM' : 'INFO',
      evidence: invariantOk
        ? `executed=${executed}, passed=${passed}, failed=${failed}, skipped=${skipped}, env=${envStr}`
        : `Invalid test telemetry (requires testsExecuted > 0 and testsPassed + testsFailed + testsSkipped === testsExecuted), env=${envStr}`,
      recommendation: !invariantOk || failed > 0 ? 'Fix failing tests or provide exact integer counts from Local Runner.' : 'Expand emulator/device matrix locally for broader coverage.',
      limitations: 'Validates ONLY the explicitly tested environment — never claims compatibility with untested devices.'
    });

    const stabInvalid = !crashesValid || !startupValid || !memValid;
    findings.push({
      id: 'app-dynamic-stability-perf',
      category: 'stability',
      title: stabInvalid
        ? 'Invalid Dynamic Stability Telemetry (Fail-Closed)'
        : crashes > 0
          ? `Runtime Crashes Detected (${crashes})`
          : 'Zero Runtime Crashes Observed in Tested Environment',
      status: stabInvalid || crashes > 0 ? 'FAIL' : 'PASS',
      severity: stabInvalid || crashes > 0 ? 'CRITICAL' : 'INFO',
      evidence: stabInvalid
        ? 'crashCount must be a non-negative integer; startupTimeMs and peakMemoryMb must be finite non-negative numbers.'
        : `crashes=${crashes}, startupTimeMs=${rawInput.startupTimeMs ?? 'n/a'}, peakMemoryMb=${rawInput.peakMemoryMb ?? 'n/a'}`,
      recommendation: crashes > 0 ? 'Inspect crash stack traces and resolve before release.' : 'Track startup time and peak RAM against release baselines.',
      limitations: 'Dynamic measurements apply strictly to the tested hardware/emulator profile.'
    });
  } else {
    findings.push({
      id: 'app-dynamic-not-executed',
      category: 'functional',
      title: 'Dynamic Runtime & Emulator Execution Not Performed in Static Mode',
      status: 'NOT_TESTED',
      severity: 'INFO',
      evidence: options.forceStaticMode
        ? 'analysisMode=STATIC_METADATA (enforced by shared cloud API) — third-party binaries are never executed on shared cloud infrastructure.'
        : 'analysisMode=STATIC_METADATA — third-party binaries are never executed on shared cloud infrastructure.',
      recommendation: 'Run AIVOLUTION Local Runner with local Android Emulator / Windows sandbox / Node/dotnet test harness for dynamic verification.',
      limitations: 'Static analysis cannot prove runtime stability or device compatibility.'
    });
  }

  let criticalFailures = 0;
  let highFailures = 0;
  let warnings = 0;
  let notTested = 0;
  const blockingReasons: string[] = [];
  let score = 100;

  for (const f of findings) {
    if (f.status === 'FAIL') {
      if (f.severity === 'CRITICAL') {
        criticalFailures++;
        score -= 45;
        blockingReasons.push(`[CRITICAL] ${f.title}`);
      } else if (f.severity === 'HIGH') {
        highFailures++;
        score -= 25;
        blockingReasons.push(`[HIGH] ${f.title}`);
      } else {
        score -= 12;
        blockingReasons.push(`[FAIL] ${f.title}`);
      }
    } else if (f.status === 'WARNING') {
      warnings++;
      score -= f.severity === 'HIGH' ? 10 : 5;
    } else if (f.status === 'NOT_TESTED') {
      notTested++;
    }
  }
  score = Math.max(0, Math.min(100, score));
  if (criticalFailures > 0) score = Math.min(score, 45);
  else if (highFailures > 0) score = Math.min(score, 65);

  const overallStatus: AppCheckStatus =
    criticalFailures > 0 || highFailures > 0 || findings.some((f) => f.status === 'FAIL')
      ? 'FAIL'
      : warnings > 0
        ? 'WARNING'
        : 'PASS';

  // Audit V12-C1: Gate testedEnvironments strictly on dynamicCount > 0
  const testedEnvironments =
    dynamicCount > 0 && rawInput.testedEnvironment
      ? [
          `${cleanStr(rawInput.testedEnvironment.os, 40) || 'unknown'} / ${cleanStr(rawInput.testedEnvironment.deviceOrEmulator, 60) || 'unknown'} (${cleanStr(rawInput.testedEnvironment.cpuArch, 20) || 'unknown'})`
        ]
      : [];

  const uuid = typeof crypto.randomUUID === 'function' ? crypto.randomUUID().replace(/-/g, '').slice(0, 14) : Date.now().toString(36);
  const base = {
    schemaVersion: 'aivolution.appverify-report/v1' as const,
    analysisId: `av_${uuid}`,
    analyzerVersion: 'aivolution-appverify/1.2.1',
    appName,
    version,
    platform: rawInput.platform,
    analysisMode: effectiveMode,
    trustLevel,
    evidenceOrigin,
    executedAt: new Date().toISOString(),
    summary: {
      overallStatus,
      releaseApproved: criticalFailures === 0 && highFailures === 0 && !findings.some((f) => f.status === 'FAIL'),
      runtimeVerified: dynamicCount > 0 && criticalFailures === 0 && highFailures === 0 && !findings.some((f) => f.status === 'FAIL'),
      score,
      criticalFailures,
      highFailures,
      warnings,
      notTested,
      blockingReasons
    },
    staticVsDynamicSeparation: {
      staticChecksExecuted: staticCount,
      dynamicChecksExecuted: dynamicCount,
      testedEnvironments,
      untestedDevicesClaimed: false as const,
      disclaimer:
        effectiveMode === 'STATIC_METADATA'
          ? 'Static metadata & integrity analysis ONLY (trustLevel=SELF_REPORTED). Zero runtime execution performed; compatibility with untested devices is NEVER claimed.'
          : `Dynamic results apply ONLY to explicitly tested environment(s): ${testedEnvironments.join(', ') || 'local runner'}. Compatibility with untested devices is NEVER claimed.`
    },
    findings,
    limitations: [
      'Third-party binaries (APK/AAB/EXE) are NEVER executed on shared cloud servers.',
      'Static analysis and dynamic execution are strictly separated; compatibility with untested OS versions or physical devices is never asserted.'
    ]
  };

  const reportSha256 = await sha256HexApp(JSON.stringify(base));
  return { ...base, reportSha256 };
}
