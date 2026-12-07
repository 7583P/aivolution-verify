import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  AivolutionIntelligenceProof,
  ArtifactIntegrityResult,
  BuildVerificationResult,
  GameVerifyInput,
  GameVerifyResult,
  PerformanceMetricsSample,
  PerformanceVerificationResult,
  PoiArtifactRef,
  PoiRequirementResult,
  RELEASE_GATE_PRESETS,
  ReleaseGatePolicy,
  ReleaseGatePolicyEvaluation,
  ReproducibilityLevel,
  SecurityVerificationResult,
  TestVerificationResult,
  VerificationResultsBundle,
  VerifierTrustTier,
  buildStructuredReportJson,
  canonicalizeJson,
  computePoiScore,
  createIntelligenceProof,
  evaluateReleaseGatePolicy,
  exportAsInTotoDsse,
  exportVerificationReportHtml,
  exportVerificationReportMarkdown,
  generatePoiSigner,
  mapLegacyTrustTierToV07,
  runArtifactIntegrityVerifier,
  runBuildVerifier,
  runGameVerifier,
  runPerformanceVerifier,
  runSecurityVerifier,
  runTestVerifier,
  sha256Hex,
  verifyIntelligenceProof
} from '@aivolution/poi';
import {
  RunnerSecurityError,
  hashFileSha256,
  readSafeBoundedTextFile,
  resolveSafeProjectPath,
  scanProjectForSecrets
} from './safeFs.js';

export interface AivVerifyConfig {
  schemaVersion: 'aivolution.verify-config/v0.1';
  projectName: string;
  repository?: string;
  defaultArtifacts: string[];
  requirements: Array<{ id: string; description: string; mandatory: boolean }>;
  performanceThresholds?: {
    minFpsAvg?: number;
    minFpsOnePercentLow?: number;
    maxLatencyP95Ms?: number;
    maxMemoryMb?: number;
    maxRegressionPercent?: number;
  };
}

export interface LocalEvidenceState {
  updatedAt: string;
  build?: BuildVerificationResult;
  tests?: TestVerificationResult;
  security?: SecurityVerificationResult;
  performance?: PerformanceVerificationResult;
  artifactIntegrity?: ArtifactIntegrityResult;
  gameVerify?: GameVerifyResult;
  gateEvaluation?: ReleaseGatePolicyEvaluation;
  artifacts: PoiArtifactRef[];
}

const EVIDENCE_DIR_REL = '.aivolution';
const EVIDENCE_STATE_REL = '.aivolution/evidence-state.json';
const CONFIG_REL = 'aiv.verify.json';

function ensureEvidenceDir(projectRoot: string): string {
  const dir = resolveSafeProjectPath(projectRoot, EVIDENCE_DIR_REL, { allowNonExistent: true });
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

export function loadEvidenceState(projectRoot: string): LocalEvidenceState {
  const safePath = resolveSafeProjectPath(projectRoot, EVIDENCE_STATE_REL, { allowNonExistent: true });
  if (!fs.existsSync(safePath)) {
    return { updatedAt: new Date().toISOString(), artifacts: [] };
  }
  return JSON.parse(readSafeBoundedTextFile(projectRoot, EVIDENCE_STATE_REL)) as LocalEvidenceState;
}

export function saveEvidenceState(projectRoot: string, state: LocalEvidenceState): string {
  ensureEvidenceDir(projectRoot);
  const safePath = resolveSafeProjectPath(projectRoot, EVIDENCE_STATE_REL, { allowNonExistent: true });
  state.updatedAt = new Date().toISOString();
  fs.writeFileSync(safePath, JSON.stringify(state, null, 2), 'utf8');
  return safePath;
}

export function initVerifyConfig(projectRoot: string, projectName?: string): {
  configPath: string;
  config: AivVerifyConfig;
} {
  const root = path.resolve(projectRoot);
  const configPath = resolveSafeProjectPath(root, CONFIG_REL, { allowNonExistent: true });
  const inferredName = projectName || path.basename(root) || 'project';
  const config: AivVerifyConfig = {
    schemaVersion: 'aivolution.verify-config/v0.1',
    projectName: inferredName,
    defaultArtifacts: ['package.json'],
    requirements: [
      { id: 'REQ-BUILD', description: 'Project compiles cleanly with exit code 0', mandatory: true },
      { id: 'REQ-TESTS', description: 'Automated non-trivial test suite passes', mandatory: true },
      { id: 'REQ-SECURITY', description: 'Zero exposed secrets detected in tracked files', mandatory: true },
      { id: 'REQ-ARTIFACTS', description: 'Declared build & report artifacts match SHA-256 digests', mandatory: true }
    ]
  };
  fs.writeFileSync(configPath, JSON.stringify(config, null, 2), 'utf8');
  ensureEvidenceDir(root);
  return { configPath, config };
}

function readGitMetadataSafe(projectRoot: string): { commitSha?: string; branch?: string } {
  try {
    const commitSha = execFileSync('git', ['rev-parse', 'HEAD'], {
      cwd: projectRoot,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore']
    }).trim();
    const branch = execFileSync('git', ['rev-parse', '--abbrev-ref', 'HEAD'], {
      cwd: projectRoot,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore']
    }).trim();
    return { commitSha, branch };
  } catch {
    return {};
  }
}

export function recordBuildEvidence(
  projectRoot: string,
  params: {
    exitCode: number;
    errorCount?: number;
    warningCount?: number;
    durationMs?: number;
    compilerVersion?: string;
    logFile?: string;
    artifactPaths?: string[];
  }
): BuildVerificationResult {
  let logSnippet = '';
  if (params.logFile) {
    logSnippet = readSafeBoundedTextFile(projectRoot, params.logFile, 200_000);
  }
  const hashedArtifacts: PoiArtifactRef[] = [];
  for (const rel of params.artifactPaths ?? []) {
    hashedArtifacts.push(hashFileSha256(projectRoot, rel, 'build_output'));
  }
  const result = runBuildVerifier({
    exitCode: params.exitCode,
    errorCount: params.errorCount,
    warningCount: params.warningCount,
    durationMs: params.durationMs ?? 0,
    compilerVersion: params.compilerVersion ?? `node ${process.version}`,
    artifactsProduced: hashedArtifacts.length,
    logSnippet,
    evidenceOrigin: process.env.GITHUB_ACTIONS === 'true' ? 'VERIFIER_REPRODUCED' : 'EXECUTOR_REPORTED'
  });

  const state = loadEvidenceState(projectRoot);
  state.build = result;
  for (const art of hashedArtifacts) {
    state.artifacts = [...state.artifacts.filter((a) => a.path !== art.path), art];
  }
  saveEvidenceState(projectRoot, state);
  return result;
}

export function recordTestEvidence(
  projectRoot: string,
  params: {
    format: TestVerificationResult['format'];
    inputFile: string;
    sourceFiles?: string[];
  }
): TestVerificationResult {
  const rawContent = readSafeBoundedTextFile(projectRoot, params.inputFile);
  const snippets: string[] = [];
  for (const sf of params.sourceFiles ?? []) {
    snippets.push(readSafeBoundedTextFile(projectRoot, sf, 100_000));
  }
  const result = runTestVerifier({
    format: params.format,
    rawContent,
    sourceTestCodeSnippets: snippets,
    evidenceOrigin: 'VERIFIER_REPRODUCED'
  });

  const reportArtifact = hashFileSha256(projectRoot, params.inputFile, 'test_report');
  const state = loadEvidenceState(projectRoot);
  state.tests = result;
  state.artifacts = [...state.artifacts.filter((a) => a.path !== reportArtifact.path), reportArtifact];
  saveEvidenceState(projectRoot, state);
  return result;
}

export function recordSecurityEvidence(
  projectRoot: string,
  params: {
    scanDir?: string;
    sbomFile?: string;
    criticalFindings?: number;
    highFindings?: number;
  }
): SecurityVerificationResult {
  const scan = scanProjectForSecrets(projectRoot, params.scanDir ?? '.');
  let sbomPresent = false;
  let sbomComponentCount = 0;
  let sbomArtifact: PoiArtifactRef | null = null;

  if (params.sbomFile) {
    const parsed = JSON.parse(readSafeBoundedTextFile(projectRoot, params.sbomFile)) as {
      components?: unknown[];
      packages?: unknown[];
    };
    sbomPresent = true;
    sbomComponentCount = Array.isArray(parsed.components)
      ? parsed.components.length
      : Array.isArray(parsed.packages)
        ? parsed.packages.length
        : 0;
    sbomArtifact = hashFileSha256(projectRoot, params.sbomFile, 'sbom');
  }

  const result = runSecurityVerifier({
    secretsDetected: scan.findings.length,
    criticalFindings: params.criticalFindings ?? 0,
    highFindings: params.highFindings ?? 0,
    sbomPresent,
    sbomComponentCount,
    toolsUsed: ['aivolution-local-secret-scanner', ...(sbomPresent ? ['cyclonedx-sbom'] : [])],
    evidenceOrigin: 'VERIFIER_REPRODUCED'
  });

  if (scan.findings.length > 0) {
    for (const f of scan.findings) {
      result.issues.push(`Secret rule '${f.rule}' matched in ${f.file}`);
    }
  }

  const state = loadEvidenceState(projectRoot);
  state.security = result;
  if (sbomArtifact) {
    state.artifacts = [...state.artifacts.filter((a) => a.path !== sbomArtifact!.path), sbomArtifact];
  }
  saveEvidenceState(projectRoot, state);
  return result;
}

export function recordPerformanceEvidence(
  projectRoot: string,
  params: {
    inputFile: string;
    baselineFile?: string;
    minFpsAvg?: number;
    maxLatencyP95Ms?: number;
    maxRegressionPercent?: number;
  }
): PerformanceVerificationResult {
  const current = JSON.parse(readSafeBoundedTextFile(projectRoot, params.inputFile)) as PerformanceMetricsSample;
  let baseline: PerformanceMetricsSample | undefined;
  if (params.baselineFile) {
    baseline = JSON.parse(readSafeBoundedTextFile(projectRoot, params.baselineFile)) as PerformanceMetricsSample;
  }

  const result = runPerformanceVerifier({
    current,
    baseline,
    thresholds: {
      minFpsAvg: params.minFpsAvg,
      maxLatencyP95Ms: params.maxLatencyP95Ms,
      maxRegressionPercent: params.maxRegressionPercent ?? 15
    },
    evidenceOrigin: 'VERIFIER_REPRODUCED'
  });

  const perfArtifact = hashFileSha256(projectRoot, params.inputFile, 'performance_report');
  const state = loadEvidenceState(projectRoot);
  state.performance = result;
  state.artifacts = [...state.artifacts.filter((a) => a.path !== perfArtifact.path), perfArtifact];
  saveEvidenceState(projectRoot, state);
  return result;
}

export async function recordArtifactEvidence(
  projectRoot: string,
  params: { files: string[]; expectedManifestFile?: string }
): Promise<ArtifactIntegrityResult> {
  const observed: PoiArtifactRef[] = [];
  for (const f of params.files) {
    observed.push(hashFileSha256(projectRoot, f, 'build_output'));
  }

  let declared: PoiArtifactRef[] = observed;
  if (params.expectedManifestFile) {
    const parsed = JSON.parse(readSafeBoundedTextFile(projectRoot, params.expectedManifestFile)) as {
      artifacts?: PoiArtifactRef[];
    };
    if (Array.isArray(parsed.artifacts)) {
      declared = parsed.artifacts;
    }
  }

  const result = await runArtifactIntegrityVerifier({
    declaredArtifacts: declared,
    observedArtifacts: observed,
    evidenceOrigin: 'VERIFIER_REPRODUCED'
  });

  const state = loadEvidenceState(projectRoot);
  state.artifactIntegrity = result;
  for (const art of observed) {
    state.artifacts = [...state.artifacts.filter((a) => a.path !== art.path), art];
  }
  saveEvidenceState(projectRoot, state);
  return result;
}

export async function generateProofFromLocalState(
  projectRoot: string,
  params: {
    taskId?: string;
    requesterId?: string;
    executorId?: string;
    verifierId?: string;
    ciMode?: boolean;
    visibility?: 'public' | 'private';
    outFile?: string;
    dsseOutFile?: string;
    expiresInDays?: number;
  } = {}
): Promise<{
  proof: AivolutionIntelligenceProof;
  proofPath: string;
  dssePath?: string;
}> {
  const state = loadEvidenceState(projectRoot);
  const git = readGitMetadataSafe(projectRoot);
  const isCi = Boolean(params.ciMode || process.env.GITHUB_ACTIONS === 'true');
  const executorId = params.executorId ?? 'exe_local_developer';
  const verifierId = params.verifierId ?? (isCi ? 'ver_github_actions_ci' : executorId);

  // ALWAYS re-verify all recorded artifacts right before signing to prevent stale digests (Audit M-5 fix)
  if (state.artifacts.length > 0) {
    const observed = state.artifacts.map((a) => hashFileSha256(projectRoot, a.path, a.role));
    state.artifactIntegrity = await runArtifactIntegrityVerifier({
      declaredArtifacts: state.artifacts,
      observedArtifacts: observed,
      evidenceOrigin: 'VERIFIER_REPRODUCED'
    });
  }

  const results: VerificationResultsBundle = {
    build: state.build,
    tests: state.tests,
    security: state.security,
    performance: state.performance,
    artifactIntegrity: state.artifactIntegrity
  };

  const requirements: PoiRequirementResult[] = [
    {
      id: 'REQ-BUILD',
      description: 'Project compiles cleanly with exit code 0',
      mandatory: true,
      status: state.build ? (state.build.status === 'FAIL' ? 'FAIL' : 'PASS') : 'UNVERIFIED'
    },
    {
      id: 'REQ-TESTS',
      description: 'Automated non-trivial test suite passes',
      mandatory: true,
      status: state.tests
        ? state.tests.status === 'PASS' || state.tests.status === 'WARN'
          ? 'PASS'
          : 'FAIL'
        : 'UNVERIFIED'
    },
    {
      id: 'REQ-SECURITY',
      description: 'Zero exposed secrets detected',
      mandatory: true,
      status: state.security ? (state.security.status === 'FAIL' ? 'FAIL' : 'PASS') : 'UNVERIFIED'
    },
    {
      id: 'REQ-ARTIFACTS',
      description: 'Declared artifacts verified via SHA-256',
      mandatory: true,
      status: state.artifactIntegrity
        ? state.artifactIntegrity.status === 'PASS'
          ? 'PASS'
          : 'FAIL'
        : 'UNVERIFIED'
    },
    {
      id: 'REQ-PERFORMANCE',
      description: 'Performance telemetry within thresholds',
      mandatory: false,
      status: state.performance
        ? state.performance.status === 'PASS'
          ? 'PASS'
          : 'FAIL'
        : 'N/A',
      justification: state.performance
        ? undefined
        : 'Performance benchmark was not supplied in this local verification run.'
    }
  ];

  const trustTier: VerifierTrustTier =
    isCi && verifierId !== executorId ? 'CI_ATTESTED' : 'LOCAL_SELF_REPORTED';
  const reproducibilityLevel: ReproducibilityLevel = isCi ? 'CI_INDEPENDENT' : 'REPRODUCED_LOCAL';

  const score = computePoiScore({
    results,
    requirements,
    trustTier,
    reproducibilityLevel,
    requireBuild: true,
    requireTests: true,
    requireArtifacts: true
  });

  const signer = await generatePoiSigner();
  const inputsSha256 = await sha256Hex(
    canonicalizeJson({
      commitSha: git.commitSha ?? 'unknown',
      requirements: requirements.map((r) => r.id)
    })
  );
  const outputsSha256 = await sha256Hex(canonicalizeJson(state.artifacts));

  const expiresAt = params.expiresInDays
    ? new Date(Date.now() + params.expiresInDays * 86_400_000).toISOString()
    : new Date(Date.now() + 90 * 86_400_000).toISOString();

  const proof = await createIntelligenceProof({
    taskId: params.taskId ?? `poi_task_${path.basename(path.resolve(projectRoot))}_${Date.now()}`,
    visibility: params.visibility ?? 'public',
    requester: { id: params.requesterId ?? 'req_project_owner', type: 'human' },
    executor: { id: executorId, type: 'local_runner' },
    verifier: {
      id: verifierId,
      name: isCi ? 'AIVOLUTION CI Connector' : 'AIVOLUTION Local Runner',
      type: isCi ? 'ci_runner' : 'local_runner'
    },
    signer,
    trustTier,
    requirements,
    acceptanceCriteria: requirements.map((r) => r.description),
    inputsSha256,
    outputsSha256,
    artifacts: state.artifacts,
    codeContext: {
      repository: path.basename(path.resolve(projectRoot)),
      commitSha: git.commitSha,
      branch: git.branch,
      buildId: process.env.GITHUB_RUN_ID ?? `local-${Date.now()}`
    },
    environment: {
      os: `${os.platform()} ${os.release()}`,
      arch: os.arch(),
      runtime: `node ${process.version}`,
      toolVersions: {
        '@aivolution/poi': '0.6.0',
        '@aivolution/verify-cli': '0.6.0',
        node: process.version
      },
      ciProvider: process.env.GITHUB_ACTIONS === 'true' ? 'github-actions' : undefined,
      isolated: process.env.GITHUB_ACTIONS === 'true'
    },
    verificationResults: results,
    score,
    reproducibilityLevel,
    expiresAt
  });

  const proofPath = resolveSafeProjectPath(
    projectRoot,
    params.outFile ?? '.aivolution/proof.aip.json',
    { allowNonExistent: true }
  );
  fs.mkdirSync(path.dirname(proofPath), { recursive: true });
  fs.writeFileSync(proofPath, JSON.stringify(proof, null, 2), 'utf8');

  let dssePath: string | undefined;
  if (params.dsseOutFile) {
    const { envelope } = await exportAsInTotoDsse(proof, signer);
    dssePath = resolveSafeProjectPath(projectRoot, params.dsseOutFile, { allowNonExistent: true });
    fs.mkdirSync(path.dirname(dssePath), { recursive: true });
    fs.writeFileSync(dssePath, JSON.stringify(envelope, null, 2), 'utf8');
  }

  return { proof, proofPath, dssePath };
}

export async function verifyProofFileOffline(
  projectRoot: string,
  proofFile: string,
  options: {
    checkArtifactsOnDisk?: boolean;
    trustedKey?: string;
    revokedProofIds?: string[];
  } = {}
) {
  const proof = JSON.parse(
    readSafeBoundedTextFile(projectRoot, proofFile, 512_000)
  ) as AivolutionIntelligenceProof;

  let actualArtifacts: Array<{ path: string; sha256: string; sizeBytes: number }> | undefined;
  const securityArtifactErrors: string[] = [];
  if (options.checkArtifactsOnDisk && Array.isArray(proof.artifacts) && proof.artifacts.length > 0) {
    actualArtifacts = [];
    for (const a of proof.artifacts) {
      try {
        const hashed = hashFileSha256(projectRoot, a.path, a.role);
        actualArtifacts.push({
          path: hashed.path,
          sha256: hashed.sha256,
          sizeBytes: hashed.sizeBytes
        });
      } catch (err) {
        if (err instanceof RunnerSecurityError) {
          // Audit C-4 fix: surface blocked/missing artifacts explicitly; never swallow silently
          securityArtifactErrors.push(err.message);
        } else {
          throw err;
        }
      }
    }
  }

  const verification = await verifyIntelligenceProof(proof, {
    trustedVerifierPublicKeys: options.trustedKey ? [options.trustedKey] : undefined,
    revokedProofIds: options.revokedProofIds,
    actualArtifacts
  });
  if (securityArtifactErrors.length > 0) {
    verification.valid = false;
    verification.checks.artifactsIntact = false;
    verification.errors.push(...securityArtifactErrors);
  }

  return { proof, verification };
}

export async function submitProofToCloud(
  projectRoot: string,
  proofFile: string,
  endpointUrl = 'https://aivolution-beta.matiasxdfuaqpro910.workers.dev/api/proofs'
): Promise<{ status: number; body: unknown }> {
  const parsedUrl = new URL(endpointUrl);
  if (parsedUrl.protocol !== 'https:' && parsedUrl.hostname !== '127.0.0.1' && parsedUrl.hostname !== 'localhost') {
    throw new RunnerSecurityError('SECURITY_BLOCK: Proof submission requires HTTPS (except localhost dev).');
  }
  const raw = readSafeBoundedTextFile(projectRoot, proofFile, 128_000);
  const proof = JSON.parse(raw) as AivolutionIntelligenceProof;
  const localCheck = await verifyIntelligenceProof(proof);
  if (!localCheck.valid) {
    throw new RunnerSecurityError(
      `Refusing to submit invalid proof: ${localCheck.errors.join('; ')}`
    );
  }

  const res = await fetch(endpointUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ proof })
  });
  const body = await res.json().catch(() => ({ rawStatus: res.status }));
  return { status: res.status, body };
}

export function recordGameVerifyEvidence(
  projectRoot: string,
  params: {
    inputFile: string;
    baselineFile?: string;
    editModeXmlFile?: string;
    playModeXmlFile?: string;
    binaryPaths?: string[];
  }
): GameVerifyResult {
  const rawInput = JSON.parse(readSafeBoundedTextFile(projectRoot, params.inputFile)) as GameVerifyInput;
  if (params.baselineFile) {
    rawInput.baseline = JSON.parse(readSafeBoundedTextFile(projectRoot, params.baselineFile)) as GameVerifyInput['baseline'];
  }
  if (params.editModeXmlFile) {
    rawInput.editModeXml = readSafeBoundedTextFile(projectRoot, params.editModeXmlFile);
  }
  if (params.playModeXmlFile) {
    rawInput.playModeXml = readSafeBoundedTextFile(projectRoot, params.playModeXmlFile);
  }
  const hashedBinaries: PoiArtifactRef[] = [];
  if (params.binaryPaths && params.binaryPaths.length > 0) {
    // Audit V07-H2 fix: merge observed hashes against declared hashes from rawInput.binaries (never overwrite declared with observed!)
    const declaredMap = new Map(
      (Array.isArray(rawInput.binaries) ? rawInput.binaries : []).map((b) => [b.path.replace(/\\/g, '/'), b])
    );
    rawInput.binaries = params.binaryPaths.map((bp) => {
      const h = hashFileSha256(projectRoot, bp, 'build_output');
      hashedBinaries.push(h);
      const decl = declaredMap.get(h.path);
      const kind = bp.toLowerCase().endsWith('.aab')
        ? 'android_aab'
        : bp.toLowerCase().endsWith('.apk')
          ? 'android_apk'
          : 'windows_exe';
      return {
        path: h.path,
        kind: decl?.kind ?? kind,
        declaredSha256: decl ? decl.declaredSha256 : h.sha256,
        observedSha256: h.sha256,
        declaredSizeBytes: decl ? decl.declaredSizeBytes : h.sizeBytes,
        observedSizeBytes: h.sizeBytes
      };
    });
  }

  const result = runGameVerifier(rawInput);
  const state = loadEvidenceState(projectRoot);
  state.gameVerify = result;
  state.build = result.build;
  if (result.editModeTests && result.playModeTests) {
    state.tests = result.playModeTests.status === 'FAIL' ? result.playModeTests : result.editModeTests;
  } else if (result.editModeTests) {
    state.tests = result.editModeTests;
  } else if (result.playModeTests) {
    state.tests = result.playModeTests;
  }
  for (const art of hashedBinaries) {
    state.artifacts = [...state.artifacts.filter((a) => a.path !== art.path), art];
  }
  saveEvidenceState(projectRoot, state);
  return result;
}

export function evaluateLocalReleaseGates(
  projectRoot: string,
  policyNameOrFile = 'indie-software-default',
  options?: { signedProofVerified?: boolean }
): ReleaseGatePolicyEvaluation {
  const state = loadEvidenceState(projectRoot);
  let policy: ReleaseGatePolicy;
  if (Object.prototype.hasOwnProperty.call(RELEASE_GATE_PRESETS, policyNameOrFile)) {
    policy = RELEASE_GATE_PRESETS[policyNameOrFile as keyof typeof RELEASE_GATE_PRESETS];
  } else {
    policy = JSON.parse(readSafeBoundedTextFile(projectRoot, policyNameOrFile, 64_000)) as ReleaseGatePolicy;
  }

  // Audit V07-C2 fix: unsigned local evidence without a verified signed proof is SELF_REPORTED (never auto-elevated by env var!)
  const trustLevel = options?.signedProofVerified
    ? process.env.GITHUB_ACTIONS === 'true'
      ? 'CI_ATTESTED'
      : 'SIGNED_SELF_REPORTED'
    : 'SELF_REPORTED';

  const evaluation = evaluateReleaseGatePolicy({
    policy,
    results: {
      build: state.build,
      tests: state.tests,
      security: state.security,
      performance: state.performance,
      artifactIntegrity: state.artifactIntegrity
    },
    gameVerify: state.gameVerify,
    trustLevel
  });
  state.gateEvaluation = evaluation;
  saveEvidenceState(projectRoot, state);
  return evaluation;
}

export async function exportReportFromProofFile(
  projectRoot: string,
  params: {
    proofFile: string;
    format: 'json' | 'md' | 'html' | 'pdf';
    outFile: string;
    projectName?: string;
    releaseVersion?: string;
    ignoreLocalState?: boolean;
  }
): Promise<{ outPath: string; format: string; bytes: number }> {
  const proof = JSON.parse(
    readSafeBoundedTextFile(projectRoot, params.proofFile, 512_000)
  ) as AivolutionIntelligenceProof;

  // Audit V07-C2 fix: ALWAYS verify AIP certificate cryptographically before exporting reports!
  const verifyRes = await verifyIntelligenceProof(proof);
  if (!verifyRes.valid) {
    throw new RunnerSecurityError(
      `SECURITY_BLOCK: Refusing to export report from invalid/forged AIP certificate: ${verifyRes.errors.join('; ')}`
    );
  }

  const state = params.ignoreLocalState ? null : loadEvidenceState(projectRoot);
  const trustLevel = mapLegacyTrustTierToV07(proof.trustTier, proof.selfVerified, {
    hasSignature: verifyRes.checks.signatureOk,
    executorId: proof.executor.id
  });

  const reportInput = {
    projectName: params.projectName ?? proof.codeContext.repository ?? path.basename(path.resolve(projectRoot)),
    releaseVersion: params.releaseVersion ?? proof.codeContext.buildId ?? '0.7.0',
    trustLevel,
    proof,
    revoked: proof.revocation.status === 'REVOKED',
    gateEvaluation: state?.gateEvaluation ?? null,
    gameVerify: state?.gameVerify ?? null
  };

  const outPath = resolveSafeProjectPath(projectRoot, params.outFile, { allowNonExistent: true });
  fs.mkdirSync(path.dirname(outPath), { recursive: true });

  if (params.format === 'json') {
    const content = JSON.stringify(buildStructuredReportJson(reportInput), null, 2);
    fs.writeFileSync(outPath, content, 'utf8');
    return { outPath, format: 'json', bytes: Buffer.byteLength(content, 'utf8') };
  }
  if (params.format === 'md') {
    const content = exportVerificationReportMarkdown(reportInput);
    fs.writeFileSync(outPath, content, 'utf8');
    return { outPath, format: 'md', bytes: Buffer.byteLength(content, 'utf8') };
  }
  const html = exportVerificationReportHtml(reportInput);
  if (params.format === 'html') {
    fs.writeFileSync(outPath, html, 'utf8');
    return { outPath, format: 'html', bytes: Buffer.byteLength(html, 'utf8') };
  }

  // Audit V07-C1 fix: Isolated Chrome context with javaScriptEnabled: false, offline: true, explicit timeouts & aborted routes!
  const { chromium } = await import('playwright-core');
  const chromePath =
    process.env.CHROME_PATH || 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
  const browser = await chromium.launch({
    executablePath: fs.existsSync(chromePath) ? chromePath : undefined,
    headless: true,
    args: ['--disable-gpu']
  });
  try {
    const context = await browser.newContext({ javaScriptEnabled: false, offline: true });
    const page = await context.newPage();
    await page.route('**/*', (route) => route.abort());
    await page.setContent(html, { waitUntil: 'domcontentloaded', timeout: 15_000 });
    await page.pdf({
      path: outPath,
      format: 'A4',
      printBackground: true,
      margin: { top: '12mm', bottom: '12mm', left: '12mm', right: '12mm' }
    });
    await context.close();
    const stat = fs.statSync(outPath);
    return { outPath, format: 'pdf', bytes: stat.size };
  } finally {
    await browser.close();
  }
}
