export const POI_PROTOCOL_VERSION = 'aivolution.poi/v0.1' as const;
export const AIP_SCHEMA_VERSION = 'aivolution.aip/v0.1' as const;
export const AIP_SIGNING_DOMAIN = 'AIVOLUTION-AIP-V0.1' as const;
export const INTOTO_STATEMENT_TYPE = 'https://in-toto.io/Statement/v1' as const;
export const AIP_INTOTO_PREDICATE_TYPE = 'https://aivolution.dev/poi/v0.1' as const;
export const DSSE_PAYLOAD_TYPE = 'application/vnd.in-toto+json' as const;

export const AIP_EPISTEMIC_NOTICE =
  'A cryptographic signature proves authorship and payload integrity under the declared trust tier; it does not prove that signed claims are unconditionally true, nor does it guarantee bug-free or vulnerability-free software.';

export type PoiRole =
  | 'requester'
  | 'executor'
  | 'verifier'
  | 'reviewer'
  | 'settlement_authority';

export type PoiTaskState =
  | 'DRAFT'
  | 'REQUESTED'
  | 'ACCEPTED'
  | 'EXECUTING'
  | 'EVIDENCE_SUBMITTED'
  | 'VERIFYING'
  | 'REVIEW_REQUIRED'
  | 'VERIFIED'
  | 'PARTIALLY_VERIFIED'
  | 'REJECTED'
  | 'DISPUTED'
  | 'EXPIRED'
  | 'SETTLED';

export type PoiOutcome =
  | 'VERIFIED'
  | 'PARTIALLY_VERIFIED'
  | 'INSUFFICIENT_EVIDENCE'
  | 'NOT_VERIFIED'
  | 'REJECTED';

export type VerifierTrustTier =
  | 'LOCAL_SELF_REPORTED'
  | 'CI_ATTESTED'
  | 'INDEPENDENT_VERIFIER'
  | 'EXTERNALLY_CORROBORATED';

export type EvidenceOrigin =
  | 'EXECUTOR_REPORTED'
  | 'VERIFIER_REPRODUCED'
  | 'EXTERNALLY_CORROBORATED'
  | 'SUBJECTIVE_AI_ADVISORY';

export type ReproducibilityLevel =
  | 'NONE'
  | 'DECLARED'
  | 'REPRODUCED_LOCAL'
  | 'CI_INDEPENDENT';

export type RequirementStatus = 'PASS' | 'FAIL' | 'N/A' | 'UNVERIFIED';

export interface PoiActorIdentity {
  id: string;
  name?: string;
  type: 'human' | 'ai_agent' | 'ci_runner' | 'local_runner' | 'service';
  keyId?: string;
  publicKeySpkiBase64?: string;
}

export interface PoiVerifierIdentity extends PoiActorIdentity {
  keyId: string;
  publicKeySpkiBase64: string;
}

export interface PoiRequirementResult {
  id: string;
  description: string;
  mandatory: boolean;
  status: RequirementStatus;
  justification?: string;
}

export interface PoiArtifactRef {
  path: string;
  sha256: string;
  sizeBytes: number;
  mediaType?: string;
  role: 'build_output' | 'test_report' | 'security_report' | 'sbom' | 'performance_report' | 'screenshot' | 'source_manifest' | 'other';
}

export interface PoiCodeContext {
  repository?: string;
  commitSha?: string;
  branch?: string;
  buildId?: string;
}

export interface PoiExecutionEnvironment {
  os: string;
  arch: string;
  runtime: string;
  toolVersions: Record<string, string>;
  ciProvider?: string;
  isolated: boolean;
}

export interface VerifierCheckStatus {
  status: 'PASS' | 'FAIL' | 'WARN' | 'N/A' | 'INSUFFICIENT_EVIDENCE';
  evidenceOrigin: EvidenceOrigin;
  summary: string;
  naJustification?: string;
  limitations: string[];
  issues: string[];
}

export interface BuildVerificationResult extends VerifierCheckStatus {
  exitCode: number;
  errorCount: number;
  warningCount: number;
  durationMs: number;
  compilerVersion?: string;
  artifactsProduced: number;
}

export interface TestVerificationResult extends VerifierCheckStatus {
  format: 'junit' | 'trx' | 'nunit' | 'unity' | 'vitest' | 'playwright' | 'json' | 'tap';
  total: number;
  passed: number;
  failed: number;
  skipped: number;
  errors: number;
  durationMs: number;
  trivialOrEmptyDetected: boolean;
  inconsistencyDetected: boolean;
  suitesCount: number;
}

export interface SecurityVerificationResult extends VerifierCheckStatus {
  secretsDetected: number;
  criticalFindings: number;
  highFindings: number;
  mediumFindings: number;
  lowFindings: number;
  sbomPresent: boolean;
  sbomComponentCount: number;
  toolsUsed: string[];
}

export interface PerformanceVerificationResult extends VerifierCheckStatus {
  fpsAvg?: number;
  fpsOnePercentLow?: number;
  frameTimeMsAvg?: number;
  latencyP95Ms?: number;
  memoryMb?: number;
  cpuPercent?: number;
  gpuPercent?: number;
  loadTimeMs?: number;
  baselineCompared: boolean;
  regressionsDetected: string[];
  stabilityScore: number;
}

export interface VisualRegressionResult extends VerifierCheckStatus {
  screenshotsChecked: number;
  resolutionsChecked: string[];
  maxDiffPercent: number;
  layoutOverflowPx: number;
  brokenImagesCount: number;
  consoleErrorsCount: number;
}

export interface ArtifactIntegrityResult extends VerifierCheckStatus {
  declaredCount: number;
  verifiedCount: number;
  mismatchedPaths: string[];
  missingPaths: string[];
  manifestSha256: string;
}

export interface VerificationResultsBundle {
  build?: BuildVerificationResult;
  tests?: TestVerificationResult;
  security?: SecurityVerificationResult;
  performance?: PerformanceVerificationResult;
  visual?: VisualRegressionResult;
  artifactIntegrity?: ArtifactIntegrityResult;
  aiAdvisoryNotes?: Array<{
    model: string;
    evidenceOrigin: 'SUBJECTIVE_AI_ADVISORY';
    note: string;
  }>;
}

export interface ReleaseGateEvaluation {
  gateId:
    | 'GATE_BUILD_COMPILES'
    | 'GATE_TESTS_NON_TRIVIAL'
    | 'GATE_ZERO_EXPOSED_SECRETS'
    | 'GATE_ARTIFACT_INTEGRITY'
    | 'GATE_NO_AI_ONLY_EVIDENCE'
    | 'GATE_MANDATORY_REQUIREMENTS';
  mandatory: boolean;
  passed: boolean;
  status: 'PASS' | 'FAIL' | 'N/A';
  reason: string;
}

export interface PoiDimensionScore {
  score: number | null; // 0..100 or null when N/A
  status: 'SCORED' | 'N/A' | 'INSUFFICIENT_EVIDENCE';
  evidenceOrigin: EvidenceOrigin | 'NONE';
  justification: string;
}

export interface PoiScoreReport {
  dimensions: {
    correctness: PoiDimensionScore;
    requirementsCoverage: PoiDimensionScore;
    testEvidence: PoiDimensionScore;
    securityEvidence: PoiDimensionScore;
    performanceEvidence: PoiDimensionScore;
    reproducibility: PoiDimensionScore;
    artifactIntegrity: PoiDimensionScore;
    verifierConfidence: PoiDimensionScore;
  };
  releaseGates: ReleaseGateEvaluation[];
  allMandatoryGatesPassed: boolean;
  recommendedOutcome: PoiOutcome;
  nonCompensatoryNotice: string;
}

export interface PoiRevocationState {
  status: 'ACTIVE' | 'REVOKED';
  revokedAt?: string;
  reason?: string;
  revokedBy?: string;
}

export interface MerkleProofStep {
  position: 'left' | 'right';
  hash: string;
}

export interface BlockchainAnchorRef {
  network: 'solana-devnet';
  programId: string;
  txSignature: string;
  merkleRoot: string;
  leafHash: string;
  merkleProof: MerkleProofStep[];
  batchId: string;
  anchoredAt: string;
  memoPayload: string;
}

export interface AipUnsignedPayload {
  proofId: string;
  protocolVersion: typeof POI_PROTOCOL_VERSION;
  schemaVersion: typeof AIP_SCHEMA_VERSION;
  nonce: string;
  taskId: string;
  visibility: 'public' | 'private';
  outcome: PoiOutcome;
  trustTier: VerifierTrustTier;
  selfVerified: boolean;
  requester: PoiActorIdentity;
  executor: PoiActorIdentity;
  verifier: PoiVerifierIdentity;
  requirements: PoiRequirementResult[];
  acceptanceCriteria: string[];
  digests: {
    inputsSha256: string;
    outputsSha256: string;
    evidenceManifestSha256: string;
  };
  artifacts: PoiArtifactRef[];
  codeContext: PoiCodeContext;
  environment: PoiExecutionEnvironment;
  verificationResults: VerificationResultsBundle;
  score: PoiScoreReport;
  reproducibilityLevel: ReproducibilityLevel;
  verificationCoverage: {
    totalRequirements: number;
    verifiedCount: number;
    failedCount: number;
    naCount: number;
    unverifiedCount: number;
    coveragePercent: number;
  };
  limitations: string[];
  pendingRisks: string[];
  issuedAt: string;
  expiresAt: string | null;
  revocation: PoiRevocationState;
  blockchainAnchor: BlockchainAnchorRef | null;
  epistemicNotice: string;
}

export interface AipSignatureBlock {
  algorithm: 'Ed25519';
  domain: typeof AIP_SIGNING_DOMAIN;
  keyId: string;
  publicKeySpkiBase64: string;
  signatureBase64: string;
}

export interface AivolutionIntelligenceProof extends AipUnsignedPayload {
  payloadSha256: string;
  signature: AipSignatureBlock;
}

export interface InTotoStatementV1 {
  _type: typeof INTOTO_STATEMENT_TYPE;
  subject: Array<{
    name: string;
    digest: { sha256: string };
  }>;
  predicateType: typeof AIP_INTOTO_PREDICATE_TYPE;
  predicate: AipUnsignedPayload;
}

export interface DsseEnvelopeV1 {
  payloadType: typeof DSSE_PAYLOAD_TYPE;
  payload: string; // base64-encoded canonical JSON of InTotoStatementV1
  signatures: Array<{
    keyid: string;
    sig: string; // base64 Ed25519 signature over DSSEv1 PAE
    publicKeySpkiBase64?: string;
  }>;
}

export interface PoiTransitionRecord {
  transitionId: string;
  taskId: string;
  fromState: PoiTaskState;
  toState: PoiTaskState;
  actorId: string;
  actorRole: PoiRole;
  timestamp: string;
  reason: string;
  idempotencyKey: string;
  evidenceRefs: string[];
  previousEntryHash: string;
  entryHash: string;
}

export interface PoiTaskRecord {
  taskId: string;
  protocolVersion: typeof POI_PROTOCOL_VERSION;
  title: string;
  requesterId: string;
  executorId?: string;
  verifierId?: string;
  reviewerId?: string;
  state: PoiTaskState;
  acceptanceCriteria: string[];
  inputsSha256: string;
  outputsSha256?: string;
  proofId?: string;
  createdAt: string;
  updatedAt: string;
  expiresAt?: string | null;
  transitions: PoiTransitionRecord[];
}
