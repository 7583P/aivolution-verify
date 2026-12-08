export type CheckStatus =
  | 'PASS'
  | 'FAIL'
  | 'WARNING'
  | 'NOT_TESTED'
  | 'INSUFFICIENT_EVIDENCE'
  | 'BLOCKED';

export type CheckSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

export type WebVerifyCategory =
  | 'availability'
  | 'functionality'
  | 'performance'
  | 'responsiveVisual'
  | 'seo'
  | 'accessibility'
  | 'security';

export type WebVerifyExecutionMode =
  | 'CLOUD_PASSIVE'
  | 'LOCAL_CHROMIUM_RUNNER'
  | 'CI_RUNNER';

export type WebVerifyScope =
  | 'quick-passive'
  | 'full-passive'
  | 'security-seo-a11y'
  | 'local-browser-full'
  | 'authorized-functional';

export interface WebVerifyFinding {
  id: string;
  category: WebVerifyCategory;
  title: string;
  status: CheckStatus;
  severity: CheckSeverity;
  evidence: string;
  affectedUrl: string;
  detectionMethod: string;
  recommendation: string;
  limitations: string;
}

export interface CategoryScore {
  category: WebVerifyCategory;
  score: number | null;
  status: CheckStatus;
  evaluatedChecks: number;
  criticalFailures: number;
  highFailures: number;
  warnings: number;
  notTested: number;
  explanation: string;
}

export interface WebVerifyHttpMetrics {
  initialStatusCode: number;
  finalStatusCode: number;
  redirectChain: string[];
  ttfbMs: number;
  totalFetchMs: number;
  htmlBytes: number;
  compressed: boolean;
  contentEncoding: string | null;
  cacheControl: string | null;
  httpsEnforced: boolean;
}

export interface WebVerifyLabMetrics {
  source: 'LOCAL_CHROMIUM_LAB' | 'GOOGLE_PSI_LIGHTHOUSE_LAB' | 'NOT_AVAILABLE';
  ttfbMs: number | null;
  fcpMs: number | null;
  lcpMs: number | null;
  cls: number | null;
  tbtMs: number | null;
  speedIndexMs: number | null;
  loadTimeMs: number | null;
  totalTransferBytes: number | null;
  requestCount: number | null;
  unoptimizedImagesCount: number | null;
  unusedJsBytesEstimate: number | null;
}

export interface WebVerifyFieldMetrics {
  source: 'GOOGLE_CRUX_28D_FIELD' | 'NOT_AVAILABLE';
  inpMs: number | null;
  lcpMs: number | null;
  cls: number | null;
  note: string;
}

export interface ViewportAuditResult {
  name: 'mobile' | 'tablet' | 'laptop' | 'desktop';
  width: number;
  height: number;
  horizontalOverflowPx: number;
  clippedElementsCount: number;
  overlappingControlsCount: number;
  offscreenControlsCount: number;
  illegibleTextNodesCount: number;
  distortedImagesCount: number;
  screenshotPath: string | null;
  screenshotSha256: string | null;
  baselineSha256: string | null;
  visualChangedFromBaseline: boolean | null;
  baselineApproved: boolean;
}

export interface FunctionalAcceptanceCriterion {
  id: string;
  description: string;
  action: 'assert-visible' | 'click-and-assert' | 'fill-form-and-submit';
  selector: string;
  fields?: Record<string, string>;
  expectedText?: string;
  expectedUrlContains?: string;
}

export interface FunctionalAcceptanceResult {
  id: string;
  description: string;
  status: CheckStatus;
  evidence: string;
  durationMs: number;
}

export interface WebVerifyEnvironment {
  analyzerVersion: string;
  executionMode: WebVerifyExecutionMode;
  browser: string;
  userAgent: string;
  networkProfile: string;
  viewportsTested: string[];
  executedAt: string;
}

export interface WebVerifyReport {
  schemaVersion: 'aivolution.webverify-report/v1';
  reportId: string;
  targetUrl: string;
  normalizedUrl: string;
  finalUrl: string;
  scope: WebVerifyScope;
  environment: WebVerifyEnvironment;
  summary: {
    overallStatus: CheckStatus;
    approvalScope: 'FULL_VERIFIED' | 'PARTIAL_PASSIVE_ONLY' | 'BLOCKED';
    passiveChecksPassed: boolean;
    releaseApproved: boolean;
    overallScore: number | null;
    nonCompensatoryGateBlocked: boolean;
    blockingReasons: string[];
    passCount: number;
    failCount: number;
    warningCount: number;
    notTestedCount: number;
    insufficientEvidenceCount: number;
    blockedCount: number;
    criticalFailures: number;
    highFailures: number;
    categoryScores: CategoryScore[];
  };
  httpMetrics: WebVerifyHttpMetrics;
  labMetrics: WebVerifyLabMetrics;
  fieldMetrics: WebVerifyFieldMetrics;
  responsiveViewports: ViewportAuditResult[];
  functionalAcceptanceResults: FunctionalAcceptanceResult[];
  findings: WebVerifyFinding[];
  recommendations: string[];
  limitations: string[];
  privacy: {
    visibility: 'private' | 'public';
    passiveOnlyOnThirdParty: boolean;
    promptInjectionSanitized: boolean;
  };
  integrity: {
    reportSha256: string;
    trustLevel:
      | 'L1_SELF_REPORTED'
      | 'L2_SIGNED_SELF_REPORTED'
      | 'L3_CLOUD_PASSIVE_VERIFIED'
      | 'L4_LOCAL_REAL_BROWSER_VERIFIED';
    proofEligible: boolean;
    proofId: string | null;
  };
}

export interface CloudScanOptions {
  scope?: WebVerifyScope;
  includePsi?: boolean;
  psiApiKey?: string;
  maxRedirects?: number;
  maxLinkChecks?: number;
  timeoutMs?: number;
  allowLocalTestOrigins?: string[];
  fetchImpl?: typeof fetch;
  /** Optional DNS-to-IP guard hook invoked BEFORE every hop & sampled link (Audit C-3) */
  validateHostBeforeFetch?: (hostname: string, origin: string) => Promise<void>;
}

export interface LocalBrowserScanOptions {
  scope?: WebVerifyScope;
  chromePath?: string;
  screenshotDir?: string;
  baselineDir?: string;
  approveNewBaselines?: boolean;
  timeoutMs?: number;
  allowLocalTestOrigins?: string[];
  allowActiveInteractions?: boolean;
  authorizedActiveOrigins?: string[];
  acceptanceCriteria?: FunctionalAcceptanceCriterion[];
  includePsi?: boolean;
  psiApiKey?: string;
  /** Opt-in ONLY for restricted Linux containers without user namespaces (Audit H-2: sandbox ON by default) */
  unsafeDisableSandbox?: boolean;
}
