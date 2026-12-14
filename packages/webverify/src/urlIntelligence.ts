import { assertSafeScanUrl, sanitizeUntrustedWebText, validateScanUrl } from './scannerGuard.js';
import { runCloudPassiveWebVerify } from './cloudScanner.js';
import type { WebVerifyReport } from './types.js';

function cleanText(raw: string, maxLen = 160): string {
  return sanitizeUntrustedWebText(raw, maxLen).text;
}

export const URL_INTEL_ANALYZER_VERSION = 'aivolution-url-intel/1.7.0';
const MAX_FETCH_BYTES = 512 * 1024;
const MAX_GITHUB_FILE_BYTES = 128 * 1024;

export type UniversalUrlKind =
  | 'github_repository'
  | 'mcp_server'
  | 'public_evidence'
  | 'technical_docs'
  | 'web_application'
  | 'website';

export type UniversalVerdict =
  | 'VERIFIED'
  | 'PARTIALLY_VERIFIED'
  | 'FAILED'
  | 'INCONCLUSIVE'
  | 'UNSUPPORTED';

export type CheckOutcome = 'PASS' | 'WARN' | 'FAIL' | 'INFO' | 'NOT_TESTED';

export interface UrlIntelCheck {
  id: string;
  category: 'availability' | 'security' | 'metadata_seo' | 'accessibility' | 'repository' | 'integrity' | 'mcp' | 'evidence';
  title: string;
  status: CheckOutcome;
  summary: string;
  evidence: string;
  weight: number;
  method: 'HTTP_PASSIVE' | 'GITHUB_PUBLIC_API' | 'STATIC_ANALYSIS' | 'CRYPTO_OFFLINE' | 'NOT_EXECUTED';
}

export interface UrlIntelRecommendation {
  priority: 'critical' | 'high' | 'medium' | 'low';
  title: string;
  whatItMeans: string;
  whyItMatters: string;
  action: string;
  evidence: string;
}

export interface UrlIntelExplanation {
  mode: 'deterministic' | 'hybrid-workers-ai-free';
  model: string | null;
  summary: string;
  whatIssuesMean: string[];
  whyItMatters: string[];
  recommendedActions: string[];
  supportingEvidence: string[];
  notCheckedLimitations: string[];
  notice: string;
}

export interface GitHubStaticAnalysis {
  owner: string;
  repo: string;
  fullName: string;
  description: string;
  defaultBranch: string;
  visibility: string;
  archived: boolean;
  licenseSpdx: string | null;
  primaryLanguage: string | null;
  topics: string[];
  stars: number;
  forks: number;
  openIssues: number;
  pushedAt: string | null;
  createdAt: string | null;
  hasReadme: boolean;
  hasDocsDir: boolean;
  hasChangelog: boolean;
  hasContributing: boolean;
  hasSecurityPolicy: boolean;
  hasPrivacyPolicy: boolean;
  hasLicenseFile: boolean;
  hasTestsPresent: boolean;
  testsExecutionNotice: string;
  ciWorkflows: string[];
  rootEntries: string[];
  dependenciesSummary: {
    manifestFile: string | null;
    runtimeCount: number;
    devCount: number;
    unpinnedDeps: string[];
    suspiciousLifecycleScripts: string[];
  };
  latestRelease: {
    tagName: string;
    publishedAt: string;
    assetsCount: number;
  } | null;
  mcpSignals: {
    detected: boolean;
    indicators: string[];
  };
  staticRisks: string[];
  rateLimited: boolean;
}

export interface UniversalUrlIntelReport {
  schemaVersion: 'aivolution.url-intel/v1.7';
  reportId: string;
  analyzedAtUtc: string;
  analyzerVersion: string;
  target: {
    requestedUrl: string;
    normalizedUrl: string;
    finalUrl: string;
    detectedKind: UniversalUrlKind;
    kindConfidence: 'high' | 'medium';
    kindSignals: string[];
  };
  verdict: UniversalVerdict;
  verdictLabel: string;
  plainSummary: string;
  methodology: {
    scope: string;
    analysisType: 'HTTP_PASSIVE_ONLY' | 'GITHUB_PUBLIC_STATIC_ONLY' | 'PUBLIC_EVIDENCE_STATIC_ONLY';
    browserExecutionPerformed: boolean;
    remoteCodeExecuted: boolean;
    scoringFormula: string;
    scoreBreakdown: {
      applicableWeight: number;
      earnedWeight: number;
      deterministicScore: number;
      passCount: number;
      warnCount: number;
      failCount: number;
      notTestedCount: number;
    };
  };
  trustDimensions: {
    technicalAnalysis: string;
    cryptographicAuthenticity: string;
    qualitySignals: string;
    securityPosture: string;
    provenance: string;
  };
  httpMetrics: {
    available: boolean;
    statusCode: number;
    ttfbMs: number;
    totalMs: number;
    https: boolean;
    redirectCount: number;
    contentType: string;
    contentBytes: number;
    technologiesDetected: string[];
  } | null;
  githubAnalysis: GitHubStaticAnalysis | null;
  webVerifyReport: WebVerifyReport | null;
  checks: UrlIntelCheck[];
  risks: string[];
  recommendations: UrlIntelRecommendation[];
  limitations: string[];
  explanation: UrlIntelExplanation;
  integrity: {
    contentSha256: string;
    reportSha256: string;
    trustLevel: 'L3_CLOUD_PASSIVE_VERIFIED' | 'L2_PUBLIC_STATIC_METADATA';
  };
}

export interface AnalyzeUniversalUrlOptions {
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
  allowLocalTestOrigins?: string[];
  githubToken?: string;
}

async function sha256Hex(input: string): Promise<string> {
  const bytes = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

async function readBoundedResponseText(res: Response, maxBytes: number): Promise<{ text: string; bytes: number; truncated: boolean }> {
  if (!res.body) {
    const t = await res.text();
    const b = new TextEncoder().encode(t).length;
    return { text: t.slice(0, maxBytes), bytes: b, truncated: b > maxBytes };
  }
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let truncated = false;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      if (total + value.byteLength > maxBytes) {
        const rem = Math.max(0, maxBytes - total);
        if (rem > 0) chunks.push(value.subarray(0, rem));
        total += rem;
        truncated = true;
        await reader.cancel();
        break;
      }
      chunks.push(value);
      total += value.byteLength;
    }
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // ignore
    }
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    merged.set(c, offset);
    offset += c.byteLength;
  }
  return { text: new TextDecoder('utf-8', { fatal: false }).decode(merged), bytes: total, truncated };
}

export function parseGitHubRepoUrl(rawUrl: string): { owner: string; repo: string } | null {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.hostname.toLowerCase() !== 'github.com' && parsed.hostname.toLowerCase() !== 'www.github.com') {
      return null;
    }
    const parts = parsed.pathname.split('/').filter(Boolean);
    if (parts.length < 2) return null;
    const owner = parts[0]!;
    const repo = parts[1]!.replace(/\.git$/i, '');
    const reserved = new Set(['features', 'marketplace', 'explore', 'topics', 'trending', 'pricing', 'orgs', 'settings', 'notifications', 'login', 'signup', 'about', 'security']);
    if (reserved.has(owner.toLowerCase())) return null;
    if (!/^[A-Za-z0-9_.-]{1,100}$/.test(owner) || !/^[A-Za-z0-9_.-]{1,100}$/.test(repo)) return null;
    return { owner, repo };
  } catch {
    return null;
  }
}

export function classifyPublicUrl(rawUrl: string): {
  kind: UniversalUrlKind;
  confidence: 'high' | 'medium';
  signals: string[];
  githubRepo: { owner: string; repo: string } | null;
} {
  const gh = parseGitHubRepoUrl(rawUrl);
  if (gh) {
    const signals = [`GitHub repository path detected (${gh.owner}/${gh.repo})`];
    if (/mcp/i.test(gh.repo)) {
      signals.push('Repository name matches Model Context Protocol (MCP) pattern');
    }
    return { kind: 'github_repository', confidence: 'high', signals, githubRepo: gh };
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { kind: 'website', confidence: 'medium', signals: ['Fallback URL classification'], githubRepo: null };
  }

  const host = parsed.hostname.toLowerCase();
  const path = parsed.pathname.toLowerCase();

  if (
    path.endsWith('/server.json') ||
    path.endsWith('/mcp.json') ||
    path.includes('/.well-known/mcp') ||
    path.includes('/.well-known/agent-card.json')
  ) {
    return { kind: 'mcp_server', confidence: 'high', signals: [`MCP/Agent manifest path detected (${path})`], githubRepo: null };
  }

  if (/\.(json|xml|junit|trx|tap)$/i.test(path)) {
    return { kind: 'public_evidence', confidence: 'high', signals: [`Structured evidence file extension (${path.split('.').pop()})`], githubRepo: null };
  }

  if (
    host.startsWith('docs.') ||
    host.includes('readthedocs') ||
    host.includes('gitbook') ||
    path.startsWith('/docs') ||
    path.startsWith('/documentation') ||
    path.startsWith('/api-reference') ||
    path.startsWith('/reference')
  ) {
    return { kind: 'technical_docs', confidence: 'medium', signals: [`Documentation URL pattern (${host}${path})`], githubRepo: null };
  }

  return { kind: 'website', confidence: 'medium', signals: [`Public HTTP(S) web target (${host})`], githubRepo: null };
}

export function detectPassiveTechnologies(headers: Record<string, string>, htmlSample: string): string[] {
  const found = new Set<string>();
  const h = Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v.toLowerCase()]));
  const sample = htmlSample.slice(0, 65_536);

  if (h['cf-ray'] || h['server']?.includes('cloudflare')) found.add('Cloudflare Edge');
  if (h['x-vercel-id'] || h['server']?.includes('vercel')) found.add('Vercel');
  if (h['x-nf-request-id'] || h['server']?.includes('netlify')) found.add('Netlify');
  if (h['server']?.includes('github.com')) found.add('GitHub Pages');
  if (h['server']?.includes('nginx')) found.add('Nginx');
  if (h['server']?.includes('apache')) found.add('Apache');
  if (h['x-powered-by']?.includes('next.js') || /__NEXT_DATA__|\/_next\/static\//i.test(sample)) found.add('Next.js');
  if (/data-reactroot|react-dom|__REACT_DEVTOOLS/i.test(sample)) found.add('React');
  if (/__NUXT__|data-v-[0-9a-f]{6}/i.test(sample)) found.add('Vue / Nuxt');
  if (/astro-island|generator["']?\s+content=["']?Astro/i.test(sample)) found.add('Astro');
  if (/wp-content\/|wp-includes\//i.test(sample)) found.add('WordPress');
  if (/<link[^>]+rel=["']manifest["']/i.test(sample)) found.add('Web App Manifest (PWA)');
  if (/application\/ld\+json/i.test(sample)) found.add('JSON-LD Structured Data');

  return Array.from(found);
}

function buildDeterministicExplanation(params: {
  targetLabel: string;
  verdict: UniversalVerdict;
  checks: UrlIntelCheck[];
  recommendations: UrlIntelRecommendation[];
  limitations: string[];
}): UrlIntelExplanation {
  const failing = params.checks.filter((c) => c.status === 'FAIL');
  const warning = params.checks.filter((c) => c.status === 'WARN');
  const passing = params.checks.filter((c) => c.status === 'PASS');

  const summary =
    params.verdict === 'VERIFIED'
      ? `${params.targetLabel} passed ${passing.length} deterministic checks with zero critical failures inside the observed scope.`
      : params.verdict === 'PARTIALLY_VERIFIED'
        ? `${params.targetLabel} passed ${passing.length} checks, with ${warning.length} warning(s) and ${failing.length} failure(s) that limit full verification.`
        : params.verdict === 'FAILED'
          ? `${params.targetLabel} failed ${failing.length} critical deterministic check(s) requiring remediation before release.`
          : `${params.targetLabel} could not be fully verified within passive/public constraints (${params.verdict}).`;

  const whatIssuesMean =
    params.recommendations.length > 0
      ? params.recommendations.slice(0, 5).map((r) => `[${r.priority.toUpperCase()}] ${r.title}: ${r.whatItMeans}`)
      : ['No blocking issues were observed inside the static/passive checks executed.'];

  const whyItMatters =
    params.recommendations.length > 0
      ? params.recommendations.slice(0, 5).map((r) => `${r.title}: ${r.whyItMatters}`)
      : ['Maintaining reproducible evidence, security headers, and documented tests protects users and enables automated trust verification.'];

  const recommendedActions =
    params.recommendations.length > 0
      ? params.recommendations.slice(0, 5).map((r) => r.action)
      : ['For stronger assurance beyond passive checks, run local real-browser WebVerify or sign release artifacts with Ed25519 (AIP v0.2).'];

  const supportingEvidence = [
    ...failing.slice(0, 3).map((c) => `FAIL · ${c.title}: ${c.evidence}`),
    ...warning.slice(0, 3).map((c) => `WARN · ${c.title}: ${c.evidence}`),
    ...passing.slice(0, 3).map((c) => `PASS · ${c.title}: ${c.evidence}`)
  ];

  return {
    mode: 'deterministic',
    model: null,
    summary,
    whatIssuesMean,
    whyItMatters,
    recommendedActions,
    supportingEvidence,
    notCheckedLimitations: params.limitations,
    notice: 'Generated deterministically from verified check evidence. No LLM guesses or fabricated metrics.'
  };
}

function computeDeterministicScore(checks: UrlIntelCheck[]): {
  applicableWeight: number;
  earnedWeight: number;
  deterministicScore: number;
  passCount: number;
  warnCount: number;
  failCount: number;
  notTestedCount: number;
} {
  let applicableWeight = 0;
  let earnedWeight = 0;
  let passCount = 0;
  let warnCount = 0;
  let failCount = 0;
  let notTestedCount = 0;

  for (const c of checks) {
    if (c.status === 'NOT_TESTED' || c.status === 'INFO') {
      if (c.status === 'NOT_TESTED') notTestedCount++;
      continue;
    }
    applicableWeight += c.weight;
    if (c.status === 'PASS') {
      passCount++;
      earnedWeight += c.weight;
    } else if (c.status === 'WARN') {
      warnCount++;
      earnedWeight += c.weight * 0.5;
    } else if (c.status === 'FAIL') {
      failCount++;
    }
  }

  const deterministicScore = applicableWeight > 0 ? Math.round((earnedWeight / applicableWeight) * 100) : 0;
  return { applicableWeight, earnedWeight, deterministicScore, passCount, warnCount, failCount, notTestedCount };
}

async function analyzeGitHubRepository(
  owner: string,
  repo: string,
  requestedUrl: string,
  normalizedUrl: string,
  opts: AnalyzeUniversalUrlOptions
): Promise<UniversalUrlIntelReport> {
  const fetchImpl: typeof fetch = opts.fetchImpl ?? ((input, init) => globalThis.fetch(input, init));
  const timeoutMs = opts.timeoutMs ?? 9_000;
  const headers: Record<string, string> = {
    'User-Agent': 'AIVOLUTION-URL-Intel/1.7 (+https://aivolution.pages.dev/verify)',
    Accept: 'application/vnd.github+json',
    'X-GitHub-Api-Version': '2022-11-28'
  };
  if (opts.githubToken) {
    headers.Authorization = `Bearer ${opts.githubToken}`;
  }

  const safeJsonFetch = async <T>(apiUrl: string): Promise<{ ok: boolean; status: number; data: T | null; rateLimited: boolean }> => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetchImpl(apiUrl, { method: 'GET', headers, signal: controller.signal });
      const rlRemain = res.headers.get('x-ratelimit-remaining');
      const rateLimited = res.status === 403 && rlRemain === '0';
      if (!res.ok) {
        return { ok: false, status: res.status, data: null, rateLimited };
      }
      const { text } = await readBoundedResponseText(res, MAX_GITHUB_FILE_BYTES);
      return { ok: true, status: res.status, data: JSON.parse(text) as T, rateLimited: false };
    } catch {
      return { ok: false, status: 0, data: null, rateLimited: false };
    } finally {
      clearTimeout(timer);
    }
  };

  const base = `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`;
  const repoRes = await safeJsonFetch<{
    full_name?: string;
    description?: string | null;
    default_branch?: string;
    private?: boolean;
    archived?: boolean;
    license?: { spdx_id?: string } | null;
    language?: string | null;
    topics?: string[];
    stargazers_count?: number;
    forks_count?: number;
    open_issues_count?: number;
    pushed_at?: string | null;
    created_at?: string | null;
  }>(base);

  const analyzedAtUtc = new Date().toISOString();
  const reportId = `uri_${(await sha256Hex(`${normalizedUrl}:${analyzedAtUtc}`)).slice(0, 14)}`;

  if (!repoRes.ok || !repoRes.data) {
    const rateLimited = repoRes.rateLimited;
    const checks: UrlIntelCheck[] = [
      {
        id: 'gh-availability',
        category: 'availability',
        title: 'GitHub Public Repository Access',
        status: rateLimited ? 'NOT_TESTED' : 'FAIL',
        summary: rateLimited
          ? 'GitHub unauthenticated public API rate limit reached; degraded safely without fabricating data.'
          : `Public repository metadata returned HTTP ${repoRes.status || 'ERR'}.`,
        evidence: `GET ${base} -> HTTP ${repoRes.status || 'network_error'}`,
        weight: 25,
        method: 'GITHUB_PUBLIC_API'
      }
    ];
    const limitations = [
      rateLimited
        ? 'GitHub public unauthenticated REST API quota (60 req/hr/IP) was temporarily reached. Try again later or verify locally with the MIT CLI.'
        : 'Repository may be private, renamed, deleted, or temporarily unreachable. Private repositories are never accessed without explicit user credentials.',
      'Remote code is never executed during URL analysis.'
    ];
    const recs: UrlIntelRecommendation[] = [
      {
        priority: 'medium',
        title: rateLimited ? 'Retry after GitHub public API quota reset or run local CLI' : 'Confirm repository URL is public',
        whatItMeans: rateLimited
          ? 'Cloudflare shared edge IP temporarily exhausted GitHub unauthenticated API quota.'
          : 'The GitHub API did not return public metadata for this repository.',
        whyItMatters: 'AIVOLUTION refuses to fabricate repository scores when live public metadata cannot be retrieved.',
        action: rateLimited
          ? 'Wait a few minutes or run `npx @aivolution-verify/verify-cli` locally on your cloned repository.'
          : 'Check spelling (`https://github.com/owner/repo`) and verify the repository visibility is Public.',
        evidence: `HTTP ${repoRes.status || 'ERR'}`
      }
    ];
    const verdict: UniversalVerdict = rateLimited ? 'INCONCLUSIVE' : 'FAILED';
    const breakdown = computeDeterministicScore(checks);
    const explanation = buildDeterministicExplanation({
      targetLabel: `${owner}/${repo}`,
      verdict,
      checks,
      recommendations: recs,
      limitations
    });
    const contentSha256 = await sha256Hex(JSON.stringify({ owner, repo, status: repoRes.status }));
    const partial = {
      schemaVersion: 'aivolution.url-intel/v1.7' as const,
      reportId,
      analyzedAtUtc,
      analyzerVersion: URL_INTEL_ANALYZER_VERSION,
      target: {
        requestedUrl,
        normalizedUrl,
        finalUrl: normalizedUrl,
        detectedKind: 'github_repository' as const,
        kindConfidence: 'high' as const,
        kindSignals: [`GitHub repository (${owner}/${repo})`]
      },
      verdict,
      verdictLabel: rateLimited ? 'INCONCLUSIVE (Rate Limited)' : 'FAILED (Unreachable)',
      plainSummary: explanation.summary,
      methodology: {
        scope: 'Public GitHub REST API static metadata inspection (zero remote code execution)',
        analysisType: 'GITHUB_PUBLIC_STATIC_ONLY' as const,
        browserExecutionPerformed: false,
        remoteCodeExecuted: false,
        scoringFormula: 'Weighted sum of applicable deterministic checks (PASS=100%, WARN=50%, FAIL=0%; NOT_TESTED/INFO excluded).',
        scoreBreakdown: breakdown
      },
      trustDimensions: {
        technicalAnalysis: rateLimited ? 'Deferred (GitHub API rate limit)' : 'Repository unreachable via public API',
        cryptographicAuthenticity: 'Not verified — repository URL alone does not prove cryptographic authorship',
        qualitySignals: 'Unavailable',
        securityPosture: 'Not evaluated',
        provenance: 'Unconfirmed'
      },
      httpMetrics: null,
      githubAnalysis: null,
      webVerifyReport: null,
      checks,
      risks: [rateLimited ? 'Temporary GitHub API rate limit prevented full metadata verification.' : 'Repository could not be resolved publicly.'],
      recommendations: recs,
      limitations,
      explanation
    };
    const reportSha256 = await sha256Hex(JSON.stringify(partial));
    return {
      ...partial,
      integrity: { contentSha256, reportSha256, trustLevel: 'L2_PUBLIC_STATIC_METADATA' }
    };
  }

  const [contentsRes, workflowsRes, releasesRes, pkgRes] = await Promise.all([
    safeJsonFetch<Array<{ name: string; type: string; path: string }>>(`${base}/contents`),
    safeJsonFetch<Array<{ name: string; type: string }>>(`${base}/contents/.github/workflows`),
    safeJsonFetch<Array<{ tag_name?: string; published_at?: string; assets?: unknown[] }>>(`${base}/releases?per_page=5`),
    safeJsonFetch<{ content?: string; encoding?: string }>(`${base}/contents/package.json`)
  ]);

  const rootItems = Array.isArray(contentsRes.data) ? contentsRes.data : [];
  const rootNames = rootItems.map((i) => i.name);
  const rootLower = new Set(rootNames.map((n) => n.toLowerCase()));

  const hasReadme = rootNames.some((n) => /^readme(\.[a-z0-9]+)?$/i.test(n));
  const hasLicenseFile = rootNames.some((n) => /^licen[cs]e(\.[a-z0-9]+)?$/i.test(n));
  const hasSecurityPolicy = rootNames.some((n) => /^security(\.[a-z0-9]+)?$/i.test(n));
  const hasPrivacyPolicy = rootNames.some((n) => /^privacy(\.[a-z0-9]+)?$/i.test(n));
  const hasChangelog = rootNames.some((n) => /^changelog(\.[a-z0-9]+)?$/i.test(n));
  const hasContributing = rootNames.some((n) => /^contributing(\.[a-z0-9]+)?$/i.test(n));
  const hasDocsDir = rootLower.has('docs') || rootLower.has('doc');
  const ciWorkflows = Array.isArray(workflowsRes.data)
    ? workflowsRes.data.filter((w) => /\.ya?ml$/i.test(w.name)).map((w) => cleanText(w.name, 80))
    : [];

  let manifestFile: string | null = null;
  let runtimeCount = 0;
  let devCount = 0;
  const unpinnedDeps: string[] = [];
  const suspiciousLifecycleScripts: string[] = [];
  let hasPkgTestScript = false;
  const mcpIndicators: string[] = [];

  if (pkgRes.ok && pkgRes.data?.content && pkgRes.data.encoding === 'base64') {
    try {
      const decoded = atob(pkgRes.data.content.replace(/\s+/g, ''));
      const pkg = JSON.parse(decoded) as {
        name?: string;
        description?: string;
        scripts?: Record<string, string>;
        dependencies?: Record<string, string>;
        devDependencies?: Record<string, string>;
        keywords?: string[];
      };
      manifestFile = 'package.json';
      const deps = pkg.dependencies ?? {};
      const devDeps = pkg.devDependencies ?? {};
      runtimeCount = Object.keys(deps).length;
      devCount = Object.keys(devDeps).length;

      for (const [depName, ver] of [...Object.entries(deps), ...Object.entries(devDeps)]) {
        if (ver === '*' || ver === 'latest' || /^https?:\/\//i.test(ver)) {
          unpinnedDeps.push(`${depName}@${ver}`);
        }
        if (/modelcontextprotocol|mcp/i.test(depName)) {
          mcpIndicators.push(`MCP dependency: ${depName}`);
        }
      }
      const scripts = pkg.scripts ?? {};
      if (typeof scripts.test === 'string' && !/no test specified/i.test(scripts.test)) {
        hasPkgTestScript = true;
      }
      if (Object.keys(scripts).some((k) => /mcp/i.test(k))) {
        mcpIndicators.push('MCP script entrypoint in package.json');
      }
      for (const hook of ['preinstall', 'install', 'postinstall', 'prepare']) {
        const cmd = scripts[hook];
        if (typeof cmd === 'string' && /(curl\s|wget\s|powershell|bash\s+-c|sh\s+-c|eval\(|base64\s+-d)/i.test(cmd)) {
          suspiciousLifecycleScripts.push(`${hook}: ${cleanText(cmd, 80)}`);
        }
      }
    } catch {
      // malformed package.json noted implicitly
    }
  } else if (rootLower.has('pyproject.toml')) {
    manifestFile = 'pyproject.toml';
  } else if (rootLower.has('cargo.toml')) {
    manifestFile = 'Cargo.toml';
  } else if (rootLower.has('go.mod')) {
    manifestFile = 'go.mod';
  }

  if (rootLower.has('server.json') || rootLower.has('mcp.json')) {
    mcpIndicators.push('Root MCP manifest file (server.json / mcp.json)');
  }
  if (/mcp/i.test(repo) || (repoRes.data.topics ?? []).some((t) => /mcp|model-context-protocol/i.test(t))) {
    mcpIndicators.push('Repository metadata/topics identify an MCP server');
  }
  if (rootLower.has('packages') && /aivolution-verify/i.test(repo)) {
    mcpIndicators.push('Monorepo workspace contains verify-mcp package');
  }

  const hasTestsPresent =
    hasPkgTestScript ||
    rootLower.has('test') ||
    rootLower.has('tests') ||
    rootLower.has('__tests__') ||
    rootLower.has('spec');

  const latestRelRaw = Array.isArray(releasesRes.data) && releasesRes.data.length > 0 ? releasesRes.data[0] : null;
  const latestRelease = latestRelRaw?.tag_name
    ? {
        tagName: cleanText(latestRelRaw.tag_name, 64),
        publishedAt: latestRelRaw.published_at ?? '',
        assetsCount: Array.isArray(latestRelRaw.assets) ? latestRelRaw.assets.length : 0
      }
    : null;

  const licenseSpdx = repoRes.data.license?.spdx_id && repoRes.data.license.spdx_id !== 'NOASSERTION'
    ? repoRes.data.license.spdx_id
    : null;

  const staticRisks: string[] = [];
  if (!licenseSpdx && !hasLicenseFile) staticRisks.push('No recognizable open-source license declared.');
  if (!hasSecurityPolicy) staticRisks.push('Missing SECURITY.md vulnerability disclosure policy.');
  if (!hasTestsPresent) staticRisks.push('No test directory or test script detected in root metadata.');
  if (ciWorkflows.length === 0) staticRisks.push('No GitHub Actions CI/CD workflows detected in .github/workflows.');
  if (suspiciousLifecycleScripts.length > 0) staticRisks.push(`Suspicious install lifecycle script(s): ${suspiciousLifecycleScripts.join('; ')}`);
  if (unpinnedDeps.length > 0) staticRisks.push(`Unpinned/mutable dependencies detected: ${unpinnedDeps.slice(0, 5).join(', ')}`);
  if (repoRes.data.archived) staticRisks.push('Repository is archived (read-only / unmaintained).');

  const githubAnalysis: GitHubStaticAnalysis = {
    owner,
    repo,
    fullName: repoRes.data.full_name ?? `${owner}/${repo}`,
    description: cleanText(repoRes.data.description ?? '', 280),
    defaultBranch: repoRes.data.default_branch ?? 'main',
    visibility: repoRes.data.private ? 'private' : 'public',
    archived: Boolean(repoRes.data.archived),
    licenseSpdx,
    primaryLanguage: repoRes.data.language ?? null,
    topics: (repoRes.data.topics ?? []).slice(0, 12).map((t) => cleanText(t, 40)),
    stars: repoRes.data.stargazers_count ?? 0,
    forks: repoRes.data.forks_count ?? 0,
    openIssues: repoRes.data.open_issues_count ?? 0,
    pushedAt: repoRes.data.pushed_at ?? null,
    createdAt: repoRes.data.created_at ?? null,
    hasReadme,
    hasDocsDir,
    hasChangelog,
    hasContributing,
    hasSecurityPolicy,
    hasPrivacyPolicy,
    hasLicenseFile,
    hasTestsPresent,
    testsExecutionNotice:
      'Presence of test files/scripts is verified statically ONLY. AIVOLUTION does NOT execute untrusted remote repository code without an isolated sandbox.',
    ciWorkflows,
    rootEntries: rootNames.slice(0, 40),
    dependenciesSummary: {
      manifestFile,
      runtimeCount,
      devCount,
      unpinnedDeps: unpinnedDeps.slice(0, 10),
      suspiciousLifecycleScripts
    },
    latestRelease,
    mcpSignals: {
      detected: mcpIndicators.length > 0,
      indicators: mcpIndicators
    },
    staticRisks,
    rateLimited: false
  };

  const checks: UrlIntelCheck[] = [
    {
      id: 'gh-identity',
      category: 'repository',
      title: 'Public Repository Identity & Activity',
      status: repoRes.data.archived ? 'WARN' : 'PASS',
      summary: `${githubAnalysis.fullName} (branch ${githubAnalysis.defaultBranch}, last push ${githubAnalysis.pushedAt ?? 'unknown'}).`,
      evidence: `stars=${githubAnalysis.stars}, forks=${githubAnalysis.forks}, archived=${githubAnalysis.archived}`,
      weight: 15,
      method: 'GITHUB_PUBLIC_API'
    },
    {
      id: 'gh-license',
      category: 'repository',
      title: 'Open-Source License',
      status: licenseSpdx || hasLicenseFile ? 'PASS' : 'FAIL',
      summary: licenseSpdx ? `License declared: ${licenseSpdx}.` : hasLicenseFile ? 'LICENSE file present.' : 'No license found.',
      evidence: `spdx=${licenseSpdx ?? 'none'}, licenseFile=${hasLicenseFile}`,
      weight: 15,
      method: 'GITHUB_PUBLIC_API'
    },
    {
      id: 'gh-docs',
      category: 'metadata_seo',
      title: 'Documentation (README & Docs)',
      status: hasReadme ? 'PASS' : 'FAIL',
      summary: hasReadme ? `README present${hasDocsDir ? ' + docs/ directory' : ''}.` : 'Missing root README.',
      evidence: `readme=${hasReadme}, docsDir=${hasDocsDir}, changelog=${hasChangelog}`,
      weight: 15,
      method: 'GITHUB_PUBLIC_API'
    },
    {
      id: 'gh-security-policy',
      category: 'security',
      title: 'Security Disclosure Policy (SECURITY.md)',
      status: hasSecurityPolicy ? 'PASS' : 'WARN',
      summary: hasSecurityPolicy ? 'SECURITY.md vulnerability disclosure policy found.' : 'SECURITY.md not found at repository root.',
      evidence: `securityMd=${hasSecurityPolicy}, privacyMd=${hasPrivacyPolicy}`,
      weight: 15,
      method: 'GITHUB_PUBLIC_API'
    },
    {
      id: 'gh-tests-presence',
      category: 'repository',
      title: 'Automated Test Presence (Static Check Only)',
      status: hasTestsPresent ? 'PASS' : 'WARN',
      summary: hasTestsPresent
        ? 'Test files or npm test script detected statically (not executed remotely).'
        : 'No test directory or test script detected at root.',
      evidence: `hasPkgTestScript=${hasPkgTestScript}, rootEntries=${rootNames.filter((n) => /test|spec/i.test(n)).join(',') || 'none'}`,
      weight: 15,
      method: 'STATIC_ANALYSIS'
    },
    {
      id: 'gh-ci',
      category: 'repository',
      title: 'CI/CD Automation (.github/workflows)',
      status: ciWorkflows.length > 0 ? 'PASS' : 'WARN',
      summary: ciWorkflows.length > 0 ? `${ciWorkflows.length} GitHub Actions workflow(s) detected.` : 'No GitHub Actions workflows found in .github/workflows.',
      evidence: ciWorkflows.length > 0 ? ciWorkflows.join(', ') : 'none',
      weight: 10,
      method: 'GITHUB_PUBLIC_API'
    },
    {
      id: 'gh-deps-static',
      category: 'security',
      title: 'Dependency & Install Script Static Hygiene',
      status: suspiciousLifecycleScripts.length > 0 ? 'FAIL' : unpinnedDeps.length > 0 ? 'WARN' : 'PASS',
      summary:
        suspiciousLifecycleScripts.length > 0
          ? 'Potentially dangerous install lifecycle scripts detected in package.json.'
          : unpinnedDeps.length > 0
            ? `${unpinnedDeps.length} unpinned dependency range(s) found.`
            : manifestFile
              ? `${manifestFile} parsed cleanly (${runtimeCount} runtime, ${devCount} dev deps, zero suspicious install hooks).`
              : 'No Node/Python/Rust/Go manifest inspected at root.',
      evidence: `manifest=${manifestFile ?? 'none'}, runtime=${runtimeCount}, dev=${devCount}, suspiciousScripts=${suspiciousLifecycleScripts.length}`,
      weight: 15,
      method: 'STATIC_ANALYSIS'
    },
    {
      id: 'gh-remote-execution',
      category: 'integrity',
      title: 'Isolated Test Execution & Artifact Signing',
      status: 'NOT_TESTED',
      summary: 'Remote execution is intentionally disabled for untrusted repositories. Run AIVOLUTION CLI locally to generate signed Ed25519 AIP v0.2 proofs.',
      evidence: 'remoteCodeExecuted=false',
      weight: 0,
      method: 'NOT_EXECUTED'
    }
  ];

  const recommendations: UrlIntelRecommendation[] = [];
  if (suspiciousLifecycleScripts.length > 0) {
    recommendations.push({
      priority: 'critical',
      title: 'Audit install lifecycle scripts in package.json',
      whatItMeans: 'One or more install hooks invoke shell or network download commands automatically during `npm install`.',
      whyItMatters: 'Supply-chain attacks frequently abuse `preinstall`/`postinstall` hooks to run untrusted code on developer machines.',
      action: 'Remove remote download commands from lifecycle scripts and verify builds deterministically in CI.',
      evidence: suspiciousLifecycleScripts.join('; ')
    });
  }
  if (!licenseSpdx && !hasLicenseFile) {
    recommendations.push({
      priority: 'high',
      title: 'Add an explicit Open-Source LICENSE file',
      whatItMeans: 'No SPDX license was detected for this public repository.',
      whyItMatters: 'Without an explicit license, external developers and enterprises cannot legally adopt or audit the code.',
      action: 'Add a standard `LICENSE` file (for example MIT or Apache-2.0) at the repository root.',
      evidence: 'spdx=none'
    });
  }
  if (!hasSecurityPolicy) {
    recommendations.push({
      priority: 'medium',
      title: 'Publish a SECURITY.md disclosure policy',
      whatItMeans: 'Security researchers have no documented private channel to report vulnerabilities.',
      whyItMatters: 'A clear disclosure policy is a baseline trust requirement for open-source and MCP ecosystems.',
      action: 'Create a root `SECURITY.md` with private reporting instructions and supported versions.',
      evidence: 'securityMd=false'
    });
  }
  if (!hasTestsPresent) {
    recommendations.push({
      priority: 'medium',
      title: 'Add deterministic automated tests',
      whatItMeans: 'No root test directory or `test` script was detected.',
      whyItMatters: 'Reproducible tests are essential to verify regressions and earn higher trust classifications.',
      action: 'Add unit tests wired to `npm test` (or your ecosystem runner) and run them in CI.',
      evidence: 'hasTestsPresent=false'
    });
  }
  if (ciWorkflows.length === 0) {
    recommendations.push({
      priority: 'low',
      title: 'Add GitHub Actions CI verification workflow',
      whatItMeans: 'No workflows were found under `.github/workflows/`.',
      whyItMatters: 'Automated CI checks prove that builds and tests run cleanly on every pull request.',
      action: 'Add a minimal `.github/workflows/ci.yml` running build, tests, and secret scanning.',
      evidence: 'ciWorkflows=0'
    });
  }

  const breakdown = computeDeterministicScore(checks);
  const verdict: UniversalVerdict =
    breakdown.failCount > 0
      ? 'FAILED'
      : 'PARTIALLY_VERIFIED'; // Static GitHub inspection alone never claims full execution/cryptographic VERIFIED

  const limitations = [
    'Static metadata inspection via public GitHub REST API only — repository tests were NOT executed remotely.',
    'A public GitHub URL alone does not prove cryptographic release provenance or absence of runtime vulnerabilities.',
    'To upgrade from static inspection to cryptographic proof, sign local test/build results with `aiv verify` (AIP v0.2 Ed25519).'
  ];

  const explanation = buildDeterministicExplanation({
    targetLabel: githubAnalysis.fullName,
    verdict,
    checks,
    recommendations,
    limitations
  });

  const detectedKind: UniversalUrlKind = githubAnalysis.mcpSignals.detected ? 'mcp_server' : 'github_repository';
  const kindSignals = [
    `GitHub repository (${githubAnalysis.fullName})`,
    ...githubAnalysis.mcpSignals.indicators
  ];

  const contentSha256 = await sha256Hex(JSON.stringify(githubAnalysis));
  const partial = {
    schemaVersion: 'aivolution.url-intel/v1.7' as const,
    reportId,
    analyzedAtUtc,
    analyzerVersion: URL_INTEL_ANALYZER_VERSION,
    target: {
      requestedUrl,
      normalizedUrl,
      finalUrl: `https://github.com/${githubAnalysis.fullName}`,
      detectedKind,
      kindConfidence: 'high' as const,
      kindSignals
    },
    verdict,
    verdictLabel: verdict === 'FAILED' ? 'FAILED (Critical Static Finding)' : 'PARTIALLY VERIFIED (Static Metadata Only)',
    plainSummary: explanation.summary,
    methodology: {
      scope: 'Public GitHub REST API static inspection (repository metadata, root structure, license, docs, workflows, releases, package.json static hygiene).',
      analysisType: 'GITHUB_PUBLIC_STATIC_ONLY' as const,
      browserExecutionPerformed: false,
      remoteCodeExecuted: false,
      scoringFormula: 'Weighted sum of applicable deterministic checks (PASS=100%, WARN=50%, FAIL=0%; NOT_TESTED excluded). Static GitHub checks cap verdict at PARTIALLY_VERIFIED.',
      scoreBreakdown: breakdown
    },
    trustDimensions: {
      technicalAnalysis: `Static repository inspection completed (${breakdown.passCount} pass, ${breakdown.warnCount} warn, ${breakdown.failCount} fail).`,
      cryptographicAuthenticity: 'Not verified — no signed AIP v0.2 or Sigstore bundle verified from URL alone.',
      qualitySignals: `Tests present statically: ${hasTestsPresent ? 'Yes (not executed)' : 'No'}; CI workflows: ${ciWorkflows.length}.`,
      securityPosture: `SECURITY.md: ${hasSecurityPolicy ? 'Yes' : 'No'}; suspicious install scripts: ${suspiciousLifecycleScripts.length}.`,
      provenance: `Public GitHub owner: ${owner} · default branch: ${githubAnalysis.defaultBranch}${latestRelease ? ` · latest release: ${latestRelease.tagName}` : ''}.`
    },
    httpMetrics: null,
    githubAnalysis,
    webVerifyReport: null,
    checks,
    risks: staticRisks,
    recommendations,
    limitations,
    explanation
  };

  const reportSha256 = await sha256Hex(JSON.stringify(partial));
  return {
    ...partial,
    integrity: {
      contentSha256,
      reportSha256,
      trustLevel: 'L2_PUBLIC_STATIC_METADATA'
    }
  };
}

export async function analyzeUniversalUrl(
  rawUrl: string,
  opts: AnalyzeUniversalUrlOptions = {}
): Promise<UniversalUrlIntelReport> {
  const urlCheck = validateScanUrl(rawUrl, { allowLocalTestOrigins: opts.allowLocalTestOrigins });
  if (!urlCheck.ok || !urlCheck.normalizedUrl) {
    throw new Error(`SSRF_GUARD_BLOCKED: ${urlCheck.reason ?? 'Invalid or non-public URL'}`);
  }
  const normalizedUrl = urlCheck.normalizedUrl;
  const classified = classifyPublicUrl(normalizedUrl);

  if (classified.githubRepo) {
    return analyzeGitHubRepository(
      classified.githubRepo.owner,
      classified.githubRepo.repo,
      rawUrl,
      normalizedUrl,
      opts
    );
  }

  // Safe HTTP passive analysis via WebVerify Cloud Scanner (SSRF, redirect, timeout, 512KB caps enforced)
  const fetchImpl: typeof fetch = opts.fetchImpl ?? ((input, init) => globalThis.fetch(input, init));
  const t0 = Date.now();
  const webReport = await runCloudPassiveWebVerify(normalizedUrl, {
    scope: 'full-passive',
    includePsi: false,
    timeoutMs: opts.timeoutMs ?? 9_000,
    maxRedirects: 5,
    allowLocalTestOrigins: opts.allowLocalTestOrigins,
    fetchImpl
  });
  const totalMs = Date.now() - t0;

  // Lightweight header & body signature check already reflected in webReport; fetch headers snapshot safely for tech detection
  let rawHeaders: Record<string, string> = {};
  let rawSample = '';
  let contentType = 'text/html';
  let contentSha256 = webReport.integrity.reportSha256;
  try {
    const safeFinal = assertSafeScanUrl(webReport.finalUrl, { allowLocalTestOrigins: opts.allowLocalTestOrigins });
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), Math.min(4_000, opts.timeoutMs ?? 6_000));
    try {
      const r = await fetchImpl(safeFinal.normalizedUrl, {
        method: 'GET',
        redirect: 'manual',
        signal: controller.signal,
        headers: { 'User-Agent': 'AIVOLUTION-URL-Intel/1.7 (+https://aivolution.pages.dev/verify)' }
      });
      r.headers.forEach((v, k) => {
        rawHeaders[k.toLowerCase()] = v;
      });
      contentType = r.headers.get('content-type') ?? 'application/octet-stream';
      const bounded = await readBoundedResponseText(r, Math.min(128 * 1024, MAX_FETCH_BYTES));
      rawSample = bounded.text;
      contentSha256 = await sha256Hex(bounded.text);
    } finally {
      clearTimeout(timer);
    }
  } catch {
    // non-fatal; webReport already captured primary HTTP evidence
  }

  const technologiesDetected = detectPassiveTechnologies(rawHeaders, rawSample);
  let detectedKind: UniversalUrlKind = classified.kind;
  const kindSignals = [...classified.signals];

  if (contentType.includes('application/json') || contentType.includes('xml')) {
    if (/"aivolution\.aip\/v0\.[12]"/i.test(rawSample) || /<testsuites|<test-run/i.test(rawSample)) {
      detectedKind = 'public_evidence';
      kindSignals.push(`Structured evidence payload detected (${contentType})`);
    } else if (/"tools"\s*:\s*\[/i.test(rawSample) && /"inputSchema"/i.test(rawSample)) {
      detectedKind = 'mcp_server';
      kindSignals.push('JSON payload declares MCP tool definitions');
    }
  } else if (
    detectedKind === 'website' &&
    technologiesDetected.some((t) => ['Next.js', 'React', 'Vue / Nuxt', 'Web App Manifest (PWA)'].includes(t))
  ) {
    detectedKind = 'web_application';
    kindSignals.push(`Interactive web application technologies detected (${technologiesDetected.join(', ')})`);
  }

  const secHeaders = [
    { key: 'content-security-policy', label: 'Content-Security-Policy (CSP)' },
    { key: 'strict-transport-security', label: 'Strict-Transport-Security (HSTS)' },
    { key: 'x-content-type-options', label: 'X-Content-Type-Options' },
    { key: 'referrer-policy', label: 'Referrer-Policy' }
  ];
  const presentSecHeaders = secHeaders.filter((h) => Boolean(rawHeaders[h.key])).map((h) => h.label);
  const missingSecHeaders = secHeaders.filter((h) => !rawHeaders[h.key]).map((h) => h.label);

  const catScore = (cat: string): number => {
    const found = webReport.summary.categoryScores.find((c) => c.category === cat);
    return found?.score ?? 0;
  };
  const seoScore = catScore('seo');
  const a11yScore = catScore('accessibility');
  const secScore = catScore('security');
  const availScore = catScore('availability');

  const actionableFindings = webReport.findings.filter((f) => f.status === 'FAIL' || f.status === 'WARNING');
  const criticalOrHigh = actionableFindings.filter((f) => f.severity === 'CRITICAL' || f.severity === 'HIGH');
  const mediumOrLow = actionableFindings.filter((f) => f.severity === 'MEDIUM' || f.severity === 'LOW');

  const checks: UrlIntelCheck[] = [
    {
      id: 'web-availability',
      category: 'availability',
      title: 'HTTP Availability & Response Latency',
      status: webReport.httpMetrics.finalStatusCode >= 200 && webReport.httpMetrics.finalStatusCode < 400 ? 'PASS' : 'FAIL',
      summary: `HTTP ${webReport.httpMetrics.finalStatusCode} in ${webReport.httpMetrics.ttfbMs} ms TTFB (${Math.max(0, webReport.httpMetrics.redirectChain.length - 1)} redirects).`,
      evidence: `status=${webReport.httpMetrics.finalStatusCode}, ttfbMs=${webReport.httpMetrics.ttfbMs}, bytes=${webReport.httpMetrics.htmlBytes}`,
      weight: 20,
      method: 'HTTP_PASSIVE'
    },
    {
      id: 'web-https',
      category: 'security',
      title: 'HTTPS Transport Encryption',
      status: webReport.httpMetrics.httpsEnforced ? 'PASS' : 'FAIL',
      summary: webReport.httpMetrics.httpsEnforced ? 'Served over HTTPS.' : 'Target served over unencrypted HTTP.',
      evidence: `finalUrl=${webReport.finalUrl}`,
      weight: 15,
      method: 'HTTP_PASSIVE'
    },
    {
      id: 'web-security-headers',
      category: 'security',
      title: 'HTTP Security Headers',
      status: missingSecHeaders.length === 0 ? 'PASS' : presentSecHeaders.length >= 2 ? 'WARN' : 'FAIL',
      summary:
        missingSecHeaders.length === 0
          ? 'Core security headers present (CSP, HSTS, X-Content-Type-Options, Referrer-Policy).'
          : `Present: ${presentSecHeaders.length}/4. Missing: ${missingSecHeaders.join(', ')}.`,
      evidence: `present=[${presentSecHeaders.join(', ')}], missing=[${missingSecHeaders.join(', ')}]`,
      weight: 20,
      method: 'HTTP_PASSIVE'
    },
    {
      id: 'web-seo-meta',
      category: 'metadata_seo',
      title: 'Metadata & Technical SEO',
      status: seoScore >= 85 ? 'PASS' : seoScore >= 65 ? 'WARN' : 'FAIL',
      summary: `Passive SEO score ${seoScore}/100 (title, description, canonical, lang, viewport).`,
      evidence: `seoScore=${seoScore}`,
      weight: 15,
      method: 'HTTP_PASSIVE'
    },
    {
      id: 'web-a11y',
      category: 'accessibility',
      title: 'Observable Static Accessibility',
      status: a11yScore >= 85 ? 'PASS' : a11yScore >= 65 ? 'WARN' : 'FAIL',
      summary: `Passive accessibility score ${a11yScore}/100 (headings, alt attributes, labels, landmarks).`,
      evidence: `a11yScore=${a11yScore}`,
      weight: 15,
      method: 'HTTP_PASSIVE'
    },
    {
      id: 'web-content-integrity',
      category: 'integrity',
      title: 'Retrieved Content Integrity (SHA-256) & Secret/Injection Scan',
      status: criticalOrHigh.some((f) => /secret|injection/i.test(f.category + f.id + f.title)) ? 'FAIL' : 'PASS',
      summary: `SHA-256 digest recorded (${contentSha256.slice(0, 16)}…). Passive secret & prompt-injection checks executed.`,
      evidence: `contentSha256=${contentSha256}`,
      weight: 15,
      method: 'HTTP_PASSIVE'
    },
    {
      id: 'web-browser-runtime',
      category: 'accessibility',
      title: 'Full Browser Runtime / Lighthouse / Visual Layout',
      status: 'NOT_TESTED',
      summary: 'HTTP passive check only. Full Chromium JS execution, interactive forms, and visual layout require local `aiv webverify <url> --mode chromium`.',
      evidence: 'browserExecutionPerformed=false',
      weight: 0,
      method: 'NOT_EXECUTED'
    }
  ];

  const recommendations: UrlIntelRecommendation[] = [];
  for (const f of [...criticalOrHigh, ...mediumOrLow].slice(0, 6)) {
    recommendations.push({
      priority: f.severity === 'CRITICAL' ? 'critical' : f.severity === 'HIGH' ? 'high' : f.severity === 'MEDIUM' ? 'medium' : 'low',
      title: cleanText(f.title, 120),
      whatItMeans: cleanText(f.evidence || f.title, 220),
      whyItMatters: `Category '${f.category}' directly impacts user trust, security posture, or discoverability.`,
      action: cleanText(f.recommendation, 220),
      evidence: cleanText(f.evidence ?? f.id, 180)
    });
  }
  if (missingSecHeaders.length > 0 && !recommendations.some((r) => /header|csp|hsts/i.test(r.title))) {
    recommendations.push({
      priority: 'medium',
      title: `Add missing HTTP security header(s): ${missingSecHeaders.join(', ')}`,
      whatItMeans: `The server response omitted ${missingSecHeaders.length} standard browser defense header(s).`,
      whyItMatters: 'Security headers mitigate XSS, clickjacking, MIME sniffing, and downgrade attacks.',
      action: `Configure ${missingSecHeaders.join(', ')} at your CDN or web server edge.`,
      evidence: `missing=[${missingSecHeaders.join(', ')}]`
    });
  }

  const breakdown = computeDeterministicScore(checks);
  // Honest rule: HTTP passive URL scan without cryptographic proof or full browser execution caps at PARTIALLY_VERIFIED unless failed
  const verdict: UniversalVerdict =
    breakdown.failCount > 0 || webReport.summary.overallStatus === 'FAIL'
      ? 'FAILED'
      : 'PARTIALLY_VERIFIED';

  const limitations = [
    'This cloud check performs HTTP passive inspection ONLY — full browser rendering, client-side JS errors, visual contrast, and real-user Core Web Vitals (CrUX/Lighthouse) were NOT executed.',
    'A URL scan checks live HTTP/HTML signals and NEVER proves cryptographic software authorship or backend server security.',
    'Run `npx aiv webverify <url> --mode chromium` locally for 4-viewport real browser evidence and Ed25519 signing.'
  ];

  const explanation = buildDeterministicExplanation({
    targetLabel: webReport.finalUrl,
    verdict,
    checks,
    recommendations,
    limitations
  });

  const analyzedAtUtc = new Date().toISOString();
  const reportId = `uri_${(await sha256Hex(`${webReport.finalUrl}:${analyzedAtUtc}`)).slice(0, 14)}`;

  const partial = {
    schemaVersion: 'aivolution.url-intel/v1.7' as const,
    reportId,
    analyzedAtUtc,
    analyzerVersion: URL_INTEL_ANALYZER_VERSION,
    target: {
      requestedUrl: rawUrl,
      normalizedUrl,
      finalUrl: webReport.finalUrl,
      detectedKind,
      kindConfidence: classified.confidence,
      kindSignals
    },
    verdict,
    verdictLabel: verdict === 'FAILED' ? 'FAILED (Issues Requiring Attention)' : 'PARTIALLY VERIFIED (HTTP Passive Scope)',
    plainSummary: explanation.summary,
    methodology: {
      scope: 'SSRF-hardened HTTP passive inspection (availability, latency, HTTPS, security headers, metadata, SEO, passive accessibility, passive tech detection, content SHA-256).',
      analysisType: detectedKind === 'public_evidence' ? ('PUBLIC_EVIDENCE_STATIC_ONLY' as const) : ('HTTP_PASSIVE_ONLY' as const),
      browserExecutionPerformed: false,
      remoteCodeExecuted: false,
      scoringFormula: 'Weighted sum of applicable deterministic checks (PASS=100%, WARN=50%, FAIL=0%; NOT_TESTED excluded). HTTP passive checks cap verdict at PARTIALLY_VERIFIED.',
      scoreBreakdown: breakdown
    },
    trustDimensions: {
      technicalAnalysis: `HTTP passive scan completed (${breakdown.passCount} pass, ${breakdown.warnCount} warn, ${breakdown.failCount} fail; WebVerify passive score ${webReport.summary.overallScore ?? breakdown.deterministicScore}/100).`,
      cryptographicAuthenticity: 'Not verified — HTTP response alone does not provide an Ed25519/DSSE creator signature.',
      qualitySignals: `SEO ${seoScore}/100 · Accessibility ${a11yScore}/100 · Availability ${availScore}/100.`,
      securityPosture: `HTTPS=${webReport.httpMetrics.httpsEnforced}, Security headers=${presentSecHeaders.length}/4, Passive security score=${secScore}/100.`,
      provenance: `Observed origin: ${new URL(webReport.finalUrl).origin} · Content SHA-256: ${contentSha256.slice(0, 16)}…`
    },
    httpMetrics: {
      available: webReport.httpMetrics.finalStatusCode >= 200 && webReport.httpMetrics.finalStatusCode < 400,
      statusCode: webReport.httpMetrics.finalStatusCode,
      ttfbMs: webReport.httpMetrics.ttfbMs,
      totalMs,
      https: webReport.httpMetrics.httpsEnforced,
      redirectCount: Math.max(0, webReport.httpMetrics.redirectChain.length - 1),
      contentType,
      contentBytes: webReport.httpMetrics.htmlBytes,
      technologiesDetected
    },
    githubAnalysis: null,
    webVerifyReport: webReport,
    checks,
    risks: [
      ...criticalOrHigh.map((f) => `[${f.severity}] ${cleanText(f.title, 140)}`),
      ...(missingSecHeaders.length > 0 ? [`Missing HTTP security headers: ${missingSecHeaders.join(', ')}`] : [])
    ],
    recommendations,
    limitations,
    explanation
  };

  const reportSha256 = await sha256Hex(JSON.stringify(partial));
  return {
    ...partial,
    integrity: {
      contentSha256,
      reportSha256,
      trustLevel: 'L3_CLOUD_PASSIVE_VERIFIED'
    }
  };
}

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function exportUrlIntelMarkdown(report: UniversalUrlIntelReport, signatureHex?: string | null): string {
  const lines: string[] = [
    `# AIVOLUTION Verification Report — ${report.target.finalUrl}`,
    '',
    `- **Report ID:** \`${report.reportId}\``,
    `- **Date (UTC):** \`${report.analyzedAtUtc}\``,
    `- **Detected Target Type:** \`${report.target.detectedKind}\``,
    `- **Verdict:** **${report.verdictLabel}** (\`${report.verdict}\`)`,
    `- **Deterministic Score:** **${report.methodology.scoreBreakdown.deterministicScore}/100** (${report.methodology.scoreBreakdown.passCount} pass · ${report.methodology.scoreBreakdown.warnCount} warn · ${report.methodology.scoreBreakdown.failCount} fail · ${report.methodology.scoreBreakdown.notTestedCount} not tested)`,
    `- **Scope & Method:** ${report.methodology.scope}`,
    `- **Content SHA-256:** \`${report.integrity.contentSha256}\``,
    `- **Report SHA-256:** \`${report.integrity.reportSha256}\``,
    ...(signatureHex ? [`- **Ed25519 Runtime Signature:** \`${signatureHex}\``] : []),
    '',
    '## Executive Summary',
    report.plainSummary,
    '',
    '## Trust Dimensions (Separated)',
    `- **Technical Analysis:** ${report.trustDimensions.technicalAnalysis}`,
    `- **Cryptographic Authenticity:** ${report.trustDimensions.cryptographicAuthenticity}`,
    `- **Quality Signals:** ${report.trustDimensions.qualitySignals}`,
    `- **Security Posture:** ${report.trustDimensions.securityPosture}`,
    `- **Provenance:** ${report.trustDimensions.provenance}`,
    '',
    '## Checks Executed',
    '| Check | Status | Method | Summary |',
    '|---|---|---|---|',
    ...report.checks.map((c) => `| ${c.title} | **${c.status}** | \`${c.method}\` | ${c.summary.replace(/\|/g, '/')} |`),
    '',
    '## Prioritized Recommendations',
    ...(report.recommendations.length > 0
      ? report.recommendations.map(
          (r, i) =>
            `${i + 1}. **[${r.priority.toUpperCase()}] ${r.title}**\n   - *What it means:* ${r.whatItMeans}\n   - *Why it matters:* ${r.whyItMatters}\n   - *Action:* ${r.action}\n   - *Evidence:* \`${r.evidence}\``
        )
      : ['- No blocking recommendations within observed passive/static scope.']),
    '',
    '## Explicit Limitations',
    ...report.limitations.map((l) => `- ${l}`),
    '',
    '---',
    '*Generated by AIVOLUTION Universal URL Intelligence (Created by Matias Games DEV · https://aivolution.pages.dev)*'
  ];
  return lines.join('\n');
}

export function exportUrlIntelHtml(report: UniversalUrlIntelReport, signatureHex?: string | null): string {
  const verdictColor =
    report.verdict === 'VERIFIED'
      ? '#10b981'
      : report.verdict === 'FAILED'
        ? '#ef4444'
        : '#f59e0b';

  const checkRows = report.checks
    .map(
      (c) => `<tr>
        <td><strong>${escapeHtml(c.title)}</strong><div class="sub">${escapeHtml(c.summary)}</div></td>
        <td><span class="pill pill-${escapeHtml(c.status.toLowerCase())}">${escapeHtml(c.status)}</span></td>
        <td><code>${escapeHtml(c.method)}</code></td>
        <td><code>${escapeHtml(c.evidence)}</code></td>
      </tr>`
    )
    .join('');

  const recItems =
    report.recommendations.length > 0
      ? report.recommendations
          .map(
            (r) => `<li class="rec">
              <div><span class="pill pill-${escapeHtml(r.priority)}">${escapeHtml(r.priority.toUpperCase())}</span> <strong>${escapeHtml(r.title)}</strong></div>
              <p><strong>What it means:</strong> ${escapeHtml(r.whatItMeans)}</p>
              <p><strong>Why it matters:</strong> ${escapeHtml(r.whyItMatters)}</p>
              <p><strong>Recommended action:</strong> ${escapeHtml(r.action)}</p>
              <p class="sub">Evidence: <code>${escapeHtml(r.evidence)}</code></p>
            </li>`
          )
          .join('')
      : '<li>No blocking recommendations within observed passive/static scope.</li>';

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>AIVOLUTION Verification Report — ${escapeHtml(report.reportId)}</title>
<style>
  @page { size: A4; margin: 16mm; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; background: #f8fafc; margin: 0; padding: 24px; line-height: 1.55; }
  .sheet { max-width: 920px; margin: 0 auto; background: #fff; border: 1px solid #e2e8f0; border-radius: 14px; padding: 32px; }
  .top { display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; border-bottom: 1px solid #e2e8f0; padding-bottom: 18px; }
  h1 { font-size: 22px; margin: 4px 0 6px; }
  h2 { font-size: 15px; margin: 24px 0 10px; text-transform: uppercase; letter-spacing: 0.04em; color: #1e3a8a; border-bottom: 1px solid #e2e8f0; padding-bottom: 4px; }
  .badge { display: inline-block; padding: 6px 12px; border-radius: 999px; font-weight: 700; font-size: 12px; color: #fff; background: ${verdictColor}; }
  .meta { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 10px; margin-top: 16px; font-size: 12px; background: #f8fafc; padding: 14px; border-radius: 10px; border: 1px solid #e2e8f0; }
  .sub { font-size: 12px; color: #475569; margin-top: 2px; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th, td { text-align: left; padding: 10px 8px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
  th { font-size: 11px; text-transform: uppercase; color: #475569; background: #f8fafc; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; word-break: break-all; }
  .pill { display: inline-block; padding: 2px 8px; border-radius: 6px; font-size: 10px; font-weight: 700; }
  .pill-pass { background: #dcfce7; color: #166534; }
  .pill-warn, .pill-medium, .pill-low { background: #fef3c7; color: #92400e; }
  .pill-fail, .pill-critical, .pill-high { background: #fee2e2; color: #991b1b; }
  .pill-not_tested, .pill-info { background: #e2e8f0; color: #334155; }
  ul.recs { list-style: none; padding: 0; margin: 0; display: grid; gap: 10px; }
  li.rec { border: 1px solid #e2e8f0; border-radius: 10px; padding: 12px; font-size: 13px; }
  li.rec p { margin: 4px 0; }
  .footer { margin-top: 28px; padding-top: 14px; border-top: 1px solid #e2e8f0; font-size: 11px; color: #64748b; display: flex; justify-content: space-between; flex-wrap: wrap; gap: 8px; }
  @media print { body { background: #fff; padding: 0; } .sheet { border: none; padding: 0; } }
</style>
</head>
<body>
<div class="sheet">
  <div class="top">
    <div>
      <div class="sub">AIVOLUTION — Universal Verification Report</div>
      <h1>${escapeHtml(report.target.finalUrl)}</h1>
      <div class="sub">${escapeHtml(report.plainSummary)}</div>
    </div>
    <div style="text-align:right">
      <span class="badge">${escapeHtml(report.verdictLabel)}</span>
      <div class="sub" style="margin-top:6px">Score: <strong>${report.methodology.scoreBreakdown.deterministicScore}/100</strong></div>
    </div>
  </div>
  <div class="meta">
    <div><strong>Report ID:</strong><br/><code>${escapeHtml(report.reportId)}</code></div>
    <div><strong>Date (UTC):</strong><br/><code>${escapeHtml(report.analyzedAtUtc)}</code></div>
    <div><strong>Target Type:</strong><br/><code>${escapeHtml(report.target.detectedKind)}</code></div>
    <div><strong>Analysis Scope:</strong><br/><code>${escapeHtml(report.methodology.analysisType)}</code></div>
    <div><strong>Content SHA-256:</strong><br/><code>${escapeHtml(report.integrity.contentSha256)}</code></div>
    <div><strong>Report SHA-256:</strong><br/><code>${escapeHtml(report.integrity.reportSha256)}</code></div>
    ${signatureHex ? `<div style="grid-column:1/-1"><strong>Ed25519 Runtime Signature:</strong><br/><code>${escapeHtml(signatureHex)}</code></div>` : ''}
  </div>
  <h2>Trust Dimensions (Separated)</h2>
  <ul>
    <li><strong>Technical Analysis:</strong> ${escapeHtml(report.trustDimensions.technicalAnalysis)}</li>
    <li><strong>Cryptographic Authenticity:</strong> ${escapeHtml(report.trustDimensions.cryptographicAuthenticity)}</li>
    <li><strong>Quality Signals:</strong> ${escapeHtml(report.trustDimensions.qualitySignals)}</li>
    <li><strong>Security Posture:</strong> ${escapeHtml(report.trustDimensions.securityPosture)}</li>
    <li><strong>Provenance:</strong> ${escapeHtml(report.trustDimensions.provenance)}</li>
  </ul>
  <h2>Checks Executed</h2>
  <table>
    <thead><tr><th>Check</th><th>Status</th><th>Method</th><th>Evidence</th></tr></thead>
    <tbody>${checkRows}</tbody>
  </table>
  <h2>Prioritized Recommendations</h2>
  <ul class="recs">${recItems}</ul>
  <h2>Explicit Limitations</h2>
  <ul>${report.limitations.map((l) => `<li>${escapeHtml(l)}</li>`).join('')}</ul>
  <div class="footer">
    <span>AIVOLUTION — Intelligence creates value. Proof creates trust.</span>
    <span>Created by Matias Games DEV · https://aivolution.pages.dev</span>
  </div>
</div>
</body>
</html>`;
}
