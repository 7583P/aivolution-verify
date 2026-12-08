import {
  CategoryScore,
  CheckStatus,
  WebVerifyCategory,
  WebVerifyFinding
} from './types.js';
import { sanitizeUntrustedWebText } from './scannerGuard.js';

export interface PassiveHtmlAnalysisResult {
  findings: WebVerifyFinding[];
  extractedLinks: string[];
  extractedImages: string[];
  promptInjectionDetected: boolean;
  interactiveControlsCount: number;
  formsCount: number;
  titleText: string | null;
}

const SECRET_LEAK_PATTERNS: Array<{ label: string; re: RegExp }> = [
  { label: 'AWS Access Key ID', re: /\bAKIA[0-9A-Z]{16}\b/ },
  { label: 'GitHub PAT', re: /\bghp_[A-Za-z0-9]{30,}\b/ },
  { label: 'Private PEM Key', re: /-----BEGIN\s+(?:RSA|EC|OPENSSH|PRIVATE)\s+KEY-----/ },
  { label: 'Generic Live Secret Key', re: /\bsk_live_[A-Za-z0-9]{20,}\b/ }
];

const HYDRATION_ERROR_PATTERNS = [
  /Hydration failed because/i,
  /Text content does not match server-rendered HTML/i,
  /Minified React error #(?:418|423|425)\b/i
];

// Audit H-6 fix: linear-time tag stripping without quadratic backtracking on unclosed <script>/<style>
function stripTagBlocksLinear(html: string, tagName: string): string {
  const lower = html.toLowerCase();
  const openTok = `<${tagName}`;
  const closeTok = `</${tagName}>`;
  let out = '';
  let idx = 0;
  while (idx < html.length) {
    const start = lower.indexOf(openTok, idx);
    if (start === -1) {
      out += html.slice(idx);
      break;
    }
    out += html.slice(idx, start) + ' ';
    const end = lower.indexOf(closeTok, start + openTok.length);
    if (end === -1) break;
    idx = end + closeTok.length;
  }
  return out;
}

function stripScriptAndStyle(html: string): string {
  return stripTagBlocksLinear(stripTagBlocksLinear(html, 'script'), 'style');
}

const ATTR_REGEX_CACHE = new Map<string, RegExp>();
function getAttr(tag: string, attrName: string): string | null {
  const key = attrName.toLowerCase();
  let re = ATTR_REGEX_CACHE.get(key);
  if (!re) {
    re = new RegExp(`\\b${key}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i');
    ATTR_REGEX_CACHE.set(key, re);
  }
  const m = tag.match(re);
  if (!m) return null;
  return (m[1] ?? m[2] ?? m[3] ?? '').trim();
}

export function analyzeHtmlPassive(html: string, pageUrl: string): PassiveHtmlAnalysisResult {
  const findings: WebVerifyFinding[] = [];
  const extractedLinks: string[] = [];
  const extractedImages: string[] = [];
  const parsedBase = new URL(pageUrl);
  const isHttps = parsedBase.protocol === 'https:';

  const visibleTextRaw = stripScriptAndStyle(html).replace(/<[^>]+>/g, ' ');
  const { promptInjectionDetected } = sanitizeUntrustedWebText(visibleTextRaw, 4000);

  if (promptInjectionDetected) {
    findings.push({
      id: 'sec-prompt-injection-marker',
      category: 'security',
      title: 'Untrusted Prompt-Injection Pattern Detected in Page Text',
      status: 'WARNING',
      severity: 'MEDIUM',
      evidence: 'Page text contained directive-like phrases neutralized before reporting.',
      affectedUrl: pageUrl,
      detectionMethod: 'Passive HTML text sanitizer (scannerGuard)',
      recommendation: 'Verify page content is intentional; AIVOLUTION neutralized all directives fail-closed.',
      limitations: 'Pattern-based detection flags suspicious text without executing untrusted instructions.'
    });
  }

  // 1. SEO: <title>
  const titleMatch = html.match(/<title\b[^>]*>([\s\S]*?)<\/title>/i);
  const titleText = titleMatch && titleMatch[1] !== undefined ? sanitizeUntrustedWebText(titleMatch[1], 140).text : null;
  if (!titleText) {
    findings.push({
      id: 'seo-title-missing',
      category: 'seo',
      title: 'Missing <title> Element',
      status: 'FAIL',
      severity: 'HIGH',
      evidence: 'No non-empty <title> tag observed in initial HTML document.',
      affectedUrl: pageUrl,
      detectionMethod: 'Passive HTML DOM parser',
      recommendation: 'Add a unique, descriptive <title> (30–60 characters) inside <head>.',
      limitations: 'Checks initial server HTML; client-only title mutations require Real Browser Runner.'
    });
  } else {
    const okLen = titleText.length >= 10 && titleText.length <= 70;
    findings.push({
      id: 'seo-title-present',
      category: 'seo',
      title: okLen ? 'Document <title> Present & Well-Sized' : 'Document <title> Length Suboptimal',
      status: okLen ? 'PASS' : 'WARNING',
      severity: okLen ? 'INFO' : 'LOW',
      evidence: `Title (${titleText.length} chars): "${titleText}"`,
      affectedUrl: pageUrl,
      detectionMethod: 'Passive HTML DOM parser',
      recommendation: okLen ? 'Keep title concise and unique per route.' : 'Target 15–65 characters for clear SERP rendering.',
      limitations: 'Does not guarantee search ranking; evaluates HTML metadata only.'
    });
  }

  // 2. SEO: Meta description, canonical, Open Graph, JSON-LD
  const metaTags = html.match(/<meta\b[^>]*>/gi) ?? [];
  const linkTags = html.match(/<link\b[^>]*>/gi) ?? [];
  const descTag = metaTags.find((t) => (getAttr(t, 'name') ?? '').toLowerCase() === 'description');
  const descContent = descTag ? sanitizeUntrustedWebText(getAttr(descTag, 'content') ?? '', 240).text : '';
  findings.push({
    id: 'seo-meta-description',
    category: 'seo',
    title: descContent.length >= 30 ? 'Meta Description Present' : 'Missing or Too-Short Meta Description',
    status: descContent.length >= 30 ? 'PASS' : 'WARNING',
    severity: descContent.length >= 30 ? 'INFO' : 'MEDIUM',
    evidence: descContent ? `Length=${descContent.length} chars` : 'No <meta name="description"> tag found.',
    affectedUrl: pageUrl,
    detectionMethod: 'Passive HTML <meta> inspection',
    recommendation: 'Provide a clear 50–160 character <meta name="description"> summarizing the page.',
    limitations: 'Automated check cannot judge marketing copy quality or guarantee Google indexing.'
  });

  const canonicalTag = linkTags.find((t) => (getAttr(t, 'rel') ?? '').toLowerCase().split(/\s+/).includes('canonical'));
  const canonicalHref = canonicalTag ? getAttr(canonicalTag, 'href') : null;
  findings.push({
    id: 'seo-canonical',
    category: 'seo',
    title: canonicalHref ? 'Canonical Link Tag Present' : 'Missing Canonical Link Tag',
    status: canonicalHref ? 'PASS' : 'WARNING',
    severity: canonicalHref ? 'INFO' : 'LOW',
    evidence: canonicalHref ? `canonical="${sanitizeUntrustedWebText(canonicalHref, 180).text}"` : 'No <link rel="canonical"> found.',
    affectedUrl: pageUrl,
    detectionMethod: 'Passive HTML <link> inspection',
    recommendation: 'Add <link rel="canonical" href="..."> to avoid duplicate URL indexing.',
    limitations: 'Does not verify cross-domain canonical chains automatically.'
  });

  const ogTitle = metaTags.some((t) => (getAttr(t, 'property') ?? '').toLowerCase() === 'og:title');
  const ogDesc = metaTags.some((t) => (getAttr(t, 'property') ?? '').toLowerCase() === 'og:description');
  const ogImage = metaTags.some((t) => (getAttr(t, 'property') ?? '').toLowerCase() === 'og:image');
  findings.push({
    id: 'seo-open-graph',
    category: 'seo',
    title: ogTitle && ogDesc && ogImage ? 'Open Graph Metadata Complete' : 'Incomplete Open Graph Metadata',
    status: ogTitle && ogDesc && ogImage ? 'PASS' : 'WARNING',
    severity: ogTitle && ogDesc && ogImage ? 'INFO' : 'LOW',
    evidence: `og:title=${ogTitle}, og:description=${ogDesc}, og:image=${ogImage}`,
    affectedUrl: pageUrl,
    detectionMethod: 'Passive HTML Open Graph inspection',
    recommendation: 'Include og:title, og:description, and og:image for clean social previews.',
    limitations: 'Does not validate remote og:image visual aesthetics.'
  });

  const hasJsonLd = /<script\b[^>]*type\s*=\s*["']application\/ld\+json["'][^>]*>/i.test(html);
  findings.push({
    id: 'seo-structured-data',
    category: 'seo',
    title: hasJsonLd ? 'JSON-LD Structured Data Present' : 'No JSON-LD Structured Data Found',
    status: hasJsonLd ? 'PASS' : 'WARNING',
    severity: 'INFO',
    evidence: hasJsonLd ? 'Detected <script type="application/ld+json"> block.' : 'No application/ld+json script detected.',
    affectedUrl: pageUrl,
    detectionMethod: 'Passive HTML script type inspection',
    recommendation: 'Add Schema.org JSON-LD (SoftwareApplication / Organization / Article) where relevant.',
    limitations: 'Presence check only; validate full Schema.org grammar in Google Rich Results Test.'
  });

  // 3. Accessibility: <html lang>, viewport meta, headings, img alt, form labels, landmarks
  const htmlTagMatch = html.match(/<html\b[^>]*>/i);
  const langAttr = htmlTagMatch ? getAttr(htmlTagMatch[0], 'lang') : null;
  findings.push({
    id: 'a11y-html-lang',
    category: 'accessibility',
    title: langAttr ? 'HTML lang Attribute Declared' : 'Missing <html lang="..."> Attribute',
    status: langAttr ? 'PASS' : 'FAIL',
    severity: langAttr ? 'INFO' : 'MEDIUM',
    evidence: langAttr ? `lang="${sanitizeUntrustedWebText(langAttr, 30).text}"` : 'No lang attribute on <html> element.',
    affectedUrl: pageUrl,
    detectionMethod: 'Passive WCAG 3.1.1 HTML attribute check',
    recommendation: 'Declare a valid BCP-47 language code on <html> (e.g., <html lang="en">).',
    limitations: 'Automated check covers WCAG 3.1.1 only; full WCAG conformance requires human assistive-tech audit.'
  });

  const viewportTag = metaTags.find((t) => (getAttr(t, 'name') ?? '').toLowerCase() === 'viewport');
  const viewportContent = viewportTag ? (getAttr(viewportTag, 'content') ?? '').toLowerCase() : '';
  const disablesZoom = /user-scalable\s*=\s*(?:no|0)|maximum-scale\s*=\s*1(?:\.0+)?(?:\D|$)/.test(viewportContent);
  findings.push({
    id: 'responsive-viewport-meta',
    category: 'responsiveVisual',
    title: !viewportTag
      ? 'Missing Responsive Viewport Meta Tag'
      : disablesZoom
        ? 'Viewport Meta Disables Pinch-to-Zoom (WCAG Violation)'
        : 'Responsive Viewport Meta Configured Properly',
    status: !viewportTag || disablesZoom ? 'FAIL' : 'PASS',
    severity: !viewportTag ? 'HIGH' : disablesZoom ? 'MEDIUM' : 'INFO',
    evidence: viewportTag ? `viewport="${sanitizeUntrustedWebText(viewportContent, 120).text}"` : 'No <meta name="viewport"> found.',
    affectedUrl: pageUrl,
    detectionMethod: 'Passive HTML viewport inspection',
    recommendation: 'Use <meta name="viewport" content="width=device-width, initial-scale=1"> without disabling user scaling.',
    limitations: 'Actual responsive layout overflow requires multi-viewport Real Browser Runner.'
  });

  // Heading hierarchy
  const headingMatches = [...html.matchAll(/<h([1-6])\b[^>]*>/gi)].map((m) => Number(m[1]));
  const h1Count = headingMatches.filter((l) => l === 1).length;
  let skippedLevels = 0;
  for (let i = 1; i < headingMatches.length; i++) {
    const cur = headingMatches[i] ?? 0;
    const prev = headingMatches[i - 1] ?? 0;
    if (cur > prev + 1) skippedLevels++;
  }
  findings.push({
    id: 'a11y-heading-hierarchy',
    category: 'accessibility',
    title: h1Count === 1 && skippedLevels === 0 ? 'Semantic Heading Hierarchy Valid' : 'Heading Hierarchy Issue Detected',
    status: h1Count === 0 ? 'FAIL' : h1Count === 1 && skippedLevels === 0 ? 'PASS' : 'WARNING',
    severity: h1Count === 0 ? 'MEDIUM' : 'LOW',
    evidence: `h1Count=${h1Count}, totalHeadings=${headingMatches.length}, skippedLevelJumps=${skippedLevels}`,
    affectedUrl: pageUrl,
    detectionMethod: 'Passive HTML heading order analysis',
    recommendation: 'Use exactly one <h1> per page and advance heading levels sequentially without skipping.',
    limitations: 'Static HTML check; dynamically injected SPA headings require Real Browser Runner.'
  });

  // Images: alt attributes & extract URLs
  const imgTags = html.match(/<img\b[^>]*>/gi) ?? [];
  let missingAlt = 0;
  let mixedContentImgs = 0;
  for (const tag of imgTags) {
    const alt = getAttr(tag, 'alt');
    if (alt === null) missingAlt++;
    const src = getAttr(tag, 'src');
    if (src && !src.startsWith('data:')) {
      try {
        const resolved = new URL(src, pageUrl).toString();
        if (isHttps && resolved.startsWith('http://')) mixedContentImgs++;
        if (extractedImages.length < 25) extractedImages.push(resolved);
      } catch {
        // ignore malformed src
      }
    }
  }
  findings.push({
    id: 'a11y-img-alt',
    category: 'accessibility',
    title: missingAlt === 0 ? 'All Detected Images Have alt Attributes' : `${missingAlt} Image(s) Missing alt Attribute`,
    status: missingAlt === 0 ? 'PASS' : 'FAIL',
    severity: missingAlt === 0 ? 'INFO' : 'MEDIUM',
    evidence: `totalImages=${imgTags.length}, missingAlt=${missingAlt}`,
    affectedUrl: pageUrl,
    detectionMethod: 'Passive WCAG 1.1.1 <img> attribute check',
    recommendation: 'Add meaningful alt text to informative images (or alt="" for purely decorative images).',
    limitations: 'Cannot verify whether non-empty alt text accurately describes image content.'
  });

  // Form label checks
  const formTags = html.match(/<form\b[^>]*>/gi) ?? [];
  const inputTags = (html.match(/<input\b[^>]*>/gi) ?? []).filter((t) => {
    const tp = (getAttr(t, 'type') ?? 'text').toLowerCase();
    return tp !== 'hidden' && tp !== 'submit' && tp !== 'button' && tp !== 'reset';
  });
  const labelFors = new Set(
    [...html.matchAll(/<label\b[^>]*\bfor\s*=\s*(?:"([^"]*)"|'([^']*)')/gi)].map((m) => (m[1] ?? m[2] ?? '').trim())
  );
  let unlabeledInputs = 0;
  for (const inp of inputTags) {
    const id = getAttr(inp, 'id');
    const ariaLabel = getAttr(inp, 'aria-label') || getAttr(inp, 'aria-labelledby');
    if (!ariaLabel && (!id || !labelFors.has(id))) unlabeledInputs++;
  }
  if (inputTags.length > 0) {
    findings.push({
      id: 'a11y-form-labels',
      category: 'accessibility',
      title: unlabeledInputs === 0 ? 'Form Inputs Have Explicit Labels' : `${unlabeledInputs} Form Input(s) Missing Explicit Label`,
      status: unlabeledInputs === 0 ? 'PASS' : 'FAIL',
      severity: unlabeledInputs === 0 ? 'INFO' : 'MEDIUM',
      evidence: `forms=${formTags.length}, interactiveInputs=${inputTags.length}, unlabeled=${unlabeledInputs}`,
      affectedUrl: pageUrl,
      detectionMethod: 'Passive WCAG 1.3.1 / 3.3.2 <label for> & aria-label check',
      recommendation: 'Associate every interactive <input> with a <label for="id"> or aria-label.',
      limitations: 'Inputs wrapped directly inside <label> without "for" may require DOM tree inspection in Local Runner.'
    });
  }

  // Links & interactive controls detection
  const anchorTags = html.match(/<a\b[^>]*>/gi) ?? [];
  const buttonTags = html.match(/<button\b[^>]*>/gi) ?? [];
  let unsafeJsLinks = 0;
  for (const a of anchorTags) {
    const href = getAttr(a, 'href');
    if (!href) continue;
    if (/^\s*javascript:/i.test(href)) {
      unsafeJsLinks++;
      continue;
    }
    if (href.startsWith('#') || href.startsWith('mailto:') || href.startsWith('tel:')) continue;
    try {
      const resolved = new URL(href, pageUrl).toString();
      if (extractedLinks.length < 40 && !extractedLinks.includes(resolved)) {
        extractedLinks.push(resolved);
      }
    } catch {
      // ignore invalid href
    }
  }
  const interactiveControlsCount = anchorTags.length + buttonTags.length + inputTags.length;

  if (unsafeJsLinks > 0) {
    findings.push({
      id: 'sec-javascript-href',
      category: 'security',
      title: 'Unsafe javascript: Link Scheme Detected',
      status: 'WARNING',
      severity: 'MEDIUM',
      evidence: `Found ${unsafeJsLinks} anchor tag(s) using javascript: URIs.`,
      affectedUrl: pageUrl,
      detectionMethod: 'Passive HTML anchor URI audit',
      recommendation: 'Replace javascript: links with semantic <button type="button"> event handlers.',
      limitations: 'Passive detection only.'
    });
  }

  // Mixed content check across scripts/links/imgs
  const mixedScriptOrLink = isHttps
    ? (html.match(/<(?:script|link|iframe)\b[^>]*\b(?:src|href)\s*=\s*["']http:\/\//gi) ?? []).length
    : 0;
  const totalMixed = mixedContentImgs + mixedScriptOrLink;
  if (isHttps) {
    findings.push({
      id: 'sec-mixed-content',
      category: 'security',
      title: totalMixed === 0 ? 'Zero Passive Mixed-Content References' : `Mixed Content Detected (${totalMixed} HTTP Subresources on HTTPS)`,
      status: totalMixed === 0 ? 'PASS' : 'FAIL',
      severity: mixedScriptOrLink > 0 ? 'HIGH' : totalMixed > 0 ? 'MEDIUM' : 'INFO',
      evidence: `httpScriptsOrLinks=${mixedScriptOrLink}, httpImages=${mixedContentImgs}`,
      affectedUrl: pageUrl,
      detectionMethod: 'Passive HTML subresource protocol check',
      recommendation: 'Serve all scripts, stylesheets, iframes, and images over HTTPS.',
      limitations: 'Dynamically injected subresources require Real Browser Runner.'
    });
  }

  // Secret leakage scan on passive HTML
  const leakedLabels: string[] = [];
  for (const pat of SECRET_LEAK_PATTERNS) {
    if (pat.re.test(html)) leakedLabels.push(pat.label);
  }
  findings.push({
    id: 'sec-exposed-secrets-html',
    category: 'security',
    title: leakedLabels.length === 0 ? 'No Obvious Exposed Secrets in Initial HTML' : `Potential Secret Exposed in Public HTML (${leakedLabels.join(', ')})`,
    status: leakedLabels.length === 0 ? 'PASS' : 'FAIL',
    severity: leakedLabels.length === 0 ? 'INFO' : 'CRITICAL',
    evidence: leakedLabels.length === 0 ? '0 known secret patterns matched in HTML response.' : `Matched pattern categories: ${leakedLabels.join(', ')}`,
    affectedUrl: pageUrl,
    detectionMethod: 'Passive HTML secret pattern scanner',
    recommendation: leakedLabels.length === 0 ? 'Continue keeping all credentials server-side.' : 'Immediately rotate exposed credentials and remove them from client-served HTML/JS.',
    limitations: 'Scans initial HTML only; bundled JS chunks and private repos require CI/CLI secret scan.'
  });

  // Hydration error markers in SSR output
  const hydrationHit = HYDRATION_ERROR_PATTERNS.some((re) => re.test(html));
  if (hydrationHit) {
    findings.push({
      id: 'func-hydration-marker',
      category: 'functionality',
      title: 'SSR/Hydration Error Marker Observed in HTML',
      status: 'FAIL',
      severity: 'HIGH',
      evidence: 'Detected React/Next.js hydration mismatch error string in HTML response.',
      affectedUrl: pageUrl,
      detectionMethod: 'Passive SSR output inspection',
      recommendation: 'Ensure deterministic rendering between server and client (avoid Date.now()/window in initial render).',
      limitations: 'Runtime hydration mismatches are detected reliably in Real Browser Runner.'
    });
  }

  return {
    findings,
    extractedLinks,
    extractedImages,
    promptInjectionDetected,
    interactiveControlsCount,
    formsCount: formTags.length,
    titleText
  };
}

const ALL_CATEGORIES: WebVerifyCategory[] = [
  'availability',
  'functionality',
  'performance',
  'responsiveVisual',
  'seo',
  'accessibility',
  'security'
];

export function computeCategoryScoresAndSummary(findings: WebVerifyFinding[]): {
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
} {
  let passCount = 0;
  let failCount = 0;
  let warningCount = 0;
  let notTestedCount = 0;
  let insufficientEvidenceCount = 0;
  let blockedCount = 0;
  let criticalFailures = 0;
  let highFailures = 0;
  const blockingReasons: string[] = [];

  for (const f of findings) {
    if (f.status === 'PASS') passCount++;
    else if (f.status === 'FAIL') {
      failCount++;
      if (f.severity === 'CRITICAL') {
        criticalFailures++;
        blockingReasons.push(`[CRITICAL] ${f.title}`);
      } else if (f.severity === 'HIGH') {
        highFailures++;
        blockingReasons.push(`[HIGH] ${f.title}`);
      }
    } else if (f.status === 'WARNING') warningCount++;
    else if (f.status === 'NOT_TESTED') notTestedCount++;
    else if (f.status === 'INSUFFICIENT_EVIDENCE') insufficientEvidenceCount++;
    else if (f.status === 'BLOCKED') {
      blockedCount++;
      blockingReasons.push(`[BLOCKED] ${f.title}`);
    }
  }

  const categoryScores: CategoryScore[] = ALL_CATEGORIES.map((category) => {
    const items = findings.filter((f) => f.category === category);
    const evalItems = items.filter((f) => f.status === 'PASS' || f.status === 'FAIL' || f.status === 'WARNING');
    const notTested = items.filter((f) => f.status === 'NOT_TESTED' || f.status === 'INSUFFICIENT_EVIDENCE').length;
    const catCritical = items.filter((f) => f.status === 'FAIL' && f.severity === 'CRITICAL').length;
    const catHigh = items.filter((f) => f.status === 'FAIL' && f.severity === 'HIGH').length;
    const catFail = items.filter((f) => f.status === 'FAIL').length;
    const catWarn = items.filter((f) => f.status === 'WARNING').length;
    const catBlocked = items.filter((f) => f.status === 'BLOCKED').length;

    if (catBlocked > 0) {
      return {
        category,
        score: 0,
        status: 'BLOCKED',
        evaluatedChecks: evalItems.length,
        criticalFailures: catCritical,
        highFailures: catHigh,
        warnings: catWarn,
        notTested,
        explanation: `${catBlocked} check(s) blocked by security/scope policy.`
      };
    }

    if (evalItems.length === 0) {
      return {
        category,
        score: null,
        status: 'NOT_TESTED',
        evaluatedChecks: 0,
        criticalFailures: 0,
        highFailures: 0,
        warnings: 0,
        notTested,
        explanation: 'No automated checks executed in this mode; use Local Chromium Runner for full coverage.'
      };
    }

    // Deterministic explainable penalty scoring + non-compensatory ceiling on CRITICAL/HIGH fails
    let score = 100;
    for (const item of evalItems) {
      if (item.status === 'FAIL') {
        if (item.severity === 'CRITICAL') score -= 45;
        else if (item.severity === 'HIGH') score -= 25;
        else if (item.severity === 'MEDIUM') score -= 12;
        else score -= 6;
      } else if (item.status === 'WARNING') {
        if (item.severity === 'HIGH') score -= 10;
        else if (item.severity === 'MEDIUM') score -= 6;
        else score -= 3;
      }
    }
    score = Math.max(0, Math.min(100, score));
    if (catCritical > 0) score = Math.min(score, 40);
    else if (catHigh > 0) score = Math.min(score, 65);

    const status: CheckStatus = catFail > 0 ? 'FAIL' : catWarn > 0 ? 'WARNING' : 'PASS';
    return {
      category,
      score,
      status,
      evaluatedChecks: evalItems.length,
      criticalFailures: catCritical,
      highFailures: catHigh,
      warnings: catWarn,
      notTested,
      explanation: `Evaluated ${evalItems.length} check(s): ${catFail} fail (${catCritical} critical, ${catHigh} high), ${catWarn} warning, ${notTested} not tested.`
    };
  });

  const scoredCats = categoryScores.filter((c) => c.score !== null);
  let overallScore: number | null =
    scoredCats.length > 0
      ? Math.round(scoredCats.reduce((acc, c) => acc + (c.score ?? 0), 0) / scoredCats.length)
      : null;

  // Non-compensatory release gate: a critical failure NEVER hides behind a high average
  const nonCompensatoryGateBlocked = criticalFailures > 0 || highFailures > 0 || blockedCount > 0;
  if (overallScore !== null && criticalFailures > 0) {
    overallScore = Math.min(overallScore, 49);
  } else if (overallScore !== null && highFailures > 0) {
    overallScore = Math.min(overallScore, 69);
  }

  const overallStatus: CheckStatus =
    blockedCount > 0
      ? 'BLOCKED'
      : failCount > 0
        ? 'FAIL'
        : warningCount > 0
          ? 'WARNING'
          : passCount > 0
            ? 'PASS'
            : 'INSUFFICIENT_EVIDENCE';

  const passiveChecksPassed = !nonCompensatoryGateBlocked && failCount === 0 && passCount > 0;
  // Section 1 Final Acceptance Rule: NEVER grant full releaseApproved when mandatory checks are NOT_TESTED or INSUFFICIENT_EVIDENCE
  const hasIncompleteChecks = notTestedCount > 0 || insufficientEvidenceCount > 0;
  const approvalScope: 'FULL_VERIFIED' | 'PARTIAL_PASSIVE_ONLY' | 'BLOCKED' =
    !passiveChecksPassed
      ? 'BLOCKED'
      : hasIncompleteChecks
        ? 'PARTIAL_PASSIVE_ONLY'
        : 'FULL_VERIFIED';

  return {
    overallStatus,
    approvalScope,
    passiveChecksPassed,
    releaseApproved: approvalScope === 'FULL_VERIFIED',
    overallScore,
    nonCompensatoryGateBlocked,
    blockingReasons,
    passCount,
    failCount,
    warningCount,
    notTestedCount,
    insufficientEvidenceCount,
    blockedCount,
    criticalFailures,
    highFailures,
    categoryScores
  };
}
