import {
  CloudScanOptions,
  WebVerifyFieldMetrics,
  WebVerifyFinding,
  WebVerifyHttpMetrics,
  WebVerifyLabMetrics,
  WebVerifyReport
} from './types.js';
import { assertSafeScanUrl, sanitizeUntrustedWebText, validateScanUrl } from './scannerGuard.js';
import { analyzeHtmlPassive, computeCategoryScoresAndSummary } from './htmlAnalyzer.js';

export const WEBVERIFY_ANALYZER_VERSION = 'aivolution-webverify/1.1.0';
const MAX_HTML_BYTES = 512 * 1024; // 512 KB cap to protect Workers Free memory

async function sha256HexPortable(input: string): Promise<string> {
  const bytes = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

async function readBoundedText(
  response: Response,
  maxBytes: number,
  deadlineMs: number
): Promise<{ text: string; bytes: number; truncated: boolean }> {
  if (!response.body) {
    const t = await response.text();
    const b = new TextEncoder().encode(t).length;
    return { text: t.slice(0, maxBytes), bytes: b, truncated: b > maxBytes };
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let truncated = false;
  try {
    while (true) {
      if (Date.now() > deadlineMs) {
        await reader.cancel();
        throw new Error('BODY_READ_TIMEOUT: Target exceeded end-to-end read deadline');
      }
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      if (total + value.byteLength > maxBytes) {
        const remain = Math.max(0, maxBytes - total);
        if (remain > 0) chunks.push(value.subarray(0, remain));
        total += remain;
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

async function cancelBodyQuietly(res: Response): Promise<void> {
  try {
    await res.body?.cancel();
  } catch {
    // ignore
  }
}

async function fetchWithSafeRedirects(
  initialUrl: string,
  opts: {
    maxRedirects: number;
    timeoutMs: number;
    allowLocalTestOrigins?: string[];
    fetchImpl: typeof fetch;
    method?: 'GET' | 'HEAD';
    validateHostBeforeFetch?: (hostname: string, origin: string) => Promise<void>;
    readBody?: boolean;
  }
): Promise<{
  response: Response;
  bodyText: string;
  bodyBytes: number;
  bodyTruncated: boolean;
  initialStatusCode: number;
  finalUrl: string;
  redirectChain: string[];
  ttfbMs: number;
}> {
  let safeCur = assertSafeScanUrl(initialUrl, { allowLocalTestOrigins: opts.allowLocalTestOrigins });
  let currentUrl = safeCur.normalizedUrl;
  const redirectChain: string[] = [currentUrl];
  let initialStatusCode = 0;
  const tStart = Date.now();
  const deadlineMs = tStart + opts.timeoutMs;

  for (let hop = 0; hop <= opts.maxRedirects; hop++) {
    if (opts.validateHostBeforeFetch) {
      await opts.validateHostBeforeFetch(safeCur.hostname, safeCur.origin);
    }
    const remaining = Math.max(500, deadlineMs - Date.now());
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), remaining);
    let res: Response;
    try {
      res = await opts.fetchImpl(currentUrl, {
        method: opts.method ?? 'GET',
        redirect: 'manual',
        signal: controller.signal,
        headers: {
          'User-Agent': 'AIVOLUTION-WebVerify/1.1 (+https://aivolution-beta.matiasxdfuaqpro910.workers.dev/webverify)',
          Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'
        }
      });

      if (hop === 0) initialStatusCode = res.status;

      if (res.status >= 300 && res.status < 400) {
        const location = res.headers.get('location');
        await cancelBodyQuietly(res);
        clearTimeout(timer);
        if (!location) {
          return {
            response: res,
            bodyText: '',
            bodyBytes: 0,
            bodyTruncated: false,
            initialStatusCode,
            finalUrl: currentUrl,
            redirectChain,
            ttfbMs: Date.now() - tStart
          };
        }
        if (hop === opts.maxRedirects) {
          throw new Error(`REDIRECT_LIMIT_EXCEEDED: Exceeded max ${opts.maxRedirects} redirects`);
        }
        const nextResolved = new URL(location, currentUrl).toString();
        safeCur = assertSafeScanUrl(nextResolved, { allowLocalTestOrigins: opts.allowLocalTestOrigins });
        currentUrl = safeCur.normalizedUrl;
        redirectChain.push(currentUrl);
        continue;
      }

      const ttfbMs = Date.now() - tStart;
      if (opts.readBody) {
        // Keep AbortController active across BOTH headers and body read (Audit H-6 slowloris fix!)
        const bounded = await readBoundedText(res, MAX_HTML_BYTES, deadlineMs);
        clearTimeout(timer);
        return {
          response: res,
          bodyText: bounded.text,
          bodyBytes: bounded.bytes,
          bodyTruncated: bounded.truncated,
          initialStatusCode,
          finalUrl: currentUrl,
          redirectChain,
          ttfbMs
        };
      }

      await cancelBodyQuietly(res);
      clearTimeout(timer);
      return {
        response: res,
        bodyText: '',
        bodyBytes: 0,
        bodyTruncated: false,
        initialStatusCode,
        finalUrl: currentUrl,
        redirectChain,
        ttfbMs
      };
    } catch (err) {
      clearTimeout(timer);
      throw err;
    }
  }

  throw new Error('REDIRECT_LOOP_ABORTED');
}

async function fetchGooglePsiMetrics(
  targetUrl: string,
  apiKey: string | undefined,
  fetchImpl: typeof fetch,
  timeoutMs: number
): Promise<{ lab: WebVerifyLabMetrics | null; field: WebVerifyFieldMetrics | null; note: string }> {
  const qs = new URLSearchParams({
    url: targetUrl,
    strategy: 'mobile',
    category: 'performance'
  });
  if (apiKey) qs.set('key', apiKey);
  const endpoint = `https://www.googleapis.com/pagespeedonline/v5/runPagespeed?${qs.toString()}`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), Math.min(timeoutMs, 15_000));
  try {
    const res = await fetchImpl(endpoint, { signal: controller.signal });
    if (!res.ok) {
      await cancelBodyQuietly(res);
      return { lab: null, field: null, note: `Google PSI API returned HTTP ${res.status} (free shared quota or timeout).` };
    }
    const boundedPsi = await readBoundedText(res, MAX_HTML_BYTES * 2, Date.now() + 12_000);
    const data = JSON.parse(boundedPsi.text) as {
      lighthouseResult?: {
        audits?: Record<string, { numericValue?: number }>;
      };
      loadingExperience?: {
        metrics?: Record<string, { percentile?: number }>;
      };
    };
    const audits = data.lighthouseResult?.audits ?? {};
    const lab: WebVerifyLabMetrics = {
      source: 'GOOGLE_PSI_LIGHTHOUSE_LAB',
      ttfbMs: typeof audits['server-response-time']?.numericValue === 'number' ? Math.round(audits['server-response-time'].numericValue) : null,
      fcpMs: typeof audits['first-contentful-paint']?.numericValue === 'number' ? Math.round(audits['first-contentful-paint'].numericValue) : null,
      lcpMs: typeof audits['largest-contentful-paint']?.numericValue === 'number' ? Math.round(audits['largest-contentful-paint'].numericValue) : null,
      cls: typeof audits['cumulative-layout-shift']?.numericValue === 'number' ? Number(audits['cumulative-layout-shift'].numericValue.toFixed(4)) : null,
      tbtMs: typeof audits['total-blocking-time']?.numericValue === 'number' ? Math.round(audits['total-blocking-time'].numericValue) : null,
      speedIndexMs: typeof audits['speed-index']?.numericValue === 'number' ? Math.round(audits['speed-index'].numericValue) : null,
      loadTimeMs: typeof audits['interactive']?.numericValue === 'number' ? Math.round(audits['interactive'].numericValue) : null,
      totalTransferBytes: typeof audits['total-byte-weight']?.numericValue === 'number' ? Math.round(audits['total-byte-weight'].numericValue) : null,
      requestCount: null,
      unoptimizedImagesCount: null,
      unusedJsBytesEstimate: typeof audits['unused-javascript']?.numericValue === 'number' ? Math.round(audits['unused-javascript'].numericValue) : null
    };
    const crux = data.loadingExperience?.metrics;
    const field: WebVerifyFieldMetrics = crux
      ? {
          source: 'GOOGLE_CRUX_28D_FIELD',
          inpMs: typeof crux.INTERACTION_TO_NEXT_PAINT?.percentile === 'number' ? crux.INTERACTION_TO_NEXT_PAINT.percentile : null,
          lcpMs: typeof crux.LARGEST_CONTENTFUL_PAINT_MS?.percentile === 'number' ? crux.LARGEST_CONTENTFUL_PAINT_MS.percentile : null,
          cls: typeof crux.CUMULATIVE_LAYOUT_SHIFT_SCORE?.percentile === 'number' ? Number((crux.CUMULATIVE_LAYOUT_SHIFT_SCORE.percentile / 100).toFixed(3)) : null,
          note: '28-day real Chrome User Experience (CrUX) field data from Google PSI API v5.'
        }
      : {
          source: 'NOT_AVAILABLE',
          inpMs: null,
          lcpMs: null,
          cls: null,
          note: 'Insufficient real-user CrUX traffic for this URL; INP is never fabricated from lab runs.'
        };
    return { lab, field, note: 'Google PageSpeed Insights API v5 metrics retrieved.' };
  } catch (err) {
    return { lab: null, field: null, note: `Google PSI unavailable: ${err instanceof Error ? err.message : 'timeout'}` };
  } finally {
    clearTimeout(timer);
  }
}

export async function runCloudPassiveWebVerify(
  rawUrl: string,
  options?: CloudScanOptions
): Promise<WebVerifyReport> {
  const scope = options?.scope ?? 'full-passive';
  const maxRedirects = Math.min(options?.maxRedirects ?? 3, 5);
  const maxLinkChecks = scope === 'quick-passive' ? 3 : Math.min(options?.maxLinkChecks ?? 6, 8);
  const timeoutMs = Math.min(options?.timeoutMs ?? 8000, 12000);
  const fetchImpl = options?.fetchImpl ?? globalThis.fetch.bind(globalThis);
  const allowLocalTestOrigins = options?.allowLocalTestOrigins;

  const safeTarget = assertSafeScanUrl(rawUrl, { allowLocalTestOrigins });
  const executedAt = new Date().toISOString();
  const findings: WebVerifyFinding[] = [];

  const tFetchStart = Date.now();
  const { response, bodyText, bodyBytes, bodyTruncated, initialStatusCode, finalUrl, redirectChain, ttfbMs } =
    await fetchWithSafeRedirects(safeTarget.normalizedUrl, {
      maxRedirects,
      timeoutMs,
      allowLocalTestOrigins,
      fetchImpl,
      validateHostBeforeFetch: options?.validateHostBeforeFetch,
      readBody: true
    });

  const bounded = { text: bodyText, bytes: bodyBytes, truncated: bodyTruncated };
  const totalFetchMs = Date.now() - tFetchStart;
  const finalParsed = new URL(finalUrl);
  const httpsEnforced = finalParsed.protocol === 'https:';
  const contentEncoding = response.headers.get('content-encoding')
    ? sanitizeUntrustedWebText(response.headers.get('content-encoding') ?? '', 60).text
    : null;
  const cacheControl = response.headers.get('cache-control')
    ? sanitizeUntrustedWebText(response.headers.get('cache-control') ?? '', 120).text
    : null;
  const compressed = Boolean(contentEncoding && /(?:br|gzip|deflate|zstd)/i.test(contentEncoding));

  const httpMetrics: WebVerifyHttpMetrics = {
    initialStatusCode,
    finalStatusCode: response.status,
    redirectChain,
    ttfbMs,
    totalFetchMs,
    htmlBytes: bounded.bytes,
    compressed,
    contentEncoding,
    cacheControl,
    httpsEnforced
  };

  // 1. Availability & Redirects
  const httpOk = response.status >= 200 && response.status < 300;
  findings.push({
    id: 'avail-http-status',
    category: 'availability',
    title: httpOk ? `HTTP ${response.status} Reachable` : `HTTP ${response.status} Error Status`,
    status: httpOk ? 'PASS' : 'FAIL',
    severity: httpOk ? 'INFO' : 'CRITICAL',
    evidence: `initialStatus=${initialStatusCode}, finalStatus=${response.status}, redirects=${redirectChain.length - 1}, ttfb=${ttfbMs}ms, htmlBytes=${bounded.bytes}${bounded.truncated ? ' (capped at 512KB)' : ''}`,
    affectedUrl: finalUrl,
    detectionMethod: 'Direct HTTP(S) fetch with manual redirect hop SSRF verification',
    recommendation: httpOk ? 'Endpoint returned healthy 2xx status.' : 'Fix server error or broken route so the target returns HTTP 200.',
    limitations: 'Single point-in-time probe from edge/scanner network.'
  });

  // 2. Passive Security Headers & Cookies
  const hsts = response.headers.get('strict-transport-security');
  const csp = response.headers.get('content-security-policy');
  const xfo = response.headers.get('x-frame-options')
    ? sanitizeUntrustedWebText(response.headers.get('x-frame-options') ?? '', 60).text
    : null;
  const xcto = response.headers.get('x-content-type-options')
    ? sanitizeUntrustedWebText(response.headers.get('x-content-type-options') ?? '', 60).text
    : null;
  const referrerPolicy = response.headers.get('referrer-policy')
    ? sanitizeUntrustedWebText(response.headers.get('referrer-policy') ?? '', 80).text
    : null;
  const rawSetCookies: string[] =
    typeof (response.headers as Headers & { getSetCookie?: () => string[] }).getSetCookie === 'function'
      ? (response.headers as Headers & { getSetCookie: () => string[] }).getSetCookie()
      : response.headers.get('set-cookie')
        ? [response.headers.get('set-cookie') as string]
        : [];

  findings.push({
    id: 'sec-https-transport',
    category: 'security',
    title: httpsEnforced ? 'HTTPS Transport Enforced' : 'Unencrypted HTTP Transport',
    status: httpsEnforced ? 'PASS' : 'FAIL',
    severity: httpsEnforced ? 'INFO' : 'HIGH',
    evidence: `finalProtocol=${finalParsed.protocol}, redirectChainLength=${redirectChain.length}`,
    affectedUrl: finalUrl,
    detectionMethod: 'Passive URL scheme & redirect verification',
    recommendation: httpsEnforced ? 'Keep HTTPS with automatic HTTP->HTTPS redirect.' : 'Serve site exclusively over HTTPS with a valid TLS certificate.',
    limitations: 'TLS cipher suite details are not exposed inside Cloudflare Workers Fetch API.'
  });

  findings.push({
    id: 'sec-hsts-header',
    category: 'security',
    title: hsts ? 'Strict-Transport-Security (HSTS) Header Present' : 'Missing HSTS Header',
    status: !httpsEnforced ? 'NOT_TESTED' : hsts ? 'PASS' : 'WARNING',
    severity: !httpsEnforced ? 'INFO' : hsts ? 'INFO' : 'MEDIUM',
    evidence: hsts ? `HSTS="${sanitizeUntrustedWebText(hsts, 120).text}"` : 'No strict-transport-security header observed.',
    affectedUrl: finalUrl,
    detectionMethod: 'Passive HTTP response header inspection',
    recommendation: 'Add Strict-Transport-Security: max-age=31536000; includeSubDomains over HTTPS.',
    limitations: 'Passive header check only.'
  });

  // Linear-time CSP directive split (Audit H-6 ReDoS fix)
  const cspDirectives = (csp ?? '').split(';').map((d) => d.trim().toLowerCase());
  const scriptSrcDir = cspDirectives.find((d) => d.startsWith('script-src'));
  const cspWeak = Boolean(scriptSrcDir && (scriptSrcDir.includes("'unsafe-inline'") || scriptSrcDir.includes("'unsafe-eval'")));
  findings.push({
    id: 'sec-csp-header',
    category: 'security',
    title: !csp
      ? 'Missing Content-Security-Policy (CSP) Header'
      : cspWeak
        ? 'CSP Present But Allows unsafe-inline / unsafe-eval in script-src'
        : 'Strong Content-Security-Policy (CSP) Header Present',
    status: !csp ? 'WARNING' : cspWeak ? 'WARNING' : 'PASS',
    severity: !csp ? 'MEDIUM' : cspWeak ? 'MEDIUM' : 'INFO',
    evidence: csp ? `CSP length=${csp.length} chars (weakScriptSrc=${cspWeak})` : 'No content-security-policy header present.',
    affectedUrl: finalUrl,
    detectionMethod: 'Passive HTTP response header inspection',
    recommendation: 'Enforce a nonce- or hash-based Content-Security-Policy without script-src unsafe-inline/unsafe-eval.',
    limitations: 'Does not execute active XSS probes against third-party sites.'
  });

  const hasFrameGuard = Boolean(xfo || (csp && /frame-ancestors/i.test(csp)));
  const hasNosniff = Boolean(xcto && xcto.toLowerCase().includes('nosniff'));
  findings.push({
    id: 'sec-clickjack-nosniff-headers',
    category: 'security',
    title: hasFrameGuard && hasNosniff ? 'Clickjacking & MIME-Sniffing Headers Present' : 'Missing Clickjacking or X-Content-Type-Options Header',
    status: hasFrameGuard && hasNosniff ? 'PASS' : 'WARNING',
    severity: hasFrameGuard && hasNosniff ? 'INFO' : 'LOW',
    evidence: `X-Frame-Options=${xfo ?? 'none'}, frame-ancestors=${Boolean(csp && /frame-ancestors/i.test(csp))}, X-Content-Type-Options=${xcto ?? 'none'}, Referrer-Policy=${referrerPolicy ?? 'none'}`,
    affectedUrl: finalUrl,
    detectionMethod: 'Passive HTTP response header inspection',
    recommendation: 'Set X-Frame-Options: DENY (or CSP frame-ancestors) and X-Content-Type-Options: nosniff.',
    limitations: 'Passive header inspection only.'
  });

  if (rawSetCookies.length > 0) {
    // Audit L-1 fix: inspect EVERY Set-Cookie header individually so one hardened cookie never masks an insecure one
    let missingSecure = false;
    let missingHttpOnly = false;
    let missingSameSite = false;
    for (const sc of rawSetCookies) {
      if (httpsEnforced && !/;\s*secure\b/i.test(sc)) missingSecure = true;
      if (!/;\s*httponly\b/i.test(sc)) missingHttpOnly = true;
      if (!/;\s*samesite\s*=/i.test(sc)) missingSameSite = true;
    }
    const cookieWeak = missingSecure || missingHttpOnly || missingSameSite;
    findings.push({
      id: 'sec-cookie-attributes',
      category: 'security',
      title: cookieWeak ? 'Observable Cookie Missing Hardening Attributes' : 'Observable Set-Cookie Attributes Hardened',
      status: cookieWeak ? 'WARNING' : 'PASS',
      severity: cookieWeak ? 'MEDIUM' : 'INFO',
      evidence: `cookiesChecked=${rawSetCookies.length}, missingSecure=${missingSecure}, missingHttpOnly=${missingHttpOnly}, missingSameSite=${missingSameSite}`,
      affectedUrl: finalUrl,
      detectionMethod: 'Passive per-cookie Set-Cookie header inspection',
      recommendation: 'Mark session cookies with Secure; HttpOnly; SameSite=Lax (or Strict).',
      limitations: 'Inspects only cookies set on initial unauthenticated GET response.'
    });
  }

  // 3. Performance (Passive HTTP layer + optional Google PSI v5)
  findings.push({
    id: 'perf-ttfb-and-compression',
    category: 'performance',
    title: ttfbMs <= 1200 ? `Server TTFB Healthy (${ttfbMs} ms)` : `Slow Server TTFB (${ttfbMs} ms)`,
    status: ttfbMs <= 1200 ? 'PASS' : ttfbMs <= 2500 ? 'WARNING' : 'FAIL',
    severity: ttfbMs > 2500 ? 'HIGH' : ttfbMs > 1200 ? 'MEDIUM' : 'INFO',
    evidence: `ttfbMs=${ttfbMs}, totalFetchMs=${totalFetchMs}, htmlBytes=${bounded.bytes}, compressed=${compressed} (${contentEncoding ?? 'none'}), cacheControl=${cacheControl ?? 'none'}`,
    affectedUrl: finalUrl,
    detectionMethod: 'Direct HTTP response timing & header audit',
    recommendation: compressed ? 'Monitor edge caching and server response times under load.' : 'Enable Brotli/Gzip compression and appropriate Cache-Control headers.',
    limitations: 'Passive HTTP TTFB only; LCP, CLS, TBT & JS bundle cost require Real Browser Runner or Google PSI.'
  });

  // 4. Passive HTML/SEO/A11y/Security Analysis
  const htmlAnalysis = analyzeHtmlPassive(bounded.text, finalUrl);
  findings.push(...htmlAnalysis.findings);

  // 5. Passive robots.txt & sitemap.xml probes (full-passive or security-seo-a11y)
  if (scope !== 'quick-passive') {
    for (const wellKnown of [
      { id: 'seo-robots-txt', path: '/robots.txt', title: 'robots.txt Availability' },
      { id: 'seo-sitemap-xml', path: '/sitemap.xml', title: 'sitemap.xml Availability' }
    ]) {
      try {
        const probeUrl = new URL(wellKnown.path, finalParsed.origin).toString();
        const probeRes = await fetchWithSafeRedirects(probeUrl, {
          maxRedirects: 2,
          timeoutMs: 3500,
          allowLocalTestOrigins,
          fetchImpl,
          validateHostBeforeFetch: options?.validateHostBeforeFetch,
          method: 'GET',
          readBody: false
        });
        const ok = probeRes.response.status === 200;
        findings.push({
          id: wellKnown.id,
          category: 'seo',
          title: ok ? `${wellKnown.path} Present (HTTP 200)` : `${wellKnown.path} Missing (HTTP ${probeRes.response.status})`,
          status: ok ? 'PASS' : 'WARNING',
          severity: 'LOW',
          evidence: `GET ${probeUrl} -> HTTP ${probeRes.response.status}`,
          affectedUrl: probeUrl,
          detectionMethod: 'Passive well-known SEO file probe',
          recommendation: ok ? `Keep ${wellKnown.path} synchronized with public routes.` : `Publish a valid ${wellKnown.path} file for crawler discoverability.`,
          limitations: 'Checks HTTP 200 existence only.'
        });
      } catch (err) {
        findings.push({
          id: wellKnown.id,
          category: 'seo',
          title: `${wellKnown.path} Probe Unavailable`,
          status: 'WARNING',
          severity: 'LOW',
          evidence: sanitizeUntrustedWebText(err instanceof Error ? err.message : 'Probe failed', 180).text,
          affectedUrl: `${finalParsed.origin}${wellKnown.path}`,
          detectionMethod: 'Passive well-known SEO file probe',
          recommendation: `Verify ${wellKnown.path} is publicly accessible.`,
          limitations: 'Network timeout or blocked redirect.'
        });
      }
    }
  }

  // 6. Sampled same-origin broken-link & image availability checks (strictly passive GET/HEAD, SSRF-guarded!)
  const sameOriginCandidates = [...htmlAnalysis.extractedLinks, ...htmlAnalysis.extractedImages]
    .filter((u) => {
      try {
        return new URL(u).origin === finalParsed.origin && validateScanUrl(u, { allowLocalTestOrigins }).ok;
      } catch {
        return false;
      }
    })
    .slice(0, maxLinkChecks);

  const brokenResources: string[] = [];
  let checkedResources = 0;
  for (const resUrl of sameOriginCandidates) {
    try {
      const check = await fetchWithSafeRedirects(resUrl, {
        maxRedirects: 2,
        timeoutMs: 3500,
        allowLocalTestOrigins,
        fetchImpl,
        validateHostBeforeFetch: options?.validateHostBeforeFetch,
        method: 'HEAD',
        readBody: false
      });
      checkedResources++;
      if (check.response.status === 405) {
        const fallback = await fetchWithSafeRedirects(resUrl, {
          maxRedirects: 2,
          timeoutMs: 3500,
          allowLocalTestOrigins,
          fetchImpl,
          validateHostBeforeFetch: options?.validateHostBeforeFetch,
          method: 'GET',
          readBody: false
        });
        if (fallback.response.status >= 400) {
          brokenResources.push(`${sanitizeUntrustedWebText(resUrl, 120).text} (HTTP ${fallback.response.status})`);
        }
      } else if (check.response.status >= 400) {
        brokenResources.push(`${sanitizeUntrustedWebText(resUrl, 120).text} (HTTP ${check.response.status})`);
      }
    } catch {
      checkedResources++;
      brokenResources.push(`${sanitizeUntrustedWebText(resUrl, 120).text} (network/timeout error)`);
    }
  }

  findings.push({
    id: 'func-sampled-links-and-assets',
    category: 'functionality',
    title:
      checkedResources === 0
        ? 'No Same-Origin Links/Assets Sampled'
        : brokenResources.length === 0
          ? `All ${checkedResources} Sampled Same-Origin Links/Assets Returned Healthy Status`
          : `${brokenResources.length}/${checkedResources} Sampled Same-Origin Links/Assets Broken`,
    status: checkedResources === 0 ? 'INSUFFICIENT_EVIDENCE' : brokenResources.length === 0 ? 'PASS' : 'FAIL',
    severity: brokenResources.length > 0 ? 'HIGH' : 'INFO',
    evidence:
      brokenResources.length > 0
        ? `Broken: ${brokenResources.slice(0, 5).join('; ')}`
        : `Checked ${checkedResources} same-origin URL(s); detected ${htmlAnalysis.interactiveControlsCount} static interactive controls & ${htmlAnalysis.formsCount} form(s).`,
    affectedUrl: finalUrl,
    detectionMethod: 'Passive same-origin HEAD/GET link & asset sampler (SSRF-guarded)',
    recommendation:
      brokenResources.length > 0
        ? 'Fix broken routes and missing assets immediately.'
        : 'Use Local Chromium Runner to verify runtime JS execution, client-side navigation, and interactive flows.',
    limitations: `Cloud passive mode samples up to ${maxLinkChecks} same-origin resources and does NOT click buttons or submit forms on third-party sites.`
  });

  // 7. Optional Google PageSpeed Insights API v5 (Lab + CrUX Field)
  let labMetrics: WebVerifyLabMetrics = {
    source: 'NOT_AVAILABLE',
    ttfbMs,
    fcpMs: null,
    lcpMs: null,
    cls: null,
    tbtMs: null,
    speedIndexMs: null,
    loadTimeMs: null,
    totalTransferBytes: bounded.bytes,
    requestCount: 1 + checkedResources,
    unoptimizedImagesCount: null,
    unusedJsBytesEstimate: null
  };
  let fieldMetrics: WebVerifyFieldMetrics = {
    source: 'NOT_AVAILABLE',
    inpMs: null,
    lcpMs: null,
    cls: null,
    note: 'Real-user CrUX field metrics not queried in passive-only mode; INP is never invented.'
  };

  if (options?.includePsi && !allowLocalTestOrigins?.includes(finalParsed.origin)) {
    const psi = await fetchGooglePsiMetrics(finalUrl, options.psiApiKey, fetchImpl, timeoutMs);
    if (psi.lab) {
      labMetrics = psi.lab;
      findings.push({
        id: 'perf-psi-lab-vitals',
        category: 'performance',
        title: `Google PSI Lighthouse Lab Metrics Captured (LCP=${psi.lab.lcpMs ?? 'n/a'}ms, CLS=${psi.lab.cls ?? 'n/a'})`,
        status: (psi.lab.lcpMs ?? 0) > 4000 || (psi.lab.cls ?? 0) > 0.25 ? 'WARNING' : 'PASS',
        severity: (psi.lab.lcpMs ?? 0) > 4000 ? 'MEDIUM' : 'INFO',
        evidence: `source=GOOGLE_PSI_LIGHTHOUSE_LAB, FCP=${psi.lab.fcpMs}ms, LCP=${psi.lab.lcpMs}ms, CLS=${psi.lab.cls}, TBT=${psi.lab.tbtMs}ms, SpeedIndex=${psi.lab.speedIndexMs}ms`,
        affectedUrl: finalUrl,
        detectionMethod: 'Google PageSpeed Insights API v5 (external attributed provider)',
        recommendation: 'Optimize largest above-the-fold asset and reserve explicit image dimensions to keep LCP < 2.5s and CLS < 0.1.',
        limitations: 'Synthetic mobile lab snapshot from Google PSI; differs from real-user CrUX field data.'
      });
    } else {
      findings.push({
        id: 'perf-psi-lab-vitals',
        category: 'performance',
        title: 'Google PSI Lab Enrichment Not Available',
        status: 'NOT_TESTED',
        severity: 'INFO',
        evidence: psi.note,
        affectedUrl: finalUrl,
        detectionMethod: 'Google PageSpeed Insights API v5',
        recommendation: 'Run AIVOLUTION Local Chromium Runner for deterministic local Lab vitals without shared API rate limits.',
        limitations: 'External free shared quota may rate-limit bursts.'
      });
    }
    if (psi.field) fieldMetrics = psi.field;
  } else {
    // Explicitly mark Chromium-only runtime checks as NOT_TESTED (radical honesty — never fake!)
    findings.push({
      id: 'func-runtime-js-browser',
      category: 'functionality',
      title: 'Real Browser JS Runtime, Console Errors & Interactive Flows (Local Runner Required)',
      status: 'NOT_TESTED',
      severity: 'INFO',
      evidence: 'Cloud Free tier runs passive HTTP/HTML verification only to enforce zero-budget SSRF isolation.',
      affectedUrl: finalUrl,
      detectionMethod: 'Explicit capability boundary disclosure',
      recommendation: 'Run `npx aiv webverify <url>` locally for real Chromium JS/console error capture, 4-viewport screenshots, and authorized acceptance tests.',
      limitations: 'Cloud passive scan does not execute untrusted third-party JavaScript.'
    });
    findings.push({
      id: 'responsive-multi-viewport-visual',
      category: 'responsiveVisual',
      title: '4-Viewport Visual Overflow & Screenshot Diff (Local Runner Required)',
      status: 'NOT_TESTED',
      severity: 'INFO',
      evidence: 'Mobile/Tablet/Laptop/Desktop pixel rendering requires Local Chromium Runner.',
      affectedUrl: finalUrl,
      detectionMethod: 'Explicit capability boundary disclosure',
      recommendation: 'Run `npx aiv webverify <url>` locally to inspect 390px, 768px, 1366px, and 1440px viewports with visual baseline diffing.',
      limitations: 'Passive HTML scan cannot measure computed CSS layout overflow.'
    });
  }

  const summary = computeCategoryScoresAndSummary(findings);
  const recommendations = Array.from(
    new Set(
      findings
        .filter((f) => f.status === 'FAIL' || f.status === 'WARNING')
        .map((f) => f.recommendation)
    )
  ).slice(0, 10);

  const uuid = typeof crypto.randomUUID === 'function' ? crypto.randomUUID().replace(/-/g, '').slice(0, 14) : Date.now().toString(36);
  const reportBase = {
    schemaVersion: 'aivolution.webverify-report/v1' as const,
    reportId: `wv_${uuid}`,
    targetUrl: rawUrl.trim(),
    normalizedUrl: safeTarget.normalizedUrl,
    finalUrl,
    scope,
    environment: {
      analyzerVersion: WEBVERIFY_ANALYZER_VERSION,
      executionMode: 'CLOUD_PASSIVE' as const,
      browser: 'None (Passive Edge HTTP/DOM Analyzer)',
      userAgent: 'AIVOLUTION-WebVerify/1.1',
      networkProfile: 'Cloudflare Workers Edge / Direct HTTP',
      viewportsTested: [],
      executedAt
    },
    summary,
    httpMetrics,
    labMetrics,
    fieldMetrics,
    responsiveViewports: [],
    functionalAcceptanceResults: [],
    findings,
    recommendations,
    limitations: [
      'Cloud Passive Scan performs safe read-only HTTP/HTTPS, header, HTML, SEO, passive accessibility, and sampled link checks — zero form submissions, logins, or intrusive security testing.',
      'JavaScript execution, console/hydration runtime errors, 4-viewport CSS overflow, and pixel screenshots require AIVOLUTION Local Chromium Runner.',
      'Automated accessibility & SEO checks never guarantee full WCAG compliance or search engine ranking.',
      'Real-user INP/CrUX metrics are never fabricated when field observations are unavailable.'
    ],
    privacy: {
      visibility: 'private' as const,
      passiveOnlyOnThirdParty: true,
      promptInjectionSanitized: true
    }
  };

  const reportSha256 = await sha256HexPortable(JSON.stringify(reportBase));
  return {
    ...reportBase,
    integrity: {
      reportSha256,
      trustLevel: 'L3_CLOUD_PASSIVE_VERIFIED',
      proofEligible: summary.passCount > 0 && summary.blockedCount === 0,
      proofId: `aip_wv_${reportSha256.slice(0, 16)}`
    }
  };
}
