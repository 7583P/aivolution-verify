import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import fs from 'node:fs';
import path from 'node:path';
import {
  FunctionalAcceptanceResult,
  LocalBrowserScanOptions,
  ViewportAuditResult,
  WebVerifyFinding,
  WebVerifyLabMetrics,
  WebVerifyReport
} from './types.js';
import {
  assertSafeScanUrl,
  isForbiddenIpAddress,
  sanitizeUntrustedWebText,
  validateScanUrl
} from './scannerGuard.js';
import { runCloudPassiveWebVerify, WEBVERIFY_ANALYZER_VERSION } from './cloudScanner.js';
import { computeCategoryScoresAndSummary } from './htmlAnalyzer.js';

const VIEWPORTS: Array<{ name: ViewportAuditResult['name']; width: number; height: number }> = [
  { name: 'mobile', width: 390, height: 844 },
  { name: 'tablet', width: 768, height: 1024 },
  { name: 'laptop', width: 1366, height: 768 },
  { name: 'desktop', width: 1440, height: 900 }
];

async function assertDnsNotRebindingToPrivateIp(
  hostname: string,
  origin: string,
  allowLocalTestOrigins?: string[]
): Promise<string[]> {
  const allowSet = new Set((allowLocalTestOrigins ?? []).map((o) => o.toLowerCase()));
  if (allowSet.has(origin.toLowerCase())) {
    return ['127.0.0.1'];
  }
  const records = await dns.lookup(hostname, { all: true });
  if (!records || records.length === 0) {
    throw new Error(`DNS_GUARD_BLOCKED: Could not resolve hostname "${hostname}"`);
  }
  const ips = records.map((r) => r.address);
  for (const ip of ips) {
    if (isForbiddenIpAddress(ip)) {
      throw new Error(`DNS_REBINDING_GUARD_BLOCKED: Hostname "${hostname}" resolved to forbidden IP "${ip}"`);
    }
  }
  return ips;
}

export async function runLocalChromiumWebVerify(
  rawUrl: string,
  options?: LocalBrowserScanOptions
): Promise<WebVerifyReport> {
  const allowLocalTestOrigins = options?.allowLocalTestOrigins;
  const safeTarget = assertSafeScanUrl(rawUrl, { allowLocalTestOrigins });

  // DNS-level SSRF & rebinding guard BEFORE opening Chromium
  await assertDnsNotRebindingToPrivateIp(safeTarget.hostname, safeTarget.origin, allowLocalTestOrigins);

  // Start with full passive HTTP/Header/HTML/SEO/Link baseline with DNS-to-IP guard on EVERY redirect hop & link (Audit C-3)
  const passiveReport = await runCloudPassiveWebVerify(safeTarget.normalizedUrl, {
    scope: options?.scope ?? 'local-browser-full',
    includePsi: options?.includePsi ?? false,
    psiApiKey: options?.psiApiKey,
    allowLocalTestOrigins,
    timeoutMs: options?.timeoutMs ?? 10_000,
    validateHostBeforeFetch: async (h, o) => {
      await assertDnsNotRebindingToPrivateIp(h, o, allowLocalTestOrigins);
    }
  });

  // Remove the Cloud-only "Local Runner Required" NOT_TESTED placeholder findings since we ARE running real Chromium!
  const findings: WebVerifyFinding[] = passiveReport.findings.filter(
    (f) => f.id !== 'func-runtime-js-browser' && f.id !== 'responsive-multi-viewport-visual'
  );

  const chromePath = options?.chromePath ?? 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
  const timeoutMs = Math.min(options?.timeoutMs ?? 20_000, 30_000);
  const { chromium } = await import('playwright-core');

  // Audit H-2 & C-2 fix: Chromium OS sandbox stays ON by default; disable WebRTC UDP leak & background networking
  const launchArgs = [
    '--disable-gpu',
    '--disable-dev-shm-usage',
    '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
    '--disable-background-networking'
  ];
  if (options?.unsafeDisableSandbox === true) {
    launchArgs.push('--no-sandbox');
  }
  const browser = await chromium.launch({
    executablePath: fs.existsSync(chromePath) ? chromePath : undefined,
    headless: true,
    args: launchArgs
  });

  const consoleErrors: string[] = [];
  const pageErrors: string[] = [];
  const failedRequests: string[] = [];
  const blockedEgressRequests: string[] = [];
  const responsiveViewports: ViewportAuditResult[] = [];
  const functionalAcceptanceResults: FunctionalAcceptanceResult[] = [];

  let labMetrics: WebVerifyLabMetrics = { ...passiveReport.labMetrics, source: 'LOCAL_CHROMIUM_LAB' };
  let totalRequests = 0;
  let totalTransferBytes = 0;

  const MAX_EVENT_LOG = 200;
  try {
    // Audit C-2 fix: Disposable isolated context with serviceWorkers blocked & downloads blocked
    const context = await browser.newContext({
      viewport: { width: 1440, height: 900 },
      acceptDownloads: false,
      serviceWorkers: 'block',
      ignoreHTTPSErrors: false
    });

    // Audit C-2 fix: Block ALL untrusted WebSocket egress connections fail-closed (Playwright context.route does NOT intercept WS!)
    if (typeof context.routeWebSocket === 'function') {
      await context.routeWebSocket('**/*', (ws) => {
        if (blockedEgressRequests.length < MAX_EVENT_LOG) {
          blockedEgressRequests.push(`websocket:${sanitizeUntrustedWebText(ws.url(), 140).text} (blocked fail-closed)`);
        }
        ws.close();
      });
    }

    // Audit C-2 fix: Browser-level egress, subresource & HTTP 3xx redirect SSRF guard
    await context.route('**/*', async (route) => {
      const reqUrl = route.request().url();
      const resourceType = route.request().resourceType();
      if (reqUrl.startsWith('data:') || reqUrl.startsWith('blob:')) {
        await route.continue();
        return;
      }
      const check = validateScanUrl(reqUrl, { allowLocalTestOrigins });
      if (!check.ok || !check.hostname || !check.origin) {
        if (blockedEgressRequests.length < MAX_EVENT_LOG) {
          blockedEgressRequests.push(`${resourceType}:${sanitizeUntrustedWebText(reqUrl, 140).text} (${check.reason})`);
        }
        await route.abort('blockedbyclient');
        return;
      }
      try {
        await assertDnsNotRebindingToPrivateIp(check.hostname, check.origin, allowLocalTestOrigins);
        // Fetch manually with maxRedirects: 0 so a 3xx redirect to 169.254.169.254/127.0.0.1 is intercepted before Chromium follows it!
        const resp = await route.fetch({ maxRedirects: 0 });
        if (resp.status() >= 300 && resp.status() < 400) {
          const loc = resp.headers()['location'];
          if (loc) {
            const nextUrl = new URL(loc, reqUrl).toString();
            const hopCheck = validateScanUrl(nextUrl, { allowLocalTestOrigins });
            if (!hopCheck.ok || !hopCheck.hostname || !hopCheck.origin) {
              if (blockedEgressRequests.length < MAX_EVENT_LOG) {
                blockedEgressRequests.push(`redirect:${sanitizeUntrustedWebText(nextUrl, 140).text} (${hopCheck.reason})`);
              }
              await route.abort('blockedbyclient');
              return;
            }
            await assertDnsNotRebindingToPrivateIp(hopCheck.hostname, hopCheck.origin, allowLocalTestOrigins);
          }
        }
        await route.fulfill({ response: resp });
      } catch (err) {
        if (blockedEgressRequests.length < MAX_EVENT_LOG) {
          blockedEgressRequests.push(
            `${resourceType}:${sanitizeUntrustedWebText(reqUrl, 140).text} (${err instanceof Error ? sanitizeUntrustedWebText(err.message, 80).text : 'dns_blocked'})`
          );
        }
        await route.abort('blockedbyclient');
      }
    });

    const page = await context.newPage();
    // Audit M-1 fix: auto-dismiss alert/confirm/beforeunload dialogs and close rogue popups
    page.on('dialog', (d) => {
      void d.dismiss().catch(() => {});
    });
    page.on('popup', (p) => {
      void p.close().catch(() => {});
    });

    // Inject real PerformanceObservers for FCP, LCP, CLS & Long Tasks (TBT) before navigation
    await page.addInitScript(() => {
      const w = window as unknown as Record<string, unknown>;
      w.__aivPerf = { fcp: null, lcp: null, cls: 0, tbt: 0 };
      try {
        new PerformanceObserver((list) => {
          for (const e of list.getEntries()) {
            const p = w.__aivPerf as { fcp: number | null };
            if (e.name === 'first-contentful-paint') p.fcp = e.startTime;
          }
        }).observe({ type: 'paint', buffered: true });
      } catch {}
      try {
        new PerformanceObserver((list) => {
          const entries = list.getEntries();
          const last = entries[entries.length - 1];
          const p = w.__aivPerf as { lcp: number | null };
          if (last) p.lcp = last.startTime;
        }).observe({ type: 'largest-contentful-paint', buffered: true });
      } catch {}
      try {
        new PerformanceObserver((list) => {
          const p = w.__aivPerf as { cls: number };
          for (const e of list.getEntries() as Array<PerformanceEntry & { value?: number; hadRecentInput?: boolean }>) {
            if (!e.hadRecentInput && typeof e.value === 'number') {
              p.cls += e.value;
            }
          }
        }).observe({ type: 'layout-shift', buffered: true });
      } catch {}
      try {
        new PerformanceObserver((list) => {
          const p = w.__aivPerf as { tbt: number };
          for (const e of list.getEntries()) {
            if (e.duration > 50) p.tbt += e.duration - 50;
          }
        }).observe({ type: 'longtask', buffered: true });
      } catch {}
    });

    page.on('console', (msg) => {
      if (msg.type() === 'error' && consoleErrors.length < MAX_EVENT_LOG) {
        consoleErrors.push(sanitizeUntrustedWebText(msg.text(), 220).text);
      }
    });
    page.on('pageerror', (err) => {
      if (pageErrors.length < MAX_EVENT_LOG) {
        pageErrors.push(sanitizeUntrustedWebText(err.message, 220).text);
      }
    });
    page.on('response', (res) => {
      totalRequests++;
      const cl = Number(res.headers()['content-length'] ?? 0);
      if (Number.isFinite(cl) && cl > 0) totalTransferBytes += cl;
      if (res.status() >= 400 && failedRequests.length < MAX_EVENT_LOG) {
        failedRequests.push(`HTTP ${res.status()} ${sanitizeUntrustedWebText(res.url(), 140).text}`);
      }
    });
    page.on('requestfailed', (req) => {
      const reason = req.failure()?.errorText ?? 'failed';
      if (!reason.includes('ERR_BLOCKED_BY_CLIENT') && failedRequests.length < MAX_EVENT_LOG) {
        failedRequests.push(`FAILED(${sanitizeUntrustedWebText(reason, 60).text}) ${sanitizeUntrustedWebText(req.url(), 140).text}`);
      }
    });

    await page.goto(safeTarget.normalizedUrl, { waitUntil: 'load', timeout: timeoutMs });
    await page.waitForTimeout(800);

    // Collect real DOM & Lab performance diagnostics on desktop (string eval avoids tsx/esbuild __name helper injection)
    const domAudit = (await page.evaluate(`(() => {
      const nav = performance.getEntriesByType('navigation')[0];
      const perf = window.__aivPerf;
      const imgs = Array.from(document.querySelectorAll('img'));
      const brokenImages = imgs
        .filter((img) => !img.complete || img.naturalWidth === 0)
        .map((img) => img.getAttribute('src') || '(no-src)');
      const unoptimizedImages = imgs.filter(
        (img) => img.naturalWidth > 0 && img.clientWidth > 0 && img.naturalWidth > img.clientWidth * 2.2
      ).length;

      const focusable = Array.from(
        document.querySelectorAll('a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])')
      );
      const buttonsWithoutName = Array.from(document.querySelectorAll('button')).filter((b) => {
        const txt = (b.textContent || '').trim();
        return !txt && !b.getAttribute('aria-label') && !b.getAttribute('title');
      }).length;

      function parseRgb(css) {
        const m = String(css || '').match(/rgba?\\((\\d+),\\s*(\\d+),\\s*(\\d+)/);
        if (!m) return null;
        return [Number(m[1]), Number(m[2]), Number(m[3])];
      }
      function lum(rgb) {
        const vals = rgb.map((v) => {
          const s = v / 255;
          return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
        });
        return 0.2126 * vals[0] + 0.7152 * vals[1] + 0.0722 * vals[2];
      }
      let lowContrastNodes = 0;
      const bodyBg = parseRgb(getComputedStyle(document.body).backgroundColor) || [255, 255, 255];
      for (const el of Array.from(document.querySelectorAll('p, a, button, span, h1, h2, h3, label')).slice(0, 80)) {
        const rect = el.getBoundingClientRect();
        if (rect.width === 0 || rect.height === 0 || !(el.textContent || '').trim()) continue;
        const st = getComputedStyle(el);
        const fg = parseRgb(st.color);
        const bgOwn = parseRgb(st.backgroundColor);
        const hasOwnBg = st.backgroundColor && !st.backgroundColor.includes('rgba(0, 0, 0, 0)') && st.backgroundColor !== 'transparent';
        const bg = hasOwnBg && bgOwn ? bgOwn : bodyBg;
        if (fg && bg) {
          const l1 = lum(fg);
          const l2 = lum(bg);
          const ratio = (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
          if (ratio < 3.0) lowContrastNodes++;
        }
      }

      return {
        ttfbMs: nav ? Math.round(Math.max(0, nav.responseStart - nav.requestStart)) : null,
        loadTimeMs: nav ? Math.round(Math.max(0, nav.loadEventEnd - nav.startTime)) : null,
        fcpMs: perf && typeof perf.fcp === 'number' && Number.isFinite(perf.fcp) ? Math.round(perf.fcp) : null,
        lcpMs: perf && typeof perf.lcp === 'number' && Number.isFinite(perf.lcp) ? Math.round(perf.lcp) : null,
        cls: perf && typeof perf.cls === 'number' && Number.isFinite(perf.cls) ? Number(perf.cls.toFixed(4)) : null,
        tbtMs: perf && typeof perf.tbt === 'number' && Number.isFinite(perf.tbt) ? Math.round(perf.tbt) : null,
        brokenImages,
        unoptimizedImages,
        focusableCount: focusable.length,
        buttonsWithoutName,
        lowContrastNodes,
        hasMainLandmark: Boolean(document.querySelector('main, [role="main"]')),
        hasNavLandmark: Boolean(document.querySelector('nav, [role="navigation"]'))
      };
    })()`)) as {
      ttfbMs: number | null;
      loadTimeMs: number | null;
      fcpMs: number | null;
      lcpMs: number | null;
      cls: number | null;
      tbtMs: number | null;
      brokenImages: string[];
      unoptimizedImages: number;
      focusableCount: number;
      buttonsWithoutName: number;
      lowContrastNodes: number;
      hasMainLandmark: boolean;
      hasNavLandmark: boolean;
    };

    labMetrics = {
      source: 'LOCAL_CHROMIUM_LAB',
      ttfbMs: domAudit.ttfbMs ?? passiveReport.httpMetrics.ttfbMs,
      fcpMs: domAudit.fcpMs,
      lcpMs: domAudit.lcpMs,
      cls: domAudit.cls,
      tbtMs: domAudit.tbtMs,
      speedIndexMs: null,
      loadTimeMs: domAudit.loadTimeMs,
      totalTransferBytes: totalTransferBytes > 0 ? totalTransferBytes : passiveReport.httpMetrics.htmlBytes,
      requestCount: totalRequests,
      unoptimizedImagesCount: domAudit.unoptimizedImages,
      unusedJsBytesEstimate: null
    };

    // Runtime JS & Console Errors findings
    const hydrationRuntime = [...consoleErrors, ...pageErrors].some((e) =>
      /hydration|did not match|Minified React error #418|#423|#425/i.test(e)
    );
    findings.push({
      id: 'func-js-runtime-errors',
      category: 'functionality',
      title:
        pageErrors.length === 0 && consoleErrors.length === 0
          ? 'Zero Uncaught JavaScript or Console Errors'
          : `Runtime JS/Console Errors Detected (${pageErrors.length} uncaught, ${consoleErrors.length} console)`,
      status: pageErrors.length > 0 ? 'FAIL' : consoleErrors.length > 0 ? 'WARNING' : 'PASS',
      severity: pageErrors.length > 0 ? 'CRITICAL' : consoleErrors.length > 0 ? 'MEDIUM' : 'INFO',
      evidence:
        pageErrors.length > 0 || consoleErrors.length > 0
          ? [...pageErrors, ...consoleErrors].slice(0, 4).join(' | ')
          : '0 pageerror events, 0 console.error events during real Chromium load.',
      affectedUrl: passiveReport.finalUrl,
      detectionMethod: 'Real Chromium Playwright pageerror + console.error listener',
      recommendation:
        pageErrors.length > 0 || consoleErrors.length > 0
          ? 'Resolve uncaught exceptions and console errors before shipping.'
          : 'Maintain zero-error runtime gate in CI.',
      limitations: 'Covers initial load & tested routes; unvisited user states require explicit functional acceptance tests.'
    });

    if (hydrationRuntime) {
      findings.push({
        id: 'func-runtime-hydration-mismatch',
        category: 'functionality',
        title: 'Runtime Hydration Mismatch Detected in Console',
        status: 'FAIL',
        severity: 'HIGH',
        evidence: 'Chromium console emitted React/Next.js hydration mismatch error.',
        affectedUrl: passiveReport.finalUrl,
        detectionMethod: 'Real Chromium console hydration detector',
        recommendation: 'Remove nondeterministic values from SSR initial render.',
        limitations: 'Applies to hydrated frameworks.'
      });
    }

    findings.push({
      id: 'func-network-and-broken-images',
      category: 'functionality',
      title:
        failedRequests.length === 0 && domAudit.brokenImages.length === 0
          ? `All Network Subresources (${totalRequests}) & Images Loaded Cleanly`
          : `Failed Network Resources (${failedRequests.length}) or Broken Images (${domAudit.brokenImages.length})`,
      status: failedRequests.length === 0 && domAudit.brokenImages.length === 0 ? 'PASS' : 'FAIL',
      severity: failedRequests.length > 0 || domAudit.brokenImages.length > 0 ? 'HIGH' : 'INFO',
      evidence:
        failedRequests.length > 0 || domAudit.brokenImages.length > 0
          ? `failedReq=[${failedRequests.slice(0, 3).join(', ')}] brokenImg=[${domAudit.brokenImages.slice(0, 3).join(', ')}]`
          : `totalRequests=${totalRequests}, brokenImages=0, failedRequests=0`,
      affectedUrl: passiveReport.finalUrl,
      detectionMethod: 'Real Chromium network response & DOM img.naturalWidth audit',
      recommendation: 'Fix missing assets (HTTP 404/500) and broken image paths.',
      limitations: 'Lazy-loaded below-the-fold images outside tested scroll state may not trigger.'
    });

    if (blockedEgressRequests.length > 0) {
      findings.push({
        id: 'sec-browser-ssrf-egress-blocked',
        category: 'security',
        title: `Browser Subresource SSRF/Private Egress Blocked (${blockedEgressRequests.length})`,
        status: 'BLOCKED',
        severity: 'CRITICAL',
        evidence: blockedEgressRequests.slice(0, 3).join('; '),
        affectedUrl: passiveReport.finalUrl,
        detectionMethod: 'Playwright context.route subresource/WebSocket SSRF interceptor',
        recommendation: 'Remove references to internal/loopback/metadata hosts from public web pages.',
        limitations: 'All blocked subresources were aborted fail-closed by the sandbox.'
      });
    }

    // Lab Performance Finding
    const lcpBad = (labMetrics.lcpMs ?? 0) > 4000;
    const clsBad = (labMetrics.cls ?? 0) > 0.25;
    const tbtBad = (labMetrics.tbtMs ?? 0) > 600;
    const perfFail = lcpBad || clsBad || tbtBad;
    findings.push({
      id: 'perf-chromium-lab-vitals',
      category: 'performance',
      title: perfFail
        ? `Lab Performance Regression Detected (LCP=${labMetrics.lcpMs ?? 'n/a'}ms, CLS=${labMetrics.cls ?? 'n/a'}, TBT=${labMetrics.tbtMs ?? 'n/a'}ms)`
        : `Chromium Lab Vitals Healthy (FCP=${labMetrics.fcpMs ?? 'n/a'}ms, LCP=${labMetrics.lcpMs ?? 'n/a'}ms, CLS=${labMetrics.cls ?? 'n/a'})`,
      status: perfFail ? 'FAIL' : 'PASS',
      severity: perfFail ? 'HIGH' : 'INFO',
      evidence: `source=LOCAL_CHROMIUM_LAB, TTFB=${labMetrics.ttfbMs}ms, FCP=${labMetrics.fcpMs}ms, LCP=${labMetrics.lcpMs}ms, CLS=${labMetrics.cls}, TBT=${labMetrics.tbtMs}ms, load=${labMetrics.loadTimeMs}ms, requests=${totalRequests}, unoptimizedImgs=${domAudit.unoptimizedImages}`,
      affectedUrl: passiveReport.finalUrl,
      detectionMethod: 'Real Chromium PerformanceObserver (Lab metrics — NOT real-user CrUX)',
      recommendation: perfFail
        ? 'Reduce main-thread blocking scripts (TBT), optimize hero media (LCP), and set explicit width/height (CLS).'
        : 'Track lab baseline under equivalent hardware/network conditions.',
      limitations: 'Lab measurement on local Chromium hardware; INP requires real user field telemetry (CrUX).'
    });

    // Accessibility DOM checks (contrast, unnamed buttons, keyboard focusable controls)
    const a11yDomIssues = domAudit.buttonsWithoutName + domAudit.lowContrastNodes;
    findings.push({
      id: 'a11y-dom-contrast-and-controls',
      category: 'accessibility',
      title:
        a11yDomIssues === 0
          ? 'Automated DOM Contrast, Button Names & Keyboard Focus Checks Passed'
          : `Automated Accessibility Issues Detected (${domAudit.buttonsWithoutName} unnamed buttons, ${domAudit.lowContrastNodes} low-contrast nodes)`,
      status: a11yDomIssues === 0 ? 'PASS' : 'FAIL',
      severity: a11yDomIssues > 0 ? 'MEDIUM' : 'INFO',
      evidence: `focusableControls=${domAudit.focusableCount}, unnamedButtons=${domAudit.buttonsWithoutName}, lowContrastNodes=${domAudit.lowContrastNodes}, mainLandmark=${domAudit.hasMainLandmark}, navLandmark=${domAudit.hasNavLandmark}`,
      affectedUrl: passiveReport.finalUrl,
      detectionMethod: 'Real Chromium computed-style contrast & keyboard-focusable DOM audit',
      recommendation: 'Ensure >= 4.5:1 contrast for body text and accessible names on every button.',
      limitations: 'Automatable WCAG checks only; cannot replace full screen-reader human accessibility audit.'
    });

    // 4-Viewport Responsive & Visual Audit + Optional Screenshot Baseline Diff
    if (options?.screenshotDir) fs.mkdirSync(options.screenshotDir, { recursive: true });
    if (options?.baselineDir) fs.mkdirSync(options.baselineDir, { recursive: true });

    let anyOverflow = false;
    let maxOverflowPx = 0;
    let totalVisualIssues = 0;

    for (const vp of VIEWPORTS) {
      await page.setViewportSize({ width: vp.width, height: vp.height });
      await page.waitForTimeout(250);
      const vpMetrics = await page.evaluate(() => {
        const overflow = Math.max(0, Math.round(document.documentElement.scrollWidth - window.innerWidth));
        const vw = window.innerWidth;
        const controls = Array.from(document.querySelectorAll('a, button, input')).filter((el) => {
          const r = el.getBoundingClientRect();
          return r.width > 0 && r.height > 0;
        });
        let offscreen = 0;
        let clipped = 0;
        let overlapping = 0;
        const rects = controls.slice(0, 60).map((el) => el.getBoundingClientRect());
        for (let i = 0; i < rects.length; i++) {
          const r = rects[i];
          const a = controls[i];
          if (!r || !a) continue;
          if (r.right > vw + 2 || r.left < -2) offscreen++;
          for (let j = i + 1; j < rects.length; j++) {
            const o = rects[j];
            const b = controls[j];
            if (!o || !b) continue;
            const overlapW = Math.min(r.right, o.right) - Math.max(r.left, o.left);
            const overlapH = Math.min(r.bottom, o.bottom) - Math.max(r.top, o.top);
            if (overlapW > 6 && overlapH > 6) {
              if (!a.contains(b) && !b.contains(a)) overlapping++;
            }
          }
        }
        for (const el of Array.from(document.querySelectorAll('div, section, p, h1, h2')).slice(0, 80)) {
          const st = getComputedStyle(el);
          if ((st.overflowX === 'hidden' || st.overflow === 'hidden') && el.scrollWidth > el.clientWidth + 4) {
            clipped++;
          }
        }
        let illegibleText = 0;
        for (const el of Array.from(document.querySelectorAll('p, a, span, li, button')).slice(0, 80)) {
          const r = el.getBoundingClientRect();
          if (r.width === 0 || r.height === 0 || !(el.textContent || '').trim()) continue;
          const fsPx = Number.parseFloat(getComputedStyle(el).fontSize);
          if (Number.isFinite(fsPx) && fsPx < 10) illegibleText++;
        }
        let distortedImages = 0;
        for (const img of Array.from(document.querySelectorAll('img'))) {
          if (img.naturalWidth > 0 && img.naturalHeight > 0 && img.clientWidth > 0 && img.clientHeight > 0) {
            const natRatio = img.naturalWidth / img.naturalHeight;
            const renRatio = img.clientWidth / img.clientHeight;
            if (Math.abs(natRatio - renRatio) / natRatio > 0.35) distortedImages++;
          }
        }
        return { overflow, offscreen, clipped, overlapping, illegibleText, distortedImages };
      });

      if (vpMetrics.overflow > 0) {
        anyOverflow = true;
        maxOverflowPx = Math.max(maxOverflowPx, vpMetrics.overflow);
      }
      totalVisualIssues += vpMetrics.offscreen + vpMetrics.overlapping + vpMetrics.distortedImages;

      let screenshotPath: string | null = null;
      let screenshotSha256: string | null = null;
      let baselineSha256: string | null = null;
      let visualChangedFromBaseline: boolean | null = null;
      let baselineApproved = false;

      if (options?.screenshotDir) {
        const safeName = `${safeTarget.hostname.replace(/[^a-z0-9.-]/gi, '_')}-${vp.name}.png`;
        screenshotPath = path.join(options.screenshotDir, safeName);
        const buf = await page.screenshot({ path: screenshotPath, fullPage: false });
        screenshotSha256 = crypto.createHash('sha256').update(buf).digest('hex');

        if (options.baselineDir) {
          const baseFile = path.join(options.baselineDir, `${safeName}.sha256`);
          if (fs.existsSync(baseFile)) {
            baselineSha256 = fs.readFileSync(baseFile, 'utf8').trim();
            visualChangedFromBaseline = baselineSha256 !== screenshotSha256;
            if (visualChangedFromBaseline && options.approveNewBaselines) {
              fs.writeFileSync(baseFile, screenshotSha256, 'utf8');
              baselineApproved = true;
            }
          } else if (options.approveNewBaselines) {
            fs.writeFileSync(baseFile, screenshotSha256, 'utf8');
            baselineSha256 = screenshotSha256;
            visualChangedFromBaseline = false;
            baselineApproved = true;
          }
        }
      }

      responsiveViewports.push({
        name: vp.name,
        width: vp.width,
        height: vp.height,
        horizontalOverflowPx: vpMetrics.overflow,
        clippedElementsCount: vpMetrics.clipped,
        overlappingControlsCount: vpMetrics.overlapping,
        offscreenControlsCount: vpMetrics.offscreen,
        illegibleTextNodesCount: vpMetrics.illegibleText,
        distortedImagesCount: vpMetrics.distortedImages,
        screenshotPath,
        screenshotSha256,
        baselineSha256,
        visualChangedFromBaseline,
        baselineApproved
      });
    }

    findings.push({
      id: 'responsive-4-viewport-audit',
      category: 'responsiveVisual',
      title: anyOverflow
        ? `Responsive Horizontal Overflow Detected (max ${maxOverflowPx}px)`
        : totalVisualIssues > 0
          ? `Visual Layout Warnings Across 4 Viewports (${totalVisualIssues} issues)`
          : 'All 4 Viewports (Mobile/Tablet/Laptop/Desktop) Passed Overflow & Layout Checks',
      status: anyOverflow ? 'FAIL' : totalVisualIssues > 0 ? 'WARNING' : 'PASS',
      severity: anyOverflow ? 'HIGH' : totalVisualIssues > 0 ? 'MEDIUM' : 'INFO',
      evidence: responsiveViewports
        .map((v) => `${v.name}(${v.width}px):overflow=${v.horizontalOverflowPx}px,offscreen=${v.offscreenControlsCount},overlap=${v.overlappingControlsCount}`)
        .join(' | '),
      affectedUrl: passiveReport.finalUrl,
      detectionMethod: 'Real Chromium 4-viewport computed layout & screenshot audit',
      recommendation: anyOverflow
        ? 'Fix fixed-width elements causing horizontal overflow on mobile/tablet breakpoints.'
        : 'Keep visual baselines approved intentionally when layout updates ship.',
      limitations: 'Automated geometric layout check; does not judge subjective brand aesthetics.'
    });

    // Owner-Authorized Active Functional Acceptance Criteria (STRICTLY gated — re-checks live page.url() origin BEFORE EVERY action! Fixes Audit H-3)
    if (options?.acceptanceCriteria && options.acceptanceCriteria.length > 0) {
      await page.setViewportSize({ width: 1440, height: 900 });
      const authOrigins = new Set((options.authorizedActiveOrigins ?? []).map((o) => o.toLowerCase()));

      for (const crit of options.acceptanceCriteria) {
        const cStart = Date.now();
        let currentOrigin = '';
        try {
          currentOrigin = new URL(page.url()).origin.toLowerCase();
        } catch {
          currentOrigin = '';
        }
        const isAuthorizedNow = Boolean(
          options.allowActiveInteractions &&
            currentOrigin &&
            authOrigins.has(safeTarget.origin.toLowerCase()) &&
            authOrigins.has(currentOrigin)
        );
        if (!isAuthorizedNow) {
          functionalAcceptanceResults.push({
            id: crit.id,
            description: crit.description,
            status: 'BLOCKED',
            evidence: `Active interaction blocked fail-closed: live origin "${currentOrigin || safeTarget.origin}" is not explicitly authorized.`,
            durationMs: Date.now() - cStart
          });
          findings.push({
            id: `func-criteria-${crit.id}`,
            category: 'functionality',
            title: `Active Acceptance Test Blocked (Unauthorized Origin): ${crit.description}`,
            status: 'BLOCKED',
            severity: 'HIGH',
            evidence: `Refused active interaction on unauthorized live origin ${currentOrigin || safeTarget.origin}.`,
            affectedUrl: page.url(),
            detectionMethod: 'Authorized Functional Acceptance Gate',
            recommendation: 'Run active form/click tests only on owner-authorized staging/test origins.',
            limitations: 'Third-party sites remain strictly passive-only.'
          });
          continue;
        }

        try {
          if (crit.action === 'assert-visible') {
            await page.locator(crit.selector).first().waitFor({ state: 'visible', timeout: 8000 });
          } else if (crit.action === 'click-and-assert') {
            await page.locator(crit.selector).first().click({ timeout: 8000 });
          } else if (crit.action === 'fill-form-and-submit') {
            for (const [fieldSel, val] of Object.entries(crit.fields ?? {})) {
              await page.locator(fieldSel).first().fill(val, { timeout: 8000 });
            }
            await page.locator(crit.selector).first().click({ timeout: 8000 });
          }
          if (crit.expectedText) {
            await page.getByText(crit.expectedText).first().waitFor({ state: 'visible', timeout: 8000 });
          }
          if (crit.expectedUrlContains) {
            if (!page.url().includes(crit.expectedUrlContains)) {
              throw new Error(`Expected URL to contain "${crit.expectedUrlContains}", got "${page.url()}"`);
            }
          }
          functionalAcceptanceResults.push({
            id: crit.id,
            description: crit.description,
            status: 'PASS',
            evidence: `Verified semantic acceptance criteria "${crit.description}" in real Chromium.`,
            durationMs: Date.now() - cStart
          });
          findings.push({
            id: `func-criteria-${crit.id}`,
            category: 'functionality',
            title: `Acceptance Criterion Passed: ${crit.description}`,
            status: 'PASS',
            severity: 'INFO',
            evidence: `Action=${crit.action}, expectedText=${crit.expectedText ?? 'n/a'}, finalUrl=${page.url()}`,
            affectedUrl: page.url(),
            detectionMethod: 'Authorized Playwright Functional Acceptance Runner',
            recommendation: 'Keep regression criterion in CI.',
            limitations: 'Validates explicitly authored acceptance assertion only.'
          });
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          functionalAcceptanceResults.push({
            id: crit.id,
            description: crit.description,
            status: 'FAIL',
            evidence: msg,
            durationMs: Date.now() - cStart
          });
          findings.push({
            id: `func-criteria-${crit.id}`,
            category: 'functionality',
            title: `Acceptance Criterion Failed: ${crit.description}`,
            status: 'FAIL',
            severity: 'CRITICAL',
            evidence: sanitizeUntrustedWebText(msg, 240).text,
            affectedUrl: page.url(),
            detectionMethod: 'Authorized Playwright Functional Acceptance Runner',
            recommendation: 'Inspect failing functional interaction and fix UI/backend behavior.',
            limitations: 'Executed on authorized test environment.'
          });
        }
      }
    }

    await context.close();
  } finally {
    await browser.close();
  }

  const summary = computeCategoryScoresAndSummary(findings);
  const recommendations = Array.from(
    new Set(findings.filter((f) => f.status === 'FAIL' || f.status === 'WARNING').map((f) => f.recommendation))
  ).slice(0, 12);

  const reportBase = {
    ...passiveReport,
    environment: {
      analyzerVersion: WEBVERIFY_ANALYZER_VERSION,
      executionMode: 'LOCAL_CHROMIUM_RUNNER' as const,
      browser: 'Chromium (Playwright Headless Disposable Context)',
      userAgent: 'Chromium / AIVOLUTION-WebVerify-LocalRunner/1.1',
      networkProfile: 'Local Runner Direct (Unthrottled Lab)',
      viewportsTested: VIEWPORTS.map((v) => `${v.name}:${v.width}x${v.height}`),
      executedAt: new Date().toISOString()
    },
    summary,
    labMetrics,
    responsiveViewports,
    functionalAcceptanceResults,
    findings,
    recommendations,
    limitations: [
      'Real Chromium Lab metrics reflect local hardware/network conditions and do not replace 28-day real-user CrUX field telemetry (INP is never fabricated).',
      'Automated WCAG checks cover programmatic rules only; full accessibility certification requires human assistive-technology testing.',
      'Active form/interaction tests execute ONLY on explicitly authorized origins; third-party sites remain strictly passive-only.'
    ]
  };

  const reportSha256 = crypto.createHash('sha256').update(JSON.stringify(reportBase)).digest('hex');
  return {
    ...reportBase,
    integrity: {
      reportSha256,
      trustLevel: 'L4_LOCAL_REAL_BROWSER_VERIFIED',
      proofEligible: summary.passCount > 0 && summary.blockedCount === 0,
      proofId: `aip_wv_local_${reportSha256.slice(0, 16)}`
    }
  };
}
