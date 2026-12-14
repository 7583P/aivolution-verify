# AIVOLUTION WebVerify — Technical Specification (V1.1)

> **Created by:** `Matias Games DEV` · **Package:** `@aivolution-verify/webverify` (`1.7.1`)  
> **Public Route:** `/webverify` · **API:** `POST /api/webverify/scan`, `GET /api/webverify/history` · **Budget:** `$0.00 USD`

---

## 1. Hybrid Verification Architecture

AIVOLUTION WebVerify verifies real live URLs without requiring a GitHub repository, wallet, cryptocurrency, or credit card:

1. **Cloud Passive Mode (`CLOUD_PASSIVE` on Cloudflare Workers Free, `$0`):**
   - Real HTTP/HTTPS fetch with manual redirect-hop SSRF validation (`maxRedirects <= 3`), end-to-end timeout enforcement, and `512 KB` bounded body streaming.
   - Audits HTTP status, TTFB, compression, caching, HTTPS/HSTS/CSP/X-Frame-Options/nosniff/Referrer-Policy, per-cookie `Set-Cookie` hardening (`Secure`, `HttpOnly`, `SameSite`), mixed content, exposed secrets in HTML, prompt-injection patterns, SEO (`<title>`, meta description, canonical, Open Graph, JSON-LD, `robots.txt`, `sitemap.xml`), passive WCAG rules (`<html lang>`, viewport zoom lock, heading order, `<img>` alt, form `<label>`), and sampled same-origin broken links/assets.
   - Optional attributed **Google PageSpeed Insights API v5** Lab + 28-day CrUX Field enrichment (never fabricating INP when CrUX is absent).
   - Emits an **Ed25519 Signed Intelligence Proof** (`L3_CLOUD_PASSIVE_VERIFIED`) and stores private-by-default history bound to a per-browser `HttpOnly; Secure; SameSite=Lax` cookie (`aiv_wv_sid`).
2. **Local Chromium Runner (`LOCAL_CHROMIUM_RUNNER` via `@aivolution-verify/webverify/local`):**
   - Executes real headless Chromium in a disposable isolated context (`serviceWorkers: 'block'`, `acceptDownloads: false`, OS sandbox ON by default, WebRTC UDP disabled, WebSocket egress closed, HTTP 3xx subresource redirect interception, DNS-to-IP validation before every hop).
   - Measures real Lab Core Web Vitals (`TTFB`, `FCP`, `LCP`, `CLS`, `TBT`, load time, request count, transfer weight, unoptimized images), uncaught JS `pageerror`s, console/hydration errors, failed network resources, broken images, WCAG DOM contrast/button-name/focus checks, **4-viewport responsive & visual layout audits** (`mobile 390×844`, `tablet 768×1024`, `laptop 1366×768`, `desktop 1440×900`) with SHA-256 visual baseline approval/diffing, and **owner-authorized functional acceptance criteria** strictly gated to authorized origins.

## 2. Six-State Finding Semantics & Non-Compensatory Scoring

Every finding carries an explicit status (`PASS`, `FAIL`, `WARNING`, `NOT_TESTED`, `INSUFFICIENT_EVIDENCE`, `BLOCKED`), severity (`CRITICAL`..`INFO`), concrete evidence, affected URL, detection method, actionable recommendation, and explicit limitations. **Non-compensatory rule:** any `CRITICAL` failure caps the overall score at `<= 49` and blocks release approval regardless of high category averages.

## 3. Exports & Privacy

Exports sanitized **JSON**, **Markdown** (HTML/beacon/pipe/backtick escaped), and **HTML / Print-PDF** (with strict `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';">`). Third-party scans remain strictly passive-only.
