# AIVOLUTION WebVerify — Security Model & 11th Adversarial Audit Remediation (V1.1)

> **Created by:** `Matias Games DEV` · **Audit Status:** **11th Independent Adversarial Security Audit — 16/16 Findings Remediated (`3C / 8H / 4M / 1L` — 100% Closed)**

---

## 1. Threat Model & Fail-Closed Controls

All scanned URLs and returned HTML/headers/JS are treated as **actively hostile**:
1. **SSRF & IP Filtering (`scannerGuard.ts`):** Strict RFC 4291 canonical IPv6 parser (`8×16-bit` hextets) + dotted/octal/hex/decimal IPv4 parser blocking loopback, RFC 1918, CGNAT (`100.64/10`), cloud metadata (`169.254.169.254`, `metadata.google.internal`, `100.100.100.200`), IPv4-mapped/translated, NAT64 (`64:ff9b::/96`), 6to4 (`2002::/16`), Teredo (`2001::/32`), ULA (`fc00::/7`), link-local (`fe80::/10`), trailing dots, non-standard ports, credentials, and non-HTTP(S) schemes.
2. **Browser Egress & DNS Rebinding Isolation (`localBrowserRunner.ts`):** Chromium runs with OS sandbox ON by default, `serviceWorkers: 'block'`, `acceptDownloads: false`, WebRTC UDP disabled, `context.routeWebSocket` closing untrusted WebSockets, `route.fetch({ maxRedirects: 0 })` validating every 3xx hop, DNS-to-IP lookup before every hop/subresource, auto-dismissed dialogs/popups, and capped error arrays (`<= 200`).
3. **Authorized Active Interactions Only:** Active form/click criteria re-validate `new URL(page.url()).origin` immediately before *every* step — blocking redirect-to-third-party hijacks fail-closed.
4. **Cloud Quotas, Cookie Privacy & DoS Hardening (`worker.ts`, `cloudScanner.ts`, `htmlAnalyzer.ts`):** Zero unauthenticated `X-AIV-QA` quota bypass; fail-closed HTTP `503` on D1 quota failure; per-browser `HttpOnly; Secure; SameSite=Lax` cookie (`aiv_wv_sid`) preventing shared-NAT history leaks; rate-limited `/api/webverify/history`; end-to-end timeout covering body streaming (blocking slowloris); linear-time tag stripping (blocking quadratic ReDoS); NFKC + zero-width/BiDi prompt-injection sanitization; shell-safe `buildSafeLocalRunnerCommand`.

## 2. 11th Independent Adversarial Audit Remediation Matrix

| ID | Severity | Finding Summary | Remediation Implemented |
| :--- | :---: | :--- | :--- |
| **V11W-C1** | CRITICAL | Unauthenticated `X-AIV-QA: 1` bypassed D1 quotas | Removed unauthenticated header bypass completely; all callers hit atomic D1 quotas |
| **V11W-C2** | CRITICAL | Chromium WS, 3xx redirect, WebRTC & SW egress gaps | Added `routeWebSocket` close, `maxRedirects: 0` hop validation, `serviceWorkers: 'block'` & WebRTC disable flags |
| **V11W-C3** | CRITICAL | `cloudScanner.ts` lacked DNS-to-IP check on hops in Node | Added `validateHostBeforeFetch` hook wired to `assertDnsNotRebindingToPrivateIp` on every hop & sampled link |
| **V11W-H1** | HIGH | Uncompressed/transition IPv6 (`0::1`, `2002::`, `2001::`) bypass | Replaced prefix checks with canonical RFC 4291 8-hextet parser + full IANA special-purpose bitmasks |
| **V11W-H2** | HIGH | Chromium launched with `--no-sandbox` unconditionally | Removed `--no-sandbox` by default (explicit `unsafeDisableSandbox` opt-in only) |
| **V11W-H3** | HIGH | Active criteria only checked initial origin, not live `page.url()` | Re-verifies live `new URL(page.url()).origin` before every action |
| **V11W-H4** | HIGH | Shared NAT IP `visitor_day_hash` leaked private scan history | Bound history/cache strictly to per-browser `HttpOnly` random cookie `aiv_wv_sid` |
| **V11W-H5** | HIGH | Copy-paste shell injection in `localRunnerCommand` | Added `buildSafeLocalRunnerCommand` stripping shell metacharacters with single-quote framing |
| **V11W-H6** | HIGH | Slowloris body-read hang & quadratic HTML/CSP ReDoS | Kept end-to-end deadline across `readBoundedText`; linear-time tag stripper & `;`-split CSP check |
| **V11W-H7** | HIGH | Markdown viewer XSS & outbound image beacons | Escaped `<`, `>`, `[`, `]`, `(`, `)`, `` ` ``, `*`, `_`, `\`, `|` in `escapeMdCell()` |
| **V11W-H8** | HIGH | Fail-open D1 quota catch & unrate-limited `/history` | Changed quota catch to HTTP `503` fail-closed + applied `poiReadLimiter` to `/history` |
| **V11W-M1..M4 & L1** | MED/LOW | Perf tamper, dialogs, BiDi PI, `includePsi` cache collision, HTML CSP, body cancel, per-cookie `Set-Cookie`, `randomUUID` | All 5 closed cleanly with automated regression coverage in `tests/v11-webverify.test.ts` |
