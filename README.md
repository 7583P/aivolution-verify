# AIVOLUTION Verify V1.7 — Open-Source Core (MIT)

[[![M8ven Score](https://m8ven.ai/badge/mcp/7583p-aivolution-verify-fhmzwf?v=48d140ec3e3506b28713845f36179885)](https://m8ven.ai/mcp/7583p-aivolution-verify-fhmzwf?s=readme)]

> **Created by Matias Games DEV** · *Intelligence creates value. Proof creates trust.*  
> Deterministic verification for websites, GitHub repositories, software, video games, applications, and AI agents with offline-verifiable `Ed25519 + AIP v0.2 + in-toto/DSSE` proofs — **zero wallet, zero card, zero proprietary code upload required**.

## Live Platform, Trust Center & Policies
- **Official Web Platform:** https://aivolution.pages.dev
- **Universal Verify & URL Intelligence:** https://aivolution.pages.dev/verify
- **GameVerify Professional:** https://aivolution.pages.dev/gameverify
- **Developer Center:** https://aivolution.pages.dev/developers
- **Trust Center:** https://aivolution.pages.dev/trust
- **FAQ:** https://aivolution.pages.dev/faq
- **Privacy Policy:** [PRIVACY.md](./PRIVACY.md) · https://aivolution.pages.dev/privacy
- **Security Policy:** [SECURITY.md](./SECURITY.md)
- **MCP Registry Manifest:** [server.json](./server.json)
- **External MCP Trust Listing:** [M8ven Trust Index — 7583P/aivolution-verify](https://m8ven.ai/mcp/7583p-aivolution-verify-fhmzwf) *(Verified Publisher · Live Monitored · 11 read-only MCP tools)*

## Included MIT Packages
- `packages/verify-mcp`: Hardened local Stdio MCP server exposing **11 strictly read-only tools** with explicit 1:1 handler bindings (`AIVOLUTION_MCP_TOOL_HANDLERS`), standard MCP boolean annotations (`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint`, `openWorldHint: false`), strict JSON Schema (`additionalProperties: false`), sliding-window session rate limiting (`-32029`), transport-only `_meta.authToken`, and automated test suite (`packages/verify-mcp/test/mcp.test.mjs`).
- `packages/webverify`: SSRF-hardened Universal URL Intelligence (websites, public GitHub repos, MCP servers, docs, evidence files) + passive HTML/SEO/WCAG/Security analyzer + local Chromium 4-viewport & Lab Core Web Vitals runner + HTML/PDF-print/JSON/Markdown exporters.
- `packages/appverify`: Deterministic static analyzer for APK, AAB, EXE, PWA, .NET, and Node.js packages (never executes untrusted binaries).
- `packages/poi`: Proof of Intelligence Core, 6-Level Trust Model, Offline Ed25519 + AIP v0.2 + DSSE Verifier, and **GameVerify Professional** engine.
- `packages/verify-cli`: Local deterministic runner (`aiv webverify <url>`, `aiv verify ...`, `aiv proof ...`) blocking path traversal, symlinks, NTFS ADS, and secret files.
- `packages/security`, `packages/tokenomics`, `packages/agent-economy`, `packages/sdk`: Deterministic verification, security guards, economic modeling, and TypeScript SDK.

## Quickstart (< 5 Minutes)
```bash
npm install
npm run build
npm test
npm run aiv -- webverify https://aivolution.pages.dev --mode passive
```

## Honest Status & Attribution
- **Created by:** `Matias Games DEV`
- `AIVOLUTION` / `AIV` are provisional working names during public beta.
- Free Public Beta (`$0`, billing disabled `SANDBOX_ONLY_NO_REAL_CHARGE`, `NOT_MAINNET_READY`).
