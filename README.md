# AIVOLUTION Verify V1.6 — Open-Source Core (MIT)

[[![M8ven Score](https://m8ven.ai/badge/mcp/7583p-aivolution-verify-fhmzwf?v=48d140ec3e3506b28713845f36179885)](https://m8ven.ai/mcp/7583p-aivolution-verify-fhmzwf?s=readme)]

> **Created by Matias Games DEV** · *Intelligence creates value. Proof creates trust.*  
> Deterministic verification for websites, software, video games, applications, and AI agents with offline-verifiable `Ed25519 + AIP v0.2 + in-toto/DSSE` proofs — **zero wallet, zero card, zero proprietary code upload required**.

## Live Platform & Trust Center
- **Official Web Platform:** https://aivolution.pages.dev
- **Universal Verify:** https://aivolution.pages.dev/verify
- **GameVerify Professional:** https://aivolution.pages.dev/gameverify
- **Developer Center:** https://aivolution.pages.dev/developers
- **Trust Center:** https://aivolution.pages.dev/trust
- **External MCP Trust Listing:** [M8ven Trust Index — 7583P/aivolution-verify](https://m8ven.ai/mcp/7583p/aivolution-verify) *(11 read-only MCP tools indexed; publisher claim pending owner verification)*

## Included MIT Packages
- `packages/verify-mcp`: Hardened local Stdio MCP server exposing **11 strictly read-only tools** with explicit MCP standard annotations (`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint`, `openWorldHint: false`), strict JSON Schema (`additionalProperties: false`), transport-only `_meta.authToken`, and full automated test suite (`packages/verify-mcp/test/mcp.test.mjs`).
- `packages/webverify`: SSRF-hardened passive HTML/SEO/WCAG/Security analyzer + local Chromium 4-viewport & Lab Core Web Vitals runner + JSON/MD/HTML exporter.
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
