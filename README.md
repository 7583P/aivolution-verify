# AIVOLUTION Verify V1.5 — Open-Source Core (MIT · Provisional Codename)

> **Created by Matias Games DEV** · *The Intelligence Revolution* · *The Currency of Verifiable Intelligence*  
> **Intelligence Creates Value. Proof Creates Trust.** · **Agents Work. Proof Verifies. AIV Pays.**  
> Deterministic release gates, offline-verifiable `Ed25519 + AIP v0.2 + in-toto/DSSE` proofs, **WebVerify** (SSRF-hardened passive + local Chromium 4-viewport runner), **AppVerify** (static APK/AAB/EXE/PWA/.NET/Node.js analyzer), **GameVerify Advanced** (Unity/Godot/Unreal/WebGL FPS, 1%/0.1% low & stuttering gates), **Verify CLI**, **TypeScript SDK**, and a local **MCP Server** for Cursor/Claude — **zero wallet, zero card, zero private source upload required**.

## Included MIT Packages
- `packages/webverify`: SSRF-hardened passive HTML/SEO/WCAG/Security analyzer + local Chromium 4-viewport & Lab Core Web Vitals runner + JSON/MD/HTML exporter.
- `packages/appverify`: Deterministic static analyzer for APK, AAB, EXE, PWA, .NET, and Node.js packages.
- `packages/poi`: Proof of Intelligence Core, 6-Level Trust Model (`SELF_REPORTED` -> `HUMAN_REVIEWED`), Offline Ed25519 + AIP v0.2 + DSSE Verifier, and **GameVerify Advanced** engine.
- `packages/verify-cli`: Local deterministic runner (`aiv webverify <url>`, `aiv verify ...`, `aiv proof ...`) blocking path traversal, symlinks, NTFS ADS, and secret files.
- `packages/verify-mcp`: Read-only local Stdio MCP server for Cursor / Claude / AI coding assistants.
- `packages/security`, `packages/tokenomics`, `packages/agent-economy`, `packages/sdk`: Deterministic verification, security guards, economic modeling, and TypeScript SDK.
- `docs/` & `examples/`: Public technical specifications (`WEBVERIFY_SPEC.md`, `APPVERIFY_SPEC.md`, `GAMEVERIFY_ADVANCED_SPEC.md`), GitHub Actions CI gate, and Unity GameVerify JSON fixture.

## Quickstart
```bash
npm install
npm run build
npm run aiv -- webverify https://example.com --mode passive
npm run aiv -- webverify https://example.com --mode chromium
```

## Honest Status & Brand Notice
- **Created by:** `Matias Games DEV` (independent creator brand; no unverified corporate registration).
- `AIVOLUTION` / `AIV` are provisional working codenames during public beta.
- Live Public Beta Workbench (Free Tier, `$0`): https://aivolution-beta.matiasxdfuaqpro910.workers.dev/verify
- Not Mainnet Ready (`NOT_MAINNET_READY`) · Zero real billing (`SANDBOX_ONLY_NO_REAL_CHARGE`).
