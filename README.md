# AIVOLUTION Verify V1.7.1 — Open-Source Core (MIT)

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
- **Official MCP Registry Manifest:** [server.json](./server.json) (`io.github.7583P/aivolution-verify`)
- **External MCP Trust Listing:** [M8ven Trust Index — 7583P/aivolution-verify](https://m8ven.ai/mcp/7583p-aivolution-verify-fhmzwf) *(Verified Publisher · Live Monitored · 11 read-only MCP tools)*

## Quickstart (< 5 Minutes · Zero Wallet)
```bash
git clone https://github.com/7583P/aivolution-verify.git
cd aivolution-verify
npm install
npm run build
npm test
npm run aiv -- webverify https://aivolution.pages.dev --mode passive
```

*(Once published to npm under the approved `@aivolution-verify` organization, `npx -y @aivolution-verify/mcp` runs the 11-tool local Stdio MCP server directly on Windows, macOS, and Linux.)*

## Universal MCP Client Configuration (Windows / macOS / Linux)
Set `AIV_MCP_TOKEN` (minimum 16 characters; verified in-memory via constant-time SHA-256) and point your MCP client to `packages/verify-mcp/dist/server.js` (or `npx -y @aivolution-verify/mcp` after npm release):

```json
{
  "mcpServers": {
    "aivolution-verify": {
      "command": "node",
      "args": ["/ABS/PATH/TO/aivolution-verify/packages/verify-mcp/dist/server.js"],
      "env": {
        "AIV_MCP_TOKEN": "replace-with-32-char-local-secret",
        "AIV_PROJECT_ROOT": "/ABS/PATH/TO/YOUR/PROJECT"
      }
    }
  }
}
```

- **VS Code (`.vscode/mcp.json`):** uses `"servers"` root key with `"type": "stdio"`.
- **Claude Desktop & Cursor:** uses `"mcpServers"` root key above.
- **Claude Code:** `claude mcp add aivolution-verify -e AIV_MCP_TOKEN=... -- node /ABS/PATH/packages/verify-mcp/dist/server.js`
- **Gemini CLI (`~/.gemini/settings.json`) & Codex (`~/.codex/config.toml`):** standard stdio server config with `AIV_MCP_TOKEN` env var.

## Included MIT Packages (11 Read-Only MCP Tools)
- `packages/verify-mcp`: Hardened local Stdio MCP server exposing **11 strictly read-only tools** with explicit 1:1 handler dispatch, standard MCP boolean annotations (`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint`, `openWorldHint: false`), strict JSON Schema (`additionalProperties: false`), sliding-window session rate limiting (`-32029`), transport-only `_meta.authToken`, and automated test suite (`packages/verify-mcp/test/mcp.test.mjs`).
- `packages/webverify`: SSRF-hardened Universal URL Intelligence (websites, public GitHub repos, MCP servers, docs, evidence files) + passive HTML/SEO/WCAG/Security analyzer + local Chromium 4-viewport & Lab Core Web Vitals runner + HTML/PDF-print/JSON/Markdown exporters.
- `packages/appverify`: Deterministic static analyzer for APK, AAB, EXE, PWA, .NET, and Node.js packages (never executes untrusted binaries).
- `packages/poi`: Proof of Intelligence Core, 6-Level Trust Model, Offline Ed25519 + AIP v0.2 + DSSE Verifier, and **GameVerify Professional** engine.
- `packages/verify-cli`: Local deterministic runner (`aiv webverify <url>`, `aiv verify ...`, `aiv proof ...`) blocking path traversal, symlinks, NTFS ADS, and secret files.
- `packages/security`, `packages/tokenomics`, `packages/agent-economy`, `packages/sdk`: Deterministic verification, security guards, economic modeling, and TypeScript SDK.

## Honest Status & Attribution
- **Created by:** `Matias Games DEV`
- `AIVOLUTION` / `AIV` are provisional working names during public beta.
- Free Public Beta (`$0`, billing disabled `SANDBOX_ONLY_NO_REAL_CHARGE`, `NOT_MAINNET_READY`).
