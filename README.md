# AIVOLUTION Verify — Open-Source Core (MIT)

[![M8ven Score](https://m8ven.ai/badge/mcp/7583p-aivolution-verify-fhmzwf?v=48d140ec3e3506b28713845f36179885)](https://m8ven.ai/mcp/7583p-aivolution-verify-fhmzwf?s=readme)

> **Created by Matias Games DEV** · *Intelligence creates value. Proof creates trust.*  
> Deterministic verification for websites, GitHub repositories, software, video games (Unity & Godot 4), applications, and AI agents with offline-verifiable `Ed25519 + AIP v0.2 + in-toto/DSSE` proofs — **zero wallet, zero card, zero proprietary code upload required**.

## Live Platform, Product Landings & Trust Center
- **Official Web Platform:** https://aivolution.pages.dev
- **5-Minute Onboarding & Diagnostics:** https://aivolution.pages.dev/onboarding
- **AI Agents & MCP 1.7.3:** https://aivolution.pages.dev/ai-agents
- **Unity GameVerify:** https://aivolution.pages.dev/unity
- **Godot 4 GameVerify:** https://aivolution.pages.dev/godot
- **Universal Verify & URL Intelligence:** https://aivolution.pages.dev/verify
- **Agent Intelligence (Wilson 95% CI):** https://aivolution.pages.dev/intelligence
- **Pricing (Sandbox Proposed Only):** https://aivolution.pages.dev/pricing
- **Public Real Growth Metrics:** https://aivolution.pages.dev/growth
- **Trust Center & M8ven Snapshot:** https://aivolution.pages.dev/trust
- **Privacy Policy:** [PRIVACY.md](./PRIVACY.md) · https://aivolution.pages.dev/privacy
- **Security Policy:** [SECURITY.md](./SECURITY.md)
- **Official MCP Registry Manifest:** [server.json](./server.json) (`io.github.7583P/aivolution-verify`)
- **External MCP Trust Listing:** [M8ven Trust Index — 7583P/aivolution-verify](https://m8ven.ai/mcp/7583p-aivolution-verify-fhmzwf) *(22 PASS · 2 INFO · 0 WARN · 0 FAIL static snapshot on `16b6bfa`)*

## Live Published npm Packages (`@aivolution-verify/*`)
| Package | Live Version | Role |
| :--- | :---: | :--- |
| `@aivolution-verify/mcp` | **`1.7.3`** | Local stdio MCP server (**11 strictly read-only tools**, Official MCP Registry active) |
| `@aivolution-verify/verify-cli` | **`1.7.1`** | Local deterministic CLI runner (`verify`, `proof`, `webverify`) |
| `@aivolution-verify/poi` | **`1.7.1`** | Proof of Intelligence core, Ed25519 + AIP v0.2 + DSSE, GameVerify |
| `@aivolution-verify/agent-economy` | **`1.7.1`** | Agent identity, reputation, dispute engine & measured reliability |
| `@aivolution-verify/webverify` | **`1.7.1`** | SSRF-hardened passive HTML/SEO/WCAG/Security URL analyzer |

## Quickstart (< 2 Minutes · Zero Card · Zero Wallet)
```bash
# Run the 11 read-only MCP verification tools directly from npm
npx --yes @aivolution-verify/mcp@1.7.3

# Or run a deterministic verification gate via CLI
npx --yes @aivolution-verify/verify-cli@1.7.1 verify gates --policy indie-software-default
```

Ready-to-copy client and game-engine examples live in [`./examples/`](./examples/):
- [`mcp-client-config.json`](./examples/mcp-client-config.json)
- [`github-action-verify.yml`](./examples/github-action-verify.yml)
- [`unity-gameverify-example.cs`](./examples/unity-gameverify-example.cs)
- [`godot-gameverify-example.gd`](./examples/godot-gameverify-example.gd)
- [`mcp-stdio-smoke.mjs`](./examples/mcp-stdio-smoke.mjs)

## Universal MCP Client Configuration (Windows / macOS / Linux)
- **VS Code (`.vscode/mcp.json`):** uses `"servers"` root key with `"type": "stdio"`.
- **Claude Desktop & Cursor:** uses `"mcpServers"` root key (`examples/mcp-client-config.json`).
- **Claude Code:** `claude mcp add aivolution-verify -- npx --yes @aivolution-verify/mcp@1.7.3`
- Set `AIV_MCP_TOKEN` (`>= 16` chars) and `AIV_MCP_REQUIRE_META_TOKEN=true` for strict programmatic `_meta.authToken` isolation.

## Honest Public Beta Status & Attribution
- **Created by:** `Matias Games DEV`
- `AIVOLUTION` / `AIV` are provisional working names during public beta.
- **Public Beta Status:** Free (`$0`), billing disabled (`SANDBOX_ONLY_NO_REAL_CHARGE`), `NOT_MAINNET_READY`, `0` paying customers today.
- **Security Transparency:** Automated test suites do not replace an independent third-party human security audit.