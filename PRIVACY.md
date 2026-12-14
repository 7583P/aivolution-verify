# Privacy Policy — AIVOLUTION Verify Open-Source Core & Local MCP Server

**Effective Date:** 2026-12-13  
**Maintainer / Publisher:** Matias Games DEV (https://aivolution.pages.dev)  
**Full Hosted Privacy Policy:** https://aivolution.pages.dev/privacy

## 1. Local MCP Server (`@aivolution-verify/mcp`) — Zero Data Collection
- **No external network calls:** All 11 MCP tools operate strictly offline (`openWorldHint: false`, `externalNetworkAccess: false`).
- **No telemetry or analytics:** The local MCP server sends zero usage metrics, crash reports, or user prompts to any external server.
- **No filesystem writes:** All 11 tools are strictly read-only (`readOnlyHint: true`, `destructiveHint: false`).
- **Credential isolation:** `AIV_MCP_TOKEN` is verified in-memory via fixed-length SHA-256 constant-time comparison and is never logged, persisted, or transmitted externally. Secret files (`.env*`, `*.pem`, `*.key`) are blocked from reading.

## 2. Local CLI (`@aivolution-verify/verify-cli`)
- Runs 100% locally on your machine. Source code, test reports, and game builds are never uploaded unless you explicitly invoke an external URL or API endpoint.

## 3. Optional Public Web Platform (https://aivolution.pages.dev)
- Public URL scans do not require an account, email, or wallet.
- Aggregate analytics on the hosted site exclude bots/QA/owner traffic, never store PII or raw sensitive URLs in aggregate analytics, and follow a 90-day retention ceiling.
- Contact / privacy requests: https://aivolution.pages.dev/privacy or GitHub Issues at https://github.com/7583P/aivolution-verify/issues.
