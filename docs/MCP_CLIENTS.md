# Universal MCP Client Setup — AIVOLUTION Verify V1.7.1

All 11 tools exposed by `@aivolution/verify-mcp` are strictly read-only (`readOnlyHint: true`, `destructiveHint: false`, `openWorldHint: false`), zero-telemetry, and require **no wallet, no credit card, and no cloud upload**.

Generate a local 32+ character token first:
- **macOS / Linux:** `openssl rand -hex 24`
- **Windows PowerShell:** `-join ((1..32) | ForEach-Object { '{0:x}' -f (Get-Random -Maximum 16) })`

> **Current verified install path:** clone & build from GitHub (`node /ABS/PATH/TO/aivolution-verify/packages/verify-mcp/dist/server.js`). Once npm publication is completed by the maintainer under the approved public package name, `npx -y <package>` will also be supported.

## 1. VS Code (`.vscode/mcp.json`) — Windows / macOS / Linux
```json
{
  "servers": {
    "aivolution-verify": {
      "type": "stdio",
      "command": "node",
      "args": ["${workspaceFolder}/packages/verify-mcp/dist/server.js"],
      "env": {
        "AIV_MCP_TOKEN": "replace-with-32-char-local-secret",
        "AIV_PROJECT_ROOT": "${workspaceFolder}"
      }
    }
  }
}
```

## 2. Claude Desktop
- **Windows:** `%APPDATA%\Claude\claude_desktop_config.json`
- **macOS:** `~/Library/Application Support/Claude/claude_desktop_config.json`
- **Linux:** `~/.config/Claude/claude_desktop_config.json`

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

## 3. Claude Code CLI
```bash
claude mcp add aivolution-verify \
  -e AIV_MCP_TOKEN=replace-with-32-char-local-secret \
  -e AIV_PROJECT_ROOT=/ABS/PATH/TO/YOUR/PROJECT \
  -- node /ABS/PATH/TO/aivolution-verify/packages/verify-mcp/dist/server.js
```

## 4. OpenAI Codex CLI (`~/.codex/config.toml` — verified on `codex-cli 0.177.3`)
```bash
codex mcp add aivolution-verify \
  --env AIV_MCP_TOKEN=replace-with-32-char-local-secret \
  --env AIV_PROJECT_ROOT=/ABS/PATH/TO/YOUR/PROJECT \
  -- node /ABS/PATH/TO/aivolution-verify/packages/verify-mcp/dist/server.js
```

## 5. Gemini CLI (`~/.gemini/settings.json`)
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

## 6. Cursor (`.cursor/mcp.json` or `~/.cursor/mcp.json`)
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

> **Windows path note:** Inside JSON files, escape backslashes (e.g. `C:\\projects\\aivolution-verify\\packages\\verify-mcp\\dist\\server.js`) or use forward slashes (`C:/projects/aivolution-verify/packages/verify-mcp/dist/server.js`).
