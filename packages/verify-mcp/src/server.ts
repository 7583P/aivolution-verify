#!/usr/bin/env node
import { AivolutionVerifyMcpHandler, McpJsonRpcRequest } from './index.js';

const MAX_LINE_BYTES = 512_000;
const token = process.env.AIV_MCP_TOKEN ?? '';
const projectRoot = process.env.AIV_PROJECT_ROOT || process.cwd();
const requireMetaToken = process.env.AIV_MCP_REQUIRE_META_TOKEN === 'true';

let handler: AivolutionVerifyMcpHandler;
try {
  handler = new AivolutionVerifyMcpHandler({
    projectRoot,
    requiredToken: token,
    stdioEnvAuthenticated: !requireMetaToken
  });
} catch (err) {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(3);
}

/**
 * Audit V07-M1 fix: stream-bounded line reader with sequential backpressure
 * (eliminates unbounded readline memory buffering and unbounded concurrent async dispatch).
 */
let buffer = '';
let oversized = false;
let processing: Promise<void> = Promise.resolve();

async function processLine(rawLine: string): Promise<void> {
  const trimmed = rawLine.trim();
  if (!trimmed) return;
  try {
    const req = JSON.parse(trimmed) as McpJsonRpcRequest;
    // Per JSON-RPC 2.0 & MCP spec, notifications (no id) must not receive a response on stdout.
    if (req && req.id === undefined && typeof req.method === 'string' && req.method.startsWith('notifications/')) {
      return;
    }
    const res = await handler.handleRequest(req);
    process.stdout.write(`${JSON.stringify(res)}\n`);
  } catch {
    process.stdout.write(
      `${JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error.' } })}\n`
    );
  }
}

process.stdin.setEncoding('utf8');
process.stdin.on('data', (chunk: string) => {
  for (let i = 0; i < chunk.length; i++) {
    const ch = chunk[i]!;
    if (ch === '\n') {
      if (oversized) {
        oversized = false;
        buffer = '';
        process.stdout.write(
          `${JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Payload exceeds 512 KB MCP bound.' } })}\n`
        );
      } else {
        const line = buffer;
        buffer = '';
        processing = processing.then(() => processLine(line));
      }
    } else if (!oversized) {
      if (buffer.length >= MAX_LINE_BYTES) {
        oversized = true;
        buffer = '';
      } else {
        buffer += ch;
      }
    }
  }
});
