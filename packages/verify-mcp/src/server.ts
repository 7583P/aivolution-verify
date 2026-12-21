#!/usr/bin/env node
import { AivolutionVerifyMcpHandler, McpJsonRpcRequest } from './index.js';

const MAX_LINE_BYTES = 512_000;
const token = process.env.AIV_MCP_TOKEN ?? '';
const projectRoot = process.env.AIV_PROJECT_ROOT || process.cwd();
const strictMetaAuth = process.env.AIV_MCP_STRICT_META_AUTH === 'true';

let handler: AivolutionVerifyMcpHandler;
try {
  handler = new AivolutionVerifyMcpHandler({
    projectRoot,
    requiredToken: token,
    stdioEnvAuthenticated: !strictMetaAuth
  });
} catch (err) {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(3);
}

/**
 * Audit V07-M1 + V1.7.2-audit fix: stream-bounded UTF-8 byte line reader with sequential backpressure
 * (counts exact UTF-8 bytes via code points, preventing multi-byte UTF-8 4x memory expansion,
 * and rejects malformed oversized lines cleanly).
 */
let buffer = '';
let bufferBytes = 0;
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
  for (const ch of chunk) {
    if (ch === '\n') {
      if (oversized) {
        oversized = false;
        buffer = '';
        bufferBytes = 0;
        processing = processing.then(async () => {
          process.stdout.write(
            `${JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Payload exceeds 512 KB MCP bound.' } })}\n`
          );
        });
      } else {
        const line = buffer;
        buffer = '';
        bufferBytes = 0;
        processing = processing.then(() => processLine(line));
      }
    } else if (!oversized) {
      const chBytes = Buffer.byteLength(ch, 'utf8');
      if (bufferBytes + chBytes > MAX_LINE_BYTES) {
        oversized = true;
        buffer = '';
        bufferBytes = 0;
      } else {
        buffer += ch;
        bufferBytes += chBytes;
      }
    }
  }
});

process.stdin.on('end', () => {
  if (oversized) {
    oversized = false;
    buffer = '';
    bufferBytes = 0;
    processing = processing.then(async () => {
      process.stdout.write(
        `${JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Payload exceeds 512 KB MCP bound.' } })}\n`
      );
    });
  } else if (buffer.trim().length > 0) {
    const line = buffer;
    buffer = '';
    bufferBytes = 0;
    processing = processing.then(() => processLine(line));
  }
});
