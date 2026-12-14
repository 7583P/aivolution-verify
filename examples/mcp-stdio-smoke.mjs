import { spawn } from 'node:child_process';
import path from 'node:path';

// Minimal zero-dependency reproducible smoke demo for AIVOLUTION Verify MCP Server (V1.7.1)
const serverPath = path.resolve('packages/verify-mcp/dist/server.js');
const child = spawn(process.execPath, [serverPath], {
  env: {
    ...process.env,
    AIV_MCP_TOKEN: 'demo_local_mcp_token_32chars_0001',
    AIV_PROJECT_ROOT: process.cwd()
  },
  stdio: ['pipe', 'pipe', 'inherit']
});

child.stdout.on('data', (chunk) => process.stdout.write(chunk));
const send = (msg) => child.stdin.write(JSON.stringify(msg) + '\n');
send({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'smoke-demo', version: '1.7.1' } } });
send({ jsonrpc: '2.0', method: 'notifications/initialized' });
send({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
send({
  jsonrpc: '2.0',
  id: 3,
  method: 'tools/call',
  params: {
    name: 'aiv_verify_test_report',
    arguments: { format: 'junit', rawContent: '<testsuite name="demo" tests="2" failures="0"><testcase name="a"/><testcase name="b"/></testsuite>' }
  }
});
child.stdin.end();
