import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  AIVOLUTION_MCP_TOOLS,
  AIVOLUTION_MCP_TOOL_HANDLERS,
  AivolutionVerifyMcpHandler
} from '../dist/index.js';
import {
  computePoiScore,
  createIntelligenceProof,
  generatePoiSigner,
  runArtifactIntegrityVerifier,
  runBuildVerifier,
  runSecurityVerifier,
  runTestVerifier,
  sha256Hex
} from '@aivolution-verify/poi';
import {
  createAgentManifest,
  createDefaultWalletPolicy
} from '@aivolution-verify/agent-economy';

const TEST_TOKEN = 'aiv_mcp_test_token_v16_hardened_32ch';

async function createSampleProof() {
  const signer = await generatePoiSigner();
  const sha = await sha256Hex('sample-binary-v16');
  const artifacts = [{ path: 'dist/index.js', sha256: sha, sizeBytes: 17, role: 'build_output' }];
  const build = runBuildVerifier({ exitCode: 0, errorCount: 0, warningCount: 0, durationMs: 1200, artifactsProduced: 1 });
  const tests = runTestVerifier({
    format: 'junit',
    rawContent: '<testsuite name="core" tests="2" failures="0"><testcase name="a"/><testcase name="b"/></testsuite>'
  });
  const security = runSecurityVerifier({ secretsDetected: 0, sbomPresent: true, sbomComponentCount: 10 });
  const artifactIntegrity = await runArtifactIntegrityVerifier({
    declaredArtifacts: artifacts,
    observedArtifacts: [{ path: 'dist/index.js', sha256: sha, sizeBytes: 17 }]
  });
  const requirements = [
    { id: 'R1', description: 'Build', mandatory: true, status: 'PASS' },
    { id: 'R2', description: 'Tests', mandatory: true, status: 'PASS' }
  ];
  const trustTier = 'CI_ATTESTED';
  const score = computePoiScore({
    results: { build, tests, security, artifactIntegrity },
    requirements,
    trustTier,
    reproducibilityLevel: 'REPRODUCED_LOCAL'
  });
  return createIntelligenceProof({
    taskId: 'task_mcp_suite_001',
    requester: { id: 'req_dev', type: 'human' },
    executor: { id: 'exec_local', type: 'local_runner' },
    verifier: { id: 'verifier_ci', type: 'ci_runner' },
    signer,
    trustTier,
    requirements,
    acceptanceCriteria: ['Build', 'Tests'],
    inputsSha256: await sha256Hex('in-v16'),
    outputsSha256: sha,
    artifacts,
    codeContext: { repository: '7583P/aivolution-verify', commitSha: 'abcdef1234567890', buildId: '1.6.0' },
    environment: { os: 'win32', arch: 'x64', runtime: 'node 22', toolVersions: { poi: '1.6.0' }, isolated: false },
    verificationResults: { build, tests, security, artifactIntegrity },
    score,
    reproducibilityLevel: 'REPRODUCED_LOCAL',
    limitations: ['Deterministic test fixture proof']
  });
}

async function createSampleAgent(endpoint = 'https://aivolution.pages.dev/api/agent-hook') {
  const signer = await generatePoiSigner();
  return createAgentManifest({
    agentId: 'agt_mcp_verifier_01',
    name: 'MCP Deterministic Verifier',
    description: 'Read-only deterministic verification agent',
    ownerId: 'own_matias_dev',
    ownerName: 'Matias Games DEV',
    signer,
    specialization: 'software-verify',
    declaredCapabilities: ['build-verify', 'test-verify'],
    verifiedCapabilities: ['build-verify'],
    authorizedEndpoint: endpoint
  });
}

test('MCP tools/list exposes all 11 tools with explicit boolean standard annotations and strict schemas', async () => {
  const mcp = new AivolutionVerifyMcpHandler({ projectRoot: process.cwd(), requiredToken: TEST_TOKEN });
  const listRes = await mcp.handleRequest({ jsonrpc: '2.0', id: 1, method: 'tools/list' });
  const tools = listRes.result.tools;
  assert.equal(tools.length, 11);
  for (const tool of tools) {
    assert.equal(tool.readOnly, true);
    assert.equal(typeof tool.annotations?.title, 'string');
    assert.equal(tool.annotations.readOnlyHint, true, `${tool.name} must set readOnlyHint=true`);
    assert.equal(tool.annotations.destructiveHint, false, `${tool.name} must set destructiveHint=false`);
    assert.equal(typeof tool.annotations.idempotentHint, 'boolean', `${tool.name} must set boolean idempotentHint`);
    assert.equal(tool.annotations.openWorldHint, false, `${tool.name} must set openWorldHint=false`);
    assert.equal(tool.inputSchema.additionalProperties, false, `${tool.name} must set additionalProperties=false`);
  }
});

test('MCP authentication, prototype pollution, unknown tool, and path traversal protections fail closed', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aiv-mcp-sec-'));
  try {
    fs.writeFileSync(path.join(tmpDir, '.env'), 'SECRET=do_not_read\n', 'utf8');
    assert.throws(() => new AivolutionVerifyMcpHandler({ projectRoot: tmpDir, requiredToken: 'short' }));

    const mcp = new AivolutionVerifyMcpHandler({ projectRoot: tmpDir, requiredToken: TEST_TOKEN });

    const unauth = await mcp.handleRequest({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: { name: 'aiv_verify_proof_offline', arguments: {} }
    });
    assert.equal(unauth.error?.code, -32001);

    const badInit = await mcp.handleRequest({
      jsonrpc: '2.0',
      id: 3,
      method: 'initialize',
      params: { _meta: { authToken: 'wrong_token_1234567890' } }
    });
    assert.equal(badInit.error?.code, -32001);

    const okInit = await mcp.handleRequest({
      jsonrpc: '2.0',
      id: 4,
      method: 'initialize',
      params: { _meta: { authToken: TEST_TOKEN } }
    });
    assert.equal(okInit.result.authenticated, true);
    assert.equal(okInit.result.securityPolicy.externalNetworkAccess, false);
    assert.equal(okInit.result.securityPolicy.filesystemWrites, false);

    const tokenInArgs = await mcp.handleRequest({
      jsonrpc: '2.0',
      id: 5,
      method: 'tools/call',
      params: { name: 'aiv_verify_proof_offline', arguments: { authToken: TEST_TOKEN } }
    });
    assert.match(tokenInArgs.error?.message ?? '', /SECURITY_BLOCK/);

    const protoPayload = JSON.parse('{"results":{"__proto__":{"polluted":true}}}');
    const protoRes = await mcp.handleRequest({
      jsonrpc: '2.0',
      id: 6,
      method: 'tools/call',
      params: { name: 'aiv_evaluate_release_gates', arguments: protoPayload }
    });
    assert.match(protoRes.error?.message ?? '', /SECURITY_BLOCK/);

    const unknownRes = await mcp.handleRequest({
      jsonrpc: '2.0',
      id: 7,
      method: 'tools/call',
      params: { name: 'exec_shell', arguments: {} }
    });
    assert.match(unknownRes.error?.message ?? '', /SECURITY_BLOCK/);

    const travRes = await mcp.handleRequest({
      jsonrpc: '2.0',
      id: 8,
      method: 'tools/call',
      params: { name: 'aiv_verify_proof_offline', arguments: { proofPath: '../../etc/passwd' } }
    });
    assert.ok(travRes.error);

    const envRes = await mcp.handleRequest({
      jsonrpc: '2.0',
      id: 9,
      method: 'tools/call',
      params: { name: 'aiv_verify_test_report', arguments: { format: 'junit', filePath: '.env' } }
    });
    assert.ok(envRes.error);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('All 11 declared MCP tools execute deterministically and enforce cryptographic & SSRF guards', async () => {
  const proof = await createSampleProof();
  const agent = await createSampleAgent('https://aivolution.pages.dev/api/agent-hook');
  const ssrfAgent = { ...agent, authorizedEndpoint: 'http://127.0.0.1:8080/internal' };
  const policy = createDefaultWalletPolicy({
    agentId: agent.agentId,
    ownerId: 'own_matias_dev',
    maxPerTaskAiv: 50,
    humanApprovalThresholdAiv: 20
  });

  const mcp = new AivolutionVerifyMcpHandler({
    projectRoot: process.cwd(),
    requiredToken: TEST_TOKEN,
    walletPolicies: [policy]
  });
  await mcp.handleRequest({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { _meta: { authToken: TEST_TOKEN } } });

  const call = async (name, args) =>
    mcp.handleRequest({ jsonrpc: '2.0', id: name, method: 'tools/call', params: { name, arguments: args } });

  // 1. aiv_verify_proof_offline
  const r1 = await call('aiv_verify_proof_offline', { proof });
  assert.equal(r1.result.structuredContent.valid, true);

  // 2. aiv_inspect_proof
  const r2 = await call('aiv_inspect_proof', { proof });
  assert.equal(r2.result.structuredContent.cryptographicallyValid, true);

  // 3. aiv_evaluate_release_gates
  const r3 = await call('aiv_evaluate_release_gates', {
    policy: 'indie-software-default',
    results: { build: { status: 'PASS', exitCode: 0, errorCount: 0, warningCount: 0, durationMs: 500, issues: [], summary: 'ok' } }
  });
  assert.ok(r3.result.structuredContent);

  // 4. aiv_verify_game_telemetry
  const r4 = await call('aiv_verify_game_telemetry', {
    input: {
      context: {
        gameName: 'TestGame',
        gameVersion: '1.0.0',
        engine: 'Unity 6000.3',
        engineFamily: 'unity',
        platform: 'windows-x64',
        hardwareProfile: { cpu: 'i5', gpu: 'GTX 1650', ramGb: 16, os: 'Windows 11' },
        resolution: '1920x1080',
        graphicsPreset: 'high',
        sceneOrBenchmark: 'BenchmarkScene',
        durationSeconds: 30
      },
      build: { exitCode: 0, errorCount: 0, warningCount: 0, durationMs: 1000 },
      performance: {
        fpsAvg: 62,
        fpsOnePercentLow: 45,
        fpsZeroPointOnePercentLow: 38,
        frameTimeMsAvg: 16.1,
        memoryMbPeak: 512,
        runtimeErrorsCount: 0,
        crashCount: 0
      }
    }
  });
  assert.equal(r4.result.structuredContent.status, 'PASS');

  // 5. aiv_verify_test_report
  const r5 = await call('aiv_verify_test_report', {
    format: 'junit',
    rawContent: '<testsuite name="s" tests="1" failures="0"><testcase name="t1"/></testsuite>'
  });
  assert.equal(r5.result.structuredContent.passed, 1);
  const r5BadFmt = await call('aiv_verify_test_report', { format: 'shell', rawContent: 'x' });
  assert.match(r5BadFmt.error?.message ?? '', /SECURITY_BLOCK/);

  // 6. aiv_export_report
  const r6 = await call('aiv_export_report', { proof, format: 'md', projectName: 'AIVOLUTION', releaseVersion: '1.6.0' });
  assert.equal(r6.result.structuredContent.format, 'md');
  const r6Bad = await call('aiv_export_report', { proof, format: 'exe' });
  assert.match(r6Bad.error?.message ?? '', /SECURITY_BLOCK/);

  // 7. aiv_discover_agents (excludes tampered/SSRF agent)
  const r7 = await call('aiv_discover_agents', {
    candidates: [agent, ssrfAgent],
    specialization: 'software-verify'
  });
  assert.equal(r7.result.structuredContent.total, 1);

  // 8. aiv_get_agent_card
  const r8 = await call('aiv_get_agent_card', { manifest: agent });
  assert.ok(r8.result.structuredContent.a2aAgentCard);
  const r8Ssrf = await call('aiv_get_agent_card', { manifest: ssrfAgent });
  assert.match(r8Ssrf.error?.message ?? '', /SECURITY_BLOCK/);

  // 9. aiv_select_best_agent
  const r9 = await call('aiv_select_best_agent', {
    request: {
      taskId: 't_orch_1',
      requesterId: 'req_1',
      requesterOwnerId: 'own_req',
      specialization: 'software-verify',
      requiredCapabilities: ['build-verify'],
      maxBudgetAiv: 20
    },
    candidates: [agent],
    reputationEvents: []
  });
  assert.ok(r9.result.structuredContent);

  // 10. aiv_create_task_draft
  const r10 = await call('aiv_create_task_draft', {
    taskId: 'task_draft_1',
    title: 'Verify release build',
    description: 'Run deterministic checks',
    specialization: 'software-verify',
    maxBudgetAiv: 15
  });
  assert.equal(r10.result.structuredContent.taskId, 'task_draft_1');

  // 11. aiv_request_settlement_authorization
  const r11 = await call('aiv_request_settlement_authorization', {
    request: {
      requestId: 'req_spend_1',
      agentId: agent.agentId,
      taskId: 'task_draft_1',
      recipientId: 'agt_peer',
      service: 'software-verify',
      amountAiv: 25,
      requestedBy: agent.agentId,
      requestedAt: new Date().toISOString(),
      humanApprovalRecord: { approverId: 'forged', approvedAt: new Date().toISOString(), note: 'spoof' }
    }
  });
  assert.equal(r11.result.structuredContent.settlementExecuted, false);
  assert.equal(r11.result.structuredContent.decision, 'REQUIRES_HUMAN_APPROVAL');

  assert.equal(AIVOLUTION_MCP_TOOLS.length, 11);
  assert.equal(Object.keys(AIVOLUTION_MCP_TOOL_HANDLERS).length, 11);
  for (const t of AIVOLUTION_MCP_TOOLS) {
    assert.equal(typeof AIVOLUTION_MCP_TOOL_HANDLERS[t.name], 'function', `Explicit handler missing for ${t.name}`);
  }
});

test('MCP sliding-window rate limiter blocks runaway LLM loops with -32029 RATE_LIMITED', async () => {
  const mcp = new AivolutionVerifyMcpHandler({
    projectRoot: process.cwd(),
    requiredToken: TEST_TOKEN,
    maxRequestsPerMinute: 3,
    rateLimitWindowMs: 60_000
  });
  const initRes = await mcp.handleRequest({
    jsonrpc: '2.0',
    id: 1,
    method: 'initialize',
    params: { _meta: { authToken: TEST_TOKEN } }
  });
  assert.equal(initRes.result.securityPolicy.rateLimiting.enabled, true);
  assert.equal(initRes.result.securityPolicy.rateLimiting.maxRequestsPerMinute, 3);

  const ok1 = await mcp.handleRequest({
    jsonrpc: '2.0',
    id: 2,
    method: 'tools/call',
    params: { name: 'aiv_verify_test_report', arguments: { format: 'tap', rawContent: '1..1\nok 1\n' } }
  });
  assert.equal(ok1.result.structuredContent.passed, 1);

  const ok2 = await mcp.handleRequest({
    jsonrpc: '2.0',
    id: 3,
    method: 'tools/call',
    params: { name: 'aiv_verify_test_report', arguments: { format: 'tap', rawContent: '1..1\nok 1\n' } }
  });
  assert.equal(ok2.result.structuredContent.passed, 1);

  const blocked = await mcp.handleRequest({
    jsonrpc: '2.0',
    id: 4,
    method: 'tools/call',
    params: { name: 'aiv_verify_test_report', arguments: { format: 'tap', rawContent: '1..1\nok 1\n' } }
  });
  assert.equal(blocked.error?.code, -32029);
  assert.match(blocked.error?.message ?? '', /RATE_LIMITED/);
});

test('MCP stdio process handles standard MCP client lifecycle (initialize, notifications/initialized, ping, tools/list, tools/call)', async () => {
  const { spawn } = await import('node:child_process');
  const serverPath = path.resolve(path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1')), '../dist/server.js');
  const child = spawn(process.execPath, [serverPath], {
    env: { ...process.env, AIV_MCP_TOKEN: TEST_TOKEN, AIV_PROJECT_ROOT: process.cwd() },
    stdio: ['pipe', 'pipe', 'pipe']
  });

  const responses = [];
  let stderr = '';
  child.stderr.on('data', (d) => { stderr += d.toString(); });
  let buf = '';
  child.stdout.on('data', (d) => {
    buf += d.toString();
    let idx;
    while ((idx = buf.indexOf('\n')) !== -1) {
      const line = buf.slice(0, idx).trim();
      buf = buf.slice(idx + 1);
      if (line) responses.push(JSON.parse(line));
    }
  });

  const send = (obj) => child.stdin.write(JSON.stringify(obj) + '\n');
  send({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'qa-client', version: '1.0.0' } } });
  send({ jsonrpc: '2.0', method: 'notifications/initialized' });
  send({ jsonrpc: '2.0', id: 2, method: 'ping' });
  send({ jsonrpc: '2.0', id: 3, method: 'tools/list' });
  send({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'aiv_verify_test_report', arguments: { format: 'tap', rawContent: '1..2\nok 1\nok 2\n' } } });
  child.stdin.end();

  await new Promise((resolve) => child.on('close', resolve));
  assert.equal(stderr, '');
  assert.equal(responses.length, 4, 'notifications/initialized must not emit a stdout response');
  assert.equal(responses[0].id, 1);
  assert.equal(responses[0].result.authenticated, true);
  assert.equal(responses[0].result.serverInfo.version, '1.7.3');
  assert.equal(responses[1].id, 2);
  assert.deepEqual(responses[1].result, {});
  assert.equal(responses[2].id, 3);
  assert.equal(responses[2].result.tools.length, 11);
  assert.equal(responses[3].id, 4);
  assert.equal(responses[3].result.structuredContent.passed, 2);
});

test('MCP strict authenticated execution: AIV_MCP_STRICT_META_AUTH=true, wrong/non-string tokens, and missing token exit 3', async () => {
  const { spawn } = await import('node:child_process');
  const serverPath = path.resolve(path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1')), '../dist/server.js');

  // 1. Missing AIV_MCP_TOKEN fails closed with exit code 3
  const missingEnvChild = spawn(process.execPath, [serverPath], {
    env: { PATH: process.env.PATH, SystemRoot: process.env.SystemRoot },
    stdio: ['pipe', 'pipe', 'pipe']
  });
  let missingErr = '';
  missingEnvChild.stderr.on('data', (d) => { missingErr += d.toString(); });
  const missingExit = await new Promise((resolve) => missingEnvChild.on('close', resolve));
  assert.equal(missingExit, 3);
  assert.match(missingErr, /SECURITY_BLOCK/);

  // 2. Strict _meta.authToken mode over real stdio (also verifies no trailing newline EOF flush!)
  const strictChild = spawn(process.execPath, [serverPath], {
    env: { ...process.env, AIV_MCP_TOKEN: TEST_TOKEN, AIV_MCP_STRICT_META_AUTH: 'true', AIV_PROJECT_ROOT: process.cwd() },
    stdio: ['pipe', 'pipe', 'pipe']
  });
  const responses = [];
  let buf = '';
  strictChild.stdout.on('data', (d) => {
    buf += d.toString();
    let idx;
    while ((idx = buf.indexOf('\n')) !== -1) {
      const line = buf.slice(0, idx).trim();
      buf = buf.slice(idx + 1);
      if (line) responses.push(JSON.parse(line));
    }
  });
  const send = (obj, nl = true) => strictChild.stdin.write(JSON.stringify(obj) + (nl ? '\n' : ''));
  send({ jsonrpc: '2.0', id: 'init_no_meta', method: 'initialize', params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 's', version: '1' } } });
  send({ jsonrpc: '2.0', id: 'call_unauth', method: 'tools/call', params: { name: 'aiv_verify_test_report', arguments: { format: 'tap', rawContent: '1..1\nok 1\n' } } });
  send({ jsonrpc: '2.0', id: 'call_bad_type', method: 'tools/call', params: { name: 'aiv_verify_test_report', _meta: { authToken: null }, arguments: { format: 'tap', rawContent: '1..1\nok 1\n' } } });
  send({ jsonrpc: '2.0', id: 'call_wrong', method: 'tools/call', params: { name: 'aiv_verify_test_report', _meta: { authToken: 'wrong_token_1234567890' }, arguments: { format: 'tap', rawContent: '1..1\nok 1\n' } } });
  send({ jsonrpc: '2.0', id: 'call_ok', method: 'tools/call', params: { name: 'aiv_verify_test_report', _meta: { authToken: TEST_TOKEN }, arguments: { format: 'tap', rawContent: '1..1\nok 1\n' } } }, false);
  strictChild.stdin.end();
  await new Promise((resolve) => strictChild.on('close', resolve));

  const byId = new Map(responses.map((r) => [r.id, r]));
  assert.equal(byId.get('init_no_meta')?.result?.authenticated, false);
  assert.equal(byId.get('call_unauth')?.error?.code, -32001);
  assert.equal(byId.get('call_bad_type')?.error?.code, -32001);
  assert.equal(byId.get('call_wrong')?.error?.code, -32001);
  assert.equal(byId.get('call_ok')?.result?.structuredContent?.passed, 1, 'valid per-call _meta.authToken must succeed even without trailing newline');

  // 3. Even after authenticated initialize, a spoofed/wrong _meta.authToken on tools/call is rejected fail-closed
  const mcp = new AivolutionVerifyMcpHandler({ projectRoot: process.cwd(), requiredToken: TEST_TOKEN, stdioEnvAuthenticated: true });
  await mcp.handleRequest({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
  const badMetaAfterAuth = await mcp.handleRequest({
    jsonrpc: '2.0',
    id: 2,
    method: 'tools/call',
    params: { name: 'aiv_verify_test_report', _meta: { authToken: 'tampered_meta_token_12345' }, arguments: { format: 'tap', rawContent: '1..1\nok 1\n' } }
  });
  assert.equal(badMetaAfterAuth.error?.code, -32001);
  const nullMetaInit = await mcp.handleRequest({
    jsonrpc: '2.0',
    id: 3,
    method: 'initialize',
    params: { _meta: { authToken: null } }
  });
  assert.equal(nullMetaInit.error?.code, -32001);
});

test('MCP stdio enforces 512 KB limit in UTF-8 bytes (multi-byte emoji cannot bypass bound)', async () => {
  const { spawn } = await import('node:child_process');
  const serverPath = path.resolve(path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1')), '../dist/server.js');
  const child = spawn(process.execPath, [serverPath], {
    env: { ...process.env, AIV_MCP_TOKEN: TEST_TOKEN, AIV_PROJECT_ROOT: process.cwd() },
    stdio: ['pipe', 'pipe', 'pipe']
  });
  const responses = [];
  let buf = '';
  child.stdout.on('data', (d) => {
    buf += d.toString();
    let idx;
    while ((idx = buf.indexOf('\n')) !== -1) {
      const line = buf.slice(0, idx).trim();
      buf = buf.slice(idx + 1);
      if (line) responses.push(JSON.parse(line));
    }
  });
  // 200,000 4-byte emoji chars = 200k code points (400k UTF-16 units < 512k), but 800,000 UTF-8 bytes (> 512 KB)
  const bigEmoji = '🔐'.repeat(200_000);
  child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 'big', method: 'tools/call', params: { name: 'aiv_verify_test_report', arguments: { format: 'tap', rawContent: bigEmoji } } }) + '\n');
  child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 'ping', method: 'ping' }) + '\n');
  child.stdin.end();
  await new Promise((resolve) => child.on('close', resolve));

  assert.equal(responses[0]?.error?.code, -32600);
  assert.match(responses[0]?.error?.message ?? '', /512 KB/);
  assert.deepEqual(responses[1]?.result, {}, 'server must recover cleanly after oversized line');
});

test('MCP valid-case & adversarial cryptographic guards across proof, agent, and settlement tools', async () => {
  const proof = await createSampleProof();
  const tamperedProof = { ...proof, outcome: proof.outcome === 'PASS' ? 'REJECTED' : 'PASS' };
  const agent = await createSampleAgent('https://aivolution.pages.dev/api/agent-hook');
  const revokedAgent = { ...agent, status: 'REVOKED', revocation: { revoked: true, revokedAt: new Date().toISOString(), reason: 'test', revokedBy: 'owner' } };
  const policy = createDefaultWalletPolicy({
    agentId: agent.agentId,
    ownerId: 'own_matias_dev',
    maxPerTaskAiv: 50,
    humanApprovalThresholdAiv: 20
  });

  const mcp = new AivolutionVerifyMcpHandler({
    projectRoot: process.cwd(),
    requiredToken: TEST_TOKEN,
    walletPolicies: [policy]
  });
  await mcp.handleRequest({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { _meta: { authToken: TEST_TOKEN } } });
  const call = async (name, args) =>
    mcp.handleRequest({ jsonrpc: '2.0', id: name, method: 'tools/call', params: { name, arguments: args } });

  // Tampered proof: verify reports invalid, inspect refuses elevation, export blocks
  const badVerify = await call('aiv_verify_proof_offline', { proof: tamperedProof });
  assert.equal(badVerify.result.structuredContent.valid, false);
  const badInspect = await call('aiv_inspect_proof', { proof: tamperedProof });
  assert.equal(badInspect.result.structuredContent.cryptographicallyValid, false);
  assert.equal(badInspect.result.structuredContent.outcome, 'REJECTED');
  assert.equal(badInspect.result.structuredContent.v07TrustLevel, 'SELF_REPORTED');
  const badExport = await call('aiv_export_report', { proof: tamperedProof, format: 'html' });
  assert.equal(badExport.error?.code, -32002);
  assert.match(badExport.error?.message ?? '', /SECURITY_BLOCK/);

  // Revoked agent excluded from discovery & rejected by get_agent_card
  const discRevoked = await call('aiv_discover_agents', { candidates: [revokedAgent, agent] });
  assert.equal(discRevoked.result.structuredContent.total, 1);
  const cardRevoked = await call('aiv_get_agent_card', { manifest: revokedAgent });
  assert.equal(cardRevoked.error?.code, -32002);

  // Settlement: approved under threshold vs denied over maxPerTaskAiv vs blocked without policy
  const spendOk = await call('aiv_request_settlement_authorization', {
    request: {
      requestId: 'req_ok',
      agentId: agent.agentId,
      taskId: 't_ok',
      recipientId: 'agt_peer',
      service: 'software-verify',
      amountAiv: 10,
      requestedBy: agent.agentId,
      requestedAt: new Date().toISOString()
    }
  });
  assert.equal(spendOk.result.structuredContent.settlementExecuted, false);
  assert.equal(spendOk.result.structuredContent.decision, 'APPROVED');

  const spendOver = await call('aiv_request_settlement_authorization', {
    request: {
      requestId: 'req_over',
      agentId: agent.agentId,
      taskId: 't_over',
      recipientId: 'agt_peer',
      service: 'software-verify',
      amountAiv: 99,
      requestedBy: agent.agentId,
      requestedAt: new Date().toISOString()
    }
  });
  assert.equal(spendOver.result.structuredContent.decision, 'DENIED');

  const spendNoPolicy = await call('aiv_request_settlement_authorization', {
    request: {
      requestId: 'req_no_pol',
      agentId: 'unknown_agent',
      taskId: 't_np',
      recipientId: 'agt_peer',
      service: 'software-verify',
      amountAiv: 1,
      requestedBy: 'unknown_agent',
      requestedAt: new Date().toISOString()
    }
  });
  assert.match(spendNoPolicy.error?.message ?? '', /SECURITY_BLOCK/);
});
