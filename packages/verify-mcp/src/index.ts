import { createHash, timingSafeEqual } from 'node:crypto';
import {
  AivolutionIntelligenceProof,
  GameVerifyInput,
  RELEASE_GATE_PRESETS,
  ReleaseGatePolicy,
  VerificationResultsBundle,
  buildStructuredReportJson,
  evaluateReleaseGatePolicy,
  exportVerificationReportHtml,
  exportVerificationReportMarkdown,
  getReleaseGatePreset,
  mapLegacyTrustTierToV07,
  runGameVerifier,
  runTestVerifier,
  sanitizeReleaseGatePolicy,
  verifyIntelligenceProof
} from '@aivolution-verify/poi';
import {
  AGENT_ECONOMY_PROTOCOL_VERSION,
  AgentIdentityManifest,
  AgentSpecialization,
  AgentWalletPolicy,
  NETWORK_REGISTRATION_DISCLAIMER,
  ReputationEventV2,
  SpendRequest,
  authorizeAgentSpend,
  createMarketTask,
  exportA2AAgentCard,
  exportErc8004Registration,
  selectBestAgents,
  validateAuthorizedEndpoint,
  verifyAgentManifest
} from '@aivolution-verify/agent-economy';
import { readSafeBoundedTextFile } from '@aivolution-verify/verify-cli';

export interface McpToolAnnotations {
  title: string;
  readOnlyHint: boolean;
  destructiveHint: boolean;
  idempotentHint: boolean;
  openWorldHint: boolean;
}

export interface McpToolDefinition {
  name: string;
  description: string;
  readOnly: true;
  annotations: McpToolAnnotations;
  inputSchema: Record<string, unknown>;
}

export interface McpToolExecutionContext {
  readonly projectRoot: string;
  readonly hostWalletPolicies: ReadonlyMap<string, AgentWalletPolicy>;
}

export type McpToolHandler = (
  args: Record<string, unknown>,
  ctx: McpToolExecutionContext
) => Promise<unknown>;

export interface McpRegisteredToolConfig {
  description: string;
  readOnly: true;
  annotations: McpToolAnnotations;
  inputSchema: Record<string, unknown>;
}

const ALLOWED_TEST_FORMATS = new Set(['junit', 'trx', 'nunit', 'unity', 'vitest', 'playwright', 'tap', 'json']);
const ALLOWED_EXPORT_FORMATS = new Set(['json', 'md', 'html']);
const FORBIDDEN_OBJECT_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const MAX_MCP_ARGS_BYTES = 512_000;
const MAX_MCP_NESTING_DEPTH = 16;

function sanitizeDisplayStr(raw: unknown, fallback: string, maxLen = 160): string {
  if (typeof raw !== 'string') return fallback;
  const cleaned = raw
    .replace(/[\u0000-\u001f\u007f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g, ' ')
    .trim()
    .slice(0, maxLen);
  return cleaned || fallback;
}

function assertSafeValue(val: unknown, depth = 0): void {
  if (depth > MAX_MCP_NESTING_DEPTH) {
    throw new Error(`SECURITY_BLOCK: Argument nesting depth exceeds maximum bound (${MAX_MCP_NESTING_DEPTH}).`);
  }
  if (val === null || val === undefined || typeof val !== 'object') return;
  if (Array.isArray(val)) {
    if (val.length > 2000) {
      throw new Error('SECURITY_BLOCK: Array argument exceeds maximum bound (2000 items).');
    }
    for (const item of val) assertSafeValue(item, depth + 1);
    return;
  }
  const proto = Object.getPrototypeOf(val);
  if (proto !== Object.prototype && proto !== null) {
    throw new Error('SECURITY_BLOCK: Non-plain object rejected.');
  }
  for (const key of Object.keys(val as Record<string, unknown>)) {
    if (FORBIDDEN_OBJECT_KEYS.has(key)) {
      throw new Error(`SECURITY_BLOCK: Forbidden prototype-pollution key '${key}' rejected.`);
    }
    assertSafeValue((val as Record<string, unknown>)[key], depth + 1);
  }
}

function assertToolArgsConform(tool: McpToolDefinition, args: Record<string, unknown>): void {
  assertSafeValue(args, 0);
  if ('authToken' in args) {
    throw new Error('SECURITY_BLOCK: authToken must NEVER be supplied in LLM tool arguments; use _meta.authToken.');
  }
  const schema = tool.inputSchema as { properties?: Record<string, unknown>; required?: string[] };
  const allowedProps = new Set(Object.keys(schema.properties ?? {}));
  for (const key of Object.keys(args)) {
    if (!allowedProps.has(key)) {
      throw new Error(`SECURITY_BLOCK: Unknown argument '${key}' rejected for tool '${tool.name}'.`);
    }
  }
  for (const reqKey of schema.required ?? []) {
    if (args[reqKey] === undefined || args[reqKey] === null) {
      throw new Error(`Missing required argument '${reqKey}' for tool '${tool.name}'.`);
    }
  }
  const serializedLen = Buffer.byteLength(JSON.stringify(args), 'utf8');
  if (serializedLen > MAX_MCP_ARGS_BYTES) {
    throw new Error(`SECURITY_BLOCK: Tool arguments exceed ${MAX_MCP_ARGS_BYTES} bytes bound.`);
  }
}

function loadProofFromArgs(args: Record<string, unknown>, projectRoot: string): AivolutionIntelligenceProof {
  if (typeof args.proofPath === 'string') {
    const raw = readSafeBoundedTextFile(projectRoot, args.proofPath, 256_000);
    const parsed = JSON.parse(raw) as unknown;
    assertSafeValue(parsed, 0);
    return parsed as AivolutionIntelligenceProof;
  }
  if (args.proof && typeof args.proof === 'object') {
    return args.proof as AivolutionIntelligenceProof;
  }
  throw new Error('Either proof object or confined proofPath is required.');
}

/**
 * Single-source-of-truth, zero-dependency read-only MCP tool registry.
 * Enforces strict invariants at registration time so tool metadata, schema,
 * annotations, and isolated handler implementation cannot drift apart.
 */
export class ReadOnlyMcpToolRegistry {
  private readonly entries = new Map<string, { definition: McpToolDefinition; handler: McpToolHandler }>();

  public registerTool(name: string, config: McpRegisteredToolConfig, handler: McpToolHandler): McpToolHandler {
    if (!/^[a-z][a-z0-9_]{2,63}$/.test(name)) {
      throw new Error(`SECURITY_BLOCK: Invalid MCP tool name '${name}'.`);
    }
    if (this.entries.has(name)) {
      throw new Error(`SECURITY_BLOCK: Duplicate MCP tool registration rejected for '${name}'.`);
    }
    if (typeof handler !== 'function') {
      throw new Error(`SECURITY_BLOCK: Handler for tool '${name}' must be a function.`);
    }
    const { readOnlyHint, destructiveHint, idempotentHint, openWorldHint } = config.annotations;
    if (readOnlyHint !== true || destructiveHint !== false || openWorldHint !== false || typeof idempotentHint !== 'boolean') {
      throw new Error(
        `SECURITY_BLOCK: Tool '${name}' violates least-privilege read-only annotation policy.`
      );
    }
    if (config.inputSchema.type !== 'object' || config.inputSchema.additionalProperties !== false) {
      throw new Error(
        `SECURITY_BLOCK: Tool '${name}' inputSchema must be a strict object schema with additionalProperties: false.`
      );
    }
    const definition: McpToolDefinition = Object.freeze({
      name,
      description: config.description,
      readOnly: true,
      annotations: Object.freeze({ ...config.annotations }),
      inputSchema: config.inputSchema
    });
    this.entries.set(name, Object.freeze({ definition, handler }));
    return handler;
  }

  public getDefinition(name: string): McpToolDefinition | undefined {
    return this.entries.get(name)?.definition;
  }

  public getHandler(name: string): McpToolHandler | undefined {
    return this.entries.get(name)?.handler;
  }

  public listDefinitions(): readonly McpToolDefinition[] {
    return Object.freeze(Array.from(this.entries.values(), (entry) => entry.definition));
  }

  public toHandlerMap(): Readonly<Record<string, McpToolHandler>> {
    const map: Record<string, McpToolHandler> = Object.create(null);
    for (const [name, entry] of this.entries) {
      map[name] = entry.handler;
    }
    return Object.freeze(map);
  }
}

/**
 * Creates a frozen, isolated per-invocation read-only execution context so
 * no tool handler can mutate host-pinned wallet policies or leak state across calls.
 */
function createIsolatedToolContext(
  projectRoot: string,
  hostWalletPolicies: Map<string, AgentWalletPolicy>
): McpToolExecutionContext {
  const snapshot: ReadonlyMap<string, AgentWalletPolicy> = Object.freeze({
    get: (key: string) => hostWalletPolicies.get(key),
    has: (key: string) => hostWalletPolicies.has(key),
    keys: () => hostWalletPolicies.keys(),
    values: () => hostWalletPolicies.values(),
    entries: () => hostWalletPolicies.entries(),
    forEach: (cb: (v: AgentWalletPolicy, k: string, m: ReadonlyMap<string, AgentWalletPolicy>) => void) =>
      hostWalletPolicies.forEach((v, k) => cb(v, k, snapshot)),
    [Symbol.iterator]: () => hostWalletPolicies[Symbol.iterator](),
    get size() {
      return hostWalletPolicies.size;
    }
  });
  return Object.freeze({ projectRoot, hostWalletPolicies: snapshot });
}

const server = new ReadOnlyMcpToolRegistry();

/** 1. aiv_verify_proof_offline — read-only cryptographic Ed25519 verification. */
export const handleAivVerifyProofOffline: McpToolHandler = server.registerTool(
  'aiv_verify_proof_offline',
  {
    description: 'Cryptographically verify an AIP v0.1/v0.2 Ed25519 certificate offline (zero shell execution, zero external network).',
    readOnly: true,
    annotations: {
      title: 'Verify AIP Proof Offline',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        proof: { type: 'object', description: 'Inline AIVOLUTION Intelligence Proof JSON object.' },
        proofPath: { type: 'string', maxLength: 512, description: 'Project-root confined relative path to an AIP proof JSON file.' }
      }
    }
  },
  async (args, ctx) => {
    const proof = loadProofFromArgs(args, ctx.projectRoot);
    const verification = await verifyIntelligenceProof(proof);
    return { proofId: proof.proofId, outcome: proof.outcome, ...verification };
  }
);

/** 2. aiv_inspect_proof — verifies signature before exposing trust tier and gates. */
export const handleAivInspectProof: McpToolHandler = server.registerTool(
  'aiv_inspect_proof',
  {
    description: 'Cryptographically verify and inspect trust tier, release gates, artifacts, limitations, and revocation state.',
    readOnly: true,
    annotations: {
      title: 'Inspect Verified AIP Proof',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        proof: { type: 'object', description: 'Inline AIVOLUTION Intelligence Proof JSON object.' },
        proofPath: { type: 'string', maxLength: 512, description: 'Project-root confined relative path to an AIP proof JSON file.' }
      }
    }
  },
  async (args, ctx) => {
    const proof = loadProofFromArgs(args, ctx.projectRoot);
    const verification = await verifyIntelligenceProof(proof);
    return {
      proofId: proof.proofId,
      taskId: proof.taskId,
      cryptographicallyValid: verification.valid,
      verificationErrors: verification.errors,
      outcome: verification.valid ? proof.outcome : 'REJECTED',
      trustTier: proof.trustTier,
      v07TrustLevel: verification.valid
        ? mapLegacyTrustTierToV07(proof.trustTier, proof.selfVerified, {
            hasSignature: verification.checks.signatureOk,
            executorId: proof.executor.id
          })
        : 'SELF_REPORTED',
      selfVerified: proof.selfVerified,
      coverage: proof.verificationCoverage,
      releaseGates: proof.score.releaseGates,
      artifactsCount: proof.artifacts.length,
      limitations: proof.limitations,
      revocation: proof.revocation
    };
  }
);

/** 3. aiv_evaluate_release_gates — pure deterministic release-gate policy evaluation. */
export const handleAivEvaluateReleaseGates: McpToolHandler = server.registerTool(
  'aiv_evaluate_release_gates',
  {
    description: 'Evaluate an allowlisted or sanitized non-compensatory ReleaseGatePolicy against evidence (capped at SELF_REPORTED without verified proof).',
    readOnly: true,
    annotations: {
      title: 'Evaluate Non-Compensatory Release Gates',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        policy: { type: ['string', 'object'], description: 'Preset policy name or custom ReleaseGatePolicy object.' },
        results: { type: 'object', description: 'VerificationResultsBundle evidence object.' }
      }
    }
  },
  async (args, _ctx) => {
    const policyArg = args.policy ?? 'indie-software-default';
    const policy: ReleaseGatePolicy =
      typeof policyArg === 'string'
        ? (getReleaseGatePreset(policyArg) ?? RELEASE_GATE_PRESETS['indie-software-default'])
        : sanitizeReleaseGatePolicy(policyArg as Partial<ReleaseGatePolicy>);
    const results = (args.results ?? {}) as VerificationResultsBundle;
    return evaluateReleaseGatePolicy({ policy, results, trustLevel: 'SELF_REPORTED' });
  }
);

/** 4. aiv_verify_game_telemetry — pure deterministic GameVerify telemetry evaluator. */
export const handleAivVerifyGameTelemetry: McpToolHandler = server.registerTool(
  'aiv_verify_game_telemetry',
  {
    description: 'Run AIVOLUTION GameVerify on FPS, 1%/0.1% low, physics, bots, binaries, and baseline compatibility.',
    readOnly: true,
    annotations: {
      title: 'Verify Game Performance & QA Telemetry',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['input'],
      properties: {
        input: { type: 'object', description: 'GameVerifyInput telemetry, test XML, binary hash, and baseline object.' }
      }
    }
  },
  async (args, _ctx) => {
    if (!args.input || typeof args.input !== 'object') {
      throw new Error('GameVerify input object is required.');
    }
    return runGameVerifier({
      ...(args.input as GameVerifyInput),
      evidenceOrigin: 'EXECUTOR_REPORTED'
    });
  }
);

/** 5. aiv_verify_test_report — confined read-only test report parser with XXE guards. */
export const handleAivVerifyTestReport: McpToolHandler = server.registerTool(
  'aiv_verify_test_report',
  {
    description: 'Parse and validate a test report (junit/trx/nunit/unity/vitest/playwright/tap/json) with XXE & trivial-test guards.',
    readOnly: true,
    annotations: {
      title: 'Verify Multi-Format Test Report',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        format: {
          type: 'string',
          enum: ['junit', 'trx', 'nunit', 'unity', 'vitest', 'playwright', 'tap', 'json'],
          description: 'Supported deterministic test report format.'
        },
        rawContent: { type: 'string', maxLength: 1_000_000, description: 'Inline raw XML/TAP/JSON test report text.' },
        filePath: { type: 'string', maxLength: 512, description: 'Project-root confined relative path to test report.' }
      }
    }
  },
  async (args, ctx) => {
    const fmtRaw = typeof args.format === 'string' ? args.format.trim().toLowerCase() : 'junit';
    if (!ALLOWED_TEST_FORMATS.has(fmtRaw)) {
      throw new Error(`SECURITY_BLOCK: Unsupported test report format '${sanitizeDisplayStr(fmtRaw, 'invalid', 32)}'.`);
    }
    const format = fmtRaw as 'junit' | 'trx' | 'nunit' | 'unity' | 'vitest' | 'playwright' | 'tap' | 'json';
    const rawContent =
      typeof args.filePath === 'string'
        ? readSafeBoundedTextFile(ctx.projectRoot, args.filePath, 1_000_000)
        : typeof args.rawContent === 'string'
          ? args.rawContent
          : '';
    if (Buffer.byteLength(rawContent, 'utf8') > 1_000_000) {
      throw new Error('SECURITY_BLOCK: Test report content exceeds 1 MB bound.');
    }
    return runTestVerifier({ format, rawContent });
  }
);

/** 6. aiv_export_report — verifies AIP proof and renders in-memory JSON/MD/HTML string; zero disk writes. */
export const handleAivExportReport: McpToolHandler = server.registerTool(
  'aiv_export_report',
  {
    description: 'Verify and export a structured report in json, md, or html from a valid AIP certificate (read-only string return).',
    readOnly: true,
    annotations: {
      title: 'Export Verified Report (JSON/MD/HTML)',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        proof: { type: 'object', description: 'Inline AIVOLUTION Intelligence Proof JSON object.' },
        proofPath: { type: 'string', maxLength: 512, description: 'Project-root confined relative path to an AIP proof JSON file.' },
        format: { type: 'string', enum: ['json', 'md', 'html'], description: 'Output format (json, md, or html).' },
        projectName: { type: 'string', maxLength: 160, description: 'Display project name.' },
        releaseVersion: { type: 'string', maxLength: 80, description: 'Release version label.' }
      }
    }
  },
  async (args, ctx) => {
    const proof = loadProofFromArgs(args, ctx.projectRoot);
    const verification = await verifyIntelligenceProof(proof);
    if (!verification.valid) {
      throw new Error(`SECURITY_BLOCK: Cannot export report for invalid AIP certificate: ${verification.errors.join('; ')}`);
    }
    const format = typeof args.format === 'string' ? args.format.trim().toLowerCase() : 'md';
    if (!ALLOWED_EXPORT_FORMATS.has(format)) {
      throw new Error(`SECURITY_BLOCK: Unsupported export format '${sanitizeDisplayStr(format, 'invalid', 16)}'. Allowed: json, md, html.`);
    }
    const input = {
      projectName: sanitizeDisplayStr(args.projectName, proof.codeContext.repository ?? 'project', 160),
      releaseVersion: sanitizeDisplayStr(args.releaseVersion, proof.codeContext.buildId ?? '1.7.0', 80),
      trustLevel: mapLegacyTrustTierToV07(proof.trustTier, proof.selfVerified, {
        hasSignature: verification.checks.signatureOk,
        executorId: proof.executor.id
      }),
      proof,
      revoked: proof.revocation.status === 'REVOKED'
    };
    if (format === 'json') return buildStructuredReportJson(input);
    if (format === 'html') return { format: 'html', content: exportVerificationReportHtml(input) };
    return { format: 'md', content: exportVerificationReportMarkdown(input) };
  }
);

/** 7. aiv_discover_agents — verifies Ed25519 signatures and SSRF-safe endpoints offline. */
export const handleAivDiscoverAgents: McpToolHandler = server.registerTool(
  'aiv_discover_agents',
  {
    description: 'Discover non-revoked agents by specialization, capability, and max experimental price (read-only; registration is not certification).',
    readOnly: true,
    annotations: {
      title: 'Discover Verified Agent Manifests',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        candidates: { type: 'array', maxItems: 100, description: 'Array of signed AgentIdentityManifest objects.' },
        specialization: { type: 'string', maxLength: 80 },
        capability: { type: 'string', maxLength: 80 },
        maxPriceAiv: { type: 'number', minimum: 0 }
      }
    }
  },
  async (args, _ctx) => {
    const rawCandidates = Array.isArray(args.candidates) ? (args.candidates as AgentIdentityManifest[]).slice(0, 100) : [];
    const spec = typeof args.specialization === 'string' ? args.specialization : undefined;
    const cap = typeof args.capability === 'string' ? args.capability.trim().toLowerCase() : undefined;
    const maxPrice = typeof args.maxPriceAiv === 'number' && Number.isFinite(args.maxPriceAiv) && args.maxPriceAiv >= 0 ? args.maxPriceAiv : undefined;
    const filtered: AgentIdentityManifest[] = [];
    for (const m of rawCandidates) {
      if (!m || !m.economicLimits || m.status !== 'ACTIVE' || m.revocation?.revoked) continue;
      const v = await verifyAgentManifest(m);
      if (!v.valid) continue;
      const ep = validateAuthorizedEndpoint(m.authorizedEndpoint);
      if (!ep.valid) continue;
      if (spec && m.specialization !== spec) continue;
      if (cap && !m.declaredCapabilities?.includes(cap)) continue;
      if (maxPrice !== undefined && m.economicLimits.pricePerTaskAiv > maxPrice) continue;
      filtered.push(m);
    }
    return {
      protocol: AGENT_ECONOMY_PROTOCOL_VERSION,
      disclaimer: NETWORK_REGISTRATION_DISCLAIMER,
      total: filtered.length,
      agents: filtered.map((m) => ({
        agentId: m.agentId,
        name: m.name,
        specialization: m.specialization,
        declaredCapabilities: m.declaredCapabilities,
        verifiedCapabilities: m.verifiedCapabilities,
        pricePerTaskAiv: m.economicLimits.pricePerTaskAiv,
        availability: m.availability,
        isDemo: m.isDemo
      }))
    };
  }
);

/** 8. aiv_get_agent_card — verifies Ed25519 manifest & SSRF guard before returning A2A/ERC-8004 card. */
export const handleAivGetAgentCard: McpToolHandler = server.registerTool(
  'aiv_get_agent_card',
  {
    description: 'Export A2A v1.0 Agent Card and ERC-8004 off-chain registration metadata for a manifest (read-only).',
    readOnly: true,
    annotations: {
      title: 'Export A2A Agent Card & ERC-8004 Metadata',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['manifest'],
      properties: {
        manifest: { type: 'object', description: 'Signed AgentIdentityManifest object.' }
      }
    }
  },
  async (args, _ctx) => {
    if (!args.manifest || typeof args.manifest !== 'object') {
      throw new Error('Agent manifest object is required.');
    }
    const manifest = args.manifest as AgentIdentityManifest;
    const v = await verifyAgentManifest(manifest);
    if (!v.valid) {
      throw new Error(`SECURITY_BLOCK: Invalid or forged agent manifest: ${v.errors.join('; ')}`);
    }
    const ep = validateAuthorizedEndpoint(manifest.authorizedEndpoint);
    if (!ep.valid) {
      throw new Error(`SECURITY_BLOCK: ${ep.error}`);
    }
    return {
      a2aAgentCard: exportA2AAgentCard(manifest),
      erc8004Registration: exportErc8004Registration(manifest)
    };
  }
);

/** 9. aiv_select_best_agent — deterministic verified-agent ranking with tokenBalanceWeight=0. */
export const handleAivSelectBestAgent: McpToolHandler = server.registerTool(
  'aiv_select_best_agent',
  {
    description: 'Run explainable deterministic Intelligent Orchestrator selection (tokenBalanceWeight = 0, conflict-of-interest guarded).',
    readOnly: true,
    annotations: {
      title: 'Select Best Agent Deterministically',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['request'],
      properties: {
        request: { type: 'object', description: 'Orchestration selection criteria object.' },
        candidates: { type: 'array', maxItems: 100 },
        reputationEvents: { type: 'array', maxItems: 1000 }
      }
    }
  },
  async (args, _ctx) => {
    if (!args.request || typeof args.request !== 'object') {
      throw new Error('Orchestration request object is required.');
    }
    const rawCandidates = Array.isArray(args.candidates) ? (args.candidates as AgentIdentityManifest[]).slice(0, 100) : [];
    const verifiedCandidates: AgentIdentityManifest[] = [];
    for (const m of rawCandidates) {
      if (m && (await verifyAgentManifest(m)).valid && validateAuthorizedEndpoint(m.authorizedEndpoint).valid) {
        verifiedCandidates.push(m);
      }
    }
    const events = Array.isArray(args.reputationEvents) ? (args.reputationEvents as ReputationEventV2[]).slice(0, 1000) : [];
    return selectBestAgents({
      request: args.request as Parameters<typeof selectBestAgents>[0]['request'],
      candidates: verifiedCandidates,
      reputationEvents: events
    });
  }
);

/** 10. aiv_create_task_draft — pure in-memory task specification draft; zero settlement or writes. */
export const handleAivCreateTaskDraft: McpToolHandler = server.registerTool(
  'aiv_create_task_draft',
  {
    description: 'Validate and create an auditable Task Market draft specification (zero funds moved, zero external network).',
    readOnly: true,
    annotations: {
      title: 'Create Task Market Draft Specification',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: false
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        taskId: { type: 'string', maxLength: 120 },
        title: { type: 'string', maxLength: 160 },
        description: { type: 'string', maxLength: 2000 },
        specialization: { type: 'string', maxLength: 80 },
        requiredCapabilities: { type: 'array', maxItems: 32 },
        requesterId: { type: 'string', maxLength: 120 },
        requesterOwnerId: { type: 'string', maxLength: 120 },
        requirements: { type: 'array', maxItems: 32 },
        acceptanceCriteria: { type: 'array', maxItems: 32 },
        maxBudgetAiv: { type: 'number', minimum: 0 },
        deadlineAt: { type: 'string', maxLength: 64 }
      }
    }
  },
  async (args, _ctx) => {
    const maxBudget = Number(args.maxBudgetAiv ?? 20);
    if (!Number.isFinite(maxBudget) || maxBudget < 0) {
      throw new Error('SECURITY_BLOCK: maxBudgetAiv must be a finite non-negative number.');
    }
    return createMarketTask({
      taskId: sanitizeDisplayStr(args.taskId, `task_mcp_${Date.now()}`, 120),
      title: sanitizeDisplayStr(args.title, 'MCP Requested Task', 160),
      description: sanitizeDisplayStr(args.description, 'Task draft created via least-privilege MCP.', 2000),
      specialization: sanitizeDisplayStr(args.specialization, 'software-verify', 80) as AgentSpecialization,
      requiredCapabilities: Array.isArray(args.requiredCapabilities)
        ? args.requiredCapabilities.slice(0, 32).map((s) => sanitizeDisplayStr(s, 'build-verify', 80))
        : ['build-verify'],
      requesterId: sanitizeDisplayStr(args.requesterId, 'mcp_requester', 120),
      requesterOwnerId: sanitizeDisplayStr(args.requesterOwnerId, 'mcp_owner', 120),
      requirements: Array.isArray(args.requirements)
        ? args.requirements.slice(0, 32).map((s) => sanitizeDisplayStr(s, 'Verifiable output', 200))
        : ['Verifiable output'],
      acceptanceCriteria: Array.isArray(args.acceptanceCriteria)
        ? args.acceptanceCriteria.slice(0, 32).map((s) => sanitizeDisplayStr(s, 'Valid AIP v0.1 certificate', 200))
        : ['Valid AIP v0.1 certificate'],
      maxBudgetAiv: maxBudget,
      deadlineAt: sanitizeDisplayStr(args.deadlineAt, new Date(Date.now() + 86_400_000).toISOString(), 64)
    });
  }
);

/** 11. aiv_request_settlement_authorization — host-pinned read-only policy evaluation; zero funds moved. */
export const handleAivRequestSettlementAuthorization: McpToolHandler = server.registerTool(
  'aiv_request_settlement_authorization',
  {
    description: 'Request deterministic Agent Wallet Policy authorization evaluation against host-configured read-only policy (NEVER accepts LLM policy overrides or human approval forgery; zero funds moved).',
    readOnly: true,
    annotations: {
      title: 'Evaluate Agent Spend Policy Authorization',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['request'],
      properties: {
        request: { type: 'object', description: 'SpendRequest payload evaluated against host-pinned read-only policy.' },
        agent: { type: 'object', description: 'Optional AgentIdentityManifest.' }
      }
    }
  },
  async (args, ctx) => {
    if (!args.request || typeof args.request !== 'object') {
      throw new Error('Spend request object is required.');
    }
    const rawReq = args.request as SpendRequest;
    const hostPolicy = ctx.hostWalletPolicies.get(String(rawReq.agentId ?? ''));
    if (!hostPolicy) {
      throw new Error(
        `SECURITY_BLOCK: No host-pinned AgentWalletPolicy registered for '${sanitizeDisplayStr(rawReq.agentId, 'unknown', 80)}'. LLMs cannot supply or override wallet policies.`
      );
    }
    const sanitizedRequest: SpendRequest = {
      ...rawReq,
      humanApprovalRecord: null
    };
    const decision = authorizeAgentSpend({
      policy: hostPolicy,
      request: sanitizedRequest,
      agent: (args.agent as AgentIdentityManifest | undefined) ?? null
    });
    return {
      mode: 'AUTHORIZATION_EVALUATION_ONLY_NO_FUNDS_MOVED',
      settlementExecuted: false,
      privateKeysAccessible: false,
      hostPinnedPolicyEnforced: true,
      ...decision
    };
  }
);

/**
 * Frozen public projections derived from the single-source-of-truth registry.
 * Eliminates drift between declared tool schemas, annotations, and handlers.
 */
export const AIVOLUTION_MCP_TOOLS: readonly McpToolDefinition[] = server.listDefinitions();
export const AIVOLUTION_MCP_TOOL_HANDLERS: Readonly<Record<string, McpToolHandler>> = server.toHandlerMap();

export interface McpJsonRpcRequest {
  jsonrpc: '2.0';
  id: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface McpJsonRpcResponse {
  jsonrpc: '2.0';
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string };
}

/**
 * Fixed-length SHA-256 constant-time token comparison (eliminates timing length leaks).
 */
function safeTokenMatch(expected: string, provided: string): boolean {
  if (!expected || expected.length < 16 || typeof provided !== 'string' || provided.length === 0) {
    return false;
  }
  const digestA = createHash('sha256').update(expected, 'utf8').digest();
  const digestB = createHash('sha256').update(provided, 'utf8').digest();
  return timingSafeEqual(digestA, digestB);
}

/**
 * Deterministic in-memory sliding-window rate limiter protecting local hosts against runaway LLM loops.
 */
export class McpSlidingWindowRateLimiter {
  public readonly maxRequests: number;
  public readonly windowMs: number;
  private readonly timestamps: number[] = [];

  constructor(maxRequests = 120, windowMs = 60_000) {
    this.maxRequests = Math.max(1, Math.floor(maxRequests));
    this.windowMs = Math.max(1_000, Math.floor(windowMs));
  }

  public check(now = Date.now()): { allowed: boolean; remaining: number; retryAfterMs: number } {
    const cutoff = now - this.windowMs;
    while (this.timestamps.length > 0 && this.timestamps[0]! <= cutoff) {
      this.timestamps.shift();
    }
    if (this.timestamps.length >= this.maxRequests) {
      const retryAfterMs = Math.max(1, this.timestamps[0]! + this.windowMs - now);
      return { allowed: false, remaining: 0, retryAfterMs };
    }
    this.timestamps.push(now);
    return { allowed: true, remaining: this.maxRequests - this.timestamps.length, retryAfterMs: 0 };
  }
}

/**
 * Least-privilege local MCP handler (zero external runtime dependencies):
 * - Single-source-of-truth `ReadOnlyMcpToolRegistry` co-locating metadata, schema, annotations & handler.
 * - Zero arbitrary shell execution, zero external network egress, zero filesystem writes.
 * - Fixed-length SHA-256 constant-time session token auth via `initialize` or transport `_meta.authToken` (never in LLM tool args).
 * - Explicit read-only MCP tool annotations enforced at registration time on all 11 tools.
 * - Frozen, isolated per-call execution context (`createIsolatedToolContext`).
 * - Strict schema allowlist (`additionalProperties: false`), prototype-pollution & depth/size bounds.
 * - Mandatory `verifyIntelligenceProof` before inspecting or exporting proofs.
 * - Strict projectRoot confinement via `readSafeBoundedTextFile`.
 */
export class AivolutionVerifyMcpHandler {
  private readonly projectRoot: string;
  private readonly requiredToken: string;
  private readonly hostWalletPolicies: Map<string, AgentWalletPolicy>;
  private readonly rateLimiter: McpSlidingWindowRateLimiter;
  private readonly stdioEnvAuthenticated: boolean;
  private sessionAuthenticated = false;

  constructor(config: {
    projectRoot: string;
    requiredToken: string;
    walletPolicies?: AgentWalletPolicy[];
    maxRequestsPerMinute?: number;
    rateLimitWindowMs?: number;
    stdioEnvAuthenticated?: boolean;
  }) {
    if (!config.requiredToken || config.requiredToken.length < 16) {
      throw new Error('SECURITY_BLOCK: AIV_MCP_TOKEN must be at least 16 characters.');
    }
    this.projectRoot = config.projectRoot;
    this.requiredToken = config.requiredToken;
    this.hostWalletPolicies = new Map((config.walletPolicies ?? []).map((p) => [p.agentId, p]));
    this.stdioEnvAuthenticated = config.stdioEnvAuthenticated === true;
    this.rateLimiter = new McpSlidingWindowRateLimiter(
      config.maxRequestsPerMinute ?? 120,
      config.rateLimitWindowMs ?? 60_000
    );
  }

  public async handleRequest(req: McpJsonRpcRequest): Promise<McpJsonRpcResponse> {
    if (!req || req.jsonrpc !== '2.0' || typeof req.method !== 'string') {
      return { jsonrpc: '2.0', id: req?.id ?? null, error: { code: -32600, message: 'Invalid JSON-RPC 2.0 request.' } };
    }

    if (req.method === 'ping') {
      return { jsonrpc: '2.0', id: req.id ?? null, result: {} };
    }

    if (req.method === 'notifications/initialized' || req.method === 'notifications/cancelled') {
      return { jsonrpc: '2.0', id: req.id ?? null, result: {} };
    }

    if (req.method === 'tools/call' || req.method === 'initialize') {
      const rl = this.rateLimiter.check();
      if (!rl.allowed) {
        return {
          jsonrpc: '2.0',
          id: req.id,
          error: {
            code: -32029,
            message: `RATE_LIMITED: Session rate limit (${this.rateLimiter.maxRequests} req/${this.rateLimiter.windowMs}ms) exceeded. Retry in ${rl.retryAfterMs}ms.`
          }
        };
      }
    }

    if (req.method === 'initialize') {
      const meta = (req.params?._meta && typeof req.params._meta === 'object' ? req.params._meta : {}) as Record<string, unknown>;
      if (meta.authToken !== undefined && typeof meta.authToken !== 'string') {
        return {
          jsonrpc: '2.0',
          id: req.id,
          error: { code: -32001, message: 'UNAUTHORIZED: _meta.authToken must be a string.' }
        };
      }
      const initToken = typeof meta.authToken === 'string' ? meta.authToken : '';
      if (initToken.length > 0 && !safeTokenMatch(this.requiredToken, initToken)) {
        return {
          jsonrpc: '2.0',
          id: req.id,
          error: { code: -32001, message: 'UNAUTHORIZED: Invalid _meta.authToken in initialize.' }
        };
      }
      if (safeTokenMatch(this.requiredToken, initToken) || (initToken.length === 0 && this.stdioEnvAuthenticated)) {
        this.sessionAuthenticated = true;
      }
      return {
        jsonrpc: '2.0',
        id: req.id,
        result: {
          protocolVersion: '2025-03-26',
          serverInfo: { name: 'aivolution-verify-mcp', version: '1.7.2' },
          capabilities: { tools: { listChanged: false } },
          authenticated: this.sessionAuthenticated,
          securityPolicy: {
            arbitraryCommandExecution: false,
            directFinancialTransferExposed: false,
            externalNetworkAccess: false,
            filesystemWrites: false,
            tokenAuthRequired: true,
            tokenInLlmArgsForbidden: true,
            projectRootConfined: true,
            secretAccessBlocked: true,
            strictSchemaValidation: true,
            hostPinnedWalletPoliciesOnly: true,
            singleSourceToolRegistry: true,
            isolatedPerCallContext: true,
            rateLimiting: {
              enabled: true,
              maxRequestsPerMinute: this.rateLimiter.maxRequests,
              windowMs: this.rateLimiter.windowMs
            }
          }
        }
      };
    }

    if (req.method === 'tools/list') {
      return {
        jsonrpc: '2.0',
        id: req.id,
        result: { tools: AIVOLUTION_MCP_TOOLS }
      };
    }

    if (req.method === 'tools/call') {
      const params = req.params ?? {};
      const toolName = String(params.name ?? '');
      const rawArgs = params.arguments === undefined ? {} : params.arguments;
      if (!rawArgs || typeof rawArgs !== 'object' || Array.isArray(rawArgs)) {
        return {
          jsonrpc: '2.0',
          id: req.id,
          error: { code: -32602, message: 'Invalid params: tool arguments must be a JSON object.' }
        };
      }
      const args = rawArgs as Record<string, unknown>;
      const meta = (params._meta && typeof params._meta === 'object' ? params._meta : {}) as Record<string, unknown>;
      if (meta.authToken !== undefined) {
        if (typeof meta.authToken !== 'string' || !safeTokenMatch(this.requiredToken, meta.authToken)) {
          return {
            jsonrpc: '2.0',
            id: req.id,
            error: {
              code: -32001,
              message: 'UNAUTHORIZED: Invalid or non-string _meta.authToken.'
            }
          };
        }
      }
      const transportToken = typeof meta.authToken === 'string' ? meta.authToken : '';

      if (!this.sessionAuthenticated && !safeTokenMatch(this.requiredToken, transportToken)) {
        return {
          jsonrpc: '2.0',
          id: req.id,
          error: {
            code: -32001,
            message: 'UNAUTHORIZED: Authenticate session via initialize(_meta.authToken) or transport _meta.authToken.'
          }
        };
      }

      try {
        const toolDef = server.getDefinition(toolName);
        const toolHandler = server.getHandler(toolName);
        if (!toolDef || !toolHandler) {
          throw new Error(`SECURITY_BLOCK: Tool '${sanitizeDisplayStr(toolName, 'unknown', 64)}' is not in the allowlisted read-only verification set.`);
        }
        assertToolArgsConform(toolDef, args);
        const ctx = createIsolatedToolContext(this.projectRoot, this.hostWalletPolicies);
        const output = await toolHandler(args, ctx);
        return {
          jsonrpc: '2.0',
          id: req.id,
          result: {
            content: [{ type: 'text', text: JSON.stringify(output, null, 2) }],
            structuredContent: output
          }
        };
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return {
          jsonrpc: '2.0',
          id: req.id,
          error: { code: -32002, message: sanitizeDisplayStr(msg, 'Tool execution rejected.', 400) }
        };
      }
    }

    return {
      jsonrpc: '2.0',
      id: req.id,
      error: { code: -32601, message: `Method not allowed or not found: ${sanitizeDisplayStr(req.method, 'unknown', 64)}` }
    };
  }
}
