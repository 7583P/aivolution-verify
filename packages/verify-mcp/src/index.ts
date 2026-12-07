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
} from '@aivolution/poi';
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
} from '@aivolution/agent-economy';
import { readSafeBoundedTextFile } from '@aivolution/verify-cli';

export interface McpToolDefinition {
  name: string;
  description: string;
  readOnly: true;
  inputSchema: Record<string, unknown>;
}

/**
 * Audit V07-M1 fix: authToken is REMOVED from LLM tool argument schemas so tokens are
 * never leaked into LLM conversation context. Session authentication happens via `initialize`
 * or transport metadata (`params._meta.authToken`).
 */
export const AIVOLUTION_MCP_TOOLS: readonly McpToolDefinition[] = [
  {
    name: 'aiv_verify_proof_offline',
    description: 'Cryptographically verify an AIP v0.1 certificate offline (zero shell execution, zero external network).',
    readOnly: true,
    inputSchema: { type: 'object', properties: { proof: { type: 'object' }, proofPath: { type: 'string' } } }
  },
  {
    name: 'aiv_inspect_proof',
    description: 'Cryptographically verify and inspect trust tier, release gates, artifacts, limitations, and revocation state.',
    readOnly: true,
    inputSchema: { type: 'object', properties: { proof: { type: 'object' }, proofPath: { type: 'string' } } }
  },
  {
    name: 'aiv_evaluate_release_gates',
    description: 'Evaluate an allowlisted or sanitized non-compensatory ReleaseGatePolicy against evidence (capped at SELF_REPORTED without verified proof).',
    readOnly: true,
    inputSchema: { type: 'object', properties: { policy: { type: ['string', 'object'] }, results: { type: 'object' } } }
  },
  {
    name: 'aiv_verify_game_telemetry',
    description: 'Run AIVOLUTION GameVerify on FPS, 1%/0.1% low, physics, bots, binaries, and baseline compatibility.',
    readOnly: true,
    inputSchema: { type: 'object', properties: { input: { type: 'object' } } }
  },
  {
    name: 'aiv_verify_test_report',
    description: 'Parse and validate a test report (junit/trx/nunit/unity/vitest/playwright/tap/json) with XXE & trivial-test guards.',
    readOnly: true,
    inputSchema: { type: 'object', properties: { format: { type: 'string' }, rawContent: { type: 'string' }, filePath: { type: 'string' } } }
  },
  {
    name: 'aiv_export_report',
    description: 'Verify and export a structured report in json, md, or html from a valid AIP certificate (read-only string return).',
    readOnly: true,
    inputSchema: { type: 'object', properties: { proof: { type: 'object' }, proofPath: { type: 'string' }, format: { type: 'string' }, projectName: { type: 'string' }, releaseVersion: { type: 'string' } } }
  },
  {
    name: 'aiv_discover_agents',
    description: 'Discover non-revoked agents by specialization, capability, and max experimental price (read-only; registration is not certification).',
    readOnly: true,
    inputSchema: { type: 'object', properties: { candidates: { type: 'array' }, specialization: { type: 'string' }, capability: { type: 'string' }, maxPriceAiv: { type: 'number' } } }
  },
  {
    name: 'aiv_get_agent_card',
    description: 'Export A2A v1.0 Agent Card and ERC-8004 off-chain registration metadata for a manifest (read-only).',
    readOnly: true,
    inputSchema: { type: 'object', properties: { manifest: { type: 'object' } } }
  },
  {
    name: 'aiv_select_best_agent',
    description: 'Run explainable deterministic Intelligent Orchestrator selection (tokenBalanceWeight = 0, conflict-of-interest guarded).',
    readOnly: true,
    inputSchema: { type: 'object', properties: { request: { type: 'object' }, candidates: { type: 'array' }, reputationEvents: { type: 'array' } } }
  },
  {
    name: 'aiv_create_task_draft',
    description: 'Validate and create an auditable Task Market draft specification (zero funds moved, zero external network).',
    readOnly: true,
    inputSchema: { type: 'object', properties: { taskId: { type: 'string' }, title: { type: 'string' }, description: { type: 'string' }, specialization: { type: 'string' }, requiredCapabilities: { type: 'array' }, requesterId: { type: 'string' }, requesterOwnerId: { type: 'string' }, requirements: { type: 'array' }, acceptanceCriteria: { type: 'array' }, maxBudgetAiv: { type: 'number' }, deadlineAt: { type: 'string' } } }
  },
  {
    name: 'aiv_request_settlement_authorization',
    description: 'Request deterministic Agent Wallet Policy authorization evaluation against host-configured read-only policy (NEVER accepts LLM policy overrides or human approval forgery; zero funds moved).',
    readOnly: true,
    inputSchema: { type: 'object', properties: { request: { type: 'object' }, agent: { type: 'object' } } }
  }
] as const;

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
 * Fixed-length SHA-256 constant-time token comparison (fixes Audit V07-M1 timing length leak).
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
 * Least-privilege local MCP handler (Audit V07-C2, H-1, M-1 hardened):
 * - Zero arbitrary shell execution.
 * - Fixed-length SHA-256 constant-time session token auth via `initialize` or transport `_meta.authToken` (never in LLM tool args).
 * - Mandatory `verifyIntelligenceProof` before inspecting or exporting proofs.
 * - Strict projectRoot confinement via `readSafeBoundedTextFile`.
 */
export class AivolutionVerifyMcpHandler {
  private readonly projectRoot: string;
  private readonly requiredToken: string;
  private readonly hostWalletPolicies: Map<string, AgentWalletPolicy>;
  private sessionAuthenticated = false;

  constructor(config: {
    projectRoot: string;
    requiredToken: string;
    walletPolicies?: AgentWalletPolicy[];
  }) {
    if (!config.requiredToken || config.requiredToken.length < 16) {
      throw new Error('SECURITY_BLOCK: AIV_MCP_TOKEN must be at least 16 characters.');
    }
    this.projectRoot = config.projectRoot;
    this.requiredToken = config.requiredToken;
    this.hostWalletPolicies = new Map((config.walletPolicies ?? []).map((p) => [p.agentId, p]));
  }

  public async handleRequest(req: McpJsonRpcRequest): Promise<McpJsonRpcResponse> {
    if (!req || req.jsonrpc !== '2.0' || typeof req.method !== 'string') {
      return { jsonrpc: '2.0', id: req?.id ?? null, error: { code: -32600, message: 'Invalid JSON-RPC 2.0 request.' } };
    }

    if (req.method === 'initialize') {
      // Audit V08-L3 fix: read auth token exclusively from transport `_meta.authToken` and reject invalid token explicitly
      const meta = (req.params?._meta && typeof req.params._meta === 'object' ? req.params._meta : {}) as Record<string, unknown>;
      const initToken = String(meta.authToken ?? '');
      if (initToken.length > 0 && !safeTokenMatch(this.requiredToken, initToken)) {
        return {
          jsonrpc: '2.0',
          id: req.id,
          error: { code: -32001, message: 'UNAUTHORIZED: Invalid _meta.authToken in initialize.' }
        };
      }
      if (safeTokenMatch(this.requiredToken, initToken)) {
        this.sessionAuthenticated = true;
      }
      return {
        jsonrpc: '2.0',
        id: req.id,
        result: {
          protocolVersion: '2024-11-05',
          serverInfo: { name: 'aivolution-verify-mcp', version: '0.8.0' },
          capabilities: { tools: { listChanged: false } },
          authenticated: this.sessionAuthenticated,
          securityPolicy: {
            arbitraryCommandExecution: false,
            directFinancialTransferExposed: false,
            tokenAuthRequired: true,
            tokenInLlmArgsForbidden: true,
            projectRootConfined: true,
            secretAccessBlocked: true,
            hostPinnedWalletPoliciesOnly: true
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
      const args = (params.arguments && typeof params.arguments === 'object' ? params.arguments : {}) as Record<string, unknown>;
      const meta = (params._meta && typeof params._meta === 'object' ? params._meta : {}) as Record<string, unknown>;
      const transportToken = String(meta.authToken ?? '');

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
        const output = await this.executeAllowlistedTool(toolName, args);
        return {
          jsonrpc: '2.0',
          id: req.id,
          result: {
            content: [{ type: 'text', text: JSON.stringify(output, null, 2) }],
            structuredContent: output
          }
        };
      } catch (err) {
        return {
          jsonrpc: '2.0',
          id: req.id,
          error: { code: -32002, message: err instanceof Error ? err.message : String(err) }
        };
      }
    }

    return {
      jsonrpc: '2.0',
      id: req.id,
      error: { code: -32601, message: `Method not allowed or not found: ${req.method}` }
    };
  }

  private loadProofFromArgs(args: Record<string, unknown>): AivolutionIntelligenceProof {
    if (typeof args.proofPath === 'string') {
      const raw = readSafeBoundedTextFile(this.projectRoot, args.proofPath, 256_000);
      return JSON.parse(raw) as AivolutionIntelligenceProof;
    }
    if (args.proof && typeof args.proof === 'object') {
      return args.proof as AivolutionIntelligenceProof;
    }
    throw new Error('Either proof object or confined proofPath is required.');
  }

  private async executeAllowlistedTool(name: string, args: Record<string, unknown>): Promise<unknown> {
    switch (name) {
      case 'aiv_verify_proof_offline': {
        const proof = this.loadProofFromArgs(args);
        const verification = await verifyIntelligenceProof(proof);
        return { proofId: proof.proofId, outcome: proof.outcome, ...verification };
      }
      case 'aiv_inspect_proof': {
        const proof = this.loadProofFromArgs(args);
        // Audit V07-C2 fix: always verify cryptographically before reporting trust level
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
      case 'aiv_evaluate_release_gates': {
        const policyArg = args.policy ?? 'indie-software-default';
        const policy: ReleaseGatePolicy =
          typeof policyArg === 'string'
            ? (getReleaseGatePreset(policyArg) ?? RELEASE_GATE_PRESETS['indie-software-default'])
            : sanitizeReleaseGatePolicy(policyArg as Partial<ReleaseGatePolicy>);
        const results = (args.results ?? {}) as VerificationResultsBundle;
        // Audit V07-C2 fix: stateless MCP gate evaluation without verified proof is ALWAYS capped at SELF_REPORTED
        return evaluateReleaseGatePolicy({ policy, results, trustLevel: 'SELF_REPORTED' });
      }
      case 'aiv_verify_game_telemetry': {
        if (!args.input || typeof args.input !== 'object') {
          throw new Error('GameVerify input object is required.');
        }
        return runGameVerifier({
          ...(args.input as GameVerifyInput),
          evidenceOrigin: 'EXECUTOR_REPORTED'
        });
      }
      case 'aiv_verify_test_report': {
        const format = String(args.format ?? 'junit') as 'junit' | 'trx' | 'nunit' | 'unity' | 'vitest' | 'playwright' | 'tap' | 'json';
        const rawContent =
          typeof args.filePath === 'string'
            ? readSafeBoundedTextFile(this.projectRoot, args.filePath, 1_000_000)
            : String(args.rawContent ?? '');
        return runTestVerifier({ format, rawContent });
      }
      case 'aiv_export_report': {
        const proof = this.loadProofFromArgs(args);
        // Audit V07-C2 fix: refuse to export reports from invalid/forged certificates
        const verification = await verifyIntelligenceProof(proof);
        if (!verification.valid) {
          throw new Error(`SECURITY_BLOCK: Cannot export report for invalid AIP certificate: ${verification.errors.join('; ')}`);
        }
        const format = String(args.format ?? 'md').toLowerCase();
        const input = {
          projectName: String(args.projectName ?? proof.codeContext.repository ?? 'project'),
          releaseVersion: String(args.releaseVersion ?? proof.codeContext.buildId ?? '0.7.0'),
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
      case 'aiv_discover_agents': {
        // Audit V08-H8 fix: bound candidate count & verify cryptographic manifest + SSRF endpoint on every candidate
        const rawCandidates = Array.isArray(args.candidates) ? (args.candidates as AgentIdentityManifest[]).slice(0, 100) : [];
        const spec = typeof args.specialization === 'string' ? args.specialization : undefined;
        const cap = typeof args.capability === 'string' ? args.capability.trim().toLowerCase() : undefined;
        const maxPrice = typeof args.maxPriceAiv === 'number' && Number.isFinite(args.maxPriceAiv) ? args.maxPriceAiv : undefined;
        const filtered: AgentIdentityManifest[] = [];
        for (const m of rawCandidates) {
          if (!m || !m.economicLimits || m.status !== 'ACTIVE' || m.revocation?.revoked) continue;
          const v = await verifyAgentManifest(m);
          if (!v.valid) continue;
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
      case 'aiv_get_agent_card': {
        if (!args.manifest || typeof args.manifest !== 'object') {
          throw new Error('Agent manifest object is required.');
        }
        const manifest = args.manifest as AgentIdentityManifest;
        // Audit V08-H8 fix: verify signature & SSRF endpoint before exporting A2A Card / ERC-8004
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
      case 'aiv_select_best_agent': {
        if (!args.request || typeof args.request !== 'object') {
          throw new Error('Orchestration request object is required.');
        }
        const rawCandidates = Array.isArray(args.candidates) ? (args.candidates as AgentIdentityManifest[]).slice(0, 100) : [];
        const verifiedCandidates: AgentIdentityManifest[] = [];
        for (const m of rawCandidates) {
          if (m && (await verifyAgentManifest(m)).valid) {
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
      case 'aiv_create_task_draft': {
        return createMarketTask({
          taskId: String(args.taskId ?? `task_mcp_${Date.now()}`),
          title: String(args.title ?? 'MCP Requested Task'),
          description: String(args.description ?? 'Task draft created via least-privilege MCP.'),
          specialization: String(args.specialization ?? 'software-verify') as AgentSpecialization,
          requiredCapabilities: Array.isArray(args.requiredCapabilities)
            ? args.requiredCapabilities.map(String)
            : ['build-verify'],
          requesterId: String(args.requesterId ?? 'mcp_requester'),
          requesterOwnerId: String(args.requesterOwnerId ?? 'mcp_owner'),
          requirements: Array.isArray(args.requirements) ? args.requirements.map(String) : ['Verifiable output'],
          acceptanceCriteria: Array.isArray(args.acceptanceCriteria)
            ? args.acceptanceCriteria.map(String)
            : ['Valid AIP v0.1 certificate'],
          maxBudgetAiv: Number(args.maxBudgetAiv ?? 20),
          deadlineAt: String(args.deadlineAt ?? new Date(Date.now() + 86_400_000).toISOString())
        });
      }
      case 'aiv_request_settlement_authorization': {
        if (!args.request || typeof args.request !== 'object') {
          throw new Error('Spend request object is required.');
        }
        const rawReq = args.request as SpendRequest;
        // Audit V08-H8 fix: NEVER accept mutable policy or humanApprovalRecord from LLM args!
        // Always load the host-pinned read-only policy for rawReq.agentId and strip humanApprovalRecord.
        const hostPolicy = this.hostWalletPolicies.get(String(rawReq.agentId ?? ''));
        if (!hostPolicy) {
          throw new Error(
            `SECURITY_BLOCK: No host-pinned AgentWalletPolicy registered for '${String(rawReq.agentId ?? '')}'. LLMs cannot supply or override wallet policies.`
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
      default:
        throw new Error(`SECURITY_BLOCK: Tool '${name}' is not in the allowlisted read-only verification set.`);
    }
  }
}
