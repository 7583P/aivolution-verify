import {
  MandatoryDemoId,
  OrchestrationRequest,
  AgentIdentityManifest,
  ReputationEventV2,
  EconomySimulationConfig,
  runIsolatedEconomySimulation,
  runMandatoryEconomyDemo,
  selectBestAgents
} from '@aivolution-verify/agent-economy';
import {
  AivolutionIntelligenceProof,
  DsseEnvelopeV1,
  GameVerifyInput,
  ReleaseGatePolicy,
  TechnicalVerificationReportInput,
  VerificationResultsBundle,
  VerificationTrustLevel,
  VerifyProofOptions,
  compareReleaseProofs,
  evaluateReleaseGatePolicy,
  exportVerificationReportHtml,
  exportVerificationReportMarkdown,
  runGameVerifier,
  verifyInTotoDsseEnvelope,
  verifyIntelligenceProof
} from '@aivolution-verify/poi';
import {
  AgentSpendPolicy,
  ExecutionReceipt,
  SignedExecutionReceiptV2,
  evaluateAgentSpend,
  evaluatePromptSafety,
  isValidSolanaAddress,
  runTransferPreflight,
  validateExternalAgentUrl,
  verifyExecutionReceipt,
  verifySignedExecutionReceiptV2
} from '@aivolution-verify/security';
import {
  EXPERIMENTAL_ALLOCATIONS,
  SCENARIO_PRESETS,
  ScenarioId,
  ScenarioResult,
  computeAmmBuyQuote,
  computeAmmSellProceeds,
  runAllStressScenarios,
  runTokenomicsScenario
} from '@aivolution-verify/tokenomics';

export interface AgentDescriptor {
  id: string;
  name: string;
  category:
    | 'programming'
    | 'content'
    | 'data-analysis'
    | 'automation'
    | 'design'
    | 'research'
    | 'translation'
    | 'gamedev';
  description: string;
  capabilities: string[];
  priceExperimentalAiv: number;
  providerMode: 'local-ollama-plus-tools' | 'deterministic-rpc-plus-ollama';
  reputationScore: number;
  completedTasks: number;
  maxInputChars: number;
  isExternal?: boolean;
  externalEndpointHost?: string;
}

export interface AgentExecutionRequest {
  agentId: string;
  prompt: string;
  idempotencyKey?: string;
  requesterWallet?: string;
  approvalToken?: string;
  authToken?: string;
}

export interface AgentExecutionResponse {
  status: 'completed' | 'blocked' | 'approval_required' | 'error';
  orderId?: string;
  idempotencyKey?: string;
  duplicatePaymentPrevented?: boolean;
  agentId: string;
  providerUsed: string;
  modelUsed?: string;
  output?: string;
  structuredMetrics?: Record<string, unknown>;
  costExperimentalAiv: number;
  protocolFeeAiv?: number;
  builderPayoutAiv?: number;
  receipt?: ExecutionReceipt;
  receiptV2?: SignedExecutionReceiptV2;
  warnings: string[];
  error?: string;
}

export class AivolutionSdk {
  constructor(
    private readonly config: {
      runtimeBaseUrl: string;
      apiBaseUrl?: string;
      canonicalDevnetMint: string;
    }
  ) {}

  public async listAgents(): Promise<AgentDescriptor[]> {
    const res = await fetch(`${this.config.runtimeBaseUrl}/api/v1/agents`);
    if (!res.ok) throw new Error(`Failed to fetch agents: HTTP ${res.status}`);
    const data = (await res.json()) as { agents: AgentDescriptor[] };
    return data.agents;
  }

  public async registerExternalAgent(params: {
    id: string;
    name: string;
    category: AgentDescriptor['category'];
    description: string;
    priceExperimentalAiv: number;
    externalEndpointUrl: string;
    authToken?: string;
  }): Promise<{ agent: AgentDescriptor }> {
    const check = validateExternalAgentUrl(params.externalEndpointUrl);
    if (!check.valid) throw new Error(check.reason);

    const res = await fetch(`${this.config.runtimeBaseUrl}/api/v1/agents/register`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(params.authToken ? { Authorization: `Bearer ${params.authToken}` } : {})
      },
      body: JSON.stringify(params)
    });
    if (!res.ok) throw new Error(`External agent registration failed: HTTP ${res.status}`);
    return (await res.json()) as { agent: AgentDescriptor };
  }

  public async executeAgent(req: AgentExecutionRequest): Promise<AgentExecutionResponse> {
    const safety = evaluatePromptSafety(req.prompt, {
      allowCodeAuditSnippets: req.agentId === 'codeguard-architect'
    });
    if (!safety.safe) {
      return {
        status: 'blocked',
        agentId: req.agentId,
        providerUsed: 'security-guard',
        costExperimentalAiv: 0,
        warnings: [`Blocked by client-side PromptGuard: ${safety.flaggedPatterns.join(', ')}`],
        error: 'Prompt flagged as potential injection or unsafe payload.'
      };
    }

    const res = await fetch(`${this.config.runtimeBaseUrl}/api/v1/tasks/execute`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(req.authToken ? { Authorization: `Bearer ${req.authToken}` } : {})
      },
      body: JSON.stringify(req)
    });
    return (await res.json()) as AgentExecutionResponse;
  }

  public simulateTokenomics(scenarioId: ScenarioId): ScenarioResult {
    return runTokenomicsScenario(SCENARIO_PRESETS[scenarioId]);
  }

  public simulateAllTokenomics(): ScenarioResult[] {
    return runAllStressScenarios();
  }

  public simulateAmmBuy(quoteUsd: number, poolTokens: number, poolQuoteUsd: number) {
    return computeAmmBuyQuote(quoteUsd, poolTokens, poolQuoteUsd);
  }

  public simulateAmmSell(tokensToSell: number, poolTokens: number, poolQuoteUsd: number) {
    return computeAmmSellProceeds(tokensToSell, poolTokens, poolQuoteUsd);
  }

  public getAllocations() {
    return EXPERIMENTAL_ALLOCATIONS;
  }

  public checkAgentBudget(requestedAiv: number, policy: AgentSpendPolicy) {
    return evaluateAgentSpend(requestedAiv, policy);
  }

  public preflightDevnetTransfer(sender: string, recipient: string, amountAiv: number) {
    return runTransferPreflight({
      network: 'devnet',
      sender,
      recipient,
      mintAddress: this.config.canonicalDevnetMint,
      canonicalMintAddress: this.config.canonicalDevnetMint,
      amountAiv
    });
  }

  public isValidAddress(addr: string): boolean {
    return isValidSolanaAddress(addr);
  }

  public async verifyReceipt(receipt: ExecutionReceipt, input: string, output: string): Promise<boolean> {
    return verifyExecutionReceipt(receipt, input, output);
  }

  public async verifyReceiptV2(
    receipt: SignedExecutionReceiptV2,
    input: string,
    output: string,
    trustedRuntimePubKeyBase64: string
  ) {
    return verifySignedExecutionReceiptV2(receipt, input, output, trustedRuntimePubKeyBase64);
  }

  public async verifyIntelligenceProofOffline(
    proof: AivolutionIntelligenceProof,
    options?: VerifyProofOptions
  ) {
    return verifyIntelligenceProof(proof, options);
  }

  public async verifyDsseProofEnvelope(
    envelope: DsseEnvelopeV1,
    expectedPublicKeySpkiBase64?: string
  ) {
    return verifyInTotoDsseEnvelope(envelope, expectedPublicKeySpkiBase64);
  }

  public async listPublicProofs(): Promise<{ proofs: unknown[]; total: number }> {
    const base = this.config.apiBaseUrl ?? this.config.runtimeBaseUrl;
    const res = await fetch(`${base}/api/proofs`);
    if (!res.ok) throw new Error(`Failed to fetch proofs: HTTP ${res.status}`);
    return (await res.json()) as { proofs: unknown[]; total: number };
  }

  public async fetchProof(proofId: string): Promise<{ proof: AivolutionIntelligenceProof; verification: unknown }> {
    const base = this.config.apiBaseUrl ?? this.config.runtimeBaseUrl;
    const res = await fetch(`${base}/api/proofs/${encodeURIComponent(proofId)}`);
    if (!res.ok) throw new Error(`Failed to fetch proof ${proofId}: HTTP ${res.status}`);
    return (await res.json()) as { proof: AivolutionIntelligenceProof; verification: unknown };
  }

  public async submitProof(proof: AivolutionIntelligenceProof): Promise<{ ok: boolean; proofId: string; status: string }> {
    const base = this.config.apiBaseUrl ?? this.config.runtimeBaseUrl;
    const localCheck = await verifyIntelligenceProof(proof);
    if (!localCheck.valid) {
      throw new Error(`Refusing to submit invalid AIP certificate: ${localCheck.errors.join('; ')}`);
    }
    const res = await fetch(`${base}/api/proofs`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ proof })
    });
    if (!res.ok) throw new Error(`Proof submission failed: HTTP ${res.status}`);
    return (await res.json()) as { ok: boolean; proofId: string; status: string };
  }

  public verifyGame(input: GameVerifyInput) {
    return runGameVerifier(input);
  }

  public evaluateReleaseGates(params: {
    policy: ReleaseGatePolicy;
    results: VerificationResultsBundle;
    trustLevel: VerificationTrustLevel;
    humanReviewApproved?: boolean;
  }) {
    return evaluateReleaseGatePolicy(params);
  }

  public exportReportMarkdown(input: TechnicalVerificationReportInput): string {
    return exportVerificationReportMarkdown(input);
  }

  public exportReportHtml(input: TechnicalVerificationReportInput): string {
    return exportVerificationReportHtml(input);
  }

  public compareReleases(
    baseRelease: { version: string; proof: AivolutionIntelligenceProof },
    targetRelease: { version: string; proof: AivolutionIntelligenceProof }
  ) {
    return compareReleaseProofs(baseRelease, targetRelease);
  }

  public orchestrateAgent(params: {
    request: OrchestrationRequest;
    candidates: AgentIdentityManifest[];
    reputationEvents?: ReputationEventV2[];
  }) {
    return selectBestAgents({
      request: params.request,
      candidates: params.candidates,
      reputationEvents: params.reputationEvents ?? []
    });
  }

  public async runEconomyDemo(demoId: MandatoryDemoId) {
    return runMandatoryEconomyDemo(demoId);
  }

  public simulateAgentEconomy(config: EconomySimulationConfig) {
    return runIsolatedEconomySimulation(config);
  }
}

export * from '@aivolution-verify/agent-economy';
export * from '@aivolution-verify/poi';
export { sha256Hex } from '@aivolution-verify/poi';
export * from '@aivolution-verify/tokenomics';
export * from '@aivolution-verify/security';
