import type {
  AgentIdentityManifest,
  AgentSpecialization,
  ReputationEventV2,
  SpecializationReputationScore
} from './types.js';
import { computeReputationV2 } from './reputationV2.js';

export interface OrchestrationRequest {
  taskId: string;
  specialization: AgentSpecialization;
  requiredCapabilities: string[];
  maxBudgetAiv: number;
  maxEtaMinutes?: number;
  requesterId: string;
  requesterOwnerId: string;
  roleNeeded?: 'executor' | 'verifier';
  excludeAgentIds?: string[];
  excludeOwnerIds?: string[];
  minConservativeReputation?: number;
  preferVerifiedCapabilities?: boolean;
}

export interface CandidateEvaluationBreakdown {
  agentId: string;
  agentName: string;
  specialization: AgentSpecialization;
  pricePerTaskAiv: number;
  estimatedEtaMinutes: number;
  totalScore: number;
  factors: {
    capabilityScore: number; // weight 0.30
    contextualReputationScore: number; // weight 0.25
    trustTrackRecordScore: number; // weight 0.20
    costEfficiencyScore: number; // weight 0.15
    availabilityEtaScore: number; // weight 0.10
    tokenBalanceWeight: 0; // ALWAYS 0
  };
  reputation: SpecializationReputationScore;
  explanation: string;
}

export interface ExcludedCandidate {
  agentId: string;
  agentName: string;
  reasons: string[];
}

export interface OrchestrationDecision {
  taskId: string;
  specialization: AgentSpecialization;
  selectedAgent: CandidateEvaluationBreakdown | null;
  rankedCandidates: CandidateEvaluationBreakdown[];
  excludedCandidates: ExcludedCandidate[];
  tokenBalanceWeight: 0;
  deterministicMode: 'EXPLAINABLE_RULE_BASED_V0.8';
  summary: string;
}

/**
 * Deterministic, explainable agent selection engine:
 * - Evaluates capability match, contextual specialization reputation, verification track record,
 *   experimental cost efficiency, availability/ETA, and strict conflicts of interest.
 * - NEVER uses an agent's AIV token balance as a quality or ranking signal (tokenBalanceWeight = 0).
 */
export function selectBestAgents(params: {
  request: OrchestrationRequest;
  candidates: AgentIdentityManifest[];
  reputationEvents: ReputationEventV2[];
}): OrchestrationDecision {
  const { request, candidates, reputationEvents } = params;
  if (!Number.isFinite(request.maxBudgetAiv) || request.maxBudgetAiv < 1) {
    throw new Error('Orchestration maxBudgetAiv must be a finite positive number.');
  }
  if (request.maxEtaMinutes !== undefined && (!Number.isFinite(request.maxEtaMinutes) || request.maxEtaMinutes <= 0)) {
    throw new Error('Orchestration maxEtaMinutes must be a finite positive number.');
  }
  const reqCaps = request.requiredCapabilities.map((c) => c.trim().toLowerCase()).filter(Boolean);
  const excludeAgents = new Set((request.excludeAgentIds ?? []).map((x) => x.toLowerCase()));
  const excludeOwners = new Set((request.excludeOwnerIds ?? []).map((x) => x.toLowerCase()));
  const ranked: CandidateEvaluationBreakdown[] = [];
  const excluded: ExcludedCandidate[] = [];

  for (const agent of candidates) {
    const reasons: string[] = [];
    if (agent.status !== 'ACTIVE' || agent.revocation.revoked) {
      reasons.push('Agent is inactive or revoked.');
    }
    if (agent.availability === 'OFFLINE') {
      reasons.push('Agent availability is OFFLINE.');
    }
    if (excludeAgents.has(agent.agentId.toLowerCase())) {
      reasons.push('Excluded by conflict-of-interest or requester constraint.');
    }
    // Audit V08-H4 fix: enforce excludeOwnerIds & requesterOwner separation across ALL roles (prevents same-owner wash execution)
    if (excludeOwners.has(agent.ownerId.toLowerCase())) {
      reasons.push('Excluded by owner conflict-of-interest list.');
    }
    if (agent.agentId.toLowerCase() === request.requesterId.toLowerCase()) {
      reasons.push('Conflict of interest: requester cannot select itself.');
    }
    if (agent.ownerId.toLowerCase() === request.requesterOwnerId.toLowerCase()) {
      reasons.push('Conflict of interest: candidate owner matches requester owner (anti-wash-trade).');
    }
    if (request.roleNeeded === 'verifier') {
      if (!agent.permissions.canVerifyEvidence) {
        reasons.push('Agent lacks canVerifyEvidence permission.');
      }
    } else if (!agent.permissions.canExecuteTasks) {
      reasons.push('Agent lacks canExecuteTasks permission.');
    }

    if (agent.economicLimits.pricePerTaskAiv > request.maxBudgetAiv) {
      reasons.push(
        `Price (${agent.economicLimits.pricePerTaskAiv} AIV) exceeds max budget (${request.maxBudgetAiv} AIV).`
      );
    }
    if (request.maxEtaMinutes !== undefined && agent.estimatedEtaMinutes > request.maxEtaMinutes) {
      reasons.push(`ETA (${agent.estimatedEtaMinutes}m) exceeds limit (${request.maxEtaMinutes}m).`);
    }

    // Must cover all required capabilities
    const missingCaps = reqCaps.filter((c) => !agent.declaredCapabilities.includes(c));
    if (missingCaps.length > 0) {
      reasons.push(`Missing required capabilities: ${missingCaps.join(', ')}.`);
    }

    const rep = computeReputationV2(agent.agentId, request.specialization, reputationEvents);
    if (
      request.minConservativeReputation !== undefined &&
      rep.conservativeScore < request.minConservativeReputation
    ) {
      reasons.push(
        `Contextual reputation (${rep.conservativeScore}) below minimum (${request.minConservativeReputation}).`
      );
    }

    if (reasons.length > 0) {
      excluded.push({ agentId: agent.agentId, agentName: agent.name, reasons });
      continue;
    }

    // 1. Capability & Specialization Score (0..100, weight 0.30)
    let verifiedHits = 0;
    for (const c of reqCaps) {
      if (agent.verifiedCapabilities.includes(c)) verifiedHits++;
    }
    const specBonus = agent.specialization === request.specialization ? 1 : 0.65;
    const verifiedRatio = reqCaps.length > 0 ? verifiedHits / reqCaps.length : agent.verifiedCapabilities.length > 0 ? 1 : 0.5;
    const capabilityScore = Number(((0.6 + 0.4 * verifiedRatio) * specBonus * 100).toFixed(2));

    // 2. Contextual Reputation Score (0..100, weight 0.25) — Bayesian conservative score
    const contextualReputationScore = rep.conservativeScore;

    // 3. Trust & Verification Track Record (0..100, weight 0.20)
    const reproRatio = rep.completedCount > 0 ? rep.reproducedCount / rep.completedCount : 0;
    const trustTrackRecordScore = Number(
      Math.max(
        0,
        Math.min(
          100,
          50 + reproRatio * 40 + (rep.onTimeRate * 10) - rep.revokedCount * 30 - rep.disputedCount * 15
        )
      ).toFixed(2)
    );

    // 4. Cost Efficiency (0..100, weight 0.15)
    const costRatio = Math.max(0, Math.min(1, 1 - agent.economicLimits.pricePerTaskAiv / Math.max(1, request.maxBudgetAiv)));
    const costEfficiencyScore = Number((40 + costRatio * 60).toFixed(2));

    // 5. Availability & ETA (0..100, weight 0.10)
    const availBase = agent.availability === 'AVAILABLE' ? 100 : 60;
    const etaFactor =
      request.maxEtaMinutes && request.maxEtaMinutes > 0
        ? Math.max(0.5, 1 - agent.estimatedEtaMinutes / (request.maxEtaMinutes * 2))
        : 0.9;
    const availabilityEtaScore = Number((availBase * etaFactor).toFixed(2));

    const totalScore = Number(
      (
        capabilityScore * 0.3 +
        contextualReputationScore * 0.25 +
        trustTrackRecordScore * 0.2 +
        costEfficiencyScore * 0.15 +
        availabilityEtaScore * 0.1
      ).toFixed(2)
    );

    ranked.push({
      agentId: agent.agentId,
      agentName: agent.name,
      specialization: agent.specialization,
      pricePerTaskAiv: agent.economicLimits.pricePerTaskAiv,
      estimatedEtaMinutes: agent.estimatedEtaMinutes,
      totalScore,
      factors: {
        capabilityScore,
        contextualReputationScore,
        trustTrackRecordScore,
        costEfficiencyScore,
        availabilityEtaScore,
        tokenBalanceWeight: 0
      },
      reputation: rep,
      explanation: `Selected score ${totalScore}/100 (cap=${capabilityScore}, rep=${contextualReputationScore} [${rep.confidenceBand}], trust=${trustTrackRecordScore}, cost=${costEfficiencyScore}, eta=${availabilityEtaScore}; tokenBalanceWeight=0).`
    });
  }

  ranked.sort((a, b) => {
    if (b.totalScore !== a.totalScore) return b.totalScore - a.totalScore;
    if (a.pricePerTaskAiv !== b.pricePerTaskAiv) return a.pricePerTaskAiv - b.pricePerTaskAiv;
    return a.agentId.localeCompare(b.agentId);
  });

  const selected = ranked[0] ?? null;
  return {
    taskId: request.taskId,
    specialization: request.specialization,
    selectedAgent: selected,
    rankedCandidates: ranked,
    excludedCandidates: excluded,
    tokenBalanceWeight: 0,
    deterministicMode: 'EXPLAINABLE_RULE_BASED_V0.8',
    summary: selected
      ? `Selected '${selected.agentName}' (${selected.agentId}) with score ${selected.totalScore}/100 at ${selected.pricePerTaskAiv} experimental AIV (excluded ${excluded.length}).`
      : `No eligible agent found for '${request.specialization}' (excluded ${excluded.length} candidates).`
  };
}
