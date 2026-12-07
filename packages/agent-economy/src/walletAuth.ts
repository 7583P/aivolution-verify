import type {
  AgentIdentityManifest,
  AgentSpecialization,
  AgentWalletPolicy,
  SpendAuthorizationDecision,
  SpendRequest
} from './types.js';

export interface WalletAuditRecord {
  auditId: string;
  requestId: string;
  agentId: string;
  taskId: string;
  recipientId: string;
  amountAiv: number;
  decision: SpendAuthorizationDecision['decision'];
  reasons: string[];
  timestamp: string;
}

function clampInt(val: unknown, fallback: number, min: number, max: number): number {
  const n = typeof val === 'number' ? val : Number(val);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, Math.floor(n)));
}

export function createDefaultWalletPolicy(params: {
  agentId: string;
  ownerId: string;
  authorizedBudgetAiv?: number;
  maxPerTaskAiv?: number;
  dailyLimitAiv?: number;
  monthlyLimitAiv?: number;
  humanApprovalThresholdAiv?: number;
  allowedRecipients?: string[];
  allowedServices?: AgentSpecialization[];
  ttlDays?: number;
}): AgentWalletPolicy {
  const now = new Date();
  const dayUtc = now.toISOString().slice(0, 10);
  const monthUtc = now.toISOString().slice(0, 7);
  const ttlDays = clampInt(params.ttlDays, 30, 1, 365);
  const maxPerTask = clampInt(params.maxPerTaskAiv, 100, 1, 1000);
  const daily = clampInt(params.dailyLimitAiv, 300, maxPerTask, 5000);
  const monthly = clampInt(params.monthlyLimitAiv, 3000, daily, 50_000);
  const total = clampInt(params.authorizedBudgetAiv, 1000, maxPerTask, 100_000);
  const humanThreshold = clampInt(params.humanApprovalThresholdAiv, 50, 1, maxPerTask);

  return {
    policyId: `wpol_${params.agentId}`,
    agentId: params.agentId,
    ownerId: params.ownerId,
    authorizedBudgetAiv: total,
    spentTotalAiv: 0,
    maxPerTaskAiv: maxPerTask,
    dailyLimitAiv: daily,
    spentTodayAiv: 0,
    dailyWindowUtc: dayUtc,
    monthlyLimitAiv: monthly,
    spentMonthAiv: 0,
    monthlyWindowUtc: monthUtc,
    allowedRecipients: [...(params.allowedRecipients ?? [])],
    allowedServices: [...(params.allowedServices ?? [])],
    humanApprovalThresholdAiv: humanThreshold,
    expiresAt: new Date(now.getTime() + ttlDays * 86_400_000).toISOString(),
    killSwitchActive: false,
    killSwitchReason: null,
    updatedAt: now.toISOString()
  };
}

/**
 * Deterministic policy engine strictly separated from AI models:
 * - AI agents can NEVER alter AgentWalletPolicy, export private keys, or bypass killSwitchActive.
 * - Rejects revoked agents, expired policies, non-positive amounts, non-allowlisted recipients/services,
 *   and any spend exceeding per-task, daily, monthly, or total authorized budget.
 * - Escalates spends above humanApprovalThresholdAiv to REQUIRES_HUMAN_APPROVAL unless a valid
 *   distinct humanApprovalRecord is present.
 */
export function authorizeAgentSpend(params: {
  policy: AgentWalletPolicy;
  request: SpendRequest;
  agent?: AgentIdentityManifest | null;
  nowIso?: string;
}): SpendAuthorizationDecision {
  const now = params.nowIso ? new Date(params.nowIso) : new Date();
  if (Number.isNaN(now.getTime())) {
    return {
      decision: 'DENIED',
      allowed: false,
      reasons: ['Invalid evaluation timestamp (fail-closed).'],
      remainingAuthorizedBudgetAiv: 0,
      remainingDailyAiv: 0,
      remainingMonthlyAiv: 0,
      evaluatedAt: new Date().toISOString()
    };
  }
  const nowIso = now.toISOString();
  const todayUtc = nowIso.slice(0, 10);
  const monthUtc = nowIso.slice(0, 7);
  const { policy, request, agent } = params;
  const reasons: string[] = [];

  const spentToday = policy.dailyWindowUtc === todayUtc ? policy.spentTodayAiv : 0;
  const spentMonth = policy.monthlyWindowUtc === monthUtc ? policy.spentMonthAiv : 0;
  const remTotal = Math.max(0, policy.authorizedBudgetAiv - policy.spentTotalAiv);
  const remDaily = Math.max(0, policy.dailyLimitAiv - spentToday);
  const remMonthly = Math.max(0, policy.monthlyLimitAiv - spentMonth);

  if (policy.killSwitchActive) {
    reasons.push(`KILL_SWITCH_ACTIVE: ${policy.killSwitchReason ?? 'Emergency stop enabled by owner.'}`);
  }
  if (agent && (agent.status !== 'ACTIVE' || agent.revocation.revoked)) {
    reasons.push(`Agent '${agent.agentId}' is not active or has been revoked.`);
  }
  if (policy.agentId !== request.agentId) {
    reasons.push(`Policy agentId '${policy.agentId}' does not match request agentId '${request.agentId}'.`);
  }
  if (Date.parse(policy.expiresAt) <= now.getTime() || Number.isNaN(Date.parse(policy.expiresAt))) {
    reasons.push(`Wallet authorization policy expired at ${policy.expiresAt}.`);
  }
  if (!Number.isFinite(request.amountAiv) || !Number.isInteger(request.amountAiv) || request.amountAiv <= 0) {
    reasons.push('Spend amount must be a positive integer in experimental AIV units.');
  }
  if (request.recipientId.trim().toLowerCase() === request.agentId.trim().toLowerCase()) {
    reasons.push('Self-payment to the requesting agent is prohibited.');
  }
  if (policy.allowedRecipients.length > 0 && !policy.allowedRecipients.includes(request.recipientId)) {
    reasons.push(`Recipient '${request.recipientId}' is not in the agent wallet recipient allowlist.`);
  }
  if (policy.allowedServices.length > 0 && !policy.allowedServices.includes(request.service)) {
    reasons.push(`Service '${request.service}' is not permitted by the agent wallet policy.`);
  }
  if (request.amountAiv > policy.maxPerTaskAiv) {
    reasons.push(`Amount (${request.amountAiv} AIV) exceeds per-task cap (${policy.maxPerTaskAiv} AIV).`);
  }
  if (request.amountAiv > remTotal) {
    reasons.push(`Amount (${request.amountAiv} AIV) exceeds remaining authorized budget (${remTotal} AIV).`);
  }
  if (request.amountAiv > remDaily) {
    reasons.push(`Amount (${request.amountAiv} AIV) exceeds remaining daily limit (${remDaily} AIV).`);
  }
  if (request.amountAiv > remMonthly) {
    reasons.push(`Amount (${request.amountAiv} AIV) exceeds remaining monthly limit (${remMonthly} AIV).`);
  }

  if (reasons.length > 0) {
    return {
      decision: 'DENIED',
      allowed: false,
      reasons,
      remainingAuthorizedBudgetAiv: remTotal,
      remainingDailyAiv: remDaily,
      remainingMonthlyAiv: remMonthly,
      evaluatedAt: nowIso
    };
  }

  if (request.amountAiv > policy.humanApprovalThresholdAiv) {
    const hr = request.humanApprovalRecord;
    const approvedAtMs = hr?.approvedAt ? Date.parse(hr.approvedAt) : NaN;
    const approvalFresh =
      !Number.isNaN(approvedAtMs) &&
      approvedAtMs <= now.getTime() + 5 * 60_000 &&
      now.getTime() - approvedAtMs <= 24 * 3_600_000;
    // Audit V08-H1 fix: require human approver to match policy.ownerId with fresh timestamp
    const validHuman =
      Boolean(hr) &&
      approvalFresh &&
      hr!.approverId.trim().toLowerCase() === policy.ownerId.trim().toLowerCase() &&
      hr!.approverId.trim().toLowerCase() !== request.agentId.trim().toLowerCase() &&
      hr!.approverId.trim().toLowerCase() !== request.requestedBy.trim().toLowerCase() &&
      hr!.note.trim().length >= 4;
    if (!validHuman) {
      return {
        decision: 'REQUIRES_HUMAN_APPROVAL',
        allowed: false,
        reasons: [
          `Amount (${request.amountAiv} AIV) exceeds human approval threshold (${policy.humanApprovalThresholdAiv} AIV); explicit fresh sign-off by policy owner '${policy.ownerId}' required.`
        ],
        remainingAuthorizedBudgetAiv: remTotal,
        remainingDailyAiv: remDaily,
        remainingMonthlyAiv: remMonthly,
        evaluatedAt: nowIso
      };
    }
  }

  return {
    decision: 'APPROVED',
    allowed: true,
    reasons: ['Deterministic wallet policy checks passed.'],
    remainingAuthorizedBudgetAiv: remTotal - request.amountAiv,
    remainingDailyAiv: remDaily - request.amountAiv,
    remainingMonthlyAiv: remMonthly - request.amountAiv,
    evaluatedAt: nowIso
  };
}

/**
 * Applies an approved spend to the wallet policy counters (immutable copy returned).
 */
export function recordApprovedWalletSpend(
  policy: AgentWalletPolicy,
  amountAiv: number,
  nowIso = new Date().toISOString()
): AgentWalletPolicy {
  const todayUtc = nowIso.slice(0, 10);
  const monthUtc = nowIso.slice(0, 7);
  const spentToday = (policy.dailyWindowUtc === todayUtc ? policy.spentTodayAiv : 0) + amountAiv;
  const spentMonth = (policy.monthlyWindowUtc === monthUtc ? policy.spentMonthAiv : 0) + amountAiv;
  return {
    ...policy,
    spentTotalAiv: policy.spentTotalAiv + amountAiv,
    spentTodayAiv: spentToday,
    dailyWindowUtc: todayUtc,
    spentMonthAiv: spentMonth,
    monthlyWindowUtc: monthUtc,
    updatedAt: nowIso
  };
}

/**
 * Immediately triggers or resets the emergency kill switch (owner-only action).
 */
export function setWalletKillSwitch(
  policy: AgentWalletPolicy,
  actorOwnerId: string,
  active: boolean,
  reason?: string
): AgentWalletPolicy {
  if (policy.ownerId !== actorOwnerId) {
    throw new Error('Forbidden: only the agent owner may toggle the emergency kill switch.');
  }
  return {
    ...policy,
    killSwitchActive: active,
    killSwitchReason: active ? (reason?.trim() || 'Owner emergency stop activated.') : null,
    updatedAt: new Date().toISOString()
  };
}
