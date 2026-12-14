import { canonicalizeJson, sha256Hex, type PoiTaskState, type VerificationTrustLevel } from '@aivolution-verify/poi';
import { isValidSpecialization } from './identity.js';
import type {
  AgentSpecialization,
  MarketTaskRecord,
  TaskMarketState,
  TaskMarketTransition
} from './types.js';

/**
 * Audit V08-H9 hardened transition table:
 * - DISPUTED cannot jump straight to SETTLED (must go through ACCEPTED or REFUNDED).
 * - CANCELLED & EXPIRED permit REFUNDED exit so escrowed funds can never be trapped.
 */
export const ALLOWED_TASK_MARKET_TRANSITIONS: Readonly<Record<TaskMarketState, readonly TaskMarketState[]>> = {
  OPEN: ['BIDDING', 'ASSIGNED', 'CANCELLED', 'EXPIRED'],
  BIDDING: ['ASSIGNED', 'CANCELLED', 'EXPIRED'],
  ASSIGNED: ['FUNDS_RESERVED', 'CANCELLED', 'EXPIRED'],
  FUNDS_RESERVED: ['IN_PROGRESS', 'REFUNDED', 'CANCELLED', 'EXPIRED'],
  IN_PROGRESS: ['EVIDENCE_SUBMITTED', 'CANCELLED', 'EXPIRED'],
  EVIDENCE_SUBMITTED: ['VERIFYING', 'CANCELLED', 'EXPIRED'],
  VERIFYING: ['ACCEPTED', 'REJECTED', 'REVIEW_REQUIRED', 'DISPUTED'],
  REVIEW_REQUIRED: ['ACCEPTED', 'REJECTED', 'DISPUTED'],
  ACCEPTED: ['SETTLED', 'DISPUTED'],
  REJECTED: ['REFUNDED', 'DISPUTED'],
  DISPUTED: ['ACCEPTED', 'REJECTED', 'REFUNDED'],
  REFUNDED: [],
  SETTLED: [],
  CANCELLED: ['REFUNDED'],
  EXPIRED: ['REFUNDED']
};

export const TERMINAL_TASK_MARKET_STATES: ReadonlySet<TaskMarketState> = new Set([
  'REFUNDED',
  'SETTLED'
]);

export function mapMarketStateToPoiState(state: TaskMarketState): PoiTaskState {
  switch (state) {
    case 'OPEN':
    case 'BIDDING':
      return 'REQUESTED';
    case 'ASSIGNED':
    case 'FUNDS_RESERVED':
      return 'ACCEPTED';
    case 'IN_PROGRESS':
      return 'EXECUTING';
    case 'EVIDENCE_SUBMITTED':
      return 'EVIDENCE_SUBMITTED';
    case 'VERIFYING':
      return 'VERIFYING';
    case 'REVIEW_REQUIRED':
      return 'REVIEW_REQUIRED';
    case 'ACCEPTED':
      return 'VERIFIED';
    case 'REJECTED':
      return 'REJECTED';
    case 'DISPUTED':
      return 'DISPUTED';
    case 'SETTLED':
      return 'SETTLED';
    case 'REFUNDED':
    case 'CANCELLED':
    case 'EXPIRED':
      return 'EXPIRED';
  }
}

export interface CreateMarketTaskInput {
  taskId: string;
  title: string;
  description: string;
  specialization: AgentSpecialization;
  requiredCapabilities: string[];
  requesterId: string;
  requesterOwnerId: string;
  requirements: string[];
  acceptanceCriteria: string[];
  maxBudgetAiv: number;
  deadlineAt: string;
  verificationPolicyPreset?: MarketTaskRecord['verificationPolicyPreset'];
  requiredEvidenceTypes?: string[];
  minTrustLevel?: VerificationTrustLevel;
  requiresHumanApproval?: boolean;
  subjectiveCriteria?: boolean;
  disputePolicy?: string;
  isDemo?: boolean;
}

export async function createMarketTask(input: CreateMarketTaskInput): Promise<MarketTaskRecord> {
  if (!input.taskId || !/^[a-z0-9][a-z0-9_-]{2,79}$/i.test(input.taskId)) {
    throw new Error('Invalid taskId format.');
  }
  if (!isValidSpecialization(input.specialization)) {
    throw new Error(`Invalid specialization '${String(input.specialization)}'.`);
  }
  if (!Number.isInteger(input.maxBudgetAiv) || input.maxBudgetAiv < 2 || input.maxBudgetAiv > 10_000) {
    throw new Error('maxBudgetAiv must be an integer between 2 and 10,000 experimental AIV.');
  }
  if (!input.acceptanceCriteria || input.acceptanceCriteria.length === 0) {
    throw new Error('At least one verifiable acceptance criterion is required.');
  }
  if (Number.isNaN(Date.parse(input.deadlineAt))) {
    throw new Error('Valid ISO deadlineAt timestamp is required.');
  }
  const nowIso = new Date().toISOString();
  const genesisHash = await sha256Hex(
    canonicalizeJson({
      taskId: input.taskId,
      requesterId: input.requesterId,
      maxBudgetAiv: input.maxBudgetAiv,
      createdAt: nowIso
    })
  );

  return {
    taskId: input.taskId,
    title: input.title.trim().slice(0, 120),
    description: input.description.trim().slice(0, 1000),
    specialization: input.specialization,
    requiredCapabilities: Array.from(
      new Set(input.requiredCapabilities.map((c) => c.trim().toLowerCase()).filter(Boolean))
    ),
    requesterId: input.requesterId,
    requesterOwnerId: input.requesterOwnerId,
    executorId: null,
    executorOwnerId: null,
    verifierId: null,
    verifierOwnerId: null,
    requirements: input.requirements.map((r) => r.trim()).filter(Boolean).slice(0, 20),
    acceptanceCriteria: input.acceptanceCriteria.map((c) => c.trim()).filter(Boolean).slice(0, 20),
    maxBudgetAiv: input.maxBudgetAiv,
    escrowedAiv: 0,
    settledAiv: 0,
    refundedAiv: 0,
    deadlineAt: input.deadlineAt,
    verificationPolicyPreset: input.verificationPolicyPreset ?? 'indie-software-default',
    requiredEvidenceTypes: input.requiredEvidenceTypes ?? ['build', 'tests', 'artifacts'],
    minTrustLevel: input.minTrustLevel ?? 'SIGNED_SELF_REPORTED',
    requiresHumanApproval: Boolean(input.requiresHumanApproval || input.subjectiveCriteria),
    subjectiveCriteria: Boolean(input.subjectiveCriteria),
    disputePolicy:
      input.disputePolicy ??
      'Independent verifier re-check + human reviewer arbitration; escrowed funds frozen during DISPUTED state.',
    state: 'OPEN',
    proofId: null,
    disputeReason: null,
    isDemo: Boolean(input.isDemo),
    createdAt: nowIso,
    updatedAt: nowIso,
    transitions: [
      {
        seq: 0,
        from: 'OPEN',
        to: 'OPEN',
        actorId: input.requesterId,
        actorRole: 'requester',
        idempotencyKey: `init:${input.taskId}`,
        timestamp: nowIso,
        note: 'Task created in OPEN state.',
        prevHash: '0'.repeat(64),
        entryHash: genesisHash
      }
    ]
  };
}

export interface TransitionMarketTaskInput {
  task: MarketTaskRecord;
  to: TaskMarketState;
  actorId: string;
  actorRole: TaskMarketTransition['actorRole'];
  idempotencyKey: string;
  note?: string;
  executorId?: string;
  executorOwnerId?: string;
  verifierId?: string;
  verifierOwnerId?: string;
  escrowedAiv?: number;
  settledAiv?: number;
  refundedAiv?: number;
  proofId?: string;
  disputeReason?: string;
}

export async function transitionMarketTask(
  input: TransitionMarketTaskInput
): Promise<{ task: MarketTaskRecord; idempotentReplay: boolean }> {
  const { task, to, actorId, actorRole, idempotencyKey } = input;
  if (!idempotencyKey || idempotencyKey.trim().length < 4) {
    throw new Error('Non-empty idempotencyKey (min 4 chars) is required for every task transition.');
  }

  const prior = task.transitions.find((t) => t.idempotencyKey === idempotencyKey);
  if (prior) {
    if (prior.to !== to || prior.actorId !== actorId) {
      throw new Error('Idempotency key conflict: key already used with different transition target or actor.');
    }
    return { task, idempotentReplay: true };
  }

  const allowed = ALLOWED_TASK_MARKET_TRANSITIONS[task.state];
  if (!allowed || !allowed.includes(to)) {
    throw new Error(`Illegal task state transition: '${task.state}' -> '${to}'.`);
  }

  const norm = (s: string | null | undefined) => (s ?? '').trim().toLowerCase();

  // Strict actor pinning & role authorization per target state (Audit V08-H9 hardened)
  if (to === 'BIDDING') {
    if (actorRole !== 'requester' && actorRole !== 'system') {
      throw new Error('Only requester or system may open BIDDING.');
    }
    if (actorRole === 'requester' && norm(actorId) !== norm(task.requesterId)) {
      throw new Error('Only pinned task requester may transition to BIDDING.');
    }
  }
  if (to === 'ASSIGNED') {
    if (actorRole !== 'requester' && actorRole !== 'system') {
      throw new Error('Only requester or orchestrator system may assign an executor.');
    }
    if (actorRole === 'requester' && norm(actorId) !== norm(task.requesterId)) {
      throw new Error('Only pinned task requester may assign an executor.');
    }
    if (!input.executorId || norm(input.executorId) === norm(task.requesterId)) {
      throw new Error('Assigned executorId must be non-empty and distinct from requesterId.');
    }
    if (input.executorOwnerId && norm(input.executorOwnerId) === norm(task.requesterOwnerId)) {
      throw new Error('Assigned executorOwnerId must be distinct from requesterOwnerId.');
    }
  }
  if (to === 'FUNDS_RESERVED') {
    if (actorRole !== 'requester' && actorRole !== 'settlement_authority') {
      throw new Error('Only requester or settlement_authority may reserve escrow funds.');
    }
    if (actorRole === 'requester' && norm(actorId) !== norm(task.requesterId)) {
      throw new Error('Only pinned task requester may reserve funds.');
    }
    const amt = input.escrowedAiv ?? task.maxBudgetAiv;
    if (!Number.isInteger(amt) || amt <= 0 || amt > task.maxBudgetAiv) {
      throw new Error('Escrowed amount must be a positive integer <= maxBudgetAiv.');
    }
  }
  if (to === 'IN_PROGRESS' || to === 'EVIDENCE_SUBMITTED') {
    if (actorRole !== 'executor' || !task.executorId || norm(actorId) !== norm(task.executorId)) {
      throw new Error(`Only pinned executor '${task.executorId}' may transition task to '${to}'.`);
    }
  }
  if (to === 'VERIFYING') {
    if (actorRole !== 'verifier') {
      throw new Error('Only verifier role may transition task to VERIFYING.');
    }
    const verId = input.verifierId ?? actorId;
    if (task.executorId && norm(verId) === norm(task.executorId)) {
      throw new Error('Separation of duties violation: executor cannot verify their own task.');
    }
    if (task.executorOwnerId && input.verifierOwnerId && norm(task.executorOwnerId) === norm(input.verifierOwnerId)) {
      throw new Error('Separation of duties violation: verifier owner cannot match executor owner.');
    }
  }
  if (to === 'ACCEPTED' || to === 'REJECTED' || to === 'REVIEW_REQUIRED') {
    if (actorRole !== 'verifier' && actorRole !== 'reviewer') {
      throw new Error(`Only verifier or reviewer may transition task to '${to}'.`);
    }
    if (actorRole === 'verifier' && task.verifierId && norm(actorId) !== norm(task.verifierId)) {
      throw new Error(`Only pinned verifier '${task.verifierId}' may finalize verification as '${to}'.`);
    }
    if (task.executorId && norm(actorId) === norm(task.executorId)) {
      throw new Error('Executor cannot accept or review their own deliverable.');
    }
    if (task.executorOwnerId && norm(actorId) === norm(task.executorOwnerId)) {
      throw new Error('Executor owner cannot self-approve deliverables.');
    }
  }
  if (to === 'DISPUTED') {
    if (actorRole !== 'requester' && actorRole !== 'executor' && actorRole !== 'reviewer') {
      throw new Error('Only requester, executor, or reviewer may open a dispute.');
    }
    if (actorRole === 'requester' && norm(actorId) !== norm(task.requesterId)) {
      throw new Error('Only pinned requester may open a requester dispute.');
    }
    if (actorRole === 'executor' && (!task.executorId || norm(actorId) !== norm(task.executorId))) {
      throw new Error('Only pinned executor may open an executor dispute.');
    }
  }
  if (to === 'EXPIRED') {
    if (actorRole !== 'system' && actorRole !== 'settlement_authority') {
      throw new Error('Only system or settlement_authority may mark a task EXPIRED.');
    }
  }
  if (to === 'SETTLED') {
    if (actorRole !== 'settlement_authority') {
      throw new Error('Only settlement_authority may mark a task SETTLED.');
    }
    const nextSettled = input.settledAiv ?? task.settledAiv;
    const nextRefunded = input.refundedAiv ?? task.refundedAiv;
    const finalProofId = input.proofId ?? task.proofId;
    if (!finalProofId) {
      throw new Error('Cannot transition task to SETTLED without a bound proofId.');
    }
    if (!Number.isInteger(nextSettled) || nextSettled < 2 || nextSettled + nextRefunded > task.escrowedAiv) {
      throw new Error('Settlement accounting bounds violated: settledAiv + refundedAiv must be <= escrowedAiv.');
    }
  }
  if (to === 'REFUNDED') {
    if (actorRole !== 'settlement_authority' && actorRole !== 'reviewer') {
      throw new Error('Only settlement_authority or reviewer may mark a task REFUNDED.');
    }
    const nextRefunded = input.refundedAiv ?? task.refundedAiv;
    if (!Number.isInteger(nextRefunded) || nextRefunded < 0 || task.settledAiv + nextRefunded > task.escrowedAiv) {
      throw new Error('Refund accounting bounds violated: settledAiv + refundedAiv must be <= escrowedAiv.');
    }
  }
  if (to === 'CANCELLED') {
    if (actorRole !== 'requester' && actorRole !== 'system' && actorRole !== 'reviewer') {
      throw new Error('Only requester, reviewer, or system may cancel a task.');
    }
    if (actorRole === 'requester' && norm(actorId) !== norm(task.requesterId)) {
      throw new Error('Only pinned task requester may cancel.');
    }
  }

  const nowIso = new Date().toISOString();
  const prev = task.transitions[task.transitions.length - 1]!;
  const seq = prev.seq + 1;
  const entryPayload = {
    seq,
    taskId: task.taskId,
    from: task.state,
    to,
    actorId,
    actorRole,
    idempotencyKey,
    timestamp: nowIso,
    note: input.note ?? '',
    prevHash: prev.entryHash
  };
  const entryHash = await sha256Hex(canonicalizeJson(entryPayload));

  // Immutable identity pinning: executor only pinned on ASSIGNED, verifier only pinned on VERIFYING
  const nextTask: MarketTaskRecord = {
    ...task,
    state: to,
    executorId: to === 'ASSIGNED' ? (input.executorId ?? task.executorId) : task.executorId,
    executorOwnerId: to === 'ASSIGNED' ? (input.executorOwnerId ?? task.executorOwnerId) : task.executorOwnerId,
    verifierId: to === 'VERIFYING' ? (input.verifierId ?? actorId) : task.verifierId,
    verifierOwnerId: to === 'VERIFYING' ? (input.verifierOwnerId ?? task.verifierOwnerId) : task.verifierOwnerId,
    escrowedAiv: to === 'FUNDS_RESERVED' ? (input.escrowedAiv ?? task.maxBudgetAiv) : task.escrowedAiv,
    settledAiv: to === 'SETTLED' && input.settledAiv !== undefined ? input.settledAiv : task.settledAiv,
    refundedAiv:
      (to === 'SETTLED' || to === 'REFUNDED') && input.refundedAiv !== undefined
        ? input.refundedAiv
        : task.refundedAiv,
    proofId: input.proofId && !task.proofId ? input.proofId : task.proofId,
    disputeReason: to === 'DISPUTED' ? (input.disputeReason ?? task.disputeReason) : task.disputeReason,
    updatedAt: nowIso,
    transitions: [
      ...task.transitions,
      {
        seq,
        from: task.state,
        to,
        actorId,
        actorRole,
        idempotencyKey,
        timestamp: nowIso,
        note: input.note,
        prevHash: prev.entryHash,
        entryHash
      }
    ]
  };

  return { task: nextTask, idempotentReplay: false };
}

/**
 * Verifies the entire tamper-evident transition chain INCLUDING genesis transitions[0] (Audit V08-H9 fix).
 */
export async function verifyMarketTaskAuditChain(task: MarketTaskRecord): Promise<{ valid: boolean; error?: string }> {
  if (task.transitions.length === 0) return { valid: false, error: 'Missing genesis transition.' };
  const gen = task.transitions[0]!;
  if (gen.seq !== 0 || gen.prevHash !== '0'.repeat(64) || gen.from !== 'OPEN' || gen.to !== 'OPEN') {
    return { valid: false, error: 'Corrupted genesis transition metadata.' };
  }
  const recomputedGenesis = await sha256Hex(
    canonicalizeJson({
      taskId: task.taskId,
      requesterId: task.requesterId,
      maxBudgetAiv: task.maxBudgetAiv,
      createdAt: task.createdAt
    })
  );
  if (recomputedGenesis !== gen.entryHash) {
    return { valid: false, error: 'Tampered genesis hash (initial taskId/requesterId/maxBudgetAiv altered).' };
  }
  for (let i = 1; i < task.transitions.length; i++) {
    const prev = task.transitions[i - 1]!;
    const cur = task.transitions[i]!;
    if (cur.seq !== prev.seq + 1) return { valid: false, error: `Broken sequence at index ${i}.` };
    if (cur.prevHash !== prev.entryHash) return { valid: false, error: `Broken hash chain at seq ${cur.seq}.` };
    const recomputed = await sha256Hex(
      canonicalizeJson({
        seq: cur.seq,
        taskId: task.taskId,
        from: cur.from,
        to: cur.to,
        actorId: cur.actorId,
        actorRole: cur.actorRole,
        idempotencyKey: cur.idempotencyKey,
        timestamp: cur.timestamp,
        note: cur.note ?? '',
        prevHash: cur.prevHash
      })
    );
    if (recomputed !== cur.entryHash) {
      return { valid: false, error: `Tampered transition hash at seq ${cur.seq}.` };
    }
  }
  return { valid: true };
}
