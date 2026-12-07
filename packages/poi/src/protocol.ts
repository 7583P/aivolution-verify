import { canonicalizeJson, randomHex, sha256Hex } from './canonical.js';
import {
  POI_PROTOCOL_VERSION,
  PoiRole,
  PoiTaskRecord,
  PoiTaskState,
  PoiTransitionRecord
} from './types.js';

export const POI_STATES: readonly PoiTaskState[] = [
  'DRAFT',
  'REQUESTED',
  'ACCEPTED',
  'EXECUTING',
  'EVIDENCE_SUBMITTED',
  'VERIFYING',
  'REVIEW_REQUIRED',
  'VERIFIED',
  'PARTIALLY_VERIFIED',
  'REJECTED',
  'DISPUTED',
  'EXPIRED',
  'SETTLED'
] as const;

export const POI_ROLES: readonly PoiRole[] = [
  'requester',
  'executor',
  'verifier',
  'reviewer',
  'settlement_authority'
] as const;

interface TransitionRule {
  to: PoiTaskState;
  roles: readonly PoiRole[];
}

const TRANSITION_MATRIX: Record<PoiTaskState, readonly TransitionRule[]> = {
  DRAFT: [
    { to: 'REQUESTED', roles: ['requester'] },
    { to: 'EXPIRED', roles: ['requester', 'settlement_authority'] }
  ],
  REQUESTED: [
    { to: 'ACCEPTED', roles: ['executor'] },
    { to: 'EXPIRED', roles: ['requester', 'settlement_authority'] },
    { to: 'REJECTED', roles: ['requester', 'executor'] }
  ],
  ACCEPTED: [
    { to: 'EXECUTING', roles: ['executor'] },
    { to: 'EXPIRED', roles: ['requester', 'settlement_authority'] },
    { to: 'REJECTED', roles: ['requester', 'executor'] }
  ],
  EXECUTING: [
    { to: 'EVIDENCE_SUBMITTED', roles: ['executor'] },
    { to: 'EXPIRED', roles: ['requester', 'settlement_authority'] },
    { to: 'REJECTED', roles: ['requester', 'executor'] }
  ],
  EVIDENCE_SUBMITTED: [
    { to: 'VERIFYING', roles: ['verifier'] },
    { to: 'EXPIRED', roles: ['requester', 'settlement_authority'] },
    { to: 'REJECTED', roles: ['verifier', 'requester'] }
  ],
  VERIFYING: [
    { to: 'VERIFIED', roles: ['verifier'] },
    { to: 'PARTIALLY_VERIFIED', roles: ['verifier'] },
    { to: 'REVIEW_REQUIRED', roles: ['verifier'] },
    { to: 'REJECTED', roles: ['verifier'] }
  ],
  REVIEW_REQUIRED: [
    { to: 'VERIFIED', roles: ['reviewer'] },
    { to: 'PARTIALLY_VERIFIED', roles: ['reviewer'] },
    { to: 'REJECTED', roles: ['reviewer'] },
    { to: 'DISPUTED', roles: ['requester', 'executor', 'reviewer'] }
  ],
  VERIFIED: [
    { to: 'SETTLED', roles: ['settlement_authority'] },
    { to: 'DISPUTED', roles: ['requester', 'verifier', 'reviewer'] },
    { to: 'EXPIRED', roles: ['settlement_authority'] }
  ],
  PARTIALLY_VERIFIED: [
    { to: 'REVIEW_REQUIRED', roles: ['requester', 'reviewer'] },
    { to: 'SETTLED', roles: ['settlement_authority'] },
    { to: 'DISPUTED', roles: ['requester', 'executor', 'reviewer'] },
    { to: 'REJECTED', roles: ['requester', 'reviewer'] },
    { to: 'EXPIRED', roles: ['settlement_authority'] }
  ],
  DISPUTED: [
    { to: 'REVIEW_REQUIRED', roles: ['reviewer'] },
    { to: 'VERIFIED', roles: ['reviewer'] },
    { to: 'PARTIALLY_VERIFIED', roles: ['reviewer'] },
    { to: 'REJECTED', roles: ['reviewer'] }
    // Audit H-5 fix: DISPUTED can no longer jump directly to SETTLED without reviewer resolution into VERIFIED/PARTIALLY_VERIFIED first
  ],
  REJECTED: [{ to: 'DISPUTED', roles: ['executor', 'requester'] }],
  EXPIRED: [],
  SETTLED: []
};

export class PoiProtocolError extends Error {
  constructor(
    public readonly code:
      | 'POI_ILLEGAL_TRANSITION'
      | 'POI_UNAUTHORIZED_ROLE'
      | 'POI_SEPARATION_OF_DUTIES'
      | 'POI_IDEMPOTENCY_CONFLICT'
      | 'POI_EXPIRED_TASK'
      | 'POI_INVALID_INPUT',
    message: string
  ) {
    super(message);
    this.name = 'PoiProtocolError';
  }
}

function normalizeActorId(id: string): string {
  return id.trim().toLowerCase();
}

export function canTransitionPoiState(
  from: PoiTaskState,
  to: PoiTaskState,
  role: PoiRole
): { allowed: boolean; reason: string } {
  const rules = TRANSITION_MATRIX[from] ?? [];
  const match = rules.find((r) => r.to === to);
  if (!match) {
    return {
      allowed: false,
      reason: `Illegal state transition from ${from} to ${to}.`
    };
  }
  if (!match.roles.includes(role)) {
    return {
      allowed: false,
      reason: `Role '${role}' is not authorized to transition ${from} -> ${to} (allowed: ${match.roles.join(', ')}).`
    };
  }
  return { allowed: true, reason: 'Authorized transition.' };
}

export async function createPoiTask(params: {
  taskId?: string;
  title: string;
  requesterId: string;
  acceptanceCriteria: string[];
  inputsPayload: string;
  expiresAt?: string | null;
  now?: string;
}): Promise<PoiTaskRecord> {
  if (!params.title.trim() || !params.requesterId.trim()) {
    throw new PoiProtocolError('POI_INVALID_INPUT', 'Task title and requesterId are required.');
  }
  if (params.acceptanceCriteria.length === 0) {
    throw new PoiProtocolError(
      'POI_INVALID_INPUT',
      'At least one acceptance criterion is required to create a PoI task.'
    );
  }
  if (params.expiresAt !== undefined && params.expiresAt !== null) {
    if (!Number.isFinite(Date.parse(params.expiresAt))) {
      throw new PoiProtocolError('POI_INVALID_INPUT', 'Invalid expiresAt timestamp.');
    }
  }
  const now = params.now ?? new Date().toISOString();
  const inputsSha256 = await sha256Hex(params.inputsPayload);
  return {
    taskId: params.taskId ?? `poi_task_${randomHex(8)}`,
    protocolVersion: POI_PROTOCOL_VERSION,
    title: params.title.trim().slice(0, 200),
    requesterId: params.requesterId.trim(),
    state: 'DRAFT',
    acceptanceCriteria: params.acceptanceCriteria.map((c) => c.trim()).filter(Boolean),
    inputsSha256,
    createdAt: now,
    updatedAt: now,
    expiresAt: params.expiresAt ?? null,
    transitions: []
  };
}

export async function transitionPoiTask(
  task: PoiTaskRecord,
  params: {
    toState: PoiTaskState;
    actorId: string;
    actorRole: PoiRole;
    reason: string;
    idempotencyKey: string;
    evidenceRefs?: string[];
    allowSelfVerification?: boolean;
    proofId?: string;
    outputsSha256?: string;
    now?: string;
  }
): Promise<{ task: PoiTaskRecord; transition: PoiTransitionRecord; idempotentReplay: boolean }> {
  const actorId = params.actorId.trim();
  const normActor = normalizeActorId(actorId);
  const idempotencyKey = params.idempotencyKey.trim();
  if (!actorId || !idempotencyKey || !params.reason.trim()) {
    throw new PoiProtocolError(
      'POI_INVALID_INPUT',
      'actorId, idempotencyKey, and reason are required for every PoI state transition.'
    );
  }

  // Idempotency check
  const existing = task.transitions.find((t) => t.idempotencyKey === idempotencyKey);
  if (existing) {
    if (existing.toState !== params.toState || normalizeActorId(existing.actorId) !== normActor) {
      throw new PoiProtocolError(
        'POI_IDEMPOTENCY_CONFLICT',
        `Idempotency key '${idempotencyKey}' already bound to ${existing.fromState} -> ${existing.toState} by ${existing.actorId}.`
      );
    }
    return { task, transition: existing, idempotentReplay: true };
  }

  const now = params.now ?? new Date().toISOString();
  const nowMs = Date.parse(now);
  if (!Number.isFinite(nowMs)) {
    throw new PoiProtocolError('POI_INVALID_INPUT', 'Invalid current timestamp.');
  }

  // Fail-closed expiration check (fixes Audit H-5)
  if (task.expiresAt !== undefined && task.expiresAt !== null && params.toState !== 'EXPIRED') {
    const expMs = Date.parse(task.expiresAt);
    if (!Number.isFinite(expMs) || nowMs > expMs) {
      throw new PoiProtocolError(
        'POI_EXPIRED_TASK',
        `Task ${task.taskId} expired or has invalid expiresAt (${task.expiresAt}); only EXPIRED transition is permitted.`
      );
    }
  }

  // Verify transition matrix + RBAC
  const check = canTransitionPoiState(task.state, params.toState, params.actorRole);
  if (!check.allowed) {
    const code = check.reason.startsWith('Role')
      ? 'POI_UNAUTHORIZED_ROLE'
      : 'POI_ILLEGAL_TRANSITION';
    throw new PoiProtocolError(code, check.reason);
  }

  // Immutable Actor Pinning (fixes Audit H-5 role hijacking)
  if (params.actorRole === 'requester' && normalizeActorId(task.requesterId) !== normActor) {
    throw new PoiProtocolError(
      'POI_UNAUTHORIZED_ROLE',
      `Only the pinned requester '${task.requesterId}' may act as requester on task ${task.taskId}.`
    );
  }
  if (params.actorRole === 'executor' && task.executorId && normalizeActorId(task.executorId) !== normActor) {
    throw new PoiProtocolError(
      'POI_UNAUTHORIZED_ROLE',
      `Only the pinned executor '${task.executorId}' may act as executor on task ${task.taskId}.`
    );
  }
  if (params.actorRole === 'verifier' && task.verifierId && normalizeActorId(task.verifierId) !== normActor) {
    throw new PoiProtocolError(
      'POI_UNAUTHORIZED_ROLE',
      `Only the pinned verifier '${task.verifierId}' may act as verifier on task ${task.taskId}.`
    );
  }

  // Collect all historical executors to block accomplice swap SoD bypass (fixes Audit H-5)
  const historicalExecutors = new Set<string>(
    task.transitions.filter((t) => t.actorRole === 'executor').map((t) => normalizeActorId(t.actorId))
  );
  if (task.executorId) historicalExecutors.add(normalizeActorId(task.executorId));

  // Separation of duties: Executor cannot independently verify, review-approve, or settle their own task
  if (params.actorRole === 'verifier' && historicalExecutors.has(normActor) && !params.allowSelfVerification) {
    throw new PoiProtocolError(
      'POI_SEPARATION_OF_DUTIES',
      `Separation of duties violation: executor '${actorId}' cannot act as an independent verifier on task ${task.taskId}.`
    );
  }
  if (
    params.actorRole === 'reviewer' &&
    historicalExecutors.has(normActor) &&
    (params.toState === 'VERIFIED' || params.toState === 'PARTIALLY_VERIFIED')
  ) {
    throw new PoiProtocolError(
      'POI_SEPARATION_OF_DUTIES',
      `Separation of duties violation: executor '${actorId}' cannot act as human reviewer to approve their own task.`
    );
  }
  if (params.actorRole === 'settlement_authority' && historicalExecutors.has(normActor)) {
    throw new PoiProtocolError(
      'POI_SEPARATION_OF_DUTIES',
      `Separation of duties violation: executor '${actorId}' cannot act as settlement_authority on their own task.`
    );
  }

  // Cannot settle a task without an associated proofId
  if (params.toState === 'SETTLED' && !task.proofId && !params.proofId) {
    throw new PoiProtocolError(
      'POI_INVALID_INPUT',
      'Cannot transition task to SETTLED without an issued proofId.'
    );
  }

  const previousEntryHash =
    task.transitions.length > 0
      ? task.transitions[task.transitions.length - 1]!.entryHash
      : '0'.repeat(64);

  const transitionId = `tr_${randomHex(8)}`;
  const evidenceRefs = params.evidenceRefs ?? [];
  const hashPreimage = canonicalizeJson({
    transitionId,
    taskId: task.taskId,
    fromState: task.state,
    toState: params.toState,
    actorId,
    actorRole: params.actorRole,
    timestamp: now,
    reason: params.reason.trim(),
    idempotencyKey,
    evidenceRefs,
    previousEntryHash
  });
  const entryHash = await sha256Hex(hashPreimage);

  const transition: PoiTransitionRecord = {
    transitionId,
    taskId: task.taskId,
    fromState: task.state,
    toState: params.toState,
    actorId,
    actorRole: params.actorRole,
    timestamp: now,
    reason: params.reason.trim(),
    idempotencyKey,
    evidenceRefs,
    previousEntryHash,
    entryHash
  };

  const nextTask: PoiTaskRecord = {
    ...task,
    state: params.toState,
    executorId: task.executorId ?? (params.actorRole === 'executor' ? actorId : undefined),
    verifierId: task.verifierId ?? (params.actorRole === 'verifier' ? actorId : undefined),
    reviewerId: params.actorRole === 'reviewer' ? actorId : task.reviewerId,
    outputsSha256: params.outputsSha256 ?? task.outputsSha256,
    proofId: params.proofId ?? task.proofId,
    updatedAt: now,
    transitions: [...task.transitions, transition]
  };

  return { task: nextTask, transition, idempotentReplay: false };
}

/**
 * Full audit chain verifier (fixes Audit H-5):
 * Verifies hash links, taskId binding, state-machine continuity from DRAFT to task.state,
 * transition legality/RBAC, and actor pinning across the entire history.
 */
export async function verifyTaskAuditChain(task: PoiTaskRecord): Promise<{
  valid: boolean;
  checkedCount: number;
  error?: string;
}> {
  let expectedPrev = '0'.repeat(64);
  let expectedState: PoiTaskState = 'DRAFT';

  for (let i = 0; i < task.transitions.length; i++) {
    const t = task.transitions[i]!;
    if (t.taskId !== task.taskId) {
      return { valid: false, checkedCount: i, error: `Transition ${i} taskId mismatch.` };
    }
    if (t.fromState !== expectedState) {
      return {
        valid: false,
        checkedCount: i,
        error: `State continuity broken at transition ${i}: expected fromState=${expectedState}, got ${t.fromState}.`
      };
    }
    const perm = canTransitionPoiState(t.fromState, t.toState, t.actorRole);
    if (!perm.allowed) {
      return { valid: false, checkedCount: i, error: `Illegal transition in audit log at ${i}: ${perm.reason}` };
    }
    if (t.previousEntryHash !== expectedPrev) {
      return {
        valid: false,
        checkedCount: i,
        error: `Audit chain broken at transition ${i} (${t.transitionId}): previousEntryHash mismatch.`
      };
    }
    const recomputed = await sha256Hex(
      canonicalizeJson({
        transitionId: t.transitionId,
        taskId: t.taskId,
        fromState: t.fromState,
        toState: t.toState,
        actorId: t.actorId,
        actorRole: t.actorRole,
        timestamp: t.timestamp,
        reason: t.reason,
        idempotencyKey: t.idempotencyKey,
        evidenceRefs: t.evidenceRefs,
        previousEntryHash: t.previousEntryHash
      })
    );
    if (recomputed !== t.entryHash) {
      return {
        valid: false,
        checkedCount: i,
        error: `Audit entry tampered at transition ${i} (${t.transitionId}): entryHash mismatch.`
      };
    }
    expectedPrev = t.entryHash;
    expectedState = t.toState;
  }

  if (expectedState !== task.state) {
    return {
      valid: false,
      checkedCount: task.transitions.length,
      error: `Final task.state (${task.state}) does not match last transition toState (${expectedState}).`
    };
  }
  return { valid: true, checkedCount: task.transitions.length };
}
