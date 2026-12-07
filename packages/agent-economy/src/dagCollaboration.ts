import { isValidSpecialization } from './identity.js';
import type {
  AgentIdentityManifest,
  AgentSpecialization,
  CollaborationDag,
  SubtaskNode
} from './types.js';

export const MAX_DELEGATION_DEPTH = 3;
export const MAX_SUBTASKS_PER_TASK = 12;
export const MAX_CONCURRENT_SUBTASKS = 6;
export const MAX_SUBTASK_TIMEOUT_SECONDS = 600;
export const MAX_SUBTASK_RETRIES = 2;

export interface SubtaskSpecInput {
  subtaskId: string;
  title: string;
  specialization: AgentSpecialization;
  requiredCapabilities: string[];
  assignedAgentId: string;
  assignedOwnerId: string;
  dependsOn?: string[];
  depth?: number;
  budgetAiv: number;
  timeoutSeconds?: number;
  maxRetries?: number;
  critical?: boolean;
}

export interface CreateCollaborationDagInput {
  dagId: string;
  rootTaskId: string;
  coordinator: AgentIdentityManifest;
  parentBudgetAiv: number;
  maxDepth?: number;
  maxConcurrency?: number;
  subtasks: SubtaskSpecInput[];
}

/**
 * Validates and constructs an acyclic DAG of authorized delegated subtasks (Audit V08-H6 hardened):
 * - Enforces coordinator canDelegateSubtasks, active status, and maxTaskBudgetAiv cap.
 * - Rejects circular dependencies AND enforces actual topological longest-path depth <= maxDepth.
 * - Validates every subtask specialization against valid specializations & coordinator permissions.
 * - Enforces strict budget conservation: sum(subtask.budgetAiv) <= parentBudgetAiv <= coordinator.maxTaskBudgetAiv.
 */
export function createCollaborationDag(input: CreateCollaborationDagInput): CollaborationDag {
  const { coordinator, parentBudgetAiv, subtasks } = input;
  if (coordinator.status !== 'ACTIVE' || coordinator.revocation.revoked) {
    throw new Error(`Coordinator agent '${coordinator.agentId}' is inactive or revoked.`);
  }
  if (!coordinator.permissions.canDelegateSubtasks) {
    throw new Error(`Unauthorized delegation: agent '${coordinator.agentId}' lacks canDelegateSubtasks permission.`);
  }
  if (!Number.isInteger(parentBudgetAiv) || parentBudgetAiv <= 0) {
    throw new Error('parentBudgetAiv must be a positive integer.');
  }
  if (parentBudgetAiv > coordinator.economicLimits.maxTaskBudgetAiv) {
    throw new Error(
      `Budget escalation blocked: parentBudgetAiv (${parentBudgetAiv}) exceeds coordinator maxTaskBudgetAiv (${coordinator.economicLimits.maxTaskBudgetAiv}).`
    );
  }
  if (subtasks.length === 0 || subtasks.length > MAX_SUBTASKS_PER_TASK) {
    throw new Error(`Subtasks count must be between 1 and ${MAX_SUBTASKS_PER_TASK}.`);
  }

  const maxDepth = Math.min(
    MAX_DELEGATION_DEPTH,
    coordinator.permissions.maxDelegationDepth,
    Number.isFinite(input.maxDepth) ? Math.max(1, Math.floor(input.maxDepth!)) : MAX_DELEGATION_DEPTH
  );
  if (maxDepth < 1) {
    throw new Error('Coordinator maxDelegationDepth is 0; delegation is forbidden.');
  }
  const maxConcurrency = Number.isFinite(input.maxConcurrency)
    ? Math.max(1, Math.min(MAX_CONCURRENT_SUBTASKS, Math.floor(input.maxConcurrency!)))
    : MAX_CONCURRENT_SUBTASKS;

  const coordAllowsAllOrchestrated = coordinator.permissions.allowedSpecializations.includes('orchestration');
  const idSet = new Set<string>();
  let totalBudget = 0;
  const nodes: SubtaskNode[] = [];

  for (const st of subtasks) {
    if (!st.subtaskId || idSet.has(st.subtaskId)) {
      throw new Error(`Duplicate or empty subtaskId '${st.subtaskId}'.`);
    }
    idSet.add(st.subtaskId);

    if (!isValidSpecialization(st.specialization)) {
      throw new Error(`Invalid subtask specialization '${String(st.specialization)}'.`);
    }
    if (
      !coordAllowsAllOrchestrated &&
      !coordinator.permissions.allowedSpecializations.includes(st.specialization)
    ) {
      throw new Error(
        `Specialization escalation blocked: coordinator '${coordinator.agentId}' is not permitted to delegate '${st.specialization}'.`
      );
    }

    const declaredDepth = Number.isFinite(st.depth) ? Math.floor(st.depth!) : 1;
    if (declaredDepth < 1 || declaredDepth > maxDepth) {
      throw new Error(
        `Delegation depth violation on '${st.subtaskId}': depth ${declaredDepth} exceeds authorized cap ${maxDepth} (prevents infinite delegation).`
      );
    }
    if (!Number.isInteger(st.budgetAiv) || st.budgetAiv <= 0) {
      throw new Error(`Subtask '${st.subtaskId}' budgetAiv must be a positive integer.`);
    }
    totalBudget += st.budgetAiv;

    const timeoutSeconds = Number.isFinite(st.timeoutSeconds)
      ? Math.max(5, Math.min(MAX_SUBTASK_TIMEOUT_SECONDS, Math.floor(st.timeoutSeconds!)))
      : 120;
    const maxRetries = Number.isFinite(st.maxRetries)
      ? Math.max(0, Math.min(MAX_SUBTASK_RETRIES, Math.floor(st.maxRetries!)))
      : 1;

    nodes.push({
      subtaskId: st.subtaskId,
      parentTaskId: input.rootTaskId,
      title: st.title.trim().slice(0, 120),
      specialization: st.specialization,
      requiredCapabilities: Array.from(new Set(st.requiredCapabilities.map((c) => c.trim().toLowerCase()))),
      assignedAgentId: st.assignedAgentId,
      assignedOwnerId: st.assignedOwnerId,
      dependsOn: Array.from(new Set(st.dependsOn ?? [])),
      depth: declaredDepth,
      budgetAiv: st.budgetAiv,
      timeoutSeconds,
      maxRetries,
      retriesUsed: 0,
      critical: st.critical ?? true,
      status: 'PENDING',
      proofId: null,
      error: null
    });
  }

  if (totalBudget > parentBudgetAiv) {
    throw new Error(
      `Budget escalation blocked: sum of subtask budgets (${totalBudget} AIV) exceeds parent task budget (${parentBudgetAiv} AIV).`
    );
  }

  // Kahn's topological sort + longest dependency path depth check (Audit V08-H6 fix)
  const inDegree = new Map<string, number>();
  const adjacency = new Map<string, string[]>();
  const computedDepth = new Map<string, number>();
  for (const n of nodes) {
    inDegree.set(n.subtaskId, 0);
    adjacency.set(n.subtaskId, []);
    computedDepth.set(n.subtaskId, 1);
  }
  for (const n of nodes) {
    for (const dep of n.dependsOn) {
      if (!idSet.has(dep)) {
        throw new Error(`Subtask '${n.subtaskId}' depends on unknown subtask '${dep}'.`);
      }
      if (dep === n.subtaskId) {
        throw new Error(`Cycle detected: subtask '${n.subtaskId}' cannot depend on itself.`);
      }
      adjacency.get(dep)!.push(n.subtaskId);
      inDegree.set(n.subtaskId, (inDegree.get(n.subtaskId) ?? 0) + 1);
    }
  }

  const queue: string[] = [];
  for (const [id, deg] of inDegree.entries()) {
    if (deg === 0) queue.push(id);
  }
  const topologicalOrder: string[] = [];
  while (queue.length > 0) {
    const cur = queue.shift()!;
    topologicalOrder.push(cur);
    const curDepth = computedDepth.get(cur) ?? 1;
    for (const nxt of adjacency.get(cur) ?? []) {
      const nextPathDepth = Math.max(computedDepth.get(nxt) ?? 1, curDepth + 1);
      computedDepth.set(nxt, nextPathDepth);
      if (nextPathDepth > maxDepth) {
        throw new Error(
          `Delegation depth violation on '${nxt}': dependency chain length ${nextPathDepth} exceeds cap ${maxDepth}.`
        );
      }
      const nextDeg = (inDegree.get(nxt) ?? 0) - 1;
      inDegree.set(nxt, nextDeg);
      if (nextDeg === 0) queue.push(nxt);
    }
  }

  if (topologicalOrder.length !== nodes.length) {
    throw new Error('Cycle detected in task collaboration graph; circular dependencies are forbidden.');
  }

  // Sync actual topological depth and promote initial roots bounded by maxConcurrency
  let readyCount = 0;
  for (const n of nodes) {
    n.depth = Math.max(n.depth, computedDepth.get(n.subtaskId) ?? 1);
    if (n.dependsOn.length === 0 && readyCount < maxConcurrency) {
      n.status = 'READY';
      readyCount++;
    }
  }

  return {
    dagId: input.dagId,
    rootTaskId: input.rootTaskId,
    coordinatorAgentId: coordinator.agentId,
    coordinatorOwnerId: coordinator.ownerId,
    parentBudgetAiv,
    allocatedBudgetAiv: totalBudget,
    maxDepth,
    maxConcurrency,
    nodes,
    topologicalOrder,
    status: 'ACTIVE',
    createdAt: new Date().toISOString()
  };
}

export function getRunnableSubtasks(dag: CollaborationDag): SubtaskNode[] {
  if (dag.status !== 'ACTIVE') return [];
  const runningCount = dag.nodes.filter((n) => n.status === 'RUNNING').length;
  const slots = Math.max(0, dag.maxConcurrency - runningCount);
  if (slots === 0) return [];
  const verifiedIds = new Set(dag.nodes.filter((n) => n.status === 'VERIFIED').map((n) => n.subtaskId));
  const runnable = dag.nodes.filter(
    (n) =>
      (n.status === 'PENDING' || n.status === 'READY') &&
      n.dependsOn.every((dep) => verifiedIds.has(dep))
  );
  return runnable.slice(0, slots);
}

/**
 * Updates a subtask outcome with dependency enforcement, proofId requirement, concurrency cap, and safe retries.
 */
export function updateSubtaskOutcome(params: {
  dag: CollaborationDag;
  subtaskId: string;
  outcome: 'VERIFIED' | 'FAILED';
  proofId?: string;
  error?: string;
}): CollaborationDag {
  const { dag, subtaskId, outcome, proofId, error } = params;
  const nodes = dag.nodes.map((n) => ({ ...n }));
  const target = nodes.find((n) => n.subtaskId === subtaskId);
  if (!target) throw new Error(`Subtask '${subtaskId}' not found in DAG '${dag.dagId}'.`);
  if (dag.status !== 'ACTIVE') {
    throw new Error(`Cannot update subtask on non-active DAG (status=${dag.status}).`);
  }
  if (target.status !== 'READY' && target.status !== 'RUNNING') {
    throw new Error(`Subtask '${subtaskId}' is in state '${target.status}' and cannot be completed out of order.`);
  }
  const verifiedBefore = new Set(nodes.filter((n) => n.status === 'VERIFIED').map((n) => n.subtaskId));
  if (!target.dependsOn.every((d) => verifiedBefore.has(d))) {
    throw new Error(`Subtask '${subtaskId}' cannot finish before all dependencies are VERIFIED.`);
  }

  if (outcome === 'VERIFIED') {
    if (!proofId || proofId.trim().length < 4) {
      throw new Error(`Subtask '${subtaskId}' requires a non-empty proofId to be marked VERIFIED.`);
    }
    target.status = 'VERIFIED';
    target.proofId = proofId.trim();
    target.error = null;
  } else {
    if (target.retriesUsed < target.maxRetries) {
      target.retriesUsed += 1;
      target.status = 'READY';
      target.error = `Retry ${target.retriesUsed}/${target.maxRetries}: ${error ?? 'execution failed'}`;
    } else {
      target.status = 'FAILED';
      target.error = error ?? 'Subtask failed after exhausting safe retries.';
      if (target.critical) {
        for (const n of nodes) {
          if (n.status === 'PENDING' || n.status === 'READY' || n.status === 'RUNNING') {
            n.status = 'CANCELLED';
            n.error = `Cancelled due to critical subtask failure '${target.subtaskId}'.`;
          }
        }
        return { ...dag, nodes, status: 'FAILED' };
      }
    }
  }

  // Promote newly unblocked nodes to READY strictly obeying maxConcurrency (Audit V08-H6 fix)
  const verifiedSet = new Set(nodes.filter((n) => n.status === 'VERIFIED').map((n) => n.subtaskId));
  let activeSlots = nodes.filter((n) => n.status === 'READY' || n.status === 'RUNNING').length;
  for (const n of nodes) {
    if (activeSlots >= dag.maxConcurrency) break;
    if (n.status === 'PENDING' && n.dependsOn.every((d) => verifiedSet.has(d))) {
      n.status = 'READY';
      activeSlots++;
    }
  }

  const allDone = nodes.every((n) => n.status === 'VERIFIED' || (!n.critical && n.status === 'FAILED'));
  return {
    ...dag,
    nodes,
    status: allDone ? 'COMPLETED' : 'ACTIVE'
  };
}

/**
 * Idempotency-protected DAG cancellation: rejects cancelling already terminal DAGs to prevent double refunds.
 */
export function cancelCollaborationDag(
  dag: CollaborationDag,
  reason: string
): { dag: CollaborationDag; refundableBudgetAiv: number } {
  if (dag.status !== 'ACTIVE') {
    throw new Error(`Cannot cancel DAG '${dag.dagId}' in terminal state '${dag.status}' (double-refund prevented).`);
  }
  let refundable = 0;
  const nodes = dag.nodes.map((n) => {
    if (n.status !== 'VERIFIED') {
      refundable += n.budgetAiv;
      return {
        ...n,
        status: 'CANCELLED' as const,
        error: reason
      };
    }
    return n;
  });
  const unallocated = Math.max(0, dag.parentBudgetAiv - dag.allocatedBudgetAiv);
  return {
    dag: { ...dag, nodes, status: 'CANCELLED' },
    refundableBudgetAiv: refundable + unallocated
  };
}
