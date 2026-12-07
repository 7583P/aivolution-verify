import type {
  AgentSpecialization,
  ReputationEventV2,
  SpecializationReputationScore
} from './types.js';

const MAX_FULL_WEIGHT_EVENTS_PER_OWNER_PAIR = 3;
const PRIOR_SCORE = 50;
const PRIOR_PSEUDO_SAMPLES = 4;
const HEX64_RE = /^[0-9a-f]{64}$/;

function norm(s: string | undefined): string {
  return (s ?? '').trim().toLowerCase();
}

/**
 * Computes Intelligence Reputation v0.2 strictly scoped to a single specialization (Audit V08-H5 hardened):
 * - tokenBalanceWeight is ALWAYS 0 (non-purchasable, non-transferable).
 * - Deduplicates taskId BEFORE penalty branches (prevents duplicate penalty stacking).
 * - Requires non-empty 64-hex evidenceSha256 and non-empty distinct owner IDs for positive credit.
 * - Excludes self-evaluation, same-owner agent/requester/verifier, and requesterOwner === verifierOwner.
 * - Damps independently by requesterOwnerId and verifierOwnerId (Sybil/multi-agent owner resistant).
 * - Detects owner-level 2-hop (A<->B) and 3-hop (A->B->C->A) collusion rings.
 * - Never lets REJECTED tasks tighten uncertaintyMargin / boost confidenceBand.
 */
export function computeReputationV2(
  agentId: string,
  specialization: AgentSpecialization,
  allEvents: ReputationEventV2[]
): SpecializationReputationScore {
  const targetId = norm(agentId);
  const specEvents = allEvents.filter(
    (e) => norm(e.agentId) === targetId && e.specialization === specialization
  );

  // Build owner-level directed evaluation graph for 2-hop & 3-hop collusion ring detection
  const ownerOutEdges = new Map<string, Set<string>>();
  const addOwnerEdge = (fromOwner: string, toOwner: string) => {
    if (!fromOwner || !toOwner || fromOwner === toOwner) return;
    let s = ownerOutEdges.get(fromOwner);
    if (!s) {
      s = new Set<string>();
      ownerOutEdges.set(fromOwner, s);
    }
    s.add(toOwner);
  };
  for (const ev of allEvents) {
    const agO = norm(ev.agentOwnerId);
    const reqO = norm(ev.requesterOwnerId);
    const verO = norm(ev.verifierOwnerId);
    addOwnerEdge(reqO, agO);
    addOwnerEdge(verO, agO);
  }
  const hasOwnerCycle = (targetOwner: string, peerOwner: string): boolean => {
    if (!targetOwner || !peerOwner || targetOwner === peerOwner) return false;
    const targetRated = ownerOutEdges.get(targetOwner);
    if (!targetRated) return false;
    // 2-hop: targetOwner -> peerOwner (while peerOwner -> targetOwner)
    if (targetRated.has(peerOwner)) return true;
    // 3-hop: targetOwner -> midOwner -> peerOwner
    for (const mid of targetRated) {
      if (ownerOutEdges.get(mid)?.has(peerOwner)) return true;
    }
    return false;
  };

  const seenTasks = new Set<string>();
  const seenEvidence = new Set<string>();
  const reqOwnerCounts = new Map<string, number>();
  const verOwnerCounts = new Map<string, number>();
  const antiGamingFlags: string[] = [];

  let weightedQualitySum = 0;
  let weightTotal = 0;
  let authenticEvaluations = 0;
  let completedCount = 0;
  let rejectedCount = 0;
  let disputedCount = 0;
  let revokedCount = 0;
  let reproducedCount = 0;
  let onTimeCount = 0;

  for (const ev of specEvents) {
    const taskKey = norm(ev.taskId);
    if (!taskKey || seenTasks.has(taskKey)) {
      antiGamingFlags.push(`duplicate_task_ignored:${ev.taskId}`);
      continue;
    }
    seenTasks.add(taskKey);

    const req = norm(ev.requesterId);
    const ver = norm(ev.verifierId);
    const agOwner = norm(ev.agentOwnerId);
    const reqOwner = norm(ev.requesterOwnerId);
    const verOwner = norm(ev.verifierOwnerId);

    // 1. Penalties count once per unique taskId and NEVER artificially increase positive confidence weight
    if (ev.outcome === 'REVOKED') {
      revokedCount++;
      antiGamingFlags.push(`revoked_proof:${ev.taskId}`);
      continue;
    }
    if (ev.outcome === 'DISPUTED_LOST') {
      disputedCount++;
      continue;
    }
    if (ev.outcome === 'REJECTED') {
      rejectedCount++;
      continue;
    }

    // 2. Require non-empty distinct owner IDs & block self-evaluation / requester-verifier collusion
    if (
      !agOwner ||
      !reqOwner ||
      !verOwner ||
      req === targetId ||
      ver === targetId ||
      agOwner === reqOwner ||
      agOwner === verOwner ||
      reqOwner === verOwner
    ) {
      antiGamingFlags.push(`self_or_same_owner_excluded:${ev.taskId}`);
      continue;
    }

    // 3. Require valid 64-hex evidenceSha256 & block evidence recycling
    const evHash = norm(ev.evidenceSha256);
    if (!HEX64_RE.test(evHash)) {
      antiGamingFlags.push(`missing_or_invalid_evidence_hash:${ev.taskId}`);
      continue;
    }
    if (seenEvidence.has(evHash)) {
      antiGamingFlags.push(`recycled_evidence_ignored:${ev.taskId}`);
      continue;
    }
    seenEvidence.add(evHash);

    // 4. Independent owner-level pair damping (immune to Sybil multi-agent splitting under one owner)
    const prevReqCnt = reqOwnerCounts.get(reqOwner) ?? 0;
    const prevVerCnt = verOwnerCounts.get(verOwner) ?? 0;
    reqOwnerCounts.set(reqOwner, prevReqCnt + 1);
    verOwnerCounts.set(verOwner, prevVerCnt + 1);

    const wReq =
      prevReqCnt < MAX_FULL_WEIGHT_EVENTS_PER_OWNER_PAIR
        ? 1
        : Math.pow(0.5, prevReqCnt - MAX_FULL_WEIGHT_EVENTS_PER_OWNER_PAIR + 1);
    const wVer =
      prevVerCnt < MAX_FULL_WEIGHT_EVENTS_PER_OWNER_PAIR
        ? 1
        : Math.pow(0.5, prevVerCnt - MAX_FULL_WEIGHT_EVENTS_PER_OWNER_PAIR + 1);
    let weight = Math.min(wReq, wVer);
    if (weight < 1) {
      antiGamingFlags.push(`owner_pair_damped:${reqOwner}`);
    }

    // 5. Owner-level 2-hop and 3-hop reciprocal ring damping
    if (hasOwnerCycle(agOwner, reqOwner) || hasOwnerCycle(agOwner, verOwner)) {
      weight *= 0.3;
      antiGamingFlags.push(`reciprocal_ring_damped:${reqOwner}`);
    }

    // 6. Bonus weight for independently reproduced evidence
    if (ev.independentlyReproduced) {
      weight *= 1.15;
      reproducedCount++;
    }

    const q = Math.max(0, Math.min(100, Number.isFinite(ev.verifiedQualityScore) ? ev.verifiedQualityScore : 0));
    const timelinessFactor = ev.onTime ? 1.0 : 0.85;
    if (ev.onTime) onTimeCount++;

    completedCount++;
    authenticEvaluations++;
    weightedQualitySum += q * timelinessFactor * weight;
    weightTotal += weight;
  }

  const avgQuality = weightTotal > 0 ? Number((weightedQualitySum / weightTotal).toFixed(2)) : 0;
  const onTimeRate = completedCount > 0 ? Number((onTimeCount / completedCount).toFixed(3)) : 0;

  // Non-linear penalties for revocations, lost disputes, and rejections
  const penalties = revokedCount * 25 + disputedCount * 12 + rejectedCount * 6;

  // Bayesian shrinkage toward neutral prior (50) for low-sample uncertainty
  const bayesianMean =
    (PRIOR_SCORE * PRIOR_PSEUDO_SAMPLES + weightedQualitySum) / (PRIOR_PSEUDO_SAMPLES + weightTotal);
  const rawScore = Number(Math.max(0, Math.min(100, bayesianMean - penalties)).toFixed(2));

  const uncertaintyMargin =
    authenticEvaluations === 0
      ? 25
      : Number(Math.max(3, Math.min(25, 25 / Math.sqrt(Math.max(1, weightTotal)))).toFixed(2));

  const conservativeScore = Number(
    Math.max(0, Math.min(100, rawScore - uncertaintyMargin * 0.6)).toFixed(2)
  );

  const confidenceBand: SpecializationReputationScore['confidenceBand'] =
    authenticEvaluations === 0
      ? 'UNRATED'
      : authenticEvaluations < 5
        ? 'LOW'
        : authenticEvaluations < 15
          ? 'MEDIUM'
          : 'HIGH';

  return {
    specialization,
    authenticEvaluations,
    completedCount,
    rejectedCount,
    disputedCount,
    revokedCount,
    reproducedCount,
    onTimeRate,
    avgQuality,
    rawScore,
    conservativeScore,
    uncertaintyMargin,
    confidenceBand,
    antiGamingFlags: Array.from(new Set(antiGamingFlags)).slice(0, 20),
    tokenBalanceWeight: 0
  };
}

export function computeAgentReputationProfile(
  agentId: string,
  allEvents: ReputationEventV2[]
): Record<string, SpecializationReputationScore> {
  const target = norm(agentId);
  const specs = new Set<AgentSpecialization>(
    allEvents.filter((e) => norm(e.agentId) === target).map((e) => e.specialization)
  );
  const profile: Record<string, SpecializationReputationScore> = {};
  for (const sp of specs) {
    profile[sp] = computeReputationV2(agentId, sp, allEvents);
  }
  return profile;
}
