/**
 * V1.3 Open Interoperable Verifier Network & AgentVerify Evaluation Engine.
 * Strictly distinguishes technical independence vs real organizational independence,
 * prevents Sybil/collusion/self-certification/recycled evidence, and NEVER counts simulated nodes as external.
 */

export type VerifierAvailability = 'ONLINE' | 'DEGRADED' | 'OFFLINE' | 'REVOKED';

export interface VerifierNodeRecord {
  verifierId: string;
  displayName: string;
  organizationName: string;
  publicKeySpkiBase64: string;
  capabilities: string[];
  availability: VerifierAvailability;
  isSimulated: boolean;
  bondSandboxAiv: number;
  verifiedJobsCount: number;
  disputesLostCount: number;
  reputationScore: number; // [0, 100], earned purely from verified evidence (tokenBalanceWeight = 0)
  registeredAt: string;
  revokedAt: string | null;
}

export interface AgentAcceptanceCriterion {
  id: string;
  description: string;
  objectiveCheck: string;
  mandatory: boolean;
}

export interface AgentTaskEvaluationInput {
  taskId: string;
  acceptanceCriteria: AgentAcceptanceCriterion[];
  executor: {
    agentId: string;
    ownerId: string;
    organizationName: string;
    version: string;
    publicKeySpkiBase64: string;
    environment: string;
  };
  verifierNode: VerifierNodeRecord;
  criteriaResults: Array<{
    criterionId: string;
    passed: boolean;
    evidenceSha256: string;
    note: string;
  }>;
  metrics: {
    latencyMs: number;
    costUsdEstimate: number;
    errorCount: number;
    reproducible: boolean;
    securityChecksPassed: boolean;
  };
  previouslySeenEvidenceHashes?: Set<string>;
}

export interface AgentVerifyEvaluationResult {
  taskId: string;
  verdict: 'PASS' | 'FAIL' | 'BLOCKED' | 'DISCREPANCY_REVIEW';
  releaseApproved: boolean;
  technicalIndependence: boolean;
  organizationalIndependence: boolean;
  reputationDelta: number;
  trustLevel:
    | 'L1_SELF_REPORTED'
    | 'L3_TECHNICALLY_INDEPENDENT'
    | 'L4_ORGANIZATIONALLY_INDEPENDENT';
  blockingReasons: string[];
  metrics: AgentTaskEvaluationInput['metrics'];
  evaluatedAt: string;
}

export interface VerifierQuorumVote {
  verifierNode: VerifierNodeRecord;
  verdict: 'PASS' | 'FAIL';
  evidenceSha256: string;
  signatureHex: string;
}

export interface VerifierQuorumResult {
  quorumReached: boolean;
  finalVerdict: 'PASS' | 'FAIL' | 'DISCREPANCY_HUMAN_REVIEW' | 'BLOCKED';
  distinctOrganizationsCount: number;
  realExternalVerifiersCount: number;
  simulatedVerifiersExcludedCount: number;
  blockingReasons: string[];
}

function normId(v: unknown): string {
  return typeof v === 'string' ? v.trim().toLowerCase().replace(/\s+/g, ' ') : '';
}

function normKey(v: unknown): string {
  return typeof v === 'string' ? v.trim() : '';
}

export function countRealExternalVerifiers(nodes: VerifierNodeRecord[]): {
  realExternalActive: number;
  simulatedExcluded: number;
  revokedExcluded: number;
} {
  let realExternalActive = 0;
  let simulatedExcluded = 0;
  let revokedExcluded = 0;
  for (const n of nodes) {
    if (n.availability === 'REVOKED' || n.revokedAt !== null) {
      revokedExcluded++;
    } else if (n.isSimulated) {
      simulatedExcluded++;
    } else if (n.availability === 'ONLINE' || n.availability === 'DEGRADED') {
      realExternalActive++;
    }
  }
  return { realExternalActive, simulatedExcluded, revokedExcluded };
}

export function evaluateAgentTaskIndependently(input: AgentTaskEvaluationInput): AgentVerifyEvaluationResult {
  const blockingReasons: string[] = [];
  const ex = input.executor;
  const vn = input.verifierNode;

  if (!vn || !ex || typeof input.taskId !== 'string' || !input.taskId.trim()) {
    throw new Error('taskId, executor, and verifierNode are required for AgentVerify');
  }

  if (vn.availability === 'REVOKED' || vn.revokedAt !== null) {
    blockingReasons.push(`REVOKED_VERIFIER: Verifier "${vn.verifierId}" has been revoked.`);
  }
  if (vn.availability === 'OFFLINE') {
    blockingReasons.push(`OFFLINE_VERIFIER: Verifier "${vn.verifierId}" is currently offline.`);
  }

  const exId = normId(ex.agentId);
  const vnId = normId(vn.verifierId);
  const exKey = normKey(ex.publicKeySpkiBase64);
  const vnKey = normKey(vn.publicKeySpkiBase64);
  const exOrg = normId(ex.organizationName);
  const vnOrg = normId(vn.organizationName);

  if (!exId || !vnId || !exKey || !vnKey) {
    blockingReasons.push('MISSING_PARTY_IDENTITY: Both executor and verifier require non-empty IDs and public keys.');
  }

  // Strict Anti-Self-Certification & Key-Swap Defense
  const sameId = Boolean(exId && vnId && exId === vnId);
  const sameKey = Boolean(exKey && vnKey && exKey === vnKey);
  const sameOrg = !exOrg || !vnOrg || exOrg === vnOrg;

  const technicalIndependence = Boolean(exId && vnId && exKey && vnKey && !sameId && !sameKey);
  const organizationalIndependence = technicalIndependence && !sameOrg && !vn.isSimulated;

  if (!technicalIndependence) {
    blockingReasons.push(
      'ANTI_SELF_CERTIFICATION_BLOCKED: Executor cannot unilaterally certify its own work as independent (matching agentId/publicKey or missing keys).'
    );
  }

  const criteria = Array.isArray(input.acceptanceCriteria) ? input.acceptanceCriteria : [];
  const results = Array.isArray(input.criteriaResults) ? input.criteriaResults : [];
  if (criteria.length === 0 || criteria.length > 50) {
    blockingReasons.push('MISSING_OR_OVERSIZED_ACCEPTANCE_CRITERIA: 1..50 objective acceptance criteria must be locked before task evaluation.');
  }
  if (results.length > 100) {
    blockingReasons.push('OVERSIZED_CRITERIA_RESULTS: At most 100 criterion results permitted.');
  }

  // Case-insensitive anti-recycled evidence & mandatory criteria checks
  const seen = new Set<string>(
    Array.from(input.previouslySeenEvidenceHashes ?? []).map((h) => String(h).trim().toLowerCase())
  );
  const batchHashes = new Set<string>();
  let mandatoryFailed = 0;

  for (const crit of criteria.slice(0, 50)) {
    const res = results.find((r) => r && r.criterionId === crit.id);
    if (!res) {
      if (crit.mandatory) {
        mandatoryFailed++;
        blockingReasons.push(`MISSING_CRITERION_RESULT: Mandatory criterion "${crit.id}" was not evaluated.`);
      }
      continue;
    }
    const normalizedHash = typeof res.evidenceSha256 === 'string' ? res.evidenceSha256.trim().toLowerCase() : '';
    if (!/^[a-f0-9]{64}$/.test(normalizedHash)) {
      blockingReasons.push(`INVALID_EVIDENCE_HASH: Criterion "${crit.id}" lacks a valid 64-hex SHA-256 evidence digest.`);
    } else if (seen.has(normalizedHash) || batchHashes.has(normalizedHash)) {
      blockingReasons.push(`RECYCLED_EVIDENCE_BLOCKED: Duplicate evidence digest detected on criterion "${crit.id}".`);
    } else {
      batchHashes.add(normalizedHash);
    }
    if (typeof res.passed !== 'boolean') {
      mandatoryFailed++;
      blockingReasons.push(`INVALID_CRITERION_VERDICT: Criterion "${crit.id}" passed flag must be boolean.`);
    } else if (crit.mandatory && !res.passed) {
      mandatoryFailed++;
      blockingReasons.push(`MANDATORY_CRITERION_FAILED: "${crit.description}" failed.`);
    }
  }

  const m = input.metrics;
  if (!m || typeof m !== 'object') {
    blockingReasons.push('MISSING_METRICS: Objective execution metrics are required.');
  } else {
    if (m.securityChecksPassed !== true) {
      blockingReasons.push('SECURITY_GATE_FAILED: Agent task failed mandatory security controls.');
    }
    if (typeof m.reproducible !== 'boolean') {
      blockingReasons.push('INVALID_REPRODUCIBILITY_FLAG: metrics.reproducible must be boolean.');
    }
    if (typeof m.latencyMs !== 'number' || !Number.isFinite(m.latencyMs) || m.latencyMs < 0) {
      blockingReasons.push('INVALID_LATENCY_METRIC: Non-finite or negative latency rejected.');
    }
    if (typeof m.costUsdEstimate !== 'number' || !Number.isFinite(m.costUsdEstimate) || m.costUsdEstimate < 0) {
      blockingReasons.push('INVALID_COST_METRIC: Non-finite or negative cost rejected.');
    }
    if (typeof m.errorCount !== 'number' || !Number.isInteger(m.errorCount) || m.errorCount < 0) {
      blockingReasons.push('INVALID_ERROR_COUNT: errorCount must be a non-negative integer.');
    } else if (m.errorCount > 0) {
      blockingReasons.push(`EXECUTION_ERRORS_PRESENT: ${m.errorCount} runtime error(s) observed during task evaluation.`);
    }
  }

  const verdict: AgentVerifyEvaluationResult['verdict'] =
    !technicalIndependence || vn.availability === 'REVOKED' || vn.availability === 'OFFLINE'
      ? 'BLOCKED'
      : blockingReasons.length > 0 || mandatoryFailed > 0
        ? 'FAIL'
        : 'PASS';

  const trustLevel: AgentVerifyEvaluationResult['trustLevel'] = !technicalIndependence
    ? 'L1_SELF_REPORTED'
    : organizationalIndependence
      ? 'L4_ORGANIZATIONALLY_INDEPENDENT'
      : 'L3_TECHNICALLY_INDEPENDENT';

  const reputationDelta =
    verdict === 'PASS' && technicalIndependence
      ? organizationalIndependence
        ? 4.0
        : 2.0
      : verdict === 'FAIL'
        ? -3.5
        : 0;

  return {
    taskId: input.taskId.trim().slice(0, 120),
    verdict,
    releaseApproved: verdict === 'PASS' && technicalIndependence,
    technicalIndependence,
    organizationalIndependence,
    reputationDelta,
    trustLevel,
    blockingReasons,
    metrics: {
      latencyMs: typeof m?.latencyMs === 'number' && Number.isFinite(m.latencyMs) ? m.latencyMs : 0,
      costUsdEstimate: typeof m?.costUsdEstimate === 'number' && Number.isFinite(m.costUsdEstimate) ? m.costUsdEstimate : 0,
      errorCount: typeof m?.errorCount === 'number' && Number.isInteger(m.errorCount) ? m.errorCount : 0,
      reproducible: m?.reproducible === true,
      securityChecksPassed: m?.securityChecksPassed === true
    },
    evaluatedAt: new Date().toISOString()
  };
}

export function evaluateMultiVerifierQuorum(
  executorOrg: string,
  executorKey: string,
  votes: VerifierQuorumVote[],
  minDistinctOrgs = 2
): VerifierQuorumResult {
  const blockingReasons: string[] = [];
  const validOrgs = new Set<string>();
  const validKeys = new Set<string>();
  const passEvidenceHashes = new Set<string>();
  let simulatedExcluded = 0;
  let passVotes = 0;
  let failVotes = 0;

  const cleanExecOrg = normId(executorOrg);
  const cleanExecKey = normKey(executorKey);
  const safeMinOrgs = Number.isInteger(minDistinctOrgs) && minDistinctOrgs >= 2 ? minDistinctOrgs : 2;
  const boundedVotes = Array.isArray(votes) ? votes.slice(0, 50) : [];

  for (const v of boundedVotes) {
    const n = v?.verifierNode;
    if (!n) continue;
    if (n.availability === 'REVOKED' || n.revokedAt !== null || n.availability === 'OFFLINE') {
      blockingReasons.push(`Excluded unavailable/revoked verifier "${n.verifierId}".`);
      continue;
    }
    if (n.isSimulated) {
      simulatedExcluded++;
      continue;
    }
    const nKey = normKey(n.publicKeySpkiBase64);
    const nOrg = normId(n.organizationName);
    if (!nKey || !nOrg) {
      blockingReasons.push(`Excluded verifier "${n.verifierId}" with empty key or organization.`);
      continue;
    }
    if (nKey === cleanExecKey || (cleanExecOrg && nOrg === cleanExecOrg)) {
      blockingReasons.push(`Excluded non-independent verifier "${n.verifierId}" (collusion/same-org guard).`);
      continue;
    }
    if (validKeys.has(nKey) || validOrgs.has(nOrg)) {
      blockingReasons.push(`Excluded duplicate Sybil/same-org verifier "${n.verifierId}".`);
      continue;
    }
    if (v.verdict !== 'PASS' && v.verdict !== 'FAIL') {
      blockingReasons.push(`Excluded invalid verdict from "${n.verifierId}".`);
      continue;
    }
    const evHash = typeof v.evidenceSha256 === 'string' ? v.evidenceSha256.trim().toLowerCase() : '';
    if (!/^[a-f0-9]{64}$/.test(evHash) || typeof v.signatureHex !== 'string' || !/^[a-f0-9]{64,256}$/i.test(v.signatureHex)) {
      blockingReasons.push(`Excluded unsigned/invalid-hash vote from "${n.verifierId}".`);
      continue;
    }
    validKeys.add(nKey);
    validOrgs.add(nOrg);
    if (v.verdict === 'PASS') {
      passVotes++;
      passEvidenceHashes.add(evHash);
    } else {
      failVotes++;
    }
  }

  const realCount = passVotes + failVotes;
  if (validOrgs.size < safeMinOrgs) {
    blockingReasons.push(`Quorum requires >= ${safeMinOrgs} distinct independent organizations; observed ${validOrgs.size}.`);
    return {
      quorumReached: false,
      finalVerdict: 'BLOCKED',
      distinctOrganizationsCount: validOrgs.size,
      realExternalVerifiersCount: realCount,
      simulatedVerifiersExcludedCount: simulatedExcluded,
      blockingReasons
    };
  }

  // Discrepancy between independent verifiers (or conflicting evidence digests among PASS votes) escalates cleanly
  if (passVotes > 0 && failVotes > 0) {
    return {
      quorumReached: false,
      finalVerdict: 'DISCREPANCY_HUMAN_REVIEW',
      distinctOrganizationsCount: validOrgs.size,
      realExternalVerifiersCount: realCount,
      simulatedVerifiersExcludedCount: simulatedExcluded,
      blockingReasons: [...blockingReasons, `Verifier discrepancy detected (${passVotes} PASS vs ${failVotes} FAIL) — escalated for dispute/human review.`]
    };
  }
  if (passVotes > 1 && passEvidenceHashes.size > 1) {
    return {
      quorumReached: false,
      finalVerdict: 'DISCREPANCY_HUMAN_REVIEW',
      distinctOrganizationsCount: validOrgs.size,
      realExternalVerifiersCount: realCount,
      simulatedVerifiersExcludedCount: simulatedExcluded,
      blockingReasons: [...blockingReasons, 'Evidence hash divergence across passing verifiers — escalated for human review.']
    };
  }

  return {
    quorumReached: true,
    finalVerdict: failVotes > 0 ? 'FAIL' : 'PASS',
    distinctOrganizationsCount: validOrgs.size,
    realExternalVerifiersCount: realCount,
    simulatedVerifiersExcludedCount: simulatedExcluded,
    blockingReasons
  };
}
