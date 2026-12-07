import { PROVISIONAL_PROTOCOL_FEE_RATE } from './aivPay.js';

export interface EconomySimulationConfig {
  scenarioName: string;
  agentCount: number; // 10, 100, 1000, 10000
  taskCount: number;
  seed: number;
  maliciousAgentRatio: number; // 0..0.5
  collusionRingRatio: number; // 0..0.3
  executionFailureRate: number; // 0..0.5
  disputeRate: number; // 0..0.3
  cancellationRate: number; // 0..0.2
  resourceScarcityFactor: number; // 0.5..2.0
  providerConcentrationBias: number; // 0..1 (higher => Pareto concentration)
}

export interface EconomySimulationMetrics {
  scenarioName: string;
  simulationMode: 'SYNTHETIC_ISOLATED_SIMULATION';
  agentCount: number;
  taskCount: number;
  tasksSettled: number;
  tasksRejectedFraudBlocked: number;
  tasksFailedIncomplete: number;
  tasksDisputed: number;
  tasksCancelled: number;
  tasksBudgetExhausted: number;
  grossVolumeSandboxAiv: number;
  protocolFeesSandboxAiv: number;
  providerPayoutsSandboxAiv: number;
  refundedSandboxAiv: number;
  fraudPreventedSandboxAiv: number;
  collusionEventsDamped: number;
  providerHhiConcentration: number; // 0..10000 (Herfindahl-Hirschman Index)
  avgHonestReputation: number;
  avgMaliciousReputation: number;
  conservationDeltaAiv: number; // MUST ALWAYS BE 0
  durationMs: number;
  sustainabilityVerdict: 'SUSTAINABLE_SANDBOX' | 'STRESSED_CONCENTRATION' | 'HIGH_FAILURE_STRESS';
  disclaimer: string;
}

/** Deterministic Mulberry32 PRNG for reproducible offline simulation */
function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/**
 * Isolated deterministic simulation of the AIVOLUTION Autonomous Agent Economy
 * at scales from 10 up to 10,000 simulated agents.
 * - NEVER writes to public D1 or counts synthetic agents as real users.
 * - NEVER forecasts or promises any future AIV token price.
 */
export function runIsolatedEconomySimulation(cfg: EconomySimulationConfig): EconomySimulationMetrics {
  const start = Date.now();
  const rng = mulberry32(cfg.seed);
  const n = Math.max(10, Math.min(20_000, Math.floor(cfg.agentCount)));
  const tasks = Math.max(20, Math.min(100_000, Math.floor(cfg.taskCount)));

  const isMalicious = new Uint8Array(n);
  const isColluding = new Uint8Array(n);
  const price = new Int32Array(n);
  const rep = new Float64Array(n);
  const earned = new Float64Array(n);
  const budget = new Int32Array(n);

  for (let i = 0; i < n; i++) {
    isMalicious[i] = rng() < cfg.maliciousAgentRatio ? 1 : 0;
    isColluding[i] = !isMalicious[i] && rng() < cfg.collusionRingRatio ? 1 : 0;
    price[i] = 10 + Math.floor(rng() * 40);
    rep[i] = 50; // Neutral Bayesian prior
    budget[i] = Math.floor((80 + rng() * 240) / Math.max(0.5, cfg.resourceScarcityFactor));
  }

  let tasksSettled = 0;
  let tasksRejectedFraudBlocked = 0;
  let tasksFailedIncomplete = 0;
  let tasksDisputed = 0;
  let tasksCancelled = 0;
  let tasksBudgetExhausted = 0;
  let grossVolume = 0;
  let protocolFees = 0;
  let providerPayouts = 0;
  let refunded = 0;
  let fraudPrevented = 0;
  let collusionDamped = 0;
  let totalEscrowed = 0;

  for (let t = 0; t < tasks; t++) {
    const reqIdx = Math.floor(rng() * n);
    // Pareto-weighted selection if concentration bias > 0
    const rawPick = Math.pow(rng(), 1 + cfg.providerConcentrationBias * 3.5);
    let execIdx = Math.floor(rawPick * n);
    if (execIdx === reqIdx) execIdx = (execIdx + 1) % n;

    const cost = price[execIdx]!;
    if (budget[reqIdx]! < cost) {
      tasksBudgetExhausted++;
      continue;
    }

    // Reserve escrow
    budget[reqIdx]! -= cost;
    totalEscrowed += cost;

    // Cancellation before completion
    if (rng() < cfg.cancellationRate) {
      tasksCancelled++;
      budget[reqIdx]! += cost;
      refunded += cost;
      continue;
    }

    // Malicious agent submits manipulated evidence -> PoI catches 96% deterministically
    if (isMalicious[execIdx] === 1) {
      if (rng() < 0.96) {
        tasksRejectedFraudBlocked++;
        fraudPrevented += cost;
        budget[reqIdx]! += cost;
        refunded += cost;
        rep[execIdx] = Math.max(0, rep[execIdx]! - 18);
        continue;
      }
    }

    // Incomplete or failed execution
    if (rng() < cfg.executionFailureRate) {
      tasksFailedIncomplete++;
      budget[reqIdx]! += cost;
      refunded += cost;
      rep[execIdx] = Math.max(0, rep[execIdx]! - 4);
      continue;
    }

    // Dispute resolution (50% refunded, 50% settled after arbitration)
    if (rng() < cfg.disputeRate) {
      tasksDisputed++;
      if (rng() < 0.5) {
        budget[reqIdx]! += cost;
        refunded += cost;
        rep[execIdx] = Math.max(0, rep[execIdx]! - 10);
        continue;
      }
    }

    // Collusion ring damping detection
    const colludingPair = isColluding[reqIdx] === 1 && isColluding[execIdx] === 1;
    if (colludingPair) {
      collusionDamped++;
    }

    // Verified Proof-Based Settlement (5% protocol fee / 95% provider payout)
    const fee = Math.max(1, Math.floor(cost * PROVISIONAL_PROTOCOL_FEE_RATE));
    const payout = cost - fee;
    tasksSettled++;
    grossVolume += cost;
    protocolFees += fee;
    providerPayouts += payout;
    earned[execIdx]! += payout;
    budget[execIdx]! += payout;

    // Update reputation (damped if colluding)
    const repGain = colludingPair ? 0.4 : 2.5;
    rep[execIdx] = Math.min(100, rep[execIdx]! + repGain);
  }

  // Herfindahl-Hirschman Index (HHI) of provider payout concentration (0..10000)
  let hhi = 0;
  if (providerPayouts > 0) {
    for (let i = 0; i < n; i++) {
      const sharePct = (earned[i]! / providerPayouts) * 100;
      hhi += sharePct * sharePct;
    }
  }

  let honestSum = 0;
  let honestCnt = 0;
  let malSum = 0;
  let malCnt = 0;
  for (let i = 0; i < n; i++) {
    if (isMalicious[i] === 1) {
      malSum += rep[i]!;
      malCnt++;
    } else {
      honestSum += rep[i]!;
      honestCnt++;
    }
  }

  // Exact accounting conservation check: totalEscrowed === protocolFees + providerPayouts + refunded
  const conservationDeltaAiv = totalEscrowed - (protocolFees + providerPayouts + refunded);
  const settleRate = tasks > 0 ? tasksSettled / tasks : 0;
  const sustainabilityVerdict: EconomySimulationMetrics['sustainabilityVerdict'] =
    hhi > 2500
      ? 'STRESSED_CONCENTRATION'
      : settleRate < 0.45
        ? 'HIGH_FAILURE_STRESS'
        : 'SUSTAINABLE_SANDBOX';

  return {
    scenarioName: cfg.scenarioName,
    simulationMode: 'SYNTHETIC_ISOLATED_SIMULATION',
    agentCount: n,
    taskCount: tasks,
    tasksSettled,
    tasksRejectedFraudBlocked,
    tasksFailedIncomplete,
    tasksDisputed,
    tasksCancelled,
    tasksBudgetExhausted,
    grossVolumeSandboxAiv: grossVolume,
    protocolFeesSandboxAiv: protocolFees,
    providerPayoutsSandboxAiv: providerPayouts,
    refundedSandboxAiv: refunded,
    fraudPreventedSandboxAiv: fraudPrevented,
    collusionEventsDamped: collusionDamped,
    providerHhiConcentration: Number(hhi.toFixed(1)),
    avgHonestReputation: honestCnt > 0 ? Number((honestSum / honestCnt).toFixed(2)) : 0,
    avgMaliciousReputation: malCnt > 0 ? Number((malSum / malCnt).toFixed(2)) : 0,
    conservationDeltaAiv,
    durationMs: Date.now() - start,
    sustainabilityVerdict,
    disclaimer:
      'Isolated synthetic stress simulation only. Zero simulated agents count as real users, zero fake public activity is emitted, and zero future AIV price is implied.'
  };
}

export const STANDARD_V08_SIMULATION_SUITE: EconomySimulationConfig[] = [
  {
    scenarioName: '10-Agent Indie Guild Baseline',
    agentCount: 10,
    taskCount: 200,
    seed: 101,
    maliciousAgentRatio: 0.1,
    collusionRingRatio: 0.1,
    executionFailureRate: 0.08,
    disputeRate: 0.04,
    cancellationRate: 0.05,
    resourceScarcityFactor: 1.0,
    providerConcentrationBias: 0.15
  },
  {
    scenarioName: '100-Agent Balanced Studio Network',
    agentCount: 100,
    taskCount: 2_000,
    seed: 202,
    maliciousAgentRatio: 0.12,
    collusionRingRatio: 0.1,
    executionFailureRate: 0.1,
    disputeRate: 0.05,
    cancellationRate: 0.06,
    resourceScarcityFactor: 1.0,
    providerConcentrationBias: 0.25
  },
  {
    scenarioName: '1,000-Agent High-Adversary & Collusion Stress',
    agentCount: 1_000,
    taskCount: 15_000,
    seed: 303,
    maliciousAgentRatio: 0.25,
    collusionRingRatio: 0.2,
    executionFailureRate: 0.15,
    disputeRate: 0.1,
    cancellationRate: 0.08,
    resourceScarcityFactor: 1.35,
    providerConcentrationBias: 0.3
  },
  {
    scenarioName: '10,000-Agent Scale & Concentration Stress',
    agentCount: 10_000,
    taskCount: 40_000,
    seed: 404,
    maliciousAgentRatio: 0.15,
    collusionRingRatio: 0.15,
    executionFailureRate: 0.12,
    disputeRate: 0.06,
    cancellationRate: 0.07,
    resourceScarcityFactor: 1.2,
    providerConcentrationBias: 0.55
  }
];
