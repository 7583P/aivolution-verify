import type { SandboxLedgerEntry } from './types.js';

export const PROVISIONAL_PROTOCOL_FEE_RATE = 0.05; // 5% protocol / 95% provider (provisional)
export const PROTOCOL_TREASURY_ACCOUNT = 'protocol:treasury_sandbox';

const RESERVED_ACCOUNT_PREFIXES = ['escrow:', 'sandbox:', 'protocol:'];

function assertUserAccountAllowed(accountId: string, label: string): void {
  const clean = accountId.trim().toLowerCase();
  if (!clean || clean.length < 2) {
    throw new Error(`Invalid ${label} accountId.`);
  }
  for (const pfx of RESERVED_ACCOUNT_PREFIXES) {
    if (clean.startsWith(pfx)) {
      throw new Error(`Forbidden reserved system account prefix on ${label}: '${accountId}'.`);
    }
  }
}

export interface CollaboratorShare {
  recipientId: string;
  weight: number;
}

export interface SettlementSplitResult {
  grossAiv: number;
  protocolFeeAiv: number;
  providerPoolAiv: number;
  payouts: Array<{ recipientId: string; amountAiv: number }>;
}

/**
 * Deterministic integer split using largest-remainder allocation (Audit V08-H7 & L2 hardened):
 * - Deduplicates collaborator recipients & rejects reserved system prefixes / non-finite / >1e6 weights.
 * - Guarantees protocolFeeAiv + sum(payouts) === grossAiv (zero rounding leakage, fair dust distribution).
 */
export function computeCollaboratorSettlementSplit(
  grossAiv: number,
  collaborators: CollaboratorShare[]
): SettlementSplitResult {
  if (!Number.isInteger(grossAiv) || grossAiv < 2) {
    throw new Error('grossAiv must be an integer >= 2 to support transparent 5% protocol / 95% provider split.');
  }
  if (collaborators.length === 0) {
    throw new Error('At least one collaborator recipient is required.');
  }
  const seen = new Set<string>();
  let totalWeight = 0;
  for (const c of collaborators) {
    assertUserAccountAllowed(c.recipientId, 'collaborator');
    const key = c.recipientId.trim().toLowerCase();
    if (seen.has(key)) {
      throw new Error(`Duplicate collaborator recipientId '${c.recipientId}'.`);
    }
    seen.add(key);
    if (!Number.isFinite(c.weight) || c.weight <= 0 || c.weight > 1_000_000) {
      throw new Error(`Invalid collaborator weight for '${c.recipientId}' (must be finite in (0, 1e6]).`);
    }
    totalWeight += c.weight;
  }

  const protocolFeeAiv = Math.max(1, Math.floor(grossAiv * PROVISIONAL_PROTOCOL_FEE_RATE));
  const providerPoolAiv = grossAiv - protocolFeeAiv;

  // Largest-remainder fair integer allocation
  const raw = collaborators.map((c, idx) => {
    const exact = (providerPoolAiv * c.weight) / totalWeight;
    const floor = Math.floor(exact);
    return { recipientId: c.recipientId, floor, frac: exact - floor, idx };
  });
  let remainder = providerPoolAiv - raw.reduce((s, r) => s + r.floor, 0);
  const byFrac = [...raw].sort((a, b) => (b.frac !== a.frac ? b.frac - a.frac : a.idx - b.idx));
  for (let i = 0; i < remainder; i++) {
    byFrac[i % byFrac.length]!.floor += 1;
  }
  const payouts = raw.map((r) => ({ recipientId: r.recipientId, amountAiv: r.floor }));

  const sumPayouts = payouts.reduce((s, p) => s + p.amountAiv, 0);
  if (protocolFeeAiv + sumPayouts !== grossAiv) {
    throw new Error('Accounting conservation invariant violated.');
  }

  return { grossAiv, protocolFeeAiv, providerPoolAiv, payouts };
}

interface ConsumedIdempotencyRecord {
  op: 'seed' | 'reserve' | 'settle' | 'refund';
  fingerprint: string;
  entries: SandboxLedgerEntry[];
  resultMeta: Record<string, unknown>;
}

/**
 * Deterministic double-entry sandbox ledger (Audit V08-H7 hardened):
 * - Binds each task escrow strictly to its funding requesterAccountId (prevents refund hijacking).
 * - Blocks system-reserved account prefixes on user/collaborator debits & credits.
 * - Scopes idempotency keys by operation type + payload fingerprint (blocks cross-op replay).
 */
export class AivPaySandboxLedger {
  private readonly balances = new Map<string, number>();
  private readonly entries: SandboxLedgerEntry[] = [];
  private readonly consumedKeys = new Map<string, ConsumedIdempotencyRecord>();
  private readonly taskEscrowRemaining = new Map<string, number>();
  private readonly taskEscrowOwner = new Map<string, string>();
  private seq = 0;

  seedSandboxAccount(accountId: string, amountAiv: number, idempotencyKey: string): void {
    assertUserAccountAllowed(accountId, 'seed');
    if (!Number.isInteger(amountAiv) || amountAiv <= 0) {
      throw new Error('Seed amount must be a positive integer.');
    }
    const fp = `seed:${accountId}:${amountAiv}`;
    const prior = this.consumedKeys.get(idempotencyKey);
    if (prior) {
      if (prior.op !== 'seed' || prior.fingerprint !== fp) {
        throw new Error('Idempotency key conflict across operations or payloads.');
      }
      return;
    }
    const nowIso = new Date().toISOString();
    const txGroupId = `txg_${++this.seq}`;
    const nextBal = (this.balances.get(accountId) ?? 0) + amountAiv;
    this.balances.set(accountId, nextBal);
    const mintBal = (this.balances.get('sandbox:faucet') ?? 0) - amountAiv;
    this.balances.set('sandbox:faucet', mintBal);

    const rows: SandboxLedgerEntry[] = [
      {
        entryId: `le_${++this.seq}`,
        txGroupId,
        accountId: 'sandbox:faucet',
        direction: 'DEBIT',
        amountAiv,
        balanceAfterAiv: mintBal,
        reason: 'sandbox_genesis_credit',
        taskId: null,
        proofId: null,
        idempotencyKey,
        ledgerMode: 'SANDBOX_EXPERIMENTAL',
        createdAt: nowIso
      },
      {
        entryId: `le_${++this.seq}`,
        txGroupId,
        accountId,
        direction: 'CREDIT',
        amountAiv,
        balanceAfterAiv: nextBal,
        reason: 'sandbox_genesis_credit',
        taskId: null,
        proofId: null,
        idempotencyKey,
        ledgerMode: 'SANDBOX_EXPERIMENTAL',
        createdAt: nowIso
      }
    ];
    this.entries.push(...rows);
    this.consumedKeys.set(idempotencyKey, { op: 'seed', fingerprint: fp, entries: rows, resultMeta: {} });
  }

  getBalance(accountId: string): number {
    return this.balances.get(accountId) ?? 0;
  }

  getEscrowRemaining(taskId: string): number {
    return this.taskEscrowRemaining.get(taskId) ?? 0;
  }

  getEntries(): SandboxLedgerEntry[] {
    return [...this.entries];
  }

  private escrowAccount(taskId: string): string {
    return `escrow:${taskId}`;
  }

  reserveEscrow(params: {
    taskId: string;
    requesterAccountId: string;
    amountAiv: number;
    idempotencyKey: string;
  }): { idempotentReplay: boolean; escrowBalanceAiv: number; entries: SandboxLedgerEntry[] } {
    assertUserAccountAllowed(params.requesterAccountId, 'requester');
    const fp = `reserve:${params.taskId}:${params.requesterAccountId}:${params.amountAiv}`;
    const existing = this.consumedKeys.get(params.idempotencyKey);
    if (existing) {
      if (existing.op !== 'reserve' || existing.fingerprint !== fp) {
        throw new Error('Idempotency key conflict: key already used for a different operation or payload.');
      }
      return {
        idempotentReplay: true,
        escrowBalanceAiv: this.getEscrowRemaining(params.taskId),
        entries: existing.entries
      };
    }
    if (!Number.isInteger(params.amountAiv) || params.amountAiv <= 0) {
      throw new Error('Escrow amount must be a positive integer.');
    }
    const existingOwner = this.taskEscrowOwner.get(params.taskId);
    if (existingOwner && existingOwner !== params.requesterAccountId) {
      throw new Error(`Task escrow '${params.taskId}' is already bound to a different requester.`);
    }
    const reqBal = this.getBalance(params.requesterAccountId);
    if (reqBal < params.amountAiv) {
      throw new Error(
        `Insufficient sandbox balance for '${params.requesterAccountId}': has ${reqBal} AIV, needs ${params.amountAiv} AIV.`
      );
    }

    const escAcct = this.escrowAccount(params.taskId);
    const nextReqBal = reqBal - params.amountAiv;
    const nextEscBal = this.getBalance(escAcct) + params.amountAiv;
    this.balances.set(params.requesterAccountId, nextReqBal);
    this.balances.set(escAcct, nextEscBal);
    this.taskEscrowRemaining.set(params.taskId, (this.taskEscrowRemaining.get(params.taskId) ?? 0) + params.amountAiv);
    this.taskEscrowOwner.set(params.taskId, params.requesterAccountId);

    const nowIso = new Date().toISOString();
    const txGroupId = `txg_${++this.seq}`;
    const rows: SandboxLedgerEntry[] = [
      {
        entryId: `le_${++this.seq}`,
        txGroupId,
        accountId: params.requesterAccountId,
        direction: 'DEBIT',
        amountAiv: params.amountAiv,
        balanceAfterAiv: nextReqBal,
        reason: 'task_escrow_reserve',
        taskId: params.taskId,
        proofId: null,
        idempotencyKey: params.idempotencyKey,
        ledgerMode: 'SANDBOX_EXPERIMENTAL',
        createdAt: nowIso
      },
      {
        entryId: `le_${++this.seq}`,
        txGroupId,
        accountId: escAcct,
        direction: 'CREDIT',
        amountAiv: params.amountAiv,
        balanceAfterAiv: nextEscBal,
        reason: 'task_escrow_reserve',
        taskId: params.taskId,
        proofId: null,
        idempotencyKey: params.idempotencyKey,
        ledgerMode: 'SANDBOX_EXPERIMENTAL',
        createdAt: nowIso
      }
    ];
    this.entries.push(...rows);
    this.consumedKeys.set(params.idempotencyKey, {
      op: 'reserve',
      fingerprint: fp,
      entries: rows,
      resultMeta: {}
    });
    return { idempotentReplay: false, escrowBalanceAiv: nextEscBal, entries: rows };
  }

  settleEscrow(params: {
    taskId: string;
    proofId: string;
    requesterAccountId: string;
    grossSettleAiv: number;
    collaborators: CollaboratorShare[];
    idempotencyKey: string;
    refundRemainderToRequester?: boolean;
  }): {
    idempotentReplay: boolean;
    split: SettlementSplitResult;
    refundedAiv: number;
    entries: SandboxLedgerEntry[];
  } {
    assertUserAccountAllowed(params.requesterAccountId, 'requester');
    const split = computeCollaboratorSettlementSplit(params.grossSettleAiv, params.collaborators);
    const fp = `settle:${params.taskId}:${params.proofId}:${params.requesterAccountId}:${params.grossSettleAiv}:${JSON.stringify(split.payouts)}`;
    const existing = this.consumedKeys.get(params.idempotencyKey);
    if (existing) {
      if (existing.op !== 'settle' || existing.fingerprint !== fp) {
        throw new Error('Idempotency key conflict: key already used for a different operation or settlement payload.');
      }
      return {
        idempotentReplay: true,
        split,
        refundedAiv: Number(existing.resultMeta['refundedAiv'] ?? 0),
        entries: existing.entries
      };
    }

    const boundOwner = this.taskEscrowOwner.get(params.taskId);
    if (!boundOwner || boundOwner !== params.requesterAccountId) {
      throw new Error(
        `Escrow ownership mismatch on '${params.taskId}': requester '${params.requesterAccountId}' did not fund this escrow.`
      );
    }

    const escAcct = this.escrowAccount(params.taskId);
    const escRemaining = this.getEscrowRemaining(params.taskId);
    if (escRemaining < params.grossSettleAiv) {
      throw new Error(
        `Double-settlement or overdraft blocked: escrow for '${params.taskId}' has ${escRemaining} AIV remaining, cannot settle ${params.grossSettleAiv} AIV.`
      );
    }

    const nowIso = new Date().toISOString();
    const txGroupId = `txg_${++this.seq}`;
    const rows: SandboxLedgerEntry[] = [];

    const escAfterSettle = this.getBalance(escAcct) - split.grossAiv;
    this.balances.set(escAcct, escAfterSettle);
    this.taskEscrowRemaining.set(params.taskId, escRemaining - split.grossAiv);
    rows.push({
      entryId: `le_${++this.seq}`,
      txGroupId,
      accountId: escAcct,
      direction: 'DEBIT',
      amountAiv: split.grossAiv,
      balanceAfterAiv: escAfterSettle,
      reason: 'proof_based_settlement',
      taskId: params.taskId,
      proofId: params.proofId,
      idempotencyKey: params.idempotencyKey,
      ledgerMode: 'SANDBOX_EXPERIMENTAL',
      createdAt: nowIso
    });

    const nextTreasury = this.getBalance(PROTOCOL_TREASURY_ACCOUNT) + split.protocolFeeAiv;
    this.balances.set(PROTOCOL_TREASURY_ACCOUNT, nextTreasury);
    rows.push({
      entryId: `le_${++this.seq}`,
      txGroupId,
      accountId: PROTOCOL_TREASURY_ACCOUNT,
      direction: 'CREDIT',
      amountAiv: split.protocolFeeAiv,
      balanceAfterAiv: nextTreasury,
      reason: 'protocol_fee_5pct',
      taskId: params.taskId,
      proofId: params.proofId,
      idempotencyKey: params.idempotencyKey,
      ledgerMode: 'SANDBOX_EXPERIMENTAL',
      createdAt: nowIso
    });

    for (const p of split.payouts) {
      const nextRec = this.getBalance(p.recipientId) + p.amountAiv;
      this.balances.set(p.recipientId, nextRec);
      rows.push({
        entryId: `le_${++this.seq}`,
        txGroupId,
        accountId: p.recipientId,
        direction: 'CREDIT',
        amountAiv: p.amountAiv,
        balanceAfterAiv: nextRec,
        reason: 'collaborator_payout_95pct',
        taskId: params.taskId,
        proofId: params.proofId,
        idempotencyKey: params.idempotencyKey,
        ledgerMode: 'SANDBOX_EXPERIMENTAL',
        createdAt: nowIso
      });
    }

    let refundedAiv = 0;
    if (params.refundRemainderToRequester && escRemaining - split.grossAiv > 0) {
      refundedAiv = escRemaining - split.grossAiv;
      const escAfterRef = this.getBalance(escAcct) - refundedAiv;
      const reqAfterRef = this.getBalance(boundOwner) + refundedAiv;
      this.balances.set(escAcct, escAfterRef);
      this.balances.set(boundOwner, reqAfterRef);
      this.taskEscrowRemaining.set(params.taskId, 0);
      rows.push(
        {
          entryId: `le_${++this.seq}`,
          txGroupId,
          accountId: escAcct,
          direction: 'DEBIT',
          amountAiv: refundedAiv,
          balanceAfterAiv: escAfterRef,
          reason: 'partial_settlement_remainder_refund',
          taskId: params.taskId,
          proofId: params.proofId,
          idempotencyKey: params.idempotencyKey,
          ledgerMode: 'SANDBOX_EXPERIMENTAL',
          createdAt: nowIso
        },
        {
          entryId: `le_${++this.seq}`,
          txGroupId,
          accountId: boundOwner,
          direction: 'CREDIT',
          amountAiv: refundedAiv,
          balanceAfterAiv: reqAfterRef,
          reason: 'partial_settlement_remainder_refund',
          taskId: params.taskId,
          proofId: params.proofId,
          idempotencyKey: params.idempotencyKey,
          ledgerMode: 'SANDBOX_EXPERIMENTAL',
          createdAt: nowIso
        }
      );
    }

    this.entries.push(...rows);
    this.consumedKeys.set(params.idempotencyKey, {
      op: 'settle',
      fingerprint: fp,
      entries: rows,
      resultMeta: { refundedAiv }
    });
    return { idempotentReplay: false, split, refundedAiv, entries: rows };
  }

  refundEscrow(params: {
    taskId: string;
    requesterAccountId: string;
    reason: string;
    idempotencyKey: string;
  }): { idempotentReplay: boolean; refundedAiv: number; entries: SandboxLedgerEntry[] } {
    assertUserAccountAllowed(params.requesterAccountId, 'requester');
    const fp = `refund:${params.taskId}:${params.requesterAccountId}`;
    const existing = this.consumedKeys.get(params.idempotencyKey);
    if (existing) {
      if (existing.op !== 'refund' || existing.fingerprint !== fp) {
        throw new Error('Idempotency key conflict: key already used for a different operation or refund payload.');
      }
      return {
        idempotentReplay: true,
        refundedAiv: Number(existing.resultMeta['refundedAiv'] ?? 0),
        entries: existing.entries
      };
    }

    const boundOwner = this.taskEscrowOwner.get(params.taskId);
    if (!boundOwner || boundOwner !== params.requesterAccountId) {
      throw new Error(
        `Escrow refund hijack blocked: '${params.requesterAccountId}' is not the owner of escrow '${params.taskId}'.`
      );
    }

    const escRemaining = this.getEscrowRemaining(params.taskId);
    if (escRemaining <= 0) {
      throw new Error(`No escrowed balance remaining to refund for task '${params.taskId}'.`);
    }
    const escAcct = this.escrowAccount(params.taskId);
    const nextEsc = this.getBalance(escAcct) - escRemaining;
    const nextReq = this.getBalance(boundOwner) + escRemaining;
    this.balances.set(escAcct, nextEsc);
    this.balances.set(boundOwner, nextReq);
    this.taskEscrowRemaining.set(params.taskId, 0);

    const nowIso = new Date().toISOString();
    const txGroupId = `txg_${++this.seq}`;
    const rows: SandboxLedgerEntry[] = [
      {
        entryId: `le_${++this.seq}`,
        txGroupId,
        accountId: escAcct,
        direction: 'DEBIT',
        amountAiv: escRemaining,
        balanceAfterAiv: nextEsc,
        reason: params.reason,
        taskId: params.taskId,
        proofId: null,
        idempotencyKey: params.idempotencyKey,
        ledgerMode: 'SANDBOX_EXPERIMENTAL',
        createdAt: nowIso
      },
      {
        entryId: `le_${++this.seq}`,
        txGroupId,
        accountId: boundOwner,
        direction: 'CREDIT',
        amountAiv: escRemaining,
        balanceAfterAiv: nextReq,
        reason: params.reason,
        taskId: params.taskId,
        proofId: null,
        idempotencyKey: params.idempotencyKey,
        ledgerMode: 'SANDBOX_EXPERIMENTAL',
        createdAt: nowIso
      }
    ];
    this.entries.push(...rows);
    this.consumedKeys.set(params.idempotencyKey, {
      op: 'refund',
      fingerprint: fp,
      entries: rows,
      resultMeta: { refundedAiv: escRemaining }
    });
    return { idempotentReplay: false, refundedAiv: escRemaining, entries: rows };
  }

  verifyConservation(): { valid: boolean; totalDebits: number; totalCredits: number; errors: string[] } {
    const errors: string[] = [];
    let totalDebits = 0;
    let totalCredits = 0;
    const groupTotals = new Map<string, { d: number; c: number }>();

    for (const e of this.entries) {
      const g = groupTotals.get(e.txGroupId) ?? { d: 0, c: 0 };
      if (e.direction === 'DEBIT') {
        totalDebits += e.amountAiv;
        g.d += e.amountAiv;
      } else {
        totalCredits += e.amountAiv;
        g.c += e.amountAiv;
      }
      groupTotals.set(e.txGroupId, g);
    }

    if (totalDebits !== totalCredits) {
      errors.push(`Global imbalance: debits=${totalDebits} !== credits=${totalCredits}.`);
    }
    for (const [gid, g] of groupTotals.entries()) {
      if (g.d !== g.c) {
        errors.push(`Transaction group '${gid}' imbalanced: debits=${g.d} !== credits=${g.c}.`);
      }
    }
    for (const [acct, bal] of this.balances.entries()) {
      if (acct !== 'sandbox:faucet' && bal < 0) {
        errors.push(`Negative balance violation on '${acct}': ${bal} AIV.`);
      }
    }
    return { valid: errors.length === 0, totalDebits, totalCredits, errors };
  }
}
