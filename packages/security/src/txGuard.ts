import { isValidSolanaAddress, verifyCanonicalMint } from './solanaGuard.js';

export interface AgentSpendPolicy {
  maxSpendPerTaskAiv: number;
  humanApprovalThresholdAiv: number;
  dailyBudgetAiv: number;
  spentTodayAiv: number;
}

export interface SpendCheckResult {
  allowed: boolean;
  requiresHumanApproval: boolean;
  reason: string;
}

export function evaluateAgentSpend(
  requestedAiv: number,
  policy: AgentSpendPolicy
): SpendCheckResult {
  if (!Number.isFinite(requestedAiv) || requestedAiv < 0) {
    return { allowed: false, requiresHumanApproval: true, reason: 'Invalid negative or NaN spend amount.' };
  }
  if (requestedAiv > policy.maxSpendPerTaskAiv) {
    return {
      allowed: false,
      requiresHumanApproval: true,
      reason: `Requested ${requestedAiv} AIV exceeds hard per-task cap (${policy.maxSpendPerTaskAiv} AIV).`
    };
  }
  if (policy.spentTodayAiv + requestedAiv > policy.dailyBudgetAiv) {
    return {
      allowed: false,
      requiresHumanApproval: true,
      reason: `Requested ${requestedAiv} AIV would breach daily budget (${policy.dailyBudgetAiv} AIV).`
    };
  }
  const requiresHumanApproval = requestedAiv >= policy.humanApprovalThresholdAiv;
  return {
    allowed: true,
    requiresHumanApproval,
    reason: requiresHumanApproval
      ? `Amount (${requestedAiv} AIV) meets/exceeds human-approval threshold (${policy.humanApprovalThresholdAiv} AIV). Explicit human confirmation required.`
      : `Within autonomous experimental limit (< ${policy.humanApprovalThresholdAiv} AIV).`
  };
}

export interface TransferPreflightInput {
  network: string;
  sender: string;
  recipient: string;
  mintAddress: string;
  canonicalMintAddress: string;
  amountAiv: number;
}

export interface TransferPreflightReport {
  approved: boolean;
  warnings: string[];
  errors: string[];
}

export function runTransferPreflight(input: TransferPreflightInput): TransferPreflightReport {
  const warnings: string[] = [];
  const errors: string[] = [];

  if (input.network !== 'devnet') {
    errors.push(`Cluster must be "devnet" (received "${input.network}"). Real-value mainnet transfers are disabled.`);
  }
  const trimmedSender = input.sender.trim();
  const trimmedRecipient = input.recipient.trim();
  if (!isValidSolanaAddress(trimmedSender)) {
    errors.push('Sender address is not a valid Solana Base58 public key.');
  }
  if (!isValidSolanaAddress(trimmedRecipient)) {
    errors.push('Recipient address is not a valid Solana Base58 public key.');
  }
  if (trimmedSender && trimmedRecipient && trimmedSender === trimmedRecipient) {
    warnings.push('Self-transfer detected: sender and recipient are identical.');
  }
  const mintCheck = verifyCanonicalMint(input.mintAddress, input.canonicalMintAddress);
  if (!mintCheck.valid && mintCheck.reason) {
    errors.push(mintCheck.reason);
  }
  if (!Number.isFinite(input.amountAiv) || input.amountAiv <= 0) {
    errors.push('Transfer amount must be a positive finite number.');
  }
  if (input.amountAiv > 1_000_000) {
    warnings.push('Large experimental transfer (> 1,000,000 AIV). Double-check recipient address before signing.');
  }
  warnings.push('EXPERIMENTAL ASSET: Devnet AIV tokens carry ZERO monetary value. Never pay real money for Devnet tokens.');

  return {
    approved: errors.length === 0,
    warnings,
    errors
  };
}
