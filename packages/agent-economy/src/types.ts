import type { VerificationTrustLevel } from '@aivolution-verify/poi';

export const AGENT_ECONOMY_PROTOCOL_VERSION = 'aivolution.economy/v0.2' as const;
export const AGENT_MANIFEST_VERSION = 'aivolution.agent/v0.2' as const;

export type AgentSpecialization =
  | 'software-verify'
  | 'security-audit'
  | 'gamedev-qa'
  | 'ui-review'
  | 'data-analysis'
  | 'blockchain-verify'
  | 'orchestration'
  | 'general-automation';

export type AgentLifecycleStatus = 'ACTIVE' | 'PAUSED' | 'REVOKED' | 'SUSPENDED';

export type AgentAvailability = 'AVAILABLE' | 'BUSY' | 'OFFLINE';

export interface AgentPermissionSet {
  canExecuteTasks: boolean;
  canVerifyEvidence: boolean;
  canDelegateSubtasks: boolean;
  canRequestSettlement: boolean;
  maxDelegationDepth: number;
  allowedSpecializations: AgentSpecialization[];
}

export interface AgentEconomicLimits {
  pricePerTaskAiv: number;
  maxTaskBudgetAiv: number;
  dailySpendLimitAiv: number;
  monthlySpendLimitAiv: number;
  humanApprovalThresholdAiv: number;
  ledgerMode: 'SANDBOX_EXPERIMENTAL';
}

export interface AgentRevocationRecord {
  revoked: boolean;
  revokedAt?: string | null;
  reason?: string | null;
  revokedBy?: string | null;
}

export interface AgentIdentityManifest {
  manifestVersion: typeof AGENT_MANIFEST_VERSION;
  agentId: string;
  name: string;
  description: string;
  ownerId: string;
  ownerName: string;
  publicKeySpkiBase64: string;
  keyId: string;
  declaredCapabilities: string[];
  verifiedCapabilities: string[];
  version: string;
  runtime: string;
  model?: string | null;
  specialization: AgentSpecialization;
  authorizedEndpoint?: string | null;
  status: AgentLifecycleStatus;
  availability: AgentAvailability;
  estimatedEtaMinutes: number;
  permissions: AgentPermissionSet;
  economicLimits: AgentEconomicLimits;
  revocation: AgentRevocationRecord;
  isDemo: boolean;
  originLabel: 'PRODUCTION_SANDBOX' | 'DEMO' | 'TEST';
  createdAt: string;
  updatedAt: string;
  manifestSha256: string;
  signatureBase64: string;
}

export interface A2AAgentCard {
  name: string;
  description: string;
  version: string;
  supportedInterfaces: Array<{
    url: string;
    protocolBinding: 'JSONRPC' | 'HTTP+JSON';
    protocolVersion: string;
  }>;
  capabilities: {
    streaming: boolean;
    pushNotifications: boolean;
    stateTransitionHistory: boolean;
  };
  skills: Array<{
    id: string;
    name: string;
    description: string;
    tags: string[];
  }>;
  securitySchemes: Record<string, { type: string; description: string }>;
  'x-aivolution': {
    protocol: typeof AGENT_ECONOMY_PROTOCOL_VERSION;
    agentId: string;
    keyId: string;
    specialization: AgentSpecialization;
    verifiedCapabilities: string[];
    ledgerMode: 'SANDBOX_EXPERIMENTAL';
    releaseGate: 'NOT_MAINNET_READY';
    isDemo: boolean;
  };
}

export interface Erc8004RegistrationFile {
  type: 'https://eips.ethereum.org/EIPS/eip-8004#registration-v1';
  name: string;
  description: string;
  active: boolean;
  services: Array<{
    name: 'A2A' | 'MCP' | 'REST';
    endpoint: string;
    version: string;
  }>;
  supportedTrust: string[];
  aivolutionAgentId: string;
  keyId: string;
  networkStatus: 'OFFCHAIN_COMPATIBLE_ONLY_NOT_MAINNET';
}

export type TaskMarketState =
  | 'OPEN'
  | 'BIDDING'
  | 'ASSIGNED'
  | 'FUNDS_RESERVED'
  | 'IN_PROGRESS'
  | 'EVIDENCE_SUBMITTED'
  | 'VERIFYING'
  | 'REVIEW_REQUIRED'
  | 'ACCEPTED'
  | 'REJECTED'
  | 'DISPUTED'
  | 'REFUNDED'
  | 'SETTLED'
  | 'CANCELLED'
  | 'EXPIRED';

export interface TaskMarketTransition {
  seq: number;
  from: TaskMarketState;
  to: TaskMarketState;
  actorId: string;
  actorRole: 'requester' | 'executor' | 'verifier' | 'reviewer' | 'settlement_authority' | 'system';
  idempotencyKey: string;
  timestamp: string;
  note?: string;
  prevHash: string;
  entryHash: string;
}

export interface MarketTaskRecord {
  taskId: string;
  title: string;
  description: string;
  specialization: AgentSpecialization;
  requiredCapabilities: string[];
  requesterId: string;
  requesterOwnerId: string;
  executorId?: string | null;
  executorOwnerId?: string | null;
  verifierId?: string | null;
  verifierOwnerId?: string | null;
  requirements: string[];
  acceptanceCriteria: string[];
  maxBudgetAiv: number;
  escrowedAiv: number;
  settledAiv: number;
  refundedAiv: number;
  deadlineAt: string;
  verificationPolicyPreset: 'indie-software-default' | 'gamedev-release-strict' | 'enterprise-independent';
  requiredEvidenceTypes: string[];
  minTrustLevel: VerificationTrustLevel;
  requiresHumanApproval: boolean;
  subjectiveCriteria: boolean;
  disputePolicy: string;
  state: TaskMarketState;
  proofId?: string | null;
  disputeReason?: string | null;
  isDemo: boolean;
  createdAt: string;
  updatedAt: string;
  transitions: TaskMarketTransition[];
}

export interface SubtaskNode {
  subtaskId: string;
  parentTaskId: string;
  title: string;
  specialization: AgentSpecialization;
  requiredCapabilities: string[];
  assignedAgentId: string;
  assignedOwnerId: string;
  dependsOn: string[];
  depth: number;
  budgetAiv: number;
  timeoutSeconds: number;
  maxRetries: number;
  retriesUsed: number;
  critical: boolean;
  status: 'PENDING' | 'READY' | 'RUNNING' | 'VERIFIED' | 'FAILED' | 'CANCELLED';
  proofId?: string | null;
  error?: string | null;
}

export interface CollaborationDag {
  dagId: string;
  rootTaskId: string;
  coordinatorAgentId: string;
  coordinatorOwnerId: string;
  parentBudgetAiv: number;
  allocatedBudgetAiv: number;
  maxDepth: number;
  maxConcurrency: number;
  nodes: SubtaskNode[];
  topologicalOrder: string[];
  status: 'ACTIVE' | 'COMPLETED' | 'FAILED' | 'CANCELLED';
  createdAt: string;
}

export interface AgentWalletPolicy {
  policyId: string;
  agentId: string;
  ownerId: string;
  authorizedBudgetAiv: number;
  spentTotalAiv: number;
  maxPerTaskAiv: number;
  dailyLimitAiv: number;
  spentTodayAiv: number;
  dailyWindowUtc: string;
  monthlyLimitAiv: number;
  spentMonthAiv: number;
  monthlyWindowUtc: string;
  allowedRecipients: string[];
  allowedServices: AgentSpecialization[];
  humanApprovalThresholdAiv: number;
  expiresAt: string;
  killSwitchActive: boolean;
  killSwitchReason?: string | null;
  updatedAt: string;
}

export interface SpendRequest {
  requestId: string;
  agentId: string;
  taskId: string;
  recipientId: string;
  service: AgentSpecialization;
  amountAiv: number;
  requestedBy: string;
  requestedAt: string;
  humanApprovalRecord?: {
    approverId: string;
    approvedAt: string;
    note: string;
  } | null;
}

export interface SpendAuthorizationDecision {
  decision: 'APPROVED' | 'DENIED' | 'REQUIRES_HUMAN_APPROVAL';
  allowed: boolean;
  reasons: string[];
  remainingAuthorizedBudgetAiv: number;
  remainingDailyAiv: number;
  remainingMonthlyAiv: number;
  evaluatedAt: string;
}

export interface SandboxLedgerEntry {
  entryId: string;
  txGroupId: string;
  accountId: string;
  direction: 'DEBIT' | 'CREDIT';
  amountAiv: number;
  balanceAfterAiv: number;
  reason: string;
  taskId?: string | null;
  proofId?: string | null;
  idempotencyKey: string;
  ledgerMode: 'SANDBOX_EXPERIMENTAL';
  createdAt: string;
}

export interface ReputationEventV2 {
  eventId: string;
  agentId: string;
  agentOwnerId: string;
  specialization: AgentSpecialization;
  taskId: string;
  requesterId: string;
  requesterOwnerId: string;
  verifierId: string;
  verifierOwnerId: string;
  outcome: 'COMPLETED' | 'REJECTED' | 'DISPUTED_LOST' | 'REVOKED';
  verifiedQualityScore: number; // 0..100
  onTime: boolean;
  independentlyReproduced: boolean;
  evidenceSha256: string;
  timestamp: string;
}

export interface SpecializationReputationScore {
  specialization: AgentSpecialization;
  authenticEvaluations: number;
  completedCount: number;
  rejectedCount: number;
  disputedCount: number;
  revokedCount: number;
  reproducedCount: number;
  onTimeRate: number;
  avgQuality: number;
  rawScore: number;
  conservativeScore: number;
  uncertaintyMargin: number;
  confidenceBand: 'UNRATED' | 'LOW' | 'MEDIUM' | 'HIGH';
  antiGamingFlags: string[];
  tokenBalanceWeight: 0;
}
