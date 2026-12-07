export const TOTAL_SUPPLY_AIV = 1_000_000_000;
export const TOKEN_DECIMALS = 9;
export const TOTAL_SUPPLY_RAW = 1_000_000_000_000_000_000n;

export type BucketId =
  | 'community'
  | 'ecosystem'
  | 'liquidity'
  | 'treasury'
  | 'founder'
  | 'contributors';

export interface AllocationBucket {
  id: BucketId;
  label: string;
  sharePercent: number;
  allocationAiv: number;
  allocationRaw: bigint;
  tgeUnlockPercent: number;
  cliffMonths: number;
  vestingMonths: number;
  provisional: true;
  governanceModel: string;
}

export const EXPERIMENTAL_ALLOCATIONS: readonly AllocationBucket[] = [
  {
    id: 'community',
    label: 'Community & Builders',
    sharePercent: 35,
    allocationAiv: 350_000_000,
    allocationRaw: 350_000_000_000_000_000n,
    tgeUnlockPercent: 5,
    cliffMonths: 0,
    vestingMonths: 48,
    provisional: true,
    governanceModel: 'Milestone grants, open-source bounties, usage incentives (no guaranteed yield)'
  },
  {
    id: 'ecosystem',
    label: 'AI Agent Ecosystem',
    sharePercent: 25,
    allocationAiv: 250_000_000,
    allocationRaw: 250_000_000_000_000_000n,
    tgeUnlockPercent: 0,
    cliffMonths: 3,
    vestingMonths: 48,
    provisional: true,
    governanceModel: 'Streamflow linear vesting for marketplace SDK & compute integrations'
  },
  {
    id: 'liquidity',
    label: 'Liquidity Reserve',
    sharePercent: 20,
    allocationAiv: 200_000_000,
    allocationRaw: 200_000_000_000_000_000n,
    tgeUnlockPercent: 10,
    cliffMonths: 0,
    vestingMonths: 24,
    provisional: true,
    governanceModel: 'Transparent Squads v4 Multisig reserve (ZERO live pool in Devnet)'
  },
  {
    id: 'treasury',
    label: 'Protocol Treasury',
    sharePercent: 10,
    allocationAiv: 100_000_000,
    allocationRaw: 100_000_000_000_000_000n,
    tgeUnlockPercent: 0,
    cliffMonths: 6,
    vestingMonths: 48,
    provisional: true,
    governanceModel: 'Squads v4 M-of-N hardware multisig; operational transparency reports'
  },
  {
    id: 'founder',
    label: 'Founder Allocation',
    sharePercent: 5,
    allocationAiv: 50_000_000,
    allocationRaw: 50_000_000_000_000_000n,
    tgeUnlockPercent: 0,
    cliffMonths: 12,
    vestingMonths: 36,
    provisional: true,
    governanceModel: 'Public Streamflow vesting contract (12m cliff, 0% TGE, fully disclosed)'
  },
  {
    id: 'contributors',
    label: 'Core Contributors',
    sharePercent: 5,
    allocationAiv: 50_000_000,
    allocationRaw: 50_000_000_000_000_000n,
    tgeUnlockPercent: 0,
    cliffMonths: 6,
    vestingMonths: 36,
    provisional: true,
    governanceModel: 'Public Streamflow vesting tied to verified engineering milestones'
  }
] as const;

export function verifyAllocationInvariants(buckets: readonly AllocationBucket[] = EXPERIMENTAL_ALLOCATIONS): {
  valid: boolean;
  totalPercent: number;
  totalAiv: number;
  totalRaw: bigint;
} {
  let totalPercent = 0;
  let totalAiv = 0;
  let totalRaw = 0n;

  for (const b of buckets) {
    totalPercent += b.sharePercent;
    totalAiv += b.allocationAiv;
    totalRaw += b.allocationRaw;
  }

  return {
    valid: totalPercent === 100 && totalAiv === TOTAL_SUPPLY_AIV && totalRaw === TOTAL_SUPPLY_RAW,
    totalPercent,
    totalAiv,
    totalRaw
  };
}

export function unlockedAtMonth(bucket: AllocationBucket, month: number): number {
  if (month < 0) return 0;
  const tgeAmount = (bucket.allocationAiv * bucket.tgeUnlockPercent) / 100;
  const remaining = bucket.allocationAiv - tgeAmount;
  if (month === 0 || month < bucket.cliffMonths) {
    return tgeAmount;
  }
  if (bucket.vestingMonths <= 0) {
    return bucket.allocationAiv;
  }
  const elapsedAfterCliff = month - bucket.cliffMonths;
  const fraction = Math.min(1, elapsedAfterCliff / bucket.vestingMonths);
  return Math.min(bucket.allocationAiv, tgeAmount + remaining * fraction);
}

export interface MonthlyVestingPoint {
  month: number;
  circulatingAiv: number;
  circulatingPercent: number;
  monthlyUnlockAiv: number;
  byBucket: Record<BucketId, number>;
}

export function generateVestingSchedule(
  horizonMonths = 60,
  buckets: readonly AllocationBucket[] = EXPERIMENTAL_ALLOCATIONS
): MonthlyVestingPoint[] {
  const points: MonthlyVestingPoint[] = [];
  let prevCirculating = 0;

  for (let m = 0; m <= horizonMonths; m++) {
    const byBucket = {} as Record<BucketId, number>;
    let circulatingAiv = 0;
    for (const b of buckets) {
      const unlocked = unlockedAtMonth(b, m);
      byBucket[b.id] = unlocked;
      circulatingAiv += unlocked;
    }
    points.push({
      month: m,
      circulatingAiv,
      circulatingPercent: (circulatingAiv / TOTAL_SUPPLY_AIV) * 100,
      monthlyUnlockAiv: Math.max(0, circulatingAiv - prevCirculating),
      byBucket
    });
    prevCirculating = circulatingAiv;
  }

  return points;
}
