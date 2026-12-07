import {
  EXPERIMENTAL_ALLOCATIONS,
  TOTAL_SUPPLY_AIV,
  generateVestingSchedule
} from './allocations.js';

export type ScenarioId =
  | 'zero_adoption'
  | 'slow_adoption'
  | 'high_adoption'
  | 'low_liquidity'
  | 'holder_concentration'
  | 'drawdown_50'
  | 'drawdown_90'
  | 'drawdown_99'
  | 'sell_pressure'
  | 'unlock_cliff_shock'
  | 'whale_manipulation'
  | 'treasury_insolvency'
  | 'organic_utility_baseline';

export interface SimulationConfig {
  id: ScenarioId;
  name: string;
  description: string;
  horizonMonths: number;
  initialHypotheticalPriceUsd: number; // Simulation input only — NOT a price forecast or guarantee
  initialPoolQuoteUsd: number;
  monthlyOrganicDemandUsd: number;
  monthlyAdoptionGrowthRate: number; // e.g., 0.05 = +5%/month
  monthlySellPressureRatio: number; // fraction of monthly unlocks sold immediately (0..1)
  externalShockMonth?: number;
  externalShockPriceMultiplier?: number; // e.g., 0.1 for -90% shock
  whaleDumpMonth?: number;
  whaleDumpShareOfCirculating?: number; // e.g., 0.15
  top10HolderConcentrationPct: number;
  monthlyInfraCostUsd: number;
  initialTreasuryCashUsd: number;
  nonTokenSaasRevenueMonthlyUsd: number;
}

export interface MonthlySimulationSnapshot {
  month: number;
  circulatingSupplyAiv: number;
  monthlyUnlockAiv: number;
  hypotheticalUnitPriceUsd: number;
  circulatingMarketCapUsd: number;
  fullyDilutedValuationUsd: number;
  poolQuoteLiquidityUsd: number;
  poolTokenLiquidityAiv: number;
  realizableIf10PctCirculatingSoldUsd: number;
  slippageOn10PctSellPct: number;
  treasuryCashUsd: number;
  netMonthlyCashflowUsd: number;
  insolvent: boolean;
}

export interface ScenarioResult {
  disclaimer: string;
  config: SimulationConfig;
  finalSnapshot: MonthlySimulationSnapshot;
  peakFdvUsd: number;
  minPriceUsd: number;
  maxDrawdownPct: number;
  insolvencyMonth: number | null;
  realizableToFdvRatioPct: number;
  riskFlags: string[];
  timeline: MonthlySimulationSnapshot[];
}

export const SIMULATION_DISCLAIMER =
  'SIMULATED ECONOMIC MODEL — ZERO FINANCIAL VALUE. Prices and USD values are purely mathematical stress-test inputs for Devnet risk modeling and do NOT represent real market value, investment advice, or guaranteed returns.';

/**
 * Constant-product AMM (x * y = k) output calculator for selling dx tokens into a pool
 * holding x tokens and y quote USD. Proves why FDV != realizable cash.
 */
export function computeAmmSellProceeds(
  tokensToSell: number,
  poolTokens: number,
  poolQuoteUsd: number
): { proceedsUsd: number; effectivePriceUsd: number; slippagePct: number } {
  if (tokensToSell <= 0 || poolTokens <= 0 || poolQuoteUsd <= 0) {
    return { proceedsUsd: 0, effectivePriceUsd: 0, slippagePct: 100 };
  }
  const spotPrice = poolQuoteUsd / poolTokens;
  const proceedsUsd = (poolQuoteUsd * tokensToSell) / (poolTokens + tokensToSell);
  const effectivePriceUsd = proceedsUsd / tokensToSell;
  const slippagePct = Math.max(0, Math.min(100, (1 - effectivePriceUsd / spotPrice) * 100));
  return { proceedsUsd, effectivePriceUsd, slippagePct };
}

/**
 * Constant-product AMM (x * y = k) buy simulator: spending dy quote USD into a pool
 * holding x tokens and y quote USD yields dx = (x * dy) / (y + dy) tokens.
 */
export function computeAmmBuyQuote(
  quoteUsdToSpend: number,
  poolTokens: number,
  poolQuoteUsd: number,
  dexFeeBps = 30 // 0.30% standard CPMM fee
): {
  tokensReceived: number;
  feeUsd: number;
  spotPriceBeforeUsd: number;
  spotPriceAfterUsd: number;
  effectivePriceUsd: number;
  priceImpactPct: number;
} {
  if (quoteUsdToSpend <= 0 || poolTokens <= 0 || poolQuoteUsd <= 0) {
    return {
      tokensReceived: 0,
      feeUsd: 0,
      spotPriceBeforeUsd: 0,
      spotPriceAfterUsd: 0,
      effectivePriceUsd: 0,
      priceImpactPct: 0
    };
  }
  const spotPriceBeforeUsd = poolQuoteUsd / poolTokens;
  const feeUsd = (quoteUsdToSpend * Math.max(0, Math.min(1000, dexFeeBps))) / 10_000;
  const netQuote = Math.max(0, quoteUsdToSpend - feeUsd);
  const tokensReceived = (poolTokens * netQuote) / (poolQuoteUsd + netQuote);
  const newPoolQuote = poolQuoteUsd + netQuote;
  const newPoolTokens = Math.max(1e-9, poolTokens - tokensReceived);
  const spotPriceAfterUsd = newPoolQuote / newPoolTokens;
  const effectivePriceUsd = tokensReceived > 0 ? quoteUsdToSpend / tokensReceived : 0;
  const priceImpactPct =
    spotPriceBeforeUsd > 0 ? Math.max(0, ((effectivePriceUsd - spotPriceBeforeUsd) / spotPriceBeforeUsd) * 100) : 0;

  return {
    tokensReceived,
    feeUsd,
    spotPriceBeforeUsd,
    spotPriceAfterUsd,
    effectivePriceUsd,
    priceImpactPct
  };
}

export function runTokenomicsScenario(config: SimulationConfig): ScenarioResult {
  const schedule = generateVestingSchedule(config.horizonMonths, EXPERIMENTAL_ALLOCATIONS);
  let poolQuoteUsd = Math.max(1, config.initialPoolQuoteUsd);
  let poolTokensAiv = Math.max(1, poolQuoteUsd / Math.max(1e-9, config.initialHypotheticalPriceUsd));
  let treasuryCashUsd = config.initialTreasuryCashUsd;
  let organicDemandUsd = config.monthlyOrganicDemandUsd;

  const timeline: MonthlySimulationSnapshot[] = [];
  let peakPrice = poolQuoteUsd / poolTokensAiv;
  let minPrice = peakPrice;
  let peakFdvUsd = 0;
  let insolvencyMonth: number | null = null;

  for (const point of schedule) {
    const m = point.month;

    if (m > 0) {
      // 1. Organic demand inflow (buying from pool via constant product)
      organicDemandUsd = organicDemandUsd * (1 + config.monthlyAdoptionGrowthRate);
      if (organicDemandUsd > 0) {
        const k = poolQuoteUsd * poolTokensAiv;
        poolQuoteUsd += organicDemandUsd;
        poolTokensAiv = k / poolQuoteUsd;
      }

      // 2. Sell pressure from unlocked tokens
      const unlockSellAiv = point.monthlyUnlockAiv * config.monthlySellPressureRatio;
      if (unlockSellAiv > 0) {
        const { proceedsUsd } = computeAmmSellProceeds(unlockSellAiv, poolTokensAiv, poolQuoteUsd);
        poolTokensAiv += unlockSellAiv;
        poolQuoteUsd = Math.max(0.01, poolQuoteUsd - proceedsUsd);
      }

      // 3. Whale dump shock if scheduled
      if (config.whaleDumpMonth === m && config.whaleDumpShareOfCirculating) {
        const dumpAiv = point.circulatingAiv * config.whaleDumpShareOfCirculating;
        const { proceedsUsd } = computeAmmSellProceeds(dumpAiv, poolTokensAiv, poolQuoteUsd);
        poolTokensAiv += dumpAiv;
        poolQuoteUsd = Math.max(0.01, poolQuoteUsd - proceedsUsd);
      }

      // 4. Exogenous price drawdown shock (-50%, -90%, -99%)
      if (config.externalShockMonth === m && config.externalShockPriceMultiplier !== undefined) {
        const mult = Math.max(0.001, config.externalShockPriceMultiplier);
        // To reflect target spot price shock while preserving realistic liquidity contraction
        poolQuoteUsd = Math.max(0.01, poolQuoteUsd * Math.sqrt(mult));
        poolTokensAiv = poolTokensAiv / Math.sqrt(mult);
      }

      // 5. Protocol cashflow (independent SaaS revenue minus infrastructure burn)
      const netCash = config.nonTokenSaasRevenueMonthlyUsd - config.monthlyInfraCostUsd;
      treasuryCashUsd += netCash;
      if (treasuryCashUsd < 0 && insolvencyMonth === null) {
        insolvencyMonth = m;
      }
    }

    const spotPrice = poolQuoteUsd / poolTokensAiv;
    const circulatingMarketCapUsd = point.circulatingAiv * spotPrice;
    const fullyDilutedValuationUsd = TOTAL_SUPPLY_AIV * spotPrice;

    const tenPctSell = computeAmmSellProceeds(point.circulatingAiv * 0.1, poolTokensAiv, poolQuoteUsd);

    if (spotPrice > peakPrice) peakPrice = spotPrice;
    if (spotPrice < minPrice) minPrice = spotPrice;
    if (fullyDilutedValuationUsd > peakFdvUsd) peakFdvUsd = fullyDilutedValuationUsd;

    timeline.push({
      month: m,
      circulatingSupplyAiv: point.circulatingAiv,
      monthlyUnlockAiv: point.monthlyUnlockAiv,
      hypotheticalUnitPriceUsd: spotPrice,
      circulatingMarketCapUsd,
      fullyDilutedValuationUsd,
      poolQuoteLiquidityUsd: poolQuoteUsd,
      poolTokenLiquidityAiv: poolTokensAiv,
      realizableIf10PctCirculatingSoldUsd: tenPctSell.proceedsUsd,
      slippageOn10PctSellPct: tenPctSell.slippagePct,
      treasuryCashUsd,
      netMonthlyCashflowUsd: config.nonTokenSaasRevenueMonthlyUsd - config.monthlyInfraCostUsd,
      insolvent: treasuryCashUsd < 0
    });
  }

  const finalSnapshot = timeline[timeline.length - 1]!;
  const maxDrawdownPct = peakPrice > 0 ? Math.max(0, (1 - minPrice / peakPrice) * 100) : 0;
  const realizableToFdvRatioPct =
    finalSnapshot.fullyDilutedValuationUsd > 0
      ? (finalSnapshot.realizableIf10PctCirculatingSoldUsd / finalSnapshot.fullyDilutedValuationUsd) * 100
      : 0;

  const riskFlags: string[] = [];
  if (insolvencyMonth !== null) {
    riskFlags.push(`TREASURY_INSOLVENCY_MONTH_${insolvencyMonth}`);
  }
  if (finalSnapshot.slippageOn10PctSellPct > 50) {
    riskFlags.push('SEVERE_LIQUIDITY_SLIPPAGE_GT_50PCT');
  }
  if (config.top10HolderConcentrationPct > 40) {
    riskFlags.push('HIGH_HOLDER_CONCENTRATION_RISK');
  }
  if (maxDrawdownPct >= 50) {
    riskFlags.push(`SEVERE_DRAWDOWN_${Math.round(maxDrawdownPct)}PCT`);
  }
  if (realizableToFdvRatioPct < 2) {
    riskFlags.push('FDV_ILLUSION_REALIZABLE_LT_2PCT_OF_FDV');
  }

  return {
    disclaimer: SIMULATION_DISCLAIMER,
    config,
    finalSnapshot,
    peakFdvUsd,
    minPriceUsd: minPrice,
    maxDrawdownPct,
    insolvencyMonth,
    realizableToFdvRatioPct,
    riskFlags,
    timeline
  };
}

export const SCENARIO_PRESETS: Record<ScenarioId, SimulationConfig> = {
  zero_adoption: {
    id: 'zero_adoption',
    name: 'Zero Adoption (Adopción Nula)',
    description: 'Zero organic utility demand; scheduled unlocks face gradual selling against shallow pool.',
    horizonMonths: 36,
    initialHypotheticalPriceUsd: 0.01,
    initialPoolQuoteUsd: 50_000,
    monthlyOrganicDemandUsd: 0,
    monthlyAdoptionGrowthRate: 0,
    monthlySellPressureRatio: 0.25,
    top10HolderConcentrationPct: 30,
    monthlyInfraCostUsd: 2_500,
    initialTreasuryCashUsd: 20_000,
    nonTokenSaasRevenueMonthlyUsd: 0
  },
  slow_adoption: {
    id: 'slow_adoption',
    name: 'Slow Adoption (Adopción Lenta)',
    description: 'Modest developer traction with SaaS API revenue covering infrastructure costs.',
    horizonMonths: 36,
    initialHypotheticalPriceUsd: 0.01,
    initialPoolQuoteUsd: 100_000,
    monthlyOrganicDemandUsd: 3_000,
    monthlyAdoptionGrowthRate: 0.03,
    monthlySellPressureRatio: 0.15,
    top10HolderConcentrationPct: 25,
    monthlyInfraCostUsd: 2_500,
    initialTreasuryCashUsd: 30_000,
    nonTokenSaasRevenueMonthlyUsd: 3_500
  },
  high_adoption: {
    id: 'high_adoption',
    name: 'High Adoption (Adopción Elevada)',
    description: 'Strong B2B & developer marketplace usage driving both SaaS revenue and utility demand.',
    horizonMonths: 36,
    initialHypotheticalPriceUsd: 0.01,
    initialPoolQuoteUsd: 250_000,
    monthlyOrganicDemandUsd: 25_000,
    monthlyAdoptionGrowthRate: 0.07,
    monthlySellPressureRatio: 0.1,
    top10HolderConcentrationPct: 18,
    monthlyInfraCostUsd: 8_000,
    initialTreasuryCashUsd: 50_000,
    nonTokenSaasRevenueMonthlyUsd: 22_000
  },
  low_liquidity: {
    id: 'low_liquidity',
    name: 'Low Liquidity Trap (Baja Liquidez)',
    description: 'Thin $10k pool creating massive slippage despite high paper FDV.',
    horizonMonths: 36,
    initialHypotheticalPriceUsd: 0.05,
    initialPoolQuoteUsd: 10_000,
    monthlyOrganicDemandUsd: 500,
    monthlyAdoptionGrowthRate: 0.01,
    monthlySellPressureRatio: 0.2,
    top10HolderConcentrationPct: 35,
    monthlyInfraCostUsd: 2_000,
    initialTreasuryCashUsd: 25_000,
    nonTokenSaasRevenueMonthlyUsd: 2_500
  },
  holder_concentration: {
    id: 'holder_concentration',
    name: 'Holder Concentration (Concentración de Titulares)',
    description: 'Top 10 wallets hold 68% of circulating tokens, creating systemic exit risk.',
    horizonMonths: 36,
    initialHypotheticalPriceUsd: 0.02,
    initialPoolQuoteUsd: 120_000,
    monthlyOrganicDemandUsd: 4_000,
    monthlyAdoptionGrowthRate: 0.02,
    monthlySellPressureRatio: 0.2,
    whaleDumpMonth: 14,
    whaleDumpShareOfCirculating: 0.25,
    top10HolderConcentrationPct: 68,
    monthlyInfraCostUsd: 3_000,
    initialTreasuryCashUsd: 40_000,
    nonTokenSaasRevenueMonthlyUsd: 3_000
  },
  drawdown_50: {
    id: 'drawdown_50',
    name: '50% Market Crash (Caída -50%)',
    description: 'Exogenous -50% crypto market shock at month 10 while SaaS cashflow remains resilient.',
    horizonMonths: 36,
    initialHypotheticalPriceUsd: 0.02,
    initialPoolQuoteUsd: 150_000,
    monthlyOrganicDemandUsd: 5_000,
    monthlyAdoptionGrowthRate: 0.02,
    monthlySellPressureRatio: 0.15,
    externalShockMonth: 10,
    externalShockPriceMultiplier: 0.5,
    top10HolderConcentrationPct: 24,
    monthlyInfraCostUsd: 3_000,
    initialTreasuryCashUsd: 40_000,
    nonTokenSaasRevenueMonthlyUsd: 4_500
  },
  drawdown_90: {
    id: 'drawdown_90',
    name: '90% Bear Market (Caída -90%)',
    description: 'Severe -90% token crash at month 10 testing business survival independent of token price.',
    horizonMonths: 36,
    initialHypotheticalPriceUsd: 0.02,
    initialPoolQuoteUsd: 150_000,
    monthlyOrganicDemandUsd: 2_000,
    monthlyAdoptionGrowthRate: 0,
    monthlySellPressureRatio: 0.25,
    externalShockMonth: 10,
    externalShockPriceMultiplier: 0.1,
    top10HolderConcentrationPct: 28,
    monthlyInfraCostUsd: 3_000,
    initialTreasuryCashUsd: 40_000,
    nonTokenSaasRevenueMonthlyUsd: 4_000
  },
  drawdown_99: {
    id: 'drawdown_99',
    name: '99% Catastrophic Collapse (Caída -99%)',
    description: 'Near-total token collapse (-99%) proving protocol survives ONLY via non-token SaaS revenue.',
    horizonMonths: 36,
    initialHypotheticalPriceUsd: 0.02,
    initialPoolQuoteUsd: 150_000,
    monthlyOrganicDemandUsd: 500,
    monthlyAdoptionGrowthRate: 0,
    monthlySellPressureRatio: 0.35,
    externalShockMonth: 8,
    externalShockPriceMultiplier: 0.01,
    top10HolderConcentrationPct: 30,
    monthlyInfraCostUsd: 2_500,
    initialTreasuryCashUsd: 35_000,
    nonTokenSaasRevenueMonthlyUsd: 3_000
  },
  sell_pressure: {
    id: 'sell_pressure',
    name: 'Sustained Sell Pressure (Presión de Venta)',
    description: '60% of every monthly token unlock is immediately sold into the AMM.',
    horizonMonths: 36,
    initialHypotheticalPriceUsd: 0.015,
    initialPoolQuoteUsd: 120_000,
    monthlyOrganicDemandUsd: 4_000,
    monthlyAdoptionGrowthRate: 0.01,
    monthlySellPressureRatio: 0.6,
    top10HolderConcentrationPct: 32,
    monthlyInfraCostUsd: 3_000,
    initialTreasuryCashUsd: 35_000,
    nonTokenSaasRevenueMonthlyUsd: 3_500
  },
  unlock_cliff_shock: {
    id: 'unlock_cliff_shock',
    name: 'Month-12 Unlock Cliff Shock (Desbloqueos)',
    description: 'Founder + ecosystem cliffs overlap with heavy secondary market liquidation.',
    horizonMonths: 36,
    initialHypotheticalPriceUsd: 0.02,
    initialPoolQuoteUsd: 100_000,
    monthlyOrganicDemandUsd: 3_500,
    monthlyAdoptionGrowthRate: 0.02,
    monthlySellPressureRatio: 0.45,
    whaleDumpMonth: 12,
    whaleDumpShareOfCirculating: 0.12,
    top10HolderConcentrationPct: 38,
    monthlyInfraCostUsd: 3_000,
    initialTreasuryCashUsd: 30_000,
    nonTokenSaasRevenueMonthlyUsd: 3_500
  },
  whale_manipulation: {
    id: 'whale_manipulation',
    name: 'Whale Manipulation Dump (Manipulación)',
    description: 'Coordinated 30% circulating supply dump into thin pool at month 9.',
    horizonMonths: 36,
    initialHypotheticalPriceUsd: 0.03,
    initialPoolQuoteUsd: 80_000,
    monthlyOrganicDemandUsd: 2_500,
    monthlyAdoptionGrowthRate: 0.01,
    monthlySellPressureRatio: 0.3,
    whaleDumpMonth: 9,
    whaleDumpShareOfCirculating: 0.3,
    top10HolderConcentrationPct: 62,
    monthlyInfraCostUsd: 3_000,
    initialTreasuryCashUsd: 30_000,
    nonTokenSaasRevenueMonthlyUsd: 3_000
  },
  treasury_insolvency: {
    id: 'treasury_insolvency',
    name: 'Treasury Insolvency Stress (Insolvencia)',
    description: 'High cloud/AI burn ($12k/mo) with zero SaaS revenue causes treasury exhaustion.',
    horizonMonths: 36,
    initialHypotheticalPriceUsd: 0.01,
    initialPoolQuoteUsd: 60_000,
    monthlyOrganicDemandUsd: 1_000,
    monthlyAdoptionGrowthRate: 0,
    monthlySellPressureRatio: 0.3,
    top10HolderConcentrationPct: 30,
    monthlyInfraCostUsd: 12_000,
    initialTreasuryCashUsd: 50_000,
    nonTokenSaasRevenueMonthlyUsd: 1_500
  },
  organic_utility_baseline: {
    id: 'organic_utility_baseline',
    name: 'Organic Utility & SaaS Baseline (Demanda Orgánica)',
    description: 'Balanced $0-start open-source growth: SaaS & marketplace fees fund infra independently of token.',
    horizonMonths: 36,
    initialHypotheticalPriceUsd: 0.01,
    initialPoolQuoteUsd: 150_000,
    monthlyOrganicDemandUsd: 8_000,
    monthlyAdoptionGrowthRate: 0.04,
    monthlySellPressureRatio: 0.18,
    top10HolderConcentrationPct: 22,
    monthlyInfraCostUsd: 3_500,
    initialTreasuryCashUsd: 30_000,
    nonTokenSaasRevenueMonthlyUsd: 6_000
  }
};

export function runAllStressScenarios(): ScenarioResult[] {
  return Object.values(SCENARIO_PRESETS).map((preset) => runTokenomicsScenario(preset));
}
