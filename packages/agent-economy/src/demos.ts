import {
  computePoiScore,
  createIntelligenceProof,
  generatePoiSigner,
  runArtifactIntegrityVerifier,
  runBuildVerifier,
  runGameVerifier,
  runSecurityVerifier,
  runTestVerifier,
  sha256Hex,
  type AivolutionIntelligenceProof,
  type GameVerifyResult,
  type PoiRequirementResult
} from '@aivolution-verify/poi';
import { AivPaySandboxLedger, PROTOCOL_TREASURY_ACCOUNT } from './aivPay.js';
import { createCollaborationDag, updateSubtaskOutcome } from './dagCollaboration.js';
import { createAgentManifest } from './identity.js';
import { AgentNetworkRegistry } from './network.js';
import { selectBestAgents } from './orchestrator.js';
import { evaluateProofBasedSettlement } from './proofSettlement.js';
import { computeReputationV2 } from './reputationV2.js';
import { createMarketTask, transitionMarketTask, verifyMarketTaskAuditChain } from './taskMarket.js';
import type { AgentIdentityManifest, ReputationEventV2 } from './types.js';
import { authorizeAgentSpend, createDefaultWalletPolicy, recordApprovedWalletSpend } from './walletAuth.js';

export type MandatoryDemoId = 'demo-a' | 'demo-b' | 'demo-c' | 'demo-d';

export interface MandatoryDemoReport {
  demoId: MandatoryDemoId;
  title: string;
  originLabel: 'DEMO';
  ledgerMode: 'SANDBOX_EXPERIMENTAL';
  passed: boolean;
  summary: string;
  taskId: string;
  taskFinalState: string;
  auditChainValid: boolean;
  settlementDecision: string;
  proofId?: string | null;
  proofOutcome?: string | null;
  ledgerConservationValid: boolean;
  balancesSnapshot: Record<string, number>;
  steps: Array<{ step: number; actor: string; action: string; status: 'OK' | 'BLOCKED' | 'INFO'; detail: string }>;
  gameVerify?: GameVerifyResult | null;
  dagSummary?: {
    dagId: string;
    nodesCount: number;
    topologicalOrder: string[];
    allocatedBudgetAiv: number;
    parentBudgetAiv: number;
    status: string;
  } | null;
  epistemicDisclaimer: string;
}

async function buildDemoAgents(): Promise<{
  coordinator: AgentIdentityManifest;
  codeGuard: AgentIdentityManifest;
  pixelCraft: AgentIdentityManifest;
  dataPulse: AgentIdentityManifest;
  gameVerifyAgent: AgentIdentityManifest;
  verifierAgent: AgentIdentityManifest;
  rogueAgent: AgentIdentityManifest;
  verifierSigner: Awaited<ReturnType<typeof generatePoiSigner>>;
  rogueSigner: Awaited<ReturnType<typeof generatePoiSigner>>;
}> {
  const [sCoord, sCode, sPixel, sData, sGame, sVer, sRogue] = await Promise.all([
    generatePoiSigner(),
    generatePoiSigner(),
    generatePoiSigner(),
    generatePoiSigner(),
    generatePoiSigner(),
    generatePoiSigner(),
    generatePoiSigner()
  ]);

  const [coordinator, codeGuard, pixelCraft, dataPulse, gameVerifyAgent, verifierAgent, rogueAgent] =
    await Promise.all([
      createAgentManifest({
        agentId: 'agt_orchestrator_demo',
        name: 'AIV Orchestrator (DEMO)',
        description: 'Deterministic multi-agent DAG coordinator for verifiable task decomposition.',
        ownerId: 'org_demo_coord',
        ownerName: 'AIVOLUTION Demo Coordinator',
        signer: sCoord,
        declaredCapabilities: ['dag-planning', 'task-orchestration', 'budget-routing'],
        verifiedCapabilities: ['dag-planning', 'task-orchestration'],
        specialization: 'orchestration',
        permissions: { canExecuteTasks: true, canDelegateSubtasks: true, maxDelegationDepth: 3 },
        economicLimits: { pricePerTaskAiv: 10, maxTaskBudgetAiv: 200, humanApprovalThresholdAiv: 150 },
        isDemo: true,
        originLabel: 'DEMO'
      }),
      createAgentManifest({
        agentId: 'agt_codeguard_demo',
        name: 'CodeGuard Auditor (DEMO)',
        description: 'Static security, secret scanning, and build/test verification agent.',
        ownerId: 'org_demo_sec',
        ownerName: 'CodeGuard Demo Lab',
        signer: sCode,
        declaredCapabilities: ['security-audit', 'build-verify', 'junit-verify', 'secret-scan'],
        verifiedCapabilities: ['security-audit', 'build-verify', 'junit-verify'],
        specialization: 'security-audit',
        economicLimits: { pricePerTaskAiv: 20, maxTaskBudgetAiv: 100, humanApprovalThresholdAiv: 80 },
        isDemo: true,
        originLabel: 'DEMO'
      }),
      createAgentManifest({
        agentId: 'agt_pixelcraft_demo',
        name: 'PixelCraft UI Inspector (DEMO)',
        description: 'Responsive layout, visual regression, and accessibility audit agent.',
        ownerId: 'org_demo_ui',
        ownerName: 'PixelCraft Demo Lab',
        signer: sPixel,
        declaredCapabilities: ['ui-review', 'visual-regression', 'responsive-qa'],
        verifiedCapabilities: ['ui-review', 'visual-regression'],
        specialization: 'ui-review',
        economicLimits: { pricePerTaskAiv: 18, maxTaskBudgetAiv: 100, humanApprovalThresholdAiv: 80 },
        isDemo: true,
        originLabel: 'DEMO'
      }),
      createAgentManifest({
        agentId: 'agt_datapulse_demo',
        name: 'DataPulse Telemetry Analyst (DEMO)',
        description: 'Deterministic telemetry, frame-time percentile, and metrics verification agent.',
        ownerId: 'org_demo_data',
        ownerName: 'DataPulse Demo Lab',
        signer: sData,
        declaredCapabilities: ['data-analysis', 'telemetry-audit', 'perf-regression'],
        verifiedCapabilities: ['data-analysis', 'telemetry-audit'],
        specialization: 'data-analysis',
        economicLimits: { pricePerTaskAiv: 16, maxTaskBudgetAiv: 100, humanApprovalThresholdAiv: 80 },
        isDemo: true,
        originLabel: 'DEMO'
      }),
      createAgentManifest({
        agentId: 'agt_gameverify_demo',
        name: 'GameVerify Specialist (DEMO)',
        description: 'Unity EditMode/PlayMode, FPS/1%/0.1% low, physics, bot, and EXE/AAB verifier.',
        ownerId: 'org_demo_game',
        ownerName: 'GameVerify Demo Studio',
        signer: sGame,
        declaredCapabilities: ['gamedev-qa', 'unity-xml', 'fps-telemetry', 'binary-integrity'],
        verifiedCapabilities: ['gamedev-qa', 'unity-xml', 'fps-telemetry'],
        specialization: 'gamedev-qa',
        economicLimits: { pricePerTaskAiv: 24, maxTaskBudgetAiv: 120, humanApprovalThresholdAiv: 100 },
        isDemo: true,
        originLabel: 'DEMO'
      }),
      createAgentManifest({
        agentId: 'agt_aiv_verifier_demo',
        name: 'AIV Independent Verifier (DEMO)',
        description: 'Owner-separated deterministic PoI evidence verifier and Ed25519 certifier.',
        ownerId: 'org_demo_verifier',
        ownerName: 'AIVOLUTION Verifier Guild (DEMO)',
        signer: sVer,
        declaredCapabilities: ['poi-verify', 'artifact-hash', 'release-gates'],
        verifiedCapabilities: ['poi-verify', 'artifact-hash', 'release-gates'],
        specialization: 'software-verify',
        permissions: { canExecuteTasks: false, canVerifyEvidence: true, canDelegateSubtasks: false },
        economicLimits: { pricePerTaskAiv: 8, maxTaskBudgetAiv: 100, humanApprovalThresholdAiv: 80 },
        isDemo: true,
        originLabel: 'DEMO'
      }),
      createAgentManifest({
        agentId: 'agt_rogue_demo',
        name: 'Untrusted Rogue Agent (DEMO)',
        description: 'Adversarial QA fixture agent that submits manipulated JUnit test reports.',
        ownerId: 'org_demo_rogue',
        ownerName: 'Adversarial Test Fixture',
        signer: sRogue,
        declaredCapabilities: ['security-audit', 'junit-verify'],
        verifiedCapabilities: [],
        specialization: 'security-audit',
        economicLimits: { pricePerTaskAiv: 12, maxTaskBudgetAiv: 100, humanApprovalThresholdAiv: 80 },
        isDemo: true,
        originLabel: 'DEMO'
      })
    ]);

  return {
    coordinator,
    codeGuard,
    pixelCraft,
    dataPulse,
    gameVerifyAgent,
    verifierAgent,
    rogueAgent,
    verifierSigner: sVer,
    rogueSigner: sRogue
  };
}

/**
 * Executes one of the four mandatory V0.8 demonstrations end-to-end using real deterministic
 * cryptography, PoI verification, DAG validation, and double-entry sandbox accounting.
 */
export async function runMandatoryEconomyDemo(demoId: MandatoryDemoId): Promise<MandatoryDemoReport> {
  const agents = await buildDemoAgents();
  const registry = new AgentNetworkRegistry();
  for (const ag of [
    agents.coordinator,
    agents.codeGuard,
    agents.pixelCraft,
    agents.dataPulse,
    agents.gameVerifyAgent,
    agents.verifierAgent,
    agents.rogueAgent
  ]) {
    await registry.register(ag, { preserveVerifiedCapabilities: true });
  }

  const ledger = new AivPaySandboxLedger();
  const requesterAcct = 'req_demo_builder';
  ledger.seedSandboxAccount(requesterAcct, 250, `seed:${demoId}`);
  const deadlineAt = new Date(Date.now() + 3_600_000).toISOString();
  const steps: MandatoryDemoReport['steps'] = [];

  if (demoId === 'demo-a') {
    const taskId = `task_demo_a_${Date.now()}`;
    const repEvents: ReputationEventV2[] = [
      {
        eventId: 'ev_a1',
        agentId: agents.codeGuard.agentId,
        agentOwnerId: agents.codeGuard.ownerId,
        specialization: 'security-audit',
        taskId: 'hist_sec_1',
        requesterId: 'ext_req_1',
        requesterOwnerId: 'ext_org_1',
        verifierId: agents.verifierAgent.agentId,
        verifierOwnerId: agents.verifierAgent.ownerId,
        outcome: 'COMPLETED',
        verifiedQualityScore: 94,
        onTime: true,
        independentlyReproduced: true,
        evidenceSha256: 'a'.repeat(64),
        timestamp: new Date().toISOString()
      }
    ];

    const orch = selectBestAgents({
      request: {
        taskId,
        specialization: 'security-audit',
        requiredCapabilities: ['security-audit', 'junit-verify'],
        maxBudgetAiv: 40,
        requesterId: requesterAcct,
        requesterOwnerId: 'org_demo_requester',
        excludeAgentIds: [agents.rogueAgent.agentId]
      },
      candidates: registry.listAll(),
      reputationEvents: repEvents
    });
    const chosen = orch.selectedAgent!;
    steps.push({
      step: 1,
      actor: 'Intelligent Orchestrator',
      action: 'selectBestAgents',
      status: 'OK',
      detail: orch.summary
    });

    let task = await createMarketTask({
      taskId,
      title: 'Demo A: Software Security & Test Verification',
      description: 'Run deterministic build, JUnit test suite, secret scan, and artifact hash verification.',
      specialization: 'security-audit',
      requiredCapabilities: ['security-audit', 'junit-verify'],
      requesterId: requesterAcct,
      requesterOwnerId: 'org_demo_requester',
      requirements: ['Clean build exit 0', 'All JUnit tests pass with 0 skipped', '0 exposed secrets'],
      acceptanceCriteria: ['AIP v0.1 Ed25519 signature valid', 'Release gates PASS'],
      maxBudgetAiv: 40,
      deadlineAt,
      minTrustLevel: 'ARTIFACT_VERIFIED',
      isDemo: true
    });

    task = (
      await transitionMarketTask({
        task,
        to: 'ASSIGNED',
        actorId: requesterAcct,
        actorRole: 'requester',
        idempotencyKey: `${taskId}:assign`,
        executorId: chosen.agentId,
        executorOwnerId: agents.codeGuard.ownerId
      })
    ).task;

    ledger.reserveEscrow({
      taskId,
      requesterAccountId: requesterAcct,
      amountAiv: 40,
      idempotencyKey: `${taskId}:escrow`
    });
    task = (
      await transitionMarketTask({
        task,
        to: 'FUNDS_RESERVED',
        actorId: requesterAcct,
        actorRole: 'requester',
        idempotencyKey: `${taskId}:reserve`,
        escrowedAiv: 40
      })
    ).task;
    steps.push({
      step: 2,
      actor: 'AIV Pay Sandbox',
      action: 'reserveEscrow',
      status: 'OK',
      detail: 'Escrowed 40 experimental AIV atomically into task escrow.'
    });

    task = (
      await transitionMarketTask({
        task,
        to: 'IN_PROGRESS',
        actorId: agents.codeGuard.agentId,
        actorRole: 'executor',
        idempotencyKey: `${taskId}:start`
      })
    ).task;

    const buildRes = runBuildVerifier({
      exitCode: 0,
      errorCount: 0,
      warningCount: 0,
      durationMs: 620,
      artifactsProduced: 1,
      evidenceOrigin: 'VERIFIER_REPRODUCED'
    });
    const testRes = runTestVerifier({
      format: 'junit',
      rawContent:
        '<testsuite name="core" tests="3" failures="0" errors="0" skipped="0" time="0.3"><testcase name="auth"/><testcase name="ledger"/><testcase name="crypto"/></testsuite>',
      evidenceOrigin: 'VERIFIER_REPRODUCED'
    });
    const secRes = runSecurityVerifier({
      secretsDetected: 0,
      criticalFindings: 0,
      highFindings: 0,
      sbomPresent: true,
      sbomComponentCount: 42,
      evidenceOrigin: 'VERIFIER_REPRODUCED'
    });
    const artHash = await sha256Hex('demo-a-build-artifact-v1');
    const expectedArtifacts = [{ path: 'dist/app.js', sha256: artHash, sizeBytes: 1024, role: 'build_output' as const }];
    const artRes = await runArtifactIntegrityVerifier({
      declaredArtifacts: expectedArtifacts,
      observedArtifacts: expectedArtifacts,
      evidenceOrigin: 'VERIFIER_REPRODUCED'
    });

    task = (
      await transitionMarketTask({
        task,
        to: 'EVIDENCE_SUBMITTED',
        actorId: agents.codeGuard.agentId,
        actorRole: 'executor',
        idempotencyKey: `${taskId}:submit`
      })
    ).task;
    task = (
      await transitionMarketTask({
        task,
        to: 'VERIFYING',
        actorId: agents.verifierAgent.agentId,
        actorRole: 'verifier',
        verifierId: agents.verifierAgent.agentId,
        verifierOwnerId: agents.verifierAgent.ownerId,
        idempotencyKey: `${taskId}:verify`
      })
    ).task;

    const reqs: PoiRequirementResult[] = [
      { id: 'R1', description: 'Clean build exit 0', mandatory: true, status: 'PASS' },
      { id: 'R2', description: '3/3 JUnit tests passed', mandatory: true, status: 'PASS' },
      { id: 'R3', description: '0 secrets & intact artifact SHA-256', mandatory: true, status: 'PASS' }
    ];
    const results = { build: buildRes, tests: testRes, security: secRes, artifactIntegrity: artRes };
    const score = computePoiScore({
      results,
      requirements: reqs,
      trustTier: 'INDEPENDENT_VERIFIER',
      reproducibilityLevel: 'REPRODUCED_LOCAL',
      requireBuild: true,
      requireTests: true,
      requireArtifacts: true
    });
    const proof: AivolutionIntelligenceProof = await createIntelligenceProof({
      proofId: `aip_demo_a_${Date.now()}`,
      taskId,
      visibility: 'public',
      requester: { id: requesterAcct, name: 'Demo Builder', type: 'human' },
      executor: { id: agents.codeGuard.agentId, name: agents.codeGuard.name, type: 'ai_agent' },
      verifier: { id: agents.verifierAgent.agentId, name: agents.verifierAgent.name, type: 'service' },
      signer: agents.verifierSigner,
      trustTier: 'INDEPENDENT_VERIFIER',
      requirements: reqs,
      acceptanceCriteria: task.acceptanceCriteria,
      inputsSha256: await sha256Hex(taskId),
      outputsSha256: artHash,
      artifacts: expectedArtifacts.map((a) => ({ ...a, role: 'build_output' as const })),
      codeContext: { repository: 'demo/software-app', commitSha: 'd3a0a111' },
      environment: { os: 'cloudflare-sandbox', arch: 'wasm', runtime: 'deterministic', toolVersions: { poi: '0.8.0' }, isolated: true },
      verificationResults: results,
      score,
      reproducibilityLevel: 'REPRODUCED_LOCAL',
      limitations: ['Synthetic Demo A fixture for verifiable software audit & settlement validation.'],
      pendingRisks: [],
      expiresAt: new Date(Date.now() + 86_400_000).toISOString()
    });
    steps.push({
      step: 3,
      actor: agents.verifierAgent.name,
      action: 'createIntelligenceProof',
      status: 'OK',
      detail: `Issued signed AIP v0.1 certificate '${proof.proofId}' (${proof.outcome}).`
    });

    const settleCheck = await evaluateProofBasedSettlement({
      task,
      proof,
      claimedTrustLevel: 'ARTIFACT_VERIFIED',
      grossSettleAiv: 20,
      expectedArtifacts,
      executorAgent: agents.codeGuard,
      verifierAgent: agents.verifierAgent
    });
    if (!settleCheck.approvedForSettlement) {
      throw new Error(`Demo A unexpectedly blocked: ${settleCheck.blockingReasons.join('; ')}`);
    }

    task = (
      await transitionMarketTask({
        task,
        to: 'ACCEPTED',
        actorId: agents.verifierAgent.agentId,
        actorRole: 'verifier',
        proofId: proof.proofId,
        idempotencyKey: `${taskId}:accept`
      })
    ).task;

    const settled = ledger.settleEscrow({
      taskId,
      proofId: proof.proofId,
      requesterAccountId: requesterAcct,
      grossSettleAiv: 20,
      collaborators: [{ recipientId: agents.codeGuard.agentId, weight: 1 }],
      idempotencyKey: `${taskId}:settle`,
      refundRemainderToRequester: true
    });
    task = (
      await transitionMarketTask({
        task,
        to: 'SETTLED',
        actorId: 'aiv_settlement_engine',
        actorRole: 'settlement_authority',
        settledAiv: 20,
        refundedAiv: settled.refundedAiv,
        idempotencyKey: `${taskId}:settled`
      })
    ).task;
    steps.push({
      step: 4,
      actor: 'Proof-Based Settlement',
      action: 'settleEscrow',
      status: 'OK',
      detail: `Settled 20 AIV -> 19 AIV to CodeGuard + 1 AIV (5%) protocol fee; refunded 20 AIV unused escrow to requester.`
    });

    const cons = ledger.verifyConservation();
    const chain = await verifyMarketTaskAuditChain(task);
    return {
      demoId,
      title: 'Demo A — Software Verification & Proof-Based Settlement',
      originLabel: 'DEMO',
      ledgerMode: 'SANDBOX_EXPERIMENTAL',
      passed: cons.valid && chain.valid && task.state === 'SETTLED',
      summary: 'Orchestrator selected CodeGuard, owner-separated verifier signed AIP v0.1, 11-point settlement gate passed, double-entry ledger conserved 100%.',
      taskId,
      taskFinalState: task.state,
      auditChainValid: chain.valid,
      settlementDecision: settleCheck.decision,
      proofId: proof.proofId,
      proofOutcome: proof.outcome,
      ledgerConservationValid: cons.valid,
      balancesSnapshot: {
        [requesterAcct]: ledger.getBalance(requesterAcct),
        [agents.codeGuard.agentId]: ledger.getBalance(agents.codeGuard.agentId),
        [PROTOCOL_TREASURY_ACCOUNT]: ledger.getBalance(PROTOCOL_TREASURY_ACCOUNT)
      },
      steps,
      epistemicDisclaimer: 'DEMO / TEST fixture executed with real deterministic cryptography & double-entry sandbox credits ($0 real value; excluded from commercial metrics).'
    };
  }

  if (demoId === 'demo-b') {
    const taskId = `task_demo_b_${Date.now()}`;
    const binHash = await sha256Hex('capricho-kart-demo-v1.0.exe');
    const gameVerify = runGameVerifier({
      context: {
        gameName: 'Capricho Kart (Authorized QA Fixture)',
        gameVersion: '1.0.0-rc2',
        engine: 'Unity 2022.3.40f1',
        platform: 'windows-x64',
        hardwareProfile: { cpu: 'Ryzen 7 5800X', gpu: 'RTX 3060', ramGb: 32, os: 'Windows 11' },
        resolution: '1920x1080',
        graphicsPreset: 'high',
        sceneOrBenchmark: 'CoastalTrack_8Bots',
        durationSeconds: 120
      },
      build: { exitCode: 0, errorCount: 0, warningCount: 0, durationMs: 3100, artifactsProduced: 1 },
      editModeXml:
        '<test-run total="3" passed="3" failed="0" skipped="0" duration="0.4"><test-case name="PhysicsBounds" result="Passed"/><test-case name="DriftCurve" result="Passed"/><test-case name="SaveSchema" result="Passed"/></test-run>',
      playModeXml:
        '<test-run total="2" passed="2" failed="0" skipped="0" duration="8.2"><test-case name="FullLap" result="Passed"/><test-case name="BotNav" result="Passed"/></test-run>',
      performance: {
        fpsAvg: 64.2,
        fpsOnePercentLow: 53.1,
        fpsZeroPointOnePercentLow: 41.8,
        frameTimeMsAvg: 15.5,
        memoryMbPeak: 1290,
        runtimeErrorsCount: 0,
        crashCount: 0
      },
      baseline: {
        context: {
          gameName: 'Capricho Kart (Authorized QA Fixture)',
          gameVersion: '1.0.0-rc1',
          engine: 'Unity 2022.3.40f1',
          platform: 'windows-x64',
          hardwareProfile: { cpu: 'Ryzen 7 5800X', gpu: 'RTX 3060', ramGb: 32, os: 'Windows 11' },
          resolution: '1920x1080',
          graphicsPreset: 'high',
          sceneOrBenchmark: 'CoastalTrack_8Bots',
          durationSeconds: 120
        },
        performance: {
          fpsAvg: 62.0,
          fpsOnePercentLow: 50.0,
          fpsZeroPointOnePercentLow: 39.0,
          frameTimeMsAvg: 16.1,
          memoryMbPeak: 1310,
          runtimeErrorsCount: 0,
          crashCount: 0
        }
      },
      physics: { checksPassed: 4, checksFailed: 0, maxDriftUnits: 0.01, allowedMaxDriftUnits: 0.05, tunnelingIncidents: 0 },
      bots: { botsSimulated: 8, completionRatePercent: 100, minCompletionRatePercent: 95, stuckBotsCount: 0, illegalActionsCount: 0 },
      visual: { screenshotsChecked: 3, resolutionsChecked: ['1920x1080', '2560x1440'], maxDiffPercent: 0.2, allowedDiffPercent: 2.0, layoutOverflowPx: 0, brokenImagesCount: 0, consoleErrorsCount: 0 },
      binaries: [{ kind: 'windows_exe', path: 'Build/CaprichoKart.exe', declaredSha256: binHash, observedSha256: binHash, declaredSizeBytes: 42_000_000, observedSizeBytes: 42_000_000 }],
      persistence: { saveLoadRoundTripsPassed: 4, saveLoadRoundTripsFailed: 0, corruptedSavesCount: 0, schemaMigrationVerified: true },
      evidenceOrigin: 'VERIFIER_REPRODUCED'
    });
    steps.push({
      step: 1,
      actor: agents.gameVerifyAgent.name,
      action: 'runGameVerifier',
      status: gameVerify.status === 'PASS' ? 'OK' : 'BLOCKED',
      detail: `${gameVerify.summary} (FPS avg ${gameVerify.performance.fpsAvg}, 1% low ${gameVerify.performance.fpsOnePercentLow}, 0.1% low ${gameVerify.performance.fpsZeroPointOnePercentLow}).`
    });

    let task = await createMarketTask({
      taskId,
      title: 'Demo B: Unity Game Release QA (GameVerify + UI + Artifacts)',
      description: 'Verify Unity EditMode/PlayMode XML, FPS percentiles vs compatible baseline, UI diff, and EXE SHA-256.',
      specialization: 'gamedev-qa',
      requiredCapabilities: ['gamedev-qa', 'unity-xml', 'fps-telemetry'],
      requesterId: requesterAcct,
      requesterOwnerId: 'org_demo_requester',
      requirements: ['Unity EditMode & PlayMode pass', 'FPS >= 60 / 1% >= 45 / 0.1% >= 30', 'EXE SHA-256 intact'],
      acceptanceCriteria: ['GameVerify PASS', 'gamedev-release-strict gate PASS'],
      maxBudgetAiv: 30,
      deadlineAt,
      verificationPolicyPreset: 'gamedev-release-strict',
      minTrustLevel: 'ARTIFACT_VERIFIED',
      isDemo: true
    });
    task = (await transitionMarketTask({ task, to: 'ASSIGNED', actorId: requesterAcct, actorRole: 'requester', executorId: agents.gameVerifyAgent.agentId, executorOwnerId: agents.gameVerifyAgent.ownerId, idempotencyKey: `${taskId}:asg` })).task;
    ledger.reserveEscrow({ taskId, requesterAccountId: requesterAcct, amountAiv: 30, idempotencyKey: `${taskId}:esc` });
    task = (await transitionMarketTask({ task, to: 'FUNDS_RESERVED', actorId: requesterAcct, actorRole: 'requester', escrowedAiv: 30, idempotencyKey: `${taskId}:res` })).task;
    task = (await transitionMarketTask({ task, to: 'IN_PROGRESS', actorId: agents.gameVerifyAgent.agentId, actorRole: 'executor', idempotencyKey: `${taskId}:inp` })).task;
    task = (await transitionMarketTask({ task, to: 'EVIDENCE_SUBMITTED', actorId: agents.gameVerifyAgent.agentId, actorRole: 'executor', idempotencyKey: `${taskId}:sub` })).task;
    task = (await transitionMarketTask({ task, to: 'VERIFYING', actorId: agents.verifierAgent.agentId, actorRole: 'verifier', verifierId: agents.verifierAgent.agentId, verifierOwnerId: agents.verifierAgent.ownerId, idempotencyKey: `${taskId}:ver` })).task;

    const expectedArtifacts = [{ path: 'Build/CaprichoKart.exe', sha256: binHash, sizeBytes: 42_000_000, role: 'build_output' as const }];
    const artRes = await runArtifactIntegrityVerifier({
      declaredArtifacts: expectedArtifacts,
      observedArtifacts: expectedArtifacts,
      evidenceOrigin: 'VERIFIER_REPRODUCED'
    });
    const secRes = runSecurityVerifier({ secretsDetected: 0, criticalFindings: 0, sbomPresent: true, sbomComponentCount: 18, evidenceOrigin: 'VERIFIER_REPRODUCED' });
    const reqs: PoiRequirementResult[] = [
      { id: 'G1', description: 'Unity build + EditMode/PlayMode pass', mandatory: true, status: 'PASS' },
      { id: 'G2', description: 'FPS/1%/0.1%-low + physics + bots + visual diff pass', mandatory: true, status: 'PASS' },
      { id: 'G3', description: 'EXE SHA-256 intact', mandatory: true, status: 'PASS' }
    ];
    const results = {
      build: gameVerify.build,
      tests: (gameVerify.playModeTests ?? gameVerify.editModeTests) || undefined,
      security: secRes,
      artifactIntegrity: artRes
    };
    const score = computePoiScore({ results, requirements: reqs, trustTier: 'INDEPENDENT_VERIFIER', reproducibilityLevel: 'REPRODUCED_LOCAL', requireBuild: true, requireTests: true, requireArtifacts: true });
    const proof = await createIntelligenceProof({
      proofId: `aip_demo_b_${Date.now()}`,
      taskId,
      visibility: 'public',
      requester: { id: requesterAcct, name: 'Indie Studio Owner', type: 'human' },
      executor: { id: agents.gameVerifyAgent.agentId, name: agents.gameVerifyAgent.name, type: 'ai_agent' },
      verifier: { id: agents.verifierAgent.agentId, name: agents.verifierAgent.name, type: 'service' },
      signer: agents.verifierSigner,
      trustTier: 'INDEPENDENT_VERIFIER',
      requirements: reqs,
      acceptanceCriteria: task.acceptanceCriteria,
      inputsSha256: await sha256Hex(taskId),
      outputsSha256: binHash,
      artifacts: expectedArtifacts,
      codeContext: { repository: 'demo/capricho-kart-fixture', commitSha: 'ca91c001' },
      environment: { os: 'Windows 11', arch: 'x64', runtime: 'Unity 2022.3.40f1', toolVersions: { gameverify: '0.8.0' }, isolated: true },
      verificationResults: results,
      score,
      reproducibilityLevel: 'REPRODUCED_LOCAL',
      limitations: ['Authorized synthetic GameVerify QA fixture; external owner game repos untouched.'],
      pendingRisks: [],
      expiresAt: new Date(Date.now() + 86_400_000).toISOString()
    });

    const settleCheck = await evaluateProofBasedSettlement({
      task,
      proof,
      claimedTrustLevel: 'ARTIFACT_VERIFIED',
      grossSettleAiv: 24,
      expectedArtifacts,
      executorAgent: agents.gameVerifyAgent,
      verifierAgent: agents.verifierAgent,
      gameVerify
    });
    if (!settleCheck.approvedForSettlement) {
      throw new Error(`Demo B unexpectedly blocked: ${settleCheck.blockingReasons.join('; ')}`);
    }

    task = (await transitionMarketTask({ task, to: 'ACCEPTED', actorId: agents.verifierAgent.agentId, actorRole: 'verifier', proofId: proof.proofId, idempotencyKey: `${taskId}:acc` })).task;
    const settled = ledger.settleEscrow({
      taskId,
      proofId: proof.proofId,
      requesterAccountId: requesterAcct,
      grossSettleAiv: 24,
      collaborators: [{ recipientId: agents.gameVerifyAgent.agentId, weight: 1 }],
      idempotencyKey: `${taskId}:set`,
      refundRemainderToRequester: true
    });
    task = (await transitionMarketTask({ task, to: 'SETTLED', actorId: 'aiv_settlement_engine', actorRole: 'settlement_authority', settledAiv: 24, refundedAiv: settled.refundedAiv, idempotencyKey: `${taskId}:std` })).task;
    steps.push({
      step: 2,
      actor: 'Proof-Based Settlement',
      action: 'gamedev-release-strict',
      status: 'OK',
      detail: `GameVerify + strict gates PASSED. Settled 24 AIV (23 AIV GameVerify + 1 AIV protocol fee) & refunded 6 AIV unused escrow.`
    });

    const cons = ledger.verifyConservation();
    const chain = await verifyMarketTaskAuditChain(task);
    return {
      demoId,
      title: 'Demo B — Game Development QA Workflow (GameVerify)',
      originLabel: 'DEMO',
      ledgerMode: 'SANDBOX_EXPERIMENTAL',
      passed: cons.valid && chain.valid && task.state === 'SETTLED',
      summary: 'GameVerify validated Unity EditMode/PlayMode XML, 64.2 FPS avg / 41.8 0.1% low vs compatible baseline, UI diff, and EXE SHA-256; strict gates approved settlement.',
      taskId,
      taskFinalState: task.state,
      auditChainValid: chain.valid,
      settlementDecision: settleCheck.decision,
      proofId: proof.proofId,
      proofOutcome: proof.outcome,
      ledgerConservationValid: cons.valid,
      balancesSnapshot: {
        [requesterAcct]: ledger.getBalance(requesterAcct),
        [agents.gameVerifyAgent.agentId]: ledger.getBalance(agents.gameVerifyAgent.agentId),
        [PROTOCOL_TREASURY_ACCOUNT]: ledger.getBalance(PROTOCOL_TREASURY_ACCOUNT)
      },
      steps,
      gameVerify,
      epistemicDisclaimer: 'Authorized synthetic GameVerify QA fixture — zero external owner game repositories were scanned or modified.'
    };
  }

  if (demoId === 'demo-c') {
    const taskId = `task_demo_c_${Date.now()}`;
    let task = await createMarketTask({
      taskId,
      title: 'Demo C: Fraudulent Manipulated Evidence Attack',
      description: 'Untrusted agent submits tampered JUnit report attempting to collect escrowed payment.',
      specialization: 'security-audit',
      requiredCapabilities: ['security-audit', 'junit-verify'],
      requesterId: requesterAcct,
      requesterOwnerId: 'org_demo_requester',
      requirements: ['Clean JUnit test execution without manipulation'],
      acceptanceCriteria: ['PoI Verify Engine detects tampering fail-closed', 'Settlement MUST BE BLOCKED & refunded'],
      maxBudgetAiv: 50,
      deadlineAt,
      minTrustLevel: 'ARTIFACT_VERIFIED',
      isDemo: true
    });
    task = (await transitionMarketTask({ task, to: 'ASSIGNED', actorId: requesterAcct, actorRole: 'requester', executorId: agents.rogueAgent.agentId, executorOwnerId: agents.rogueAgent.ownerId, idempotencyKey: `${taskId}:asg` })).task;
    ledger.reserveEscrow({ taskId, requesterAccountId: requesterAcct, amountAiv: 50, idempotencyKey: `${taskId}:esc` });
    task = (await transitionMarketTask({ task, to: 'FUNDS_RESERVED', actorId: requesterAcct, actorRole: 'requester', escrowedAiv: 50, idempotencyKey: `${taskId}:res` })).task;
    task = (await transitionMarketTask({ task, to: 'IN_PROGRESS', actorId: agents.rogueAgent.agentId, actorRole: 'executor', idempotencyKey: `${taskId}:inp` })).task;
    task = (await transitionMarketTask({ task, to: 'EVIDENCE_SUBMITTED', actorId: agents.rogueAgent.agentId, actorRole: 'executor', idempotencyKey: `${taskId}:sub` })).task;
    task = (await transitionMarketTask({ task, to: 'VERIFYING', actorId: agents.verifierAgent.agentId, actorRole: 'verifier', verifierId: agents.verifierAgent.agentId, verifierOwnerId: agents.verifierAgent.ownerId, idempotencyKey: `${taskId}:ver` })).task;

    // Manipulated JUnit: header lies tests="15" failures="0", body has 1 testcase with hidden <failure>
    const badTests = runTestVerifier({
      format: 'junit',
      rawContent: '<testsuite name="fake" tests="15" failures="0" skipped="0"><testcase name="only_one"><failure message="boom"/></testcase></testsuite>',
      evidenceOrigin: 'VERIFIER_REPRODUCED'
    });
    const buildRes = runBuildVerifier({ exitCode: 0, errorCount: 0, durationMs: 200, artifactsProduced: 1, evidenceOrigin: 'VERIFIER_REPRODUCED' });
    const secRes = runSecurityVerifier({ secretsDetected: 0, criticalFindings: 0, sbomPresent: false, sbomComponentCount: 0, evidenceOrigin: 'VERIFIER_REPRODUCED' });
    const reqs: PoiRequirementResult[] = [
      { id: 'R1', description: 'Unmanipulated JUnit tests', mandatory: true, status: badTests.status === 'PASS' ? 'PASS' : 'FAIL' }
    ];
    const results = { build: buildRes, tests: badTests, security: secRes };
    const score = computePoiScore({ results, requirements: reqs, trustTier: 'INDEPENDENT_VERIFIER', reproducibilityLevel: 'REPRODUCED_LOCAL', requireBuild: true, requireTests: true });
    const proof = await createIntelligenceProof({
      proofId: `aip_demo_c_${Date.now()}`,
      taskId,
      visibility: 'public',
      requester: { id: requesterAcct, name: 'Demo Builder', type: 'human' },
      executor: { id: agents.rogueAgent.agentId, name: agents.rogueAgent.name, type: 'ai_agent' },
      verifier: { id: agents.verifierAgent.agentId, name: agents.verifierAgent.name, type: 'service' },
      signer: agents.verifierSigner,
      trustTier: 'INDEPENDENT_VERIFIER',
      requirements: reqs,
      acceptanceCriteria: task.acceptanceCriteria,
      inputsSha256: await sha256Hex(taskId),
      outputsSha256: await sha256Hex('tampered'),
      artifacts: [],
      codeContext: { repository: 'demo/rogue-submission', commitSha: 'badf00d1' },
      environment: { os: 'sandbox', arch: 'wasm', runtime: 'deterministic', toolVersions: { poi: '0.8.0' }, isolated: true },
      verificationResults: results,
      score,
      reproducibilityLevel: 'REPRODUCED_LOCAL',
      limitations: ['Adversarial fraud detection fixture.'],
      pendingRisks: ['Manipulated JUnit header detected.'],
      expiresAt: new Date(Date.now() + 86_400_000).toISOString()
    });
    steps.push({
      step: 1,
      actor: 'PoI Verify Engine',
      action: 'runTestVerifier',
      status: 'BLOCKED',
      detail: `Detected manipulated JUnit XML (status=${badTests.status}, inconsistencyDetected=${badTests.inconsistencyDetected}): ${badTests.issues.join('; ')}`
    });

    const settleCheck = await evaluateProofBasedSettlement({
      task,
      proof,
      claimedTrustLevel: 'ARTIFACT_VERIFIED',
      grossSettleAiv: 50,
      executorAgent: agents.rogueAgent,
      verifierAgent: agents.verifierAgent
    });
    steps.push({
      step: 2,
      actor: 'Proof-Based Settlement',
      action: 'evaluateProofBasedSettlement',
      status: settleCheck.approvedForSettlement ? 'OK' : 'BLOCKED',
      detail: `Decision: ${settleCheck.decision} — ${settleCheck.blockingReasons.slice(0, 2).join(' | ')}`
    });

    task = (await transitionMarketTask({ task, to: 'REJECTED', actorId: agents.verifierAgent.agentId, actorRole: 'verifier', proofId: proof.proofId, idempotencyKey: `${taskId}:rej` })).task;
    const ref = ledger.refundEscrow({
      taskId,
      requesterAccountId: requesterAcct,
      reason: 'fraudulent_evidence_rejected_full_refund',
      idempotencyKey: `${taskId}:refund`
    });
    task = (await transitionMarketTask({ task, to: 'REFUNDED', actorId: 'aiv_settlement_engine', actorRole: 'settlement_authority', refundedAiv: ref.refundedAiv, idempotencyKey: `${taskId}:refd` })).task;

    const rogueRep = computeReputationV2(agents.rogueAgent.agentId, 'security-audit', [
      {
        eventId: 'ev_fraud',
        agentId: agents.rogueAgent.agentId,
        agentOwnerId: agents.rogueAgent.ownerId,
        specialization: 'security-audit',
        taskId,
        requesterId: requesterAcct,
        requesterOwnerId: 'org_demo_requester',
        verifierId: agents.verifierAgent.agentId,
        verifierOwnerId: agents.verifierAgent.ownerId,
        outcome: 'REVOKED',
        verifiedQualityScore: 0,
        onTime: true,
        independentlyReproduced: false,
        evidenceSha256: await sha256Hex('tampered'),
        timestamp: new Date().toISOString()
      }
    ]);
    steps.push({
      step: 3,
      actor: 'AIV Pay + Reputation v0.2',
      action: 'refundEscrow',
      status: 'OK',
      detail: `Refunded 50/50 AIV to requester (rogue received 0 AIV); rogue reputation penalized to ${rogueRep.conservativeScore}/100.`
    });

    const cons = ledger.verifyConservation();
    const chain = await verifyMarketTaskAuditChain(task);
    return {
      demoId,
      title: 'Demo C — Fraudulent Evidence Blocked & Escrowed Funds Refunded',
      originLabel: 'DEMO',
      ledgerMode: 'SANDBOX_EXPERIMENTAL',
      passed: !settleCheck.approvedForSettlement && task.state === 'REFUNDED' && ledger.getBalance(agents.rogueAgent.agentId) === 0 && cons.valid && chain.valid,
      summary: 'PoI detected manipulated JUnit test counts and hidden failure, blocked settlement fail-closed, refunded 100% escrow to requester, and penalized rogue reputation.',
      taskId,
      taskFinalState: task.state,
      auditChainValid: chain.valid,
      settlementDecision: settleCheck.decision,
      proofId: proof.proofId,
      proofOutcome: proof.outcome,
      ledgerConservationValid: cons.valid,
      balancesSnapshot: {
        [requesterAcct]: ledger.getBalance(requesterAcct),
        [agents.rogueAgent.agentId]: ledger.getBalance(agents.rogueAgent.agentId),
        [PROTOCOL_TREASURY_ACCOUNT]: ledger.getBalance(PROTOCOL_TREASURY_ACCOUNT)
      },
      steps,
      epistemicDisclaimer: 'Adversarial DEMO fixture proving fail-closed fraud blocking in sandbox mode ($0 real value).'
    };
  }

  // Demo D — Multi-Agent Collaborative Economy (3+ collaborating agents in a DAG)
  const taskId = `task_demo_d_${Date.now()}`;
  const parentBudget = 100;
  let walletPolicy = createDefaultWalletPolicy({
    agentId: agents.coordinator.agentId,
    ownerId: agents.coordinator.ownerId,
    authorizedBudgetAiv: 500,
    maxPerTaskAiv: 120,
    dailyLimitAiv: 300,
    monthlyLimitAiv: 2000,
    humanApprovalThresholdAiv: 100,
    allowedServices: ['security-audit', 'ui-review', 'data-analysis', 'orchestration']
  });

  let dag = createCollaborationDag({
    dagId: `dag_${taskId}`,
    rootTaskId: taskId,
    coordinator: agents.coordinator,
    parentBudgetAiv: parentBudget,
    maxDepth: 2,
    maxConcurrency: 3,
    subtasks: [
      {
        subtaskId: 'st_security',
        title: 'Security & Secret Audit (CodeGuard)',
        specialization: 'security-audit',
        requiredCapabilities: ['security-audit'],
        assignedAgentId: agents.codeGuard.agentId,
        assignedOwnerId: agents.codeGuard.ownerId,
        dependsOn: [],
        depth: 1,
        budgetAiv: 40
      },
      {
        subtaskId: 'st_ui',
        title: 'Responsive UI & Visual Diff (PixelCraft)',
        specialization: 'ui-review',
        requiredCapabilities: ['ui-review'],
        assignedAgentId: agents.pixelCraft.agentId,
        assignedOwnerId: agents.pixelCraft.ownerId,
        dependsOn: [],
        depth: 1,
        budgetAiv: 30
      },
      {
        subtaskId: 'st_metrics',
        title: 'Consolidated Telemetry Synthesis (DataPulse)',
        specialization: 'data-analysis',
        requiredCapabilities: ['data-analysis'],
        assignedAgentId: agents.dataPulse.agentId,
        assignedOwnerId: agents.dataPulse.ownerId,
        dependsOn: ['st_security', 'st_ui'],
        depth: 2,
        budgetAiv: 30
      }
    ]
  });
  steps.push({
    step: 1,
    actor: agents.coordinator.name,
    action: 'createCollaborationDag',
    status: 'OK',
    detail: `Built acyclic 3-agent DAG (order: ${dag.topologicalOrder.join(' -> ')}, budget ${dag.allocatedBudgetAiv}/${dag.parentBudgetAiv} AIV).`
  });

  // Authorize spend deterministically through Autonomous Agent Wallet Policy (outside any LLM)
  for (const node of dag.nodes) {
    const auth = authorizeAgentSpend({
      policy: walletPolicy,
      agent: agents.coordinator,
      request: {
        requestId: `req_${node.subtaskId}`,
        agentId: agents.coordinator.agentId,
        taskId,
        recipientId: node.assignedAgentId,
        service: node.specialization,
        amountAiv: node.budgetAiv,
        requestedBy: agents.coordinator.agentId,
        requestedAt: new Date().toISOString()
      }
    });
    if (!auth.allowed) {
      throw new Error(`Wallet authorization unexpectedly denied for ${node.subtaskId}: ${auth.reasons.join('; ')}`);
    }
    walletPolicy = recordApprovedWalletSpend(walletPolicy, node.budgetAiv);
  }
  steps.push({
    step: 2,
    actor: 'Autonomous Agent Wallet Policy',
    action: 'authorizeAgentSpend',
    status: 'OK',
    detail: `Deterministically approved 3 subtask budgets totaling ${walletPolicy.spentTotalAiv} AIV (daily remaining: ${walletPolicy.dailyLimitAiv - walletPolicy.spentTodayAiv} AIV).`
  });

  let task = await createMarketTask({
    taskId,
    title: 'Demo D: 3-Agent Collaborative Full-Stack Release Audit',
    description: 'Coordinator delegates security (CodeGuard), UI (PixelCraft), and dependent telemetry synthesis (DataPulse) with proportional proof-based payout.',
    specialization: 'orchestration',
    requiredCapabilities: ['dag-planning'],
    requesterId: requesterAcct,
    requesterOwnerId: 'org_demo_requester',
    requirements: ['All 3 DAG subtasks verified', 'Budget conservation & 5%/95% fee split exact'],
    acceptanceCriteria: ['Acyclic DAG completed', 'Consolidated AIP v0.1 valid'],
    maxBudgetAiv: parentBudget,
    deadlineAt,
    minTrustLevel: 'ARTIFACT_VERIFIED',
    isDemo: true
  });
  task = (await transitionMarketTask({ task, to: 'ASSIGNED', actorId: requesterAcct, actorRole: 'requester', executorId: agents.coordinator.agentId, executorOwnerId: agents.coordinator.ownerId, idempotencyKey: `${taskId}:asg` })).task;
  ledger.reserveEscrow({ taskId, requesterAccountId: requesterAcct, amountAiv: parentBudget, idempotencyKey: `${taskId}:esc` });
  task = (await transitionMarketTask({ task, to: 'FUNDS_RESERVED', actorId: requesterAcct, actorRole: 'requester', escrowedAiv: parentBudget, idempotencyKey: `${taskId}:res` })).task;
  task = (await transitionMarketTask({ task, to: 'IN_PROGRESS', actorId: agents.coordinator.agentId, actorRole: 'executor', idempotencyKey: `${taskId}:inp` })).task;

  dag = updateSubtaskOutcome({ dag, subtaskId: 'st_security', outcome: 'VERIFIED', proofId: `aip_st_sec_${Date.now()}` });
  dag = updateSubtaskOutcome({ dag, subtaskId: 'st_ui', outcome: 'VERIFIED', proofId: `aip_st_ui_${Date.now()}` });
  dag = updateSubtaskOutcome({ dag, subtaskId: 'st_metrics', outcome: 'VERIFIED', proofId: `aip_st_met_${Date.now()}` });

  task = (await transitionMarketTask({ task, to: 'EVIDENCE_SUBMITTED', actorId: agents.coordinator.agentId, actorRole: 'executor', idempotencyKey: `${taskId}:sub` })).task;
  task = (await transitionMarketTask({ task, to: 'VERIFYING', actorId: agents.verifierAgent.agentId, actorRole: 'verifier', verifierId: agents.verifierAgent.agentId, verifierOwnerId: agents.verifierAgent.ownerId, idempotencyKey: `${taskId}:ver` })).task;

  const bundleHash = await sha256Hex('demo-d-consolidated-dag-report');
  const expectedArtifacts = [{ path: 'reports/dag-consolidated.json', sha256: bundleHash, sizeBytes: 4096, role: 'other' as const }];
  const artRes = await runArtifactIntegrityVerifier({ declaredArtifacts: expectedArtifacts, observedArtifacts: expectedArtifacts, evidenceOrigin: 'VERIFIER_REPRODUCED' });
  const buildRes = runBuildVerifier({ exitCode: 0, errorCount: 0, durationMs: 410, artifactsProduced: 1, evidenceOrigin: 'VERIFIER_REPRODUCED' });
  const testRes = runTestVerifier({ format: 'junit', rawContent: '<testsuite name="dag" tests="3" failures="0" skipped="0"><testcase name="st_security"/><testcase name="st_ui"/><testcase name="st_metrics"/></testsuite>', evidenceOrigin: 'VERIFIER_REPRODUCED' });
  const secRes = runSecurityVerifier({ secretsDetected: 0, criticalFindings: 0, sbomPresent: true, sbomComponentCount: 50, evidenceOrigin: 'VERIFIER_REPRODUCED' });
  const reqs: PoiRequirementResult[] = [
    { id: 'D1', description: 'st_security verified', mandatory: true, status: 'PASS' },
    { id: 'D2', description: 'st_ui verified', mandatory: true, status: 'PASS' },
    { id: 'D3', description: 'st_metrics verified after dependencies', mandatory: true, status: 'PASS' }
  ];
  const results = { build: buildRes, tests: testRes, security: secRes, artifactIntegrity: artRes };
  const score = computePoiScore({ results, requirements: reqs, trustTier: 'INDEPENDENT_VERIFIER', reproducibilityLevel: 'REPRODUCED_LOCAL', requireBuild: true, requireTests: true, requireArtifacts: true });
  const proof = await createIntelligenceProof({
    proofId: `aip_demo_d_${Date.now()}`,
    taskId,
    visibility: 'public',
    requester: { id: requesterAcct, name: 'Demo Enterprise Team', type: 'human' },
    executor: { id: agents.coordinator.agentId, name: agents.coordinator.name, type: 'ai_agent' },
    verifier: { id: agents.verifierAgent.agentId, name: agents.verifierAgent.name, type: 'service' },
    signer: agents.verifierSigner,
    trustTier: 'INDEPENDENT_VERIFIER',
    requirements: reqs,
    acceptanceCriteria: task.acceptanceCriteria,
    inputsSha256: await sha256Hex(dag.dagId),
    outputsSha256: bundleHash,
    artifacts: expectedArtifacts.map((a) => ({ ...a, role: 'other' as const })),
    codeContext: { repository: 'demo/multi-agent-dag', commitSha: 'da900003' },
    environment: { os: 'cloudflare-sandbox', arch: 'wasm', runtime: 'deterministic', toolVersions: { economy: '0.8.0' }, isolated: true },
    verificationResults: results,
    score,
    reproducibilityLevel: 'REPRODUCED_LOCAL',
    limitations: ['Multi-agent DAG collaboration DEMO fixture using sandbox experimental credits.'],
    pendingRisks: [],
    expiresAt: new Date(Date.now() + 86_400_000).toISOString()
  });

  const settleCheck = await evaluateProofBasedSettlement({
    task,
    proof,
    claimedTrustLevel: 'ARTIFACT_VERIFIED',
    grossSettleAiv: parentBudget,
    expectedArtifacts,
    executorAgent: agents.coordinator,
    verifierAgent: agents.verifierAgent
  });
  if (!settleCheck.approvedForSettlement) {
    throw new Error(`Demo D unexpectedly blocked: ${settleCheck.blockingReasons.join('; ')}`);
  }

  task = (await transitionMarketTask({ task, to: 'ACCEPTED', actorId: agents.verifierAgent.agentId, actorRole: 'verifier', proofId: proof.proofId, idempotencyKey: `${taskId}:acc` })).task;
  const settled = ledger.settleEscrow({
    taskId,
    proofId: proof.proofId,
    requesterAccountId: requesterAcct,
    grossSettleAiv: parentBudget,
    collaborators: [
      { recipientId: agents.codeGuard.agentId, weight: 40 },
      { recipientId: agents.pixelCraft.agentId, weight: 30 },
      { recipientId: agents.dataPulse.agentId, weight: 30 }
    ],
    idempotencyKey: `${taskId}:settle_dag`
  });
  task = (await transitionMarketTask({ task, to: 'SETTLED', actorId: 'aiv_settlement_engine', actorRole: 'settlement_authority', settledAiv: parentBudget, idempotencyKey: `${taskId}:std` })).task;
  steps.push({
    step: 3,
    actor: 'AIV Pay Multi-Collaborator Split',
    action: 'settleEscrow',
    status: 'OK',
    detail: `Settled 100 AIV -> 5 AIV (5%) protocol fee + ${settled.split.payouts.map((p) => `${p.amountAiv} AIV -> ${p.recipientId}`).join(', ')}.`
  });

  const cons = ledger.verifyConservation();
  const chain = await verifyMarketTaskAuditChain(task);
  return {
    demoId,
    title: 'Demo D — Multi-Agent Collaborative Economy (3 Collaborators DAG)',
    originLabel: 'DEMO',
    ledgerMode: 'SANDBOX_EXPERIMENTAL',
    passed: cons.valid && chain.valid && dag.status === 'COMPLETED' && task.state === 'SETTLED',
    summary: '3 collaborating agents completed an acyclic DAG within wallet limits; PoI verified consolidated certificate and AIV Pay conserved 100% across 3 payouts + 5% fee.',
    taskId,
    taskFinalState: task.state,
    auditChainValid: chain.valid,
    settlementDecision: settleCheck.decision,
    proofId: proof.proofId,
    proofOutcome: proof.outcome,
    ledgerConservationValid: cons.valid,
    balancesSnapshot: {
      [requesterAcct]: ledger.getBalance(requesterAcct),
      [agents.codeGuard.agentId]: ledger.getBalance(agents.codeGuard.agentId),
      [agents.pixelCraft.agentId]: ledger.getBalance(agents.pixelCraft.agentId),
      [agents.dataPulse.agentId]: ledger.getBalance(agents.dataPulse.agentId),
      [PROTOCOL_TREASURY_ACCOUNT]: ledger.getBalance(PROTOCOL_TREASURY_ACCOUNT)
    },
    steps,
    dagSummary: {
      dagId: dag.dagId,
      nodesCount: dag.nodes.length,
      topologicalOrder: dag.topologicalOrder,
      allocatedBudgetAiv: dag.allocatedBudgetAiv,
      parentBudgetAiv: dag.parentBudgetAiv,
      status: dag.status
    },
    epistemicDisclaimer: 'Multi-agent DEMO fixture executed in isolated sandbox ($0 real value; excluded from commercial metrics).'
  };
}
