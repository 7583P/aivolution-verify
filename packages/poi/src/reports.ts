import { GameVerifyResult } from './gameVerify.js';
import { ReleaseGatePolicyEvaluation } from './releaseGates.js';
import { TRUST_LEVEL_SPECS, VerificationTrustLevel, isValidTrustLevel } from './trustModel.js';
import { AivolutionIntelligenceProof } from './types.js';

export interface TechnicalVerificationReportInput {
  projectName: string;
  releaseVersion: string;
  trustLevel: VerificationTrustLevel;
  proof: AivolutionIntelligenceProof;
  revoked: boolean;
  revocationReason?: string | null;
  gateEvaluation?: ReleaseGatePolicyEvaluation | null;
  gameVerify?: GameVerifyResult | null;
  generatedAt?: string;
}

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function sanitizeMdInline(raw: unknown): string {
  return String(raw ?? '')
    .replace(/[\r\n]+/g, ' ')
    .replace(/([|`<>[\]])/g, '\\$1');
}

export function buildStructuredReportJson(input: TechnicalVerificationReportInput) {
  const safeLevel: VerificationTrustLevel = isValidTrustLevel(input.trustLevel)
    ? input.trustLevel
    : 'SELF_REPORTED';
  const trustDesc = TRUST_LEVEL_SPECS[safeLevel];
  return {
    reportSchema: 'aivolution.verify-report/v0.7',
    generatedAt: input.generatedAt ?? new Date().toISOString(),
    project: {
      name: input.projectName,
      version: input.releaseVersion,
      repository: input.proof.codeContext.repository ?? null,
      commitSha: input.proof.codeContext.commitSha ?? null,
      branch: input.proof.codeContext.branch ?? null,
      buildId: input.proof.codeContext.buildId ?? null
    },
    trustLevel: {
      level: safeLevel,
      label: trustDesc.label,
      independent: trustDesc.independent,
      whatItProves: trustDesc.whatItProves,
      limitations: trustDesc.limitations
    },
    outcome: input.revoked ? 'REVOKED' : input.proof.outcome,
    revocation: {
      revoked: input.revoked,
      reason: input.revocationReason ?? input.proof.revocation.reason ?? null
    },
    releaseGates: input.gateEvaluation ?? input.proof.score.releaseGates,
    requirements: input.proof.requirements,
    verificationCoverage: input.proof.verificationCoverage,
    verificationResults: input.proof.verificationResults,
    gameVerify: input.gameVerify ?? null,
    artifacts: input.proof.artifacts,
    limitations: input.proof.limitations,
    pendingRisks: input.proof.pendingRisks,
    certificate: {
      proofId: input.proof.proofId,
      protocolVersion: input.proof.protocolVersion,
      payloadSha256: input.proof.payloadSha256,
      verifierId: input.proof.verifier.id,
      verifierKeyId: input.proof.verifier.keyId,
      signatureAlgorithm: input.proof.signature.algorithm,
      issuedAt: input.proof.issuedAt,
      expiresAt: input.proof.expiresAt,
      blockchainAnchor: input.proof.blockchainAnchor
    },
    epistemicNotice: input.proof.epistemicNotice
  };
}

export function exportVerificationReportMarkdown(input: TechnicalVerificationReportInput): string {
  const data = buildStructuredReportJson(input);
  const p = input.proof;
  const lines: string[] = [
    `# AIVOLUTION Verify — Technical Verification Report`,
    '',
    `> **Project**: \`${sanitizeMdInline(input.projectName)}\` · **Version**: \`${sanitizeMdInline(input.releaseVersion)}\` · **Status**: **\`${sanitizeMdInline(data.outcome)}\`**  `,
    `> **Trust Level**: \`${sanitizeMdInline(data.trustLevel.label)}\` · **Revocation**: \`${input.revoked ? 'REVOKED' : 'ACTIVE'}\`  `,
    `> **Commit**: \`${sanitizeMdInline(p.codeContext.commitSha ?? 'N/A')}\` · **Certificate ID**: \`${sanitizeMdInline(p.proofId)}\`  `,
    `> **Generated**: ${sanitizeMdInline(data.generatedAt)}`,
    '',
    `## 1. Epistemic Scope & Trust Model`,
    `- **What this level proves**: ${sanitizeMdInline(data.trustLevel.whatItProves)}`,
    `- **Known trust limitations**: ${sanitizeMdInline(data.trustLevel.limitations)}`,
    `- **Notice**: ${sanitizeMdInline(p.epistemicNotice)}`,
    '',
    `## 2. Requirements Evaluated (${p.verificationCoverage.verifiedCount}/${p.verificationCoverage.totalRequirements} Passed)`,
    '| ID | Requirement | Mandatory | Status | Justification |',
    '| :--- | :--- | :---: | :---: | :--- |',
    ...p.requirements.map(
      (r) =>
        `| \`${sanitizeMdInline(r.id)}\` | ${sanitizeMdInline(r.description)} | ${r.mandatory ? 'Yes' : 'No'} | **${sanitizeMdInline(r.status)}** | ${sanitizeMdInline(r.justification ?? '—')} |`
    ),
    '',
    `## 3. Release Gates (Non-Compensatory)`,
    '| Gate | Mandatory | Status | Reason |',
    '| :--- | :---: | :---: | :--- |',
    ...(input.gateEvaluation
      ? input.gateEvaluation.rules.map(
          (g) => `| \`${sanitizeMdInline(g.ruleId)}\` | ${g.mandatory ? 'Yes' : 'No'} | **${sanitizeMdInline(g.status)}** | ${sanitizeMdInline(g.reason)} |`
        )
      : p.score.releaseGates.map(
          (g) => `| \`${sanitizeMdInline(g.gateId)}\` | ${g.mandatory ? 'Yes' : 'No'} | **${sanitizeMdInline(g.status)}** | ${sanitizeMdInline(g.reason)} |`
        )),
    ''
  ];

  if (input.gameVerify) {
    const gv = input.gameVerify;
    lines.push(
      `## 4. AIVOLUTION GameVerify Telemetry`,
      `- **Game / Engine / Platform**: ${gv.context.gameName} v${gv.context.gameVersion} · ${gv.context.engine} · ${gv.context.platform}`,
      `- **Hardware / Resolution / Preset**: GPU=${gv.context.hardwareProfile.gpu}, CPU=${gv.context.hardwareProfile.cpu}, ${gv.context.resolution}, ${gv.context.graphicsPreset} (${gv.context.durationSeconds}s)`,
      `- **FPS**: Avg \`${gv.performance.fpsAvg}\` · 1% Low \`${gv.performance.fpsOnePercentLow}\` · 0.1% Low \`${gv.performance.fpsZeroPointOnePercentLow}\` · Stability \`${gv.performance.stabilityIndex}/100\``,
      `- **Frame Time / Peak Memory / Runtime Errors**: \`${gv.performance.frameTimeMsAvg}ms\` · \`${gv.performance.memoryMbPeak}MB\` · \`${gv.performance.runtimeErrorsCount}\` errors · \`${gv.performance.crashCount}\` crashes`,
      `- **Physics / Bots / Persistence / Binaries**: Physics=\`${gv.physicsStatus}\`, Bots=\`${gv.botsStatus}\`, Persistence=\`${gv.persistenceStatus}\`, EXE/AAB=\`${gv.binariesStatus}\``,
      `- **Baseline Compatible**: \`${gv.baselineComparison.environmentCompatible}\``,
      ''
    );
  }

  lines.push(
    `## Artifacts Verified (${p.artifacts.length})`,
    '| Path | Role | Size (bytes) | SHA-256 |',
    '| :--- | :--- | ---: | :--- |',
    ...p.artifacts.map((a) => `| \`${sanitizeMdInline(a.path)}\` | ${sanitizeMdInline(a.role)} | ${sanitizeMdInline(a.sizeBytes)} | \`${sanitizeMdInline(a.sha256)}\` |`),
    '',
    `## Limitations & Pending Risks`,
    ...p.limitations.map((l) => `- **Limitation**: ${sanitizeMdInline(l)}`),
    ...(p.pendingRisks.length > 0 ? p.pendingRisks.map((r) => `- **Pending Risk**: ${sanitizeMdInline(r)}`) : ['- No additional pending risks declared.']),
    '',
    `## Cryptographic Certificate Metadata`,
    `- **Proof ID**: \`${p.proofId}\``,
    `- **Payload SHA-256**: \`${p.payloadSha256}\``,
    `- **Verifier**: \`${p.verifier.id}\` (Key ID: \`${p.verifier.keyId}\`)`,
    `- **Algorithm / Domain**: \`${p.signature.algorithm}\` / \`${p.signature.domain}\``,
    `- **Revocation Status**: \`${input.revoked ? 'REVOKED' : 'ACTIVE'}\``
  );

  return lines.join('\n');
}

/**
 * Generates a self-contained, XSS-safe, print-to-PDF ready HTML technical report.
 */
export function exportVerificationReportHtml(input: TechnicalVerificationReportInput): string {
  const data = buildStructuredReportJson(input);
  const p = input.proof;
  const statusColor =
    data.outcome === 'VERIFIED' ? '#10b981' : data.outcome === 'PARTIALLY_VERIFIED' ? '#f59e0b' : '#ef4444';

  const gatesHtml = (input.gateEvaluation
    ? input.gateEvaluation.rules.map((g) => ({ id: g.ruleId, mandatory: g.mandatory, status: g.status, reason: g.reason }))
    : p.score.releaseGates.map((g) => ({ id: g.gateId, mandatory: g.mandatory, status: g.status, reason: g.reason }))
  )
    .map(
      (g) =>
        `<tr><td><code>${escapeHtml(g.id)}</code></td><td>${g.mandatory ? 'Yes' : 'No'}</td><td><strong>${escapeHtml(g.status)}</strong></td><td>${escapeHtml(g.reason)}</td></tr>`
    )
    .join('');

  const reqsHtml = p.requirements
    .map(
      (r) =>
        `<tr><td><code>${escapeHtml(r.id)}</code></td><td>${escapeHtml(r.description)}</td><td><strong>${escapeHtml(r.status)}</strong></td><td>${escapeHtml(r.justification ?? '—')}</td></tr>`
    )
    .join('');

  const artHtml = p.artifacts
    .map(
      (a) =>
        `<tr><td><code>${escapeHtml(String(a.path))}</code></td><td>${escapeHtml(String(a.role))}</td><td>${escapeHtml(String(a.sizeBytes))}</td><td><code>${escapeHtml(String(a.sha256))}</code></td></tr>`
    )
    .join('');

  const gameHtml = input.gameVerify
    ? `<section><h2>AIVOLUTION GameVerify Telemetry</h2>
       <p><strong>${escapeHtml(String(input.gameVerify.context.gameName))} v${escapeHtml(String(input.gameVerify.context.gameVersion))}</strong> · ${escapeHtml(String(input.gameVerify.context.engine))} · ${escapeHtml(String(input.gameVerify.context.platform))} · ${escapeHtml(String(input.gameVerify.context.resolution))} (${escapeHtml(String(input.gameVerify.context.graphicsPreset))}, GPU: ${escapeHtml(String(input.gameVerify.context.hardwareProfile.gpu))})</p>
       <div class="grid">
         <div class="card"><span>FPS Avg</span><strong>${escapeHtml(String(input.gameVerify.performance.fpsAvg))}</strong></div>
         <div class="card"><span>1% Low</span><strong>${escapeHtml(String(input.gameVerify.performance.fpsOnePercentLow))}</strong></div>
         <div class="card"><span>0.1% Low</span><strong>${escapeHtml(String(input.gameVerify.performance.fpsZeroPointOnePercentLow))}</strong></div>
         <div class="card"><span>Stability</span><strong>${escapeHtml(String(input.gameVerify.performance.stabilityIndex))}/100</strong></div>
       </div></section>`
    : '';

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>AIVOLUTION Verify Report — ${escapeHtml(input.projectName)} ${escapeHtml(input.releaseVersion)}</title>
<style>
  body { font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: #030712; color: #e2e8f0; margin: 0; padding: 32px; line-height: 1.5; }
  .wrap { max-width: 980px; margin: 0 auto; background: #0f172a; border: 1px solid #1e293b; border-radius: 16px; padding: 32px; }
  h1 { margin: 0 0 8px; font-size: 24px; color: #f8fafc; }
  h2 { margin: 24px 0 10px; font-size: 16px; color: #38bdf8; border-bottom: 1px solid #1e293b; padding-bottom: 6px; }
  .badge { display: inline-block; padding: 4px 10px; border-radius: 999px; font-weight: 700; font-size: 12px; background: ${statusColor}22; color: ${statusColor}; border: 1px solid ${statusColor}66; }
  .meta { font-size: 12px; color: #94a3b8; margin-bottom: 16px; }
  .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 12px 0; }
  .card { background: #020617; border: 1px solid #1e293b; border-radius: 10px; padding: 12px; }
  .card span { display: block; font-size: 11px; color: #94a3b8; }
  .card strong { font-size: 18px; color: #f8fafc; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; margin-top: 8px; }
  th, td { text-align: left; padding: 8px; border-bottom: 1px solid #1e293b; word-break: break-word; }
  th { color: #94a3b8; background: #020617; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; color: #67e8f9; }
  .notice { background: #1e1b4b55; border: 1px solid #6366f155; border-radius: 10px; padding: 12px; font-size: 12px; color: #cbd5e1; }
  @media print { body { background: #ffffff; color: #0f172a; padding: 0; } .wrap { background: #ffffff; border: none; } th { background: #f1f5f9; color: #0f172a; } code { color: #0369a1; } .card { background: #f8fafc; } .card strong { color: #0f172a; } }
</style>
</head>
<body>
<div class="wrap">
  <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;">
    <div>
      <h1>AIVOLUTION Verify — Technical Verification Report</h1>
      <div class="meta">${escapeHtml(input.projectName)} · Version <code>${escapeHtml(input.releaseVersion)}</code> · Commit <code>${escapeHtml(p.codeContext.commitSha ?? 'N/A')}</code></div>
    </div>
    <span class="badge">${escapeHtml(String(data.outcome))} · ${escapeHtml(data.trustLevel.label)}</span>
  </div>
  <div class="notice">
    <strong>Trust Scope:</strong> ${escapeHtml(data.trustLevel.whatItProves)}<br/>
    <strong>Limitations:</strong> ${escapeHtml(data.trustLevel.limitations)}<br/>
    <em>${escapeHtml(p.epistemicNotice)}</em>
  </div>
  <section><h2>Release Gates (Non-Compensatory)</h2>
    <table><thead><tr><th>Gate</th><th>Mandatory</th><th>Status</th><th>Reason</th></tr></thead><tbody>${gatesHtml}</tbody></table>
  </section>
  ${gameHtml}
  <section><h2>Requirements Evaluated</h2>
    <table><thead><tr><th>ID</th><th>Description</th><th>Status</th><th>Justification</th></tr></thead><tbody>${reqsHtml}</tbody></table>
  </section>
  <section><h2>Verified Artifacts (${p.artifacts.length})</h2>
    <table><thead><tr><th>Path</th><th>Role</th><th>Size</th><th>SHA-256</th></tr></thead><tbody>${artHtml}</tbody></table>
  </section>
  <section><h2>Signed Certificate &amp; Revocation</h2>
    <p class="meta">Proof ID: <code>${escapeHtml(p.proofId)}</code> · Verifier: <code>${escapeHtml(p.verifier.id)}</code> (<code>${escapeHtml(p.verifier.keyId)}</code>) · Payload SHA-256: <code>${escapeHtml(p.payloadSha256)}</code> · Revocation: <strong>${input.revoked ? 'REVOKED' : 'ACTIVE'}</strong></p>
  </section>
</div>
</body>
</html>`;
}

export interface ReleaseComparisonSummary {
  fromVersion: string;
  toVersion: string;
  outcomeChanged: boolean;
  fromOutcome: string;
  toOutcome: string;
  testsPassedDelta: number;
  artifactsAdded: string[];
  artifactsRemoved: string[];
  artifactsModified: string[];
  fpsDelta: number | null;
  regressionDetected: boolean;
  notes: string[];
}

export function compareReleaseProofs(
  baseRelease: { version: string; proof: AivolutionIntelligenceProof },
  targetRelease: { version: string; proof: AivolutionIntelligenceProof }
): ReleaseComparisonSummary {
  const bMap = new Map(baseRelease.proof.artifacts.map((a) => [a.path, a.sha256]));
  const tMap = new Map(targetRelease.proof.artifacts.map((a) => [a.path, a.sha256]));

  const artifactsAdded: string[] = [];
  const artifactsRemoved: string[] = [];
  const artifactsModified: string[] = [];

  for (const [p, sha] of tMap.entries()) {
    if (!bMap.has(p)) artifactsAdded.push(p);
    else if (bMap.get(p) !== sha) artifactsModified.push(p);
  }
  for (const p of bMap.keys()) {
    if (!tMap.has(p)) artifactsRemoved.push(p);
  }

  const bPassed = baseRelease.proof.verificationResults.tests?.passed ?? 0;
  const tPassed = targetRelease.proof.verificationResults.tests?.passed ?? 0;
  const testsPassedDelta = tPassed - bPassed;

  const bFps = baseRelease.proof.verificationResults.performance?.fpsAvg;
  const tFps = targetRelease.proof.verificationResults.performance?.fpsAvg;
  const fpsDelta = bFps !== undefined && tFps !== undefined ? Math.round((tFps - bFps) * 100) / 100 : null;

  const notes: string[] = [];
  let regressionDetected = false;
  if (baseRelease.proof.outcome === 'VERIFIED' && targetRelease.proof.outcome !== 'VERIFIED') {
    regressionDetected = true;
    notes.push(`Verification outcome regressed from ${baseRelease.proof.outcome} to ${targetRelease.proof.outcome}.`);
  }
  if (testsPassedDelta < 0) {
    notes.push(`Passed test count decreased by ${Math.abs(testsPassedDelta)}.`);
  }
  if (fpsDelta !== null && fpsDelta < -5) {
    regressionDetected = true;
    notes.push(`Average FPS dropped by ${Math.abs(fpsDelta)} FPS.`);
  }
  if (notes.length === 0) {
    notes.push('No regressions detected across compared release proofs.');
  }

  return {
    fromVersion: baseRelease.version,
    toVersion: targetRelease.version,
    outcomeChanged: baseRelease.proof.outcome !== targetRelease.proof.outcome,
    fromOutcome: baseRelease.proof.outcome,
    toOutcome: targetRelease.proof.outcome,
    testsPassedDelta,
    artifactsAdded,
    artifactsRemoved,
    artifactsModified,
    fpsDelta,
    regressionDetected,
    notes
  };
}
