#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { AivolutionIntelligenceProof } from '@aivolution-verify/poi';
import {
  exportWebVerifyHtml,
  exportWebVerifyMarkdown,
  runCloudPassiveWebVerify
} from '@aivolution-verify/webverify';
import { runLocalChromiumWebVerify } from '@aivolution-verify/webverify/local';
import {
  evaluateLocalReleaseGates,
  exportReportFromProofFile,
  generateProofFromLocalState,
  initVerifyConfig,
  recordArtifactEvidence,
  recordBuildEvidence,
  recordGameVerifyEvidence,
  recordPerformanceEvidence,
  recordSecurityEvidence,
  recordTestEvidence,
  submitProofToCloud,
  verifyProofFileOffline
} from './runner.js';
import {
  RunnerSecurityError,
  readSafeBoundedTextFile
} from './safeFs.js';

function parseArgs(argv: string[]): { positional: string[]; flags: Record<string, string | boolean> } {
  const positional: string[] = [];
  const flags: Record<string, string | boolean> = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg.startsWith('--')) {
      const key = arg.slice(2);
      const next = argv[i + 1];
      if (next && !next.startsWith('--')) {
        flags[key] = next;
        i++;
      } else {
        flags[key] = true;
      }
    } else {
      positional.push(arg);
    }
  }
  return { positional, flags };
}

function printOut(data: unknown, jsonMode: boolean, summaryLine?: string): void {
  if (jsonMode) {
    console.log(JSON.stringify(data, null, 2));
  } else {
    if (summaryLine) console.log(summaryLine);
    console.log(JSON.stringify(data, null, 2));
  }
}

async function main(): Promise<void> {
  const { positional, flags } = parseArgs(process.argv.slice(2));
  const group = positional[0];
  const cmd = positional[1];
  const jsonMode = Boolean(flags.json);
  const root = typeof flags.root === 'string' ? flags.root : process.cwd();

  if (!group || flags.help) {
    console.log(`AIVOLUTION Verify CLI v0.6.0 — Proof of Intelligence Local Runner
Usage:
  aiv webverify <url> [--mode <passive|chromium>] [--out <report.json>] [--md <report.md>] [--html <report.html>]
  aiv verify init [--name <project>]
  aiv verify build --exit-code <0|1> [--errors <n>] [--warnings <n>] [--log <file>] [--artifacts <f1,f2>]
  aiv verify tests --format <junit|trx|nunit|unity|vitest|playwright|tap|json> --input <file> [--source <f1,f2>]
  aiv verify security [--scan-dir <dir>] [--sbom <sbom.json>]
  aiv verify performance --input <metrics.json> [--baseline <baseline.json>] [--min-fps <n>]
  aiv verify game --input <game-telemetry.json> [--baseline <base.json>] [--editmode <xml>] [--playmode <xml>] [--binaries <f1,f2>]
  aiv verify gates [--policy <indie-software-default|gamedev-release-strict|enterprise-independent|file.json>]
  aiv verify artifact --files <f1,f2> [--manifest <manifest.json>]
  aiv report export --proof <proof.aip.json> --format <json|md|html|pdf> --out <file> [--project <name>] [--version <ver>]
  aiv proof generate [--task-id <id>] [--out <.aivolution/proof.aip.json>] [--dsse-out <.aivolution/proof.dsse.json>] [--ci] [--offline]
  aiv proof inspect <proof.aip.json>
  aiv proof verify <proof.aip.json> [--check-artifacts] [--trusted-key <spkiBase64>] [--revoked-ids <csv>]
  aiv proof submit <proof.aip.json> [--endpoint <https://...>]

Global flags: --root <dir> --json --offline --ci`);
    process.exit(0);
  }

  try {
    if (group === 'webverify') {
      const targetUrl = positional[1];
      if (!targetUrl) {
        throw new Error('Usage: aiv webverify <https://url> [--mode passive|chromium] [--out <file.json>] [--md <file.md>] [--html <file.html>]');
      }
      const mode = flags.mode === 'passive' ? 'passive' : 'chromium';
      const report =
        mode === 'passive'
          ? await runCloudPassiveWebVerify(targetUrl, { scope: 'full-passive' })
          : await runLocalChromiumWebVerify(targetUrl, { scope: 'local-browser-full' });

      if (typeof flags.out === 'string') {
        const outAbs = path.resolve(root, flags.out);
        fs.mkdirSync(path.dirname(outAbs), { recursive: true });
        fs.writeFileSync(outAbs, JSON.stringify(report, null, 2), 'utf8');
      }
      if (typeof flags.md === 'string') {
        const mdAbs = path.resolve(root, flags.md);
        fs.mkdirSync(path.dirname(mdAbs), { recursive: true });
        fs.writeFileSync(mdAbs, exportWebVerifyMarkdown(report), 'utf8');
      }
      if (typeof flags.html === 'string') {
        const htmlAbs = path.resolve(root, flags.html);
        fs.mkdirSync(path.dirname(htmlAbs), { recursive: true });
        fs.writeFileSync(htmlAbs, exportWebVerifyHtml(report), 'utf8');
      }

      printOut(
        {
          reportId: report.reportId,
          finalUrl: report.finalUrl,
          executionMode: report.environment.executionMode,
          overallStatus: report.summary.overallStatus,
          approvalScope: report.summary.approvalScope,
          releaseApproved: report.summary.releaseApproved,
          overallScore: report.summary.overallScore,
          notTestedCount: report.summary.notTestedCount,
          blockingReasons: report.summary.blockingReasons,
          reportSha256: report.integrity.reportSha256,
          trustLevel: report.integrity.trustLevel
        },
        jsonMode,
        `[aiv webverify] ${report.summary.overallStatus} (${report.summary.approvalScope}, score=${report.summary.overallScore ?? 'N/A'}/100, releaseApproved=${report.summary.releaseApproved})`
      );
      process.exit(report.summary.failCount > 0 || report.summary.blockedCount > 0 ? 1 : 0);
    }

    if (group === 'verify') {
      if (cmd === 'init') {
        const res = initVerifyConfig(root, typeof flags.name === 'string' ? flags.name : undefined);
        printOut(res, jsonMode, `[aiv verify init] Created ${res.configPath}`);
        process.exit(0);
      }
      if (cmd === 'build') {
        const exitCode = Number(flags['exit-code'] ?? 0);
        const artifacts =
          typeof flags.artifacts === 'string'
            ? flags.artifacts.split(',').map((s) => s.trim()).filter(Boolean)
            : [];
        const res = recordBuildEvidence(root, {
          exitCode,
          errorCount: flags.errors !== undefined ? Number(flags.errors) : undefined,
          warningCount: flags.warnings !== undefined ? Number(flags.warnings) : undefined,
          durationMs: flags.duration !== undefined ? Number(flags.duration) : 0,
          logFile: typeof flags.log === 'string' ? flags.log : undefined,
          artifactPaths: artifacts
        });
        printOut(res, jsonMode, `[aiv verify build] ${res.status}: ${res.summary}`);
        process.exit(res.status === 'FAIL' ? 1 : 0);
      }
      if (cmd === 'tests') {
        if (typeof flags.input !== 'string' || typeof flags.format !== 'string') {
          throw new Error('Required flags: --format <junit|trx|nunit|unity|vitest|playwright|tap|json> --input <file>');
        }
        const sourceFiles =
          typeof flags.source === 'string'
            ? flags.source.split(',').map((s) => s.trim()).filter(Boolean)
            : [];
        const res = recordTestEvidence(root, {
          format: flags.format as 'junit' | 'trx' | 'nunit' | 'unity' | 'vitest' | 'playwright' | 'tap' | 'json',
          inputFile: flags.input,
          sourceFiles
        });
        printOut(res, jsonMode, `[aiv verify tests] ${res.status}: ${res.summary}`);
        process.exit(res.status === 'FAIL' ? 1 : res.status === 'INSUFFICIENT_EVIDENCE' ? 2 : 0);
      }
      if (cmd === 'security') {
        const res = recordSecurityEvidence(root, {
          scanDir: typeof flags['scan-dir'] === 'string' ? flags['scan-dir'] : '.',
          sbomFile: typeof flags.sbom === 'string' ? flags.sbom : undefined
        });
        printOut(res, jsonMode, `[aiv verify security] ${res.status}: ${res.summary}`);
        process.exit(res.status === 'FAIL' ? 1 : 0);
      }
      if (cmd === 'performance') {
        if (typeof flags.input !== 'string') {
          throw new Error('Required flag: --input <metrics.json>');
        }
        const res = recordPerformanceEvidence(root, {
          inputFile: flags.input,
          baselineFile: typeof flags.baseline === 'string' ? flags.baseline : undefined,
          minFpsAvg: flags['min-fps'] !== undefined ? Number(flags['min-fps']) : undefined,
          maxLatencyP95Ms: flags['max-latency'] !== undefined ? Number(flags['max-latency']) : undefined
        });
        printOut(res, jsonMode, `[aiv verify performance] ${res.status}: ${res.summary}`);
        process.exit(res.status === 'FAIL' ? 1 : res.status === 'INSUFFICIENT_EVIDENCE' ? 2 : 0);
      }
      if (cmd === 'game') {
        if (typeof flags.input !== 'string') {
          throw new Error('Required flag: --input <game-telemetry.json>');
        }
        const binaries =
          typeof flags.binaries === 'string'
            ? flags.binaries.split(',').map((s) => s.trim()).filter(Boolean)
            : [];
        const res = recordGameVerifyEvidence(root, {
          inputFile: flags.input,
          baselineFile: typeof flags.baseline === 'string' ? flags.baseline : undefined,
          editModeXmlFile: typeof flags.editmode === 'string' ? flags.editmode : undefined,
          playModeXmlFile: typeof flags.playmode === 'string' ? flags.playmode : undefined,
          binaryPaths: binaries
        });
        printOut(res, jsonMode, `[aiv verify game] ${res.status}: ${res.summary}`);
        process.exit(res.status === 'PASS' ? 0 : res.status === 'PARTIAL' ? 2 : 1);
      }
      if (cmd === 'gates') {
        const policy = typeof flags.policy === 'string' ? flags.policy : 'indie-software-default';
        const res = evaluateLocalReleaseGates(root, policy);
        printOut(res, jsonMode, `[aiv verify gates] ${res.overallStatus} (approved=${res.releaseApproved})`);
        process.exit(res.releaseApproved ? 0 : 1);
      }
      if (cmd === 'artifact') {
        if (typeof flags.files !== 'string') {
          throw new Error('Required flag: --files <file1,file2>');
        }
        const files = flags.files.split(',').map((s) => s.trim()).filter(Boolean);
        const res = await recordArtifactEvidence(root, {
          files,
          expectedManifestFile: typeof flags.manifest === 'string' ? flags.manifest : undefined
        });
        printOut(res, jsonMode, `[aiv verify artifact] ${res.status}: ${res.summary}`);
        process.exit(res.status === 'FAIL' ? 1 : 0);
      }
    }

    if (group === 'report' && cmd === 'export') {
      if (typeof flags.proof !== 'string' || typeof flags.format !== 'string' || typeof flags.out !== 'string') {
        throw new Error('Required flags: --proof <proof.aip.json> --format <json|md|html|pdf> --out <file>');
      }
      const fmt = flags.format.toLowerCase();
      if (!['json', 'md', 'html', 'pdf'].includes(fmt)) {
        throw new Error('Unsupported format. Use json, md, html, or pdf.');
      }
      const res = await exportReportFromProofFile(root, {
        proofFile: flags.proof,
        format: fmt as 'json' | 'md' | 'html' | 'pdf',
        outFile: flags.out,
        projectName: typeof flags.project === 'string' ? flags.project : undefined,
        releaseVersion: typeof flags.version === 'string' ? flags.version : undefined
      });
      printOut(res, jsonMode, `[aiv report export] Wrote ${res.format.toUpperCase()} report (${res.bytes} bytes) -> ${res.outPath}`);
      process.exit(0);
    }

    if (group === 'proof') {
      if (cmd === 'generate') {
        const res = await generateProofFromLocalState(root, {
          taskId: typeof flags['task-id'] === 'string' ? flags['task-id'] : undefined,
          executorId: typeof flags.executor === 'string' ? flags.executor : undefined,
          verifierId: typeof flags.verifier === 'string' ? flags.verifier : undefined,
          ciMode: Boolean(flags.ci),
          visibility: flags.private ? 'private' : 'public',
          outFile: typeof flags.out === 'string' ? flags.out : undefined,
          dsseOutFile: typeof flags['dsse-out'] === 'string' ? flags['dsse-out'] : undefined
        });
        printOut(
          {
            proofId: res.proof.proofId,
            outcome: res.proof.outcome,
            trustTier: res.proof.trustTier,
            selfVerified: res.proof.selfVerified,
            payloadSha256: res.proof.payloadSha256,
            proofPath: res.proofPath,
            dssePath: res.dssePath
          },
          jsonMode,
          `[aiv proof generate] ${res.proof.proofId} (${res.proof.outcome} / ${res.proof.trustTier}) -> ${res.proofPath}`
        );
        process.exit(
          res.proof.outcome === 'REJECTED'
            ? 1
            : res.proof.outcome === 'INSUFFICIENT_EVIDENCE' || res.proof.outcome === 'NOT_VERIFIED'
              ? 2
              : 0
        );
      }
      if (cmd === 'inspect') {
        const target = positional[2] ?? '.aivolution/proof.aip.json';
        const proof = JSON.parse(
          readSafeBoundedTextFile(root, target, 512_000)
        ) as AivolutionIntelligenceProof;
        const summary = {
          proofId: proof.proofId,
          protocolVersion: proof.protocolVersion,
          outcome: proof.outcome,
          trustTier: proof.trustTier,
          selfVerified: proof.selfVerified,
          taskId: proof.taskId,
          verifier: { id: proof.verifier.id, keyId: proof.verifier.keyId },
          coverage: proof.verificationCoverage,
          releaseGates: proof.score.releaseGates,
          revocation: proof.revocation,
          issuedAt: proof.issuedAt,
          expiresAt: proof.expiresAt,
          limitations: proof.limitations,
          blockchainAnchor: proof.blockchainAnchor
        };
        printOut(summary, jsonMode, `[aiv proof inspect] ${proof.proofId} — ${proof.outcome}`);
        process.exit(0);
      }
      if (cmd === 'verify') {
        const target = positional[2] ?? '.aivolution/proof.aip.json';
        const revoked =
          typeof flags['revoked-ids'] === 'string'
            ? flags['revoked-ids'].split(',').map((s) => s.trim()).filter(Boolean)
            : [];
        const { proof, verification } = await verifyProofFileOffline(root, target, {
          checkArtifactsOnDisk: Boolean(flags['check-artifacts']),
          trustedKey: typeof flags['trusted-key'] === 'string' ? flags['trusted-key'] : undefined,
          revokedProofIds: revoked
        });
        printOut(
          { proofId: proof.proofId, outcome: proof.outcome, ...verification },
          jsonMode,
          `[aiv proof verify] ${proof.proofId}: ${verification.valid ? 'CRYPTOGRAPHICALLY VALID' : 'INVALID'}`
        );
        process.exit(verification.valid ? 0 : 1);
      }
      if (cmd === 'submit') {
        if (flags.offline) {
          throw new Error('Cannot run `aiv proof submit` while --offline is set.');
        }
        const target = positional[2] ?? '.aivolution/proof.aip.json';
        const endpoint = typeof flags.endpoint === 'string' ? flags.endpoint : undefined;
        const res = await submitProofToCloud(root, target, endpoint);
        printOut(res, jsonMode, `[aiv proof submit] HTTP ${res.status}`);
        process.exit(res.status >= 200 && res.status < 300 ? 0 : 1);
      }
    }

    throw new Error(`Unknown command: ${positional.join(' ')}`);
  } catch (err) {
    const code = err instanceof RunnerSecurityError ? 3 : 1;
    const msg = err instanceof Error ? err.message : String(err);
    if (jsonMode) {
      console.error(JSON.stringify({ error: msg, exitCode: code }));
    } else {
      console.error(`[aiv error] ${msg}`);
    }
    process.exit(code);
  }
}

void main();
