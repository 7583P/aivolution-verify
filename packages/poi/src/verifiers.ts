import { canonicalizeJson, sha256Hex } from './canonical.js';
import {
  ArtifactIntegrityResult,
  BuildVerificationResult,
  EvidenceOrigin,
  PerformanceVerificationResult,
  PoiArtifactRef,
  SecurityVerificationResult,
  TestVerificationResult,
  VisualRegressionResult
} from './types.js';

const MAX_REPORT_BYTES = 2 * 1024 * 1024; // 2 MB bounded parser limit (DoS guard)

function assertSafeReportSize(raw: string, label: string): void {
  if (raw.length > MAX_REPORT_BYTES) {
    throw new Error(`${label} exceeds maximum safe parser size of ${MAX_REPORT_BYTES} bytes.`);
  }
}

/**
 * Hard-blocks XML External Entity (XXE) & Billion Laughs entity expansion attacks.
 */
export function assertNoXxe(xml: string): void {
  assertSafeReportSize(xml, 'XML report');
  if (/<!\s*(DOCTYPE|ENTITY)\b/i.test(xml)) {
    throw new Error(
      'SECURITY_BLOCK: XML report contains forbidden <!DOCTYPE> or <!ENTITY> declaration (XXE/Billion-Laughs protection).'
    );
  }
}

function stripXmlCommentsAndCdata(xml: string): string {
  return xml.replace(/<!--[\s\S]*?-->/g, '').replace(/<!\[CDATA\[[\s\S]*?\]\]>/g, '');
}

function parseStrictNonNegInt(val: unknown): number | null {
  if (typeof val === 'number') {
    return Number.isInteger(val) && val >= 0 ? val : null;
  }
  if (typeof val === 'string' && /^\d+$/.test(val.trim())) {
    const n = Number(val.trim());
    return Number.isSafeInteger(n) && n >= 0 ? n : null;
  }
  return null;
}

function isFiniteNonNeg(val: unknown): val is number {
  return typeof val === 'number' && Number.isFinite(val) && val >= 0;
}

/* ============================================================================
 * 1. BUILD VERIFIER
 * ============================================================================ */
export interface BuildVerifierInput {
  exitCode: number;
  errorCount?: number;
  warningCount?: number;
  durationMs: number;
  compilerVersion?: string;
  artifactsProduced?: number;
  logSnippet?: string;
  evidenceOrigin?: EvidenceOrigin;
}

export function runBuildVerifier(input: BuildVerifierInput): BuildVerificationResult {
  const issues: string[] = [];
  const limitations = [
    'Build verifier checks exit code, compiler diagnostics, and output count; it does not prove runtime functional correctness.'
  ];
  const exitCode = Number.isInteger(input.exitCode) ? input.exitCode : 1;
  const log = input.logSnippet ?? '';
  const inferredErrors =
    input.errorCount !== undefined
      ? Number.isInteger(input.errorCount) && input.errorCount >= 0
        ? input.errorCount
        : 1
      : (log.match(/\b(error TS\d+|error CS\d+|Compilation failed|Build failed|FATAL ERROR)\b/gi)?.length ?? 0);
  const inferredWarnings =
    input.warningCount !== undefined
      ? Number.isInteger(input.warningCount) && input.warningCount >= 0
        ? input.warningCount
        : 0
      : (log.match(/\b(warning TS\d+|warning CS\d+|\bWARN\b)/gi)?.length ?? 0);

  if (exitCode !== 0) {
    issues.push(`Build process exited with non-zero code ${exitCode}.`);
  }
  if (inferredErrors > 0) {
    issues.push(`Build reported ${inferredErrors} compilation error(s).`);
  }
  if ((input.artifactsProduced ?? 0) === 0 && exitCode === 0) {
    issues.push('Build exited 0 but declared 0 produced artifacts.');
  }

  const passed = exitCode === 0 && inferredErrors === 0;
  return {
    status: passed ? (inferredWarnings > 0 ? 'WARN' : 'PASS') : 'FAIL',
    evidenceOrigin: input.evidenceOrigin ?? 'VERIFIER_REPRODUCED',
    exitCode,
    errorCount: inferredErrors,
    warningCount: inferredWarnings,
    durationMs: isFiniteNonNeg(input.durationMs) ? Math.round(input.durationMs) : 0,
    compilerVersion: input.compilerVersion,
    artifactsProduced: isFiniteNonNeg(input.artifactsProduced) ? Math.floor(input.artifactsProduced) : 0,
    summary: passed
      ? `Build succeeded (exit 0, ${inferredWarnings} warnings, ${input.artifactsProduced ?? 0} artifacts).`
      : `Build FAILED (exit ${exitCode}, ${inferredErrors} errors).`,
    limitations,
    issues
  };
}

/* ============================================================================
 * 2. TEST VERIFIER (JUnit XML, TRX, NUnit/Unity XML, Vitest JSON, Playwright JSON, TAP, JSON)
 * ============================================================================ */
export interface TestVerifierInput {
  format: TestVerificationResult['format'];
  rawContent: string;
  sourceTestCodeSnippets?: string[];
  evidenceOrigin?: EvidenceOrigin;
}

function readXmlAttr(tag: string, attr: string): string | undefined {
  const re = new RegExp(`\\b${attr}\\s*=\\s*(?:"([^"]*)"|'([^']*)')`, 'i');
  const m = tag.match(re);
  return m ? (m[1] ?? m[2]) : undefined;
}

function matchXmlOpenTags(xml: string, tagName: string): string[] {
  // Matches attributes with quoted values that may contain '>' safely
  const re = new RegExp(`<${tagName}\\b(?:[^>"']|"[^"]*"|'[^']*')*>`, 'gi');
  return xml.match(re) ?? [];
}

function detectTrivialTests(rawContent: string, codeSnippets: string[] = []): string[] {
  const flags: string[] = [];
  const combined = `${rawContent}\n${codeSnippets.join('\n')}`;
  const trivialPatterns: Array<{ name: string; re: RegExp }> = [
    { name: 'trivial-expect-true', re: /expect\s*\(\s*true\s*\)\s*\.\s*toBe\s*\(\s*true\s*\)/i },
    { name: 'trivial-assert-true', re: /assert\s*\.\s*(ok|equal|strictEqual)\s*\(\s*true\s*(,\s*true\s*)?\)/i },
    { name: 'trivial-nunit-pass', re: /Assert\s*\.\s*Pass\s*\(\s*\)/i },
    { name: 'placeholder-test-name', re: /\b(dummy test|placeholder test|always passes|todo test)\b/i }
  ];
  for (const p of trivialPatterns) {
    if (p.re.test(combined)) {
      flags.push(`Detected potentially trivial/placeholder test pattern: ${p.name}`);
    }
  }
  return flags;
}

export function runTestVerifier(input: TestVerifierInput): TestVerificationResult {
  assertSafeReportSize(input.rawContent, 'Test report');
  const issues: string[] = [];
  const limitations = [
    'Test verifier checks report integrity, execution counts, and trivial-assertion heuristics; passing tests prove only what those assertions tested.'
  ];

  let total = 0;
  let passed = 0;
  let failed = 0;
  let skipped = 0;
  let errors = 0;
  let durationMs = 0;
  let suitesCount = 0;
  let inconsistencyDetected = false;

  const raw = input.rawContent.trim();
  if (!raw) {
    return {
      status: 'INSUFFICIENT_EVIDENCE',
      evidenceOrigin: input.evidenceOrigin ?? 'VERIFIER_REPRODUCED',
      format: input.format,
      total: 0,
      passed: 0,
      failed: 0,
      skipped: 0,
      errors: 0,
      durationMs: 0,
      trivialOrEmptyDetected: true,
      inconsistencyDetected: false,
      suitesCount: 0,
      summary: 'Empty test report provided — insufficient evidence.',
      limitations,
      issues: ['Empty test report content.']
    };
  }

  if (input.format === 'junit') {
    assertNoXxe(raw);
    const cleanXml = stripXmlCommentsAndCdata(raw);
    const suiteTags = matchXmlOpenTags(cleanXml, 'testsuite');
    const caseTags = matchXmlOpenTags(cleanXml, 'testcase');
    suitesCount = suiteTags.length;

    let declaredTotal = 0;
    let declaredFailures = 0;
    let declaredErrors = 0;
    let declaredSkipped = 0;

    for (const tag of suiteTags) {
      declaredTotal += parseStrictNonNegInt(readXmlAttr(tag, 'tests')) ?? 0;
      declaredFailures += parseStrictNonNegInt(readXmlAttr(tag, 'failures')) ?? 0;
      declaredErrors += parseStrictNonNegInt(readXmlAttr(tag, 'errors')) ?? 0;
      declaredSkipped += parseStrictNonNegInt(readXmlAttr(tag, 'skipped')) ?? 0;
      const timeSec = Number(readXmlAttr(tag, 'time') ?? '0');
      if (Number.isFinite(timeSec) && timeSec >= 0) durationMs += Math.round(timeSec * 1000);
    }

    const actualFailureTags = matchXmlOpenTags(cleanXml, 'failure').length;
    const actualErrorTags = matchXmlOpenTags(cleanXml, 'error').length;
    const actualSkippedTags = matchXmlOpenTags(cleanXml, 'skipped').length;

    total = declaredTotal || caseTags.length;
    failed = Math.max(declaredFailures, actualFailureTags);
    errors = Math.max(declaredErrors, actualErrorTags);
    skipped = Math.max(declaredSkipped, actualSkippedTags);
    passed = Math.max(0, total - failed - errors - skipped);

    // Audit H-3 fix: ALWAYS require element count to match declared total (even when 0 elements!)
    if (declaredTotal > 0 && caseTags.length !== declaredTotal) {
      inconsistencyDetected = true;
      issues.push(
        `JUnit count mismatch: testsuite declared ${declaredTotal} tests but XML contains ${caseTags.length} <testcase> elements.`
      );
    }
    if (declaredFailures !== actualFailureTags && actualFailureTags > 0) {
      inconsistencyDetected = true;
      issues.push(
        `JUnit failure mismatch: header declared ${declaredFailures} failures but XML has ${actualFailureTags} <failure> tags.`
      );
    }
    if (failed + errors + skipped > total) {
      inconsistencyDetected = true;
      issues.push('JUnit arithmetic inconsistency: failed + errors + skipped exceeds total.');
    }
  } else if (input.format === 'trx') {
    assertNoXxe(raw);
    const cleanXml = stripXmlCommentsAndCdata(raw);
    const countersTag = matchXmlOpenTags(cleanXml, 'Counters')[0];
    const unitResultTags = matchXmlOpenTags(cleanXml, 'UnitTestResult');
    suitesCount = 1;
    if (!countersTag) {
      inconsistencyDetected = true;
      issues.push('TRX report missing <Counters> element.');
    } else {
      total = parseStrictNonNegInt(readXmlAttr(countersTag, 'total')) ?? 0;
      passed = parseStrictNonNegInt(readXmlAttr(countersTag, 'passed')) ?? 0;
      failed = parseStrictNonNegInt(readXmlAttr(countersTag, 'failed')) ?? 0;
      errors = parseStrictNonNegInt(readXmlAttr(countersTag, 'error')) ?? 0;
      const executed = parseStrictNonNegInt(readXmlAttr(countersTag, 'executed')) ?? total;
      skipped = Math.max(0, total - executed);

      // Audit H-3 & V07-H1 fix: verify actual UnitTestResult count AND per-result failed/skipped/passed attributes
      const actualFailedResults = unitResultTags.filter((t) => {
        const o = (readXmlAttr(t, 'outcome') ?? '').toLowerCase();
        return o === 'failed' || o === 'error' || o === 'aborted' || o === 'timeout';
      }).length;
      const actualSkippedResults = unitResultTags.filter((t) => {
        const o = (readXmlAttr(t, 'outcome') ?? '').toLowerCase();
        return o === 'notexecuted' || o === 'inconclusive' || o === 'skipped' || o === 'ignored';
      }).length;
      if (actualFailedResults > failed + errors) {
        inconsistencyDetected = true;
        failed = Math.max(failed, actualFailedResults);
        issues.push(`TRX manipulation: ${actualFailedResults} UnitTestResult element(s) failed but Counters concealed them.`);
      }
      if (actualSkippedResults > skipped) {
        inconsistencyDetected = true;
        skipped = actualSkippedResults;
        issues.push(`TRX skipped-test concealment: ${actualSkippedResults} UnitTestResult element(s) were NotExecuted/Skipped but Counters concealed them.`);
      }
      if (passed + failed + errors + skipped !== total) {
        inconsistencyDetected = true;
        issues.push('TRX Counters arithmetic mismatch: passed + failed + errors + skipped !== total.');
      }
      if (total > 0 && unitResultTags.length !== total) {
        inconsistencyDetected = true;
        issues.push(`TRX UnitTestResult count (${unitResultTags.length}) does not match Counters total (${total}).`);
      }
    }
  } else if (input.format === 'nunit' || input.format === 'unity') {
    assertNoXxe(raw);
    const cleanXml = stripXmlCommentsAndCdata(raw);
    const runTag = matchXmlOpenTags(cleanXml, 'test-run')[0] ?? matchXmlOpenTags(cleanXml, 'test-suite')[0];
    const caseTags = matchXmlOpenTags(cleanXml, 'test-case');
    suitesCount = matchXmlOpenTags(cleanXml, 'test-suite').length || 1;
    if (!runTag) {
      inconsistencyDetected = true;
      issues.push('NUnit/Unity XML missing <test-run> or <test-suite> root metadata.');
    } else {
      total =
        parseStrictNonNegInt(readXmlAttr(runTag, 'total') ?? readXmlAttr(runTag, 'testcasecount')) ?? 0;
      passed = parseStrictNonNegInt(readXmlAttr(runTag, 'passed')) ?? 0;
      failed = parseStrictNonNegInt(readXmlAttr(runTag, 'failed')) ?? 0;
      skipped =
        (parseStrictNonNegInt(readXmlAttr(runTag, 'skipped')) ?? 0) +
        (parseStrictNonNegInt(readXmlAttr(runTag, 'inconclusive')) ?? 0);
      const dur = Number(readXmlAttr(runTag, 'duration') ?? '0');
      if (Number.isFinite(dur) && dur >= 0) durationMs = Math.round(dur * 1000);

      // Audit H-3 & V07-H1 fix: verify actual <test-case result="..."> for BOTH failed AND skipped/inconclusive/ignored
      const actualFailedCases = caseTags.filter((t) => {
        const r = (readXmlAttr(t, 'result') ?? '').toLowerCase();
        return r === 'failed' || r === 'error';
      }).length;
      const actualSkippedCases = caseTags.filter((t) => {
        const r = (readXmlAttr(t, 'result') ?? '').toLowerCase();
        return r === 'skipped' || r === 'inconclusive' || r === 'ignored';
      }).length;
      if (actualFailedCases > failed) {
        inconsistencyDetected = true;
        failed = actualFailedCases;
        issues.push(`NUnit/Unity manipulation: ${actualFailedCases} <test-case> elements failed but header concealed them.`);
      }
      if (actualSkippedCases > skipped) {
        inconsistencyDetected = true;
        skipped = actualSkippedCases;
        issues.push(`NUnit/Unity skipped-test concealment: ${actualSkippedCases} <test-case> elements were Skipped/Inconclusive/Ignored but header concealed them.`);
      }
      if (passed + failed + skipped !== total) {
        inconsistencyDetected = true;
        issues.push(`NUnit/Unity arithmetic mismatch: passed(${passed}) + failed(${failed}) + skipped(${skipped}) !== total(${total}).`);
      }
      if (total > 0 && caseTags.length !== total) {
        inconsistencyDetected = true;
        issues.push(`NUnit/Unity test-case count (${caseTags.length}) mismatches header total (${total}).`);
      }
    }
  } else if (input.format === 'tap') {
    // Audit H-3 fix: support unnumbered TAP 13/14 `not ok` and `Bail out!`
    const okLines = raw.match(/^ok(?:\s+\d+)?(?:\s|$)/gm) ?? [];
    const notOkLines = raw.match(/^not ok(?:\s+\d+)?(?:\s|$)/gm) ?? [];
    const skipLines = raw.match(/^ok\b.*#\s*SKIP\b/gim) ?? [];
    const bailOuts = raw.match(/^Bail out!/gim) ?? [];
    const planMatch = raw.match(/^1\.\.(\d+)/m);
    const declaredPlan = planMatch ? parseStrictNonNegInt(planMatch[1]) ?? 0 : 0;
    suitesCount = 1;
    passed = Math.max(0, okLines.length - skipLines.length);
    skipped = skipLines.length;
    failed = notOkLines.length;
    errors = bailOuts.length;
    total = okLines.length + notOkLines.length;
    if (bailOuts.length > 0) {
      issues.push('TAP stream aborted with Bail out! directive.');
    }
    if (declaredPlan > 0 && declaredPlan !== total) {
      inconsistencyDetected = true;
      issues.push(`TAP plan declared 1..${declaredPlan} but found ${total} test result lines.`);
    }
  } else {
    // vitest, playwright, generic json — strict non-negative integer parsing (fixes Audit H-3)
    let parsedRaw: unknown;
    try {
      parsedRaw = JSON.parse(raw);
    } catch {
      return {
        status: 'FAIL',
        evidenceOrigin: input.evidenceOrigin ?? 'VERIFIER_REPRODUCED',
        format: input.format,
        total: 0,
        passed: 0,
        failed: 0,
        skipped: 0,
        errors: 1,
        durationMs: 0,
        trivialOrEmptyDetected: true,
        inconsistencyDetected: true,
        suitesCount: 0,
        summary: 'Malformed JSON test report.',
        limitations,
        issues: ['Invalid JSON syntax in test report.']
      };
    }

    if (!parsedRaw || typeof parsedRaw !== 'object' || Array.isArray(parsedRaw)) {
      return {
        status: 'FAIL',
        evidenceOrigin: input.evidenceOrigin ?? 'VERIFIER_REPRODUCED',
        format: input.format,
        total: 0,
        passed: 0,
        failed: 0,
        skipped: 0,
        errors: 1,
        durationMs: 0,
        trivialOrEmptyDetected: true,
        inconsistencyDetected: true,
        suitesCount: 0,
        summary: 'JSON test report root must be an object.',
        limitations,
        issues: ['Non-object JSON root in test report.']
      };
    }

    const parsed = parsedRaw as Record<string, unknown>;

    if (input.format === 'vitest') {
      const tVal = parseStrictNonNegInt(parsed.numTotalTests ?? 0);
      const pVal = parseStrictNonNegInt(parsed.numPassedTests ?? 0);
      const fVal = parseStrictNonNegInt(parsed.numFailedTests ?? 0);
      const pendVal = parseStrictNonNegInt(parsed.numPendingTests ?? 0);
      const todoVal = parseStrictNonNegInt(parsed.numTodoTests ?? 0);
      if (tVal === null || pVal === null || fVal === null || pendVal === null || todoVal === null) {
        inconsistencyDetected = true;
        issues.push('Vitest JSON contains negative or non-integer test counts.');
      } else {
        total = tVal;
        passed = pVal;
        failed = fVal;
        skipped = pendVal + todoVal;
        suitesCount = parseStrictNonNegInt(parsed.numTotalTestSuites ?? 1) ?? 1;
        if (passed + failed + skipped !== total) {
          inconsistencyDetected = true;
          issues.push('Vitest JSON counts do not add up to numTotalTests.');
        }
      }
    } else if (input.format === 'playwright') {
      const statsObj = parsed.stats && typeof parsed.stats === 'object' ? (parsed.stats as Record<string, unknown>) : parsed;
      const pVal = parseStrictNonNegInt(statsObj.expected ?? statsObj.passed ?? 0);
      const fVal = parseStrictNonNegInt(statsObj.unexpected ?? statsObj.failed ?? 0);
      const sVal = parseStrictNonNegInt(statsObj.skipped ?? 0);
      const flakyVal = parseStrictNonNegInt(statsObj.flaky ?? 0);
      if (pVal === null || fVal === null || sVal === null || flakyVal === null) {
        inconsistencyDetected = true;
        issues.push('Playwright JSON contains negative or non-integer counts.');
      } else {
        passed = pVal;
        failed = fVal;
        skipped = sVal;
        const explicitTotal =
          statsObj.total !== undefined ? parseStrictNonNegInt(statsObj.total) : passed + failed + skipped + flakyVal;
        if (explicitTotal === null || passed + failed + skipped + flakyVal !== explicitTotal) {
          inconsistencyDetected = true;
          issues.push('Playwright report counts are inconsistent with total.');
          total = passed + failed + skipped + flakyVal;
        } else {
          total = explicitTotal;
        }
        if (flakyVal > 0 && passed === 0) {
          issues.push('All executed Playwright tests were flaky with 0 clean passes.');
          skipped += flakyVal;
        }
        const dur = Number(statsObj.duration ?? statsObj.durationMs ?? 0);
        durationMs = isFiniteNonNeg(dur) ? Math.round(dur) : 0;
        suitesCount = Array.isArray(parsed.suites) ? parsed.suites.length : 1;
      }
    } else {
      const tVal = parseStrictNonNegInt(parsed.total ?? 0);
      const pVal = parseStrictNonNegInt(parsed.passed ?? 0);
      const fVal = parseStrictNonNegInt(parsed.failed ?? 0);
      const sVal = parseStrictNonNegInt(parsed.skipped ?? 0);
      const eVal = parseStrictNonNegInt(parsed.errors ?? 0);
      if (tVal === null || pVal === null || fVal === null || sVal === null || eVal === null) {
        inconsistencyDetected = true;
        issues.push('JSON test report contains negative or non-integer test counts.');
      } else {
        total = tVal;
        passed = pVal;
        failed = fVal;
        skipped = sVal;
        errors = eVal;
        const dur = Number(parsed.durationMs ?? 0);
        durationMs = isFiniteNonNeg(dur) ? Math.round(dur) : 0;
        suitesCount = parseStrictNonNegInt(parsed.suitesCount ?? 1) ?? 1;
        if (passed + failed + skipped + errors !== total) {
          inconsistencyDetected = true;
          issues.push('JSON test report arithmetic inconsistency: passed + failed + skipped + errors !== total.');
        }
      }
    }
  }

  const trivialFlags = detectTrivialTests(raw, input.sourceTestCodeSnippets);
  if (trivialFlags.length > 0) issues.push(...trivialFlags);

  const trivialOrEmptyDetected = total === 0 || passed === 0 || trivialFlags.length > 0;
  if (total === 0) issues.push('Zero tests executed.');
  if (skipped > 0) issues.push(`${skipped} test(s) were skipped/omitted.`);
  if (failed > 0 || errors > 0) issues.push(`${failed} failed and ${errors} errored test(s).`);

  let status: TestVerificationResult['status'] = 'PASS';
  if (inconsistencyDetected || failed > 0 || errors > 0) {
    status = 'FAIL';
  } else if (trivialOrEmptyDetected) {
    status = 'INSUFFICIENT_EVIDENCE';
  } else if (skipped > 0) {
    status = 'WARN';
  }

  return {
    status,
    evidenceOrigin: input.evidenceOrigin ?? 'VERIFIER_REPRODUCED',
    format: input.format,
    total,
    passed,
    failed,
    skipped,
    errors,
    durationMs,
    trivialOrEmptyDetected,
    inconsistencyDetected,
    suitesCount,
    summary:
      status === 'PASS'
        ? `${passed}/${total} tests passed cleanly (${input.format}).`
        : status === 'WARN'
          ? `${passed}/${total} tests passed with ${skipped} skipped (${input.format}).`
          : `Test verification ${status}: ${passed} passed, ${failed} failed, ${errors} errors, ${skipped} skipped (${issues[0] ?? 'check issues'}).`,
    limitations,
    issues
  };
}

/* ============================================================================
 * 3. SECURITY VERIFIER
 * ============================================================================ */
export interface SecurityVerifierInput {
  secretsDetected: number;
  criticalFindings?: number;
  highFindings?: number;
  mediumFindings?: number;
  lowFindings?: number;
  sbomPresent?: boolean;
  sbomComponentCount?: number;
  toolsUsed?: string[];
  rawTextToSecretScan?: string;
  evidenceOrigin?: EvidenceOrigin;
}

const BUILTIN_SECRET_RULES: Array<{ name: string; re: RegExp }> = [
  { name: 'GitHub PAT', re: /\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b/ },
  { name: 'OpenAI/Anthropic Key', re: /\bsk-[A-Za-z0-9_-]{24,}\b/ },
  { name: 'Google API Key', re: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { name: 'PEM Private Key', re: /-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----/ },
  { name: 'Solana 64-byte Keypair', re: /\[\s*\d{1,3}(\s*,\s*\d{1,3}){63}\s*\]/ }
];

export function runSecurityVerifier(input: SecurityVerifierInput): SecurityVerificationResult {
  const issues: string[] = [];
  const limitations = [
    'Static/SBOM/secret scanning detects known patterns and declared vulnerabilities ONLY; it NEVER guarantees absence of undiscovered or zero-day vulnerabilities.'
  ];

  // Fail closed on NaN / negative counts (fixes Audit H-3)
  if (
    !isFiniteNonNeg(input.secretsDetected) ||
    (input.criticalFindings !== undefined && !isFiniteNonNeg(input.criticalFindings)) ||
    (input.highFindings !== undefined && !isFiniteNonNeg(input.highFindings))
  ) {
    return {
      status: 'FAIL',
      evidenceOrigin: input.evidenceOrigin ?? 'VERIFIER_REPRODUCED',
      secretsDetected: 0,
      criticalFindings: 1,
      highFindings: 0,
      mediumFindings: 0,
      lowFindings: 0,
      sbomPresent: false,
      sbomComponentCount: 0,
      toolsUsed: input.toolsUsed ?? ['aivolution-secret-scan'],
      summary: 'Invalid non-finite or negative security counter rejected (fail-closed).',
      limitations,
      issues: ['Invalid non-finite or negative security metric supplied.']
    };
  }

  let extraSecrets = 0;
  if (input.rawTextToSecretScan) {
    assertSafeReportSize(input.rawTextToSecretScan, 'Security scan text');
    for (const rule of BUILTIN_SECRET_RULES) {
      if (rule.re.test(input.rawTextToSecretScan)) {
        extraSecrets++;
        issues.push(`Secret pattern detected: ${rule.name}`);
      }
    }
  }

  const secretsDetected = Math.floor(input.secretsDetected) + extraSecrets;
  const criticalFindings = Math.floor(input.criticalFindings ?? 0);
  const highFindings = Math.floor(input.highFindings ?? 0);
  const mediumFindings = isFiniteNonNeg(input.mediumFindings) ? Math.floor(input.mediumFindings) : 0;
  const lowFindings = isFiniteNonNeg(input.lowFindings) ? Math.floor(input.lowFindings) : 0;
  const sbomPresent = Boolean(input.sbomPresent);
  const sbomComponentCount = isFiniteNonNeg(input.sbomComponentCount)
    ? Math.floor(input.sbomComponentCount)
    : 0;

  if (secretsDetected > 0) issues.push(`${secretsDetected} exposed secret(s) detected — release gate blocked.`);
  if (criticalFindings > 0) issues.push(`${criticalFindings} critical security finding(s) unresolved.`);
  if (highFindings > 0) issues.push(`${highFindings} high-severity security finding(s) present.`);
  if (!sbomPresent) issues.push('SBOM (CycloneDX/SPDX) not attached.');

  let status: SecurityVerificationResult['status'] = 'PASS';
  if (secretsDetected > 0 || criticalFindings > 0) {
    status = 'FAIL';
  } else if (highFindings > 0 || !sbomPresent) {
    status = 'WARN';
  }

  return {
    status,
    evidenceOrigin: input.evidenceOrigin ?? 'VERIFIER_REPRODUCED',
    secretsDetected,
    criticalFindings,
    highFindings,
    mediumFindings,
    lowFindings,
    sbomPresent,
    sbomComponentCount,
    toolsUsed: input.toolsUsed ?? ['aivolution-secret-scan'],
    summary:
      status === 'PASS'
        ? `0 secrets, 0 critical/high findings, SBOM present (${sbomComponentCount} components).`
        : `Security check ${status}: ${secretsDetected} secrets, ${criticalFindings} critical, ${highFindings} high.`,
    limitations,
    issues
  };
}

/* ============================================================================
 * 4. PERFORMANCE VERIFIER (Games & Apps: FPS, 1% low, frame time, latency, memory, CPU/GPU)
 * ============================================================================ */
export interface PerformanceMetricsSample {
  fpsAvg?: number;
  fpsOnePercentLow?: number;
  frameTimeMsAvg?: number;
  latencyP95Ms?: number;
  memoryMb?: number;
  cpuPercent?: number;
  gpuPercent?: number;
  loadTimeMs?: number;
}

export interface PerformanceVerifierInput {
  current: PerformanceMetricsSample;
  baseline?: PerformanceMetricsSample;
  thresholds?: {
    minFpsAvg?: number;
    minFpsOnePercentLow?: number;
    maxLatencyP95Ms?: number;
    maxMemoryMb?: number;
    maxRegressionPercent?: number; // default 15%
  };
  evidenceOrigin?: EvidenceOrigin;
}

export function runPerformanceVerifier(
  input: PerformanceVerifierInput
): PerformanceVerificationResult {
  const issues: string[] = [];
  const regressionsDetected: string[] = [];
  const limitations = [
    'Performance metrics are hardware-, OS-, and workload-dependent; results hold only for the declared execution environment.'
  ];
  const cur = input.current;
  const base = input.baseline;
  const t = input.thresholds ?? {};
  const maxRegPct = isFiniteNonNeg(t.maxRegressionPercent) ? t.maxRegressionPercent : 15;

  // Fail closed on NaN / Infinity / negative values (fixes Audit H-3)
  const invalidField = Object.entries(cur).find(
    ([, v]) => v !== undefined && (!Number.isFinite(v) || v < 0)
  );
  if (invalidField) {
    return {
      status: 'FAIL',
      evidenceOrigin: input.evidenceOrigin ?? 'VERIFIER_REPRODUCED',
      baselineCompared: Boolean(base),
      regressionsDetected: [`Invalid non-finite or negative performance metric: ${invalidField[0]}`],
      stabilityScore: 0,
      summary: `Invalid performance metric '${invalidField[0]}' rejected (fail-closed).`,
      limitations,
      issues: [`Invalid non-finite or negative performance metric: ${invalidField[0]}`]
    };
  }

  const hasAnyMetric = Object.values(cur).some((v) => typeof v === 'number' && Number.isFinite(v));
  if (!hasAnyMetric) {
    return {
      status: 'INSUFFICIENT_EVIDENCE',
      evidenceOrigin: input.evidenceOrigin ?? 'VERIFIER_REPRODUCED',
      baselineCompared: false,
      regressionsDetected: [],
      stabilityScore: 0,
      summary: 'No numeric performance metrics supplied.',
      limitations,
      issues: ['No performance telemetry present.']
    };
  }

  if (t.minFpsAvg !== undefined && cur.fpsAvg !== undefined && cur.fpsAvg < t.minFpsAvg) {
    regressionsDetected.push(`FPS average ${cur.fpsAvg} below minimum ${t.minFpsAvg}.`);
  }
  if (
    t.minFpsOnePercentLow !== undefined &&
    cur.fpsOnePercentLow !== undefined &&
    cur.fpsOnePercentLow < t.minFpsOnePercentLow
  ) {
    regressionsDetected.push(
      `1% low FPS ${cur.fpsOnePercentLow} below minimum ${t.minFpsOnePercentLow}.`
    );
  }
  if (
    t.maxLatencyP95Ms !== undefined &&
    cur.latencyP95Ms !== undefined &&
    cur.latencyP95Ms > t.maxLatencyP95Ms
  ) {
    regressionsDetected.push(`P95 latency ${cur.latencyP95Ms}ms exceeds limit ${t.maxLatencyP95Ms}ms.`);
  }
  if (t.maxMemoryMb !== undefined && cur.memoryMb !== undefined && cur.memoryMb > t.maxMemoryMb) {
    regressionsDetected.push(`Memory ${cur.memoryMb}MB exceeds limit ${t.maxMemoryMb}MB.`);
  }

  if (base) {
    if (base.fpsAvg && cur.fpsAvg !== undefined) {
      const dropPct = ((base.fpsAvg - cur.fpsAvg) / base.fpsAvg) * 100;
      if (dropPct > maxRegPct) {
        regressionsDetected.push(
          `FPS regressed by ${dropPct.toFixed(1)}% (${cur.fpsAvg} vs baseline ${base.fpsAvg}).`
        );
      }
    }
    if (base.fpsOnePercentLow && cur.fpsOnePercentLow !== undefined) {
      const dropPct = ((base.fpsOnePercentLow - cur.fpsOnePercentLow) / base.fpsOnePercentLow) * 100;
      if (dropPct > maxRegPct) {
        regressionsDetected.push(
          `1% low FPS regressed by ${dropPct.toFixed(1)}% (${cur.fpsOnePercentLow} vs baseline ${base.fpsOnePercentLow}).`
        );
      }
    }
    if (base.latencyP95Ms && cur.latencyP95Ms !== undefined) {
      const risePct = ((cur.latencyP95Ms - base.latencyP95Ms) / base.latencyP95Ms) * 100;
      if (risePct > maxRegPct) {
        regressionsDetected.push(
          `P95 latency regressed by +${risePct.toFixed(1)}% (${cur.latencyP95Ms}ms vs baseline ${base.latencyP95Ms}ms).`
        );
      }
    }
    if (base.memoryMb && cur.memoryMb !== undefined) {
      const risePct = ((cur.memoryMb - base.memoryMb) / base.memoryMb) * 100;
      if (risePct > maxRegPct) {
        regressionsDetected.push(
          `Memory usage regressed by +${risePct.toFixed(1)}% (${cur.memoryMb}MB vs baseline ${base.memoryMb}MB).`
        );
      }
    }
    if (base.loadTimeMs && cur.loadTimeMs !== undefined) {
      const risePct = ((cur.loadTimeMs - base.loadTimeMs) / base.loadTimeMs) * 100;
      if (risePct > maxRegPct) {
        regressionsDetected.push(
          `Load time regressed by +${risePct.toFixed(1)}% (${cur.loadTimeMs}ms vs baseline ${base.loadTimeMs}ms).`
        );
      }
    }
  }

  let stabilityScore = 100;
  if (cur.fpsAvg && cur.fpsOnePercentLow && cur.fpsAvg > 0) {
    stabilityScore = Math.max(0, Math.min(100, Math.round((cur.fpsOnePercentLow / cur.fpsAvg) * 100)));
  } else if (regressionsDetected.length > 0) {
    stabilityScore = Math.max(20, 100 - regressionsDetected.length * 25);
  }

  issues.push(...regressionsDetected);
  const status: PerformanceVerificationResult['status'] =
    regressionsDetected.length > 0 ? 'FAIL' : 'PASS';

  return {
    status,
    evidenceOrigin: input.evidenceOrigin ?? 'VERIFIER_REPRODUCED',
    ...cur,
    baselineCompared: Boolean(base),
    regressionsDetected,
    stabilityScore,
    summary:
      status === 'PASS'
        ? `Performance within thresholds (stability ${stabilityScore}/100${base ? ', compared to baseline' : ''}).`
        : `Performance regression detected (${regressionsDetected.length} issue(s)).`,
    limitations,
    issues
  };
}

/* ============================================================================
 * 5. VISUAL REGRESSION VERIFIER
 * ============================================================================ */
export interface VisualRegressionInput {
  screenshotsChecked: number;
  resolutionsChecked: string[];
  maxDiffPercent: number;
  allowedDiffPercent?: number; // default 1.0%
  layoutOverflowPx: number;
  brokenImagesCount: number;
  consoleErrorsCount: number;
  evidenceOrigin?: EvidenceOrigin;
}

export function runVisualRegressionVerifier(
  input: VisualRegressionInput
): VisualRegressionResult {
  const issues: string[] = [];
  const limitations = [
    'Visual regression verifies declared viewports, pixel diff threshold, horizontal overflow, broken images, and console errors only.'
  ];
  const allowed = isFiniteNonNeg(input.allowedDiffPercent) ? input.allowedDiffPercent : 1.0;

  if (
    !isFiniteNonNeg(input.screenshotsChecked) ||
    !isFiniteNonNeg(input.maxDiffPercent) ||
    !isFiniteNonNeg(input.layoutOverflowPx) ||
    !isFiniteNonNeg(input.brokenImagesCount) ||
    !isFiniteNonNeg(input.consoleErrorsCount)
  ) {
    return {
      status: 'FAIL',
      evidenceOrigin: input.evidenceOrigin ?? 'VERIFIER_REPRODUCED',
      screenshotsChecked: 0,
      resolutionsChecked: [],
      maxDiffPercent: 0,
      layoutOverflowPx: 0,
      brokenImagesCount: 0,
      consoleErrorsCount: 0,
      summary: 'Invalid non-finite or negative visual regression metric rejected (fail-closed).',
      limitations,
      issues: ['Invalid non-finite or negative visual metric supplied.']
    };
  }

  if (input.screenshotsChecked <= 0) {
    return {
      status: 'INSUFFICIENT_EVIDENCE',
      evidenceOrigin: input.evidenceOrigin ?? 'VERIFIER_REPRODUCED',
      screenshotsChecked: 0,
      resolutionsChecked: [],
      maxDiffPercent: 0,
      layoutOverflowPx: input.layoutOverflowPx,
      brokenImagesCount: input.brokenImagesCount,
      consoleErrorsCount: input.consoleErrorsCount,
      summary: 'No screenshots provided for visual regression verification.',
      limitations,
      issues: ['screenshotsChecked is 0.']
    };
  }

  if (input.maxDiffPercent > allowed) {
    issues.push(`Visual pixel diff ${input.maxDiffPercent}% exceeds threshold ${allowed}%.`);
  }
  if (input.layoutOverflowPx > 0) {
    issues.push(`Horizontal layout overflow detected: ${input.layoutOverflowPx}px.`);
  }
  if (input.brokenImagesCount > 0) {
    issues.push(`${input.brokenImagesCount} broken image(s) detected.`);
  }
  if (input.consoleErrorsCount > 0) {
    issues.push(`${input.consoleErrorsCount} browser console error(s) detected.`);
  }

  const status: VisualRegressionResult['status'] = issues.length > 0 ? 'FAIL' : 'PASS';
  return {
    status,
    evidenceOrigin: input.evidenceOrigin ?? 'VERIFIER_REPRODUCED',
    screenshotsChecked: Math.floor(input.screenshotsChecked),
    resolutionsChecked: input.resolutionsChecked,
    maxDiffPercent: input.maxDiffPercent,
    layoutOverflowPx: input.layoutOverflowPx,
    brokenImagesCount: Math.floor(input.brokenImagesCount),
    consoleErrorsCount: Math.floor(input.consoleErrorsCount),
    summary:
      status === 'PASS'
        ? `${input.screenshotsChecked} screenshot(s) passed across ${input.resolutionsChecked.join(', ')} (0px overflow, 0 broken images).`
        : `Visual regression FAILED (${issues.join(' ')})`,
    limitations,
    issues
  };
}

/* ============================================================================
 * 6. ARTIFACT INTEGRITY VERIFIER
 * ============================================================================ */
export interface ArtifactIntegrityInput {
  declaredArtifacts: PoiArtifactRef[];
  observedArtifacts: Array<{ path: string; sha256: string; sizeBytes: number }>;
  evidenceOrigin?: EvidenceOrigin;
}

export async function runArtifactIntegrityVerifier(
  input: ArtifactIntegrityInput
): Promise<ArtifactIntegrityResult> {
  const issues: string[] = [];
  const mismatchedPaths: string[] = [];
  const missingPaths: string[] = [];
  const limitations = [
    'Artifact integrity proves bit-for-bit SHA-256 and byte-size correspondence between declared manifests and observed files at verification time.'
  ];

  const manifestSha256 = await sha256Hex(canonicalizeJson(input.declaredArtifacts));

  if (input.declaredArtifacts.length === 0) {
    return {
      status: 'INSUFFICIENT_EVIDENCE',
      evidenceOrigin: input.evidenceOrigin ?? 'VERIFIER_REPRODUCED',
      declaredCount: 0,
      verifiedCount: 0,
      mismatchedPaths: [],
      missingPaths: [],
      manifestSha256,
      summary: 'No declared artifacts to verify.',
      limitations,
      issues: ['Empty declaredArtifacts list.']
    };
  }

  const observedMap = new Map(input.observedArtifacts.map((a) => [a.path, a]));
  let verifiedCount = 0;

  for (const decl of input.declaredArtifacts) {
    if (!/^[0-9a-f]{64}$/i.test(decl.sha256)) {
      mismatchedPaths.push(decl.path);
      issues.push(`Invalid SHA-256 format declared for ${decl.path}.`);
      continue;
    }
    const obs = observedMap.get(decl.path);
    if (!obs) {
      missingPaths.push(decl.path);
      issues.push(`Missing artifact: ${decl.path}`);
      continue;
    }
    if (obs.sha256.toLowerCase() !== decl.sha256.toLowerCase() || obs.sizeBytes !== decl.sizeBytes) {
      mismatchedPaths.push(decl.path);
      issues.push(`Artifact digest or byte-size mismatch: ${decl.path}`);
      continue;
    }
    verifiedCount++;
  }

  const status: ArtifactIntegrityResult['status'] =
    mismatchedPaths.length > 0 || missingPaths.length > 0 ? 'FAIL' : 'PASS';

  return {
    status,
    evidenceOrigin: input.evidenceOrigin ?? 'VERIFIER_REPRODUCED',
    declaredCount: input.declaredArtifacts.length,
    verifiedCount,
    mismatchedPaths,
    missingPaths,
    manifestSha256,
    summary:
      status === 'PASS'
        ? `All ${verifiedCount}/${input.declaredArtifacts.length} artifacts verified bit-for-bit.`
        : `Artifact integrity FAILED (${mismatchedPaths.length} mismatched, ${missingPaths.length} missing).`,
    limitations,
    issues
  };
}
