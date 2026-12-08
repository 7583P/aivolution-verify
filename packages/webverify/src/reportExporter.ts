import { WebVerifyReport } from './types.js';

function escapeHtml(raw: string): string {
  return String(raw ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function escapeMdCell(raw: string): string {
  // Audit H-7 fix: neutralize HTML tags, Markdown links/beacons, code-span backticks, and table pipes
  return String(raw ?? '')
    .replace(/\\/g, '\\\\')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/`/g, '\\`')
    .replace(/\[/g, '\\[')
    .replace(/\]/g, '\\]')
    .replace(/\(/g, '\\(')
    .replace(/\)/g, '\\)')
    .replace(/\|/g, '\\|')
    .replace(/\*/g, '\\*')
    .replace(/_/g, '\\_')
    .replace(/\r?\n/g, ' ')
    .trim();
}

export function exportWebVerifyJson(report: WebVerifyReport): string {
  return JSON.stringify(report, null, 2);
}

export function exportWebVerifyMarkdown(report: WebVerifyReport): string {
  const lines: string[] = [
    `# AIVOLUTION WebVerify Report — ${escapeMdCell(report.finalUrl)}`,
    '',
    `- **Report ID:** \`${escapeMdCell(report.reportId)}\``,
    `- **Analyzer:** \`${escapeMdCell(report.environment.analyzerVersion)}\` (\`${escapeMdCell(report.environment.executionMode)}\`)`,
    `- **Executed At:** \`${escapeMdCell(report.environment.executedAt)}\``,
    `- **Overall Status:** **${escapeMdCell(report.summary.overallStatus)}** (Release Approved: \`${report.summary.releaseApproved}\`, Score: \`${report.summary.overallScore ?? 'N/A'}\`)`,
    `- **Trust Level:** \`${escapeMdCell(report.integrity.trustLevel)}\` · **Report SHA-256:** \`${escapeMdCell(report.integrity.reportSha256)}\``,
    `- **Created by:** Matias Games DEV — AIVOLUTION Verify`,
    '',
    '## Category Scores (Non-Compensatory)',
    '| Category | Status | Score | Evaluated | Critical | High | Warnings | Not Tested |',
    '| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |',
    ...report.summary.categoryScores.map(
      (c) =>
        `| ${escapeMdCell(c.category)} | **${escapeMdCell(c.status)}** | ${c.score ?? 'N/A'} | ${c.evaluatedChecks} | ${c.criticalFailures} | ${c.highFailures} | ${c.warnings} | ${c.notTested} |`
    ),
    '',
    '## Detailed Findings',
    '| ID | Category | Status | Severity | Title | Evidence | Recommendation |',
    '| :--- | :--- | :---: | :---: | :--- | :--- | :--- |',
    ...report.findings.map(
      (f) =>
        `| \`${escapeMdCell(f.id)}\` | ${escapeMdCell(f.category)} | **${escapeMdCell(f.status)}** | ${escapeMdCell(f.severity)} | ${escapeMdCell(f.title)} | ${escapeMdCell(f.evidence)} | ${escapeMdCell(f.recommendation)} |`
    ),
    '',
    '## Explicit Limitations',
    ...report.limitations.map((l) => `- ${escapeMdCell(l)}`),
    ''
  ];
  return lines.join('\n');
}

export function exportWebVerifyHtml(report: WebVerifyReport): string {
  const catRows = report.summary.categoryScores
    .map(
      (c) => `<tr>
        <td>${escapeHtml(c.category)}</td>
        <td><strong>${escapeHtml(c.status)}</strong></td>
        <td>${escapeHtml(c.score !== null ? String(c.score) : 'N/A')}</td>
        <td>${escapeHtml(String(c.evaluatedChecks))}</td>
        <td>${escapeHtml(String(c.criticalFailures))}</td>
        <td>${escapeHtml(String(c.highFailures))}</td>
        <td>${escapeHtml(String(c.warnings))}</td>
        <td>${escapeHtml(String(c.notTested))}</td>
      </tr>`
    )
    .join('\n');

  const findingRows = report.findings
    .map(
      (f) => `<tr>
        <td><code>${escapeHtml(f.id)}</code></td>
        <td>${escapeHtml(f.category)}</td>
        <td><strong>${escapeHtml(f.status)}</strong></td>
        <td>${escapeHtml(f.severity)}</td>
        <td>${escapeHtml(f.title)}</td>
        <td>${escapeHtml(f.evidence)}</td>
        <td>${escapeHtml(f.recommendation)}</td>
      </tr>`
    )
    .join('\n');

  const limItems = report.limitations.map((l) => `<li>${escapeHtml(l)}</li>`).join('\n');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>AIVOLUTION WebVerify Report — ${escapeHtml(report.finalUrl)}</title>
  <style>
    body { font-family: Inter, Segoe UI, Arial, sans-serif; background: #050816; color: #E2E8F0; margin: 24px; line-height: 1.5; }
    h1, h2 { color: #22D3EE; }
    .meta { background: #0F172A; border: 1px solid #334155; border-radius: 12px; padding: 16px; margin-bottom: 20px; font-size: 13px; }
    table { width: 100%; border-collapse: collapse; margin-bottom: 24px; font-size: 12px; }
    th, td { border: 1px solid #334155; padding: 8px 10px; text-align: left; vertical-align: top; }
    th { background: #0F172A; color: #38BDF8; }
    code { color: #A78BFA; }
    @media print { body { background: #FFFFFF; color: #0F172A; } th { background: #F1F5F9; color: #0F172A; } .meta { background: #F8FAFC; } }
  </style>
</head>
<body>
  <h1>AIVOLUTION WebVerify Report</h1>
  <div class="meta">
    <div><strong>Target URL:</strong> ${escapeHtml(report.finalUrl)}</div>
    <div><strong>Report ID:</strong> <code>${escapeHtml(report.reportId)}</code> · <strong>Analyzer:</strong> <code>${escapeHtml(report.environment.analyzerVersion)}</code> (${escapeHtml(report.environment.executionMode)})</div>
    <div><strong>Overall Status:</strong> <strong>${escapeHtml(report.summary.overallStatus)}</strong> · <strong>Score:</strong> ${escapeHtml(report.summary.overallScore !== null ? String(report.summary.overallScore) : 'N/A')} · <strong>Release Approved:</strong> ${escapeHtml(String(report.summary.releaseApproved))}</div>
    <div><strong>Trust Level:</strong> <code>${escapeHtml(report.integrity.trustLevel)}</code> · <strong>SHA-256:</strong> <code>${escapeHtml(report.integrity.reportSha256)}</code></div>
    <div><strong>Executed At:</strong> ${escapeHtml(report.environment.executedAt)} · <em>Created by Matias Games DEV</em></div>
  </div>
  <h2>Category Scores (Non-Compensatory)</h2>
  <table>
    <thead><tr><th>Category</th><th>Status</th><th>Score</th><th>Evaluated</th><th>Critical</th><th>High</th><th>Warnings</th><th>Not Tested</th></tr></thead>
    <tbody>${catRows}</tbody>
  </table>
  <h2>Findings (${report.findings.length})</h2>
  <table>
    <thead><tr><th>ID</th><th>Category</th><th>Status</th><th>Severity</th><th>Title</th><th>Evidence</th><th>Recommendation</th></tr></thead>
    <tbody>${findingRows}</tbody>
  </table>
  <h2>Explicit Limitations</h2>
  <ul>${limItems}</ul>
</body>
</html>`;
}
