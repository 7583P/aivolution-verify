import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { PoiArtifactRef } from '@aivolution-verify/poi';

const MAX_ARTIFACT_HASH_BYTES = 64 * 1024 * 1024; // 64 MB per file safety cap
const MAX_SCAN_FILE_BYTES = 1024 * 1024; // 1 MB per text file scan cap
export const MAX_TEXT_REPORT_BYTES = 2 * 1024 * 1024; // 2 MB bounded report read

const FORBIDDEN_PATH_SEGMENTS = new Set([
  '.secrets',
  '.wrangler',
  '.ssh',
  '.aws',
  '.gnupg',
  '.kube',
  '.git'
]);

const FORBIDDEN_FILE_PATTERNS: RegExp[] = [
  /^\.env($|\.)/i,
  /^\.dev\.vars($|\.)/i,
  /^\.npmrc$/i,
  /^\.pypirc$/i,
  /^\.netrc$/i,
  /^id_rsa(\.pub)?$/i,
  /^id_ed25519(\.pub)?$/i,
  /^credentials\.json$/i,
  /^service[-_]?account.*\.json$/i,
  /\.sqlite(\d*|-wal|-shm)?$/i,
  /\.db$/i,
  /\.keypair\.json$/i,
  /secret.*\.json$/i,
  /wallet.*\.json$/i,
  /^id\.json$/i,
  /\.pem$/i,
  /\.key$/i,
  /\.p12$/i,
  /\.pfx$/i,
  /seed.*phrase/i,
  /mnemonic/i,
  /private[-_]?key/i
];

export class RunnerSecurityError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'RunnerSecurityError';
  }
}

export function isForbiddenSensitivePath(relOrAbsPath: string): boolean {
  const normalized = relOrAbsPath.replace(/\\/g, '/');
  // Audit H-2 fix: reject Windows NTFS Alternate Data Streams (e.g., .env::$DATA) & trailing dots/spaces
  if (normalized.includes(':')) return true;
  const parts = normalized.split('/').filter(Boolean);
  for (const part of parts) {
    const trimmed = part.replace(/[.\s]+$/, '');
    if (FORBIDDEN_PATH_SEGMENTS.has(trimmed.toLowerCase())) return true;
  }
  const base = path.basename(normalized).replace(/[.\s]+$/, '');
  for (const re of FORBIDDEN_FILE_PATTERNS) {
    if (re.test(base)) return true;
  }
  return false;
}

/**
 * Confinement guard (fixes Audit H-1 & H-2):
 * - Rejects path traversal (`..`), Windows ADS (`:`), null bytes, and forbidden secret files.
 * - Rejects symlinks AND dangling symlinks even when allowNonExistent=true by walking up to the
 *   deepest existing ancestor and verifying realpath containment + lstat non-symlink check.
 */
export function resolveSafeProjectPath(
  projectRoot: string,
  targetPath: string,
  options: { allowNonExistent?: boolean } = {}
): string {
  if (!targetPath || targetPath.includes('\0')) {
    throw new RunnerSecurityError('Invalid empty or null-byte path.');
  }
  // Reject NTFS ADS stream syntax (only allow Windows drive prefix if targetPath is absolute, which we check against rootReal)
  const rootReal = fs.realpathSync(path.resolve(projectRoot));
  const candidate = path.resolve(rootReal, targetPath);

  const rel = path.relative(rootReal, candidate);
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new RunnerSecurityError(
      `SECURITY_BLOCK: Path traversal rejected — '${targetPath}' escapes project root.`
    );
  }
  if (rel.includes(':') || /[.\s]$/.test(path.basename(rel))) {
    throw new RunnerSecurityError(
      `SECURITY_BLOCK: NTFS Alternate Data Stream or trailing dot/space rejected in '${rel}'.`
    );
  }
  if (isForbiddenSensitivePath(rel)) {
    throw new RunnerSecurityError(
      `SECURITY_BLOCK: Access to sensitive/secret file '${rel}' is strictly prohibited by Local Runner policy.`
    );
  }

  // Check lstat on candidate itself (catches dangling symlinks where existsSync returns false!)
  try {
    const lst = fs.lstatSync(candidate);
    if (lst.isSymbolicLink()) {
      throw new RunnerSecurityError(
        `SECURITY_BLOCK: Symlink target '${rel}' is rejected by Local Runner policy.`
      );
    }
    const candidateReal = fs.realpathSync(candidate);
    const realRel = path.relative(rootReal, candidateReal);
    if (realRel.startsWith('..') || path.isAbsolute(realRel)) {
      throw new RunnerSecurityError(
        `SECURITY_BLOCK: Symlink escape rejected — '${targetPath}' points outside project root.`
      );
    }
    if (isForbiddenSensitivePath(realRel)) {
      throw new RunnerSecurityError(
        `SECURITY_BLOCK: Resolved path '${realRel}' points to a prohibited secret path.`
      );
    }
    return candidateReal;
  } catch (err) {
    if (err instanceof RunnerSecurityError) throw err;
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code !== 'ENOENT') throw err;
  }

  if (!options.allowNonExistent) {
    throw new RunnerSecurityError(`File not found within project root: ${rel}`);
  }

  // Walk up to deepest existing ancestor and verify it stays strictly inside rootReal (Audit H-1 fix)
  let probe = path.dirname(candidate);
  while (probe && probe !== path.dirname(probe)) {
    try {
      const lst = fs.lstatSync(probe);
      if (lst.isSymbolicLink()) {
        throw new RunnerSecurityError(
          `SECURITY_BLOCK: Ancestor directory '${path.relative(rootReal, probe)}' is a symlink.`
        );
      }
      const ancestorReal = fs.realpathSync(probe);
      const ancRel = path.relative(rootReal, ancestorReal);
      if (ancRel.startsWith('..') || path.isAbsolute(ancRel)) {
        throw new RunnerSecurityError(
          `SECURITY_BLOCK: Ancestor directory escapes project root via symlink.`
        );
      }
      break;
    } catch (err) {
      if (err instanceof RunnerSecurityError) throw err;
      probe = path.dirname(probe);
    }
  }

  return candidate;
}

/**
 * Bounded regular-file text reader (fixes Audit M-5: checks stat.isFile() and size cap before readFileSync).
 */
export function readSafeBoundedTextFile(
  projectRoot: string,
  relPath: string,
  maxBytes = MAX_TEXT_REPORT_BYTES
): string {
  const safePath = resolveSafeProjectPath(projectRoot, relPath);
  const stat = fs.statSync(safePath);
  if (!stat.isFile()) {
    throw new RunnerSecurityError(`Target path is not a regular file: ${relPath}`);
  }
  if (stat.size > maxBytes) {
    throw new RunnerSecurityError(
      `File '${relPath}' (${stat.size} bytes) exceeds safe read cap (${maxBytes} bytes).`
    );
  }
  return fs.readFileSync(safePath, 'utf8');
}

export function hashFileSha256(
  projectRoot: string,
  relPath: string,
  role: PoiArtifactRef['role'] = 'build_output'
): PoiArtifactRef {
  const safePath = resolveSafeProjectPath(projectRoot, relPath);
  const stat = fs.statSync(safePath);
  if (!stat.isFile()) {
    throw new RunnerSecurityError(`Artifact path is not a regular file: ${relPath}`);
  }
  if (stat.size > MAX_ARTIFACT_HASH_BYTES) {
    throw new RunnerSecurityError(
      `Artifact '${relPath}' exceeds safe hashing cap (${MAX_ARTIFACT_HASH_BYTES} bytes).`
    );
  }
  const buf = fs.readFileSync(safePath);
  const sha256 = createHash('sha256').update(buf).digest('hex');
  const rootReal = fs.realpathSync(path.resolve(projectRoot));
  const normalizedRel = path.relative(rootReal, safePath).replace(/\\/g, '/');

  return {
    path: normalizedRel,
    sha256,
    sizeBytes: stat.size,
    role
  };
}

const SCAN_SECRET_RULES: Array<{ name: string; regex: RegExp }> = [
  { name: 'GitHub PAT', regex: /\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b/g },
  { name: 'OpenAI/Anthropic Key', regex: /\bsk-[A-Za-z0-9_-]{24,}\b/g },
  { name: 'Google API Key', regex: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { name: 'PEM Private Key', regex: /-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----/g },
  { name: 'Solana 64-byte Keypair Array', regex: /\[\s*\d{1,3}(\s*,\s*\d{1,3}){63}\s*\]/g }
];

const SCAN_SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  '.next',
  'out',
  'bin',
  'obj',
  '.secrets',
  '.aivolution',
  'data',
  '.wrangler'
]);

const BINARY_EXTS = new Set([
  '.png',
  '.jpg',
  '.jpeg',
  '.gif',
  '.ico',
  '.woff',
  '.woff2',
  '.zip',
  '.gz',
  '.exe',
  '.dll',
  '.so',
  '.pdf',
  '.mp4',
  '.lock'
]);

const REPO_SCANNER_SELF_PATHS = new Set([
  'scripts/secret-scan.ts',
  'packages/verify-cli/src/safeFs.ts',
  'packages/verify-cli/dist/safeFs.js'
]);

export function scanProjectForSecrets(
  projectRoot: string,
  subDir = '.'
): { filesScanned: number; findings: Array<{ file: string; rule: string }> } {
  const safeDir = resolveSafeProjectPath(projectRoot, subDir);
  const rootReal = fs.realpathSync(path.resolve(projectRoot));
  const findings: Array<{ file: string; rule: string }> = [];
  let filesScanned = 0;

  function walk(dir: string, depth: number): void {
    if (depth > 12 || filesScanned >= 2500) return;
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (SCAN_SKIP_DIRS.has(entry.name)) continue;
      if (isForbiddenSensitivePath(entry.name)) continue;
      const full = path.join(dir, entry.name);
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        walk(full, depth + 1);
      } else if (entry.isFile()) {
        const ext = path.extname(entry.name).toLowerCase();
        if (BINARY_EXTS.has(ext)) continue;
        const relNorm = path.relative(rootReal, full).replace(/\\/g, '/');
        // Audit H-2 fix: only skip exact canonical repo scanner source paths, never arbitrary files named safeFs.ts
        if (REPO_SCANNER_SELF_PATHS.has(relNorm)) continue;
        const stat = fs.statSync(full);
        if (stat.size > MAX_SCAN_FILE_BYTES) continue;
        filesScanned++;
        const content = fs.readFileSync(full, 'utf8');
        for (const rule of SCAN_SECRET_RULES) {
          rule.regex.lastIndex = 0;
          if (rule.regex.test(content)) {
            findings.push({
              file: relNorm,
              rule: rule.name
            });
          }
        }
      }
    }
  }

  walk(safeDir, 0);
  return { filesScanned, findings };
}
