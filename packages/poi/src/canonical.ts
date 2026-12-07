import { MerkleProofStep } from './types.js';

const MAX_CANONICAL_DEPTH = 24;
const MAX_MERKLE_PROOF_DEPTH = 64;
const STRICT_BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, '0');
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  if (!/^[0-9a-fA-F]*$/.test(hex) || hex.length % 2 !== 0) {
    throw new Error('Invalid hex string');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToBase64(bytes: Uint8Array): string {
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(bytes).toString('base64');
  }
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary);
}

/**
 * Strict canonical Base64 decoder (fixes Audit C-2):
 * Rejects whitespace, invalid chars, and non-canonical padding by verifying exact round-trip encoding.
 */
export function base64ToBytes(b64: string): Uint8Array {
  if (typeof b64 !== 'string' || b64.length === 0 || b64.length % 4 !== 0 || !STRICT_BASE64_RE.test(b64)) {
    throw new Error('Non-canonical or malformed Base64 input rejected.');
  }
  let out: Uint8Array;
  if (typeof Buffer !== 'undefined') {
    out = new Uint8Array(Buffer.from(b64, 'base64'));
  } else {
    const binary = atob(b64);
    out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      out[i] = binary.charCodeAt(i);
    }
  }
  if (bytesToBase64(out) !== b64) {
    throw new Error('Non-canonical Base64 padding or trailing bits rejected.');
  }
  return out;
}

export function randomHex(byteLength = 16): string {
  const buf = new Uint8Array(byteLength);
  globalThis.crypto.getRandomValues(buf);
  return bytesToHex(buf);
}

export async function sha256Hex(payload: string | Uint8Array): Promise<string> {
  const bytes = typeof payload === 'string' ? new TextEncoder().encode(payload) : payload;
  const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes as BufferSource);
  return bytesToHex(new Uint8Array(digest));
}

/**
 * RFC-8785 / JCS deterministic canonical JSON serialization (fixes Audit H-4):
 * Normalizes keys to NFC BEFORE sorting, rejects duplicate post-NFC keys,
 * enforces recursion depth cap, and rejects non-finite numbers.
 */
export function canonicalizeJson(value: unknown, depth = 0): string {
  if (depth > MAX_CANONICAL_DEPTH) {
    throw new Error(`Canonical JSON depth exceeded maximum (${MAX_CANONICAL_DEPTH}).`);
  }
  if (value === null) return 'null';
  const t = typeof value;
  if (t === 'boolean') return value ? 'true' : 'false';
  if (t === 'number') {
    if (!Number.isFinite(value as number)) {
      throw new Error('Non-finite numbers (NaN/Infinity) are forbidden in canonical AIP payloads.');
    }
    return Object.is(value, -0) ? '0' : JSON.stringify(value);
  }
  if (t === 'string') {
    return JSON.stringify((value as string).normalize('NFC'));
  }
  if (Array.isArray(value)) {
    const items = value.map((item) =>
      item === undefined ? 'null' : canonicalizeJson(item, depth + 1)
    );
    return `[${items.join(',')}]`;
  }
  if (t === 'object') {
    const obj = value as Record<string, unknown>;
    const normalizedEntries: Array<[string, unknown]> = [];
    const seenNormalized = new Set<string>();
    for (const rawKey of Object.keys(obj)) {
      const val = obj[rawKey];
      if (val === undefined) continue;
      const nfcKey = rawKey.normalize('NFC');
      if (seenNormalized.has(nfcKey)) {
        throw new Error(`Canonical JSON key collision after Unicode NFC normalization: '${nfcKey}'.`);
      }
      seenNormalized.add(nfcKey);
      normalizedEntries.push([nfcKey, val]);
    }
    normalizedEntries.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    const pairs = normalizedEntries.map(
      ([k, v]) => `${JSON.stringify(k)}:${canonicalizeJson(v, depth + 1)}`
    );
    return `{${pairs.join(',')}}`;
  }
  throw new Error(`Unsupported value type in canonical JSON: ${t}`);
}

/**
 * DSSE v1 Pre-Authentication Encoding (PAE) per secure-systems-lab/dsse specification:
 * "DSSEv1 " + LEN(type) + " " + type + " " + LEN(body) + " " + body
 */
export function dssePreAuthEncode(payloadType: string, payloadBytes: Uint8Array): Uint8Array {
  const encoder = new TextEncoder();
  const typeBytes = encoder.encode(payloadType);
  const prefix = encoder.encode(`DSSEv1 ${typeBytes.length} ${payloadType} ${payloadBytes.length} `);
  const out = new Uint8Array(prefix.length + payloadBytes.length);
  out.set(prefix, 0);
  out.set(payloadBytes, prefix.length);
  return out;
}

export interface PoiEd25519Signer {
  keyId: string;
  publicKeySpkiBase64: string;
  privateKey: CryptoKey;
  publicKey: CryptoKey;
}

/**
 * Derives canonical keyId strictly from decoded SPKI DER bytes (fixes Audit C-2),
 * preventing non-canonical Base64 whitespace/padding from bypassing key revocation.
 */
export async function deriveAipKeyId(publicKeySpkiBase64: string): Promise<string> {
  const spkiBytes = base64ToBytes(publicKeySpkiBase64);
  if (spkiBytes.length < 32 || spkiBytes.length > 128) {
    throw new Error('Invalid Ed25519 SPKI key byte length.');
  }
  return `aiv_ed25519_${(await sha256Hex(spkiBytes)).slice(0, 16)}`;
}

export async function generatePoiSigner(): Promise<PoiEd25519Signer> {
  const pair = (await globalThis.crypto.subtle.generateKey(
    { name: 'Ed25519' },
    true,
    ['sign', 'verify']
  )) as CryptoKeyPair;
  const spki = new Uint8Array(await globalThis.crypto.subtle.exportKey('spki', pair.publicKey));
  const publicKeySpkiBase64 = bytesToBase64(spki);
  const keyId = await deriveAipKeyId(publicKeySpkiBase64);
  return {
    keyId,
    publicKeySpkiBase64,
    privateKey: pair.privateKey,
    publicKey: pair.publicKey
  };
}

export async function exportPoiSignerPkcs8Base64(signer: PoiEd25519Signer): Promise<string> {
  const pkcs8 = new Uint8Array(await globalThis.crypto.subtle.exportKey('pkcs8', signer.privateKey));
  return bytesToBase64(pkcs8);
}

export async function importPoiSignerFromPkcs8(
  pkcs8Base64: string,
  publicKeySpkiBase64: string
): Promise<PoiEd25519Signer> {
  const privateKey = await globalThis.crypto.subtle.importKey(
    'pkcs8',
    base64ToBytes(pkcs8Base64) as BufferSource,
    { name: 'Ed25519' },
    true,
    ['sign']
  );
  const publicKey = await globalThis.crypto.subtle.importKey(
    'spki',
    base64ToBytes(publicKeySpkiBase64) as BufferSource,
    { name: 'Ed25519' },
    true,
    ['verify']
  );
  const keyId = await deriveAipKeyId(publicKeySpkiBase64);
  return { keyId, publicKeySpkiBase64, privateKey, publicKey };
}

export async function signEd25519Bytes(
  privateKey: CryptoKey,
  messageBytes: Uint8Array
): Promise<string> {
  const sig = await globalThis.crypto.subtle.sign(
    { name: 'Ed25519' },
    privateKey,
    messageBytes as BufferSource
  );
  return bytesToBase64(new Uint8Array(sig));
}

export async function verifyEd25519Bytes(
  publicKeySpkiBase64: string,
  messageBytes: Uint8Array,
  signatureBase64: string
): Promise<boolean> {
  try {
    const pubKey = await globalThis.crypto.subtle.importKey(
      'spki',
      base64ToBytes(publicKeySpkiBase64) as BufferSource,
      { name: 'Ed25519' },
      false,
      ['verify']
    );
    return await globalThis.crypto.subtle.verify(
      { name: 'Ed25519' },
      pubKey,
      base64ToBytes(signatureBase64) as BufferSource,
      messageBytes as BufferSource
    );
  } catch {
    return false;
  }
}

/**
 * Second-preimage resistant SHA-256 Merkle tree (0x00 leaf prefix, 0x01 internal node prefix).
 */
async function hashMerkleLeaf(leafHex: string): Promise<string> {
  const raw = hexToBytes(leafHex);
  const prefixed = new Uint8Array(raw.length + 1);
  prefixed[0] = 0x00;
  prefixed.set(raw, 1);
  return sha256Hex(prefixed);
}

async function hashMerkleNode(leftHex: string, rightHex: string): Promise<string> {
  const l = hexToBytes(leftHex);
  const r = hexToBytes(rightHex);
  const buf = new Uint8Array(1 + l.length + r.length);
  buf[0] = 0x01;
  buf.set(l, 1);
  buf.set(r, 1 + l.length);
  return sha256Hex(buf);
}

export interface MerkleBatchTree {
  merkleRoot: string;
  leafHashes: string[];
  proofs: Record<string, MerkleProofStep[]>;
}

export async function buildMerkleBatch(rawItemSha256HexList: string[]): Promise<MerkleBatchTree> {
  if (rawItemSha256HexList.length === 0) {
    throw new Error('Cannot build Merkle batch from empty leaf list.');
  }
  for (const h of rawItemSha256HexList) {
    if (!/^[0-9a-f]{64}$/i.test(h)) {
      throw new Error(`Invalid SHA-256 hex leaf: ${h}`);
    }
  }

  const leaves = await Promise.all(rawItemSha256HexList.map((h) => hashMerkleLeaf(h.toLowerCase())));
  const levels: string[][] = [leaves];

  while (levels[levels.length - 1]!.length > 1) {
    const prev = levels[levels.length - 1]!;
    const next: string[] = [];
    for (let i = 0; i < prev.length; i += 2) {
      const left = prev[i]!;
      const right = prev[i + 1] ?? left;
      next.push(await hashMerkleNode(left, right));
    }
    levels.push(next);
  }

  const merkleRoot = levels[levels.length - 1]![0]!;
  const proofs: Record<string, MerkleProofStep[]> = {};

  for (let leafIdx = 0; leafIdx < leaves.length; leafIdx++) {
    const rawKey = rawItemSha256HexList[leafIdx]!.toLowerCase();
    const steps: MerkleProofStep[] = [];
    let idx = leafIdx;
    for (let lvl = 0; lvl < levels.length - 1; lvl++) {
      const nodes = levels[lvl]!;
      const isRight = idx % 2 === 1;
      const siblingIdx = isRight ? idx - 1 : idx + 1;
      const siblingHash = nodes[siblingIdx] ?? nodes[idx]!;
      steps.push({ position: isRight ? 'left' : 'right', hash: siblingHash });
      idx = Math.floor(idx / 2);
    }
    proofs[rawKey] = steps;
  }

  return { merkleRoot, leafHashes: leaves, proofs };
}

export async function verifyMerkleInclusion(
  rawItemSha256Hex: string,
  merkleProof: MerkleProofStep[],
  expectedRootHex: string
): Promise<boolean> {
  if (
    !Array.isArray(merkleProof) ||
    merkleProof.length > MAX_MERKLE_PROOF_DEPTH ||
    !/^[0-9a-f]{64}$/i.test(rawItemSha256Hex) ||
    !/^[0-9a-f]{64}$/i.test(expectedRootHex)
  ) {
    return false;
  }
  let current = await hashMerkleLeaf(rawItemSha256Hex.toLowerCase());
  for (const step of merkleProof) {
    if (
      !step ||
      (step.position !== 'left' && step.position !== 'right') ||
      typeof step.hash !== 'string' ||
      !/^[0-9a-f]{64}$/i.test(step.hash)
    ) {
      return false;
    }
    current =
      step.position === 'left'
        ? await hashMerkleNode(step.hash.toLowerCase(), current)
        : await hashMerkleNode(current, step.hash.toLowerCase());
  }
  return current === expectedRootHex.toLowerCase();
}
