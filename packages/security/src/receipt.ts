export interface ExecutionReceipt {
  receiptVersion: '1.0';
  taskId: string;
  agentId: string;
  provider: string;
  timestamp: string;
  inputHash: string;
  outputHash: string;
  receiptHash: string;
}

export interface QualityAttestation {
  deterministicChecksRun: number;
  deterministicChecksPassed: number;
  executionDurationMs: number;
  providerAttestation: string;
  schemaValidated: boolean;
  limitationsNotice: string;
}

export interface SignedExecutionReceiptV2 {
  receiptVersion: '2.0';
  taskId: string;
  orderId: string;
  agentId: string;
  provider: string;
  timestamp: string;
  inputHash: string;
  outputHash: string;
  qualityAttestation: QualityAttestation;
  payloadHash: string;
  signatureAlgorithm: 'Ed25519';
  signerKeyId: string;
  signerPublicKeySpkiBase64: string;
  signatureBase64: string;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function bytesToBase64(bytes: Uint8Array): string {
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(bytes).toString('base64');
  }
  let binary = '';
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]!);
  return btoa(binary);
}

function base64ToBytes(b64: string): Uint8Array {
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(b64, 'base64'));
  }
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

export async function sha256Hex(payload: string): Promise<string> {
  const encoded = new TextEncoder().encode(payload);
  const digest = await globalThis.crypto.subtle.digest('SHA-256', encoded);
  return bytesToHex(new Uint8Array(digest));
}

export async function createExecutionReceipt(params: {
  taskId: string;
  agentId: string;
  provider: string;
  input: string;
  output: string;
  timestamp?: string;
}): Promise<ExecutionReceipt> {
  const timestamp = params.timestamp ?? new Date().toISOString();
  const inputHash = await sha256Hex(params.input);
  const outputHash = await sha256Hex(params.output);
  const canonical = `1.0|${params.taskId}|${params.agentId}|${params.provider}|${timestamp}|${inputHash}|${outputHash}`;
  const receiptHash = await sha256Hex(canonical);
  return {
    receiptVersion: '1.0',
    taskId: params.taskId,
    agentId: params.agentId,
    provider: params.provider,
    timestamp,
    inputHash,
    outputHash,
    receiptHash
  };
}

export async function verifyExecutionReceipt(
  receipt: ExecutionReceipt,
  input: string,
  output: string
): Promise<boolean> {
  const expected = await createExecutionReceipt({
    taskId: receipt.taskId,
    agentId: receipt.agentId,
    provider: receipt.provider,
    input,
    output,
    timestamp: receipt.timestamp
  });
  return (
    expected.inputHash === receipt.inputHash &&
    expected.outputHash === receipt.outputHash &&
    expected.receiptHash === receipt.receiptHash
  );
}

export interface Ed25519KeyBundle {
  keyId: string;
  publicKeySpkiBase64: string;
  privateKey: CryptoKey;
  publicKey: CryptoKey;
}

/**
 * Generates an ephemeral Ed25519 keypair via WebCrypto (works in Node 22+ and modern browsers)
 * to cryptographically attest runtime authorship on Execution Receipts V2.0.
 */
export async function generateEd25519Signer(): Promise<Ed25519KeyBundle> {
  const pair = (await globalThis.crypto.subtle.generateKey(
    { name: 'Ed25519' },
    true,
    ['sign', 'verify']
  )) as CryptoKeyPair;
  const spki = new Uint8Array(await globalThis.crypto.subtle.exportKey('spki', pair.publicKey));
  const publicKeySpkiBase64 = bytesToBase64(spki);
  const keyId = `ed25519_${(await sha256Hex(publicKeySpkiBase64)).slice(0, 16)}`;
  return {
    keyId,
    publicKeySpkiBase64,
    privateKey: pair.privateKey,
    publicKey: pair.publicKey
  };
}

function canonicalPayloadV2(fields: {
  taskId: string;
  orderId: string;
  agentId: string;
  provider: string;
  signerKeyId: string;
  timestamp: string;
  inputHash: string;
  outputHash: string;
  qualityAttestation: QualityAttestation;
}): string {
  return JSON.stringify({
    v: '2.0',
    taskId: fields.taskId,
    orderId: fields.orderId,
    agentId: fields.agentId,
    provider: fields.provider,
    signerKeyId: fields.signerKeyId,
    timestamp: fields.timestamp,
    inputHash: fields.inputHash,
    outputHash: fields.outputHash,
    quality: {
      deterministicChecksPassed: fields.qualityAttestation.deterministicChecksPassed,
      deterministicChecksRun: fields.qualityAttestation.deterministicChecksRun,
      executionDurationMs: fields.qualityAttestation.executionDurationMs,
      limitationsNotice: fields.qualityAttestation.limitationsNotice,
      providerAttestation: fields.qualityAttestation.providerAttestation,
      schemaValidated: fields.qualityAttestation.schemaValidated
    }
  });
}

export async function createSignedExecutionReceiptV2(params: {
  signer: Ed25519KeyBundle;
  taskId: string;
  orderId: string;
  agentId: string;
  provider: string;
  input: string;
  output: string;
  qualityAttestation: QualityAttestation;
  timestamp?: string;
}): Promise<SignedExecutionReceiptV2> {
  const timestamp = params.timestamp ?? new Date().toISOString();
  const inputHash = await sha256Hex(params.input);
  const outputHash = await sha256Hex(params.output);
  const canonical = canonicalPayloadV2({
    taskId: params.taskId,
    orderId: params.orderId,
    agentId: params.agentId,
    provider: params.provider,
    signerKeyId: params.signer.keyId,
    timestamp,
    inputHash,
    outputHash,
    qualityAttestation: params.qualityAttestation
  });
  const payloadHash = await sha256Hex(canonical);
  const sigBuffer = await globalThis.crypto.subtle.sign(
    { name: 'Ed25519' },
    params.signer.privateKey,
    new TextEncoder().encode(canonical)
  );
  return {
    receiptVersion: '2.0',
    taskId: params.taskId,
    orderId: params.orderId,
    agentId: params.agentId,
    provider: params.provider,
    timestamp,
    inputHash,
    outputHash,
    qualityAttestation: params.qualityAttestation,
    payloadHash,
    signatureAlgorithm: 'Ed25519',
    signerKeyId: params.signer.keyId,
    signerPublicKeySpkiBase64: params.signer.publicKeySpkiBase64,
    signatureBase64: bytesToBase64(new Uint8Array(sigBuffer))
  };
}

/**
 * Fail-closed Ed25519 receipt verifier (fixes M-1): requires trusted expectedSignerPublicKeySpkiBase64,
 * verifies signerKeyId binding against SPKI hash, and verifies Ed25519 signature over canonical payload.
 */
export async function verifySignedExecutionReceiptV2(
  receipt: SignedExecutionReceiptV2,
  input: string,
  output: string,
  expectedSignerPublicKeySpkiBase64: string
): Promise<{
  valid: boolean;
  integrityOk: boolean;
  signatureOk: boolean;
  signerTrusted: boolean;
  reason: string;
}> {
  if (!expectedSignerPublicKeySpkiBase64 || expectedSignerPublicKeySpkiBase64.trim().length < 20) {
    return {
      valid: false,
      integrityOk: false,
      signatureOk: false,
      signerTrusted: false,
      reason: 'FAIL-CLOSED: Trusted runtime public key is required to verify Ed25519 authorship.'
    };
  }

  const inputHash = await sha256Hex(input);
  const outputHash = await sha256Hex(output);
  const expectedKeyId = `ed25519_${(await sha256Hex(receipt.signerPublicKeySpkiBase64)).slice(0, 16)}`;
  const keyIdBound = receipt.signerKeyId === expectedKeyId;

  const canonical = canonicalPayloadV2({
    taskId: receipt.taskId,
    orderId: receipt.orderId,
    agentId: receipt.agentId,
    provider: receipt.provider,
    signerKeyId: receipt.signerKeyId,
    timestamp: receipt.timestamp,
    inputHash: receipt.inputHash,
    outputHash: receipt.outputHash,
    qualityAttestation: receipt.qualityAttestation
  });
  const payloadHash = await sha256Hex(canonical);
  const integrityOk =
    keyIdBound &&
    inputHash === receipt.inputHash &&
    outputHash === receipt.outputHash &&
    payloadHash === receipt.payloadHash;

  const signerTrusted = receipt.signerPublicKeySpkiBase64 === expectedSignerPublicKeySpkiBase64;

  let signatureOk = false;
  try {
    const pubKey = await globalThis.crypto.subtle.importKey(
      'spki',
      base64ToBytes(receipt.signerPublicKeySpkiBase64) as BufferSource,
      { name: 'Ed25519' },
      false,
      ['verify']
    );
    signatureOk = await globalThis.crypto.subtle.verify(
      { name: 'Ed25519' },
      pubKey,
      base64ToBytes(receipt.signatureBase64) as BufferSource,
      new TextEncoder().encode(canonical)
    );
  } catch {
    signatureOk = false;
  }

  const valid = integrityOk && signatureOk && signerTrusted;
  const reason = valid
    ? 'Ed25519 authorship signature and SHA-256 input/output/quality digests verified.'
    : !integrityOk
      ? 'Input, output, or quality attestation hash mismatch (tampering detected).'
      : !signerTrusted
        ? 'Signature valid for key, but signer public key does NOT match trusted runtime authority.'
        : 'Invalid Ed25519 cryptographic signature.';

  return { valid, integrityOk, signatureOk, signerTrusted, reason };
}
