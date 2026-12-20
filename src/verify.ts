/**
 * @waxseal/verify — Verify Wax Seal Ed25519 identities locally and on-chain.
 *
 * Works in Node.js 22+ and all modern browsers (uses WebCrypto API).
 * Zero external dependencies.
 *
 * @example
 * ```ts
 * import { verifySeal } from '@waxseal/verify';
 *
 * const result = await verifySeal({
 *   fingerprint: 'a1b2c3d4...',   // 64-char hex SHA-256(raw Ed25519 public key)
 *   publicKeyPem: '-----BEGIN PUBLIC KEY-----\n...',
 *   message: 'I authored this post.',
 *   signature: 'base64url-encoded-ed25519-sig',
 * });
 *
 * if (result.valid && result.onChain) {
 *   console.log('Verified:', result.displayName, 'on', result.chain?.name);
 * }
 * ```
 */

const DEFAULT_API_BASE = 'https://api.waxseal.id';

// ─── Public types ─────────────────────────────────────────────────────────────

export interface SealChain {
  name: string;
  chainId: number;
  key: string;
}

export interface VerifyResult {
  /** Local signature validity, or registry membership for lookup-only calls. */
  valid: boolean;
  /** Fingerprint is minted on-chain on at least one supported chain. */
  onChain: boolean;
  /** Normalized 64-char hex fingerprint. */
  fingerprint: string;
  /** Last 16 hex chars of fingerprint, uppercased — human-readable key identifier. */
  keyId: string;
  /** Display name from the on-chain SealRecord (if minted). */
  displayName?: string;
  /** Wallet address that owns the NFT. */
  owner?: string;
  /** Unix timestamp (seconds) when the seal was minted. */
  mintedAt?: number;
  /** Chain where the seal was found. */
  chain?: SealChain;
  /** Whether the provided publicKeyPem hashes to the claimed fingerprint. */
  publicKeyVerified?: boolean;
  /** Human-readable error message if verification failed. */
  error?: string;
}

export interface VerifyParams {
  /** 64-char hex fingerprint (SHA-256 of raw Ed25519 public key). 0x prefix is optional. */
  fingerprint: string;
  /** PEM-encoded Ed25519 public key. Required for local signature verification. */
  publicKeyPem?: string;
  /** The signed message (plain string). Required for local signature verification. */
  message?: string | Uint8Array;
  /** Base64url-encoded Ed25519 signature. Required for local signature verification. */
  signature?: string;
  /** Preferred chain key (e.g. "bsc", "base"). Speeds up the on-chain lookup. */
  chain?: string;
  /** Override the API base URL. Defaults to https://api.waxseal.id */
  apiBase?: string;
}

// ─── Internal helpers ─────────────────────────────────────────────────────────

function normalizeFingerprint(fp: string): string {
  return fp.replace(/^0x/i, '').toLowerCase();
}

function getCrypto(): Crypto {
  if (typeof globalThis !== 'undefined' && globalThis.crypto?.subtle) {
    return globalThis.crypto;
  }
  throw new Error('@waxseal/verify requires WebCrypto (Node.js ≥22 or a modern browser).');
}

/** Decode base64url → Uint8Array<ArrayBuffer> (no external dependency). */
function decodeBase64url(b64url: string): Uint8Array<ArrayBuffer> {
  const padded = b64url.replace(/-/g, '+').replace(/_/g, '/');
  const extra = padded.length % 4;
  const full = extra ? padded + '='.repeat(4 - extra) : padded;
  const raw = atob(full);
  const arr = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) arr[i] = raw.charCodeAt(i);
  return arr;
}

/** Decode PEM public key → raw DER bytes (Uint8Array<ArrayBuffer>). */
function pemToDer(pem: string): Uint8Array<ArrayBuffer> {
  const b64 = pem.replace(/-----[^-]+-----/g, '').replace(/\s/g, '');
  const raw = atob(b64);
  const arr = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) arr[i] = raw.charCodeAt(i);
  return arr;
}

/** SHA-256(der) → 64-char lowercase hex string. */
async function sha256Hex(der: Uint8Array<ArrayBuffer>): Promise<string> {
  const crypto = getCrypto();
  const hash = await crypto.subtle.digest('SHA-256', der);
  return Array.from(new Uint8Array(hash))
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

// ─── Core exports ─────────────────────────────────────────────────────────────

/**
 * Compute the Wax Seal fingerprint from a PEM-encoded Ed25519 public key.
 * fingerprint = hex(SHA-256(raw 32-byte public key))
 */
export async function computeFingerprint(publicKeyPem: string): Promise<string> {
  const subtle = getCrypto().subtle;
  const key = await subtle.importKey('spki', pemToDer(publicKeyPem), 'Ed25519', true, ['verify']);
  return sha256Hex(new Uint8Array(await subtle.exportKey('raw', key)));
}

/** Only for migrating v1 identifiers and comparing standalone SPKI fingerprints. */
export async function computeSpkiFingerprint(publicKeyPem: string) {
  return sha256Hex(pemToDer(publicKeyPem));
}

/**
 * Verify an Ed25519 signature locally using the WebCrypto API.
 * Does NOT make any network requests.
 *
 * @param publicKeyPem  PEM-encoded Ed25519 public key
 * @param message       The original signed message string
 * @param signature     Base64url-encoded Ed25519 signature
 */
export async function verifySignatureLocal(
  publicKeyPem: string,
  message: string | Uint8Array,
  signature: string,
): Promise<boolean> {
  try {
    const crypto = getCrypto();
    const der = pemToDer(publicKeyPem);

    const key = await crypto.subtle.importKey(
      'spki',
      der,
      { name: 'Ed25519' },
      false,
      ['verify'],
    );

    const sigBytes = decodeBase64url(signature);
    const msgBytes = typeof message === "string" ? new TextEncoder().encode(message) : new Uint8Array(message);

    return await crypto.subtle.verify('Ed25519', key, sigBytes, msgBytes);
  } catch {
    return false;
  }
}

/**
 * Check whether a fingerprint is minted on-chain by querying the Wax Seal API.
 * Returns the identity data (displayName, owner, chain, mintedAt) if found.
 */
export async function checkOnChain(
  fingerprint: string,
  options?: { apiBase?: string; chain?: string },
): Promise<VerifyResult> {
  const api = (options?.apiBase ?? DEFAULT_API_BASE).replace(/\/$/, '');
  const fp = normalizeFingerprint(fingerprint);

  try {
    if (!/^[a-f0-9]{64}$/.test(fp)) throw new Error("Invalid fingerprint");
    const res = await fetch(`${api}/api/verify/seal`, {
      method: 'POST', redirect: 'error', signal: AbortSignal.timeout(8000),
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fingerprint: fp,
        ...(options?.chain ? { chain: options.chain } : {}),
      }),
    });

    if (!res.ok) {
      return {
        valid: false,
        onChain: false,
        fingerprint: fp,
        keyId: fp.slice(-16).toUpperCase(),
        error: `API returned ${res.status}`,
      };
    }

    const data = await res.json() as VerifyResult;
    if (normalizeFingerprint(data.fingerprint) !== fp || typeof data.onChain !== 'boolean' || typeof data.valid !== 'boolean')
      throw new Error("Unexpected registry response");
    return { ...data, fingerprint: fp, keyId: fp.slice(-16).toUpperCase(), valid: data.onChain && data.valid };
  } catch (err) {
    return {
      valid: false,
      onChain: false,
      fingerprint: fp,
      keyId: fp.slice(-16).toUpperCase(),
      error: `Registry lookup failed: ${(err as Error).message}`,
    };
  }
}

/**
 * Full Wax Seal verification:
 * 1. If publicKeyPem + message + signature are provided → verify Ed25519 locally.
 * 2. Confirm the fingerprint is minted on-chain via the API.
 * 3. Return combined result.
 *
 * Omit message/signature to do an on-chain-only lookup.
 */
export async function verifySeal(params: VerifyParams): Promise<VerifyResult> {
  const fp = normalizeFingerprint(params.fingerprint);
  const keyId = fp.slice(-16).toUpperCase();

  const result: VerifyResult = { valid: false, onChain: false, fingerprint: fp, keyId };

  const {publicKeyPem, message, signature} = params;
  const lookup = () => checkOnChain(fp, {apiBase:params.apiBase, chain:params.chain});
  if (publicKeyPem === undefined && message === undefined && signature === undefined) return lookup();
  if (!publicKeyPem || !signature || !(typeof message === 'string' || message instanceof Uint8Array))
    return {...result, error:'Provide publicKeyPem, message and signature together.'};
  try {
    result.publicKeyVerified = await computeFingerprint(publicKeyPem) === fp;
  } catch { result.publicKeyVerified = false; }
  if (!result.publicKeyVerified) return {...result, error:'Fingerprint mismatch or invalid key.'};
  if (!await verifySignatureLocal(publicKeyPem, message, signature))
    return {...result, error:'Invalid signature.'};
  const metadata = await lookup();
  return {...metadata, publicKeyVerified:true, valid:true};
}

// ─── Document signing (method D) ──────────────────────────────────────────────

export interface VerifyDocumentParams {
  /** The document to verify: file bytes (Uint8Array/ArrayBuffer) or a text string. */
  document: BufferSource | string;
  /** Default hex text. Use bytes for MCP raw digest signatures. */
  signatureFormat?: 'hex' | 'bytes';
  /** 64-char hex fingerprint of the signing identity. 0x prefix optional. */
  fingerprint: string;
  /** PEM-encoded Ed25519 public key of the signer. */
  publicKeyPem: string;
  /** Base64url Ed25519 signature over the selected SHA-256 representation of the document. */
  signature: string;
  /** Preferred chain key (e.g. "bsc", "base"). Speeds up the on-chain lookup. */
  chain?: string;
  /** Override the API base URL. Defaults to https://api.waxseal.id */
  apiBase?: string;
}

export interface DocumentVerifyResult extends VerifyResult {
  /** Lowercase hex SHA-256 of the document bytes. */
  documentHash: string;
}

/**
 * Compute the canonical Wax Seal document hash: lowercase hex SHA-256 of the
 * document bytes. Use the same signatureFormat at both ends
 * so verification is deterministic across platforms.
 *
 * @example
 * ```ts
 * const hash = await hashDocument(await file.arrayBuffer());
 * // sign `hash` (the hex string) with the seal's Ed25519 private key
 * ```
 */
export async function hashDocument(document: BufferSource | string): Promise<string> {
  const bytes: BufferSource =
    typeof document === 'string' ? new TextEncoder().encode(document) : document;
  const crypto = getCrypto();
  const hash = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(hash))
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

/** Detached digest signatures only. Use the WaxSeal proof verifier for signed statements. */
export async function verifyDocument(
  params: VerifyDocumentParams,
): Promise<DocumentVerifyResult> {
  const documentHash = await hashDocument(params.document);
  const fp = normalizeFingerprint(params.fingerprint);

  // A document proof is meaningless without a signature — never fall back to
  // on-chain-only existence (that would report valid:true for any minted seal).
  if (!params.publicKeyPem || !params.signature || !['hex','bytes'].includes(params.signatureFormat ?? 'hex')) {
    return {
      valid: false,
      onChain: false,
      fingerprint: fp,
      keyId: fp.slice(-16).toUpperCase(),
      documentHash,
      error: 'Invalid document verification parameters.',
    };
  }

  const result = await verifySeal({
    fingerprint: params.fingerprint,
    publicKeyPem: params.publicKeyPem,
    message: params.signatureFormat === 'bytes'
      ? Uint8Array.from(documentHash.match(/../g)!, b => parseInt(b, 16)) : documentHash,
    signature: params.signature,
    chain: params.chain,
    apiBase: params.apiBase,
  });
  return { ...result, documentHash };
}

/**
 * Create a verifier bound to a custom API base URL.
 * Useful for self-hosted or staging deployments.
 *
 * @example
 * ```ts
 * const verifier = createVerifier('https://my-api.example.com');
 * const result = await verifier.verifySeal({ fingerprint: '...', message: '...', signature: '...' });
 * ```
 */
export function createVerifier(apiBase: string) {
  return {
    verifySeal:   (params: Omit<VerifyParams, 'apiBase'>) => verifySeal({ ...params, apiBase }),
    checkOnChain: (fp: string, opts?: { chain?: string }) => checkOnChain(fp, { ...opts, apiBase }),
    verifyDocument: (params: Omit<VerifyDocumentParams, 'apiBase'>) => verifyDocument({ ...params, apiBase }),
    computeFingerprint,
    computeSpkiFingerprint,
    hashDocument,
    verifySignatureLocal,
  };
}
