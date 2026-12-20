/**
 * Side-effect-free Ed25519 crypto helpers shared between index.ts and tests.
 *
 * No environment reads, no process.exit calls — pure crypto operations only.
 * Import this module freely from test code without triggering server startup.
 */

import {
  createPrivateKey,
  createPublicKey,
  createHash,
  sign as cryptoSign,
  verify as cryptoVerify,
} from "node:crypto";

export type PrivateKeyObject = ReturnType<typeof createPrivateKey>;

// Ed25519 SPKI DER prefix (12 bytes): ASN.1 SubjectPublicKeyInfo header for Ed25519.
const SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

/**
 * Reconstruct an SPKI PEM public key from the raw 32-byte Ed25519 public key hex.
 * Mirrors the on-chain `public_key` field format used by the WaxSeal API.
 */
export function rawKeyHexToPem(rawHex: string): string {
  const rawBuf = Buffer.from(rawHex, "hex");
  const spkiDer = Buffer.concat([SPKI_PREFIX, rawBuf]);
  const b64 = spkiDer.toString("base64");
  return `-----BEGIN PUBLIC KEY-----\n${b64}\n-----END PUBLIC KEY-----`;
}

/**
 * Derive the WaxSeal fingerprint from a public key PEM.
 * Fingerprint = SHA-256(raw 32-byte Ed25519 public key).
 */
export function pemToFingerprint(publicKeyPem: string): string {
  const pubKey = createPublicKey({ key: publicKeyPem, format: "pem" });
  const spkiDer = Buffer.from(pubKey.export({ type: "spki", format: "der" }));
  const rawKey = spkiDer.subarray(12);
  return createHash("sha256").update(rawKey).digest("hex");
}

/**
 * Derive the WaxSeal fingerprint directly from a private key object.
 * Fingerprint = SHA-256(raw 32-byte Ed25519 public key extracted from the private key).
 */
export function deriveFingerprint(privKey: PrivateKeyObject): string {
  const pubKey = createPublicKey(privKey);
  const spkiDer = Buffer.from(pubKey.export({ type: "spki", format: "der" }));
  const rawKey = spkiDer.subarray(12);
  return createHash("sha256").update(rawKey).digest("hex");
}

/**
 * Sign `content` with the given Ed25519 private key.
 * The content is first hashed with SHA-256; the 32-byte digest is what gets signed.
 * Returns a base64-encoded Ed25519 signature (64 bytes → 88 base64 chars).
 */
export function signContent(privKey: PrivateKeyObject, content: string): string {
  const contentHash = createHash("sha256").update(content).digest();
  const sig = cryptoSign(null, contentHash, privKey);
  return sig.toString("base64");
}

/**
 * Verify a base64 Ed25519 signature against a public key PEM.
 * The content is hashed with SHA-256 before verification, matching signContent.
 * Returns true only when the signature is cryptographically valid.
 */
export function verifySignatureWithPem(
  publicKeyPem: string,
  content: string,
  signatureB64: string,
): boolean {
  const pubKey = createPublicKey({ key: publicKeyPem, format: "pem" });
  const contentHash = createHash("sha256").update(content).digest();
  const sigBuf = Buffer.from(signatureB64, "base64");
  return cryptoVerify(null, contentHash, pubKey, sigBuf);
}
