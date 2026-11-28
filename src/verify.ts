const VERIFY_URL = "https://api.waxseal.id/verify/seal";

export interface VerifyOptions {
  /** 64-character hex fingerprint of the seal to verify. */
  fingerprint: string;
  /** Ed25519 public key in PEM format, required for signed verification. */
  publicKeyPem?: string;
  /** Message the seal holder signed, required for signed verification. */
  message?: string;
  /** Base64url signature over the message, required for signed verification. */
  signature?: string;
}

export interface VerifyResult {
  valid: boolean;
  fingerprint: string;
  onChain: boolean;
  chain?: "ethereum" | "base" | "polygon" | "bsc";
  walletAddress?: string;
  displayName?: string;
  publicKeyConfirmed?: boolean;
  signatureValid?: boolean;
  verifiedAt?: string;
  error?: string;
}

interface ApiVerifyResult {
  valid?: unknown;
  fingerprint?: unknown;
  onChain?: unknown;
  chain?: { key?: unknown };
  owner?: unknown;
  displayName?: unknown;
  publicKeyVerified?: unknown;
}

function isSupportedChain(chain: unknown): chain is NonNullable<VerifyResult["chain"]> {
  return chain === "ethereum" || chain === "base" || chain === "polygon" || chain === "bsc";
}

/**
 * Look up a WaxSeal fingerprint on chain, or verify a signed message.
 * When verifying a signature, check onChain separately if your policy requires a registered seal.
 */
export async function verifySeal(options: VerifyOptions): Promise<VerifyResult> {
  const { fingerprint, publicKeyPem, message, signature } = options;
  const failure = (error: string): VerifyResult => ({ valid: false, fingerprint, onChain: false, error });

  if (!/^[0-9a-f]{64}$/i.test(fingerprint)) {
    return failure("Invalid fingerprint — expected 64 hex characters.");
  }

  const signed = publicKeyPem !== undefined || message !== undefined || signature !== undefined;
  if (signed && (
    typeof publicKeyPem !== "string" || !publicKeyPem.trim() ||
    typeof message !== "string" ||
    typeof signature !== "string" || !signature.trim()
  )) {
    return failure("Signed verification requires publicKeyPem, message, and signature.");
  }

  const normalizedFingerprint = fingerprint.toLowerCase();
  try {
    const res = await fetch(VERIFY_URL, {
      method: "POST",
      redirect: "error",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ fingerprint: normalizedFingerprint, publicKeyPem, message, signature }),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => null) as { error?: unknown } | null;
      return failure(typeof err?.error === "string" ? err.error : `HTTP ${res.status}`);
    }

    const data = await res.json().catch(() => null) as ApiVerifyResult | null;
    if (
      typeof data?.valid !== "boolean" ||
      typeof data.onChain !== "boolean" ||
      data.fingerprint !== normalizedFingerprint ||
      (signed && typeof data.publicKeyVerified !== "boolean")
    ) {
      return failure("Unexpected WaxSeal verification response.");
    }

    const result: VerifyResult = { valid: data.valid, fingerprint: normalizedFingerprint, onChain: data.onChain };
    const chain = data.chain?.key;
    if (isSupportedChain(chain)) result.chain = chain;
    if (typeof data.owner === "string") result.walletAddress = data.owner;
    if (typeof data.displayName === "string") result.displayName = data.displayName;
    if (typeof data.publicKeyVerified === "boolean") result.publicKeyConfirmed = data.publicKeyVerified;
    if (signed) {
      result.signatureValid = data.valid && data.publicKeyVerified === true;
      result.valid = result.signatureValid;
    }
    return result;
  } catch (err) {
    return failure(err instanceof Error ? err.message : "WaxSeal verification request failed.");
  }
}
