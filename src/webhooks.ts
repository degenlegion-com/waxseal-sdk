import { createPublicKey, verify } from 'node:crypto';

export interface WebhookKey {
  key_id: string;
  algorithm: 'ES384' | 'Ed25519';
  version: 2 | 1;
  public_key_pem: string;
  status: 'active' | 'overlap';
  created_at: string;
  overlap_at: string | null;
  retired_at: string | null;
}
export interface WebhookKeys { version: 2; keys: WebhookKey[] }
export interface WebhookOptions {
  body: Uint8Array;
  headers: Headers | Record<string, string | string[] | undefined>;
  /** Supply a fresh document from the configured issuer, never from the request. */
  keys: WebhookKeys;
  allowLegacyOverlap?: boolean;
}
export interface VerifiedAttempt {
  keyId: string;
  timestamp: number;
  nonce: string;
  /** Transport metadata only. The signature covers timestamp, nonce and body. */
  deliveryId: string;
}
export const discoveryUrl = 'https://api.waxseal.id/.well-known/waxseal-webhook-keys.json';

export async function fetchWebhookKeys(): Promise<WebhookKeys> {
  const response = await fetch(discoveryUrl, { redirect: 'error', signal: AbortSignal.timeout(5000) });
  if (!response.ok) throw new Error('Webhook key discovery unavailable');
  const keys = await response.json() as WebhookKeys;
  if (keys?.version !== 2 || !Array.isArray(keys.keys) || !keys.keys.length)
    throw new Error('Unexpected discovery document');
  return keys;
}

function header(headers: WebhookOptions['headers'], name: string): string {
  if (typeof Headers !== 'undefined' && headers instanceof Headers) return headers.get(name) ?? '';
  const fields = Object.entries(headers).filter(([k]) => k.toLowerCase() === name);
  return fields.length === 1 && typeof fields[0][1] === 'string' ? fields[0][1] : '';
}

/** Signature and freshness only. Use acceptWebhook for replay protection. */
export function verifyWebhookSignature(options: WebhookOptions): VerifiedAttempt | null {
  try {
    const { body, headers, keys } = options;
    if (!(body instanceof Uint8Array) || keys.version !== 2 || !Array.isArray(keys.keys)) return null;
    const get = (name: string) => header(headers, 'x-webhook-' + name);
    const keyId = get('key-id'), nonce = get('nonce'), deliveryId = get('delivery-id');
    const timestamp = get('timestamp'), algorithm = get('algorithm'), version = get('version');
    const signature = header(headers, 'x-signature');
    const now = Date.now();
    if (!/^[a-zA-Z0-9._:-]{1,128}$/.test(keyId) || !/^[a-zA-Z0-9_-]{24}$/.test(nonce) ||
        !/^[a-zA-Z0-9._:-]{1,128}$/.test(deliveryId) || !/^\d{10}$/.test(timestamp) ||
        Math.abs(Math.floor(now / 1000) - Number(timestamp)) > 300) return null;
    const matches = keys.keys.filter(k => k.key_id === keyId);
    if (matches.length !== 1) return null;
    const key = matches[0];
    if (key.retired_at !== null || key.algorithm !== algorithm) return null;
    if (key.status === 'overlap') {
      if (typeof key.overlap_at !== 'string') return null;
      const age = now - Date.parse(key.overlap_at);
      if (!(age >= 0 && age < 86400000)) return null;
    } else if (key.status !== 'active' || key.overlap_at !== null) return null;

    const current = algorithm === 'ES384' && version === '2' && key.version === 2;
    const legacy = options.allowLegacyOverlap === true && algorithm === 'Ed25519' &&
      version === '1' && key.version === 1 && key.status === 'overlap';
    if (!current && !legacy) return null;
    if (!key.public_key_pem.startsWith('-----BEGIN PUBLIC KEY-----')) return null;
    const publicKey = createPublicKey(key.public_key_pem);
    if (current ? publicKey.asymmetricKeyType !== 'ec' || publicKey.asymmetricKeyDetails?.namedCurve !== 'secp384r1'
                : publicKey.asymmetricKeyType !== 'ed25519') return null;
    const prefix = current ? 'es384=' : 'ed25519=';
    if (!signature.startsWith(prefix) || signature.length > 160) return null;
    const encoded = signature.slice(prefix.length);
    const bytes = Buffer.from(encoded, 'base64');
    if (!bytes.length || bytes.toString('base64') !== encoded) return null;
    const input = Buffer.concat([Buffer.from(timestamp + '.' + nonce + '.'), body]);
    if (!verify(current ? 'sha384' : null, input, publicKey, bytes)) return null;
    return { keyId, nonce, timestamp: Number(timestamp), deliveryId };
  } catch {
    return null;
  }
}

/** Atomically reserve both the nonce and delivery ID in a shared store.
 * Return false on a duplicate. Storage failures propagate to the handler. */
export async function acceptWebhook(
  options: WebhookOptions,
  reserve: (attempt: Readonly<VerifiedAttempt>) => Promise<boolean>
): Promise<VerifiedAttempt | null> {
  const attempt = verifyWebhookSignature(options);
  if (!attempt || await reserve(Object.freeze(attempt)) !== true) return null;
  return attempt;
}
