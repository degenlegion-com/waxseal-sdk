/**
 * Shared PKCE implementation. Crypto instance is injected by each entry-point
 * (browser vs. node) so the core logic has no runtime-specific imports.
 */

// ─── Types ────────────────────────────────────────────────────────────────────

/** Result of generatePkceChallenge(). */
export interface PkceChallenge {
  /** The plain code verifier — store this server-side and send it to /api/token. */
  verifier: string;
  /** BASE64URL(SHA-256(verifier)) — send this to /api/authorize as code_challenge. */
  challenge: string;
  /** Always "S256". WaxSeal does not support "plain". */
  method: 'S256';
}

/** Parameters for buildAuthorizationUrl(). */
export interface BuildAuthorizationUrlParams {
  /**
   * WaxSeal issuer origin, e.g. "https://waxseal.id".
   * Discover dynamically from GET {issuer}/.well-known/openid-configuration.
   */
  issuer: string;
  /** Your registered client_id. */
  clientId: string;
  /**
   * The URI WaxSeal will redirect to after sign-in.
   * Must exactly match a URI registered with your client.
   */
  redirectUri: string;
  /** The challenge from generatePkceChallenge() — never the raw verifier. */
  codeChallenge: string;
  /**
   * Opaque RP-chosen value echoed verbatim in the redirect.
   * Use this to prevent CSRF: verify it in your callback handler.
   */
  state?: string;
  /**
   * Opaque RP-chosen value included verbatim in the signed assertion.
   * Use this to bind the assertion to a specific login session.
   */
  nonce?: string;
  /**
   * Space-delimited scope list. Only "openid" is currently recognized.
   * Defaults to "openid".
   */
  scope?: string;
}

// ─── Internal ─────────────────────────────────────────────────────────────────

/**
 * Encode a Uint8Array as BASE64URL (RFC 4648 §5) with no padding.
 * Uses btoa(), which is available in every supported runtime.
 */
function toBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary)
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}

// ─── Factory ──────────────────────────────────────────────────────────────────

/** Minimal Web Crypto surface the PKCE helpers need. */
export type CryptoSource = Pick<Crypto, 'getRandomValues' | 'subtle'>;

/**
 * Create a bound generatePkceChallenge function for the given crypto source.
 * Call this once at module load time in each entry-point file.
 *
 * @internal — use the exports from the package root, not this factory.
 */
export function makeGeneratePkceChallenge(
  wc: CryptoSource,
): () => Promise<PkceChallenge> {
  return async function generatePkceChallenge(): Promise<PkceChallenge> {
    // 32 random bytes → 43-char BASE64URL verifier.
    // Satisfies RFC 7636 §4.1: 43–128 chars from [A-Za-z0-9\-._~].
    const verifierBytes = new Uint8Array(32);
    wc.getRandomValues(verifierBytes);
    const verifier = toBase64Url(verifierBytes);

    // challenge = BASE64URL(SHA-256(ASCII(verifier)))
    const hashBuffer = await wc.subtle.digest(
      'SHA-256',
      new TextEncoder().encode(verifier),
    );
    const challenge = toBase64Url(new Uint8Array(hashBuffer));

    return { verifier, challenge, method: 'S256' };
  };
}

// ─── buildAuthorizationUrl ────────────────────────────────────────────────────

/**
 * Build the full authorization URL to redirect the user to.
 *
 * Targets `{issuer}/api/authorize`. Discover the exact endpoint from
 * `{issuer}/.well-known/openid-configuration` → `authorization_endpoint`
 * if you want to follow the OIDC discovery spec strictly.
 *
 * Always sets:
 *   response_type=code
 *   code_challenge_method=S256
 *
 * @example
 *   const { verifier, challenge } = await generatePkceChallenge();
 *   const url = buildAuthorizationUrl({
 *     issuer:        'https://waxseal.id',
 *     clientId:      'my_client',
 *     redirectUri:   'https://app.example/auth/callback',
 *     codeChallenge: challenge,
 *     state:         crypto.randomUUID(),
 *   });
 *   res.redirect(url);
 */
export function buildAuthorizationUrl(params: BuildAuthorizationUrlParams): string {
  const url = new URL('/api/authorize', params.issuer);
  url.searchParams.set('client_id',             params.clientId);
  url.searchParams.set('redirect_uri',          params.redirectUri);
  url.searchParams.set('code_challenge',        params.codeChallenge);
  url.searchParams.set('code_challenge_method', 'S256');
  url.searchParams.set('response_type',         'code');
  url.searchParams.set('scope',                 params.scope ?? 'openid');
  if (params.state) url.searchParams.set('state', params.state);
  if (params.nonce) url.searchParams.set('nonce', params.nonce);
  return url.toString();
}
export const generatePkceChallenge = makeGeneratePkceChallenge(globalThis.crypto);
