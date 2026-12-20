import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
  type Tool,
} from "@modelcontextprotocol/sdk/types.js";
import { createPrivateKey, createHash } from "node:crypto";
import { resolvePrivateKeyPem, loadPrivateKey as resolveKey } from "./keyResolver.js";
import {
  rawKeyHexToPem,
  pemToFingerprint,
  deriveFingerprint,
  signContent,
  verifySignatureWithPem,
} from "./cryptoHelpers.js";

// ── Configuration ─────────────────────────────────────────────────────────────

const API_BASE = (process.env["WAXSEAL_API_URL"] ?? "https://api.waxseal.id").replace(/\/$/, "");
const API_TOKEN = process.env["WAXSEAL_API_TOKEN"] ?? "";

function validateKeyPemAtStartup(pem: string, source: string | null): void {
  if (!pem) return; // No key configured — runtime tools will report this on use.

  const location = source ? `WAXSEAL_KEY_FILE "${source}"` : "WAXSEAL_PRIVATE_KEY_PEM";

  let keyObj: ReturnType<typeof createPrivateKey>;
  try {
    keyObj = createPrivateKey({ key: pem, format: "pem" });
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    process.stderr.write(
      `[waxseal/mcp] Fatal: ${location} does not contain a valid PEM private key.\n` +
        `  Expected: Ed25519 private key (-----BEGIN PRIVATE KEY-----)\n` +
        `  Parse error: ${detail}\n` +
        `  Generate a valid key with: openssl genpkey -algorithm ed25519 -out waxseal.pem\n`,
    );
    process.exit(1);
  }

  const keyType = keyObj.asymmetricKeyType;
  if (keyType !== "ed25519") {
    process.stderr.write(
      `[waxseal/mcp] Fatal: ${location} contains a "${keyType}" key, but WaxSeal requires an Ed25519 key.\n` +
        `  Expected key type: ed25519\n` +
        `  Found key type:    ${keyType}\n` +
        `  Generate a valid Ed25519 key with: openssl genpkey -algorithm ed25519 -out waxseal.pem\n`,
    );
    process.exit(1);
  }
}

const { pem: PRIVATE_KEY_PEM, source: KEY_SOURCE } = resolvePrivateKeyPem();
validateKeyPemAtStartup(PRIVATE_KEY_PEM, KEY_SOURCE);

// ── Private-key loader (reads module-level PEM) ───────────────────────────────

function loadPrivateKey() {
  return resolveKey(PRIVATE_KEY_PEM);
}

// ── API helpers ───────────────────────────────────────────────────────────────

type JsonValue = string | number | boolean | null | JsonValue[] | { [k: string]: JsonValue };

async function apiGet(path: string): Promise<JsonValue> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (API_TOKEN) headers["Authorization"] = `Bearer ${API_TOKEN}`;
  const res = await fetch(`${API_BASE}${path}`, { headers, redirect:"error", signal:AbortSignal.timeout(8000) });
  if (!res.ok) {

    throw new Error(`API GET ${path} → HTTP ${res.status}`);
  }
  return res.json() as Promise<JsonValue>;
}


// ── Seal metadata lookup (returns public key for local verification) ───────────

interface SealMeta {
  fingerprint: string;
  public_key: string; // raw 32-byte hex
  name: string;
  lifecycle_status: string;
  chain: string;
  chain_name: string;
  owner: string;
  minted_at: number;
  verification_url: string;
  recovery?: { display_name?: string };
}

async function fetchSealMeta(fingerprint: string): Promise<SealMeta | null> {
  try {
    const data = await apiGet(`/api/waxseal/seal-meta/${fingerprint}`);
    if (!data || typeof data !== 'object' || Array.isArray(data)) return null;
    const raw = data.rawPublicKeyHex;
    if (data.found !== true || data.verified !== true || data.keyAlgorithm !== "Ed25519" ||
        typeof raw !== "string" || !/^[a-f0-9]{64}$/i.test(raw) ||
        data.fingerprint !== fingerprint || pemToFingerprint(rawKeyHexToPem(raw)) !== fingerprint ||
        typeof data.keyStatus !== "string" || !["active","revoked","superseded"].includes(data.keyStatus)) return null;
    return {
      fingerprint, public_key:raw, lifecycle_status:data.keyStatus,
      name:typeof data.displayName === 'string' ? data.displayName : '',
      chain:String(data.chainKey ?? ''), chain_name:String(data.chainName ?? ''),
      owner:String(data.owner ?? ''), minted_at:typeof data.mintedAt === 'number' ? data.mintedAt : 0,
      verification_url:'https://waxseal.id/verify?fp='+fingerprint
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (/HTTP (400|404)$/.test(msg)) return null;
    throw err;
  }
}

// ── Tool definitions ──────────────────────────────────────────────────────────

const TOOLS: Tool[] = [
  {
    name: "waxseal.info",
    description:
      "Returns an overview of the WaxSeal cryptographic trust infrastructure platform — what it is, " +
      "its supported signing and verification operations, and how to use these MCP tools. " +
      "Call this first if you are unfamiliar with WaxSeal.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "waxseal.identity.verify",
    description:
      "Look up a WaxSeal cryptographic identity by its 64-character hex fingerprint. " +
      "Returns on-chain status, display name, chain, owner wallet, lifecycle status, and the public key. " +
      "Coverage depends on the configured registry.",
    inputSchema: {
      type: "object",
      required: ["fingerprint"],
      properties: {
        fingerprint: {
          type: "string",
          description:
            "64-character hex fingerprint — the SHA-256 of the raw Ed25519 public key. " +
            "Also accepted with a 0x prefix.",
        },
      },
    },
  },
  {
    name: "waxseal.document.sign",
    description:
      "Sign a document or message with the user's WaxSeal Ed25519 private key. " +
      "Requires WAXSEAL_PRIVATE_KEY_PEM (inline PEM) or WAXSEAL_KEY_FILE (path to PEM file) to be set. " +
      "Returns the fingerprint, SHA-256 content hash, and base64 Ed25519 signature — " +
      "verifiable by anyone using waxseal.signature.verify.",
    inputSchema: {
      type: "object",
      required: ["content"],
      properties: {
        content: {
          type: "string",
          description: "The document text or data to sign.",
        },
        description: {
          type: "string",
          description: "Human-readable label for what is being signed (optional, informational only).",
        },
      },
    },
  },
  {
    name: "waxseal.signature.verify",
    description:
      "Verify an Ed25519 signature produced by waxseal.document.sign (or any WaxSeal-compatible signer). " +
      "Fetches the public key for the fingerprint from the WaxSeal network, then verifies locally. " +
      "The seal must be minted on-chain for verification to succeed.",
    inputSchema: {
      type: "object",
      required: ["content", "fingerprint", "signature"],
      properties: {
        content: {
          type: "string",
          description: "The original document text or data that was signed.",
        },
        fingerprint: {
          type: "string",
          description: "64-character hex fingerprint of the signer.",
        },
        signature: {
          type: "string",
          description: "Base64 Ed25519 signature returned by waxseal.document.sign.",
        },
      },
    },
  },
  {
    name: "waxseal.approval.create",
    description:
      "Create a signed action token. A signature alone cannot establish human approval. " +
      "The token encodes the action, context, expiry, and is signed with the user's WaxSeal key. " +
      "Pass the token to the AI agent — it calls waxseal.approval.verify before executing. " +
      "Requires WAXSEAL_PRIVATE_KEY_PEM (inline PEM) or WAXSEAL_KEY_FILE (path to PEM file).",
    inputSchema: {
      type: "object",
      required: ["action"],
      properties: {
        action: {
          type: "string",
          description:
            "Description of the action being approved " +
            "(e.g. 'Deploy v2.1.0 to production', 'Transfer 500 USDC to vendor wallet 0xabc...').",
        },
        context: {
          type: "string",
          description: "Additional parameters or context for the action (optional).",
        },
        expires_in_minutes: {
          type: "number",
          description: "Minutes until the approval expires. Defaults to 10.",
        },
      },
    },
  },
  {
    name: "waxseal.approval.verify",
    description:
      "Verify a WaxSeal approval token before an AI agent executes a high-risk or irreversible action. " +
      "Checks the cryptographic signature, expiry, and optionally confirms the signer's fingerprint. " +
      "Returns valid: true only when the token is authentic, unexpired, and the signer is on-chain.",
    inputSchema: {
      type: "object",
      required: ["approval_token"],
      properties: {
        approval_token: {
          type: "string",
          description: "The base64-encoded approval token returned by waxseal.approval.create.",
        },
        expected_fingerprint: {
          type: "string",
          description:
            "If provided, the verification also confirms the token was signed by this specific fingerprint.",
        },
      },
    },
  },
  {
    name: "waxseal.statement.provenance_report",
    description:
      "Generate an enhanced WaxSeal provenance report for a SealedStatement. " +
      "Returns payment requirements on HTTP 402 and never spends funds.",
    inputSchema: {
      type: "object",
      required: ["statement_id"],
      properties: {
        statement_id: {
          type: "string",
          description:
            "64-character hex statement ID or urn:waxseal:statement:<64 hex>. " +
            "Identifies the SealedStatement for which the provenance report will be generated.",
        },
      },
    },
  },
];

// ── Tool handlers ─────────────────────────────────────────────────────────────

function handlePlatformInfo() {
  return {
    name: "Wax Seal",
    fingerprint_format: "SHA-256 of the raw 32-byte Ed25519 public key",
    outbound_webhooks: "ES384 v2 (P-384). Verify the raw signed envelope using @waxseal/verify/webhooks and published keys.",
    automatic_payment: false,
    website: "https://waxseal.id",
    platform_overview: "https://waxseal.id/platform",
    developers: "https://waxseal.id/developers",
    get_your_seal: "https://waxseal.id/create",
    mcp_tools: [
      "waxseal.info — this overview",
      "waxseal.identity.verify — look up any WaxSeal fingerprint",
      "waxseal.document.sign — sign content with your WaxSeal private key",
      "waxseal.signature.verify — verify an MCP content signature",
      "waxseal.approval.create — create a signed action token for an AI agent",
      "waxseal.approval.verify — verify an approval token before executing a high-risk action",
      "waxseal.statement.provenance_report — payment may be required: enhanced provenance report for a SealedStatement — issuer lifecycle, witnesses, graph, grant analysis",
    ],
    env_vars: {
      WAXSEAL_KEY_FILE:
        "Path to a PEM file containing your Ed25519 private key — preferred over WAXSEAL_PRIVATE_KEY_PEM. Set file permissions to 600.",
      WAXSEAL_PRIVATE_KEY_PEM:
        "Ed25519 private key PEM string — takes precedence over WAXSEAL_KEY_FILE. Required for signing tools if WAXSEAL_KEY_FILE is not set.",
      WAXSEAL_API_URL:
        "Override API base URL (default: https://api.waxseal.id)",
      WAXSEAL_API_TOKEN:
        "Optional bearer token for authenticated API calls",
    },
  };
}

async function handleVerifyIdentity(args: Record<string, unknown>) {
  const raw = typeof args["fingerprint"] === "string" ? args["fingerprint"] : "";
  const fingerprint = raw.replace(/^0x/i, "").toLowerCase();

  if (!/^[0-9a-f]{64}$/.test(fingerprint)) {
    throw new Error("fingerprint must be 64 hex characters (0x prefix is optional)");
  }

  const meta = await fetchSealMeta(fingerprint);

  if (!meta) {
    return {
      on_chain: false,
      fingerprint,
      message:
        "No verified registry key was returned. " +
        "It may be a free-tier WaxSeal (local only) or an invalid fingerprint. " +
        "Visit https://waxseal.id/create to mint a seal.",
    };
  }

  const displayName = meta.recovery?.display_name ?? meta.name ?? null;

  return {
    on_chain: true,
    fingerprint: meta.fingerprint,
    display_name: displayName,
    lifecycle_status: meta.lifecycle_status,
    chain: meta.chain,
    chain_name: meta.chain_name,
    owner_wallet: meta.owner,
    minted_at: meta.minted_at ? new Date(meta.minted_at * 1000).toISOString() : null,
    verification_url: meta.verification_url,
    public_key_hex: meta.public_key,
    key_id: fingerprint.slice(-16).toUpperCase(),
  };
}

async function handleSignDocument(args: Record<string, unknown>) {
  const content = typeof args["content"] === "string" ? args["content"] : "";
  const description =
    typeof args["description"] === "string" ? args["description"] : "";

  if (!content) throw new Error("content is required");

  const privKey = loadPrivateKey();
  const fingerprint = deriveFingerprint(privKey);
  const timestamp = Math.floor(Date.now() / 1000);
  const contentHash = createHash("sha256").update(content).digest("hex");
  const signature = signContent(privKey, content);

  return {
    fingerprint,
    content_hash: contentHash,
    signature,
    timestamp,
    signed_at: new Date(timestamp * 1000).toISOString(),
    description: description || undefined,
    key_id: fingerprint.slice(-16).toUpperCase(),
    verification_url: `https://waxseal.id/verify?fp=${fingerprint}`,
    how_to_verify:
      "Share fingerprint + content + signature with the verifier. " +
      "They call waxseal.signature.verify({ content, fingerprint, signature }).",
  };
}

async function handleVerifySignature(args: Record<string, unknown>) {
  const content = typeof args["content"] === "string" ? args["content"] : "";
  const raw = typeof args["fingerprint"] === "string" ? args["fingerprint"] : "";
  const fingerprint = raw.replace(/^0x/i, "").toLowerCase();
  const signature = typeof args["signature"] === "string" ? args["signature"] : "";

  if (!content) throw new Error("content is required");
  if (!/^[0-9a-f]{64}$/.test(fingerprint)) {
    throw new Error("fingerprint must be 64 hex characters");
  }
  if (!signature) throw new Error("signature is required");

  // Fetch the seal to get the raw public key
  const meta = await fetchSealMeta(fingerprint);
  if (!meta) {
    return {
      valid: false,
      fingerprint,
      message:
        "No on-chain seal found for this fingerprint. " +
        "Signature cannot be verified without a minted seal's public key.",
    };
  }

  if (meta.lifecycle_status !== "active") {
    return {
      valid: false,
      fingerprint,
      lifecycle_status: meta.lifecycle_status,
      message: `Seal lifecycle status is "${meta.lifecycle_status}" — only active seals are accepted.`,
    };
  }

  // Reconstruct PEM from raw 32-byte key
  const publicKeyPem = rawKeyHexToPem(meta.public_key);

  // Double-check the public key matches the claimed fingerprint
  let derivedFp: string;
  try {
    derivedFp = pemToFingerprint(publicKeyPem);
  } catch {
    return { valid: false, fingerprint, message: "Failed to parse the on-chain public key." };
  }

  if (derivedFp !== fingerprint) {
    return {
      valid: false,
      fingerprint,
      message: "On-chain public key fingerprint mismatch — data integrity error.",
    };
  }

  let valid: boolean;
  try {
    valid = verifySignatureWithPem(publicKeyPem, content, signature);
  } catch {
    return {
      valid: false,
      fingerprint,
      message: "Signature format is invalid — expected base64 Ed25519 signature.",
    };
  }

  const displayName = meta.recovery?.display_name ?? meta.name ?? fingerprint.slice(-16);

  return {
    valid,
    fingerprint,
    key_id: fingerprint.slice(-16).toUpperCase(),
    signer: displayName,
    chain: meta.chain_name,
    message: valid
      ? `Signature is valid. The content was signed by "${displayName}" (${fingerprint.slice(0, 8)}…).`
      : "Signature verification failed — the content may have been modified, or the signature is incorrect.",
  };
}

interface ApprovalPayload {
  action: string;
  context: string;
  fingerprint: string;
  issued_at: number;
  expires_at: number;
}

async function handleCreateApproval(args: Record<string, unknown>) {
  const action = typeof args["action"] === "string" ? args["action"].trim() : "";
  const context = typeof args["context"] === "string" ? args["context"].trim() : "";
  const expiresInMinutes =
    typeof args["expires_in_minutes"] === "number" ? args["expires_in_minutes"] : 10;

  if (!Number.isInteger(expiresInMinutes) || expiresInMinutes < 1 || expiresInMinutes > 1440) throw new Error("Expiry must be 1 to 1440 minutes");
  if (!action) throw new Error("action is required");

  const privKey = loadPrivateKey();
  const fingerprint = deriveFingerprint(privKey);
  const now = Math.floor(Date.now() / 1000);
  const expiresAt = now + Math.round(expiresInMinutes * 60);

  const payload: ApprovalPayload = {
    action,
    context,
    fingerprint,
    issued_at: now,
    expires_at: expiresAt,
  };

  const payloadJson = JSON.stringify(payload);
  const signature = signContent(privKey, payloadJson);

  const token = Buffer.from(
    JSON.stringify({ payload: payloadJson, signature }),
  ).toString("base64");

  return {
    approval_token: token,
    fingerprint,
    key_id: fingerprint.slice(-16).toUpperCase(),
    action,
    context: context || undefined,
    issued_at: new Date(now * 1000).toISOString(),
    expires_at: new Date(expiresAt * 1000).toISOString(),
    instructions:
      "Pass approval_token to the AI agent. " +
      "The agent calls waxseal.approval.verify({ approval_token }) before executing the action. " +
      "The token expires in " + expiresInMinutes + " minute(s).",
  };
}

async function handleVerifyApproval(args: Record<string, unknown>) {
  const tokenB64 = typeof args["approval_token"] === "string" ? args["approval_token"] : "";
  const expectedFp =
    typeof args["expected_fingerprint"] === "string"
      ? args["expected_fingerprint"].replace(/^0x/i, "").toLowerCase()
      : null;

  if (!tokenB64) throw new Error("approval_token is required");

  // Decode the token
  let wrapped: { payload: string; signature: string };
  try {
    wrapped = JSON.parse(Buffer.from(tokenB64, "base64").toString("utf8")) as {
      payload: string;
      signature: string;
    };
  } catch {
    return { valid: false, message: "approval_token is malformed — cannot decode." };
  }

  let payload: ApprovalPayload;
  try {
    payload = JSON.parse(wrapped.payload) as ApprovalPayload;
  } catch {
    return { valid: false, message: "Payload inside approval_token is malformed." };
  }

  // Check expiry
  const now = Math.floor(Date.now() / 1000);
  if (!payload || typeof wrapped.payload !== 'string' || typeof wrapped.signature !== 'string' ||
      typeof payload.fingerprint !== 'string' || !/^[a-f0-9]{64}$/.test(payload.fingerprint) ||
      typeof payload.action !== 'string' || !payload.action.trim() || typeof payload.context !== 'string' ||
      !Number.isSafeInteger(payload.issued_at) || !Number.isSafeInteger(payload.expires_at) ||
      payload.issued_at < 0 || payload.issued_at > now || payload.expires_at <= payload.issued_at ||
      payload.expires_at - payload.issued_at > 86400 ||
      ('expected_fingerprint' in args && !expectedFp))
    return {valid:false, message:"Invalid approval fields."};
  if (now >= payload.expires_at) {
    return {
      valid: false,
      expired: true,
      action: payload.action,
      fingerprint: payload.fingerprint,
      expired_at: new Date(payload.expires_at * 1000).toISOString(),
      message: `Approval expired at ${new Date(payload.expires_at * 1000).toISOString()}. Request a new approval.`,
    };
  }

  // Check expected fingerprint
  if (expectedFp && payload.fingerprint.toLowerCase() !== expectedFp) {
    return {
      valid: false,
      message: `Approval was signed by fingerprint ${payload.fingerprint}, not the expected ${expectedFp}.`,
    };
  }

  // Fetch the public key from on-chain
  const meta = await fetchSealMeta(payload.fingerprint);
  if (!meta) {
    return {
      valid: false,
      fingerprint: payload.fingerprint,
      message:
        `No on-chain seal found for fingerprint ${payload.fingerprint}. ` +
        "Approval cannot be verified without a minted seal.",
    };
  }

  if (meta.lifecycle_status !== "active") {
    return {
      valid: false,
      fingerprint: payload.fingerprint,
      lifecycle_status: meta.lifecycle_status,
      message: `Signer's seal status is "${meta.lifecycle_status}" — only active seals are accepted.`,
    };
  }

  const publicKeyPem = rawKeyHexToPem(meta.public_key);

  // Verify signature
  let sigValid: boolean;
  try {
    sigValid = verifySignatureWithPem(publicKeyPem, wrapped.payload, wrapped.signature);
  } catch {
    return { valid: false, message: "Signature verification failed — invalid format." };
  }

  if (!sigValid || Math.floor(Date.now()/1000) >= payload.expires_at) {
    return {
      valid: false,
      message: "Signature verification failed or expired — do not act on this token.",
    };
  }

  const displayName = meta.recovery?.display_name ?? meta.name ?? payload.fingerprint.slice(-16);

  return {
    valid: true,
    action: payload.action,
    context: payload.context || undefined,
    fingerprint: payload.fingerprint,
    key_id: payload.fingerprint.slice(-16).toUpperCase(),
    signer: displayName,
    chain: meta.chain_name,
    issued_at: new Date(payload.issued_at * 1000).toISOString(),
    expires_at: new Date(payload.expires_at * 1000).toISOString(),
    seconds_remaining: payload.expires_at - now,
    message:
      `Approval is valid. Action "${payload.action}" was signed by "${displayName}" ` +
      `(${payload.fingerprint.slice(0, 8)}…). Expires in ${payload.expires_at - now}s.`,
  };
}

// ── x402 provenance report handler ───────────────────────────────────────────


/**
 * Normalize a statement_id argument to a plain 64-hex string.
 * Accepts either:
 *   - "urn:waxseal:statement:<64 hex>"
 *   - bare 64-hex string (with optional 0x prefix)
 */
function normalizeStatementId(raw: string): string | null {
  const urn = raw.match(/^urn:waxseal:statement:([0-9a-fA-F]{64})$/i);
  if (urn) return urn[1].toLowerCase();
  const bare = raw.replace(/^0x/i, "");
  if (/^[0-9a-f]{64}$/i.test(bare)) return bare.toLowerCase();
  return null;
}
async function handleProvenanceReport(args: Record<string, unknown>): Promise<unknown> {
  const rawId = typeof args["statement_id"] === "string" ? args["statement_id"].trim() : "";
  if (!rawId) throw new Error("statement_id is required");

  const statementId = normalizeStatementId(rawId);
  if (!statementId) {
    throw new Error(
      "statement_id must be a 64-character hex string or urn:waxseal:statement:<64 hex>",
    );
  }

  const endpoint = `${API_BASE}/api/statements/${statementId}/provenance-report`;

  // Make the unpaid HTTP request to get the 402 challenge details.
  const headers: Record<string, string> = { Accept: "application/json" };
  if (API_TOKEN) headers["Authorization"] = `Bearer ${API_TOKEN}`;

  let probeRes: Response;
  try {
    probeRes = await fetch(endpoint, { method: "POST", redirect:"error", signal:AbortSignal.timeout(8000), headers });
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    throw new Error(`Could not reach WaxSeal API at ${endpoint}: ${detail}`);
  }

  if (probeRes.status === 402) {
    return {x402Required:true, statementId, paid:false, message:"Payment required. Automatic payment unavailable."};
  }

  if (probeRes.status === 404) {
    throw new Error(
      `Statement ${statementId} was not found or is not publicly accessible. ` +
        "Only public statements are available for provenance reports.",
    );
  }

  if (!probeRes.ok) {

    throw new Error(
      `API POST /api/statements/${statementId}/provenance-report → HTTP ${probeRes.status}`,
    );
  }

  // Unexpected success without payment (e.g. dev/mock mode) — return as-is
  return probeRes.json() as Promise<unknown>;
}

// ── MCP server ────────────────────────────────────────────────────────────────

const server = new Server(
  { name: "@waxseal/mcp", version: "2.0.0" },
  { capabilities: { tools: {} } },
);

server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: TOOLS }));

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { name, arguments: args } = request.params;
  const safeArgs = (args ?? {}) as Record<string, unknown>;

  try {
    let result: unknown;

    switch (name) {
      case "waxseal.info":
        result = handlePlatformInfo();
        break;
      case "waxseal.identity.verify":
        result = await handleVerifyIdentity(safeArgs);
        break;
      case "waxseal.document.sign":
        result = await handleSignDocument(safeArgs);
        break;
      case "waxseal.signature.verify":
        result = await handleVerifySignature(safeArgs);
        break;
      case "waxseal.approval.create":
        result = await handleCreateApproval(safeArgs);
        break;
      case "waxseal.approval.verify":
        result = await handleVerifyApproval(safeArgs);
        break;
      case "waxseal.statement.provenance_report":
        result = await handleProvenanceReport(safeArgs);
        break;
      default:
        return {
          content: [{ type: "text" as const, text: `Unknown tool: ${name}` }],
          isError: true,
        };
    }

    return {
      content: [{ type: "text" as const, text: JSON.stringify(result, null, 2) }],
    };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return {
      content: [{ type: "text" as const, text: `Error: ${message}` }],
      isError: true,
    };
  }
});

const transport = new StdioServerTransport();
await server.connect(transport);
