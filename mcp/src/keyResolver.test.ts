/**
 * Tests for keyResolver.ts
 *
 * Every subprocess test imports the REAL keyResolver.ts via tsx so that
 * regressions or import failures in the production code are caught.
 *
 * Case 1: WAXSEAL_KEY_FILE points to a nonexistent path (ENOENT)
 *   → process exits with code 1, stderr names the bad path and the OS error.
 *
 * Case 2: WAXSEAL_KEY_FILE points to a file whose permissions deny reads (EACCES)
 *   → same exit/stderr contract as case 1 (permission-denied variant).
 *
 * Case 3: WAXSEAL_KEY_FILE points to an existing but empty file
 *   → resolvePrivateKeyPem() returns { pem: "", source } without crashing;
 *     loadPrivateKey("") then throws a clear "No private key is configured" message.
 *
 * Case 4: WAXSEAL_KEY_FILE points to a file containing garbage (non-PEM) text
 *   → resolvePrivateKeyPem() returns the garbage without crashing;
 *     loadPrivateKey(garbagePem) throws a non-silent Error.
 *
 * Case 5: WAXSEAL_PRIVATE_KEY_PEM is set to garbage (non-PEM) text
 *   → index.ts startup validation exits with code 1 and a clear,
 *     human-readable error that names the env var and provides remediation.
 *     (Consistency check: inline PEM errors are as helpful as key-file errors.)
 *
 * Case 6: WAXSEAL_PRIVATE_KEY_PEM contains a valid PEM but the wrong algorithm
 *   → startup validation exits with code 1 and names the found key type plus
 *     the required type (Ed25519).
 *
 * Case 7: WAXSEAL_PRIVATE_KEY_PEM contains a genuine Ed25519 key (positive path)
 *   → startup validation passes without error; the process does NOT exit with
 *     code 1.  The server is allowed to exit with code 0 (clean EOF from the
 *     stdio transport) or be killed by the spawnSync timeout — either outcome
 *     confirms that validateKeyPemAtStartup accepted the key.
 *
 * Case 8: Sign → verify round-trip with a real Ed25519 key file (positive test)
 *   → A freshly generated Ed25519 key written to a temp file:
 *     • resolvePrivateKeyPem reads it correctly
 *     • loadPrivateKey parses it
 *     • signContent (production) produces a signature verifiable by verifySignatureWithPem (production)
 *     • deriveFingerprint (production) matches SHA-256 of the raw 32-byte public key
 */

import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawnSync, spawn } from "node:child_process";
import {
  generateKeyPairSync,
  createPublicKey,
  createHash,
} from "node:crypto";
import {
  writeFileSync,
  unlinkSync,
  chmodSync,
  mkdtempSync,
} from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { loadPrivateKey, resolvePrivateKeyPem, expandTilde } from "./keyResolver.js";
import {
  deriveFingerprint,
  signContent,
  verifySignatureWithPem,
  rawKeyHexToPem,
} from "./cryptoHelpers.js";

// ── helpers ───────────────────────────────────────────────────────────────────

/** Absolute path to the production keyResolver module. */
const RESOLVER_PATH = fileURLToPath(new URL("./keyResolver.ts", import.meta.url));

/** Absolute path to the MCP server entry point (tests startup validation). */
const INDEX_PATH = fileURLToPath(new URL("./index.ts", import.meta.url));

/**
 * Run a tiny ESM script in a subprocess using the tsx loader so it can import
 * the real keyResolver.ts source without a build step.
 */
function runProbe(
  code: string,
  env: Record<string, string> = {},
): { exitCode: number | null; stderr: string; stdout: string } {
  const result = spawnSync(
    process.execPath,
    ["--import", "tsx/esm", "--input-type=module"],
    {
      input: code,
      env: { ...process.env, ...env },
      encoding: "utf8",
      timeout: 15_000,
    },
  );
  return {
    exitCode: result.status,
    stderr: result.stderr ?? "",
    stdout: result.stdout ?? "",
  };
}

// ── fixtures ──────────────────────────────────────────────────────────────────

let tmpDir: string;
let emptyFilePath: string;
let garbageFilePath: string;
let unreadableFilePath: string;
/** A valid PKCS8 PEM for an RSA key — wrong algorithm, not Ed25519. */
let rsaPrivateKeyPem: string;
/** Path to a temp file containing a freshly generated Ed25519 private key PEM. */
let realKeyFilePath: string;
/** A genuine Ed25519 private key PEM — used for the positive-path startup test (Case 7). */
let ed25519PrivateKeyPem: string;

before(() => {
  tmpDir = mkdtempSync(join(tmpdir(), "waxseal-mcp-test-"));
  emptyFilePath = join(tmpDir, "empty.pem");
  garbageFilePath = join(tmpDir, "garbage.pem");
  unreadableFilePath = join(tmpDir, "unreadable.pem");
  realKeyFilePath = join(tmpDir, "real-ed25519.pem");

  writeFileSync(emptyFilePath, "");
  writeFileSync(garbageFilePath, "this is not a valid PEM file\nno headers here\n");
  writeFileSync(unreadableFilePath, "secret");
  chmodSync(unreadableFilePath, 0o000); // no read permission

  // Generate a valid RSA key for the wrong-algorithm case (Case 6).
  // 1024-bit is only used in tests — it is fast and never used for real signing.
  const { privateKey: rsaKey } = generateKeyPairSync("rsa", { modulusLength: 1024 });
  rsaPrivateKeyPem = rsaKey.export({ type: "pkcs8", format: "pem" }) as string;

  // Generate a fresh Ed25519 keypair shared by Cases 7 and 8.
  const { privateKey: ed25519Key } = generateKeyPairSync("ed25519");
  ed25519PrivateKeyPem = ed25519Key.export({ type: "pkcs8", format: "pem" }) as string;
  writeFileSync(realKeyFilePath, ed25519PrivateKeyPem, { mode: 0o600 });
});

after(() => {
  try { chmodSync(unreadableFilePath, 0o600); } catch { /* ignore */ }
  for (const p of [emptyFilePath, garbageFilePath, unreadableFilePath, realKeyFilePath]) {
    try { unlinkSync(p); } catch { /* ignore */ }
  }
});

// ── Case 1: nonexistent key file (ENOENT) ─────────────────────────────────────

describe("resolvePrivateKeyPem — nonexistent WAXSEAL_KEY_FILE (ENOENT)", () => {
  const MISSING_PATH = "/tmp/__waxseal_mcp_missing_key_that_should_never_exist_12345.pem";

  /** Shared probe: import real resolvePrivateKeyPem and call it. */
  const probe = `
import { resolvePrivateKeyPem } from ${JSON.stringify(RESOLVER_PATH)};
resolvePrivateKeyPem();
`;

  it("exits with code 1", () => {
    const { exitCode } = runProbe(probe, { WAXSEAL_KEY_FILE: MISSING_PATH });
    assert.equal(exitCode, 1, "process should exit with code 1");
  });

  it("stderr contains the bad file path", () => {
    const { stderr } = runProbe(probe, { WAXSEAL_KEY_FILE: MISSING_PATH });
    assert.ok(
      stderr.includes(MISSING_PATH),
      `stderr should name the bad path — got: ${stderr}`,
    );
  });

  it("stderr contains the underlying OS error description (ENOENT)", () => {
    const { stderr } = runProbe(probe, { WAXSEAL_KEY_FILE: MISSING_PATH });
    const hasOsDetail =
      stderr.toLowerCase().includes("enoent") ||
      stderr.toLowerCase().includes("no such file");
    assert.ok(hasOsDetail, `stderr should include OS error detail — got: ${stderr}`);
  });

  it("stderr carries the [waxseal/mcp] prefix so the source is identifiable", () => {
    const { stderr } = runProbe(probe, { WAXSEAL_KEY_FILE: MISSING_PATH });
    assert.ok(
      stderr.includes("[waxseal/mcp]"),
      `stderr should carry [waxseal/mcp] prefix — got: ${stderr}`,
    );
  });
});

// ── Case 2: unreadable key file (EACCES) ─────────────────────────────────────

describe("resolvePrivateKeyPem — unreadable WAXSEAL_KEY_FILE (EACCES)", () => {
  it("exits with code 1", (t) => {
    if (process.getuid?.() === 0) {
      // root bypasses file permissions — skip rather than false-fail
      t.skip("running as root; file permission checks do not apply");
      return;
    }
    const probe = `
import { resolvePrivateKeyPem } from ${JSON.stringify(RESOLVER_PATH)};
resolvePrivateKeyPem();
`;
    const { exitCode } = runProbe(probe, { WAXSEAL_KEY_FILE: unreadableFilePath });
    assert.equal(exitCode, 1, "process should exit with code 1 on EACCES");
  });

  it("stderr contains the file path and a permission-related error", (t) => {
    if (process.getuid?.() === 0) {
      t.skip("running as root; file permission checks do not apply");
      return;
    }
    const probe = `
import { resolvePrivateKeyPem } from ${JSON.stringify(RESOLVER_PATH)};
resolvePrivateKeyPem();
`;
    const { stderr } = runProbe(probe, { WAXSEAL_KEY_FILE: unreadableFilePath });
    assert.ok(
      stderr.includes(unreadableFilePath),
      `stderr should name the unreadable path — got: ${stderr}`,
    );
    const hasPermissionError =
      stderr.toLowerCase().includes("eacces") ||
      stderr.toLowerCase().includes("permission denied");
    assert.ok(hasPermissionError, `stderr should mention permission error — got: ${stderr}`);
  });
});

// ── Case 3: empty key file ────────────────────────────────────────────────────

describe("loadPrivateKey — empty key file", () => {
  it("resolvePrivateKeyPem does not crash on an empty file (exits 0)", () => {
    const probe = `
import { resolvePrivateKeyPem } from ${JSON.stringify(RESOLVER_PATH)};
const { pem } = resolvePrivateKeyPem();
process.stdout.write(JSON.stringify({ pem }) + "\\n");
`;
    const { exitCode, stderr } = runProbe(probe, { WAXSEAL_KEY_FILE: emptyFilePath });
    assert.equal(exitCode, 0, `should not exit(1) on an empty file — stderr: ${stderr}`);
  });

  it('loadPrivateKey("") throws with a message mentioning WAXSEAL_KEY_FILE', () => {
    let threw = false;
    try {
      loadPrivateKey("");
    } catch (err) {
      threw = true;
      assert.ok(err instanceof Error, "should throw an Error");
      assert.ok(
        err.message.includes("WAXSEAL_KEY_FILE"),
        `error should mention WAXSEAL_KEY_FILE — got: ${err.message}`,
      );
    }
    assert.ok(threw, "loadPrivateKey('') must throw");
  });

  it('loadPrivateKey("") throws with a message mentioning WAXSEAL_PRIVATE_KEY_PEM', () => {
    let threw = false;
    try {
      loadPrivateKey("");
    } catch (err) {
      threw = true;
      assert.ok(
        err instanceof Error && err.message.includes("WAXSEAL_PRIVATE_KEY_PEM"),
        `error should mention WAXSEAL_PRIVATE_KEY_PEM — got: ${err instanceof Error ? err.message : err}`,
      );
    }
    assert.ok(threw, "loadPrivateKey('') must throw");
  });

  it('loadPrivateKey("") mentions the example path for discoverability', () => {
    let threw = false;
    try {
      loadPrivateKey("");
    } catch (err) {
      threw = true;
      assert.ok(
        err instanceof Error && err.message.includes(".waxseal"),
        `error should mention the example path — got: ${err instanceof Error ? err.message : err}`,
      );
    }
    assert.ok(threw, "loadPrivateKey('') must throw");
  });
});

// ── Case 4: garbage PEM file ──────────────────────────────────────────────────

describe("loadPrivateKey — garbage PEM file", () => {
  it("resolvePrivateKeyPem returns file contents without crashing (exits 0)", () => {
    const probe = `
import { resolvePrivateKeyPem } from ${JSON.stringify(RESOLVER_PATH)};
const { pem } = resolvePrivateKeyPem();
process.stdout.write(JSON.stringify({ length: pem.length }) + "\\n");
`;
    const { exitCode, stderr } = runProbe(probe, { WAXSEAL_KEY_FILE: garbageFilePath });
    assert.equal(exitCode, 0, `should not exit(1) on a readable-but-invalid file — stderr: ${stderr}`);
  });

  it("loadPrivateKey(garbagePem) throws a non-silent Error with a non-empty message", () => {
    const garbagePem = "this is not a valid PEM file\nno headers here\n";
    let threw = false;
    try {
      loadPrivateKey(garbagePem);
    } catch (err) {
      threw = true;
      assert.ok(err instanceof Error, "should throw an Error, not crash silently");
      assert.ok(err.message.length > 0, "thrown error must have a non-empty message");
    }
    assert.ok(threw, "loadPrivateKey(garbagePem) must throw");
  });

  it("loadPrivateKey(whitespace-only) is treated as 'no key configured'", () => {
    let threw = false;
    try {
      loadPrivateKey("   \n\t  ");
    } catch (err) {
      threw = true;
      assert.ok(err instanceof Error, "should throw an Error");
      assert.ok(
        err.message.includes("No private key is configured"),
        `message should say "No private key is configured" — got: ${err instanceof Error ? err.message : err}`,
      );
    }
    assert.ok(threw, "whitespace-only PEM must throw");
  });
});

// ── Case 5: WAXSEAL_PRIVATE_KEY_PEM = garbage text — startup validation ───────
//
// When the inline PEM env var is set to non-PEM garbage, the MCP server must
// exit with code 1 at startup (same contract as an unreadable WAXSEAL_KEY_FILE).
// The error written to stderr must be human-readable and actionable — not a raw
// OpenSSL/Node.js internal stack trace.

describe("index.ts startup — garbage WAXSEAL_PRIVATE_KEY_PEM", () => {
  const GARBAGE_PEM = "this-is-garbage-not-a-pem-at-all\n";

  /**
   * Probe: import the real index.ts (via tsx) with a garbage inline PEM.
   * validateKeyPemAtStartup runs synchronously before server.connect, so the
   * process exits before the stdio transport tries to read from stdin.
   */
  const probe = `import ${JSON.stringify(INDEX_PATH)};`;

  it("exits with code 1", () => {
    const { exitCode } = runProbe(probe, { WAXSEAL_PRIVATE_KEY_PEM: GARBAGE_PEM });
    assert.equal(exitCode, 1, "process should exit with code 1 on a garbage inline PEM");
  });

  it("stderr carries the [waxseal/mcp] prefix so the source is identifiable", () => {
    const { stderr } = runProbe(probe, { WAXSEAL_PRIVATE_KEY_PEM: GARBAGE_PEM });
    assert.ok(
      stderr.includes("[waxseal/mcp]"),
      `stderr should carry [waxseal/mcp] prefix — got: ${stderr}`,
    );
  });

  it("stderr names the WAXSEAL_PRIVATE_KEY_PEM env var", () => {
    const { stderr } = runProbe(probe, { WAXSEAL_PRIVATE_KEY_PEM: GARBAGE_PEM });
    assert.ok(
      stderr.includes("WAXSEAL_PRIVATE_KEY_PEM"),
      `stderr should name the env var so the operator knows what to fix — got: ${stderr}`,
    );
  });

  it("stderr provides remediation guidance (openssl genpkey reference)", () => {
    const { stderr } = runProbe(probe, { WAXSEAL_PRIVATE_KEY_PEM: GARBAGE_PEM });
    const hasGuidance =
      stderr.includes("openssl") ||
      stderr.includes("genpkey") ||
      stderr.includes("ed25519") ||
      stderr.includes("Ed25519");
    assert.ok(
      hasGuidance,
      `stderr should include key-generation guidance — got: ${stderr}`,
    );
  });

  it("stderr does not expose a raw internal Node.js/OpenSSL stack trace as the only content", () => {
    const { stderr } = runProbe(probe, { WAXSEAL_PRIVATE_KEY_PEM: GARBAGE_PEM });
    // A raw trace starts with "Error:" or "at " without any WaxSeal framing.
    // The [waxseal/mcp] check above already covers the positive case;
    // this assertion confirms the error is not just a naked stack dump.
    const looksLikeRawTrace =
      /^Error:/.test(stderr.trim()) && !stderr.includes("[waxseal/mcp]");
    assert.ok(
      !looksLikeRawTrace,
      `stderr should not be a bare Node.js stack trace — got: ${stderr}`,
    );
  });
});

// ── Case 6: WAXSEAL_PRIVATE_KEY_PEM = wrong algorithm (RSA) — startup ─────────
//
// A structurally valid PEM that is NOT an Ed25519 key must also exit with code 1
// and tell the operator which key type was found and which type is required.

describe("index.ts startup — wrong-algorithm WAXSEAL_PRIVATE_KEY_PEM (RSA)", () => {
  const probe = `import ${JSON.stringify(INDEX_PATH)};`;

  it("exits with code 1", () => {
    const { exitCode } = runProbe(probe, { WAXSEAL_PRIVATE_KEY_PEM: rsaPrivateKeyPem });
    assert.equal(exitCode, 1, "process should exit with code 1 for a non-Ed25519 key");
  });

  it("stderr carries the [waxseal/mcp] prefix", () => {
    const { stderr } = runProbe(probe, { WAXSEAL_PRIVATE_KEY_PEM: rsaPrivateKeyPem });
    assert.ok(
      stderr.includes("[waxseal/mcp]"),
      `stderr should carry [waxseal/mcp] prefix — got: ${stderr}`,
    );
  });

  it("stderr names the found key type", () => {
    const { stderr } = runProbe(probe, { WAXSEAL_PRIVATE_KEY_PEM: rsaPrivateKeyPem });
    assert.ok(
      stderr.toLowerCase().includes("rsa"),
      `stderr should name the found key type ("rsa") — got: ${stderr}`,
    );
  });

  it("stderr names the required key type (Ed25519)", () => {
    const { stderr } = runProbe(probe, { WAXSEAL_PRIVATE_KEY_PEM: rsaPrivateKeyPem });
    assert.ok(
      stderr.toLowerCase().includes("ed25519"),
      `stderr should name the required key type (Ed25519) — got: ${stderr}`,
    );
  });
});

// ── Case 8: sign → verify round-trip with a real key file ────────────────────
//
// These tests import the production crypto helpers from cryptoHelpers.ts (which
// is also used by index.ts) so that any regression in the real signing or
// fingerprint-derivation logic will fail here.
/**
 * Save WAXSEAL_KEY_FILE and WAXSEAL_PRIVATE_KEY_PEM, apply overrides, run fn,
 * then unconditionally restore both so no env leak occurs.
 */
function withKeyEnv<T>(keyFilePath: string, fn: () => T): T {
  const prevFile = process.env["WAXSEAL_KEY_FILE"];
  const prevPem = process.env["WAXSEAL_PRIVATE_KEY_PEM"];
  try {
    process.env["WAXSEAL_KEY_FILE"] = keyFilePath;
    delete process.env["WAXSEAL_PRIVATE_KEY_PEM"];
    return fn();
  } finally {
    if (prevFile === undefined) delete process.env["WAXSEAL_KEY_FILE"];
    else process.env["WAXSEAL_KEY_FILE"] = prevFile;
    if (prevPem === undefined) delete process.env["WAXSEAL_PRIVATE_KEY_PEM"];
    else process.env["WAXSEAL_PRIVATE_KEY_PEM"] = prevPem;
  }
}

describe("sign → verify round-trip — real Ed25519 key file (positive test)", () => {
  const CONTENT = "Hello, WaxSeal. This is a test document.";

  it("resolvePrivateKeyPem reads the generated key file without error", () => {
    withKeyEnv(realKeyFilePath, () => {
      const { pem, source } = resolvePrivateKeyPem();
      assert.ok(pem.trim().length > 0, "PEM should be non-empty");
      assert.equal(source, realKeyFilePath, "source should be the key file path");
      assert.ok(pem.includes("PRIVATE KEY"), "PEM should contain a PRIVATE KEY header");
    });
  });

  it("loadPrivateKey parses the PEM from the key file as an ed25519 key", () => {
    withKeyEnv(realKeyFilePath, () => {
      const { pem } = resolvePrivateKeyPem();
      const privKey = loadPrivateKey(pem);
      assert.equal(privKey.asymmetricKeyType, "ed25519", "key type must be ed25519");
    });
  });

  it("signContent (production) produces a 64-byte base64 Ed25519 signature", () => {
    withKeyEnv(realKeyFilePath, () => {
      const { pem } = resolvePrivateKeyPem();
      const privKey = loadPrivateKey(pem);
      const sig = signContent(privKey, CONTENT);
      assert.ok(sig.length > 0, "signature must be non-empty");
      assert.equal(
        Buffer.from(sig, "base64").length,
        64,
        "decoded Ed25519 signature must be exactly 64 bytes",
      );
    });
  });

  it("verifySignatureWithPem (production) returns true for a valid signature", () => {
    withKeyEnv(realKeyFilePath, () => {
      const { pem } = resolvePrivateKeyPem();
      const privKey = loadPrivateKey(pem);
      const sig = signContent(privKey, CONTENT);
      // Derive public key PEM from the private key object using the Node.js API.
      const publicKeyPem = createPublicKey(privKey).export({ type: "spki", format: "pem" }) as string;
      const valid = verifySignatureWithPem(publicKeyPem, CONTENT, sig);
      assert.equal(valid, true, "production verifySignatureWithPem must return true for own signature");
    });
  });

  it("verifySignatureWithPem (production) returns false when content is tampered", () => {
    withKeyEnv(realKeyFilePath, () => {
      const { pem } = resolvePrivateKeyPem();
      const privKey = loadPrivateKey(pem);
      const sig = signContent(privKey, CONTENT);
      const publicKeyPem = createPublicKey(privKey).export({ type: "spki", format: "pem" }) as string;
      const valid = verifySignatureWithPem(publicKeyPem, CONTENT + " (tampered)", sig);
      assert.equal(valid, false, "tampered content must not verify");
    });
  });

  it("verifySignatureWithPem (production) returns false when signature bytes are corrupted", () => {
    withKeyEnv(realKeyFilePath, () => {
      const { pem } = resolvePrivateKeyPem();
      const privKey = loadPrivateKey(pem);
      const sig = signContent(privKey, CONTENT);
      const publicKeyPem = createPublicKey(privKey).export({ type: "spki", format: "pem" }) as string;
      // Flip the last byte of the decoded signature.
      const sigBuf = Buffer.from(sig, "base64");
      sigBuf[sigBuf.length - 1] ^= 0xff;
      const valid = verifySignatureWithPem(publicKeyPem, CONTENT, sigBuf.toString("base64"));
      assert.equal(valid, false, "corrupted signature must not verify");
    });
  });

  it("deriveFingerprint (production) equals SHA-256 of the raw 32-byte public key", () => {
    withKeyEnv(realKeyFilePath, () => {
      const { pem } = resolvePrivateKeyPem();
      const privKey = loadPrivateKey(pem);
      const fingerprint = deriveFingerprint(privKey);

      // Cross-check: independently extract the raw 32-byte key and hash it.
      const spkiDer = Buffer.from(
        createPublicKey(privKey).export({ type: "spki", format: "der" }),
      );
      const rawKeyBytes = spkiDer.subarray(12);
      assert.equal(rawKeyBytes.length, 32, "raw Ed25519 public key must be 32 bytes");
      const expectedFp = createHash("sha256").update(rawKeyBytes).digest("hex");

      assert.equal(fingerprint, expectedFp, "production deriveFingerprint must equal SHA-256(raw 32-byte key)");
      assert.match(fingerprint, /^[0-9a-f]{64}$/, "fingerprint must be 64 lowercase hex chars");
    });
  });

  it("rawKeyHexToPem (production) round-trips: sign with private key, verify with reconstructed PEM", () => {
    withKeyEnv(realKeyFilePath, () => {
      const { pem } = resolvePrivateKeyPem();
      const privKey = loadPrivateKey(pem);

      // Extract the raw 32-byte public key hex (as the WaxSeal API returns in public_key).
      const spkiDer = Buffer.from(
        createPublicKey(privKey).export({ type: "spki", format: "der" }),
      );
      const rawKeyHex = spkiDer.subarray(12).toString("hex");
      // Reconstruct a PEM from the raw hex using the production helper.
      const reconstructedPem = rawKeyHexToPem(rawKeyHex);

      // Sign with the private key, verify with the reconstructed PEM.
      const sig = signContent(privKey, CONTENT);
      const valid = verifySignatureWithPem(reconstructedPem, CONTENT, sig);
      assert.equal(valid, true, "signature must verify against PEM reconstructed from raw key hex");

      // Fingerprint derived from reconstructed PEM must match deriveFingerprint.
      const originalFp = deriveFingerprint(privKey);
      const reconstructedSpki = Buffer.from(
        createPublicKey({ key: reconstructedPem, format: "pem" }).export({ type: "spki", format: "der" }),
      );
      const reconstructedFp = createHash("sha256").update(reconstructedSpki.subarray(12)).digest("hex");
      assert.equal(reconstructedFp, originalFp, "fingerprint from reconstructed PEM must match original");
    });
  });
});

// ── Case 8: tools/call with no key configured — live MCP subprocess ────────────
//
// When neither WAXSEAL_PRIVATE_KEY_PEM nor WAXSEAL_KEY_FILE is set the server
// starts successfully (startup validation is skipped). The first call to
// waxseal.document.sign (or waxseal.approval.create) calls loadPrivateKey(),
// which throws a user-readable error. The MCP handler wraps that error in a
// JSON-RPC response with { isError: true, content: [{ text: "Error: …" }] }.
//
// This case confirms:
//   • isError is true in the tools/call response
//   • content[0].text names at least one of the two key env vars (not a raw stack trace)

/**
 * Serialize an MCP JSON-RPC message.
 * The MCP SDK (v1.x) uses newline-delimited JSON — one JSON object per line.
 */
function frameMcpMessage(msg: object): Buffer {
  return Buffer.from(JSON.stringify(msg) + "\n", "utf8");
}

interface RpcResponse {
  id: number;
  result?: { isError?: boolean; content?: Array<{ type: string; text: string }> };
}

/**
 * Spawn the real MCP server (via tsx) without any key env vars, send an
 * initialize + tools/call pair over stdin, and return the parsed tools/call
 * JSON-RPC response together with the process's stderr output.
 */
function runMcpToolCall(
  toolName: string,
  toolArgs: Record<string, unknown>,
): Promise<{ response: RpcResponse; stderr: string }> {
  return new Promise((resolve, reject) => {
    // Build an env that explicitly omits the key vars so the server starts
    // with no key configured regardless of what the parent env has set.
    const cleanEnv: Record<string, string> = {};
    for (const [k, v] of Object.entries(process.env)) {
      if (k === "WAXSEAL_PRIVATE_KEY_PEM" || k === "WAXSEAL_KEY_FILE") continue;
      if (v !== undefined) cleanEnv[k] = v;
    }

    const child = spawn(process.execPath, ["--import", "tsx/esm", INDEX_PATH], {
      env: cleanEnv,
      stdio: ["pipe", "pipe", "pipe"],
    });

    // MCP handshake: initialize → wait for init response → send initialized
    // notification → send tools/call.  The server will not process tool calls
    // until it receives the `notifications/initialized` notification.
    let stdoutBuf = "";
    let stderrBuf = "";
    let settled = false;
    let initResponseReceived = false;

    const sendInitialized = () => {
      // Notification has no id (fire-and-forget per JSON-RPC spec)
      child.stdin.write(
        frameMcpMessage({
          jsonrpc: "2.0",
          method: "notifications/initialized",
          params: {},
        }),
      );
      child.stdin.write(
        frameMcpMessage({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: { name: toolName, arguments: toolArgs },
        }),
      );
    };

    child.stdin.write(
      frameMcpMessage({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2024-11-05",
          capabilities: {},
          clientInfo: { name: "test-probe", version: "1.0" },
        },
      }),
    );

    child.stdout.on("data", (chunk: Buffer) => {
      stdoutBuf += chunk.toString("utf8");

      // MCP SDK uses NDJSON — one complete JSON object per line.
      const lines = stdoutBuf.split("\n");
      // Keep the last (possibly incomplete) line in the buffer.
      stdoutBuf = lines.pop() ?? "";

      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        try {
          const parsed = JSON.parse(trimmed) as RpcResponse;
          // id 1 = initialize response — complete the MCP handshake
          if (parsed.id === 1 && !initResponseReceived) {
            initResponseReceived = true;
            sendInitialized();
          }
          // id 2 = tools/call response — we are done
          if (parsed.id === 2 && !settled) {
            settled = true;
            child.kill("SIGTERM");
            resolve({ response: parsed, stderr: stderrBuf });
          }
        } catch { /* incomplete or non-JSON line — ignore */ }
      }
    });

    child.stderr.on("data", (chunk: Buffer) => {
      stderrBuf += chunk.toString("utf8");
    });

    child.on("error", (err) => {
      if (!settled) { settled = true; reject(err); }
    });

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        child.kill("SIGTERM");
        reject(
          new Error(
            `Timeout waiting for MCP tools/call response.\nstdout=${stdoutBuf}\nstderr=${stderrBuf}`,
          ),
        );
      }
    }, 20_000);
    // Allow the process to exit cleanly even if this timer fires last.
    if (timer.unref) timer.unref();
  });
}

describe("MCP tools/call waxseal.document.sign — no key configured", () => {
  // Run the MCP probe once and share the result across all three assertions.
  let sharedResponse: RpcResponse;

  before(async () => {
    const { response } = await runMcpToolCall("waxseal.document.sign", {
      content: "test document",
    });
    sharedResponse = response;
  });

  it("response has isError: true", () => {
    assert.ok(
      sharedResponse.result?.isError === true,
      `expected isError: true — got: ${JSON.stringify(sharedResponse)}`,
    );
  });

  it("content[0].text mentions WAXSEAL_KEY_FILE or WAXSEAL_PRIVATE_KEY_PEM", () => {
    const text = sharedResponse.result?.content?.[0]?.text ?? "";
    const mentionsEnvVar =
      text.includes("WAXSEAL_KEY_FILE") || text.includes("WAXSEAL_PRIVATE_KEY_PEM");
    assert.ok(
      mentionsEnvVar,
      `content[0].text should name a key env var — got: ${text}`,
    );
  });

  it("content[0].text does not look like a raw Node.js stack trace", () => {
    const text = sharedResponse.result?.content?.[0]?.text ?? "";
    // A raw stack trace typically contains "at " lines with file paths.
    // A user-readable message from loadPrivateKey() will not.
    const looksLikeRawTrace = /\n\s+at /.test(text);
    assert.ok(
      !looksLikeRawTrace,
      `content[0].text should not be a raw stack trace — got: ${text}`,
    );
  });
});

// ── Case 7: WAXSEAL_PRIVATE_KEY_PEM = valid Ed25519 key — positive path ────────
//
// When a genuine Ed25519 key is supplied, validateKeyPemAtStartup must pass
// silently and the process must NOT exit with code 1.
//
// The server's StdioServerTransport reads MCP messages from stdin.  Because
// spawnSync pipes the module source as stdin and then closes it, the transport
// receives EOF and the process exits cleanly (code 0) shortly after the module
// is evaluated.  If for any reason it does not exit before the spawnSync timeout
// fires, the process is sent SIGTERM (exitCode → null).  Both outcomes are
// acceptable — neither is an exit code 1 from validateKeyPemAtStartup.

describe("index.ts startup — valid Ed25519 WAXSEAL_PRIVATE_KEY_PEM (positive path)", () => {
  /** Import the real index.ts; validateKeyPemAtStartup runs at module scope. */
  const probe = `import ${JSON.stringify(INDEX_PATH)};`;

  it("does not exit with code 1 (startup validation passes)", () => {
    const { exitCode } = runProbe(probe, { WAXSEAL_PRIVATE_KEY_PEM: ed25519PrivateKeyPem });
    assert.notEqual(
      exitCode,
      1,
      "process must not exit with code 1 when given a valid Ed25519 key " +
        `(exitCode was ${exitCode})`,
    );
  });

  it("writes nothing to stderr during startup with a valid key", () => {
    const { stderr } = runProbe(probe, { WAXSEAL_PRIVATE_KEY_PEM: ed25519PrivateKeyPem });
    // Strip any informational lines the MCP SDK itself may emit; only fail on
    // [waxseal/mcp] Fatal lines, which are the signature of validateKeyPemAtStartup.
    const fatalLines = stderr
      .split("\n")
      .filter((l) => l.includes("[waxseal/mcp]") && l.includes("Fatal"));
    assert.equal(
      fatalLines.length,
      0,
      `stderr should contain no [waxseal/mcp] Fatal lines for a valid key — got: ${stderr}`,
    );
  });
});

// ── Task #370: tilde (~/) expansion in WAXSEAL_KEY_FILE ───────────────────────
//
// A leading `~/` in WAXSEAL_KEY_FILE must be expanded to the user's home
// directory before the file is read/stat-ed. Non-tilde paths must be preserved
// exactly. These tests use expandTilde with an injected home directory so the
// resolution is fully deterministic and independent of the runner's real HOME.

describe("expandTilde — deterministic tilde resolution", () => {
  const HOME = "/home/controlled-test-user";

  it("expands a leading ~/ using the controlled home directory", () => {
    assert.equal(
      expandTilde("~/.waxseal/key.pem", HOME),
      join(HOME, ".waxseal/key.pem"),
    );
  });

  it("expands a bare ~ to the controlled home directory", () => {
    assert.equal(expandTilde("~", HOME), HOME);
  });

  it("preserves absolute non-tilde paths unchanged", () => {
    assert.equal(expandTilde("/etc/waxseal/key.pem", HOME), "/etc/waxseal/key.pem");
  });

  it("preserves relative non-tilde paths unchanged", () => {
    assert.equal(expandTilde("keys/key.pem", HOME), "keys/key.pem");
  });

  it("does not expand a tilde that is not at the start of the path", () => {
    assert.equal(expandTilde("/tmp/~backup/key.pem", HOME), "/tmp/~backup/key.pem");
  });
});

describe("resolvePrivateKeyPem — WAXSEAL_KEY_FILE tilde expansion (subprocess)", () => {
  it("reads a key file addressed via ~/ by expanding HOME", () => {
    // Point HOME at the temp dir and reference the key file via ~/.
    const keyBaseName = "tilde-ed25519.pem";
    const tildeKeyPath = join(tmpDir, keyBaseName);
    writeFileSync(tildeKeyPath, ed25519PrivateKeyPem, { mode: 0o600 });

    const probe = `
import { resolvePrivateKeyPem } from ${JSON.stringify(RESOLVER_PATH)};
const { pem, source } = resolvePrivateKeyPem();
process.stdout.write(JSON.stringify({ hasPem: pem.includes("PRIVATE KEY"), source }) + "\\n");
`;
    const { exitCode, stdout, stderr } = runProbe(probe, {
      HOME: tmpDir,
      WAXSEAL_KEY_FILE: `~/${keyBaseName}`,
    });
    assert.equal(exitCode, 0, `should read a ~/ key file without exiting(1) — stderr: ${stderr}`);
    const parsed = JSON.parse(stdout.trim());
    assert.equal(parsed.hasPem, true, "resolved PEM should contain a PRIVATE KEY header");
    // source preserves the original (unexpanded) env value.
    assert.equal(parsed.source, `~/${keyBaseName}`, "source should preserve the original ~/ path");

    try { unlinkSync(tildeKeyPath); } catch { /* ignore */ }
  });
});

// ── Task #370: group/other-readable key file warning (subprocess) ─────────────
//
// A key file with group- or other-read permissions (e.g. 0644/0640) must trigger
// a non-fatal [waxseal/mcp] warning on stderr while still returning the PEM.
// A 0600 file must produce no warning. Skipped under root, which bypasses modes.

describe("resolvePrivateKeyPem — key-file permission warning (subprocess)", () => {
  const probe = `
import { resolvePrivateKeyPem } from ${JSON.stringify(RESOLVER_PATH)};
const { pem } = resolvePrivateKeyPem();
process.stdout.write(JSON.stringify({ hasPem: pem.includes("PRIVATE KEY") }) + "\\n");
`;

  it("warns (non-fatally) when the key file is group/other-readable (0644)", () => {
    const openPath = join(tmpDir, "open-0644.pem");
    writeFileSync(openPath, ed25519PrivateKeyPem, { mode: 0o600 });
    chmodSync(openPath, 0o644);
    const { exitCode, stdout, stderr } = runProbe(probe, { WAXSEAL_KEY_FILE: openPath });
    try { unlinkSync(openPath); } catch { /* ignore */ }

    assert.equal(exitCode, 0, `permission warning must be non-fatal — stderr: ${stderr}`);
    assert.equal(JSON.parse(stdout.trim()).hasPem, true, "PEM should still be returned");
    assert.ok(
      stderr.includes("[waxseal/mcp]") && stderr.toLowerCase().includes("warning"),
      `stderr should carry a [waxseal/mcp] warning for 0644 — got: ${stderr}`,
    );
  });

  it("warns (non-fatally) when the key file is group-readable (0640)", () => {
    const openPath = join(tmpDir, "open-0640.pem");
    writeFileSync(openPath, ed25519PrivateKeyPem, { mode: 0o600 });
    chmodSync(openPath, 0o640);
    const { exitCode, stderr } = runProbe(probe, { WAXSEAL_KEY_FILE: openPath });
    try { unlinkSync(openPath); } catch { /* ignore */ }

    assert.equal(exitCode, 0, `permission warning must be non-fatal — stderr: ${stderr}`);
    assert.ok(
      stderr.includes("[waxseal/mcp]") && stderr.toLowerCase().includes("warning"),
      `stderr should carry a [waxseal/mcp] warning for 0640 — got: ${stderr}`,
    );
  });

  it("does NOT warn when the key file is owner-only (0600)", () => {
    const safePath = join(tmpDir, "safe-0600.pem");
    writeFileSync(safePath, ed25519PrivateKeyPem, { mode: 0o600 });
    chmodSync(safePath, 0o600);
    const { exitCode, stderr } = runProbe(probe, { WAXSEAL_KEY_FILE: safePath });
    try { unlinkSync(safePath); } catch { /* ignore */ }

    assert.equal(exitCode, 0, `0600 file should resolve cleanly — stderr: ${stderr}`);
    assert.ok(
      !stderr.toLowerCase().includes("warning"),
      `stderr should contain no warning for a 0600 file — got: ${stderr}`,
    );
  });
});
