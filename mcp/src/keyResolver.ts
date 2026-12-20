/**
 * Key-resolution helpers extracted for testability.
 * Imported by index.ts; also imported directly by tests.
 */

import { createPrivateKey } from "node:crypto";
import { readFileSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

export interface ResolvedKey {
  /** The PEM string, or empty string when no key is configured. */
  pem: string;
  /**
   * The file path when the key came from WAXSEAL_KEY_FILE, or null when it
   * came from WAXSEAL_PRIVATE_KEY_PEM / was not configured.
   */
  source: string | null;
}

/**
 * Expand a leading `~/` (or a bare `~`) in a path to the user's home directory.
 *
 * Only a tilde at the very start of the path is expanded; a tilde anywhere else
 * (e.g. `/tmp/~foo`) is left untouched. The home directory is resolved via the
 * injected `home` argument so tests can supply a controlled value deterministically.
 *
 * Non-tilde paths are returned unchanged.
 */
export function expandTilde(filePath: string, home: string = homedir()): string {
  if (filePath === "~") return home;
  if (filePath.startsWith("~/")) {
    return join(home, filePath.slice(2));
  }
  return filePath;
}

/**
 * Warn (non-fatally) to stderr when a key file is readable by group or other.
 *
 * Ed25519 private key files should be `0600` (owner read/write only). If the
 * mode grants group- or other-read (e.g. `0644`/`0640`), emit a warning so the
 * operator can tighten permissions. A `0600` file produces no warning. Any
 * error while stat-ing the file is ignored — this check must never be fatal.
 */
function warnIfKeyFileTooOpen(resolvedPath: string, displayPath: string): void {
  try {
    const { mode } = statSync(resolvedPath);
    // Low 9 bits are the permission bits; the bottom 6 cover group + other.
    const groupOther = mode & 0o077;
    if (groupOther !== 0) {
      const octal = (mode & 0o777).toString(8).padStart(4, "0");
      process.stderr.write(
        `[waxseal/mcp] Warning: WAXSEAL_KEY_FILE "${displayPath}" has permissions ${octal}; ` +
          `it is readable by group or others. Restrict it to owner-only (chmod 600 "${displayPath}").\n`,
      );
    }
  } catch {
    /* stat failure is non-fatal; the read below reports any real error */
  }
}

/**
 * Resolve the Ed25519 private key PEM from the environment.
 *
 * Resolution order:
 *   1. WAXSEAL_PRIVATE_KEY_PEM (inline PEM string)
 *   2. WAXSEAL_KEY_FILE (path to a PEM file)
 *
 * A leading `~/` in WAXSEAL_KEY_FILE is expanded to the user's home directory.
 *
 * If WAXSEAL_KEY_FILE is set but the file cannot be read, the function writes
 * a diagnostic to stderr and exits the process with code 1.
 *
 * If the file is readable but its permissions expose it to group or other reads
 * (e.g. `0644`/`0640`), a non-fatal warning is written to stderr.
 *
 * Returns { pem: "", source: null } when neither variable is set.
 */
export function resolvePrivateKeyPem(): ResolvedKey {
  const inline = process.env["WAXSEAL_PRIVATE_KEY_PEM"];
  if (inline) return { pem: inline, source: null };

  const keyFile = process.env["WAXSEAL_KEY_FILE"];
  if (keyFile) {
    const resolvedPath = expandTilde(keyFile);
    try {
      const pem = readFileSync(resolvedPath, "utf8");
      warnIfKeyFileTooOpen(resolvedPath, keyFile);
      return { pem, source: keyFile };
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      process.stderr.write(
        `[waxseal/mcp] Fatal: WAXSEAL_KEY_FILE is set to "${keyFile}" but the file could not be read: ${detail}\n`,
      );
      process.exit(1);
    }
  }

  return { pem: "", source: null };
}

/**
 * Load the configured Ed25519 private key.
 *
 * Throws a descriptive Error when:
 *   - no key is configured (empty / whitespace-only PEM)
 *   - the PEM is malformed / not a valid Ed25519 key
 */
export function loadPrivateKey(pem: string): ReturnType<typeof createPrivateKey> {
  if (!pem.trim()) {
    throw new Error(
      "No private key is configured. " +
        "Set WAXSEAL_KEY_FILE to the path of your Ed25519 private key PEM file (e.g. ~/.waxseal/key.pem), " +
        "or set WAXSEAL_PRIVATE_KEY_PEM to the PEM string directly.",
    );
  }
  // createPrivateKey throws a native ERR_OSSL_* or ERR_INVALID_ARG_TYPE on bad input.
  return createPrivateKey({ key: pem, format: "pem" });
}
