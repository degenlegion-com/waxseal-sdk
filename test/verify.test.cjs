const assert = require("node:assert/strict");
const { test } = require("node:test");
const { verifySeal } = require("@waxseal/verify");

const fingerprint = "ab".repeat(32);
const signedOptions = {
  fingerprint,
  publicKeyPem: "example public-key fixture",
  message: "challenge",
  signature: "example-signature-fixture",
};

function mockResponse(ctx, body, status = 200) {
  return ctx.mock.method(globalThis, "fetch", async () => Response.json(body, { status }));
}

test("uses the public verify route and maps the on-chain response into the SDK shape", async (ctx) => {
  const fetch = mockResponse(ctx, {
    fingerprint,
    valid: true,
    onChain: true,
    owner: "0x0000000000000000000000000000000000000001",
    displayName: "Ada",
    chain: { name: "Base", key: "base", chainId: 8453 },
  });
  const result = await verifySeal({ fingerprint: fingerprint.toUpperCase() });
  const [url, request] = fetch.mock.calls[0].arguments;
  assert.equal(url, "https://api.waxseal.id/verify/seal");
  assert.equal(request.method, "POST");
  assert.equal(request.redirect, "error");
  assert.deepEqual(JSON.parse(request.body), { fingerprint });
  assert.deepEqual(result, {
    fingerprint,
    valid: true,
    onChain: true,
    walletAddress: "0x0000000000000000000000000000000000000001",
    displayName: "Ada",
    chain: "base",
  });
});

test("preserves the distinction between signature validity and on-chain presence", async (ctx) => {
  const fetch = mockResponse(ctx, { fingerprint, onChain: false, valid: true, publicKeyVerified: true });
  assert.deepEqual(await verifySeal(signedOptions), {
    fingerprint, onChain: false, valid: true, signatureValid: true, publicKeyConfirmed: true,
  });
  assert.deepEqual(JSON.parse(fetch.mock.calls[0].arguments[1].body), signedOptions);
});

test("denies invalid signatures despite a matching on-chain seal", async (ctx) => {
  mockResponse(ctx, { fingerprint, onChain: true, valid: false, publicKeyVerified: true });
  assert.deepEqual(await verifySeal(signedOptions), {
    fingerprint, onChain: true, valid: false, signatureValid: false, publicKeyConfirmed: true,
  });
});

test("rejects partial signing input without silently doing an unsigned lookup", async (ctx) => {
  const fetch = mockResponse(ctx, {});
  const { publicKeyPem, ...partial } = signedOptions;
  const result = await verifySeal(partial);
  assert.equal(result.valid, false);
  assert.match(result.error, /requires publicKeyPem/);
  assert.equal(fetch.mock.callCount(), 0);
});

test("rejects a success payload for a different fingerprint", async (ctx) => {
  mockResponse(ctx, { fingerprint: "ff".repeat(32), onChain: true, valid: true });
  const result = await verifySeal({ fingerprint });
  assert.equal(result.valid, false);
  assert.match(result.error, /Unexpected/);
});

test("requires signed response evidence when verifying a signature", async (ctx) => {
  mockResponse(ctx, { fingerprint, onChain: true, valid: true });
  assert.equal((await verifySeal(signedOptions)).valid, false);
});

test("returns HTTP errors and rejects HTML success responses", async (ctx) => {
  const fetch = mockResponse(ctx, { error: "Too many requests" }, 429);
  assert.equal((await verifySeal({ fingerprint })).error, "Too many requests");
  fetch.mock.mockImplementation(async () => new Response("<html>Sign in</html>"));
  const result = await verifySeal({ fingerprint });
  assert.equal(result.valid, false);
  assert.equal(result.onChain, false);
  assert.match(result.error, /Unexpected/);
});

test("the ESM package export verifies through the same public endpoint", async (ctx) => {
  const fetch = mockResponse(ctx, { fingerprint, onChain: false, valid: false });
  const esm = await import("@waxseal/verify");
  assert.deepEqual(await esm.verifySeal({ fingerprint }), { fingerprint, onChain: false, valid: false });
  assert.equal(fetch.mock.calls[0].arguments[0], "https://api.waxseal.id/verify/seal");
});

test("the badge and webhook exports load in both formats with React 17", async () => {
  for (const load of [require, (name) => import(name)]) {
    const badge = await load("@waxseal/verify/badge");
    const webhooks = await load("@waxseal/verify/webhooks");
    assert.equal(typeof badge.WaxSealBadge, "function");
    assert.equal(typeof webhooks.verifyWebhookSignature, "function");
  }
});
