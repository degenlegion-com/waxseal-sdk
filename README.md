# WaxSeal developer SDK

**Let people sign in without passwords and let your app check whether a signed document has changed.**

![A signed delivery order passes verification at 50 units, fails when edited to 51, then passes again when restored.](docs/delivery-order.gif)

**[Run the example locally](examples/quickstart/README.md)** · [Developer guides](https://waxseal.id/developers) · [Sign-in integration](https://waxseal.id/developers/waxseal-logins)

The same signature is checked three times in the recording. Only one digit changes. Try it with your own text using the local example below.

- **Verify documents locally.** Check a signature against the expected signer without uploading the file.
- **Add sign-in.** Use the hosted widget and verify the response on your server. An approved site gets its own customer identifier.
- **Connect an agent.** Sign sample content through the local MCP server and check the result independently.
- **Receive signed webhooks.** Validate the delivery against trusted public keys before processing the event.
- **Generate keys offline.** Create keys on your machine with the standalone CLI.

## Try the one-digit edit

With Node 22 or later, run the following in a terminal. This example uses a temporary signing key and needs no WaxSeal account.

```sh
git clone --depth 1 https://github.com/degenlegion-com/waxseal-sdk.git
cd waxseal-sdk/examples/quickstart
npm install
npm run demo
```

```text
MATCH Release 50 units to North Pier.
CHANGED Release 51 units to North Pier.
```

Run `npm start` in the same directory for [React and Express](examples/quickstart/server.mjs), or `npm run agent` for the [MCP client](examples/quickstart/agent.mjs). See the [data flow and troubleshooting guide](examples/quickstart/README.md).

## Already using Clerk, Google or your own login?

Keep that session. [Run the three companion examples](examples/coexistence/README.md) to bind an approval to one signed-in account and the exact dispatch terms. The local demo uses simulated host sessions, real signatures and a SQLite receipt. A second submission cannot record another approval.

For a standalone Sign, Approve or Verify button, see the [action widget guide](https://github.com/degenlegion-com/waxseal.id/blob/main/artifacts/wax-seal/docs/action-widgets.md). Opening the flow is only the first step. Verify the resulting proof before acting.

## Could the agent place this order?

Run `node marketplace.mjs` in `examples/quickstart` after installation. In the [local marketplace walkthrough](examples/quickstart/marketplace.mjs), a buyer signs an agreement, a company authorizes a representative to accept it, and an agent signs a $475 order under a $500 limit. Both parties check their own copy. Change the amount to $480 and the signature fails. A genuinely signed $500.01 order still exceeds the limit.

The example uses disposable keys, a simulated login and in-memory evidence. It makes no payment or binding dispute decision. A live marketplace must independently establish identities, check current permissions, enforce spending limits and one-time use transactionally, and retain the signed records.

## Choose your integration

The widget and sign-in API handle authentication. Use the packages below for signature verification, agent tools and key generation. A valid signature alone does not authorize a purchase.

| Published package | Use | Requires |
| --- | --- | --- |
| [@waxseal/verify 2.0.0](https://www.npmjs.com/package/@waxseal/verify) | Ed25519, detached document digests, React badge, outbound webhook verification | Modern browser Web Crypto or Node 22+. Webhooks require Node. |
| [@waxseal/mcp 2.0.0](mcp/README.md) | Local stdio tools and PKCE helpers | Node 22+ |
| [@waxseal/keygen 0.1.1](keygen/README.md) | Offline P-256, P-384, P-521 and Ed25519 keys | Node 22+ |

All three versions were published on December 20, 2026. Clean public installs passed 24 consumer checks. When upgrading from @waxseal/verify 1.0.0, review the fingerprint migration below before using v2 webhook or badge imports.

## Webhooks

[Webhook guide](https://waxseal.id/developers/webhooks) · [Local key tools](https://waxseal.id/developers/tools/keys) · [Free domain verification](https://waxseal.id/business/verified)

Install with `npm install @waxseal/verify@2`. For WaxSeal signed outbound deliveries use the [Express receiver](examples/webhook-express.js) before any JSON parser. Pass a fresh public key document from the trusted [discovery endpoint](https://api.waxseal.id/.well-known/waxseal-webhook-keys.json). Never use request-supplied keys or discovery URLs. No private key or shared secret is needed.

```js
import { acceptWebhook, fetchWebhookKeys } from '@waxseal/verify/webhooks';

export async function receive(rawBytes, headers, inbox) {
  const keys = await fetchWebhookKeys();
  return acceptWebhook({body: rawBytes, headers, keys}, attempt =>
    inbox.enqueueOnce(attempt, rawBytes)
  );
}
```

Implement `enqueueOnce` using a durable transaction shared by all receiver instances. Store the immutable payload and reserve the signed nonce and delivery ID with separate unique constraints. Return true only on commit, false on a duplicate, and throw on transient failures. Scope the store to a trusted feed. Keep nonces for at least 601 seconds and delivery IDs for the entire retry period. Deduplicate consequential actions separately using signed business identifiers. The delivery ID is transport metadata and can be changed independently. Verify the intended subscription, subject and event policy before acting. A valid signature alone cannot identify the intended recipient.

`acceptWebhook` returns attempt metadata or null for invalid or duplicate deliveries. Storage and discovery failures propagate. To distinguish duplicates for HTTP acknowledgement, use `verifyWebhookSignature` followed by the transaction as in the Express example. Verification alone has no replay memory. Rate-limit requests. For high volume, cache discovery briefly within server cache policy, coalesce refreshes on unknown IDs and fail closed when fresh keys are unavailable.

### Wire contract

- Preserve exact UTF-8 bytes including whitespace. Signatures cover the ASCII timestamp, a period, the nonce, a period and the unmodified body. Parse JSON only after authentication. The body contains event, timestamp and data. Use the **header timestamp** for freshness.
- Require X-Webhook-Timestamp (Unix seconds within ±300 seconds), X-Webhook-Nonce (24 base64url characters), X-Webhook-Delivery-Id, X-Webhook-Key-Id, X-Webhook-Algorithm (ES384), X-Webhook-Version (2) and X-Signature (`es384=` plus standard base64 of a DER ECDSA P-384/SHA-384 signature). Reject duplicate headers at ingress.
- Require exactly one matching active or eligible overlap key. Retired keys fail. Only explicitly setting `allowLegacyOverlap: true` permits Ed25519 v1 during a published rotation window under 24 hours. Leave it off for new receivers.
- Remove the old HMAC example. This envelope is distinct from JWT, Stripe webhook verification and unsigned callbacks. Keep those endpoints separate.

## Identity and document signatures

```js
import { computeFingerprint, verifySignatureLocal, verifyDocument } from '@waxseal/verify';

export async function checkMessage(publicKeyPem, trustedFingerprint, message, signature) {
  return await computeFingerprint(publicKeyPem) === trustedFingerprint &&
    await verifySignatureLocal(publicKeyPem, message, signature);
}
```

The two helpers above work locally. Compare with an independently trusted lowercase fingerprint. An attacker can supply their own matching key and signature. **Migration from v1** — computeFingerprint now hashes the 32 raw Ed25519 public key bytes. Use computeSpkiFingerprint to compare historic SHA-256 SPKI DER values. Derive both from a trusted key before migrating stored IDs. Never silently treat these identifiers as interchangeable.

- `checkOnChain(fingerprint)` and `verifySeal({fingerprint})` perform a registry lookup. Membership alone cannot prove a signature. Supply publicKeyPem, message and signature together for signature verification. Partial inputs fail. With a signature, valid reports local validity even if the registry is unavailable. Check onChain and error separately. Lookup sends the fingerprint and optional chain to the API.
- `hashDocument(bytes)` returns lowercase SHA-256 hex. `verifyDocument({document, fingerprint, publicKeyPem, signature, signatureFormat:'bytes'})` checks an MCP content signature over the binary digest. The default format is 'hex' for signatures over lowercase hex text. Neither mode interprets agreement terms or countersignatures. Use the [portable proof verifier](https://waxseal.id/verify) for WaxSeal Sign proofs.
- `createVerifier(apiBase)` binds lookups to a trusted API. The optional React export `WaxSealBadge` from `@waxseal/verify/badge` takes a fingerprint and displays registry membership. It conveys no current authority, domain control or business approval.
- The verifier supports ESM and CommonJS. Node 22+ is the supported server baseline. Browser consumers need Ed25519 Web Crypto support in a secure context.

## Reproduce the checks

In the root and separately in mcp, run `npm install --ignore-scripts`, `npm test` and `npm pack --dry-run`. In keygen run `npm test` and `npm pack --dry-run`. The test suites use temporary keys and controlled fixtures. They require no production credentials. Inspect the tarballs before staging each release.

MIT. See [LICENSE](LICENSE).
