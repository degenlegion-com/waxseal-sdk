# WaxSeal MCP server

Run a local stdio server with Node 22+ and an MCP client. Install [@waxseal/mcp](https://www.npmjs.com/package/@waxseal/mcp) with `npm install @waxseal/mcp@2.0.0` and run the installed waxseal-mcp binary. For a checkout, run `npm install --ignore-scripts && npm test` here, then configure the client to execute Node with the absolute path to bin/waxseal-mcp.

| Tool | Behavior |
| --- | --- |
| waxseal.info | Describes configured capabilities |
| waxseal.identity.verify | Queries registry metadata and checks the returned key against the requested fingerprint |
| waxseal.document.sign | Signs the SHA-256 digest bytes of UTF-8 content with a local Ed25519 key |
| waxseal.signature.verify | Requires the matching active registry key and verifies an MCP content signature |
| waxseal.approval.create | Signs action, context, fingerprint and validity times. Expiry is 1–1440 whole minutes, default 10 |
| waxseal.approval.verify | Checks the action token against an active key and expiry. Always supply expected_fingerprint from trusted policy |
| waxseal.statement.provenance_report | Requests a report for a public statement. HTTP 402 returns x402Required. This build cannot pay or load a buyer wallet |

Only configure WAXSEAL_KEY_FILE for a trusted signing process. Use an owner-only Ed25519 PKCS#8 PEM file. WAXSEAL_PRIVATE_KEY_PEM takes precedence if set. Never paste secrets into prompts, command arguments or committed client settings. Omit both for a verification-only agent. Registry requests use https://api.waxseal.id by default. Only override WAXSEAL_API_URL with a trusted server, particularly if WAXSEAL_API_TOKEN is set.

Keep signing separate from execution. A process with a signing key can mint its own tokens. Require human review outside the agent, compare the exact action and context against policy, bind a unique operation ID into context and consume it once in a durable store. A cached registry response can lag revocation. Independently recheck authority before high-impact actions. Token contents are readable.

V2 keeps the six prior tools and adds the report request. It checks the API's found, verified, keyAlgorithm, rawPublicKeyHex and keyStatus fields. A free local key may have no registry entry. For detached signatures with a trusted public key use @waxseal/verify with signatureFormat set to bytes. For signed webhook events use [the Node receiver](https://github.com/degenlegion-com/waxseal-sdk#webhooks).

The ESM subpath @waxseal/mcp/pkce exports generatePkceChallenge and buildAuthorizationUrl. Store the verifier privately and validate state, nonce and callback binding in your application. These helpers do not complete a sign-in.
