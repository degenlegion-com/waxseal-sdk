# Keep your login. Ask for a signature when it matters.

Your customer signs in with Clerk, Google or your existing account system. When the customer approves a specific dispatch, this example asks for a separate signature. Your application keeps its login, session and account identifiers. A signed receipt records the decision. The example never ships goods or charges a card.

## Try all three paths

Use Node 22.13+ with `node:sqlite` available. From the SDK root run

```sh
cd examples/coexistence
npm install
npm run demo
npm test
```

Each provider should print “approval recorded once · repeat refused”. The [walkthrough](demo.mjs) uses simulated signed-in accounts, loopback Express, temporary keys, real Ed25519 signatures and SQLite in memory. No live provider credentials are needed. Never use its session fixture or disposable keys in production.

## Connect a host application

Use one adapter per deployment or select the adapter from a trusted server session. Keep your app's authentication, rate limits, CSRF checks and authorization middleware in place. The example adds Express 5 routes at `/actions`. It expects a browser POST from the configured HTTPS origin.

```js
import { DatabaseSync } from 'node:sqlite';
import { companion } from './companion.mjs';
import { existingSession } from './providers.mjs';

const origin = 'https://shop.example';
const db = new DatabaseSync('receipts.sqlite');
const bindingKey = Buffer.from(process.env.ACTION_BINDING_KEY, 'base64');

app.use('/actions', companion({
  origin, db, bindingKey, session: existingSession,
  async resolveAction({ provider, subject, action }) {
    // Your database must authorize this subject for this exact operation.
    const order = await orders.pendingFor(provider, subject, action);
    const key = await accounts.currentEnrolledKey(provider, subject);
    if (!order || !key) return null;
    return {
      revision: String(order.version),
      terms: order.exactInstruction,
      fingerprint: key.fingerprint,
      publicKeyPem: key.publicKeyPem,
    };
  },
}));
```

Supply your own `app`, `orders` and `accounts`. Use a stable random server key of at least 32 bytes, encoded as base64. A change to this key changes the account bindings. Plan a migration before rotation. Use unique action IDs and versions. Include tenant, amount, currency, recipient and other material details in the exact instruction. The example accepts up to 512 characters for each text field.

**Identity binding.** Use an independently enrolled Ed25519 public key and its trusted v2 fingerprint. Enrollment and replacement require your separately authenticated account-linking and key-possession checks. Never enroll from the current approval submission, email similarity, a public card, or a wallet address. The widget's site-specific subject is distinct from a public key fingerprint.

### Existing account

The [existingSession adapter](providers.mjs) expects a verified server session with a string `req.session.userId` and `req.sessionID`. Adjust the adapter for your middleware. Requests cannot choose the account in their JSON.

### Clerk

For an app already using [Clerk Express](https://clerk.com/docs/reference/express/get-auth), keep the official `clerkMiddleware()` first. Import the following and pass `session: clerkSession(getAuth)` instead of `session: existingSession`.

```js
import { getAuth } from '@clerk/express';
import { clerkSession } from './providers.mjs';
```

The adapter requires an authenticated session with a user and session ID. Keep the host application's allowed-origin, tenant and membership checks.

### Google

If your app already stores Google's verified subject in a server session, pass `session: googleSession`. Otherwise use [Google's server verification](https://developers.google.com/identity/gsi/web/guides/verify-google-id-token) in your existing callback before establishing the session. Install `google-auth-library` in the host app if required.

```js
import { OAuth2Client } from 'google-auth-library';
import { googleSession, googleSubject } from './providers.mjs';

const client = new OAuth2Client();
// Inside the existing callback, after the app's CSRF and login-state checks.
const googleSub = await googleSubject(client, process.env.GOOGLE_CLIENT_ID, req.body.credential);
// Rotate and save your app's session with googleSub in req.session.googleSub.
```

Use the web client ID as the expected audience. The provider adapters rely on the host's trusted provider libraries. Automated tests exercise their interfaces with fixtures.

## Review, sign and confirm

Serve [approve.mjs](approve.mjs) as a browser module in your own app. Call `approve(actionId, reviewAndSign)` from a deliberate user action. The host provides a trusted signing UI. Show the exact document, including destination and terms, before consent. Return null to cancel. To approve, sign the 32 SHA-256 digest bytes of the UTF-8 document with the enrolled Ed25519 key and return an unpadded base64url signature. Keep the key on its signing device. For the same signing format over MCP, see the [local MCP example](../quickstart/agent.mjs). The generic Sign and Approve links alone do not constitute a receipt.

| POST | JSON body | Result |
|---|---|---|
| `/actions/:action/challenge` | `{}` | `id`, exact `document` string and `expires` in epoch milliseconds |
| `/actions/:action/confirm` | `{id,signature}` | `decision` equal to `recorded`, receipt ID, digest and acceptance time |

Each challenge expires in two minutes. A repeat challenge for the same session and action version returns the original document while pending. A second confirmation receives HTTP 409. For 401, resume the host login. For 403, check permission, origin and key enrollment. For 409, reconcile the existing receipt before asking for another signature.

SQLite enforces one recorded approval per bound account, action and revision on one durable database. Protect receipt contents and manage retention. For multiple replicas, use a shared transactional database with the same uniqueness and conditional update. Apply any commercial effect separately in a transaction with fresh permission, version, revocation and idempotency checks. The local verification path makes no online registry or revocation query.
