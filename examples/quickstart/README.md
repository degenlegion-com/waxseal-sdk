# Change one digit. Check the signature.

A dispatch instruction says **50 units**. What happens if someone changes it to **51**? Check the exact same signature in Node, a React app with an Express API, or an agent using MCP. All three examples run on your machine with disposable Ed25519 keys. No account, wallet, API token or AI subscription is required.

## First run

Use Node 22 or later. From the root of this repository, run the following commands.

```sh
cd examples/quickstart
npm install
npm run demo
```

You should see both results.

```text
MATCH Release 50 units to North Pier.
CHANGED Release 51 units to North Pier.
```

The first install needs npm access. After installation, you can disconnect. Each example creates a new signer in memory and discards it on exit. No sample text goes to WaxSeal.

| Try it | Command | What to look for |
| --- | --- | --- |
| [Node verifier](proof.mjs) | `npm run demo` | An edit changes the verdict without changing the signature. |
| [React](client.jsx) + [Express](server.mjs) | `npm start` | Open [the local app](http://127.0.0.1:4173). Click **Try 51 units**, then **Restore original**. Edit the text yourself. Stop with Ctrl+C. |
| [Agent with a local MCP server](agent.mjs) | `npm run agent` | The client discovers the signing tool and checks its output independently. Expect “MCP signature verified. Edited instruction rejected.” |
| [Regression checks](checks.test.mjs) | `npm test` | Three tests cover exact bytes, signer identity, the local HTTP exchange and MCP interoperability. |

## What the code checks

```mermaid
flowchart TD
  A[Original UTF-8 instruction] --> B[SHA-256 digest bytes]
  B --> C[Ed25519 signer in Node or MCP]
  C --> D[Fixed signature]
  E[Candidate text from React or Node] --> F[Recompute digest bytes]
  D --> G[Local verification]
  F --> G
  H[Trusted public key and fingerprint] --> G
  G --> I{Match?}
  I -->|Yes| J[Original bytes]
  I -->|No| K[Reject]
```

The [verification helper](proof.mjs) uses `computeFingerprint`, `hashDocument` and `verifySignatureLocal` from `@waxseal/verify`. It converts the hexadecimal digest to **32 bytes** before verification, matching the MCP signing format. The agent converts the returned base64 signature to base64url. The verifier gets its expected fingerprint from the local signer setup, independently of the agent response.

**React and Express.** The browser fetches the sample and sends edits to an Express process listening only on loopback. The server keeps its signature and trusted key fixed. No private key reaches the browser. Use sample data only. This route checks the example text and does not authorize a dispatch.

| Request | Response |
| --- | --- |
| `GET /sample` | `{text, fingerprint}` for the current run |
| `POST /verify` with `Content-Type: application/json` and `{"text":"Release 50 units to North Pier."}` | `{match: true, fingerprint}` |
| Same request with 51 units | `{match: false, fingerprint}` |
| Missing or non-string text | HTTP 400 |

**Agent.** The client starts the installed `@waxseal/mcp` process over standard input and output, calls `waxseal.document.sign` with test text, then checks both versions locally. No model executes a transaction. A matching signature establishes integrity under the expected key. It grants no permission to spend or ship. For real use, keep signing authority separate from agent execution, validate the intended signer against your own trusted records and enforce scope, expiry and revocation. See [MCP configuration](../../mcp/README.md).

## Troubleshooting

| Symptom | Next check |
| --- | --- |
| Package missing | Run `node -v` and confirm Node 22+. Install in this directory, even if the repository root is already installed. |
| Port 4173 busy | Run `PORT=4174 npm start` in a POSIX shell or `$env:PORT=4174` then `npm start` in PowerShell. Open the printed address. |
| Server restarted | Reload to pick up its new temporary signer. |
| Text looks identical but fails | Restore the original. Check trailing spaces, line endings and UTF-8 encoding. The verifier compares exact bytes. |
| Integrating another signer | Check whether it signed raw digest bytes or the lowercase hex string. Verify with the same format and the independently trusted key. |
| Agent will not start | Confirm local subprocess execution is permitted and run `npm test`. The demo supplies its own temporary key. Leave production credentials out. |

For a different workflow, see [the SDK reference](../../README.md), [webhook receiver](../webhook-express.js) or [sign-in integrations](https://waxseal.id/developers).
