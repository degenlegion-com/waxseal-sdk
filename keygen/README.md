# Free P-384 key generator for webhooks, plus P-256, P-521 and Ed25519

Generate a signing key pair on your computer, check that it works, and share only the public key. No account, dependencies or network connection required after downloading the source and installing Node.js 22 or later. The npm CLI is [@waxseal/keygen](https://www.npmjs.com/package/@waxseal/keygen). Run `npx @waxseal/keygen@0.1.1 --curve P-384 --out webhook-dev`.

**Receiving WaxSeal webhooks?** Use the published WaxSeal public keys with [@waxseal/verify/webhooks](https://github.com/degenlegion-com/waxseal-sdk#webhooks). Generating your own key cannot authenticate WaxSeal deliveries.

## Generate a P-384 key pair

From a trusted checkout of this repository, change to a private directory outside the checkout and use the absolute path to the script. On Windows use a folder with access restricted to your account.

```sh
node /path/to/waxseal-sdk/keygen/keygen.mjs --curve P-384 --out webhook-dev
```

The generator exports the pair in memory, imports it again, signs a random challenge, verifies it and checks that a modified challenge fails. It prints a SHA-256 fingerprint of the public SPKI encoding. It refuses to reuse an existing output directory.

- **private.pem** contains an unencrypted PKCS#8 private key. Keep it in your secret manager. Never commit it, share it with a receiver or paste it into a ticket.
- **public.pem** contains the SPKI public key. Give this to the verifier over a trusted channel.

For a JSON Web Key use `--format jwk`. For binary PKCS#8 and SPKI use `--format der`. A private JWK is just as sensitive as a private PEM. The CLI requests owner-only directory and file modes on POSIX systems. Check local access controls, sync settings and backups before use.

## Which curve does my integration need?

| Curve | Accepted alternative names | Approx. classical strength | Typical use |
| --- | --- | --- | --- |
| P-256 | prime256v1, secp256r1, p256 | 128 bits | ES256 with SHA-256 |
| P-384 | secp384r1, p384 | 192 bits | ES384 with SHA-384 |
| P-521 | secp521r1, p521 | 256 bits | ES512 with SHA-512 |
| Ed25519 | ed25519 | 128 bits | Ed25519 signatures |

Choose the exact curve and signature encoding required by your receiver. P-521 uses ES512 in JOSE. An EC key alone does not define a token format. A generic key pair does not register a WaxSeal identity, and the SPKI digest is not a WaxSeal identity fingerprint.

## Verify a sample without uploading anything

For the P-384 PEM pair above, run these commands from the parent of webhook-dev using OpenSSL and a POSIX shell.

```sh
printf '%s' 'Order 42 approved' > webhook-dev/example.txt
openssl dgst -sha384 -sign webhook-dev/private.pem -out webhook-dev/example.sig webhook-dev/example.txt
openssl dgst -sha384 -verify webhook-dev/public.pem -signature webhook-dev/example.sig webhook-dev/example.txt
```

Expect **Verified OK**. Change 42 to 43 in the message and run the final command again. Verification should fail. This signs raw example bytes with an ASN.1 DER signature, not a JWT or a complete webhook envelope.

For deployments, use separate keys and IDs for development and production. Prefer a non-exportable key generated inside your KMS or HSM when supported. Distribute the new public key before switching signers. Test your receivers and keep the previous verification key available for the planned overlap.

## From sign-in to signed agreements

A valid signature tells you which key signed a message. Could the person or agent behind that key approve this order? Do they still have permission? [WaxSeal](https://waxseal.id) helps developers connect sign-in, signed statements and approval workflows. [Explore developer guides](https://waxseal.id/developers) or [try WaxSeal](https://waxseal.id/create).

[Curve parameters and strength](https://doi.org/10.6028/NIST.SP.800-186) · [JOSE algorithm names](https://www.rfc-editor.org/rfc/rfc7518#section-3.4)
