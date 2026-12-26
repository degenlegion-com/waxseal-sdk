import { generateKeyPairSync, sign } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { computeFingerprint, hashDocument, verifySignatureLocal } from '@waxseal/verify';

export const original = 'Release 50 units to North Pier.';
export const changed = original.replace('50', '51');

export async function prepare() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const publicKeyPem = publicKey.export({ format: 'pem', type: 'spki' });
  // The signer is created here. In an app, pin the expected identity independently.
  const expected = await computeFingerprint(publicKeyPem);
  const bytes = Buffer.from(await hashDocument(original), 'hex');
  const signature = sign(null, bytes, privateKey).toString('base64url');
  return { publicKeyPem, expected, signature };
}

export async function verify(text, proof) {
  if (await computeFingerprint(proof.publicKeyPem) !== proof.expected) return false;
  const bytes = Buffer.from(await hashDocument(text), 'hex');
  return verifySignatureLocal(proof.publicKeyPem, bytes, proof.signature);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const proof = await prepare();
  for (const text of [original, changed]) {
    console.log(await verify(text, proof) ? 'MATCH' : 'CHANGED', text);
  }
}
