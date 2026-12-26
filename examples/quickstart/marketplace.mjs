// Run node marketplace.mjs in examples/quickstart after npm install.
// Local evidence walkthrough. Fictional accounts, simulated login and order.
// No external identity check, payment, durable storage or dispute adjudication.
import assert from 'node:assert/strict';
import { generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import { computeFingerprint, hashDocument } from '@waxseal/verify';
import { verify } from './proof.mjs';

async function actor() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const publicKeyPem = publicKey.export({ type:'spki', format:'pem' });
  const expected = await computeFingerprint(publicKeyPem);
  return {
    expected, publicKeyPem,
    async seal(text) {
      return sign(null, Buffer.from(await hashDocument(text), 'hex'), privateKey).toString('base64url');
    }
  };
}

// In production, obtain these public identities from independent enrollment.
// Private keys stay with the corresponding signers. Never accept a trust
// directory provided only by the party presenting a disputed receipt.
const [buyer, company, rep, agent] = await Promise.all(Array.from({ length:4 }, actor));
const directory = [buyer, company, rep, agent].map(({ expected, publicKeyPem }) => ({ expected, publicKeyPem }));
const id = randomUUID();
const challenge = JSON.stringify(['login', 'market.example', randomUUID()]);
assert(await verify(challenge, { ...directory[0], signature:await buyer.seal(challenge) }));
console.log('Buyer answered a fresh local sign-in challenge.');

const terms = JSON.stringify(['agreement', id, buyer.expected, company.expected, 'one desk', 'USD', 50000]);
const authority = JSON.stringify(['may accept', rep.expected, terms]);
const delegation = JSON.stringify(['may order', agent.expected, terms]);
const order = cents => JSON.stringify(['order', terms, cents]);
const packet = {
  terms, cents:47500,
  buyer:await buyer.seal(terms),
  company:await company.seal(authority),
  representative:await rep.seal(terms),
  delegation:await buyer.seal(delegation),
  agent:await agent.seal(order(47500))
};

// Reconstruct the signed instructions from the expected transaction and
// trusted identities. Review never needs any of the signers' private keys.
async function review(p, expectedId, [customer, seller, representative, worker]) {
  const [kind, ref, from, to, item, currency, limit] = JSON.parse(p.terms);
  if (kind !== 'agreement' || ref !== expectedId || from !== customer.expected ||
      to !== seller.expected || item !== 'one desk' || currency !== 'USD' ||
      !Number.isSafeInteger(limit) || !Number.isSafeInteger(p.cents) || p.cents <= 0) return 'wrong scope';
  const signed = (key, signature, ...fields) => verify(JSON.stringify(fields), { ...key, signature });
  if (!await verify(p.terms, { ...customer, signature:p.buyer }) ||
      !await signed(seller, p.company, 'may accept', representative.expected, p.terms) ||
      !await verify(p.terms, { ...representative, signature:p.representative }) ||
      !await signed(customer, p.delegation, 'may order', worker.expected, p.terms) ||
      !await signed(worker, p.agent, 'order', p.terms, p.cents)) return 'signature mismatch';
  return p.cents <= limit ? 'within authority' : 'over limit';
}

const buyerCopy = structuredClone(packet);
const sellerCopy = structuredClone(packet);
for (const copy of [buyerCopy, sellerCopy]) assert.equal(await review(copy, id, directory), 'within authority');
console.log('Both copies verified. The $475 order fits the $500 delegation.');
buyerCopy.cents = 48000;
assert.equal(await review(buyerCopy, id, directory), 'signature mismatch');
assert.equal(await review(sellerCopy, id, directory), 'within authority');
assert.equal(await review(packet, randomUUID(), directory), 'wrong scope');
assert.equal(await review({ ...packet, company:packet.buyer }, id, directory), 'signature mismatch');
for (const [cents, verdict] of [[50000, 'within authority'], [50001, 'over limit']]) {
  const revised = { ...packet, cents, agent:await agent.seal(order(cents)) };
  assert.equal(await review(revised, id, directory), verdict);
}
console.log('Edited receipt rejected. A genuine agent signature still cannot authorize $500.01.');
// This is a per-order check. A live marketplace must enforce current authority,
// revocation, one-time use and spending balances atomically before fulfillment.
