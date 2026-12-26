// Offline walkthrough only. The fixture supplies an already signed-in account.
// Never deploy the fixture as a session provider.
import express from 'express';
import { DatabaseSync } from 'node:sqlite';
import { randomBytes, generateKeyPairSync, sign } from 'node:crypto';
import { once } from 'node:events';
import { pathToFileURL } from 'node:url';
import { computeFingerprint, hashDocument } from '@waxseal/verify';
import { companion } from './companion.mjs';
import { clerkSession, googleSession, existingSession } from './providers.mjs';

export const origin = 'https://shop.example';
export async function fixture(provider) {
  const db = new DatabaseSync(':memory:');
  const {privateKey,publicKey} = generateKeyPairSync('ed25519');
  const publicKeyPem = publicKey.export({type:'spki',format:'pem'});
  const fingerprint = await computeFingerprint(publicKeyPem);
  const state = {
    provider, subject:'member-42', session:'fixture-session',
    now:Date.now(), allowed:true, revision:'3', terms:'Release 50 units to North Pier.',
    fingerprint, publicKeyPem,
  };
  const app = express();
  app.use((req,_res,next) => {
    req.session = { userId:state.subject, googleSub:state.subject };
    req.sessionID = state.session;
    next();
  });
  const getAuth = () => ({isAuthenticated: !!state.subject, userId:state.subject, sessionId:state.session});
  const providers = {clerk:clerkSession(getAuth), google:googleSession, local:existingSession};
  app.use('/actions', companion({
    origin, db, bindingKey:randomBytes(32), now:()=>state.now,
    session:req => providers[state.provider](req),
    resolveAction:async ({action,subject}) =>
      state.allowed && subject === state.subject && ['abc','other'].includes(action) ? {...state} : null,
  }));
  const server = app.listen(0,'127.0.0.1');
  await once(server,'listening');
  return {
    state, db,
    async signDocument(document) {
      return sign(null, Buffer.from(await hashDocument(document),'hex'), privateKey).toString('base64url');
    },
    async post(endpoint, body = {}, from = origin) {
      const url = 'http://127.0.0.1:' + server.address().port + '/actions/' + endpoint;
      return fetch(url,{method:'POST',headers:{origin:from,'content-type':'application/json'},body:JSON.stringify(body)});
    },
    async close() {
      server.close();
      await once(server,'close');
      db.close();
    }
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  for (const provider of ['clerk','google','local']) {
    const demo = await fixture(provider);
    try {
      const {id,document} = await (await demo.post('abc/challenge')).json();
      const signature = await demo.signDocument(document);
      const result = await demo.post('abc/confirm',{id,signature});
      const replay = await demo.post('abc/confirm',{id,signature});
      if (result.status !== 200 || replay.status !== 409) throw Error('Unexpected response');
      console.log(provider, 'fixture · approval recorded once · repeat refused');
    } finally { await demo.close(); }
  }
}
