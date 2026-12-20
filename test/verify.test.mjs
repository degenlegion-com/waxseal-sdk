import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {createRequire} from 'node:module';
import * as sdk from '@waxseal/verify';
import {WaxSealBadge} from '@waxseal/verify/badge';
const {publicKey,privateKey}=generateKeyPairSync('ed25519');
const publicKeyPem=publicKey.export({type:'spki',format:'pem'});
const der=publicKey.export({type:'spki',format:'der'});
const digest=b=>createHash('sha256').update(b).digest('hex');
const fingerprint=digest(der.subarray(-32));
const signed=b=>sign(null,Buffer.from(b),privateKey).toString('base64url');
test('identity, migration and CJS compatibility',async()=>{
  assert.equal(await sdk.computeFingerprint(publicKeyPem),fingerprint);
  assert.equal(await sdk.computeSpkiFingerprint(publicKeyPem),digest(der));
  const require=createRequire(import.meta.url);
  assert.equal(typeof WaxSealBadge,'function');
  assert.equal(typeof require('@waxseal/verify/badge').WaxSealBadge,'function');
  assert.deepEqual(Object.keys(require('@waxseal/verify')).sort(),Object.keys(sdk).sort());
  await assert.rejects(sdk.computeFingerprint('broken'));
});
test('lookup, fingerprint binding, incomplete and empty messages',async t=>{
  const response={valid:true,onChain:true,fingerprint};
  t.mock.method(globalThis,'fetch',async(url,opt)=>{
    assert.equal(url,'https://example.org/api/verify/seal');
    assert.deepEqual(JSON.parse(opt.body),{fingerprint});
    return Response.json(response);
  });
  const client=sdk.createVerifier('https://example.org/');
  const args={fingerprint,publicKeyPem,message:'',signature:signed('')};
  assert.equal((await client.verifySeal(args)).valid,true);
  for(const patch of [{signature:''},{signature:undefined},{message:undefined},{publicKeyPem:'bad'},{message:'altered'},{fingerprint:'0'.repeat(64)}])
    assert.equal((await client.verifySeal({...args,...patch})).valid,false);
  assert.equal(globalThis.fetch.mock.callCount(),1);
  assert.equal((await client.verifySeal({fingerprint})).valid,true);
  response.fingerprint='a'.repeat(64);
  assert.equal((await client.checkOnChain(fingerprint)).valid,false);
});
test('raw MCP digest and hex signatures stay distinct during API failure',async t=>{
  t.mock.method(globalThis,'fetch',async()=>new Response(null,{status:503}));
  const document='hello 😃';
  const hash=await sdk.hashDocument(document);
  assert.equal(hash,digest(document));
  for(const signatureFormat of ['hex','bytes']){
    const signature=signed(signatureFormat==='hex'?hash:Buffer.from(hash,'hex'));
    const a={document,signature,signatureFormat,publicKeyPem,fingerprint};
    const r=await sdk.verifyDocument(a);
    assert.ok(r.valid && r.publicKeyVerified && !r.onChain && r.error);
    assert.equal((await sdk.verifyDocument({...a,document:'changed'})).valid,false);
    assert.equal((await sdk.verifyDocument({...a,signatureFormat:signatureFormat==='hex'?'bytes':'hex'})).valid,false);
  }
});
