import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,randomBytes,sign} from 'node:crypto';
import {createRequire} from 'node:module';
import {verifyWebhookSignature as verify,acceptWebhook,fetchWebhookKeys,discoveryUrl} from '@waxseal/verify/webhooks';

function fixture({legacy=false,age=0,curve='secp384r1',overlap=false}={}){
  const pair=legacy?generateKeyPairSync('ed25519'):generateKeyPairSync('ec',{namedCurve:curve});
  const body=Buffer.from('{ "event":"test", "timestamp":1780000000, "data":{"id":"✨"} }\n');
  const nonce=randomBytes(18).toString('base64url');
  const ts=String(Math.floor(Date.now()/1000)-age);
  const signature=sign(legacy?null:'sha384',Buffer.concat([Buffer.from(ts+'.'+nonce+'.'),body]),pair.privateKey);
  const key={key_id:'test:01',status:overlap?'overlap':'active',version:legacy?1:2,algorithm:legacy?'Ed25519':'ES384',
    overlap_at:overlap?new Date(Date.now()-10000).toISOString():null,retired_at:null,created_at:new Date().toISOString(),
    public_key_pem:pair.publicKey.export({type:'spki',format:'pem'})};
  return {body,keys:{version:2,keys:[key]},headers:{'X-Webhook-Timestamp':ts,'X-Webhook-Nonce':nonce,
    'X-Webhook-Key-Id':key.key_id,'X-Webhook-Algorithm':key.algorithm,'X-Webhook-Version':String(key.version),
    'X-Webhook-Delivery-Id':'delivery-1','X-Signature':key.algorithm.toLowerCase()+'='+signature.toString('base64')}};
}
test('raw UTF-8, CJS and Fetch headers',()=>{
  const f=fixture();
  assert.equal(verify(f).keyId,'test:01');
  assert.deepEqual(createRequire(import.meta.url)('@waxseal/verify/webhooks').verifyWebhookSignature({...f,headers:new Headers(f.headers)}),verify(f));
  assert.equal(verify({...f,body:Buffer.from(JSON.stringify(JSON.parse(f.body)))}),null);
  assert.equal(verify({...f,body:JSON.parse(f.body)}),null);
});
test('reject missing, duplicate or substituted headers, HMAC, clock skew and invalid keys',()=>{
  const f=fixture();
  for(const k in f.headers){
    for(const value of [undefined,[f.headers[k]],'']) assert.equal(verify({...f,headers:{...f.headers,[k]:value}}),null);
  }
  for(const headers of [{'X-Signature':'sha256=abcd'},{'X-Webhook-Algorithm':'Ed25519'},{'X-Webhook-Version':'1'},
    {'X-Webhook-Nonce':'x'.repeat(24)},{'X-Webhook-Key-Id':'other'},{'x-signature':f.headers['X-Signature']}]){
    assert.equal(verify({...f,headers:{...f.headers,...headers}}),null);
  }
  for(const opts of [{age:301},{age:-310},{curve:'prime256v1'}]) assert.equal(verify(fixture(opts)),null);
  assert.equal(verify({...f,keys:fixture().keys}),null);
  const key=f.keys.keys[0];
  f.keys.keys.push(key);
  assert.equal(verify(f),null);
  f.keys.keys.pop();
  key.retired_at=new Date().toISOString();
  assert.equal(verify(f),null);
});
test('bounded rotation and opt-in legacy only',()=>{
  for(const legacy of [true,false]){
    const f=fixture({legacy,overlap:true});
    assert.equal(!!verify(f),!legacy);
    f.allowLegacyOverlap=true;
    assert.ok(verify(f));
    for(const date of [Date.now()-86400001,Date.now()+60000]){
      f.keys.keys[0].overlap_at=new Date(date).toISOString();
      assert.equal(verify(f),null);
    }
  }
  assert.equal(verify({...fixture({legacy:true}),allowLegacyOverlap:true}),null);
});
test('nonce and delivery reservation, concurrent duplicate, retry, store failure',async()=>{
  const seen=new Set();
  const reserve=async({nonce,deliveryId})=>{
    if(seen.has(nonce)||seen.has(deliveryId))return false;
    seen.add(nonce);seen.add(deliveryId);return true;
  };
  const f=fixture();
  assert.equal((await Promise.all([acceptWebhook(f,reserve),acceptWebhook(f,reserve)])).filter(Boolean).length,1);
  f.headers['X-Webhook-Delivery-Id']='changed';
  assert.equal(await acceptWebhook(f,reserve),null);
  assert.equal(await acceptWebhook(fixture(),reserve),null);
  await assert.rejects(acceptWebhook(f,async()=>{throw Error('offline')}));
  assert.equal(await acceptWebhook({...f,body:Buffer.alloc(0)},async()=>assert.fail()),null);
});
test('fixed discovery origin and closed on failure',async t=>{
  const {keys}=fixture();
  t.mock.method(globalThis,'fetch',async(url,options)=>{
    assert.equal(url,discoveryUrl);assert.equal(options.redirect,'error');
    return Response.json(keys);
  });
  assert.deepEqual(await fetchWebhookKeys(),keys);
  globalThis.fetch.mock.mockImplementation(async()=>Response.json({keys:[]}));
  await assert.rejects(fetchWebhookKeys());
});
import {mountWebhook} from '../examples/webhook-express.js';
import express from 'express';
test('actual express receiver including duplicate and outages',async t=>{
 const f=fixture(), app=express(),send=fetch;
 let inserted=false;
 t.mock.method(globalThis,'fetch',async()=>Response.json(f.keys));
 mountWebhook(app,async()=>{if(inserted)return false;inserted=true;return true});
 const server=app.listen(0,'127.0.0.1');
 t.after(()=>server.close());
 await new Promise(ok=>server.once('listening',ok));
 const post=async(body)=>(await send('http://127.0.0.1:'+server.address().port+'/webhooks/waxseal',{method:'POST',body,headers:{...f.headers,'content-type':'application/json'}})).status;
 assert.equal(await post(f.body+' '),401);
 assert.equal(await post(f.body),202);
 assert.equal(await post(f.body),204);
 globalThis.fetch.mock.mockImplementation(async()=>{throw Error()});
 assert.equal(await post(f.body),503);
});
