import test from 'node:test';
import assert from 'node:assert/strict';
import { fixture } from './demo.mjs';
import { googleSubject, clerkSession } from './providers.mjs';

for (const provider of ['clerk','google','local']) {
  test(provider + ': one receipt despite concurrent retries', async t => {
    const {post,signDocument,db} = await start(t,provider);
    const {id,document} = await (await post('abc/challenge')).json();
    assert.equal((await (await post('abc/challenge')).json()).id,id);
    assert(!document.includes('fixture-session') && !document.includes('member-42'));
    const request = {id,signature:await signDocument(document)};
    const results = await Promise.all(Array.from({length:6},()=>post('abc/confirm',request)));
    assert.deepEqual(results.map(r=>r.status).sort(),[200,409,409,409,409,409]);
    assert.equal(db.prepare('SELECT count(*) AS n FROM waxseal_instructions WHERE accepted IS NOT NULL').get().n,1);
    assert.equal((await post('abc/challenge')).status,409);
  });

  test(provider + ': owner, session, provider, action, authority, intent and time must match', async t => {
    const {post,signDocument,state} = await start(t,provider);
    assert.equal((await post('abc/challenge',{},'https://other.example')).status,403);
    assert.equal((await post('unknown/challenge')).status,403);
    const {id,document} = await (await post('abc/challenge')).json();
    const body = {id,signature:await signDocument(document)};
    const edited = await signDocument(document.replace('50 units','51 units'));
    assert.equal((await post('abc/confirm',{id,signature:edited})).status,403);
    assert.equal((await post('other/confirm',body)).status,409);
    assert.equal((await post('abc/confirm',{id})).status,400);
    for (const [field,value,code] of [
      ['subject',null,401],['subject','member-43',409],['session','another-session',409],
      ['provider',provider === 'local' ? 'google':'local',409],['revision','4',409],
      ['allowed',false,403],['terms','Release 51 units to North Pier.',409],
      ['fingerprint','0'.repeat(64),403],
    ]) {
      const previous = state[field];
      state[field] = value;
      assert.equal((await post('abc/confirm',body)).status,code,field);
      state[field] = previous;
    }
    state.now += 120000;
    assert.equal((await post('abc/confirm',body)).status,409);
    assert.notEqual((await (await post('abc/challenge')).json()).id,id);
  });
}

async function start(t,provider) {
  const demo = await fixture(provider);
  t.after(()=>demo.close());
  return demo;
}

test('Google adapter checks audience and issuer and uses subject, never email', async()=>{
  const claims = { iss:'https://accounts.google.com',aud:'web-client',sub:'subject-1',email:'hello@example.test' };
  const client = {verifyIdToken: async params => {
    assert.deepEqual(params,{audience:'web-client',idToken:'fixture'});
    return {getPayload:()=>claims};
  }};
  const check = ()=>googleSubject(client,'web-client','fixture');
  assert.equal(await check(),'subject-1');
  for (const [field,value] of [['sub',''],['aud','other'],['iss','https://other.example']]) {
    const old = claims[field];
    claims[field] = value;
    await assert.rejects(check);
    claims[field] = old;
  }
  client.verifyIdToken = async()=>{throw Error('rejected')};
  await assert.rejects(check);
});

test('Clerk adapter requires an authenticated user session',()=>{
  const adapter = clerkSession((req,options)=>{
    assert.deepEqual(options,{acceptsToken:'session_token'});
    return req;
  });
  assert.equal(adapter({isAuthenticated:true,userId:'user'}),null);
  assert.equal(adapter({isAuthenticated:false,userId:'user',sessionId:'session'}),null);
});

test('browser client cancels without signing, then submits the displayed bytes once', async t=>{
  const {post,signDocument,state} = await start(t,'local');
  const { approve } = await import('./approve.mjs');
  // Bridge only the relative URLs to this loopback server.
  const original = globalThis.fetch;
  globalThis.location = new URL('https://shop.example');
  let requests = 0;
  globalThis.fetch = (url,init)=>{
    if (!url.startsWith('/actions/')) return original(url,init);
    requests++;
    return post(url.slice('/actions/'.length),JSON.parse(init.body));
  };
  t.after(()=>{globalThis.fetch = original;delete globalThis.location});
  assert.equal((await approve('abc',async()=>null)).decision,'cancelled');
  assert.equal(requests,1);
  const result = await approve('abc',document=>{
    assert.equal(JSON.parse(document).terms,state.terms);
    return signDocument(document);
  });
  assert.equal(result.decision,'recorded');
  assert.equal(requests,3);
});
