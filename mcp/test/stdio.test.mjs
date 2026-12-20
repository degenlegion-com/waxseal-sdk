import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync,createHash } from 'node:crypto';
import {createServer} from 'node:http';
import {Client} from '@modelcontextprotocol/sdk/client/index.js';
import {StdioClientTransport} from '@modelcontextprotocol/sdk/client/stdio.js';
import {generatePkceChallenge,buildAuthorizationUrl} from '@waxseal/mcp/pkce';

test('PKCE S256',async()=>{
  const {verifier,challenge}=await generatePkceChallenge();
  assert.equal(createHash('sha256').update(verifier).digest('base64url'),challenge);
  const url=buildAuthorizationUrl({issuer:'https://example.org',clientId:'id',redirectUri:'https://example.org/return',codeChallenge:challenge,state:'state'});
  assert.equal(new URL(url).searchParams.get('code_challenge'),challenge);
});

test('stdio client with ephemeral signer and isolated registry',async t=>{
  const pair=generateKeyPairSync('ed25519');
  const raw=pair.publicKey.export({type:'spki',format:'der'}).subarray(-32);
  const fingerprint=createHash('sha256').update(raw).digest('hex');
  const meta={fingerprint,found:true,verified:true,keyAlgorithm:'Ed25519',rawPublicKeyHex:raw.toString('hex'),keyStatus:'active'};
  const api=createServer((req,res)=>{
    if(req.url==='/api/waxseal/seal-meta/'+fingerprint) return res.end(JSON.stringify(meta));
    res.writeHead(req.url.endsWith('/provenance-report')?402:404).end();
  });
  await new Promise(ok=>api.listen(0,'127.0.0.1',ok));
  t.after(()=>api.close());
  const client=new Client({name:'check',version:'1'});
  await client.connect(new StdioClientTransport({command:process.execPath,args:[process.env.TEST_MCP_BIN || 'bin/waxseal-mcp'],
    env:{WAXSEAL_PRIVATE_KEY_PEM:pair.privateKey.export({type:'pkcs8',format:'pem'}),WAXSEAL_API_URL:'http://127.0.0.1:'+api.address().port}}));
  t.after(()=>client.close());
  const call=async(name,args={})=>{
    const r=await client.callTool({name:'waxseal.'+name,arguments:args});
    assert.ok(!r.isError,r.content[0].text);
    return JSON.parse(r.content[0].text);
  };
  assert.equal((await client.listTools()).tools.length,7);
  assert.equal((await call('info')).automatic_payment,false);
  assert.equal((await call('identity.verify',{fingerprint})).on_chain,true);
  const content='document Δ';
  const {signature}=await call('document.sign',{content});
  assert.equal((await call('signature.verify',{content,fingerprint,signature})).valid,true);
  assert.equal((await call('signature.verify',{content:content+'!',fingerprint,signature})).valid,false);
  const {approval_token}=await call('approval.create',{action:'test'});
  const args={approval_token,expected_fingerprint:fingerprint};
  assert.equal((await call('approval.verify',args)).valid,true);
  assert.equal((await call('approval.verify',{...args,expected_fingerprint:'0'.repeat(64)})).valid,false);
  meta.keyStatus='revoked';
  assert.equal((await call('approval.verify',args)).valid,false);
  meta.keyStatus='active';
  meta.verified=false;
  assert.equal((await call('approval.verify',args)).valid,false);
  meta.verified=true;
  meta.rawPublicKeyHex='ff'.repeat(32);
  assert.equal((await call('approval.verify',args)).valid,false);
  assert.equal((await call('statement.provenance_report',{statement_id:'a'.repeat(64)})).x402Required,true);
});
