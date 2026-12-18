import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, readFileSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createPublicKey, createPrivateKey, createHash } from 'node:crypto';

const cli = fileURLToPath(new URL('./keygen.mjs',import.meta.url));
const run = (...args) => spawnSync(process.execPath,[cli,...args],{encoding:'utf8'});
for (const [curve, group] of [['P-256','prime256v1'],['secp384r1','secp384r1'],['P-521','secp521r1'],['Ed25519',null]]) {
  for (const format of ['pem','der','jwk']) test(curve+' '+format,t=>{
    const root = mkdtempSync(join(tmpdir(),'waxseal-test-'));
    t.after(()=>rmSync(root,{recursive:true,force:true}));
    const out=join(root,'keys');
    const args=['--curve',curve,'--format',format,'--out',out];
    const {status,stdout,stderr}=run(...args);
    assert.equal(status,0);
    assert.equal(stderr,'');
    const file=kind=>join(out,kind+'.'+format);
    const input=(kind,type)=>{
      const key=readFileSync(file(kind));
      return format==='jwk'?{key:JSON.parse(key),format}:{key,type,format};
    };
    const priv=createPrivateKey(input('private','pkcs8'));
    const pub=createPublicKey(input('public','spki'));
    assert.ok(pub.equals(createPublicKey(priv)));
    if (group) assert.equal(pub.asymmetricKeyDetails.namedCurve,group);
    else assert.equal(pub.asymmetricKeyType,'ed25519');
    const fp=createHash('sha256').update(pub.export({type:'spki',format:'der'})).digest('hex');
    assert.ok(stdout.endsWith(fp+'\n') && stdout.length<110);
    if (process.platform!=='win32') {
      assert.equal(statSync(out).mode & 0o077,0);
      assert.equal(statSync(file('private')).mode & 0o077,0);
    }
    assert.notEqual(run(...args).status,0);
    assert.ok(priv.equals(createPrivateKey(input('private','pkcs8'))));
  });
}
test('invalid parameters fail',()=>{
  for (const args of [[],['--curve','unknown'],['--curve','P-384','--format','txt']])
    assert.notEqual(run(...args).status,0);
});
