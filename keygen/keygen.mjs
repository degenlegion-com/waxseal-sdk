#!/usr/bin/env node
import { generateKeyPairSync, sign, verify, createHash, randomBytes, createPrivateKey, createPublicKey } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { join } from 'node:path';

const help = 'waxseal-keygen --curve P-256|P-384|P-521|Ed25519 [--format pem|der|jwk] [--out NEW_DIRECTORY]';
const curves = [
  ['P-256', 'prime256v1', 'sha256', 'secp256r1', 'p256'],
  ['P-384', 'secp384r1', 'sha384', 'p384'],
  ['P-521', 'secp521r1', 'sha512', 'p521'],
  ['Ed25519', 'ed25519', null]
];

function main() {
  const { values } = parseArgs({options:{
    curve:{type:'string'}, format:{type:'string',default:'pem'},
    out:{type:'string',default:'waxseal-keys'}, help:{type:'boolean',short:'h'}
  }});
  if (values.help) return console.log(help);
  const {curve, format, out} = values;
  const match = curves.find(([name, group, , ...aliases]) =>
    [name, group, ...aliases].some(a => a.toLowerCase() === curve?.toLowerCase()));
  if (!match || !['pem','der','jwk'].includes(format) || !out) {
    console.error(help);
    process.exitCode = 2;
    return;
  }
  const [name, group, hash] = match;
  const pair = hash ? generateKeyPairSync('ec',{namedCurve:group}) : generateKeyPairSync('ed25519');
  function encode(key, type) {
    if (format === 'jwk') {
      const obj = key.export({format});
      return [JSON.stringify(obj,null,2)+'\n', {format, key:obj}];
    }
    const data = key.export({format, type});
    return [data, {key:data, format, type}];
  }
  const [secret, priv] = encode(pair.privateKey,'pkcs8');
  const [pub, spki] = encode(pair.publicKey,'spki');
  const message = randomBytes(32);
  const signature = sign(hash,message,createPrivateKey(priv));
  const verifier = createPublicKey(spki);
  if (!verify(hash,message,verifier,signature)) throw Error();
  message[0] ^= 1;
  if (verify(hash,message,verifier,signature)) throw Error();
  const fp = createHash('sha256').update(verifier.export({type:'spki',format:'der'})).digest('hex');
  // Require a new directory. Never traverse or replace an existing output entry.
  mkdirSync(out,{mode:0o700});
  const options = {flag:'wx',mode:0o600};
  writeFileSync(join(out,'public.'+format),pub,options);
  writeFileSync(join(out,'private.'+format),secret,options);
  console.log(name+' verified. Public SPKI SHA-256: '+fp);
}

try { main(); } catch (err) {
  console.error(err.code === 'EEXIST' ? 'Output exists. Choose a new directory.' :
    'Generation failed. Check arguments, permissions and any incomplete output. Use --help for usage.');
  process.exitCode = 1;
}
