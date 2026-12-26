import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { computeFingerprint, hashDocument } from '@waxseal/verify';
import { original, changed, verify } from './proof.mjs';

export async function runAgent() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const publicKeyPem = publicKey.export({ format: 'pem', type: 'spki' });
  const expected = await computeFingerprint(publicKeyPem);
  const client = new Client({ name: 'local-dispatch', version: '1.0.0' });
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [fileURLToPath(import.meta.resolve('@waxseal/mcp'))],
    // No real credentials, external model, wallet or registry lookup.
    env: { WAXSEAL_PRIVATE_KEY_PEM: privateKey.export({ format: 'pem', type: 'pkcs8' }) },
  });
  try {
    await client.connect(transport);
    const name = 'waxseal.document.sign';
    const { tools } = await client.listTools();
    assert.ok(tools.some(tool => tool.name === name));
    const result = await client.callTool({ name, arguments: { content: original } });
    if (result.isError || result.content?.[0]?.type !== 'text') throw Error('Signing failed');
    const signed = JSON.parse(result.content[0].text);
    assert.equal(signed.fingerprint, expected);
    assert.equal(signed.content_hash, await hashDocument(original));
    const proof = {
      publicKeyPem, expected,
      signature: Buffer.from(signed.signature, 'base64').toString('base64url'),
    };
    assert.equal(await verify(original, proof), true);
    assert.equal(await verify(changed, proof), false);
    console.log('MCP signature verified. Edited instruction rejected.');
  } finally {
    await client.close();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await runAgent();
