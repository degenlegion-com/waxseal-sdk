import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createApp } from './server.mjs';
import { original, changed, prepare, verify } from './proof.mjs';
import { runAgent } from './agent.mjs';

test('signature follows exact UTF-8 bytes and trusted identity', async () => {
  const proof = await prepare();
  assert.equal(await verify(original, proof), true);
  assert.equal(await verify(changed, proof), false);
  assert.equal(await verify(original + '\n', proof), false);
  const other = await prepare();
  assert.equal(await verify(original, { ...other, expected: proof.expected }), false);
});

test('Express serves the React bundle and checks only the server-side proof', async t => {
  const app = await createApp();
  const server = app.listen(0, '127.0.0.1');
  t.after(() => new Promise(resolve => server.close(resolve)));
  await once(server, 'listening');
  const url = 'http://127.0.0.1:' + server.address().port;
  for (const path of ['/', '/client.js', '/style.css']) {
    const response = await fetch(url + path);
    assert.equal(response.status, 200);
    assert.ok((await response.text()).length);
  }
  const sample = await (await fetch(url + '/sample')).json();
  assert.deepEqual(Object.keys(sample).sort(), ['fingerprint', 'text']);
  assert.match(sample.fingerprint, /^[a-f0-9]{64}$/);
  const post = text => fetch(url + '/verify', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ text }),
  });
  assert.equal((await (await post(sample.text)).json()).match, true);
  assert.equal((await (await post(changed)).json()).match, false);
  assert.equal((await post(50)).status, 400);
});

test('real MCP tool signs a digest checked by the separate verifier', runAgent);
