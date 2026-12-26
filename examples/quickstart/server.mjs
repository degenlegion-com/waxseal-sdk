import express from 'express';
import { build } from 'esbuild';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { original, prepare, verify } from './proof.mjs';

export async function createApp() {
  const proof = await prepare();
  const app = express();
  const { outputFiles } = await build({
    entryPoints: [fileURLToPath(new URL('./client.jsx', import.meta.url))],
    bundle: true, write: false, minify: true, platform: 'browser',
  });
  app.get('/', (_req, res) => res.type('html').send(`<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>WaxSeal · Check a signature</title><link rel="stylesheet" href="/style.css">
<script src="/client.js" defer></script></head><body><main id="root"></main></body></html>`));
  app.get('/style.css', (_req, res) => res.sendFile(fileURLToPath(new URL('./style.css', import.meta.url))));
  app.get('/client.js', (_req, res) => res.type('js').send(outputFiles[0].text));
  app.get('/sample', (_req, res) => res.set('Cache-Control', 'no-store').json({
    text: original, fingerprint: proof.expected,
  }));
  app.post('/verify', express.json({ limit: '4kb' }), async (req, res) => {
    const { text } = req.body ?? {};
    if (typeof text !== 'string') return res.sendStatus(400);
    res.json({ match: await verify(text, proof), fingerprint: proof.expected });
  });
  return app;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const app = await createApp();
  const server = app.listen(Number(process.env.PORT || 4173), '127.0.0.1', () => {
    console.log('Try http://127.0.0.1:' + server.address().port);
  });
}
