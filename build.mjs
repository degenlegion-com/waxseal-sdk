import { build } from 'esbuild';
import { copyFileSync, rmSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
rmSync('dist', { recursive:true, force:true });
execFileSync('tsc', [], { stdio:'inherit' });
for (const entry of ['index','verify','webhooks','badge']) {
  await build({entryPoints:['dist/'+entry+'.js'],bundle:true,packages:'external',
    format:'cjs',platform:'node',target:'node18',outfile:'dist/'+entry+'.cjs'});
  copyFileSync('dist/'+entry+'.d.ts','dist/'+entry+'.d.cts');
}
