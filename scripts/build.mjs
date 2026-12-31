// src/*.ts to dist/*.js: the same code with the types taken out, so a runner needs nothing installed.
// "node scripts/build.mjs --check" fails when dist/ is not what src/ makes.
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { stripTypeScriptTypes } from 'node:module';

const check = process.argv.includes('--check');
let stale = 0;
for (const name of readdirSync('src').filter(n => n.endsWith('.ts'))) {
  const code = stripTypeScriptTypes(readFileSync(`src/${name}`, 'utf8')).replace(/(from '\.\/[\w-]+)\.ts'/g, "$1.js'").replace(/[ \t]+$/gm, '');
  const out = `dist/${name.replace(/\.ts$/, '.js')}`;
  if (!check) writeFileSync(out, code);
  else if (readFileSync(out, 'utf8') !== code) { console.error(`${out} is out of date: run npm run build`); stale++; }
}
process.exitCode = stale ? 1 : 0;
