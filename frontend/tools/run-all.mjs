// npm test             -> every "test:*" script in package.json, one after another, with a summary.
// npm run build:tools  -> every "build:*" script, so public/tools matches the sources.
// Both read package.json, so a new tool's scripts are picked up without editing this file.
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';

const kind = process.argv[2] === 'build' ? 'build' : 'test';
const scripts = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8')).scripts;
const names = Object.keys(scripts).filter(k => k.startsWith(kind + ':') && k !== 'build:tools' && k !== 'build:offline');
const started = Date.now();
let failed = 0, total = 0;
for (const name of names) {
  const t0 = Date.now();
  const r = spawnSync(scripts[name], { shell: true, encoding: 'utf8', cwd: new URL('..', import.meta.url), env: { ...process.env, FORCE_COLOR: '0' } });
  const out = (r.stdout || '') + (r.stderr || ''), ms = Date.now() - t0;
  const passed = kind === 'test' ? +(/(\d+) passed\s*$/.exec(out.trim()) || [0, 0])[1] : 0;
  const ok = r.status === 0 && (kind === 'build' || (passed > 0 && !/^FAIL\b/m.test(out)));
  total += passed;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${name.padEnd(12)} ${kind === 'test' ? String(passed).padStart(3) + ' tests' : ''} ${String(ms).padStart(6)} ms`);
  if (!ok) { failed++; console.log(out.split('\n').map(l => '     ' + l).join('\n')); }
}
console.log(kind === 'test' ? `\n${names.length - failed} of ${names.length} suites passed, ${total} tests, ${((Date.now() - started) / 1000).toFixed(1)} s` : `\n${names.length - failed} of ${names.length} tool pages built`);
process.exit(failed ? 1 : 0);
